//! Operating states: what a node may do now, and which of its modules run.
//!
//! An **operating state** names the groups that run in it, the islands whose
//! wake sources it arms, and its traits; **transitions** say which events
//! move the node from one state to another. A module the current state does
//! not run is **withheld**: it is not stepped, its windows wait and its wakes
//! stay latched until a state that runs it comes. The operating state is
//! never the power state (the sleep state a core is in) nor the activation
//! state (an owner paused, a module faulted).
//!
//! A node whose graph has a user surface and declares no operating states
//! gets two, built in ([`builtin`]): `foreground` while any surface is seen,
//! `background` while every surface is hidden, in which only the groups
//! with a background policy run. A node with one operating state carries no
//! policy at all.
//!
//! The build writes the policy as the boot configuration's `PLCY` section
//! ([`encode`]); the kernel reads it with [`decode`]:
//!
//! ```text
//! [state_count u8][initial u8][transition_count u8][surface_count u8][background_floor_ms u32]
//! [low_charge_permille u16][0 u16]
//! state × state_count:           [name_hash u32][arms u64][traits u8][0 u8][0 u16][bound_ms u32]
//! transition × transition_count: [from u8][on u8][to u8][0 u8]
//! [module_count u16][0 u16]
//! module × module_count:         [runs_in u8][group u8][reason u8][flags u8]
//! ```
//!
//! Modules are indexed as the node graph composes them. A module past
//! `module_count` (one staged at run time) runs in every state that has no
//! `background` trait.

use crate::le;
use crate::power::Islands;

/// Operating states a policy names: a bit each of a module's `runs_in`.
pub const MAX_OPERATING_STATES: usize = 8;
/// Transitions a policy lists.
pub const MAX_TRANSITIONS: usize = 16;
/// Groups a policy distinguishes (a bit each of the audible mask).
pub const MAX_POLICY_GROUPS: usize = 16;
/// Surfaces a node reports visibility for.
pub const MAX_SURFACES: usize = 8;
/// A module in no group.
pub const NO_GROUP: u8 = 0xFF;
/// The background floor a target that can suspend its nodes gets when it
/// states none: no timed window of a `sync` group comes sooner than this
/// while every surface is hidden.
pub const DEFAULT_BACKGROUND_FLOOR_MS: u32 = 60_000;
/// How long an audio sink stays audible after its last sound.
pub const SILENCE_RELEASE_MS: u32 = 3_000;

/// Bytes of the section's header.
pub const HEAD_LEN: usize = 12;
/// How far above the low-charge threshold the charge must come back before
/// `charged` fires, per mille: a gauge's noise at the threshold moves the
/// node once, not back and forth.
pub const CHARGE_HYSTERESIS_PERMILLE: u16 = 50;
/// Bytes of one state record.
pub const STATE_LEN: usize = 20;
/// Bytes of one transition record.
pub const TRANSITION_LEN: usize = 4;
/// Bytes of the module table's header.
pub const MODULES_HEAD_LEN: usize = 4;
/// Bytes of one module record.
pub const MODULE_LEN: usize = 4;

/// A state's traits.
pub mod traits {
    /// User surfaces are shown.
    pub const SURFACES_SHOWN: u8 = 0x01;
    /// A background-wake state: user surfaces off, only its groups run.
    pub const BACKGROUND: u8 = 0x02;
    /// Updates and reconfiguration are allowed.
    pub const RECONFIGURE: u8 = 0x04;
    /// Chip idle: the board's wake inputs (`[[power.inputs]]`) are armed,
    /// and the modules the state withholds hold no islands (the display and
    /// its backlight among them), so the selector reaches the deepest state
    /// the inputs can end. Only with [`BACKGROUND`].
    pub const ASLEEP: u8 = 0x08;
    /// Every trait this format defines.
    pub const KNOWN: u8 = SURFACES_SHOWN | BACKGROUND | RECONFIGURE | ASLEEP;
}

/// What a module's manifest facts say it is, for the policy's rules.
pub mod module_flags {
    /// A user surface: a display sink, or a source of input from the user.
    pub const SURFACE: u8 = 0x01;
    /// An audio sink: what it takes is played.
    pub const AUDIO_SINK: u8 = 0x02;
    /// A fuel gauge: it serves `power.battery`, and its reports
    /// (`POWER_BATTERY`) reach the policy.
    pub const GAUGE: u8 = 0x04;
    /// Every flag this format defines.
    pub const KNOWN: u8 = SURFACE | AUDIO_SINK | GAUGE;
}

/// A surface's visibility, as its authority publishes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum Visibility {
    /// Seen, and receiving input. What a surface that cannot tell reports.
    #[default]
    Focused = 0,
    /// Seen, with input going elsewhere.
    Visible = 1,
    /// Not seen.
    Hidden = 2,
}

impl Visibility {
    /// The value for its byte; none for a byte no visibility has.
    #[must_use]
    pub const fn from_u8(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::Focused),
            1 => Some(Self::Visible),
            2 => Some(Self::Hidden),
            _ => None,
        }
    }

    /// Whether the user can see the surface.
    #[must_use]
    pub const fn seen(self) -> bool {
        !matches!(self, Self::Hidden)
    }

    /// Its name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Focused => "focused",
            Self::Visible => "visible",
            Self::Hidden => "hidden",
        }
    }
}

/// Why a group may run while every surface is hidden.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum Reason {
    /// It may not: it runs only while a surface is seen.
    #[default]
    None = 0,
    /// Playback: while its audio sink is audible.
    Audio = 1,
    /// A call.
    Call = 2,
    /// A transfer the user started.
    Transfer = 3,
    /// A sync, in timed windows no shorter than the background floor.
    Sync = 4,
}

impl Reason {
    /// The value for its byte; none for a byte no reason has.
    #[must_use]
    pub const fn from_u8(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::None),
            1 => Some(Self::Audio),
            2 => Some(Self::Call),
            3 => Some(Self::Transfer),
            4 => Some(Self::Sync),
            _ => None,
        }
    }

    /// The reason a graph names (`background_policy: audio`).
    #[must_use]
    pub fn from_name(s: &str) -> Option<Self> {
        Some(match s {
            "audio" => Self::Audio,
            "call" => Self::Call,
            "transfer" => Self::Transfer,
            "sync" => Self::Sync,
            _ => return None,
        })
    }

    /// Its name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Audio => "audio",
            Self::Call => "call",
            Self::Transfer => "transfer",
            Self::Sync => "sync",
        }
    }

    /// The names a graph may give, for refusals.
    pub const NAMES: &'static [&'static str] = &["audio", "call", "transfer", "sync"];
}

/// What moves the node from one operating state to another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Trigger {
    /// A surface became focused or visible.
    Seen = 0,
    /// Every surface is hidden.
    Hidden = 1,
    /// A window of a module the state withholds came due.
    Deadline = 2,
    /// A wake latched for a module the state withholds.
    Source = 3,
    /// The modules the transition's target withholds have nothing left to do.
    Done = 4,
    /// The state's time bound ran out.
    Bound = 5,
    /// The battery's charge fell below the policy's low-charge threshold,
    /// off external power.
    LowCharge = 6,
    /// The charge came back above the threshold (by
    /// [`CHARGE_HYSTERESIS_PERMILLE`]), or external power came.
    Charged = 7,
    /// A board wake input fired: a lid, a power button, a keyboard, which
    /// an [`traits::ASLEEP`] state arms.
    Input = 8,
}

impl Trigger {
    /// The value for its byte; none for a byte no trigger has.
    #[must_use]
    pub const fn from_u8(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::Seen),
            1 => Some(Self::Hidden),
            2 => Some(Self::Deadline),
            3 => Some(Self::Source),
            4 => Some(Self::Done),
            5 => Some(Self::Bound),
            6 => Some(Self::LowCharge),
            7 => Some(Self::Charged),
            8 => Some(Self::Input),
            _ => None,
        }
    }

    /// The trigger a graph names (`on: deadline`).
    #[must_use]
    pub fn from_name(s: &str) -> Option<Self> {
        Some(match s {
            "seen" => Self::Seen,
            "hidden" => Self::Hidden,
            "deadline" => Self::Deadline,
            "source" => Self::Source,
            "done" => Self::Done,
            "bound" => Self::Bound,
            "low_charge" => Self::LowCharge,
            "charged" => Self::Charged,
            "input" => Self::Input,
            _ => return None,
        })
    }

    /// Its name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Seen => "seen",
            Self::Hidden => "hidden",
            Self::Deadline => "deadline",
            Self::Source => "source",
            Self::Done => "done",
            Self::Bound => "bound",
            Self::LowCharge => "low_charge",
            Self::Charged => "charged",
            Self::Input => "input",
        }
    }

    /// The names a graph may give, for refusals.
    pub const NAMES: &'static [&'static str] = &[
        "seen",
        "hidden",
        "deadline",
        "source",
        "done",
        "bound",
        "low_charge",
        "charged",
        "input",
    ];
}

/// Whether a module needs its node reachable all the time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Presence {
    /// It does not.
    #[default]
    Any,
    /// A lease holder, a consensus member, anything answering heartbeats on
    /// a deadline: it must never be withheld, nor run on a node its platform
    /// suspends.
    Continuous,
}

impl Presence {
    /// The presence a manifest names (`presence = "continuous"`).
    #[must_use]
    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "continuous" => Some(Self::Continuous),
            _ => None,
        }
    }
}

/// One operating state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OperatingState {
    /// `graph::name_hash` of its name.
    pub name_hash: u32,
    /// The islands whose wake sources it arms.
    pub arms: Islands,
    /// Its [`traits`].
    pub traits: u8,
    /// For a background state, the longest it lasts from entry; 0: no bound.
    pub bound_ms: u32,
}

impl OperatingState {
    /// Whether it is a background-wake state.
    #[must_use]
    pub const fn background(&self) -> bool {
        self.traits & traits::BACKGROUND != 0
    }
}

/// One transition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transition {
    pub from: u8,
    pub on: Trigger,
    pub to: u8,
}

/// What the policy knows of one module.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModulePolicy {
    /// The states it runs in, a bit each.
    pub runs_in: u8,
    /// Its group's index, or [`NO_GROUP`].
    pub group: u8,
    /// Its group's background policy.
    pub reason: Reason,
    /// Its [`module_flags`].
    pub flags: u8,
}

/// The built-in policy's states: `foreground` (0) and `background` (1).
pub const FOREGROUND: u8 = 0;
/// See [`FOREGROUND`].
pub const BACKGROUND: u8 = 1;

/// The built-in policy's two states and two transitions, for a graph with a
/// user surface and no operating states of its own.
#[must_use]
pub const fn builtin() -> ([OperatingState; 2], [Transition; 2]) {
    (
        [
            OperatingState {
                name_hash: crate::graph::name_hash(b"foreground"),
                arms: Islands::ALL,
                traits: traits::SURFACES_SHOWN | traits::RECONFIGURE,
                bound_ms: 0,
            },
            OperatingState {
                name_hash: crate::graph::name_hash(b"background"),
                arms: Islands::ALL,
                traits: traits::BACKGROUND,
                bound_ms: 0,
            },
        ],
        [
            Transition {
                from: FOREGROUND,
                on: Trigger::Hidden,
                to: BACKGROUND,
            },
            Transition {
                from: BACKGROUND,
                on: Trigger::Seen,
                to: FOREGROUND,
            },
        ],
    )
}

/// The built-in policy's `runs_in` for a module of a group with `reason`.
#[must_use]
pub const fn builtin_runs_in(reason: Reason) -> u8 {
    match reason {
        Reason::None => 1 << FOREGROUND,
        _ => (1 << FOREGROUND) | (1 << BACKGROUND),
    }
}

/// A decoded `PLCY` section: views into the bytes [`decode`] checked.
#[derive(Clone, Copy, Debug)]
pub struct Policy<'a> {
    pub initial: u8,
    pub surface_count: u8,
    /// No timed window of a `sync` group comes sooner than this after its
    /// last run while the node is in a background state.
    pub background_floor_ms: u32,
    /// `low_charge` fires below this charge, per mille; 0 for none.
    pub low_charge_permille: u16,
    state_count: u8,
    transition_count: u8,
    module_count: u16,
    states: &'a [u8],
    transitions: &'a [u8],
    modules: &'a [u8],
    bytes: &'a [u8],
}

impl<'a> Policy<'a> {
    /// The section's bytes, as [`decode`] was given them: what a tool that
    /// writes the blob again carries over.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// How many states it names.
    #[must_use]
    pub const fn state_count(&self) -> u8 {
        self.state_count
    }

    /// How many modules it lists.
    #[must_use]
    pub const fn module_count(&self) -> u16 {
        self.module_count
    }

    /// State `i`.
    #[must_use]
    pub fn state(&self, i: u8) -> Option<OperatingState> {
        if i >= self.state_count {
            return None;
        }
        let r = &self.states[usize::from(i) * STATE_LEN..];
        Some(OperatingState {
            name_hash: le::read_u32(r, 0),
            arms: Islands(le::read_u64(r, 4)),
            traits: r[12],
            bound_ms: le::read_u32(r, 16),
        })
    }

    /// Transition `i`.
    #[must_use]
    pub fn transition(&self, i: u8) -> Option<Transition> {
        if i >= self.transition_count {
            return None;
        }
        let r = &self.transitions[usize::from(i) * TRANSITION_LEN..];
        Some(Transition {
            from: r[0],
            on: Trigger::from_u8(r[1])?,
            to: r[2],
        })
    }

    /// Where `on` leads from `from`: the first transition that names both.
    #[must_use]
    pub fn next(&self, from: u8, on: Trigger) -> Option<u8> {
        (0..self.transition_count)
            .filter_map(|i| self.transition(i))
            .find(|t| t.from == from && t.on == on)
            .map(|t| t.to)
    }

    /// What it knows of module `i`; a module it does not list runs in every
    /// state with no background trait.
    #[must_use]
    pub fn module(&self, i: usize) -> ModulePolicy {
        if i >= usize::from(self.module_count) {
            let mut runs_in = 0u8;
            for s in 0..self.state_count {
                if self.state(s).is_some_and(|st| !st.background()) {
                    runs_in |= 1 << s;
                }
            }
            return ModulePolicy {
                runs_in,
                group: NO_GROUP,
                reason: Reason::None,
                flags: 0,
            };
        }
        let r = &self.modules[i * MODULE_LEN..];
        ModulePolicy {
            runs_in: r[0],
            group: r[1],
            reason: Reason::from_u8(r[2]).unwrap_or(Reason::None),
            flags: r[3],
        }
    }

    /// Whether module `i` runs in state `state`, given the groups whose
    /// audio sink is audible (a bit per group): a module of an `audio` group
    /// runs in a background state only while its group is audible.
    #[must_use]
    pub fn runs(&self, state: u8, i: usize, audible: u16) -> bool {
        let m = self.module(i);
        if m.runs_in & (1 << state) == 0 {
            return false;
        }
        if m.reason == Reason::Audio && self.state(state).is_some_and(|s| s.background()) {
            return usize::from(m.group) < MAX_POLICY_GROUPS && audible & (1 << m.group) != 0;
        }
        true
    }
}

/// Read a `PLCY` section.
///
/// # Errors
/// What makes it unusable: a count past its bound, a record past the
/// section, a reference to a state it does not name, a value no field has.
pub fn decode(p: &[u8]) -> Result<Policy<'_>, &'static str> {
    if p.len() < HEAD_LEN {
        return Err("shorter than its header");
    }
    let state_count = p[0];
    let initial = p[1];
    let transition_count = p[2];
    let surface_count = p[3];
    let background_floor_ms = le::read_u32(p, 4);
    let low_charge_permille = le::read_u16(p, 8);
    if low_charge_permille > 1000 {
        return Err("low-charge threshold past 1000 per mille");
    }
    if le::read_u16(p, 10) != 0 {
        return Err("reserved header bytes are not zero");
    }
    if state_count == 0 || usize::from(state_count) > MAX_OPERATING_STATES {
        return Err("state count outside 1..=MAX_OPERATING_STATES");
    }
    if initial >= state_count {
        return Err("initial state past the states");
    }
    if usize::from(transition_count) > MAX_TRANSITIONS {
        return Err("more transitions than MAX_TRANSITIONS");
    }
    if usize::from(surface_count) > MAX_SURFACES {
        return Err("more surfaces than MAX_SURFACES");
    }
    let states_end = HEAD_LEN + usize::from(state_count) * STATE_LEN;
    let trans_end = states_end + usize::from(transition_count) * TRANSITION_LEN;
    if trans_end + MODULES_HEAD_LEN > p.len() {
        return Err("states or transitions past the section");
    }
    let states = &p[HEAD_LEN..states_end];
    for r in states.chunks_exact(STATE_LEN) {
        if r[12] & !traits::KNOWN != 0 {
            return Err("unknown state trait");
        }
        if r[12] & traits::ASLEEP != 0 && r[12] & traits::BACKGROUND == 0 {
            return Err("an asleep state that is not a background state");
        }
        if r[13] != 0 || r[14] != 0 || r[15] != 0 {
            return Err("reserved state byte is not zero");
        }
    }
    let transitions = &p[states_end..trans_end];
    for r in transitions.chunks_exact(TRANSITION_LEN) {
        if r[0] >= state_count || r[2] >= state_count {
            return Err("a transition names a state past the states");
        }
        match Trigger::from_u8(r[1]) {
            None => return Err("unknown trigger"),
            Some(Trigger::Input)
                if states[usize::from(r[0]) * STATE_LEN + 12] & traits::ASLEEP == 0 =>
            {
                return Err("an input transition leaves a state that is not asleep");
            }
            Some(_) => {}
        }
        if r[3] != 0 {
            return Err("reserved transition byte is not zero");
        }
    }
    let module_count = le::read_u16(p, trans_end);
    if le::read_u16(p, trans_end + 2) != 0 {
        return Err("reserved module-table bytes are not zero");
    }
    let modules_start = trans_end + MODULES_HEAD_LEN;
    if p.len() - modules_start != usize::from(module_count) * MODULE_LEN {
        return Err("module count disagrees with the section length");
    }
    let modules = &p[modules_start..];
    let all_states: u16 = (1u16 << state_count) - 1;
    for r in modules.chunks_exact(MODULE_LEN) {
        if u16::from(r[0]) & !all_states != 0 {
            return Err("a module runs in a state past the states");
        }
        if r[1] != NO_GROUP && usize::from(r[1]) >= MAX_POLICY_GROUPS {
            return Err("a module's group is past MAX_POLICY_GROUPS");
        }
        match Reason::from_u8(r[2]) {
            None => return Err("unknown background reason"),
            Some(Reason::None) => {}
            Some(_) if r[1] == NO_GROUP => return Err("a background reason with no group"),
            Some(_) => {}
        }
        if r[3] & !module_flags::KNOWN != 0 {
            return Err("unknown module flag");
        }
    }
    Ok(Policy {
        initial,
        surface_count,
        background_floor_ms,
        low_charge_permille,
        state_count,
        transition_count,
        module_count,
        states,
        transitions,
        modules,
        bytes: p,
    })
}

/// How a board wake input asserts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputActive {
    /// While its line is low.
    Low,
    /// While its line is high.
    High,
    /// On a falling edge.
    Falling,
    /// On a rising edge.
    Rising,
    /// On either edge.
    Both,
}

impl InputActive {
    /// The level or edge a board names (`active = "falling"`).
    #[must_use]
    pub fn from_name(s: &str) -> Option<Self> {
        Some(match s {
            "low" => Self::Low,
            "high" => Self::High,
            "falling" => Self::Falling,
            "rising" => Self::Rising,
            "both" => Self::Both,
            _ => return None,
        })
    }
}

/// One of a board's wake inputs (`[[power.inputs]]`: a lid, a power
/// button, a keyboard), which an [`traits::ASLEEP`] state arms: its name,
/// the block class it wakes through (`gpio`, a platform interrupt), its pin
/// or interrupt line, and how it asserts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoardInput {
    pub name_hash: u32,
    pub block: &'static str,
    pub line: u32,
    pub active: InputActive,
}

/// What [`encode`] builds a section from.
#[cfg(feature = "alloc")]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PolicySpec {
    pub initial: u8,
    pub surface_count: u8,
    pub background_floor_ms: u32,
    pub low_charge_permille: u16,
    pub states: alloc::vec::Vec<OperatingState>,
    pub transitions: alloc::vec::Vec<Transition>,
    pub modules: alloc::vec::Vec<ModulePolicy>,
}

/// Write a `PLCY` section; [`decode`] reads it back.
///
/// # Errors
/// A count past its bound, or a field [`decode`] would refuse.
#[cfg(feature = "alloc")]
pub fn encode(spec: &PolicySpec) -> Result<alloc::vec::Vec<u8>, &'static str> {
    let state_count = u8::try_from(spec.states.len()).map_err(|_| "state count")?;
    let transition_count = u8::try_from(spec.transitions.len()).map_err(|_| "transition count")?;
    let module_count = u16::try_from(spec.modules.len()).map_err(|_| "module count")?;
    let mut p = alloc::vec::Vec::new();
    p.extend_from_slice(&[
        state_count,
        spec.initial,
        transition_count,
        spec.surface_count,
    ]);
    p.extend_from_slice(&spec.background_floor_ms.to_le_bytes());
    p.extend_from_slice(&spec.low_charge_permille.to_le_bytes());
    p.extend_from_slice(&[0, 0]);
    for s in &spec.states {
        p.extend_from_slice(&s.name_hash.to_le_bytes());
        p.extend_from_slice(&s.arms.0.to_le_bytes());
        p.extend_from_slice(&[s.traits, 0, 0, 0]);
        p.extend_from_slice(&s.bound_ms.to_le_bytes());
    }
    for t in &spec.transitions {
        p.extend_from_slice(&[t.from, t.on as u8, t.to, 0]);
    }
    p.extend_from_slice(&module_count.to_le_bytes());
    p.extend_from_slice(&[0, 0]);
    for m in &spec.modules {
        p.extend_from_slice(&[m.runs_in, m.group, m.reason as u8, m.flags]);
    }
    decode(&p)?;
    Ok(p)
}

/// Why a graph's policy is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// User-surface module `module` runs in background state `state`.
    SurfaceInBackground { module: u16, state: u8 },
    /// Module `module`, which runs in background state `state`, has an edge
    /// to or from user-surface module `surface`.
    WiredToSurface {
        module: u16,
        surface: u16,
        state: u8,
    },
    /// Module `to` runs in background state `state`, and `from`, which
    /// feeds it, does not.
    DependsOnWithheld { from: u16, to: u16, state: u8 },
    /// Group `group` has the `audio` reason and no audio sink.
    AudioWithoutSink { group: u8 },
    /// A `deadline` transition leaves state `state`, and no module it
    /// withholds has a window that could fire it.
    DeadlineNeverFires { state: u8 },
    /// A `low_charge` or `charged` transition leaves state `state`, and the
    /// graph has no fuel gauge or no low-charge threshold.
    ChargeWithoutGauge { state: u8 },
}

/// Hold a policy to the rules over the graph's edges (`(from, to)` by
/// module index) and the modules that have a static window (`timed`, by
/// module index):
///
/// - no user surface runs in a background state, and no module of one is
///   wired to a user surface, save an `audio` group's own sink;
/// - a module that runs in a background state reads from no module that
///   does not;
/// - an `audio` group holds an audio sink;
/// - a `deadline` transition leaves only a state that withholds a module
///   with a window.
///
/// # Errors
/// The first rule the policy breaks.
#[cfg(feature = "alloc")]
pub fn check(spec: &PolicySpec, edges: &[(u16, u16)], timed: &[bool]) -> Result<(), Refusal> {
    let runs = |m: usize, s: u8| {
        spec.modules
            .get(m)
            .is_some_and(|p| p.runs_in & (1 << s) != 0)
    };
    let surface = |m: usize| {
        spec.modules
            .get(m)
            .is_some_and(|p| p.flags & module_flags::SURFACE != 0)
    };
    for (si, st) in spec.states.iter().enumerate() {
        let s = si as u8;
        if !st.background() {
            continue;
        }
        for (mi, _) in spec.modules.iter().enumerate() {
            if surface(mi) && runs(mi, s) {
                return Err(Refusal::SurfaceInBackground {
                    module: mi as u16,
                    state: s,
                });
            }
        }
        for &(from, to) in edges {
            let (f, t) = (usize::from(from), usize::from(to));
            if runs(f, s) && surface(t) {
                return Err(Refusal::WiredToSurface {
                    module: from,
                    surface: to,
                    state: s,
                });
            }
            if runs(t, s) && surface(f) {
                return Err(Refusal::WiredToSurface {
                    module: to,
                    surface: from,
                    state: s,
                });
            }
            if runs(t, s) && !runs(f, s) {
                return Err(Refusal::DependsOnWithheld { from, to, state: s });
            }
        }
    }
    let mut audio_groups = 0u16;
    let mut sink_groups = 0u16;
    for m in &spec.modules {
        if usize::from(m.group) < MAX_POLICY_GROUPS {
            if m.reason == Reason::Audio {
                audio_groups |= 1 << m.group;
            }
            if m.flags & module_flags::AUDIO_SINK != 0 {
                sink_groups |= 1 << m.group;
            }
        }
    }
    let missing = audio_groups & !sink_groups;
    if missing != 0 {
        return Err(Refusal::AudioWithoutSink {
            group: missing.trailing_zeros() as u8,
        });
    }
    let gauged = spec.low_charge_permille != 0
        && spec
            .modules
            .iter()
            .any(|m| m.flags & module_flags::GAUGE != 0);
    for t in &spec.transitions {
        if matches!(t.on, Trigger::LowCharge | Trigger::Charged) && !gauged {
            return Err(Refusal::ChargeWithoutGauge { state: t.from });
        }
        if t.on != Trigger::Deadline {
            continue;
        }
        let fires = spec.modules.iter().enumerate().any(|(mi, p)| {
            p.runs_in & (1 << t.from) == 0
                && p.runs_in & (1 << t.to) != 0
                && timed.get(mi).copied().unwrap_or(false)
        });
        if !fires {
            return Err(Refusal::DeadlineNeverFires { state: t.from });
        }
    }
    Ok(())
}

/// Whether a policy can withhold module `m` some of the time: a state it
/// does not run in, or a background state where its group runs only part of
/// the time (`audio` while audible, `sync` in floored windows). A module
/// with continuous presence must never be withheld.
#[cfg(feature = "alloc")]
#[must_use]
pub fn withholds(spec: &PolicySpec, m: usize) -> bool {
    let all = (1u16 << spec.states.len()) - 1;
    let Some(p) = spec.modules.get(m) else {
        return spec.states.iter().any(OperatingState::background);
    };
    if u16::from(p.runs_in) != all {
        return true;
    }
    spec.states.iter().any(OperatingState::background)
        && matches!(p.reason, Reason::Audio | Reason::Sync)
}
