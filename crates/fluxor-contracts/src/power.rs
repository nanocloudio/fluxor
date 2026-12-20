//! Power ladders: the islands a target can stop, its sleep states shallowest
//! first, the clocks that keep counting through them, and the rule that picks
//! a state for a quiet core.
//!
//! A target states its ladder as data (`[power]` in its silicon or host
//! description, islands a board attaches in the board's); the kernel's build
//! script and the tools each read that section into these types, hold it to
//! [`validate`], and the kernel asks [`select`] for a state whenever a core
//! has nothing to run. Selection is a pure function of the ladder, the quiet
//! statement and the time, so every target selects by the same code, and
//! the same answer, whatever runs it.
//!
//! An **island** is anything a state can stop: a clock, an oscillator, a
//! power area, a memory bank, an attached device's supply. A target names at
//! most [`MAX_ISLANDS`] of them, and a set of islands is one bit each
//! ([`Islands`]). A `core` state stops the core that enters it and the shared
//! islands it lists; per-core islands are never named.

/// Islands one target names: one bit each of an [`Islands`] mask.
pub const MAX_ISLANDS: usize = 64;

/// Sleep states one ladder lists.
pub const MAX_SLEEP_STATES: usize = 16;

/// Clocks one ladder lists.
pub const MAX_CLOCKS: usize = 8;

/// A latency bound that bounds nothing: a quiet core with no event wakes may
/// take as long to resume as its deadline allows.
pub const UNBOUNDED_US: u32 = u32::MAX;

/// A set of islands, bit `i` for the target's island `i`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Islands(pub u64);

impl Islands {
    /// No island.
    pub const NONE: Self = Self(0);
    /// Every island the mask can name.
    pub const ALL: Self = Self(u64::MAX);

    /// The island at `index`; none for an index past [`MAX_ISLANDS`].
    pub const fn one(index: usize) -> Self {
        if index < MAX_ISLANDS {
            Self(1 << index)
        } else {
            Self::NONE
        }
    }

    /// The first `count` islands: every island a target naming `count`
    /// names.
    pub const fn first(count: usize) -> Self {
        if count >= MAX_ISLANDS {
            Self::ALL
        } else {
            Self((1u64 << count) - 1)
        }
    }

    /// Whether every island of `other` is in `self`.
    pub const fn contains(self, other: Self) -> bool {
        other.0 & !self.0 == 0
    }

    /// Whether `self` and `other` share an island.
    pub const fn intersects(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    /// The islands of either.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether the set is empty.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// What a state stops: one core alone, or the chip with every core quiet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// The core that enters it; the other cores run on.
    Core,
    /// Every core; entered only when every core is quiet.
    Chip,
}

/// How execution continues after a state ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resume {
    /// After the entry, as if it had returned at once.
    InPlace,
    /// At a kernel entry with memory intact; the kernel restores its context.
    Reentry,
    /// Only the retained banks survive; the node boots again.
    Reboot,
}

/// Where a state's or a clock's numbers come from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Provenance {
    /// The part's datasheet.
    Datasheet,
    /// A rig scenario, named in the target description.
    Measured,
    /// Neither yet.
    Estimate,
}

/// The wait-set source kinds a target accepts, one bit each.
pub mod wake_kind {
    /// A hardware interrupt line.
    pub const INTERRUPT: u8 = 1 << 0;
    /// A handle the host hands the node (a host lane, a host object).
    pub const HANDLE: u8 = 1 << 1;
    /// Every kind this contract names.
    pub const ALL: u8 = INTERRUPT | HANDLE;

    /// The bit of the kind named `name` in a target description.
    pub fn of(name: &str) -> Option<u8> {
        match name {
            "interrupt" => Some(INTERRUPT),
            "handle" => Some(HANDLE),
            _ => None,
        }
    }
}

/// A clock that keeps counting in some states, and the alarms it can raise.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Clock {
    /// The island it runs on.
    pub island: u8,
    /// The smallest step it counts, in microseconds.
    pub resolution_us: u32,
    /// Its worst-case drift, in parts per million.
    pub drift_ppm: u32,
    /// The granularity of an alarm on it: an alarm span is a whole number of
    /// steps.
    pub alarm_step_us: u32,
    /// The longest single alarm. A longer sleep is a chain of wakes.
    pub alarm_max_us: u32,
    /// Where these numbers come from.
    pub provenance: Provenance,
}

/// One state of a ladder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SleepState {
    /// One core alone, or every core.
    pub scope: Scope,
    /// The shared islands that stop in it.
    pub stops: Islands,
    /// The islands whose events can still end it.
    pub wakes_from: Islands,
    /// How execution continues after it.
    pub resume: Resume,
    /// For [`Resume::Reboot`], the memory banks that survive; empty for
    /// every other state.
    pub retains: Islands,
    /// The index of the clock that keeps counting, if one does.
    pub clock: Option<u8>,
    /// Time to enter, in microseconds.
    pub entry_us: u32,
    /// Time to be running again once a wake arrives, kernel work included.
    pub exit_us: u32,
    /// Whether a wake during entry aborts the entry at once.
    pub abortable_entry: bool,
    /// The least residency that saves energy over the shallower states.
    /// Zero for state 0, by definition.
    pub break_even_us: u32,
    /// Supply current while in it, where known.
    pub current_ua: Option<u32>,
    /// Where these numbers come from: the weakest source among them.
    pub provenance: Provenance,
}

/// A target's ladder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ladder<'a> {
    /// The islands the target names (silicon or host, then its board's).
    pub islands: u8,
    /// Its clocks, by index.
    pub clocks: &'a [Clock],
    /// Its states, shallowest first. State 0 is what the core does when it
    /// can do nothing deeper.
    pub states: &'a [SleepState],
    /// The [`wake_kind`] bits its wait set accepts.
    pub wake_kinds: u8,
    /// The most sources its wait set watches at once beside the kernel's
    /// own, where that is a fixed number.
    pub wait_set_max: Option<u32>,
}

/// A time window in microseconds of the kernel clock: not useful before
/// `earliest`, owed by `latest`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    pub earliest: u64,
    pub latest: u64,
}

/// What a quiet domain or core asks of the time until its next work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuietStatement {
    /// The window of its earliest due work, if any work has a time.
    pub deadline: Option<Window>,
    /// The islands of its armed event wakes.
    pub wakes: Islands,
    /// The longest it may take to be running again after an event wake;
    /// [`UNBOUNDED_US`] when it has no event wakes.
    pub latency_us: u32,
    /// The islands its drivers hold running.
    pub holds: Islands,
    /// The banks that must survive; [`Islands::ALL`] unless a reboot grant
    /// applies.
    pub retain: Islands,
}

impl QuietStatement {
    /// The statement of a core with nothing on it: no deadline, no wakes,
    /// no holds, no bank asked for. Merging it changes nothing; a domain's
    /// own statement asks [`Islands::ALL`] retained unless a reboot grant
    /// applies.
    pub const IDLE: Self = Self {
        deadline: None,
        wakes: Islands::NONE,
        latency_us: UNBOUNDED_US,
        holds: Islands::NONE,
        retain: Islands::NONE,
    };

    /// The statement of a core running both: the least deadline, the union
    /// of wakes, holds and retained banks, the least latency.
    pub const fn merge(self, other: Self) -> Self {
        Self {
            deadline: merge_windows(self.deadline, other.deadline),
            wakes: self.wakes.union(other.wakes),
            latency_us: if self.latency_us < other.latency_us {
                self.latency_us
            } else {
                other.latency_us
            },
            holds: self.holds.union(other.holds),
            retain: self.retain.union(other.retain),
        }
    }
}

/// The window that serves both: owed by the lesser `latest`, and not before
/// the later `earliest` that still falls inside it, so a wake in it is due
/// for as much work as it can be.
const fn merge_windows(a: Option<Window>, b: Option<Window>) -> Option<Window> {
    match (a, b) {
        (None, w) | (w, None) => w,
        (Some(a), Some(b)) => {
            let latest = if a.latest < b.latest {
                a.latest
            } else {
                b.latest
            };
            let ea = if a.earliest <= latest { a.earliest } else { 0 };
            let eb = if b.earliest <= latest { b.earliest } else { 0 };
            Some(Window {
                earliest: if ea > eb { ea } else { eb },
                latest,
            })
        }
    }
}

/// The state a quiet core enters, and how it is woken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Selection {
    /// The index of the state in the ladder.
    pub state: u8,
    /// The latest kernel time the state's clock wakes the core; none when
    /// only an event ends the state.
    pub wake_at: Option<u64>,
    /// How much before `wake_at` the wake may come: the platform merges
    /// wakeups within it.
    pub slack_us: u32,
    /// The wake is a link of a chain: the span was past the clock's longest
    /// alarm, and the core selects again when it comes.
    pub chained: bool,
}

/// The margin a wake on `clock` leaves for its drift and resolution over
/// `span_us`.
pub const fn margin_us(clock: &Clock, span_us: u64) -> u64 {
    let drift = span_us.saturating_mul(clock.drift_ppm as u64);
    let drift = drift.saturating_add(999_999) / 1_000_000;
    drift.saturating_add(clock.resolution_us as u64)
}

/// The state for a quiet core.
///
/// `reach` is the widest scope the caller may enter: [`Scope::Chip`] when the
/// core's statement is the whole chip's (one core, or the last core quiet),
/// [`Scope::Core`] otherwise. `quiet_since` is when this quiet began; with no
/// deadline the core steps down the ladder as the quiet lasts.
///
/// A state is a candidate when it stops nothing held, every armed wake's
/// island can end it, leaving it fits the latency bound, its scope is within
/// `reach`, and, for a reboot state, it retains every bank asked for.
///
/// - **With a deadline**, the deepest candidate that has a clock, can be
///   entered and left before the deadline less its clock's margin, and is
///   paid back by the time to the deadline; its wake is armed at
///   `latest − exit − margin`, rounded down to the alarm step and capped at
///   the longest alarm (a chained wake).
/// - **With no deadline**, the length of the quiet is unknown: the core waits
///   in the deepest zero-break-even candidate, and steps to each deeper
///   candidate once it has stayed for that candidate's break-even, so a core
///   between bursts of work never enters a state it cannot pay back and an
///   idle one reaches the bottom of the ladder.
///
/// State 0 is the answer when nothing deeper qualifies.
pub fn select(
    ladder: &Ladder<'_>,
    q: &QuietStatement,
    reach: Scope,
    now: u64,
    quiet_since: u64,
) -> Selection {
    match q.deadline {
        Some(w) => select_by_deadline(ladder, q, reach, now, w),
        None => select_staged(ladder, q, reach, now, quiet_since),
    }
}

/// Whether `s` is a candidate under `q` and `reach`, its deadline aside.
fn candidate(s: &SleepState, q: &QuietStatement, reach: Scope) -> bool {
    if s.stops.intersects(q.holds) {
        return false;
    }
    if !s.wakes_from.contains(q.wakes) {
        return false;
    }
    let leave = u64::from(s.exit_us)
        + if s.abortable_entry {
            0
        } else {
            u64::from(s.entry_us)
        };
    if leave > u64::from(q.latency_us) {
        return false;
    }
    if s.scope == Scope::Chip && reach == Scope::Core {
        return false;
    }
    if s.resume == Resume::Reboot && !s.retains.contains(q.retain) {
        return false;
    }
    true
}

fn clock_of<'a>(ladder: &Ladder<'a>, s: &SleepState) -> Option<&'a Clock> {
    ladder.clocks.get(usize::from(s.clock?))
}

/// A wake on `clock` no later than `target`: the span rounded down to the
/// alarm step, capped at the longest alarm. None when no whole step fits
/// before `target`.
fn arm_by(clock: &Clock, now: u64, target: u64) -> Option<(u64, bool)> {
    let span = target.checked_sub(now)?;
    let (span, chained) = cap(clock, span);
    let step = u64::from(clock.alarm_step_us.max(1));
    let span = span - span % step;
    (span > 0).then_some((now + span, chained))
}

/// A wake on `clock` no earlier than `target`: the span rounded up to the
/// alarm step, capped at the longest alarm.
fn arm_after(clock: &Clock, now: u64, target: u64) -> (u64, bool) {
    let step = u64::from(clock.alarm_step_us.max(1));
    let span = target.saturating_sub(now).max(1);
    let span = span.div_ceil(step).saturating_mul(step);
    let (span, chained) = cap(clock, span);
    (now.saturating_add(span.max(step)), chained)
}

/// `span` capped at the clock's longest alarm in whole steps, and whether
/// it was cut.
fn cap(clock: &Clock, span: u64) -> (u64, bool) {
    let step = u64::from(clock.alarm_step_us.max(1));
    let max = u64::from(clock.alarm_max_us);
    let max = (max - max % step).max(step);
    if span > max {
        (max, true)
    } else {
        (span, false)
    }
}

fn to_slack(us: u64) -> u32 {
    u32::try_from(us).unwrap_or(u32::MAX)
}

fn select_by_deadline(
    ladder: &Ladder<'_>,
    q: &QuietStatement,
    reach: Scope,
    now: u64,
    w: Window,
) -> Selection {
    if w.latest > now {
        for (i, s) in ladder.states.iter().enumerate().skip(1).rev() {
            if !candidate(s, q, reach) {
                continue;
            }
            let Some(clock) = clock_of(ladder, s) else {
                continue;
            };
            let span = w.latest - now;
            if span < u64::from(s.break_even_us) {
                continue;
            }
            let Some(target) = w
                .latest
                .checked_sub(u64::from(s.exit_us))
                .and_then(|t| t.checked_sub(margin_us(clock, span)))
            else {
                continue;
            };
            if now.saturating_add(u64::from(s.entry_us)) > target {
                continue;
            }
            let Some((wake_at, chained)) = arm_by(clock, now, target) else {
                continue;
            };
            let floor = w.earliest.saturating_sub(u64::from(s.exit_us)).max(now);
            return Selection {
                state: i as u8,
                wake_at: Some(wake_at),
                slack_us: to_slack(wake_at.saturating_sub(floor)),
                chained,
            };
        }
    }
    shallowest(ladder, now, w)
}

/// State 0 woken for `w` as nearly as its clock allows; at once when the
/// deadline has passed.
fn shallowest(ladder: &Ladder<'_>, now: u64, w: Window) -> Selection {
    let Some(s) = ladder.states.first() else {
        return Selection {
            state: 0,
            wake_at: Some(now),
            slack_us: 0,
            chained: false,
        };
    };
    let exit = u64::from(s.exit_us);
    let span = w.latest.saturating_sub(now);
    let margin = clock_of(ladder, s).map_or(0, |c| margin_us(c, span));
    let target = w
        .latest
        .saturating_sub(exit)
        .saturating_sub(margin)
        .max(now);
    let (wake_at, chained) = match clock_of(ladder, s) {
        Some(c) => {
            let (span, chained) = cap(c, target - now);
            (now + span, chained)
        }
        None => (target, false),
    };
    let floor = w.earliest.saturating_sub(exit).max(now);
    Selection {
        state: 0,
        wake_at: Some(wake_at),
        slack_us: to_slack(wake_at.saturating_sub(floor)),
        chained,
    }
}

fn select_staged(
    ladder: &Ladder<'_>,
    q: &QuietStatement,
    reach: Scope,
    now: u64,
    quiet_since: u64,
) -> Selection {
    let quiet_for = now.saturating_sub(quiet_since);
    let mut chosen = 0usize;
    // The quiet the chosen state is reached by, and the next deeper
    // candidate with the quiet that reaches it.
    let mut reached = 0u64;
    let mut next: Option<(usize, u64)> = None;
    for (i, s) in ladder.states.iter().enumerate().skip(1) {
        if !candidate(s, q, reach) {
            continue;
        }
        let at = reached.saturating_add(u64::from(s.break_even_us));
        if quiet_for >= at {
            chosen = i;
            reached = at;
        } else {
            next = Some((i, at));
            break;
        }
    }
    let mut sel = Selection {
        state: chosen as u8,
        wake_at: None,
        slack_us: 0,
        chained: false,
    };
    // A state with no clock is left only by an event: the core stays in it
    // for the rest of the quiet.
    let (Some((n, at)), Some(s)) = (next, ladder.states.get(chosen)) else {
        return sel;
    };
    let Some(clock) = clock_of(ladder, s) else {
        return sel;
    };
    let (wake_at, chained) = arm_after(clock, now, quiet_since.saturating_add(at));
    let step_down = ladder.states.get(n).map_or(0, |d| d.break_even_us);
    sel.wake_at = Some(wake_at);
    sel.slack_us = step_down >> 3;
    sel.chained = chained;
    sel
}

/// A ladder field a [`LadderError`] names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field {
    Islands,
    States,
    Clocks,
    WakeKinds,
    WaitSetMax,
    Island,
    Resolution,
    Drift,
    AlarmStep,
    AlarmMax,
    Stops,
    WakesFrom,
    Retains,
    Clock,
    BreakEven,
    Resume,
}

impl Field {
    /// The key a target description states the field under.
    pub const fn key(self) -> &'static str {
        match self {
            Field::Islands => "islands",
            Field::States => "states",
            Field::Clocks => "clocks",
            Field::WakeKinds => "wake_kinds",
            Field::WaitSetMax => "wait_set_max",
            Field::Island => "island",
            Field::Resolution => "resolution_us",
            Field::Drift => "drift_ppm",
            Field::AlarmStep => "alarm_step_us",
            Field::AlarmMax => "alarm_max_us",
            Field::Stops => "stops",
            Field::WakesFrom => "wakes_from",
            Field::Retains => "retains",
            Field::Clock => "clock",
            Field::BreakEven => "break_even_us",
            Field::Resume => "resume",
        }
    }
}

/// Where in a ladder a [`LadderError`] is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum At {
    /// The ladder as a whole.
    Ladder,
    /// The clock at this index.
    Clock(usize),
    /// The state at this index.
    State(usize),
}

/// Why a ladder is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// No islands, or more than [`MAX_ISLANDS`].
    IslandCount,
    /// No states, or more than [`MAX_SLEEP_STATES`].
    StateCount,
    /// More than [`MAX_CLOCKS`].
    ClockCount,
    /// No wait-set source kind, or a kind this contract does not name.
    WakeKinds,
    /// A wait set of no sources.
    WaitSetMax,
    /// Names an island the target does not.
    UnknownIsland,
    /// A clock that counts nothing or raises no alarm.
    Zero,
    /// A clock whose longest alarm is under its alarm step.
    AlarmMaxUnderStep,
    /// Drift past a million parts per million.
    Drift,
    /// Names a clock the ladder does not list.
    UnknownClock,
    /// The state stops the island its clock runs on.
    ClockStopped,
    /// The state's clock cannot end it: its island is not in `wakes_from`.
    ClockCannotWake,
    /// The state stops an island it is to be woken from.
    StopsAWake,
    /// The state retains an island it stops.
    RetainsAStopped,
    /// Retains banks without being a reboot state.
    RetainsWithoutReboot,
    /// Nothing can end the state: no wake island and no clock.
    NeverEnds,
    /// State 0 is not resumed in place.
    FirstNotInPlace,
    /// State 0 states a break-even.
    FirstBreakEven,
    /// A state shallower than the one before it: it stops less, wakes from
    /// more, or pays back sooner.
    OutOfOrder,
}

/// A refused ladder: where, which field, and why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LadderError {
    pub at: At,
    pub field: Field,
    pub why: Why,
}

impl core::fmt::Display for LadderError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let text = match self.why {
            Why::IslandCount => "must name 1 to 64 islands",
            Why::StateCount => "must list 1 to 16 states",
            Why::ClockCount => "must list at most 8 clocks",
            Why::WakeKinds => "must name at least one wait-set source kind, each interrupt|handle",
            Why::WaitSetMax => "must be at least 1",
            Why::UnknownIsland => "names an island the target does not",
            Why::Zero => "must be at least 1",
            Why::AlarmMaxUnderStep => "must be at least the clock's alarm_step_us",
            Why::Drift => "must be at most 1000000",
            Why::UnknownClock => "names a clock the ladder does not list",
            Why::ClockStopped => "runs on an island the state stops: it cannot keep counting",
            Why::ClockCannotWake => "runs on an island missing from the state's wakes_from: its alarm cannot end the state",
            Why::StopsAWake => "names an island the state stops: a stopped island raises no event",
            Why::RetainsAStopped => "names an island the state also stops",
            Why::RetainsWithoutReboot => "is stated only for a state with resume = \"reboot\"",
            Why::NeverEnds => "is empty and the state has no clock: nothing would end it",
            Why::FirstNotInPlace => "of state 0 must be in_place: it is what the core does when nothing deeper qualifies",
            Why::FirstBreakEven => "of state 0 is zero by definition and must not be stated",
            Why::OutOfOrder => {
                "makes the state shallower than the one before it: a deeper state stops at \
                 least as much, wakes from no more, and pays back no sooner"
            }
        };
        f.write_str(text)
    }
}

const fn err(at: At, field: Field, why: Why) -> LadderError {
    LadderError { at, field, why }
}

/// Check a ladder against the rules every target's obeys.
///
/// - 1 to [`MAX_ISLANDS`] islands, 1 to [`MAX_SLEEP_STATES`] states, at most
///   [`MAX_CLOCKS`] clocks, at least one known wait-set source kind, and a
///   wait set of at least one source where it is bounded;
/// - every island and clock a clock or state names exists;
/// - a clock counts in steps of at least a microsecond, its alarm step is
///   at least a microsecond and its longest alarm at least one step;
/// - a state's clock runs on an island the state does not stop and is woken
///   from; a state stops none of its wake islands, retains none it stops,
///   retains banks only when it reboots, and has a wake island or a clock;
/// - state 0 resumes in place with a break-even of zero;
/// - deeper states stop at least as much, wake from no more, and pay back no
///   sooner than the state before them.
pub fn validate(ladder: &Ladder<'_>) -> Result<(), LadderError> {
    use At::Ladder as L;
    let n = usize::from(ladder.islands);
    if n == 0 || n > MAX_ISLANDS {
        return Err(err(L, Field::Islands, Why::IslandCount));
    }
    if ladder.states.is_empty() || ladder.states.len() > MAX_SLEEP_STATES {
        return Err(err(L, Field::States, Why::StateCount));
    }
    if ladder.clocks.len() > MAX_CLOCKS {
        return Err(err(L, Field::Clocks, Why::ClockCount));
    }
    if ladder.wake_kinds == 0 || ladder.wake_kinds & !wake_kind::ALL != 0 {
        return Err(err(L, Field::WakeKinds, Why::WakeKinds));
    }
    if ladder.wait_set_max == Some(0) {
        return Err(err(L, Field::WaitSetMax, Why::WaitSetMax));
    }
    let known = Islands::first(n);
    for (i, c) in ladder.clocks.iter().enumerate() {
        let at = At::Clock(i);
        if usize::from(c.island) >= n {
            return Err(err(at, Field::Island, Why::UnknownIsland));
        }
        if c.resolution_us == 0 {
            return Err(err(at, Field::Resolution, Why::Zero));
        }
        if c.drift_ppm > 1_000_000 {
            return Err(err(at, Field::Drift, Why::Drift));
        }
        if c.alarm_step_us == 0 {
            return Err(err(at, Field::AlarmStep, Why::Zero));
        }
        if c.alarm_max_us < c.alarm_step_us {
            return Err(err(at, Field::AlarmMax, Why::AlarmMaxUnderStep));
        }
    }
    let mut prev: Option<&SleepState> = None;
    for (i, s) in ladder.states.iter().enumerate() {
        let at = At::State(i);
        for (field, set) in [
            (Field::Stops, s.stops),
            (Field::WakesFrom, s.wakes_from),
            (Field::Retains, s.retains),
        ] {
            if !known.contains(set) {
                return Err(err(at, field, Why::UnknownIsland));
            }
        }
        if s.stops.intersects(s.wakes_from) {
            return Err(err(at, Field::WakesFrom, Why::StopsAWake));
        }
        if s.retains.intersects(s.stops) {
            return Err(err(at, Field::Retains, Why::RetainsAStopped));
        }
        if s.resume != Resume::Reboot && !s.retains.is_empty() {
            return Err(err(at, Field::Retains, Why::RetainsWithoutReboot));
        }
        match s.clock {
            Some(c) => {
                let Some(clock) = ladder.clocks.get(usize::from(c)) else {
                    return Err(err(at, Field::Clock, Why::UnknownClock));
                };
                let island = Islands::one(usize::from(clock.island));
                if s.stops.intersects(island) {
                    return Err(err(at, Field::Clock, Why::ClockStopped));
                }
                if !s.wakes_from.contains(island) {
                    return Err(err(at, Field::Clock, Why::ClockCannotWake));
                }
            }
            None if s.wakes_from.is_empty() => {
                return Err(err(at, Field::WakesFrom, Why::NeverEnds));
            }
            None => {}
        }
        match prev {
            None => {
                if s.resume != Resume::InPlace {
                    return Err(err(at, Field::Resume, Why::FirstNotInPlace));
                }
                if s.break_even_us != 0 {
                    return Err(err(at, Field::BreakEven, Why::FirstBreakEven));
                }
            }
            Some(p) => {
                if !s.stops.contains(p.stops) {
                    return Err(err(at, Field::Stops, Why::OutOfOrder));
                }
                if !p.wakes_from.contains(s.wakes_from) {
                    return Err(err(at, Field::WakesFrom, Why::OutOfOrder));
                }
                if s.break_even_us < p.break_even_us {
                    return Err(err(at, Field::BreakEven, Why::OutOfOrder));
                }
            }
        }
        prev = Some(s);
    }
    Ok(())
}
