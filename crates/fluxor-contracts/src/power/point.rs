//! Operating points: the clocks a chip can run at, and the one its load
//! asks for.
//!
//! Running fast and sleeping deep is the default and usually the cheapest. A
//! target lists its points fastest first ([`Point`]); the first is the clock
//! it boots at, and a target with one point never switches. A driver whose
//! peripheral's timing follows the clock holds the point it needs
//! ([`ClockNeed`]: fixed, or a minimum), the way island needs hold sleep
//! states.
//!
//! [`choose`] is the selection, the same everywhere: the slowest point every
//! clock need allows at which each domain's duty, scaled to that clock,
//! stays under the headroom and whose energy at that duty beats racing to
//! idle at the current point. A missed window or a burst carried across
//! passes steps up to the first point at once, and a duty over the headroom
//! or a holder's minimum above the clock steps up to the slowest point that
//! meets it at once; the caller asks for a step
//! down once per full window, so a point is left for a slower one only after
//! a window spent under headroom. A point without current facts is never
//! chosen over the current one: a missing fact is conservative.

use super::{Islands, Provenance};

/// The most operating points a target lists.
pub const MAX_POINTS: usize = 8;

/// The headroom a domain's scaled duty stays under unless a graph says
/// otherwise: one half, in permille.
pub const DEFAULT_HEADROOM_PERMILLE: u16 = 500;

/// One clock the chip can run at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Point {
    /// The core clock, in Hz.
    pub clock_hz: u32,
    /// The core supply at this point, in mV, where the silicon has one.
    pub supply_mv: Option<u16>,
    /// How long a switch to this point takes, in µs.
    pub switch_us: u32,
    /// The islands whose blocks see the switch (their timing follows the
    /// clock).
    pub disturbs: Islands,
    /// The chip's current while running at this point, in µA, if known.
    pub run_ua: Option<u32>,
    pub provenance: Provenance,
}

/// Why a target's points are refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PointError {
    /// More than [`MAX_POINTS`].
    TooMany,
    /// A point with a clock of 0.
    NoClock { index: usize },
    /// A point no slower than the one before it: points are listed
    /// fastest first, each slower than the last.
    NotDescending { index: usize },
}

/// Check a target's points: at most [`MAX_POINTS`], each with a clock,
/// fastest first and strictly descending. No points is a target that runs
/// at its one clock.
pub fn validate(points: &[Point]) -> Result<(), PointError> {
    if points.len() > MAX_POINTS {
        return Err(PointError::TooMany);
    }
    let mut last: Option<u32> = None;
    for (index, p) in points.iter().enumerate() {
        if p.clock_hz == 0 {
            return Err(PointError::NoClock { index });
        }
        if last.is_some_and(|l| p.clock_hz >= l) {
            return Err(PointError::NotDescending { index });
        }
        last = Some(p.clock_hz);
    }
    Ok(())
}

/// What the chip's clock holders need, folded: a fixed holder keeps the
/// current point; otherwise the slowest point allowed is the least clock at
/// or above every holder's minimum.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClockNeed {
    /// Some holder's peripheral cannot follow a switch.
    pub fixed: bool,
    /// The highest minimum any holder states, in Hz (0: none).
    pub min_hz: u32,
}

impl ClockNeed {
    /// Nothing held.
    pub const NONE: Self = Self {
        fixed: false,
        min_hz: 0,
    };
    /// A holder that cannot follow a switch.
    pub const FIXED: Self = Self {
        fixed: true,
        min_hz: 0,
    };

    /// A holder that needs at least `hz`.
    #[must_use]
    pub const fn at_least(hz: u32) -> Self {
        Self {
            fixed: false,
            min_hz: hz,
        }
    }

    /// Both needs at once.
    #[must_use]
    pub const fn merge(self, other: Self) -> Self {
        Self {
            fixed: self.fixed || other.fixed,
            min_hz: if self.min_hz > other.min_hz {
                self.min_hz
            } else {
                other.min_hz
            },
        }
    }
}

/// One domain's measured work over the last window, at the current point.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Duty {
    /// Time spent stepping, in µs.
    pub busy_us: u64,
    /// The window it was measured over, in µs.
    pub window_us: u64,
}

/// What the chip's load asks of its clock, at the end of a window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Demand<'a> {
    /// The clock holders, folded.
    pub need: ClockNeed,
    /// Each domain on the chip, measured at the current point.
    pub duties: &'a [Duty],
    /// A window's `latest` was missed during the window.
    pub missed: bool,
    /// A burst carried across passes during the window.
    pub carried_burst: bool,
    /// The chip's current while quiet, in µA: the state its quiet reaches.
    /// None: unknown, and no slower point is chosen.
    pub idle_ua: Option<u32>,
    /// The duty, scaled, each domain stays under, in permille.
    pub headroom_permille: u16,
}

/// The point the chip runs at after a window at point `current` under
/// `demand` (indices into `points`, fastest first). `points` passed
/// [`validate`]; with fewer than two points the answer is 0.
#[must_use]
pub fn choose(points: &[Point], current: usize, demand: &Demand<'_>) -> usize {
    if points.len() < 2 || current >= points.len() {
        return 0;
    }
    if demand.missed || demand.carried_burst {
        return 0;
    }
    if demand.need.fixed {
        return current;
    }
    let cur = points[current];
    // A minimum above the current clock: up to the slowest point that meets
    // it, at once.
    if cur.clock_hz < demand.need.min_hz {
        let mut up = 0;
        for (i, p) in points.iter().enumerate() {
            if p.clock_hz >= demand.need.min_hz {
                up = i;
            }
        }
        return up;
    }
    // Over the headroom here: up to the slowest point that brings it under,
    // at once (the first point when none does).
    if permille_at(demand.duties, cur, cur) > u64::from(demand.headroom_permille) {
        let mut up = 0;
        for (i, &p) in points.iter().enumerate().take(current) {
            if permille_at(demand.duties, cur, p) <= u64::from(demand.headroom_permille) {
                up = i;
            }
        }
        return up;
    }
    let mut best = current;
    let mut best_energy = energy(cur, permille_at(demand.duties, cur, cur), demand.idle_ua);
    for (i, &p) in points.iter().enumerate() {
        if p.clock_hz < demand.need.min_hz {
            continue;
        }
        let duty = permille_at(demand.duties, cur, p);
        if duty > u64::from(demand.headroom_permille) {
            continue;
        }
        let e = energy(p, duty, demand.idle_ua);
        let better = match (e, best_energy) {
            (Some(e), Some(b)) => e < b,
            _ => false,
        };
        if better {
            best = i;
            best_energy = e;
        }
    }
    best
}

/// The highest duty any domain would have at point `at`, in permille, from
/// its duty measured at point `measured`: the busy time scales with the
/// ratio of the clocks. A point with no clock (which [`validate`] refuses)
/// reads as every domain fully busy, so it is never chosen.
fn permille_at(duties: &[Duty], measured: Point, at: Point) -> u64 {
    duties
        .iter()
        .map(|d| {
            if d.window_us == 0 {
                return 0;
            }
            let busy = u128::from(d.busy_us) * u128::from(measured.clock_hz) * 1000;
            let span = u128::from(at.clock_hz) * u128::from(d.window_us);
            busy.checked_div(span)
                .map_or(u64::MAX, |scaled| u64::try_from(scaled).unwrap_or(u64::MAX))
        })
        .max()
        .unwrap_or(0)
}

/// The mean current over a window at point `p` with `duty_permille` of it
/// running and the rest quiet, in µA × 1000; None without both currents.
fn energy(p: Point, duty_permille: u64, idle_ua: Option<u32>) -> Option<u64> {
    let run = u64::from(p.run_ua?);
    let idle = u64::from(idle_ua?);
    let duty = duty_permille.min(1000);
    Some(duty * run + (1000 - duty) * idle)
}
