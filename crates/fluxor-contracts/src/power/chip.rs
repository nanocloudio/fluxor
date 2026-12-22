//! Several cores, one chip: what the chip asks of its quiet when every core
//! is quiet, and the state that quiet reaches.
//!
//! A `chip` state stops every core, so it serves every core's statement at
//! once: the statements merged ([`QuietStatement::merge`]: the least
//! deadline, the owned deadlines of each, the union of wakes, holds and
//! banks, the least latency), and the quiet begun when the last core's quiet
//! began. The kernel's last quiet core selects by [`select_chip`]; the power
//! report and the battery gate reach the same answer by [`reached`], so a
//! graph's report says what its cores select.

use super::{select, Ladder, QuietStatement, Scope, Selection};

/// One quiet core: its statement, and when its quiet began.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Quiet {
    pub statement: QuietStatement,
    pub since: u64,
}

impl Quiet {
    /// Nothing asked, quiet since the start of time: folding it changes
    /// nothing.
    pub const IDLE: Self = Self {
        statement: QuietStatement::IDLE,
        since: 0,
    };
}

/// The chip's quiet: every core's statement merged, quiet since the latest
/// of their quiets began (the chip is quiet only once its last core is).
pub fn fold<I: IntoIterator<Item = Quiet>>(cores: I) -> Quiet {
    cores.into_iter().fold(Quiet::IDLE, |chip, q| Quiet {
        statement: chip.statement.merge(q.statement),
        since: chip.since.max(q.since),
    })
}

/// The state the last quiet core selects for the chip: the fold of every
/// core's quiet, over the whole ladder, `chip` states within reach.
pub fn select_chip<I: IntoIterator<Item = Quiet>>(
    ladder: &Ladder<'_>,
    cores: I,
    now: u64,
) -> Selection {
    let chip = fold(cores);
    select(ladder, &chip.statement, Scope::Chip, now, chip.since)
}

/// The deepest state core `own` of `cores` (every core's quiet, `own`'s
/// included) reaches while every core is quiet: with one core, the chip's
/// selection; with several, the chip's where it is a `chip` state deeper
/// than the core's own `core` state, else the core's own.
pub fn reached(ladder: &Ladder<'_>, own: &Quiet, cores: &[Quiet], now: u64) -> Selection {
    let chip = select_chip(ladder, cores.iter().copied(), now);
    if cores.len() <= 1 {
        return chip;
    }
    let mine = select(ladder, &own.statement, Scope::Core, now, own.since);
    let is_chip = ladder
        .states
        .get(usize::from(chip.state))
        .is_some_and(|s| s.scope == Scope::Chip);
    if is_chip && chip.state > mine.state {
        chip
    } else {
        mine
    }
}
