//! One control, several holders.
//!
//! - button: down while any holder has it down;
//! - axis and stick: the holder pushing farthest wins, the first of two that
//!   push alike;
//! - level: the latest change wins;
//! - point: the latest holder that touches wins;
//! - feedback: each motor at the strongest level asked for.
//!
//! A `delta` is held by nobody: [`Sum`] adds its motion up. A pulse is a
//! press and a release in one record, so it never enters a [`Holders`]: a
//! consumer latches it.

use fluxor_abi::contracts::input::control::{
    released, KIND_AXIS, KIND_BUTTON, KIND_FEEDBACK, KIND_LEVEL, KIND_POINT, KIND_STICK, VALUE_MAX,
};

/// How far (`x`, `y`) is from rest, squared: an axis alone, a stick as the
/// crow flies.
pub const fn reach2(x: i16, y: i16) -> u32 {
    let (x, y) = (x.unsigned_abs() as u32, y.unsigned_abs() as u32);
    x * x + y * y
}

/// The value one control has while several holders have it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Merge {
    kind: u8,
    any: bool,
    x: i16,
    y: i16,
    order: u32,
}

impl Merge {
    /// Nobody holds it yet.
    pub const fn new(kind: u8) -> Merge {
        let (x, y) = released(kind);
        Merge {
            kind,
            any: false,
            x,
            y,
            order: 0,
        }
    }

    /// Add a holder at (`x`, `y`), whose latest change was the `order`th of
    /// all changes. Says whether the value is now this holder's.
    pub fn add(&mut self, x: i16, y: i16, order: u32) -> bool {
        // Orders wrap: the later of two is the one less than half the range
        // ahead.
        let later = !self.any || order.wrapping_sub(self.order) as i32 > 0;
        let wins = match self.kind {
            KIND_BUTTON => x != 0 && self.x == 0,
            KIND_AXIS => reach2(x, 0) > reach2(self.x, 0),
            KIND_STICK => reach2(x, y) > reach2(self.x, self.y),
            KIND_LEVEL => later,
            KIND_POINT => x >= 0 && (self.x < 0 || later),
            KIND_FEEDBACK => {
                self.any = true;
                self.x = self.x.max(x);
                self.y = self.y.max(y);
                return true;
            }
            _ => false,
        };
        if wins {
            self.any = true;
            self.order = order;
            self.x = if self.kind == KIND_BUTTON {
                VALUE_MAX
            } else {
                x
            };
            self.y = if matches!(self.kind, KIND_STICK | KIND_POINT) {
                y
            } else {
                0
            };
        }
        wins
    }

    /// The control's value, the released one with no holder.
    pub const fn value(&self) -> (i16, i16) {
        (self.x, self.y)
    }

    /// Whether a holder gave the value.
    pub const fn held(&self) -> bool {
        self.any
    }
}

/// Relative motion, added up without a limit and taken in records an `i16`
/// holds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct Sum {
    pub x: i32,
    pub y: i32,
}

/// The most of `v` one record carries.
const fn part(v: i32) -> i16 {
    if v > i16::MAX as i32 {
        i16::MAX
    } else if v < i16::MIN as i32 {
        i16::MIN
    } else {
        v as i16
    }
}

impl Sum {
    pub fn add(&mut self, x: i32, y: i32) {
        self.x = self.x.saturating_add(x);
        self.y = self.y.saturating_add(y);
    }

    /// What the next record carries, or `None` when nothing is left. Call
    /// [`Sum::sent`] with it once it is written.
    pub fn next(&self) -> Option<(i16, i16)> {
        if self.x == 0 && self.y == 0 {
            return None;
        }
        Some((part(self.x), part(self.y)))
    }

    pub fn sent(&mut self, (x, y): (i16, i16)) {
        self.x -= i32::from(x);
        self.y -= i32::from(y);
    }
}

/// One holder of one control.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct Holder {
    pub control: u32,
    /// Place of the holder's latest change among all changes.
    pub order: u32,
    pub x: i16,
    pub y: i16,
    /// The holder inside its producer, as the record gives it.
    pub contact: u16,
    /// The input it came in on: the caller's number for the producer. 0 is
    /// a free row.
    pub input: u8,
    pub seat: u8,
}

/// What a record did to a [`Holders`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Applied {
    /// A holder's value changed, came or went.
    Changed,
    /// It says what the table already held.
    Same,
    /// Every row is taken, and the record named a new holder.
    Full,
}

/// Who holds which control, over rows the caller keeps: `MSG_STATE` and
/// `MSG_RELEASE_ALL` records of any number of producers, each named by a
/// nonzero `input`.
///
/// A holder at rest has no row, so a table needs as many as can be held at
/// once. A `level` never lets go: it has one row for its control and seat,
/// whoever set it last.
pub struct Holders<'a> {
    rows: &'a mut [Holder],
}

impl<'a> Holders<'a> {
    /// The table over `rows`, all zero before its first use.
    pub fn new(rows: &'a mut [Holder]) -> Holders<'a> {
        Holders { rows }
    }

    /// `holder` now has its control, of `kind`, at its (`x`, `y`).
    pub fn set(&mut self, kind: u8, holder: Holder) -> Applied {
        let level = kind == KIND_LEVEL;
        let same = |r: &Holder| {
            r.input != 0
                && r.control == holder.control
                && r.seat == holder.seat
                && (level || r.input == holder.input && r.contact == holder.contact)
        };
        let rests = !level && (holder.x, holder.y) == released(kind);
        if let Some(row) = self.rows.iter_mut().find(|r| same(r)) {
            if (row.x, row.y, row.input, row.contact)
                == (holder.x, holder.y, holder.input, holder.contact)
            {
                return Applied::Same;
            }
            *row = if rests { Holder::default() } else { holder };
            return Applied::Changed;
        }
        if rests {
            return Applied::Same;
        }
        match self.rows.iter_mut().find(|r| r.input == 0) {
            Some(row) => {
                *row = holder;
                Applied::Changed
            }
            None => Applied::Full,
        }
    }

    /// Release what `contact` (`None` for every contact) of `input` holds,
    /// calling `gone` with each holder that had something. A level stays
    /// where it is: `level` says which controls are one.
    pub fn release(
        &mut self,
        input: u8,
        contact: Option<u16>,
        mut level: impl FnMut(u32) -> bool,
        mut gone: impl FnMut(&Holder),
    ) {
        for row in self.rows.iter_mut() {
            if row.input == input && contact.is_none_or(|c| c == row.contact) && !level(row.control)
            {
                gone(row);
                *row = Holder::default();
            }
        }
    }

    /// Every holder.
    pub fn iter(&self) -> impl Iterator<Item = &Holder> {
        self.rows.iter().filter(|r| r.input != 0)
    }

    /// Add every holder of `control` on `seat` to `merge`.
    pub fn merge(&self, control: u32, seat: u8, merge: &mut Merge) {
        for r in self
            .iter()
            .filter(|r| r.control == control && r.seat == seat)
        {
            merge.add(r.x, r.y, r.order);
        }
    }
}
