//! The bank's debounce: readings of its pins in, the states to send out.
//!
//! A pin's change counts once the pin has stayed at its new level for the
//! hold. An edge between two readings starts the hold again even when both
//! read the same, because the pin was not at that level throughout.
//!
//! The first state is ready one hold after the first reading, so a switch
//! held at the start is in it, and a line its pull has not raised yet is not.
//!
//! What the channel refuses waits here without growing: the state last sent
//! and the pins that have been at the other level since. Pins that went and
//! came back meanwhile are sent as a state of their own ahead of the newest,
//! so no press is lost; only how often each came, and in what order, is.

use fluxor_abi::contracts::input::switches::MAX_PINS;

/// The debounce of one bank. Times are microseconds of a clock that may
/// wrap; bit i of a word is pin i, set while it is pressed.
#[derive(Clone, Copy)]
pub struct Debounce {
    hold_us: u32,
    /// When the first reading was taken; `None` before it.
    began: Option<u32>,
    /// The hold after the first reading is over.
    ready: bool,
    /// The last reading, and since when each pin has been at its level.
    level: u32,
    since: [u32; MAX_PINS],
    /// The debounced state.
    state: u32,
    /// The state last sent, and the pins that have differed from it since.
    sent: u32,
    moved: u32,
    /// Whether a state has been sent.
    told: bool,
}

impl Debounce {
    pub const fn new(hold_us: u32) -> Debounce {
        Debounce {
            hold_us,
            began: None,
            ready: false,
            level: 0,
            since: [0; MAX_PINS],
            state: 0,
            sent: 0,
            moved: 0,
            told: false,
        }
    }

    /// Take a reading at `now_us`: the pins pressed, and the pins that had
    /// an edge since the reading before, as far as anything reports edges.
    /// How long until a pin has held its level, if one is waited for: the
    /// bank is to be read again by then, whether or not a pin moves.
    pub fn read(&mut self, pressed: u32, edges: u32, now_us: u32) -> Option<u32> {
        let hold = self.hold_us;
        let left = |since: u32| hold.saturating_sub(now_us.wrapping_sub(since));
        let changed = match self.began {
            Some(_) => (pressed ^ self.level) | edges,
            None => u32::MAX,
        };
        let began = *self.began.get_or_insert(now_us);
        self.level = pressed;

        let mut wait = u32::MAX;
        if !self.ready {
            match left(began) {
                0 => self.ready = true,
                us => wait = us,
            }
        }
        for (i, since) in self.since.iter_mut().enumerate() {
            let pin = 1u32 << i;
            if changed & pin != 0 {
                *since = now_us;
            }
            if (self.state ^ pressed) & pin != 0 {
                match left(*since) {
                    0 => self.state ^= pin,
                    us => wait = wait.min(us),
                }
            }
        }
        self.moved |= self.state ^ self.sent;
        (wait != u32::MAX).then_some(wait)
    }

    /// The next state to send, if one is owed.
    pub fn owed(&self) -> Option<u32> {
        let back = self.moved & !(self.state ^ self.sent);
        let next = if back != 0 {
            self.sent ^ back
        } else {
            self.state
        };
        (self.ready && (!self.told || next != self.sent)).then_some(next)
    }

    /// `state`, which [`Self::owed`] answered, was sent.
    pub fn given(&mut self, state: u32) {
        self.sent = state;
        self.moved = self.state ^ state;
        self.told = true;
    }
}
