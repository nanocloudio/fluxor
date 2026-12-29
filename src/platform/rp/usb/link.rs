//! The console's link to the bus: when the pull-up is up, and with it the
//! console's hold on the clocks the bus needs (`console.usb`).
//!
//! The hold lasts while the pull-up is raised and a host may be using the
//! bus. A bus the host suspends, or that no host enumerates within
//! [`Link::ENUMERATE_US`] of the pull-up, is let go: the pull-up drops (a
//! disconnect the host sees) and the hold ends, so the chip may stop the USB
//! clock. The pull-up is raised again [`Link::RETRY_US`] later, at the first
//! step after it (a stay that stopped the bus ends in such a step), and the
//! host enumerates the device afresh.
//!
//! **An idle bus is a suspend only once a host has enumerated the device.**
//! The controller reports a suspend for any bus idle for 3 ms, and a bus is
//! idle from the pull-up until the host has debounced the connection and
//! reset it, 100 ms or more later. A report from that window, or one still
//! latched when the reset that ended it is drained, says nothing about the
//! host.

use super::events::Event;

/// What a step does to the pull-up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pull {
    /// Raise it.
    Raise,
    /// Drop it.
    Drop,
    /// Leave it as it is.
    Keep,
}

/// The link's state.
pub struct Link {
    /// The pull-up is raised.
    attached: bool,
    /// The host has reset the bus since the pull-up went up: only then does
    /// an address belong to this attachment.
    reset: bool,
    /// The host has addressed or configured the device since that reset.
    enumerated: bool,
    /// The host suspended the bus it had enumerated.
    suspended: bool,
    /// When the pull-up last went up or down.
    since: u64,
    /// The last step: a raised pull-up nobody pumped (boot, a long step)
    /// is not a host that failed to enumerate, and its wait starts again.
    stepped: u64,
}

impl Default for Link {
    fn default() -> Self {
        Self::new()
    }
}

impl Link {
    /// How long a raised pull-up waits for a host to enumerate it.
    pub const ENUMERATE_US: u64 = 1_000_000;
    /// How long a dropped pull-up stays down.
    pub const RETRY_US: u32 = 5_000_000;
    /// A gap between steps past which the device was not answering.
    pub const UNPUMPED_US: u64 = 50_000;

    /// A link with its pull-up down.
    pub const fn new() -> Self {
        Self {
            attached: false,
            reset: false,
            enumerated: false,
            suspended: false,
            since: 0,
            stepped: 0,
        }
    }

    /// The pull-up is raised: the console holds the bus.
    pub fn is_attached(&self) -> bool {
        self.attached
    }

    /// The pull-up went up at `now`.
    pub fn raised(&mut self, now: u64) {
        *self = Self {
            attached: true,
            since: now,
            stepped: now,
            ..Self::new()
        };
    }

    /// The controller came back from its start with the pull-up down.
    pub fn dropped(&mut self) {
        self.attached = false;
        self.reset = false;
        self.enumerated = false;
        self.suspended = false;
    }

    /// The pull-up a step asked for at `now` was not raised: the next try is
    /// [`Self::RETRY_US`] later.
    pub fn put_off(&mut self, now: u64) {
        self.dropped();
        self.since = now;
    }

    /// Follow one of the controller's reports of the bus.
    pub fn saw(&mut self, e: &Event) {
        match e {
            Event::Suspended => self.suspended = self.enumerated,
            Event::Resumed => self.suspended = false,
            Event::BusReset => {
                self.reset = true;
                self.enumerated = false;
                self.suspended = false;
            }
            _ => {}
        }
    }

    /// The link at `now`, after the step's reports and the device stack that
    /// took them; `live` while the stack holds an address or a configuration.
    /// The caller does to the pull-up what this returns.
    pub fn step(&mut self, now: u64, live: bool) -> Pull {
        if self.attached && now.saturating_sub(self.stepped) > Self::UNPUMPED_US {
            self.since = now;
        }
        self.stepped = now;
        let since = now.saturating_sub(self.since);
        if self.attached {
            self.enumerated = self.reset && live;
            let want = !self.suspended && (self.enumerated || since < Self::ENUMERATE_US);
            if !want {
                self.dropped();
                self.since = now;
                return Pull::Drop;
            }
        } else if since >= u64::from(Self::RETRY_US) {
            self.raised(now);
            return Pull::Raise;
        }
        Pull::Keep
    }
}
