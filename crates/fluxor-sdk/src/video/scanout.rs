//! The sink side of a `video_scanout` hand-off: one configuration, its
//! generation, and the one outcome each frame is owed.
//!
//! Every `display.scanout` sink applies the same rules, so they live here
//! rather than in each sink. A configuration is an extent, the transfer modes
//! the sink can take, and a generation that starts at 0 and advances on every
//! resize and every change of endpoint (lost, replaced, reconfigured). A
//! frame is presentable only when it targets the current generation and
//! extent and offers a mode the sink takes; otherwise it is answered stale
//! or refused, carrying the current generation and extent, which is how its
//! producer learns what to target.
//!
//! A sink whose endpoint takes any extent may follow its frames instead
//! ([`Sink::following`]): each frame that fits is presented at the extent it
//! has, and a change of extent ends no configuration, so none is lost to it.
//!
//! A frame may carry the time it is meant for. A sink that keeps such frames
//! until their refresh asks a [`Pacer`] which of them each refresh shows.

use fluxor_abi::contracts::video_scanout::{
    Frame, Outcome, COMPLETION_NONE, DISPOSITION_DROPPED, DISPOSITION_PRESENTED,
    DISPOSITION_REFUSED, DISPOSITION_STALE, TRANSFER_UNPROVEN,
};

/// A sink's configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sink {
    /// The extent, or the largest of a sink that follows its frames.
    pub width: u32,
    pub height: u32,
    /// Each frame's own extent is the sink's, where it fits.
    pub follows: bool,
    pub generation: u32,
    /// `TRANSFER_*` modes this sink can take.
    pub transfer: u32,
    /// The endpoint's own counter of ended configurations, as last seen.
    pub endpoint_epoch: u32,
}

impl Sink {
    #[must_use]
    pub const fn new(width: u32, height: u32, transfer: u32, endpoint_epoch: u32) -> Self {
        Self {
            width,
            height,
            follows: false,
            generation: 0,
            transfer,
            endpoint_epoch,
        }
    }

    /// A sink that takes the extent of each frame, up to `width` × `height`.
    #[must_use]
    pub const fn following(width: u32, height: u32, transfer: u32, endpoint_epoch: u32) -> Self {
        Self {
            follows: true,
            ..Self::new(width, height, transfer, endpoint_epoch)
        }
    }

    /// The extent `frame` is presented at: the sink's, or the frame's own
    /// where the sink follows and it fits.
    #[must_use]
    pub const fn extent(&self, frame: &Frame) -> (u32, u32) {
        let fits = frame.width <= self.width && frame.height <= self.height;
        if self.follows && fits && frame.width != 0 && frame.height != 0 {
            (frame.width, frame.height)
        } else {
            (self.width, self.height)
        }
    }

    /// Note the endpoint's counter. A change means the configuration frames
    /// were targeting has ended, so the generation advances.
    pub fn observe_endpoint(&mut self, epoch: u32) {
        if epoch != self.endpoint_epoch {
            self.endpoint_epoch = epoch;
            self.generation = self.generation.wrapping_add(1);
        }
    }

    /// Take a new extent. Any change advances the generation.
    pub fn resize(&mut self, width: u32, height: u32) {
        if (width, height) != (self.width, self.height) {
            self.width = width;
            self.height = height;
            self.generation = self.generation.wrapping_add(1);
        }
    }

    /// `Ok` with the one mode to present `frame` by, or the outcome that
    /// answers it without presenting: stale for another generation or
    /// extent, refused for no transfer mode in common. The lowest common
    /// bit is chosen, so `TRANSFER_ZERO_COPY` wins over a copy.
    pub fn admit(&self, frame: &Frame) -> Result<u32, Outcome> {
        let current = frame.sink_generation == self.generation
            && (frame.width, frame.height) == self.extent(frame);
        if !current {
            return Err(self.answer(frame, DISPOSITION_STALE));
        }
        let common = frame.transfer & self.transfer;
        if common == 0 {
            return Err(self.answer(frame, DISPOSITION_REFUSED));
        }
        Ok(common & common.wrapping_neg())
    }

    /// An outcome that presents nothing: stale, dropped or refused.
    #[must_use]
    pub fn answer(&self, frame: &Frame, disposition: u16) -> Outcome {
        let (width, height) = self.extent(frame);
        Outcome {
            disposition,
            completion: COMPLETION_NONE,
            lease: frame.lease,
            sequence: frame.sequence,
            sink_generation: self.generation,
            width,
            height,
            transfer: TRANSFER_UNPROVEN,
            bytes: 0,
        }
    }

    /// The outcome of a presented frame: the one mode used, how far
    /// presentation got, and the bytes the transfer moved.
    #[must_use]
    pub fn presented(&self, frame: &Frame, mode: u32, completion: u8, bytes: u64) -> Outcome {
        Outcome {
            disposition: DISPOSITION_PRESENTED,
            completion,
            transfer: mode,
            bytes,
            ..self.answer(frame, DISPOSITION_PRESENTED)
        }
    }

    /// The outcome of a frame the endpoint could not present.
    #[must_use]
    pub fn dropped(&self, frame: &Frame) -> Outcome {
        self.answer(frame, DISPOSITION_DROPPED)
    }
}

/// How many of the last times between refreshes a [`Pacer`] holds: an odd
/// number, so that one is in the middle.
const GAPS: usize = 15;

/// The time between two refreshes until it is known: that of 60 Hz.
const REFRESH_US: u32 = 16_667;

/// Which refresh of a display each frame with a time is shown in. Times are
/// in microseconds, those of the frames on the clock of the refreshes.
///
/// Neither the times of frames nor those a display gives its refreshes are
/// exact, and the two clocks drift, so frames taken as soon as they are due
/// would come out a refresh early or late whenever their times fall near one.
/// Each goes instead at the refresh nearest its moment, which is a wait after
/// its time: how long the ones before it waited, followed slowly. Evenly timed
/// frames then stand equally long, but for the one where the drift has used up
/// a refresh.
///
/// The browser's display sink is the same rule (`makePresenter` in
/// `src/platform/wasm/host/host_shims.js`), and one list of times holds the
/// two to the same answers.
#[derive(Clone, Debug)]
pub struct Pacer {
    /// The last times between refreshes while a frame waited, oldest first.
    gaps: [u32; GAPS],
    /// How long after its time a frame is shown, once one has been.
    wait: Option<i64>,
    /// The last refresh, if a frame waited on after it.
    last: Option<u64>,
}

impl Pacer {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            gaps: [REFRESH_US; GAPS],
            wait: None,
            last: None,
        }
    }

    /// A refresh at `now`, whether or not a frame waits for one. `times` are
    /// those of the frames that wait, in the order they came; a frame without
    /// a time is not among them. Answers the one to show. Those before it are
    /// dropped, and those after it wait on.
    pub fn refresh(&mut self, now: u64, times: &[u64]) -> Option<usize> {
        if let Some(last) = self.last {
            // In at the end, and each of the others a place down.
            let mut gap = u32::try_from(now.saturating_sub(last)).unwrap_or(u32::MAX);
            for held in self.gaps.iter_mut().rev() {
                core::mem::swap(held, &mut gap);
            }
        }
        let period = self.period();
        let mut nearest: Option<(usize, i64)> = None;
        for (i, &time) in times.iter().enumerate() {
            let off = self.off(now, time, period);
            if off >= -(period / 2)
                && nearest.is_none_or(|(_, best)| off.unsigned_abs() < best.unsigned_abs())
            {
                nearest = Some((i, off));
            }
        }
        if let Some((_, off)) = nearest {
            let wait = match self.wait {
                // Refreshes told on a clock too coarse for them are 0 apart.
                None => off
                    .saturating_add(period / 2)
                    .checked_rem(period)
                    .unwrap_or(0),
                Some(wait) if off < period / 2 => wait + off / 8,
                // One that came late says nothing about the refreshes.
                Some(wait) => wait,
            };
            // It leaves its refresh for the next only when well past the end.
            self.wait = Some(if wait < -(period / 8) {
                wait + period
            } else if wait > period + period / 8 {
                wait - period
            } else {
                wait
            });
        }
        let gone = nearest.map_or(0, |(i, _)| i.saturating_add(1));
        self.last = (times.len() > gone).then_some(now);
        nearest.map(|(i, _)| i)
    }

    /// No refresh is told of for a while, though a frame may wait: the time
    /// until the next one is not the time between two.
    pub fn pause(&mut self) {
        self.last = None;
    }

    /// When a frame meant for `time` is to be seen. With no refresh to be had
    /// it overtakes those before it from then on ([`Self::overtaken`]).
    #[must_use]
    pub fn moment(&self, time: u64) -> u64 {
        time.saturating_add_signed(self.wait.unwrap_or(self.period() / 2))
    }

    /// Whether `now` is so soon after the last refresh, less than half of the
    /// time between two, that it is not one of its own. A window that has room
    /// for several pictures takes the first few at once after a rest.
    #[must_use]
    pub fn soon(&self, now: u64) -> bool {
        self.last
            .is_some_and(|last| signed(now.saturating_sub(last)) < self.period() / 2)
    }

    /// With no refresh to be had, how many of the oldest frames a later one
    /// has overtaken: those before the last whose moment has passed at `now`.
    /// They are dropped. Of frames whose times increase, a refresh would drop
    /// the same ones.
    #[must_use]
    pub fn overtaken(&self, now: u64, times: &[u64]) -> usize {
        let period = self.period();
        times
            .iter()
            .rposition(|&time| self.off(now, time, period) >= 0)
            .unwrap_or(0)
    }

    /// The time between refreshes: the middle one of those held, which a
    /// missed refresh or a stretch without any does not move.
    fn period(&self) -> i64 {
        self.gaps
            .iter()
            .copied()
            .find(|&gap| {
                let less = self.gaps.iter().filter(|&&other| other < gap).count();
                let more = self.gaps.iter().filter(|&&other| other > gap).count();
                less <= GAPS / 2 && more <= GAPS / 2
            })
            .map_or(0, i64::from)
    }

    /// How long past its moment a frame meant for `time` is at `now`; less
    /// than 0 before it. Until a wait is known it is half of `period`, so that
    /// the first frame goes at the first refresh after its time.
    fn off(&self, now: u64, time: u64, period: i64) -> i64 {
        signed(now)
            .saturating_sub(signed(time))
            .saturating_sub(self.wait.unwrap_or(period / 2))
    }
}

impl Default for Pacer {
    fn default() -> Self {
        Self::new()
    }
}

/// `time` as a number that can be less than 0. No clock reaches the times that
/// do not fit.
fn signed(time: u64) -> i64 {
    i64::try_from(time).unwrap_or(i64::MAX)
}
