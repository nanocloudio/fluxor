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

use fluxor_abi::contracts::video_scanout::{
    Frame, Outcome, COMPLETION_NONE, DISPOSITION_DROPPED, DISPOSITION_PRESENTED,
    DISPOSITION_REFUSED, DISPOSITION_STALE, TRANSFER_UNPROVEN,
};

/// A sink's configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sink {
    pub width: u32,
    pub height: u32,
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
            generation: 0,
            transfer,
            endpoint_epoch,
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
            && frame.width == self.width
            && frame.height == self.height;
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
        Outcome {
            disposition,
            completion: COMPLETION_NONE,
            lease: frame.lease,
            sequence: frame.sequence,
            sink_generation: self.generation,
            width: self.width,
            height: self.height,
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
