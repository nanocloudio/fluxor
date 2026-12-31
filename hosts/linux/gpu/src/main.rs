//! `fluxor-provider-gpu`: serve a graph's GPU on the lane the runtime
//! started it with.
//!
//! The device thread opens its adapter in the background: adapter creation
//! alone can take hundreds of milliseconds, and the lane says `HELLO` at
//! once. A request that arrives first is held until the adapter answers,
//! and refused with the reason when there is none.
//!
//! With a display wired to `scanout`, the two processes share pictures in
//! GPU memory over their link, a frame that is exported goes into one of
//! them, and requests are held until it is known whether that works. Without
//! one, no link is taken up.
//!
//! A device that is lost, or hangs, ends the process with the reason. The
//! runtime starts it again, and that start tells the client that it holds
//! nothing and is linked to the display afresh.

use std::os::fd::OwnedFd;
use std::process::ExitCode;
use std::time::Duration;

use fluxor_host_lane::control::{metrics, wants};
use fluxor_host_lane::link::Link;
use fluxor_host_lane::provider::{self, Call, Handler, Identity, Outbox, Poll, Provider, Wake};
use fluxor_host_lane::ring::Push;
use fluxor_provider_gpu::{ch, outcome_piece, Args, GpuProvider, COMMAND_MOST};

struct Gpu {
    device: GpuProvider,
    /// The place of the display's link among this provider's.
    display: Option<u8>,
    /// Outcome bytes the lane has not taken yet: a run that does not fit is
    /// kept and offered again, since dropping it would be indistinguishable
    /// to a consumer from work that never ran. The device adds to it only up
    /// to a bound ([`GpuProvider::step`]), so a consumer that does not read
    /// holds up its own stream and does not make this process grow.
    owed: Vec<u8>,
}

impl Gpu {
    /// Commit what is owed while its ring takes it, each lane record ending
    /// at the end of an outcome. `false` when the lane takes nothing more.
    fn hand_on(&mut self, out: &mut Outbox<'_>) -> bool {
        let mut sent = 0;
        while sent < self.owed.len() {
            let end = sent + outcome_piece(&self.owed[sent..]);
            match out.send(ch::OUTCOMES, &self.owed[sent..end]) {
                Ok(()) => sent = end,
                Err(Push::Full) => break,
                Err(_) => {
                    self.owed.clear();
                    return false;
                }
            }
        }
        self.owed.drain(..sent);
        true
    }

    /// Send the display what is to be said of the pictures. What the link
    /// does not take now is offered again on the next beat, and forgotten
    /// with the link when the display has gone.
    fn tell_display(&mut self, out: &Outbox<'_>) {
        let Some(at) = self.display else {
            return;
        };
        while let Some((msg, handle)) = self.device.message() {
            if out.peer_send(at, msg, handle).is_err() {
                return;
            }
            self.device.message_sent();
        }
    }

    /// Send the display the records of frames. One goes only once the link
    /// has taken what was said: the display looks there for the frame's
    /// picture. What the ring does not take now is kept.
    fn send_frames(&mut self, out: &mut Outbox<'_>) {
        while self.device.message().is_none() {
            let Some(record) = self.device.frame() else {
                return;
            };
            match out.send(ch::SCANOUT, record) {
                Err(Push::Full) => return,
                // Taken, or refused by a ring that takes nothing more, which
                // ends the lane.
                Ok(()) | Err(_) => self.device.frame_sent(),
            }
        }
    }
}

impl Handler for Gpu {
    fn call(&mut self, _call: &Call<'_>, _out: &mut [u8]) -> (i32, usize) {
        (fluxor_abi::answer::UNKNOWN_OP, 0)
    }

    fn metrics(&mut self, out: &mut Vec<metrics::Reading>) {
        out.extend(
            self.device
                .metrics()
                .into_iter()
                .zip(0u16..)
                .map(|((kind, value), id)| metrics::Reading { id, kind, value }),
        );
    }

    fn start(&mut self, out: &mut Outbox<'_>) {
        // The announcement of this start is on its way before the client's
        // first step, whether or not an adapter opens.
        self.hand_on(out);
    }

    fn takes(&self, i: usize) -> bool {
        i != ch::COMMANDS || self.device.command_space() >= COMMAND_MOST
    }

    fn record(&mut self, i: usize, rec: &[u8], _out: &mut Outbox<'_>) {
        match i {
            ch::COMMANDS => {
                let taken = self.device.feed(rec);
                if taken < rec.len() {
                    // `takes` keeps room for the longest request; saying so
                    // beats losing the tail silently.
                    fluxor_host_lane::warn!("dropped {} command bytes", rec.len() - taken);
                }
            }
            ch::SCANOUT_OUTCOMES => self.device.scanout_outcome(rec),
            _ => {}
        }
    }

    fn linked(&mut self, at: u8, _out: &mut Outbox<'_>) {
        if self.display == Some(at) {
            self.device.linked();
        }
    }

    fn unlinked(&mut self, at: u8, _out: &mut Outbox<'_>) {
        if self.display == Some(at) {
            self.device.unlinked();
        }
    }

    fn peer_record(
        &mut self,
        at: u8,
        msg: &[u8],
        handle: Option<OwnedFd>,
        _out: &mut Outbox<'_>,
    ) -> Result<(), &'static str> {
        if self.display != Some(at) {
            return Err("a message from a peer that is no display of this provider's");
        }
        self.device.display_says(msg, handle)
    }

    fn wake(&self) -> Wake {
        // The device answers on its own thread; its answers are collected on
        // this beat.
        Wake {
            fd: None,
            within: Duration::from_millis(1),
        }
    }

    fn poll(&mut self, out: &mut Outbox<'_>) -> Poll {
        let held = self.owed.len();
        self.device.step(&mut self.owed);
        let produced = self.owed.len() > held;
        self.tell_display(out);
        self.send_frames(out);
        if !self.hand_on(out) {
            return Poll::Idle;
        }
        if !self.owed.is_empty() || self.device.frame().is_some() {
            Poll::Holding
        } else if produced || self.device.holds_outcomes() {
            Poll::Busy
        } else {
            Poll::Idle
        }
    }

    fn failed(&mut self) -> Option<String> {
        let why = self.device.lost()?;
        Some(format!("the GPU device is lost: {why}"))
    }
}

/// Every way out returns: the device thread is then waited for before the
/// process ends. A device that never answers does not hold the runtime, which
/// ends a provider that outlasts its grace, or whose lane has closed. The lane
/// closes first of what `main` holds.
fn main() -> ExitCode {
    let args = match Args::parse(&provider::args()) {
        Ok(a) => a,
        Err(why) => {
            let _ = provider::unable(&format!("argument refused: {why}"));
            return ExitCode::FAILURE;
        }
    };
    let mut gpu = Gpu {
        device: GpuProvider::new(
            args.resident_mb.saturating_mul(1024 * 1024),
            args.staging_kb.saturating_mul(1024),
        ),
        display: args.display,
        owed: Vec::new(),
    };
    let ports = fluxor_provider_gpu::ports();
    let id = Identity {
        contracts: &[],
        ports: &ports,
        requires: 0,
        wants: wants::METRICS,
    };
    let mut lane = match Provider::connect(&id) {
        Ok(l) => l,
        Err(e) => {
            fluxor_host_lane::error!("{e}");
            return ExitCode::FAILURE;
        }
    };
    gpu.device.begin(lane.incarnation(), &mut gpu.owed);
    if args.display.is_some() {
        match Link::given() {
            Some(link) => {
                gpu.device.share_pictures();
                lane.receive_link(link);
            }
            // None will be linked, and no request need wait for one.
            None => fluxor_host_lane::warn!("no link channel was given: no frame is shown"),
        }
    }
    if let Err(e) = lane.serve(&mut gpu) {
        fluxor_host_lane::error!("{e}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
