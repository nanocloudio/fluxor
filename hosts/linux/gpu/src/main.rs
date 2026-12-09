//! `fluxor-provider-gpu`: serve a graph's GPU on the lane the runtime
//! started it with.
//!
//! The device thread opens its adapter in the background: adapter creation
//! alone can take hundreds of milliseconds, and the lane says `HELLO` at
//! once. A request that arrives first is held until the adapter answers,
//! and refused with the reason when there is none.

use std::time::Duration;

use fluxor_host_lane::control::{metrics, wants};
use fluxor_host_lane::provider::{self, Call, Handler, Identity, Outbox, Poll, Provider, Wake};
use fluxor_host_lane::ring::Push;
use fluxor_provider_gpu::{ch, Args, GpuProvider, COMMAND_PIECE, OUTCOME_PIECE};

struct Gpu {
    device: GpuProvider,
    /// Outcome bytes the lane has not taken yet: a run that does not fit is
    /// kept and offered again, since dropping it would be indistinguishable
    /// to a consumer from work that never ran.
    owed: Vec<u8>,
    produced: Vec<u8>,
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

    fn takes(&self, i: usize) -> bool {
        i != ch::COMMANDS || self.device.command_space() >= COMMAND_PIECE
    }

    fn record(&mut self, i: usize, rec: &[u8], _out: &mut Outbox<'_>) {
        if i != ch::COMMANDS {
            return;
        }
        let taken = self.device.feed(rec);
        if taken < rec.len() {
            // `takes` keeps a whole piece of room; saying so beats losing
            // the tail silently.
            fluxor_host_lane::warn!("dropped {} command bytes", rec.len() - taken);
        }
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
        self.produced.clear();
        self.device.step(&mut self.produced);
        let produced = !self.produced.is_empty();
        self.owed.extend_from_slice(&self.produced);
        let mut sent = 0;
        while sent < self.owed.len() {
            let end = (sent + OUTCOME_PIECE).min(self.owed.len());
            match out.send(ch::OUTCOMES, &self.owed[sent..end]) {
                Ok(()) => sent = end,
                Err(Push::Full) => break,
                Err(_) => {
                    self.owed.clear();
                    return Poll::Idle;
                }
            }
        }
        self.owed.drain(..sent);
        if !self.owed.is_empty() {
            Poll::Holding
        } else if produced {
            Poll::Busy
        } else {
            Poll::Idle
        }
    }
}

fn main() {
    let args = match Args::parse(&provider::args()) {
        Ok(a) => a,
        Err(why) => {
            let _ = provider::unable(&format!("argument refused: {why}"));
            std::process::exit(1);
        }
    };
    let mut gpu = Gpu {
        device: GpuProvider::new(
            args.resident_mb.saturating_mul(1024 * 1024),
            args.staging_kb.saturating_mul(1024),
        ),
        owed: Vec::new(),
        produced: Vec::new(),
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
            std::process::exit(1);
        }
    };
    if let Err(e) = lane.serve(&mut gpu) {
        fluxor_host_lane::error!("{e}");
        std::process::exit(1);
    }
}
