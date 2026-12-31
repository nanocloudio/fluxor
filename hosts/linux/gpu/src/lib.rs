//! `fluxor-provider-gpu` — the GPU contract on Linux as a host provider.
//!
//! A graph's `linux_gpu` is realised by this process:
//! `GpuCommand` bytes arrive on the lane, [`GpuProvider`] admits and runs
//! them on a Vulkan adapter through wgpu, and `GpuOutcome` bytes go back.
//! A machine with no adapter answers every request with a rejection and
//! its reason.
//!
//! The first outcome of every start is `OUT_DEVICE_LOST`: what an earlier
//! start gave the client is gone, and the client asks again.

mod copies;
mod provider;
mod scanout;

pub use provider::GpuProvider;

use fluxor_abi::contracts::video_scanout;
use fluxor_contracts::provider_args::{self, INSTANCE, PEERS};
use fluxor_sdk::gpu::{Header, HEADER_LEN, MAX_RECORD};

/// The lane channels, in table order (`linux_gpu`'s `[host_provider]`
/// states the same table).
pub mod ch {
    /// `commands` in.
    pub const COMMANDS: usize = 0;
    /// `outcomes` out.
    pub const OUTCOMES: usize = 1;
    /// `scanout` out.
    pub const SCANOUT: usize = 2;
    /// `scanout_outcomes` in.
    pub const SCANOUT_OUTCOMES: usize = 3;
}

/// The longest request, which is one lane record of its own: a provider that
/// starts again reads from the head of one.
pub const COMMAND_MOST: usize = MAX_RECORD;

/// The most of the outcome stream one lane record carries.
pub const OUTCOME_PIECE: usize = 64 * 1024;

/// The channel table this provider states in its `HELLO`. The records that
/// are framed say at byte 4 how much follows their fixed part.
pub fn ports() -> String {
    format!(
        "GpuCommand:len32@4+{HEADER_LEN}:{COMMAND_MOST};GpuOutcome:bytes:{OUTCOME_PIECE};\
         VideoScanout:len32@4+{}:{};VideoScanoutOutcome:bytes:{}",
        video_scanout::FRAME_LEN,
        video_scanout::FRAME_MAX,
        video_scanout::OUTCOME_LEN,
    )
}

/// How much of `owed`, whole outcome records, the next lane record carries:
/// as many of them as fit [`OUTCOME_PIECE`], so that a client which starts to
/// read at any piece reads from the head of a record.
pub fn outcome_piece(owed: &[u8]) -> usize {
    let mut end = 0;
    while let Ok(Some(h)) = Header::decode(&owed[end..]) {
        let next = end + h.total_len();
        if next > owed.len().min(OUTCOME_PIECE) {
            break;
        }
        end = next;
    }
    if end == 0 {
        // No record is that long; one that were would go in several pieces.
        return owed.len().min(OUTCOME_PIECE);
    }
    end
}

/// The provider's argument, as the composer writes it from the instance's
/// params and its wiring: device memory it may hold resident, its staging
/// budget, and the display its `scanout` leads to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Args {
    pub resident_mb: u64,
    pub staging_kb: u64,
    /// The place of that display among this provider's peers; `None` when no
    /// display is wired.
    pub display: Option<u8>,
}

impl Args {
    pub fn parse(text: &str) -> Result<Args, String> {
        let mut a = Args {
            resident_mb: 256,
            staging_kb: 16 * 1024,
            display: None,
        };
        for (k, v) in provider_args::parse(text)? {
            let num = |v: &str| {
                v.parse::<u64>()
                    .map_err(|_| format!("`{k}` is not a number: {v:?}"))
            };
            match k.as_str() {
                "resident_mb" => a.resident_mb = num(&v)?,
                "staging_kb" => a.staging_kb = num(&v)?,
                "wired" => {
                    let wired = |port: &str| v.split(',').any(|w| w == port);
                    if wired("scanout") != wired("scanout_outcomes") {
                        return Err(
                            "`scanout` and `scanout_outcomes` are wired both or neither".into()
                        );
                    }
                }
                // What its peers know it by. The spawner, which reads the
                // same record, links them.
                INSTANCE => {}
                PEERS => {
                    for ((port, _), at) in provider_args::peers(&v)?.iter().zip(0u8..) {
                        if port != "scanout" {
                            return Err(format!(
                                "`{PEERS}` links `{port}`, which no display is behind"
                            ));
                        }
                        a.display = Some(at);
                    }
                }
                _ => return Err(format!("unknown argument `{k}`")),
            }
        }
        Ok(a)
    }
}
