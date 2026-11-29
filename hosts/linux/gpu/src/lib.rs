//! `fluxor-provider-gpu` — the GPU contract on Linux as a host provider.
//!
//! A graph's `linux_gpu` is realised by this process:
//! `GpuCommand` bytes arrive on the lane, [`GpuProvider`] admits and runs
//! them on a Vulkan adapter through wgpu, and `GpuOutcome` bytes go back.
//! A machine with no adapter answers every request with a rejection and
//! its reason.

mod provider;

pub use provider::GpuProvider;

/// The lane channels, in table order (`linux_gpu`'s `[host_provider]`
/// states the same table).
pub mod ch {
    /// `commands` in.
    pub const COMMANDS: usize = 0;
    /// `outcomes` out.
    pub const OUTCOMES: usize = 1;
}

/// The most of the command stream one lane record carries.
pub const COMMAND_PIECE: usize = 32 * 1024;

/// The most of the outcome stream one lane record carries.
pub const OUTCOME_PIECE: usize = 64 * 1024;

/// The channel table this provider states in its `HELLO`.
pub fn ports() -> String {
    format!("GpuCommand:bytes:{COMMAND_PIECE};GpuOutcome:bytes:{OUTCOME_PIECE}")
}

/// The provider's argument, as the composer writes it from the instance's
/// params: device memory it may hold resident and its staging budget.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Args {
    pub resident_mb: u64,
    pub staging_kb: u64,
}

impl Args {
    pub fn parse(text: &str) -> Result<Args, String> {
        let mut a = Args {
            resident_mb: 256,
            staging_kb: 16 * 1024,
        };
        for (k, v) in fluxor_contracts::provider_args::parse(text)? {
            let num = |v: &str| {
                v.parse::<u64>()
                    .map_err(|_| format!("`{k}` is not a number: {v:?}"))
            };
            match k.as_str() {
                "resident_mb" => a.resident_mb = num(&v)?,
                "staging_kb" => a.staging_kb = num(&v)?,
                "wired" => {}
                _ => return Err(format!("unknown argument `{k}`")),
            }
        }
        Ok(a)
    }
}
