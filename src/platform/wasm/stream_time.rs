//! wasm StreamTime provider — exposes the browser audio sink's played-frame
//! clock so `provider_query(-1, STREAM_TIME)` answers on wasm exactly as the
//! Linux and RP2350 audio sinks do (on Linux the playback provider serves
//! `stream_clock` through its host lane).
//!
//! The audio clock lives in JavaScript (`createAudioScheduler` / the `pcm-ring`
//! AudioWorklet in `host_shims.js`); the `host_stream_time` import fills the
//! 24-byte `StreamTime` snapshot from it. Registering this makes the audio sink
//! the ONE A/V clock authority that both an app's producer (via
//! `dev_stream_time`) and its presenter read, so the two share a single clock
//! rather than private ones that can drift apart and deadlock.
//!
//! Unit contract: a unit is one sample frame, as every audio sink counts it:
//! `consumed_units` is the frames played, `queued_units` the frames buffered
//! ahead of the speaker, and `units_per_sec_q16` the playback rate `<< 16`; a
//! consumer pacing at `fps` derives its frame index as
//! `consumed * fps / (rate >> 16)`. `t0_micros` is 0 until audio starts
//! running.

use crate::kernel::sys::errno;

/// PIO-side `STREAM_TIME` opcode that the `kernel::STREAM_TIME` syscall
/// delegates to (`src/kernel/syscalls.rs`).
use crate::abi::registry::stream_clock::QUERY as STREAM_CLOCK_QUERY;

extern "C" {
    /// Fill a 24-byte `StreamTime { consumed_units u64, queued_units u32,
    /// units_per_sec_q16 u32, t0_micros u64 }` (little-endian) from the audio
    /// sink. Returns 1 if the clock has started, 0 otherwise (snapshot zeros).
    /// Provided by `host_shims.js` (in-process) / `fluxor-worker.js` (worker).
    fn host_stream_time(out: *mut u8) -> i32;
}

/// HAL_PIO dispatch: answer `STREAM_TIME` (handle=-1 → the single wasm audio
/// stream) with the audio sink's clock. Shape mirrors `linux_stream_time_dispatch`.
fn wasm_stream_time_dispatch(
    handle: i32,
    opcode: u32,
    arg: &mut [u8],
    _data: crate::kernel::module::user_span::UserSpan<'_>,
) -> i32 {
    if opcode != STREAM_CLOCK_QUERY {
        return errno::ENOSYS;
    }
    if handle >= 0 {
        // Only the "first active stream" (handle=-1) form is meaningful on wasm.
        return errno::EINVAL;
    }
    let Some(out) = arg.get_mut(..24) else {
        return errno::EINVAL;
    };
    // The host writes the full 24-byte StreamTime; a 0 return just means the
    // audio clock has not started yet (snapshot is zeros → the guest cold-starts).
    // SAFETY: the host import writes exactly 24 bytes at `out`, which holds them.
    let _started = unsafe { host_stream_time(out.as_mut_ptr()) };
    0
}

/// Register the audio-clock StreamTime provider. Called once from
/// `hal.rs::wasm_init_providers()` at kernel boot.
pub fn register() {
    use crate::kernel::module::provider;
    use crate::kernel::module::provider::contract as dev_class;
    provider::register(dev_class::STREAM_CLOCK, wasm_stream_time_dispatch);
}
