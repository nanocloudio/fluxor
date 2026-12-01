//! wasm_browser_audio: an `AudioSample` sink that hands signed-16-bit PCM
//! blocks to the page, which schedules them through WebAudio.
//!
//! Block size is opportunistic: whatever bytes the input channel holds each
//! step are forwarded as a unit; the page buffers and schedules them for
//! continuous playback.
//!
//! The sink forwards PCM only while the page's AudioWorklet ring holds less
//! than the lead target, then holds, leaving the rest in the channel so
//! back-pressure propagates upstream (codec → producer → fetch) and the
//! whole pipeline is paced to the audio clock. Without this the sink would
//! flood the ring, whose drop-oldest overflow then discards audio. The ring
//! always plays at exactly the source sample rate; if production misses real
//! time the worklet emits silence and reports an underflow, never changing
//! pitch or duration.
//!
//! Host binding (`wasm_browser_audio` in `host_shims.js`):
//! `host_audio_play(ptr, len, sample_rate, channels)` copies and schedules a
//! block; `host_audio_ready()` answers whether the AudioContext is running
//! with its worklet connected; `host_audio_lead_us()` answers the
//! microseconds of audio the worklet ring holds (0 until it runs).

#![no_std]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;
use fluxor_rt::*;

extern "C" {
    fn host_audio_play(ptr: *const u8, len: usize, sample_rate: u32, channels: u32);
    fn host_audio_ready() -> i32;
    fn host_audio_lead_us() -> u64;
}

/// Per-read budget: a comfortable AudioWorklet quantum (128 frames × 2
/// channels × 2 bytes = 512 bytes minimum) with headroom.
const READ_BUF_BYTES: usize = 4096;

/// The ring lead when the graph sets no `lead_ms`: 120 ms absorbs
/// Worker/main-thread delivery jitter, well below the ring's 320 ms cap.
const LEAD_TARGET_US: u64 = 120_000;

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    in_chan: i32,
    sample_rate: u32,
    channels: u32,
    lead_ms: u8,
    /// Ring lead target (µs), from `lead_ms`.
    lead_target_us: u64,
    buf: [u8; READ_BUF_BYTES],
}

mod params_def {
    use super::{p_u32, p_u8, State};

    fluxor_rt::define_params! {
        State;

        1, sample_rate, u32, 0
            => |s, d, len| { s.sample_rate = p_u32(d, len, 0, 0); };

        2, channels, u8, 1
            => |s, d, len| { s.channels = p_u8(d, len, 0, 1) as u32; };

        // The ring lead in milliseconds: it bounds output latency and is the
        // jank cushion. Codec playback wants the deep default; live
        // instruments set 30-50 ms.
        3, lead_ms, u8, 120
            => |s, d, len| { s.lead_ms = p_u8(d, len, 0, 120); };
    }
}

fluxor_rt::module_facts! { state: State }

#[no_mangle]
#[link_section = ".text.module_init"]
pub extern "C" fn module_init(_syscalls: *const c_void) {}

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes, `syscalls` the kernel's syscall table, and `params`
/// the config TLV blob of `params_len` bytes (may be null when it is empty).
#[no_mangle]
#[link_section = ".text.module_new"]
pub unsafe extern "C" fn module_new(
    in_chan: i32,
    _out_chan: i32,
    _ctrl_chan: i32,
    params: *const u8,
    params_len: usize,
    state: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    if state.is_null() || syscalls.is_null() {
        return abi::answer::INVALID;
    }
    if state_size < core::mem::size_of::<State>() {
        return abi::answer::NO_MEMORY;
    }
    // SAFETY: the caller's contract: `state` is `state_size` writable bytes
    // and `params` is `params_len` readable bytes when it is not null.
    unsafe {
        let s = &mut *(state as *mut State);
        s.syscalls = syscalls as *const SyscallTable;
        s.in_chan = in_chan;
        let is_tlv =
            !params.is_null() && params_len >= 4 && *params == 0xFE && *params.add(1) == 0x01;
        if is_tlv {
            params_def::parse_tlv(s, params, params_len);
        } else {
            params_def::set_defaults(s);
        }
        // A sink with no sample rate cannot schedule a sample.
        if s.sample_rate == 0 {
            return abi::answer::INVALID;
        }
        s.lead_target_us = if s.lead_ms > 0 {
            s.lead_ms as u64 * 1000
        } else {
            LEAD_TARGET_US
        };
    }
    0
}

#[no_mangle]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    // SAFETY: the state `module_new` built, the step's alone for its duration.
    let s = unsafe { &mut *(state as *mut State) };
    if s.in_chan < 0 {
        return StepReturn::Continue;
    }
    // SAFETY: the syscall table the kernel handed `module_new`.
    let sys = unsafe { &*s.syscalls };
    // PCM stays in the bounded channels until the AudioContext runs with its
    // worklet connected: draining earlier builds an unbounded backlog on the
    // page that is discarded when the browser finally resumes the ring.
    // SAFETY: host imports of the module's binding.
    if unsafe { host_audio_ready() } <= 0 {
        return StepReturn::Continue;
    }
    // Forward only while the ring is shorter than the lead target. The lead
    // is read from the audio clock itself, so a pass on which the codec wrote
    // nothing does not perturb pacing.
    // SAFETY: host imports of the module's binding; `buf` is
    // READ_BUF_BYTES writable bytes and the page copies what it is handed.
    while unsafe { host_audio_lead_us() } < s.lead_target_us {
        let n = unsafe { (sys.channel_read)(s.in_chan, s.buf.as_mut_ptr(), s.buf.len()) };
        if n <= 0 {
            break;
        }
        unsafe { host_audio_play(s.buf.as_ptr(), n as usize, s.sample_rate, s.channels) };
    }
    StepReturn::Continue
}

fluxor_rt::wasm_entry!();
