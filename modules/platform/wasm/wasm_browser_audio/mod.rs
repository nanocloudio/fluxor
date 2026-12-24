//! wasm_browser_audio: an `AudioSample` sink that hands signed-16-bit PCM
//! blocks to the page, which schedules them through WebAudio.
//!
//! The input is read record by record (`audio_sample`): a block is at most
//! one record, never running into the next. A format record states the rate
//! of the frames after it and is never played. A rate stated before the
//! first block becomes the sink's, which the page's ring takes from that
//! block; a rate stated after it is resampled to the sink's, since the ring
//! plays at the rate its first block brought; a rate no sink plays drops the
//! samples after it until the stream states one it does.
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

use abi::contracts::audio_sample::format;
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

/// Bytes of one resampled block.
const OUT_BUF_BYTES: usize = 4096;

/// The most channels a frame has (the `channels` param's range).
const MAX_CHANNELS: usize = 8;

/// The rates a stream may state: those a sink plays.
const RATE_MIN: u32 = 8_000;
const RATE_MAX: u32 = 192_000;

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    in_chan: i32,
    /// The rate the page plays at: the param's, or the stream's when it
    /// stated one before the first block.
    sample_rate: u32,
    channels: u32,
    lead_ms: u8,
    /// A block has reached the page: `sample_rate` is fixed.
    started: u8,
    /// The resampler holds a frame (`held`).
    have_held: u8,
    /// Ring lead target (µs), from `lead_ms`.
    lead_target_us: u64,
    /// The stream's rate as its last format record stated it (the sink's
    /// until one does); 0 while a refused rate stands.
    stream_rate: u32,
    /// The next output frame's place past `held`, in `1/sample_rate` of an
    /// input frame: an input frame spans `sample_rate`, an output frame
    /// steps `stream_rate`.
    pos: u32,
    /// The input frame an output frame interpolates from.
    held: [i16; MAX_CHANNELS],
    buf: [u8; READ_BUF_BYTES],
    out: [u8; OUT_BUF_BYTES],
}

mod params_def {
    use super::{p_u32, p_u8, State};

    fluxor_rt::define_params! {
        State;

        1, sample_rate, u32, 0
            => |s, d, len| { s.sample_rate = p_u32(d, len, 0, 0); };

        2, channels, u8, 1
            => |s, d, len| {
                s.channels = (p_u8(d, len, 0, 1) as u32).clamp(1, super::MAX_CHANNELS as u32);
            };

        // The ring lead in milliseconds: it bounds output latency and is the
        // jank cushion. Codec playback wants the deep default; live
        // instruments set 30-50 ms.
        3, lead_ms, u8, 120
            => |s, d, len| { s.lead_ms = p_u8(d, len, 0, 120); };
    }
}

fluxor_rt::module_facts! { state: State }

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
        s.stream_rate = s.sample_rate;
        s.started = 0;
        s.have_held = 0;
        s.pos = 0;
    }
    0
}

/// Bytes of one frame.
fn frame_bytes(s: &State) -> usize {
    2 * s.channels as usize
}

/// Hand `len` bytes of `out` to the page.
fn play(s: &mut State, len: usize) {
    if len == 0 {
        return;
    }
    // SAFETY: a host import of the module's binding; the page copies what it
    // is handed.
    unsafe { host_audio_play(s.out.as_ptr(), len, s.sample_rate, s.channels) };
    s.started = 1;
}

/// The held frame for the rest of its span, and nothing held after.
fn flush_held(s: &mut State) {
    if s.have_held == 0 {
        s.pos = 0;
        return;
    }
    let fb = frame_bytes(s);
    let mut n = 0;
    while s.pos < s.sample_rate {
        if n + fb > OUT_BUF_BYTES {
            play(s, n);
            n = 0;
        }
        for c in 0..s.channels as usize {
            let b = s.held[c].to_le_bytes();
            s.out[n + 2 * c] = b[0];
            s.out[n + 2 * c + 1] = b[1];
        }
        n += fb;
        s.pos += s.stream_rate.max(1);
    }
    play(s, n);
    s.have_held = 0;
    s.pos = 0;
}

/// A format record stating `rate`.
fn take_format(s: &mut State, rate: u32) {
    if !(RATE_MIN..=RATE_MAX).contains(&rate) {
        flush_held(s);
        s.stream_rate = 0;
        return;
    }
    if rate != s.stream_rate {
        // The frame held for interpolation belongs to the old rate.
        flush_held(s);
        s.stream_rate = rate;
    }
    if s.started == 0 {
        // The page's ring takes its rate from the first block.
        s.sample_rate = rate;
    }
}

/// `s.buf[..len]`, frames at `stream_rate`, to the page at `sample_rate`.
fn resample(s: &mut State, len: usize) {
    let fb = frame_bytes(s);
    let (from, to) = (s.stream_rate, s.sample_rate);
    let mut n = 0;
    let mut cur = [0i16; MAX_CHANNELS];
    for i in 0..len / fb {
        for (c, v) in cur.iter_mut().enumerate().take(s.channels as usize) {
            let o = i * fb + 2 * c;
            *v = i16::from_le_bytes([s.buf[o], s.buf[o + 1]]);
        }
        if s.have_held != 0 {
            while s.pos < to {
                if n + fb > OUT_BUF_BYTES {
                    play(s, n);
                    n = 0;
                }
                for c in 0..s.channels as usize {
                    let p = s.held[c] as i64;
                    let d = cur[c] as i64 - p;
                    let v = (p + d * s.pos as i64 / to as i64) as i16;
                    let b = v.to_le_bytes();
                    s.out[n + 2 * c] = b[0];
                    s.out[n + 2 * c + 1] = b[1];
                }
                n += fb;
                s.pos += from;
            }
            s.pos -= to;
        }
        s.held = cur;
        s.have_held = 1;
    }
    play(s, n);
}

#[no_mangle]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    // SAFETY: the state `module_new` built, the step's alone for its duration.
    let s = unsafe { &mut *(state as *mut State) };
    if s.in_chan < 0 {
        return StepReturn::Done;
    }
    // SAFETY: the syscall table the kernel handed `module_new`.
    let sys = unsafe { &*s.syscalls };
    // PCM stays in the bounded channels until the AudioContext runs with its
    // worklet connected: draining earlier builds an unbounded backlog on the
    // page that is discarded when the browser finally resumes the ring.
    // The host wakes it when the context starts running.
    // SAFETY: host imports of the module's binding.
    if unsafe { host_audio_ready() } <= 0 {
        return StepReturn::Continue;
    }
    // Forward only while the ring is shorter than the lead target. The lead
    // is read from the audio clock itself, so a pass on which the codec wrote
    // nothing does not perturb pacing.
    // SAFETY: a host import of the module's binding.
    let mut lead = unsafe { host_audio_lead_us() };
    while lead < s.lead_target_us {
        // SAFETY: the input channel's own handle; the consumer's op.
        let rec = unsafe { dev_channel_record_len(sys, s.in_chan) };
        if rec <= 0 {
            break;
        }
        let rec = rec as usize;
        if rec == format::LEN {
            let mut f = [0u8; format::LEN];
            // SAFETY: a buffer of the record's length.
            let n = unsafe { (sys.channel_read)(s.in_chan, f.as_mut_ptr(), f.len()) };
            if n != format::LEN as i32 {
                break;
            }
            if let Some(rate) = format::parse(&f) {
                take_format(s, rate);
            }
            continue;
        }
        // A block of whole frames, at most the head record: never past it.
        let fb = frame_bytes(s);
        let want = rec.min(READ_BUF_BYTES - READ_BUF_BYTES % fb);
        // SAFETY: `buf` is READ_BUF_BYTES writable bytes.
        let n = unsafe { (sys.channel_read)(s.in_chan, s.buf.as_mut_ptr(), want) };
        if n <= 0 {
            break;
        }
        let n = n as usize;
        if s.stream_rate == 0 {
            // A refused rate stands: its samples are dropped.
            continue;
        }
        if s.stream_rate == s.sample_rate && s.have_held == 0 {
            // SAFETY: a host import of the module's binding; the page copies
            // what it is handed.
            unsafe { host_audio_play(s.buf.as_ptr(), n, s.sample_rate, s.channels) };
            s.started = 1;
        } else {
            resample(s, n);
        }
        // SAFETY: a host import of the module's binding.
        lead = unsafe { host_audio_lead_us() };
    }
    // PCM left waiting on a full ring is due when the ring has played down
    // to the lead target; an empty input waits on the codec's next write.
    // Judged by the lead that ended the loop: the ring plays on, so by another
    // look it may be short again, and with the channel full nothing is left to
    // wake the sink for what waits.
    // SAFETY: the consumer's ops on the input channel's own handle.
    unsafe {
        if lead >= s.lead_target_us && dev_channel_record_len(sys, s.in_chan) > 0 {
            let us = (lead - s.lead_target_us).min(u64::from(u32::MAX)) as u32;
            dev_wake_in(sys, us.max(1));
        }
    }
    StepReturn::Continue
}

fluxor_rt::wasm_entry!();
