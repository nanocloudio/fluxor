//! pcm_ramp: one second of stereo PCM at 48 kHz, frame `n` the sample
//! `n & 0x7fff` on both channels, written as fast as the channel takes it,
//! then the stream ends.
//! A format record (`audio_sample::format`, 48 kHz) goes before the first
//! frame and again before the frame at the half second, as a codec states
//! its rate at each stream it starts: a sink takes it as a rate, never as
//! samples.

#![no_std]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;
use fluxor_rt::StepReturn;

/// Frames it writes: one second at 48 kHz.
const FRAMES: u32 = 48_000;

/// Frames one write carries.
const BURST: usize = 256;

/// The rate it states.
const RATE: u32 = 48_000;

/// Frames before which a format record goes.
const STATED_AT: [u32; 2] = [0, FRAMES / 2];

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    out_chan: i32,
    next: u32,
    /// The format records written.
    stated: u8,
}

fluxor_rt::module_facts! { state: State }

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes and `syscalls` the kernel's syscall table.
#[no_mangle]
#[link_section = ".text.module_new"]
pub unsafe extern "C" fn module_new(
    _in_chan: i32,
    out_chan: i32,
    _ctrl_chan: i32,
    _params: *const u8,
    _params_len: usize,
    state: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    if state.is_null() || syscalls.is_null() || state_size < core::mem::size_of::<State>() {
        return abi::answer::INVALID;
    }
    unsafe {
        let s = &mut *(state as *mut State);
        s.syscalls = syscalls as *const SyscallTable;
        s.out_chan = out_chan;
        s.next = 0;
        s.stated = 0;
    }
    0
}

#[no_mangle]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    unsafe {
        let s = &mut *(state as *mut State);
        let sys = &*s.syscalls;
        let mut buf = [0u8; BURST * 4];
        while s.next < FRAMES {
            if STATED_AT.get(s.stated as usize) == Some(&s.next) {
                let rec = abi::contracts::audio_sample::format::encode(RATE);
                if (sys.channel_write)(s.out_chan, rec.as_ptr(), rec.len()) != rec.len() as i32 {
                    break;
                }
                s.stated += 1;
            }
            let mut n = ((FRAMES - s.next) as usize).min(BURST);
            // A burst ends where the next format record goes.
            if let Some(&at) = STATED_AT.get(s.stated as usize) {
                n = n.min((at - s.next) as usize);
            }
            let mut i = 0;
            while i < n {
                let v = ((s.next + i as u32) & 0x7fff) as u16;
                let b = v.to_le_bytes();
                buf[4 * i] = b[0];
                buf[4 * i + 1] = b[1];
                buf[4 * i + 2] = b[0];
                buf[4 * i + 3] = b[1];
                i += 1;
            }
            if (sys.channel_write)(s.out_chan, buf.as_ptr(), 4 * n) != (4 * n) as i32 {
                break;
            }
            s.next += n as u32;
        }
        // A short write waits on the channel draining; the last frame
        // written ends the stream.
        if s.next < FRAMES {
            StepReturn::Continue
        } else {
            StepReturn::Done
        }
    }
}

fluxor_rt::wasm_entry!();
