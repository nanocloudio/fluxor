//! wasm_browser_present: the GPU-resident display sink on a WebGPU canvas.
//!
//! Reads `video_scanout` frame records on `frames` and answers each with one
//! outcome record on `outcomes`. A frame is presented by the page binding
//! (`wasm_browser_present` in `host_shims.js`): it resolves the frame's
//! lease, which the exporting GPU provider lodged with the page's one device,
//! and copies the leased texture into the canvas on that device. Nothing is
//! read back, so a presented frame reports `TRANSFER_DEVICE_COPY` and the
//! bytes the copy moved, and completion means queued.
//!
//! The configuration is the canvas extent from `width` and `height` and a
//! generation that advances whenever the binding reports its endpoint lost or
//! replaced; the rules for it are every sink's (`fluxor_sdk::video::scanout`).
//! A frame for another generation or extent is answered stale, carrying the
//! current ones, which is how its producer learns what to target.
//!
//! A record that does not decode names no lease to answer, so it is counted
//! and skipped; every frame that decodes gets exactly one outcome. While an
//! outcome is still being written, no further frame is read.

#![no_std]

use core::ffi::c_void;

use abi::contracts::video_scanout::{
    Frame, Outcome, COMPLETION_QUEUED, DISPOSITION_PRESENTED, DISPOSITION_REFUSED, FRAME_LEN,
    OUTCOME_LEN, TRANSFER_DEVICE_COPY,
};
use abi::SyscallTable;
use fluxor_abi as abi;
use fluxor_rt::*;
use fluxor_sdk::video::scanout::Sink;

extern "C" {
    /// Present one checked frame record on a `width` × `height` canvas.
    /// Answers a `DISPOSITION_*`: presented, dropped or refused.
    fn host_present_frame(frame: *const u8, frame_len: usize, width: u32, height: u32) -> i32;
    /// How many times the endpoint's configuration has ended.
    fn host_present_epoch() -> u32;
}

/// Log level of a warning (`LOG_WRITE`).
const WARN: u8 = 2;

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    in_chan: i32,
    out_chan: i32,
    width: u16,
    height: u16,
    /// The configuration frames must target: the canvas extent, the one
    /// mode this sink has, and its generation.
    sink: Sink,
    /// A frame record arriving, and its bytes so far.
    frame: [u8; FRAME_LEN],
    frame_got: u8,
    /// The outcome being written, and how much of it has gone.
    outcome: [u8; OUTCOME_LEN],
    outcome_sent: u8,
    outcome_pending: bool,
    /// Records that did not decode.
    malformed: u32,
}

mod params_def {
    use super::p_u16;
    use super::State;

    fluxor_rt::define_params! {
        State;

        1, width, u16, 0
            => |s, d, len| { s.width = p_u16(d, len, 0, 0); };

        2, height, u16, 0
            => |s, d, len| { s.height = p_u16(d, len, 0, 0); };
    }
}

fluxor_rt::module_facts! { state: State }

fn warn(sys: &SyscallTable, line: &[u8]) {
    // SAFETY: `line.len()` readable bytes.
    unsafe { dev_log(sys, WARN, line.as_ptr(), line.len()) };
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes, `syscalls` the kernel's syscall table, and `params`
/// the config TLV blob of `params_len` bytes (may be null when it is empty).
#[no_mangle]
#[link_section = ".text.module_new"]
pub unsafe extern "C" fn module_new(
    in_chan: i32,
    out_chan: i32,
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
        core::ptr::write(
            state as *mut State,
            State {
                syscalls: syscalls as *const SyscallTable,
                in_chan,
                out_chan,
                width: 0,
                height: 0,
                sink: Sink::new(0, 0, TRANSFER_DEVICE_COPY, host_present_epoch()),
                frame: [0; FRAME_LEN],
                frame_got: 0,
                outcome: [0; OUTCOME_LEN],
                outcome_sent: 0,
                outcome_pending: false,
                malformed: 0,
            },
        );
        let s = &mut *(state as *mut State);
        let is_tlv =
            !params.is_null() && params_len >= 4 && *params == 0xFE && *params.add(1) == 0x01;
        if is_tlv {
            params_def::parse_tlv(s, params, params_len);
        } else {
            params_def::set_defaults(s);
        }
        if s.width == 0 || s.height == 0 {
            warn(&*s.syscalls, b"[present] `width` and `height` are required");
            return abi::registry::answer::INVALID;
        }
        s.sink = Sink::new(
            s.width as u32,
            s.height as u32,
            TRANSFER_DEVICE_COPY,
            host_present_epoch(),
        );
    }
    0
}

#[no_mangle]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    // SAFETY: the state `module_new` built, the step's alone for its duration.
    let st = unsafe { &mut *(state as *mut State) };
    if st.in_chan < 0 || st.out_chan < 0 {
        return StepReturn::Continue;
    }
    // SAFETY: the syscall table the kernel handed `module_new`.
    let sys = unsafe { &*st.syscalls };
    loop {
        if st.outcome_pending && !flush(sys, st) {
            break;
        }
        let got = st.frame_got as usize;
        // SAFETY: `FRAME_LEN - got` writable bytes of `frame` from `got`.
        let n = unsafe {
            (sys.channel_read)(st.in_chan, st.frame.as_mut_ptr().add(got), FRAME_LEN - got)
        };
        if n <= 0 {
            break;
        }
        st.frame_got = st.frame_got.saturating_add(n as u8);
        if (st.frame_got as usize) < FRAME_LEN {
            continue;
        }
        st.frame_got = 0;
        let Some(frame) = Frame::decode(&st.frame) else {
            st.malformed = st.malformed.wrapping_add(1);
            continue;
        };
        st.outcome = present(st, &frame).encode();
        st.outcome_sent = 0;
        st.outcome_pending = true;
    }
    StepReturn::Continue
}

/// What became of one decoded frame.
fn present(st: &mut State, frame: &Frame) -> Outcome {
    // SAFETY: a host import with no arguments.
    st.sink.observe_endpoint(unsafe { host_present_epoch() });
    let mode = match st.sink.admit(frame) {
        Ok(mode) => mode,
        Err(answer) => return answer,
    };
    let rec = frame.encode();
    // SAFETY: a host import reading the `FRAME_LEN` bytes it is given.
    let answer =
        unsafe { host_present_frame(rec.as_ptr(), rec.len(), st.sink.width, st.sink.height) };
    match u16::try_from(answer) {
        Ok(DISPOSITION_PRESENTED) => {
            let bytes = (frame.stride as u64).saturating_mul(frame.height as u64);
            st.sink.presented(frame, mode, COMPLETION_QUEUED, bytes)
        }
        Ok(DISPOSITION_REFUSED) => st.sink.answer(frame, DISPOSITION_REFUSED),
        _ => st.sink.dropped(frame),
    }
}

/// Write what is left of the pending outcome. Answers whether it has all
/// gone.
fn flush(sys: &SyscallTable, st: &mut State) -> bool {
    let from = st.outcome_sent as usize;
    let rest = st.outcome.get(from..).unwrap_or(&[]);
    // SAFETY: `rest.len()` readable bytes.
    let n = unsafe { (sys.channel_write)(st.out_chan, rest.as_ptr(), rest.len()) };
    if n > 0 {
        st.outcome_sent = st.outcome_sent.saturating_add(n as u8);
    }
    if st.outcome_sent as usize >= OUTCOME_LEN {
        st.outcome_pending = false;
        st.outcome_sent = 0;
        return true;
    }
    false
}

fluxor_rt::wasm_entry!();
