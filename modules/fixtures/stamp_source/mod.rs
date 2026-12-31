//! stamp_source: makes numbered records, each stamped with the time it was
//! made, at a rate and a size, from the opening of a session. See
//! `manifest.toml` for the record and the report.

#![no_std]

use core::ffi::c_void;

use abi::contracts::mesh::remote_session;
use abi::SyscallTable;
use fluxor_abi as abi;
use fluxor_rt::*;

/// Type byte and length of a record or a frame.
const FRAME_HDR: usize = 3;
/// A record's header: the frame's, its number and its two times.
const HEAD: usize = FRAME_HDR + 3 * 8;
/// The longest record. The `size` parameter's range is a bare header to this.
const RECORD_MAX: usize = 4096;
const _: () = assert!(HEAD == 27);

/// The report's type.
const MSG_MADE: u8 = 0x52;
const MADE_PAYLOAD: usize = 1 + 8 + 8;
const MADE_FRAME: usize = FRAME_HDR + MADE_PAYLOAD;

/// Records one step makes at most, without a rate.
const RECORDS_PER_STEP: usize = 32;
/// Slack of a wake, in microseconds.
const WAKE_SLACK_US: u32 = 500;

/// Waiting for a session.
const WAITING: u8 = 0;
/// A session opened; the first record's time is not drawn yet.
const OPENED: u8 = 1;
const RUNNING: u8 = 2;
/// The run is over; the report is not written yet.
const OVER: u8 = 3;
const REPORTED: u8 = 4;

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    session: i32,
    records: i32,
    report: i32,
    run_ms: u32,
    /// Microseconds between records; 0 without a rate.
    period_us: u32,
    size: u16,
    channel: u8,
    phase: u8,
    /// When the next record is due and when the run ends, on `dev_micros`.
    next_us: u64,
    end_us: u64,
    made: u64,
    refused: u64,
    record: [u8; RECORD_MAX],
}

mod params_def {
    use super::{p_u16, p_u32, p_u8, State};

    fluxor_rt::define_params! {
        State;

        1, channel, u8, 0
            => |s, d, len| { s.channel = p_u8(d, len, 0, 0); };

        2, size, u16, 64, range 27..=4096
            => |s, d, len| { s.size = p_u16(d, len, 0, 64); };

        3, rate_hz, u16, 0
            => |s, d, len| {
                s.period_us = 1_000_000u32
                    .checked_div(u32::from(p_u16(d, len, 0, 0)))
                    .unwrap_or(0);
            };

        4, run_ms, u32, 0
            => |s, d, len| { s.run_ms = p_u32(d, len, 0, 0); };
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
    out_chan: i32,
    _ctrl_chan: i32,
    params: *const u8,
    params_len: usize,
    state: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    if state.is_null() || syscalls.is_null() || state_size < core::mem::size_of::<State>() {
        return abi::answer::INVALID;
    }
    // SAFETY: the caller's contract: `state` is `state_size` writable bytes,
    // which all-zero bytes make a valid `State`, and `params` is `params_len`
    // readable bytes when it is not null.
    unsafe {
        core::ptr::write_bytes(state, 0, core::mem::size_of::<State>());
        let s = &mut *(state as *mut State);
        s.syscalls = syscalls as *const SyscallTable;
        s.session = in_chan;
        s.records = out_chan;
        s.report = dev_channel_port(&*s.syscalls, 1, 1);
        let is_tlv =
            !params.is_null() && params_len >= 4 && *params == 0xFE && *params.add(1) == 0x01;
        if is_tlv {
            params_def::parse_tlv(s, params, params_len);
        } else {
            params_def::set_defaults(s);
        }
    }
    0
}

/// `src` into `dst` from `at` on, as far as `dst` goes.
fn put(dst: &mut [u8], at: usize, src: &[u8]) {
    for (d, s) in dst.iter_mut().skip(at).zip(src) {
        *d = *s;
    }
}

/// Take every frame waiting on `session`; true when one of them says that a
/// session opened. Read through the whole run, so that the output it comes
/// from never waits for this module.
unsafe fn session_opened(s: &State) -> bool {
    let sys = &*s.syscalls;
    let mut up = false;
    loop {
        let mut head = [0u8; FRAME_HDR];
        if (sys.channel_peek)(s.session, head.as_mut_ptr(), FRAME_HDR) < FRAME_HDR as i32 {
            return up;
        }
        let [kind, lo, hi] = head;
        let total = FRAME_HDR + usize::from(u16::from_le_bytes([lo, hi]));
        if (sys.channel_discard)(s.session, total) <= 0 {
            return up;
        }
        up |= kind == remote_session::MSG_SESSION_UP;
    }
}

/// Begin the run: the first record a random part of a period from now.
/// Stays `OPENED` while the kernel has no random bytes yet.
unsafe fn begin(s: &mut State) {
    let sys = &*s.syscalls;
    let mut r = [0u8; 4];
    if dev_csprng_fill(sys, r.as_mut_ptr(), r.len()) < 0 {
        dev_wake_in(sys, 1000);
        return;
    }
    let part = (u64::from(u32::from_le_bytes(r)) * u64::from(s.period_us)) >> 32;
    let now = dev_micros(sys);
    s.next_us = now.saturating_add(part);
    s.end_us = now.saturating_add(u64::from(s.run_ms) * 1000);
    s.phase = RUNNING;
}

/// Write record `number`, stamped now; false when the output has no room.
unsafe fn write_record(s: &mut State, number: u64) -> bool {
    let sys = &*s.syscalls;
    let size = usize::from(s.size);
    let channel = s.channel;
    let Some(record) = s.record.get_mut(..size) else {
        return false;
    };
    for (i, b) in record.iter_mut().enumerate().skip(HEAD) {
        *b = (number as u8).wrapping_add(i as u8);
    }
    let [lo, hi] = (size.saturating_sub(FRAME_HDR) as u16).to_le_bytes();
    put(record, 0, &[channel, lo, hi]);
    put(record, FRAME_HDR, &number.to_le_bytes());
    // The calendar clock first: a pause between the two readings then only
    // ever makes the calendar clock look behind, never ahead, and a reader of
    // many records can tell.
    let calendar_ms = dev_unix_millis(sys);
    let clock_us = dev_micros(sys);
    put(record, FRAME_HDR + 8, &calendar_ms.to_le_bytes());
    put(record, FRAME_HDR + 16, &clock_us.to_le_bytes());
    (sys.channel_write)(s.records, record.as_ptr(), record.len()) == record.len() as i32
}

/// Step again when `at` has come.
unsafe fn wake_at(s: &State, now: u64, at: u64) {
    let wait = at.saturating_sub(now).min(u64::from(u32::MAX)) as u32;
    dev_wake_at(&*s.syscalls, wait, wait.saturating_add(WAKE_SLACK_US));
}

/// Make what is due.
unsafe fn run(s: &mut State) {
    let now = dev_micros(&*s.syscalls);
    if now >= s.end_us {
        s.phase = OVER;
        return;
    }
    if s.period_us == 0 {
        for _ in 0..RECORDS_PER_STEP {
            let number = s.made.wrapping_add(1);
            if !write_record(s, number) {
                // The output draining steps this module again; the run's end
                // comes whether it drains or not.
                wake_at(s, now, s.end_us);
                return;
            }
            s.made = number;
        }
        dev_wake_self(&*s.syscalls);
        return;
    }
    if now >= s.next_us {
        let number = s.made.wrapping_add(1);
        s.made = number;
        if !write_record(s, number) {
            s.refused = s.refused.wrapping_add(1);
        }
        while s.next_us <= now {
            s.next_us = s.next_us.saturating_add(u64::from(s.period_us));
        }
    }
    wake_at(s, now, s.next_us.min(s.end_us));
}

/// Say what the run made; again on a later step while the output is full.
unsafe fn report(s: &mut State) {
    let mut frame = [0u8; MADE_FRAME];
    put(&mut frame, 0, &[MSG_MADE, MADE_PAYLOAD as u8, 0, s.channel]);
    put(&mut frame, FRAME_HDR + 1, &s.made.to_le_bytes());
    put(&mut frame, FRAME_HDR + 9, &s.refused.to_le_bytes());
    let sys = &*s.syscalls;
    if (sys.channel_write)(s.report, frame.as_ptr(), frame.len()) == frame.len() as i32 {
        s.phase = REPORTED;
    }
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the instance block this module's
/// `module_new` initialised, live and exclusively this module's for the call.
#[no_mangle]
#[link_section = ".text.module_step"]
pub unsafe extern "C" fn module_step(state: *mut c_void) -> StepReturn {
    let s = &mut *(state as *mut State);
    let up = session_opened(s);
    if s.phase == WAITING && up && s.run_ms != 0 {
        s.phase = OPENED;
    }
    if s.phase == OPENED {
        begin(s);
    }
    if s.phase == RUNNING {
        run(s);
    }
    if s.phase == OVER {
        report(s);
    }
    // Never done: a finished producer would end the streams it feeds, and what
    // is under way on them with it.
    StepReturn::Continue
}

fluxor_rt::wasm_entry!();
