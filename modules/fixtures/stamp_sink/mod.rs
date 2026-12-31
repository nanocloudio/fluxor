//! stamp_sink: writes one row for every record of a `stamp_source` that
//! arrives, with the time it was read. See `manifest.toml` for the row.

#![no_std]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;
use fluxor_rt::*;

/// Type byte and length of a record or a row.
const FRAME_HDR: usize = 3;
/// A record's header: the frame's, its number and its two times.
const HEAD: usize = FRAME_HDR + 3 * 8;
/// The longest record it reads: the source's longest.
const RECORD_MAX: usize = 4096;

/// A row's type.
const MSG_ROW: u8 = 0x51;
const ROW_PAYLOAD: usize = 1 + 1 + 2 + 5 * 8;
const ROW: usize = FRAME_HDR + ROW_PAYLOAD;

/// The record's first byte names another channel.
const OTHER_CHANNEL: u8 = 1 << 0;
/// A byte of the record is not the one the source wrote.
const OTHER_BYTES: u8 = 1 << 1;
/// The record is shorter than a header.
const SHORT: u8 = 1 << 2;

/// Records one step reads at most.
const RECORDS_PER_STEP: usize = 32;

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    records: i32,
    rows: i32,
    channel: u8,
    /// `row` holds one that is not written yet.
    owed: bool,
    row: [u8; ROW],
    record: [u8; RECORD_MAX],
}

mod params_def {
    use super::{p_u8, State};

    fluxor_rt::define_params! {
        State;

        1, channel, u8, 0
            => |s, d, len| { s.channel = p_u8(d, len, 0, 0); };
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
        s.records = in_chan;
        s.rows = out_chan;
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

/// The eight bytes of `b` at `at`; zeros past its end.
fn eight(b: &[u8], at: usize) -> [u8; 8] {
    let mut v = [0u8; 8];
    for (d, s) in v.iter_mut().zip(b.iter().skip(at)) {
        *d = *s;
    }
    v
}

/// The length of the record at the head of the input once all of it is there;
/// 0 while it is not. A channel may bring one in pieces.
unsafe fn waiting(s: &mut State) -> usize {
    let sys = &*s.syscalls;
    let mut head = [0u8; FRAME_HDR];
    if (sys.channel_peek)(s.records, head.as_mut_ptr(), FRAME_HDR) < FRAME_HDR as i32 {
        return 0;
    }
    let [_, lo, hi] = head;
    let total = FRAME_HDR + usize::from(u16::from_le_bytes([lo, hi]));
    let Some(record) = s.record.get_mut(..total) else {
        // Longer than any the source makes: the caller faults on it.
        return total;
    };
    if (sys.channel_peek)(s.records, record.as_mut_ptr(), total) < total as i32 {
        return 0;
    }
    total
}

/// What is wrong with `record`, which came on `channel`: the row's flags.
fn judge(record: &[u8], channel: u8) -> u8 {
    let mut flags = 0;
    if record.first() != Some(&channel) {
        flags |= OTHER_CHANNEL;
    }
    let [number, ..] = eight(record, FRAME_HDR);
    let mut fill = record.iter().enumerate().skip(HEAD);
    if !fill.all(|(i, b)| *b == number.wrapping_add(i as u8)) {
        flags |= OTHER_BYTES;
    }
    flags
}

/// Make the row of the record in `s.record`, `total` bytes of it, read now.
unsafe fn make_row(s: &mut State, total: usize) {
    let sys = &*s.syscalls;
    let calendar_ms = dev_unix_millis(sys);
    let clock_us = dev_micros(sys);
    let mut record: &[u8] = &[];
    let mut flags = SHORT;
    if total >= HEAD {
        record = s.record.get(..total).unwrap_or(&[]);
        flags = judge(record, s.channel);
    }
    let row = &mut s.row;
    put(row, 0, &[MSG_ROW, ROW_PAYLOAD as u8, 0, s.channel, flags]);
    put(row, 5, &(total as u16).to_le_bytes());
    put(row, 7, &eight(record, FRAME_HDR));
    put(row, 15, &eight(record, FRAME_HDR + 8));
    put(row, 23, &eight(record, FRAME_HDR + 16));
    put(row, 31, &calendar_ms.to_le_bytes());
    put(row, 39, &clock_us.to_le_bytes());
}

const _: () = assert!(ROW == 39 + 8);

/// Write the row that is owed; false while the output has no room for it.
unsafe fn write_row(s: &mut State) -> bool {
    let sys = &*s.syscalls;
    if (sys.channel_write)(s.rows, s.row.as_ptr(), ROW) != ROW as i32 {
        return false;
    }
    s.owed = false;
    true
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the instance block this module's
/// `module_new` initialised, live and exclusively this module's for the call.
#[no_mangle]
#[link_section = ".text.module_step"]
pub unsafe extern "C" fn module_step(state: *mut c_void) -> StepReturn {
    let s = &mut *(state as *mut State);
    for _ in 0..RECORDS_PER_STEP {
        if s.owed && !write_row(s) {
            // The output draining steps this module again.
            return StepReturn::Continue;
        }
        let total = waiting(s);
        if total == 0 {
            return StepReturn::Continue;
        }
        if total > RECORD_MAX {
            let m = b"[stamp_sink] a record longer than any source makes";
            dev_log(&*s.syscalls, 1, m.as_ptr(), m.len());
            return StepReturn::error(abi::answer::OVERFLOW);
        }
        make_row(s, total);
        s.owed = true;
        ((*s.syscalls).channel_discard)(s.records, total);
    }
    dev_wake_self(&*s.syscalls);
    StepReturn::Continue
}

fluxor_rt::wasm_entry!();
