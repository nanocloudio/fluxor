//! switch_bank — a bank of up to 32 switches on GPIO pins, debounced and
//! sent together (`abi::contracts::input::switches`).
//!
//! Every pin is an input with the bank's pull. When any of them changes, and
//! once at the start, the whole bank goes out in one record; the debounce is
//! `debounce.rs`.
//!
//! WAKING. Where the platform watches pin edges, an edge steps the module,
//! and so does the end of a hold; at rest nothing does. Where it does not,
//! the pins are read on a window of half the hold, between
//! [`SAMPLE_MIN_US`] and [`SAMPLE_MAX_US`], so a change is seen well inside
//! the hold it has to last.
//!
//! **Params (from config):**
//! - `pins`: the GPIO of each switch, a list of up to 32 in bank order
//! - `pull`: none, up (default) or down
//! - `active_low`: 1 when a pressed switch pulls its pin low (default)
//! - `debounce_ms`: how long a change must hold, 0 to 1000 (default 5)
//! - `bank`: which bank the records name, 0 to 7 (default 0)

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;

use abi::contracts::hal::gpio::{edge, GET_LEVEL, SET_INPUT, WATCH_EDGE};
use abi::contracts::input::switches::{self, MAX_BANKS, MAX_PINS};
use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

#[path = "debounce.rs"]
pub mod debounce;

use debounce::Debounce;

const GPIO: u32 = abi::registry::gpio::ID as u32;

/// The hold when `debounce_ms` is not given.
const DEBOUNCE_MS: u16 = 5;
/// The window pins without an edge watch are read on.
const SAMPLE_MIN_US: u32 = 1_000;
const SAMPLE_MAX_US: u32 = 5_000;
/// In place of a watch: the pin's edges are not watched.
const UNWATCHED: i32 = i32::MIN;

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    out_chan: i32,
    /// How often to read the pins; 0 when their edges are watched.
    sample_us: u32,
    /// Each pin's claim and its edge watch.
    claims: [i32; MAX_PINS],
    watches: [i32; MAX_PINS],
    pins: [u8; MAX_PINS],
    count: u8,
    pull: u8,
    active_low: u8,
    bank: u8,
    debounce_ms: u16,
    debounce: Debounce,
}

mod params_def {
    use super::*;

    fluxor_rt::define_params! {
        State;

        1, pins, str, 0, max MAX_PINS
            => |s, d, len| { take_pins(s, d, len); };
        2, pull, u8, 1, enum { none=0, up=1, down=2 }
            => |s, d, len| { s.pull = p_u8(d, len, 0, 1); };
        3, active_low, u8, 1, range 0..=1
            => |s, d, len| { s.active_low = p_u8(d, len, 0, 1); };
        4, debounce_ms, u16, DEBOUNCE_MS, range 0..=1000
            => |s, d, len| { s.debounce_ms = p_u16(d, len, 0, DEBOUNCE_MS); };
        5, bank, u8, 0, max MAX_BANKS - 1
            => |s, d, len| { s.bank = p_u8(d, len, 0, 0); };
    }
}

/// Take the `pins` param, a byte a pin.
///
/// # Safety
/// `d` is valid for reads of `len` bytes.
unsafe fn take_pins(s: &mut State, d: *const u8, len: usize) {
    if len == 0 || len > MAX_PINS {
        return;
    }
    let given = core::slice::from_raw_parts(d, len);
    for (pin, &at) in s.pins.iter_mut().zip(given) {
        *pin = at;
    }
    s.count = len as u8;
}

fluxor_rt::module_facts! { state: State }

fn refuse(sys: &SyscallTable, why: &[u8], answer: i32) -> i32 {
    // SAFETY: logs the bytes of `why`.
    unsafe { dev_log(sys, 1, why.as_ptr(), why.len()) };
    answer
}

/// Watch both edges of the pin `claim` holds: the watch, or why there is
/// none.
fn watch_edges(sys: &SyscallTable, claim: i32) -> i32 {
    let mut arg = [edge::BOTH];
    // SAFETY: the op reads its one-byte record.
    unsafe {
        (sys.provider_call)(
            claim,
            WATCH_EDGE,
            arg.as_mut_ptr(),
            arg.len(),
            core::ptr::null_mut(),
            0,
        )
    }
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes, `syscalls` the kernel's syscall table, and `params`
/// the config TLV blob of `params_len` bytes (may be null when it is empty).
#[cfg_attr(not(feature = "host-test"), no_mangle)]
#[cfg_attr(not(feature = "host-test"), link_section = ".text.module_new")]
pub unsafe extern "C" fn module_new(
    _in_chan: i32,
    out_chan: i32,
    _ctrl_chan: i32,
    params: *const u8,
    params_len: usize,
    state: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    if syscalls.is_null() || state.is_null() {
        return abi::answer::INVALID;
    }
    if state_size < core::mem::size_of::<State>() {
        return abi::answer::NO_MEMORY;
    }
    // SAFETY: the caller's contract: `state` is `state_size` writable bytes,
    // zeroed by the loader, and the table lives as long as the module.
    let (s, sys) = unsafe {
        (
            &mut *(state as *mut State),
            &*(syscalls as *const SyscallTable),
        )
    };
    s.syscalls = sys;
    s.out_chan = out_chan;
    // SAFETY: `params_len` bytes at `params`; defaults alone without any.
    unsafe {
        if params.is_null() {
            params_def::set_defaults(s);
        } else {
            params_def::parse_tlv(s, params, params_len);
        }
    }

    let pins = s.pins;
    let pins = pins.get(..usize::from(s.count)).unwrap_or(&[]);
    if pins.is_empty() {
        return refuse(
            sys,
            b"[switch_bank] `pins` names no pin",
            abi::answer::INVALID,
        );
    }
    for (i, pin) in pins.iter().enumerate() {
        if pins.iter().take(i).any(|other| other == pin) {
            return refuse(
                sys,
                b"[switch_bank] `pins` names a pin twice",
                abi::answer::INVALID,
            );
        }
    }

    // Every pin's edges are watched, or none is: a bank that reads its pins on
    // a window keeps no watch another module could use.
    let mut watched = true;
    let handles = s.claims.iter_mut().zip(s.watches.iter_mut());
    for (&pin, (claim, watch)) in pins.iter().zip(handles) {
        let mut arg = [pin, s.pull];
        // SAFETY: the op reads its two-byte record.
        *claim = unsafe { (sys.provider_open)(GPIO, SET_INPUT, arg.as_mut_ptr(), arg.len()) };
        if *claim < 0 {
            return refuse(sys, b"[switch_bank] a pin was refused", *claim);
        }
        *watch = if watched {
            watch_edges(sys, *claim)
        } else {
            UNWATCHED
        };
        watched = *watch >= 0;
    }
    if !watched {
        for watch in s.watches.iter_mut().take(pins.len()) {
            if *watch >= 0 {
                // SAFETY: a watch made above, closed once.
                unsafe { (sys.provider_close)(*watch) };
                *watch = UNWATCHED;
            }
        }
    }

    let hold_us = u32::from(s.debounce_ms) * 1000;
    s.debounce = Debounce::new(hold_us);
    let half = (hold_us / 2).max(SAMPLE_MIN_US);
    s.sample_us = if watched { 0 } else { half.min(SAMPLE_MAX_US) };
    0
}

/// Read every pin: those pressed, and those with an edge since the last
/// time. `None` when a pin could not be read.
fn read_pins(s: &State, sys: &SyscallTable) -> Option<(u32, u32)> {
    let (mut pressed, mut edges) = (0u32, 0u32);
    let handles = s.claims.iter().zip(&s.watches);
    for (i, (&claim, &watch)) in handles.take(usize::from(s.count)).enumerate() {
        let pin = 1u32 << i;
        // The edge is taken before the level is read, so one that comes
        // after the reading steps the module again.
        // SAFETY: this module's own handles; neither op has a record.
        let level = unsafe {
            if watch >= 0 && dev_handle_poll(sys, watch, POLL_IN) > 0 {
                edges |= pin;
            }
            (sys.provider_call)(
                claim,
                GET_LEVEL,
                core::ptr::null_mut(),
                0,
                core::ptr::null_mut(),
                0,
            )
        };
        if level < 0 {
            return None;
        }
        if (level == 0) == (s.active_low != 0) {
            pressed |= pin;
        }
    }
    Some((pressed, edges))
}

/// Write the states owed, as far as the channel takes them. One it refuses
/// goes out when the channel drains, which steps this module.
fn send(s: &mut State, sys: &SyscallTable) {
    while let Some(state) = s.debounce.owed() {
        let record = switches::encode(&switches::Event {
            bank: s.bank,
            pins: s.count,
            state,
        });
        // SAFETY: writes from `record`, its whole length.
        let took = unsafe { (sys.channel_write)(s.out_chan, record.as_ptr(), record.len()) };
        if took != record.len() as i32 {
            return;
        }
        s.debounce.given(state);
    }
}

#[cfg_attr(not(feature = "host-test"), no_mangle)]
#[cfg_attr(not(feature = "host-test"), link_section = ".text.module_step")]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    if state.is_null() {
        return StepReturn::error(abi::answer::FAILED);
    }
    // SAFETY: the instance block `module_new` set up, which the kernel hands
    // to one step at a time.
    let s = unsafe { &mut *(state as *mut State) };
    if s.syscalls.is_null() {
        return StepReturn::error(abi::answer::FAILED);
    }
    // SAFETY: the table the kernel handed `module_new`, live for the
    // module's life.
    let sys = unsafe { &*s.syscalls };

    let mut within = match read_pins(s, sys) {
        Some((pressed, edges)) => {
            // SAFETY: reads the host's clock.
            let now_us = unsafe { dev_micros(sys) } as u32;
            s.debounce.read(pressed, edges, now_us)
        }
        // The pin is read again on the next window.
        None => Some(SAMPLE_MAX_US),
    };
    send(s, sys);
    if s.sample_us != 0 {
        within = Some(within.map_or(s.sample_us, |us| us.min(s.sample_us)));
    }
    if let Some(us) = within {
        // SAFETY: arms this module's own window.
        unsafe { dev_wake_in(sys, us) };
    }
    StepReturn::Continue
}

// Wasm entry-point wrappers — no-op on non-wasm targets. See
// `crates/fluxor-rt/src/wasm_entry.rs` for the wasm32 module_init_wasm /
// module_step_wasm definitions.
fluxor_rt::wasm_entry!();
