//! touch_gamepad_overlay: an on-screen virtual gamepad. Reads
//! `input::pointer` records on `events_in` and writes `input::gamepad`
//! `MSG_STATE` records on `events_out`: touch contacts that land in a
//! region become W3C-standard gamepad button presses. The runtime shell
//! renders the visual overlay (DPAD + face-button divs) from the same
//! region table this module hit-tests against
//! (`runtime.html::TOUCH_OVERLAY_REGIONS`; a tools test holds the two
//! equal).
//!
//! Multi-touch: each active pointer owns the buttons it activated on DOWN.
//! Releasing that pointer (UP/CANCEL) clears only its bits, leaving other
//! simultaneous touches intact: a thumb on DPAD-up and a thumb on A give
//! `button_bits = (1<<BTN_DPAD_UP) | (1<<BTN_A)`.
//!
//! The region table is laid out for a 960×540 surface: DPAD cross on the
//! left, face-button diamond on the right, START / SELECT centred at top.

#![no_std]

use core::ffi::c_void;

use abi::contracts::input::{gamepad, pointer};
use abi::SyscallTable;
use fluxor_abi as abi;
use fluxor_rt::*;

/// Concurrent active pointers tracked: 8 covers every realistic
/// multi-touch device.
const MAX_ACTIVE_POINTERS: usize = 8;

/// The button bit of each region, from `input::gamepad`.
mod btn {
    use super::gamepad;
    pub const A: u8 = gamepad::BTN_A;
    pub const B: u8 = gamepad::BTN_B;
    pub const X: u8 = gamepad::BTN_X;
    pub const Y: u8 = gamepad::BTN_Y;
    pub const L1: u8 = gamepad::BTN_L1;
    pub const R1: u8 = gamepad::BTN_R1;
    pub const SELECT: u8 = gamepad::BTN_SELECT;
    pub const START: u8 = gamepad::BTN_START;
    pub const DPAD_UP: u8 = gamepad::BTN_DPAD_UP;
    pub const DPAD_DOWN: u8 = gamepad::BTN_DPAD_DOWN;
    pub const DPAD_LEFT: u8 = gamepad::BTN_DPAD_LEFT;
    pub const DPAD_RIGHT: u8 = gamepad::BTN_DPAD_RIGHT;
}

/// `(button_index, x, y, w, h)` — a single hit region.
#[derive(Clone, Copy)]
struct Region {
    btn: u8,
    x: u16,
    y: u16,
    w: u16,
    h: u16,
}

impl Region {
    fn contains(&self, px: i16, py: i16) -> bool {
        let (px, py) = (px as i32, py as i32);
        let (x, y) = (self.x as i32, self.y as i32);
        px >= x && px < x + self.w as i32 && py >= y && py < y + self.h as i32
    }
}

/// The layout for a 960×540 surface. L1 / R1 are bumper strips along the
/// top corners. The skip attr keeps the one-line-per-region layout intact:
/// the tools test reads the mapping back from that exact shape.
#[rustfmt::skip]
const REGIONS: &[Region] = &[
    // DPAD cross — left thumb. Centred at (130, 380), 60×60 cells.
    Region { btn: btn::DPAD_UP,    x: 100, y: 290, w: 60, h: 60 },
    Region { btn: btn::DPAD_LEFT,  x:  40, y: 350, w: 60, h: 60 },
    Region { btn: btn::DPAD_RIGHT, x: 160, y: 350, w: 60, h: 60 },
    Region { btn: btn::DPAD_DOWN,  x: 100, y: 410, w: 60, h: 60 },
    // Face-button diamond — right thumb. Centred at (830, 380).
    Region { btn: btn::Y,          x: 800, y: 290, w: 60, h: 60 },
    Region { btn: btn::X,          x: 740, y: 350, w: 60, h: 60 },
    Region { btn: btn::B,          x: 860, y: 350, w: 60, h: 60 },
    Region { btn: btn::A,          x: 800, y: 410, w: 60, h: 60 },
    // Bumpers along top.
    Region { btn: btn::L1,         x:   0, y:   0, w: 200, h: 40 },
    Region { btn: btn::R1,         x: 760, y:   0, w: 200, h: 40 },
    // Centre top: SELECT (left of start), START (right).
    Region { btn: btn::SELECT,     x: 380, y:  10, w:  90, h: 30 },
    Region { btn: btn::START,      x: 490, y:  10, w:  90, h: 30 },
];

/// An active pointer; `id == -1` is a free slot.
#[derive(Clone, Copy)]
struct ActivePointer {
    id: i16,
    bits: u16,
}

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    in_chan: i32,
    out_chan: i32,
    active: [ActivePointer; MAX_ACTIVE_POINTERS],
    /// The composite button bits last written: a new MSG_STATE goes out only
    /// when this changes.
    last_bits: u16,
}

fluxor_rt::module_facts! { state: State }

/// The button bit a pointer at (x, y) lands in, or 0 outside every region.
fn region_bit(x: i16, y: i16) -> u16 {
    REGIONS
        .iter()
        .find(|r| r.contains(x, y))
        .map_or(0, |r| 1u16 << r.btn)
}

#[no_mangle]
#[link_section = ".text.module_init"]
pub extern "C" fn module_init(_syscalls: *const c_void) {}

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes and `syscalls` the kernel's syscall table.
#[no_mangle]
#[link_section = ".text.module_new"]
pub unsafe extern "C" fn module_new(
    in_chan: i32,
    out_chan: i32,
    _ctrl_chan: i32,
    _params: *const u8,
    _params_len: usize,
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
    // SAFETY: the caller's contract: `state` is `state_size` writable bytes.
    unsafe {
        core::ptr::write(
            state as *mut State,
            State {
                syscalls: syscalls as *const SyscallTable,
                in_chan,
                out_chan,
                active: [ActivePointer { id: -1, bits: 0 }; MAX_ACTIVE_POINTERS],
                last_bits: 0,
            },
        )
    };
    0
}

#[no_mangle]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    // SAFETY: the state `module_new` built, the step's alone for its duration.
    let s = unsafe { &mut *(state as *mut State) };
    if s.in_chan < 0 || s.out_chan < 0 {
        return StepReturn::Continue;
    }
    // SAFETY: the syscall table the kernel handed `module_new`.
    let sys = unsafe { &*s.syscalls };

    // Every pointer record the producer has queued: one a DOM event, so many
    // pile up in a burst.
    let mut rec = [0u8; pointer::EVENT_SIZE];
    loop {
        // SAFETY: `rec` is EVENT_SIZE writable bytes.
        let n = unsafe { (sys.channel_read)(s.in_chan, rec.as_mut_ptr(), rec.len()) };
        if n <= 0 {
            break;
        }
        if n as usize != pointer::EVENT_SIZE || rec[0] != pointer::MSG_EVENT {
            continue;
        }
        let pointer_id = rec[1] as i16;
        let kind = rec[2];
        let x = i16::from_le_bytes([rec[8], rec[9]]);
        let y = i16::from_le_bytes([rec[10], rec[11]]);
        match kind {
            pointer::KIND_DOWN => {
                let bits = region_bit(x, y);
                if let Some(p) = s.active.iter_mut().find(|p| p.id < 0) {
                    *p = ActivePointer {
                        id: pointer_id,
                        bits,
                    };
                }
            }
            // Track-through: a pointer dragged between regions moves its bit
            // with it, so a thumb slides from DPAD-left to DPAD-up without
            // lifting.
            pointer::KIND_MOVE => {
                if let Some(p) = s.active.iter_mut().find(|p| p.id == pointer_id) {
                    p.bits = region_bit(x, y);
                }
            }
            pointer::KIND_UP | pointer::KIND_CANCEL => {
                if let Some(p) = s.active.iter_mut().find(|p| p.id == pointer_id) {
                    *p = ActivePointer { id: -1, bits: 0 };
                }
            }
            _ => {}
        }
    }

    let bits = s
        .active
        .iter()
        .filter(|p| p.id >= 0)
        .fold(0u16, |acc, p| acc | p.bits);
    if bits != s.last_bits {
        // MSG_STATE: msg_type, pad×3, gamepad_id 0 (virtual), connected,
        // button_bits, four zero axes (a touch overlay has no sticks).
        let mut out = [0u8; gamepad::EVENT_SIZE];
        out[0] = gamepad::MSG_STATE;
        out[5] = 1;
        out[6..8].copy_from_slice(&bits.to_le_bytes());
        // A refused write leaves `last_bits` behind, so the state goes out on
        // a later step.
        // SAFETY: `out` is EVENT_SIZE readable bytes.
        if unsafe { (sys.channel_write)(s.out_chan, out.as_ptr(), out.len()) } == out.len() as i32 {
            s.last_bits = bits;
        }
    }
    StepReturn::Continue
}

fluxor_rt::wasm_entry!();
