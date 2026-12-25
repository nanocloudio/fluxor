//! RP1's header pins, GPIO 0 to 27, as the `gpio` contract
//! (`abi::contracts::hal::gpio`).
//!
//! A module claims a pin, and no other may touch it until the claim is
//! closed or the module goes. A claimed pin is the registered I/O block's
//! (SYS_RIO), whose set and clear aliases change one pin without a read of
//! the others; a pin's own pad and control registers are written by its
//! holder alone. So calls from any core need no lock.
//!
//! RP1 raises no pin interrupt this kernel routes, so `WATCH_EDGE` answers
//! `UNKNOWN_OP`, and a driver reads its pins on a window instead.
//!
//! The registers are reached through [`Registers`], so a host test drives
//! the contract over a model of them.

use crate::abi::contracts::hal::gpio as op;
use crate::arch::atomic::{AtomicU16, AtomicU8, Ordering};
use crate::kernel::exec::scheduler::{ModuleId, NO_MODULE};
use crate::kernel::sys::answer;

/// Pins of bank 0, which the header brings out.
pub const PINS: usize = 28;

/// RP1's peripheral registers, by their offset in its aperture.
pub trait Registers {
    fn read(&self, offset: usize) -> u32;
    fn write(&self, offset: usize, value: u32);
}

/// Pin 0's control register, and from one pin's to the next.
const CTRL: usize = 0xd_0004;
const CTRL_STRIDE: usize = 8;
/// The registered I/O block of bank 0, a bit a pin, and its aliases that set
/// and clear the bits written.
const RIO: usize = 0xe_0000;
const RIO_OUT: usize = 0x00;
const RIO_OE: usize = 0x04;
const RIO_IN: usize = 0x08;
const SET: usize = 0x2000;
const CLR: usize = 0x3000;
/// Pin 0's pad; the bank's voltage select is ahead of it.
const PAD: usize = 0xf_0004;
const PAD_STRIDE: usize = 4;

/// What drives a pin: its function, and overrides of its output, its output
/// enable and its input, none of them in force at 0.
const CTRL_FUNCTION: u32 = 0x1f;
const CTRL_OVERRIDES: u32 = 0x3_f000;
const FUNCTION_RIO: u32 = 5;

const PAD_PULL_DOWN: u32 = 1 << 2;
const PAD_PULL_UP: u32 = 1 << 3;
const PAD_INPUT_ENABLE: u32 = 1 << 6;
const PAD_OUTPUT_DISABLE: u32 = 1 << 7;

/// What a pin is, as `SET_MODE` numbers it: neither until it is made one.
const MODE_NONE: u8 = 0;
const MODE_INPUT: u8 = 1;
const MODE_OUTPUT: u8 = 2;

/// Bank 0, and who holds each pin.
pub struct Bank<R> {
    regs: R,
    /// Pins no module may claim, a bit each.
    reserved: u32,
    owner: [AtomicU16; PINS],
    mode: [AtomicU8; PINS],
}

impl<R: Registers> Bank<R> {
    pub const fn new(regs: R, reserved: u32) -> Bank<R> {
        Bank {
            regs,
            reserved,
            owner: [const { AtomicU16::new(NO_MODULE) }; PINS],
            mode: [const { AtomicU8::new(MODE_NONE) }; PINS],
        }
    }

    /// One op of the contract from module `me`. `handle` is the pin a claim
    /// names.
    pub fn dispatch(&self, me: ModuleId, handle: i32, opcode: u32, arg: &[u8]) -> i32 {
        match (opcode, arg) {
            (op::CLAIM, &[pin, ..]) => self.claim(me, pin),
            (op::SET_INPUT, &[pin, pull, ..]) => {
                self.open(me, pin, |pin| match self.pull(pin, pull) {
                    0 => self.set_mode(pin, MODE_INPUT, false),
                    refused => refused,
                })
            }
            // An output starts high.
            (op::SET_OUTPUT, &[pin, ..]) => {
                self.open(me, pin, |pin| self.set_mode(pin, MODE_OUTPUT, true))
            }
            (op::WATCH_EDGE, _) => answer::UNKNOWN_OP,
            (op::CLAIM | op::SET_INPUT | op::SET_OUTPUT, _) => answer::INVALID,
            _ => match self.held(me, handle) {
                Some(pin) => self.on_pin(pin, opcode, arg),
                None => answer::INVALID,
            },
        }
    }

    /// Let go of every pin `module` holds.
    pub fn release_owned_by(&self, module: ModuleId) {
        for pin in 0..PINS {
            if self.held(module, pin as i32).is_some() {
                self.release(pin);
            }
        }
    }

    fn on_pin(&self, pin: usize, opcode: u32, arg: &[u8]) -> i32 {
        let mode = self.mode[pin].load(Ordering::Acquire);
        match (opcode, arg) {
            (op::RELEASE, _) => self.release(pin),
            (op::SET_MODE, &[mode, level, ..]) => self.set_mode(pin, mode, level != 0),
            (op::SET_PULL, &[pull, ..]) => self.pull(pin, pull),
            (op::SET_LEVEL, &[level, ..]) if mode == MODE_OUTPUT => {
                self.rio(RIO_OUT, pin, level != 0);
                0
            }
            (op::GET_LEVEL, _) if mode == MODE_INPUT => {
                ((self.regs.read(RIO + RIO_IN) >> pin) & 1) as i32
            }
            (op::SET_LEVEL, &[_, ..]) | (op::GET_LEVEL, _) => answer::WRONG_MODE,
            (op::SET_MODE | op::SET_PULL | op::SET_LEVEL, _) => answer::INVALID,
            _ => answer::UNKNOWN_OP,
        }
    }

    /// The pin `handle` names, when `me` holds it.
    fn held(&self, me: ModuleId, handle: i32) -> Option<usize> {
        let pin = usize::try_from(handle).ok()?;
        let owner = self.owner.get(pin)?.load(Ordering::Acquire);
        (me != NO_MODULE && owner == me).then_some(pin)
    }

    /// Hold `pin` for `me`: the pin, `RETRY` while another holds it.
    fn claim(&self, me: ModuleId, pin: u8) -> i32 {
        let Some(owner) = self.owner.get(usize::from(pin)) else {
            crate::error!("[gpio] pin {pin} is past the header's {PINS}");
            return answer::INVALID;
        };
        if (self.reserved >> pin) & 1 != 0 || me == NO_MODULE {
            crate::error!("[gpio] pin {pin} is not a module's to claim");
            return answer::DENIED;
        }
        if owner
            .compare_exchange(NO_MODULE, me, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            crate::warn!("[gpio] pin {pin} already claimed");
            return answer::RETRY;
        }
        i32::from(pin)
    }

    /// Claim `pin` and set it up, or leave it free.
    fn open(&self, me: ModuleId, pin: u8, set_up: impl FnOnce(usize) -> i32) -> i32 {
        let handle = self.claim(me, pin);
        if handle < 0 {
            return handle;
        }
        match set_up(usize::from(pin)) {
            0 => handle,
            refused => {
                self.release(usize::from(pin));
                refused
            }
        }
    }

    /// Stop driving `pin` and free it.
    fn release(&self, pin: usize) -> i32 {
        self.rio(RIO_OE, pin, false);
        self.mode[pin].store(MODE_NONE, Ordering::Release);
        self.owner[pin].store(NO_MODULE, Ordering::Release);
        0
    }

    /// Make `pin` an input, or an output at `level`. The direction and the
    /// level are set before the pin is handed to them, so an output never
    /// starts at the wrong one.
    fn set_mode(&self, pin: usize, mode: u8, level: bool) -> i32 {
        match mode {
            MODE_INPUT => {}
            MODE_OUTPUT => self.rio(RIO_OUT, pin, level),
            _ => return answer::INVALID,
        }
        self.rio(RIO_OE, pin, mode == MODE_OUTPUT);
        self.modify(PAD + PAD_STRIDE * pin, PAD_OUTPUT_DISABLE, PAD_INPUT_ENABLE);
        self.modify(
            CTRL + CTRL_STRIDE * pin,
            CTRL_FUNCTION | CTRL_OVERRIDES,
            FUNCTION_RIO,
        );
        self.mode[pin].store(mode, Ordering::Release);
        0
    }

    /// Pull `pin` up (1), down (2) or neither way.
    fn pull(&self, pin: usize, pull: u8) -> i32 {
        let bits = match pull {
            0 => 0,
            1 => PAD_PULL_UP,
            2 => PAD_PULL_DOWN,
            _ => return answer::INVALID,
        };
        self.modify(PAD + PAD_STRIDE * pin, PAD_PULL_UP | PAD_PULL_DOWN, bits);
        0
    }

    fn rio(&self, register: usize, pin: usize, on: bool) {
        let alias = if on { SET } else { CLR };
        self.regs.write(RIO + register + alias, 1 << pin);
    }

    fn modify(&self, offset: usize, clear: u32, set: u32) {
        self.regs
            .write(offset, (self.regs.read(offset) & !clear) | set);
    }
}
