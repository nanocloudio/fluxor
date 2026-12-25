// Contract: input::switches — a bank of switches read together.
//
// Layer: contracts/input (public, stable).
//
// One driver debounces up to 32 pins and sends the whole bank in one record
// when any of them changes, and once when it starts. `input::button` stays
// the surface of a single button; a bank is what a panel of them is wired
// to.
//
// Record (fixed 8 bytes, little-endian):
//
//   [0]     msg    MSG_STATE
//   [1]     bank   which bank, 0..MAX_BANKS-1: the driver's `bank` param
//   [2]     pins   how many pins the bank has, 1..=MAX_PINS
//   [3]     0
//   [4..8]  state  u32  bit i: pin i is pressed. Bits at or past `pins`
//                       are zero
//
// Pressed is the driver's reading of its wiring (`active_low`), never a
// line level. A pin is named by its place in the bank, not by the GPIO it
// is on.

use crate::wire::le;

/// Whole-record bytes, for stride reads.
pub const EVENT_SIZE: usize = 8;

/// Byte offsets of the record's fields.
pub const OFF_MSG: usize = 0;
pub const OFF_BANK: usize = 1;
pub const OFF_PINS: usize = 2;
pub const OFF_RESERVED: usize = 3;
pub const OFF_STATE: usize = 4;

/// The bank's debounced state.
pub const MSG_STATE: u8 = 0x01;

/// Pins one bank holds.
pub const MAX_PINS: usize = 32;
/// Banks a graph can tell apart.
pub const MAX_BANKS: usize = 8;

/// One record, by field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Event {
    pub bank: u8,
    pub pins: u8,
    pub state: u32,
}

/// The state bits a bank of `pins` pins can set.
const fn mask(pins: u8) -> u32 {
    if pins as usize >= MAX_PINS {
        u32::MAX
    } else {
        (1 << pins) - 1
    }
}

/// Read a record. `None` for another message type, a bank or a pin count
/// out of range, a set reserved byte, or a bit past the bank's pins.
pub const fn decode(b: &[u8; EVENT_SIZE]) -> Option<Event> {
    let event = Event {
        bank: b[OFF_BANK],
        pins: b[OFF_PINS],
        state: le::read_u32(b, OFF_STATE),
    };
    if b[OFF_MSG] != MSG_STATE
        || b[OFF_RESERVED] != 0
        || event.bank as usize >= MAX_BANKS
        || event.pins == 0
        || event.pins as usize > MAX_PINS
        || event.state & !mask(event.pins) != 0
    {
        return None;
    }
    Some(event)
}

/// The record for `event`; bits past its pins are left out.
pub const fn encode(event: &Event) -> [u8; EVENT_SIZE] {
    let s = (event.state & mask(event.pins)).to_le_bytes();
    [MSG_STATE, event.bank, event.pins, 0, s[0], s[1], s[2], s[3]]
}

const _: () = assert!(OFF_MSG == 0);
const _: () = assert!(OFF_MSG + 1 == OFF_BANK);
const _: () = assert!(OFF_BANK + 1 == OFF_PINS);
const _: () = assert!(OFF_PINS + 1 == OFF_RESERVED);
const _: () = assert!(OFF_RESERVED + 1 == OFF_STATE);
const _: () = assert!(OFF_STATE + 4 == EVENT_SIZE);
