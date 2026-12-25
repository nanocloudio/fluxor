// Contract: input::gamepad — Gamepad event surface.
//
// Layer: contracts/input (public, stable).
//
// Wire shape modelled on the W3C Gamepad API: up to 16 digital
// buttons + up to 4 analog axes per device, the centre button and
// the triggers' travel beside them, plus connection metadata.
// Producers include a host provider reading the host's input devices, the
// browser's Gamepad API (wasm_browser_gamepad), and a document that draws a
// pad.
//
// Consumers (a binder, a UI) read from any channel with this contract —
// same wire shape regardless of which producer is on the other end.
//
// A producer reports a pad in the standard layout: one whose device
// numbers its buttons otherwise is remapped before it is sent, and one that
// cannot be is reported as `MAPPING_LEGACY`.
//
// A producer sends a record on every change and nothing in between: a
// local ring loses no record, so what a pad last said is what it holds.
// One that loses the pad, or can no longer read it, sends a state with
// nothing held.
//
// Frame format (uniform per opcode for cheap dispatch):
//   [msg_type: u8] [pad: u8] [pad: u16 LE] [payload: 12 bytes]
//
// Total event = 16 bytes. Aligned to 4-byte boundary for cheap
// channel reads. Padding lets future opcodes grow without bumping
// the framing.

/// Total event size in bytes including header. Fixed-width so
/// consumers can stride channel reads without parsing.
use crate::wire::le;

pub const EVENT_SIZE: usize = 16;

/// Byte offsets shared by every record: the message type, and the slot the
/// record is about, which is the first payload byte of each.
pub const OFF_MSG_TYPE: usize = 0;
pub const OFF_GAMEPAD_ID: usize = 4;
/// Byte offsets of the `MSG_STATE` and `MSG_CONNECTION` payload fields.
pub const OFF_CONNECTED: usize = 5;
pub const OFF_BUTTON_BITS: usize = 6;
pub const OFF_AXIS_LX: usize = 8;
pub const OFF_AXIS_LY: usize = 10;
pub const OFF_AXIS_RX: usize = 12;
pub const OFF_AXIS_RY: usize = 14;
pub const OFF_MAPPING: usize = 6;
pub const OFF_VENDOR_ID: usize = 8;
pub const OFF_PRODUCT_ID: usize = 10;
/// Byte offsets of the `MSG_STATE_EXT` payload fields.
pub const OFF_BUTTON_BITS_EXT: usize = 6;
pub const OFF_L2: usize = 8;
pub const OFF_R2: usize = 10;
/// Byte offsets of the `CMD_RUMBLE` payload fields.
pub const OFF_EFFECT_KIND: usize = 5;
pub const OFF_DURATION_MS: usize = 6;
pub const OFF_STRONG: usize = 8;
pub const OFF_WEAK: usize = 9;

// ── Downstream: producer → consumer ──────────────────────────────────

/// Full gamepad state snapshot, sent when any of it has changed. There is
/// no idle snapshot: a pad at rest sends nothing and wakes nothing.
///
/// Payload (12 bytes):
///   [gamepad_id:    u8]      slot, 0..MAX_GAMEPADS-1
///   [connected:     u8]      1 = connected, 0 = disconnected
///   [button_bits:   u16 LE]  bit i = button[i] pressed (W3C ordering)
///   [axis_lx:       i16 LE]  left stick X,    -32768..32767
///   [axis_ly:       i16 LE]  left stick Y
///   [axis_rx:       i16 LE]  right stick X
///   [axis_ry:       i16 LE]  right stick Y
pub const MSG_STATE: u8 = 0x01;

/// Connection change. Sent immediately on attach/detach in addition
/// to whatever MSG_STATE the producer would emit on the next tick.
///
/// Payload (12 bytes):
///   [gamepad_id:    u8]
///   [connected:     u8]      1 = newly attached, 0 = detached
///   [mapping:       u8]      W3C "mapping" enum: 0 = standard, 1 = legacy
///   [pad:           u8]
///   [vendor_id:     u16 LE]  USB VID, or 0 for browser-virtualised
///   [product_id:    u16 LE]  USB PID, or 0 ditto
///   [pad:           u32 LE]
pub const MSG_CONNECTION: u8 = 0x02;

/// The rest of a pad's state: buttons past the sixteen of `MSG_STATE`, and
/// how far the triggers are pulled. Sent when any of it has changed, beside
/// the `MSG_STATE` that carries the triggers' digital bits.
///
/// Payload (12 bytes):
///   [gamepad_id:      u8]
///   [connected:       u8]      as in MSG_STATE
///   [button_bits_ext: u16 LE]  bit i = button[16 + i] pressed; BTN_CENTRE
///                              is bit 0
///   [l2:              u16 LE]  left trigger, 0..=32767
///   [r2:              u16 LE]  right trigger
///   [pad:             u32 LE]
pub const MSG_STATE_EXT: u8 = 0x03;

// ── Upstream: consumer → producer ────────────────────────────────────

/// Rumble / haptic effect, on a pad producer's `feedback` input. Optional
/// capability; producers MAY ignore it (a pad without motors, a browser
/// without the API). A producer whose `feedback` input closes stops every
/// pad's motors.
///
/// Payload (12 bytes):
///   [gamepad_id:    u8]
///   [effect_kind:   u8]      0 = stop, 1 = dual-rumble
///   [duration_ms:   u16 LE]  effect length; 0 = until the next command for
///                            the pad
///   [strong:        u8]      0..255, low-frequency motor amplitude
///   [weak:          u8]      0..255, high-frequency motor amplitude
///   [pad:           u8 * 6]
pub const CMD_RUMBLE: u8 = 0x80;

// ── W3C standard button mapping ──────────────────────────────────────
// Bit positions in MSG_STATE.button_bits. Matches the W3C "standard"
// mapping byte-for-byte so wasm_browser_gamepad can blit the
// browser's button array directly.

pub const BTN_A: u8 = 0; // bottom face button
pub const BTN_B: u8 = 1; // right face button
pub const BTN_X: u8 = 2; // left face button
pub const BTN_Y: u8 = 3; // top face button
pub const BTN_L1: u8 = 4; // left shoulder
pub const BTN_R1: u8 = 5; // right shoulder
pub const BTN_L2: u8 = 6; // left trigger (digital threshold)
pub const BTN_R2: u8 = 7; // right trigger (digital threshold)
pub const BTN_SELECT: u8 = 8; // back / select
pub const BTN_START: u8 = 9; // start / pause
pub const BTN_L3: u8 = 10; // left stick click
pub const BTN_R3: u8 = 11; // right stick click
pub const BTN_DPAD_UP: u8 = 12;
pub const BTN_DPAD_DOWN: u8 = 13;
pub const BTN_DPAD_LEFT: u8 = 14;
pub const BTN_DPAD_RIGHT: u8 = 15;
/// The centre (home, guide) button: W3C index 16, bit 0 of
/// `MSG_STATE_EXT.button_bits_ext`.
pub const BTN_CENTRE: u8 = 16;
/// A trigger pulled all the way.
pub const TRIGGER_MAX: u16 = 32_767;

/// `CMD_RUMBLE.effect_kind`.
pub const EFFECT_STOP: u8 = 0;
pub const EFFECT_DUAL_RUMBLE: u8 = 1;

// ── Producer capacity ────────────────────────────────────────────────

/// Maximum gamepad slots per producer. Matches the Web Gamepad API's
/// `navigator.getGamepads()` ceiling and is plenty for hardware
/// targets — USB-HID can drive 4 simultaneous devices comfortably,
/// the rest of the slots are headroom for hot-plug churn.
pub const MAX_GAMEPADS: usize = 4;

// ── Mapping kinds (MSG_CONNECTION.mapping) ───────────────────────────

pub const MAPPING_STANDARD: u8 = 0;
pub const MAPPING_LEGACY: u8 = 1;

// ── Records by field ─────────────────────────────────────────────────

/// One record, by field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// `MSG_STATE`: a slot's buttons and axes.
    State {
        gamepad_id: u8,
        connected: bool,
        button_bits: u16,
        axis_lx: i16,
        axis_ly: i16,
        axis_rx: i16,
        axis_ry: i16,
    },
    /// `MSG_CONNECTION`: a slot attached or detached.
    Connection {
        gamepad_id: u8,
        connected: bool,
        mapping: u8,
        vendor_id: u16,
        product_id: u16,
    },
    /// `MSG_STATE_EXT`: a slot's further buttons and trigger travel.
    StateExt {
        gamepad_id: u8,
        connected: bool,
        button_bits_ext: u16,
        l2: u16,
        r2: u16,
    },
    /// `CMD_RUMBLE`: a haptic effect for a slot.
    Rumble {
        gamepad_id: u8,
        effect_kind: u8,
        duration_ms: u16,
        strong: u8,
        weak: u8,
    },
}

/// Read a record. `None` for a message type this contract does not
/// allocate, or a slot at or past `MAX_GAMEPADS`.
pub const fn decode(b: &[u8; EVENT_SIZE]) -> Option<Event> {
    let gamepad_id = b[OFF_GAMEPAD_ID];
    if gamepad_id as usize >= MAX_GAMEPADS {
        return None;
    }
    match b[OFF_MSG_TYPE] {
        MSG_STATE => Some(Event::State {
            gamepad_id,
            connected: b[OFF_CONNECTED] != 0,
            button_bits: le::read_u16(b, OFF_BUTTON_BITS),
            axis_lx: le::read_i16(b, OFF_AXIS_LX),
            axis_ly: le::read_i16(b, OFF_AXIS_LY),
            axis_rx: le::read_i16(b, OFF_AXIS_RX),
            axis_ry: le::read_i16(b, OFF_AXIS_RY),
        }),
        MSG_CONNECTION => Some(Event::Connection {
            gamepad_id,
            connected: b[OFF_CONNECTED] != 0,
            mapping: b[OFF_MAPPING],
            vendor_id: le::read_u16(b, OFF_VENDOR_ID),
            product_id: le::read_u16(b, OFF_PRODUCT_ID),
        }),
        MSG_STATE_EXT => Some(Event::StateExt {
            gamepad_id,
            connected: b[OFF_CONNECTED] != 0,
            button_bits_ext: le::read_u16(b, OFF_BUTTON_BITS_EXT),
            l2: le::read_u16(b, OFF_L2),
            r2: le::read_u16(b, OFF_R2),
        }),
        CMD_RUMBLE => Some(Event::Rumble {
            gamepad_id,
            effect_kind: b[OFF_EFFECT_KIND],
            duration_ms: le::read_u16(b, OFF_DURATION_MS),
            strong: b[OFF_STRONG],
            weak: b[OFF_WEAK],
        }),
        _ => None,
    }
}

/// The record for `event`.
pub const fn encode(event: &Event) -> [u8; EVENT_SIZE] {
    let mut b = [0u8; EVENT_SIZE];
    match *event {
        Event::State {
            gamepad_id,
            connected,
            button_bits,
            axis_lx,
            axis_ly,
            axis_rx,
            axis_ry,
        } => {
            b[OFF_MSG_TYPE] = MSG_STATE;
            b[OFF_GAMEPAD_ID] = gamepad_id;
            b[OFF_CONNECTED] = connected as u8;
            le::put_u16(&mut b, OFF_BUTTON_BITS, button_bits);
            le::put_u16(&mut b, OFF_AXIS_LX, axis_lx as u16);
            le::put_u16(&mut b, OFF_AXIS_LY, axis_ly as u16);
            le::put_u16(&mut b, OFF_AXIS_RX, axis_rx as u16);
            le::put_u16(&mut b, OFF_AXIS_RY, axis_ry as u16);
        }
        Event::Connection {
            gamepad_id,
            connected,
            mapping,
            vendor_id,
            product_id,
        } => {
            b[OFF_MSG_TYPE] = MSG_CONNECTION;
            b[OFF_GAMEPAD_ID] = gamepad_id;
            b[OFF_CONNECTED] = connected as u8;
            b[OFF_MAPPING] = mapping;
            le::put_u16(&mut b, OFF_VENDOR_ID, vendor_id);
            le::put_u16(&mut b, OFF_PRODUCT_ID, product_id);
        }
        Event::StateExt {
            gamepad_id,
            connected,
            button_bits_ext,
            l2,
            r2,
        } => {
            b[OFF_MSG_TYPE] = MSG_STATE_EXT;
            b[OFF_GAMEPAD_ID] = gamepad_id;
            b[OFF_CONNECTED] = connected as u8;
            le::put_u16(&mut b, OFF_BUTTON_BITS_EXT, button_bits_ext);
            le::put_u16(&mut b, OFF_L2, l2);
            le::put_u16(&mut b, OFF_R2, r2);
        }
        Event::Rumble {
            gamepad_id,
            effect_kind,
            duration_ms,
            strong,
            weak,
        } => {
            b[OFF_MSG_TYPE] = CMD_RUMBLE;
            b[OFF_GAMEPAD_ID] = gamepad_id;
            b[OFF_EFFECT_KIND] = effect_kind;
            le::put_u16(&mut b, OFF_DURATION_MS, duration_ms);
            b[OFF_STRONG] = strong;
            b[OFF_WEAK] = weak;
        }
    }
    b
}

const _: () = assert!(OFF_GAMEPAD_ID + 1 == OFF_CONNECTED);
const _: () = assert!(OFF_CONNECTED + 1 == OFF_BUTTON_BITS_EXT);
const _: () = assert!(OFF_BUTTON_BITS_EXT + 2 == OFF_L2);
const _: () = assert!(OFF_L2 + 2 == OFF_R2);
const _: () = assert!(OFF_CONNECTED + 1 == OFF_BUTTON_BITS);
const _: () = assert!(OFF_BUTTON_BITS + 2 == OFF_AXIS_LX);
const _: () = assert!(OFF_AXIS_LX + 2 == OFF_AXIS_LY);
const _: () = assert!(OFF_AXIS_LY + 2 == OFF_AXIS_RX);
const _: () = assert!(OFF_AXIS_RX + 2 == OFF_AXIS_RY);
const _: () = assert!(OFF_AXIS_RY + 2 == EVENT_SIZE);
const _: () = assert!(OFF_CONNECTED + 1 == OFF_MAPPING);
const _: () = assert!(OFF_MAPPING + 2 == OFF_VENDOR_ID);
const _: () = assert!(OFF_VENDOR_ID + 2 == OFF_PRODUCT_ID);
const _: () = assert!(OFF_GAMEPAD_ID + 1 == OFF_EFFECT_KIND);
const _: () = assert!(OFF_EFFECT_KIND + 1 == OFF_DURATION_MS);
const _: () = assert!(OFF_DURATION_MS + 2 == OFF_STRONG);
const _: () = assert!(OFF_STRONG + 1 == OFF_WEAK);
