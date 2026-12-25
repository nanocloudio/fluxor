// Contract: input::control — an application's named controls.
//
// Layer: contracts/input (public, stable).
//
// A control is something the APPLICATION named: a button, a stick, a slider
// it wants to read. What it does is the application's; this contract
// carries the name's hash, a value, the seat it belongs to and where the
// change came from. Two content types share the record:
//
//   `ControlEvents`  `control` is `fnv1a32` of a name the application
//                    chose (`demo.jump`)
//   `ScreenEvents`   `control` is `fnv1a32` of an element's id in a drawn
//                    document: a device, which a binding map turns into
//                    controls
//
// They are two types so that validation keeps the two planes apart.
//
// Record (fixed 16 bytes, little-endian):
//
//   [0]       msg       MSG_*
//   [1]       seat      0..MAX_SEATS-1
//   [2]       source    SOURCE_*
//   [3]       0
//   [4..8]    control   u32  fnv1a32 of the name; 0 in MSG_RELEASE_ALL
//   [8..10]   x         i16  by kind, below; MSG_FEEDBACK: the strong motor
//   [10..12]  y         i16  by kind, below; MSG_FEEDBACK: the weak motor
//   [12..14]  origin    u16  the input of the binder the latest change came
//                            in on (`input::binding::INPUT_*`); 0 from a
//                            producer that is not a binder
//   [14..16]  contact   u16  the holder inside its producer: a pad slot, a
//                            pointer id, a pin's bank, an agent session
//
// KINDS. A control has one kind, which its name's owner declares; the
// record does not repeat it:
//
//   button    x: 0 or VALUE_MAX. Released at 0.
//   axis      x: -VALUE_MAX - 1..=VALUE_MAX, springs back. Released at 0.
//   level     x: as an axis, but it stays where it is set. Never released:
//             it only changes.
//   stick     x and y. Released at (0, 0). Positive y is down.
//   delta     x and y: relative motion in a unit the map names. Not held;
//             summed.
//   point     x and y from 0 to VALUE_MAX across an element. Released at
//             (-1, -1).
//   feedback  an output: strong and weak motor levels, 0..=VALUE_MAX.
//
// MESSAGES:
//
//   MSG_STATE        the holder now holds `control` at (x, y).
//   MSG_PULSE        one activation with no hold: a consumer latches it as
//                    a press and a release. x and y are the value pressed.
//   MSG_DELTA        relative motion since this holder's last delta. A sum
//                    past `i16` is split into further records, never
//                    clamped.
//   MSG_RELEASE_ALL  everything the holder holds is released: its device
//                    went, its pointer was cancelled, its page lost focus.
//   MSG_FEEDBACK     from the application to a binder: the levels of a
//                    feedback output, which hold until changed.
//
// DELIVERY. A local ring loses nothing, so there are no repeats and no
// timeouts. A producer sends a record on every change and retries a
// refused write on its next step; while a change waits, a newer state for
// the same control replaces it, a press replaced by its own release becomes
// a pulse, releases and pulses are never discarded and deltas are summed.
//
// `source` and `origin` are what a binder writes from the input a record
// arrived on. They are not evidence of who acted.

use crate::wire::le;

/// Whole-record bytes, for stride reads.
pub const EVENT_SIZE: usize = 16;

/// Byte offsets of the record's fields.
pub const OFF_MSG: usize = 0;
pub const OFF_SEAT: usize = 1;
pub const OFF_SOURCE: usize = 2;
pub const OFF_RESERVED: usize = 3;
pub const OFF_CONTROL: usize = 4;
pub const OFF_X: usize = 8;
pub const OFF_Y: usize = 10;
pub const OFF_ORIGIN: usize = 12;
pub const OFF_CONTACT: usize = 14;

pub const MSG_STATE: u8 = 0x01;
pub const MSG_PULSE: u8 = 0x02;
pub const MSG_DELTA: u8 = 0x03;
pub const MSG_RELEASE_ALL: u8 = 0x04;
pub const MSG_FEEDBACK: u8 = 0x80;

/// Where a change came from.
pub const SOURCE_DEVICE: u8 = 1;
pub const SOURCE_SCREEN: u8 = 2;
pub const SOURCE_REMOTE: u8 = 3;
pub const SOURCE_AGENT: u8 = 4;

/// Control kinds: positions in `input::binding`'s maps, and the names a map
/// writes ([`kind_from_name`]).
pub const KIND_BUTTON: u8 = 0;
pub const KIND_AXIS: u8 = 1;
pub const KIND_LEVEL: u8 = 2;
pub const KIND_STICK: u8 = 3;
pub const KIND_DELTA: u8 = 4;
pub const KIND_POINT: u8 = 5;
pub const KIND_FEEDBACK: u8 = 6;
/// Number of allocated kinds.
pub const KIND_COUNT: u8 = 7;

/// Seats a record can name.
pub const MAX_SEATS: usize = 8;
/// A button that is down, and the largest value of every kind.
pub const VALUE_MAX: i16 = i16::MAX;
/// `x` and `y` of a point nothing touches.
pub const POINT_RELEASED: i16 = -1;

/// The hash that names a control on the wire, in a map and in a consumer.
pub use crate::wire::fnv1a32;

/// One record, by field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Event {
    pub msg: u8,
    pub seat: u8,
    pub source: u8,
    pub control: u32,
    pub x: i16,
    pub y: i16,
    pub origin: u16,
    pub contact: u16,
}

/// Whether `event` is one this contract admits: a known message and source,
/// a seat below [`MAX_SEATS`], and a control named by every message but
/// `MSG_RELEASE_ALL`, which names none.
const fn valid(event: &Event) -> bool {
    let known = matches!(
        event.msg,
        MSG_STATE | MSG_PULSE | MSG_DELTA | MSG_RELEASE_ALL | MSG_FEEDBACK
    );
    known
        && (event.seat as usize) < MAX_SEATS
        && event.source >= SOURCE_DEVICE
        && event.source <= SOURCE_AGENT
        && (event.msg == MSG_RELEASE_ALL) == (event.control == 0)
}

/// Read a record. `None` for one this contract does not admit, or whose
/// reserved byte is set.
pub const fn decode(b: &[u8; EVENT_SIZE]) -> Option<Event> {
    let event = Event {
        msg: b[OFF_MSG],
        seat: b[OFF_SEAT],
        source: b[OFF_SOURCE],
        control: le::read_u32(b, OFF_CONTROL),
        x: le::read_i16(b, OFF_X),
        y: le::read_i16(b, OFF_Y),
        origin: le::read_u16(b, OFF_ORIGIN),
        contact: le::read_u16(b, OFF_CONTACT),
    };
    if b[OFF_RESERVED] == 0 && valid(&event) {
        Some(event)
    } else {
        None
    }
}

/// The record for `event`.
pub const fn encode(event: &Event) -> [u8; EVENT_SIZE] {
    let c = event.control.to_le_bytes();
    let x = event.x.to_le_bytes();
    let y = event.y.to_le_bytes();
    let o = event.origin.to_le_bytes();
    let h = event.contact.to_le_bytes();
    [
        event.msg,
        event.seat,
        event.source,
        0,
        c[0],
        c[1],
        c[2],
        c[3],
        x[0],
        x[1],
        y[0],
        y[1],
        o[0],
        o[1],
        h[0],
        h[1],
    ]
}

/// The value a control of `kind` has while nothing holds it.
pub const fn released(kind: u8) -> (i16, i16) {
    if kind == KIND_POINT {
        (POINT_RELEASED, POINT_RELEASED)
    } else {
        (0, 0)
    }
}

/// The kind a map or a document writes as `name`.
pub const fn kind_from_name(name: &[u8]) -> Option<u8> {
    match name {
        b"button" => Some(KIND_BUTTON),
        b"axis" => Some(KIND_AXIS),
        b"level" => Some(KIND_LEVEL),
        b"stick" => Some(KIND_STICK),
        b"delta" => Some(KIND_DELTA),
        b"point" => Some(KIND_POINT),
        b"feedback" => Some(KIND_FEEDBACK),
        _ => None,
    }
}

const _: () = assert!(OFF_MSG == 0);
const _: () = assert!(OFF_MSG + 1 == OFF_SEAT);
const _: () = assert!(OFF_SEAT + 1 == OFF_SOURCE);
const _: () = assert!(OFF_SOURCE + 1 == OFF_RESERVED);
const _: () = assert!(OFF_RESERVED + 1 == OFF_CONTROL);
const _: () = assert!(OFF_CONTROL + 4 == OFF_X);
const _: () = assert!(OFF_X + 2 == OFF_Y);
const _: () = assert!(OFF_Y + 2 == OFF_ORIGIN);
const _: () = assert!(OFF_ORIGIN + 2 == OFF_CONTACT);
const _: () = assert!(OFF_CONTACT + 2 == EVENT_SIZE);
