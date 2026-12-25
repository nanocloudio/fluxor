// Contract: input::binding — how device input becomes named controls.
//
// Layer: contracts/input (public, stable).
//
// An application writes a binding map as text. `binding_compiler` turns it
// into the image below, which `input_binder` holds and acts on. Beside the
// image stand the records the two and the application exchange: commands
// that switch sets, profiles and seats; facts about what is bound; a
// profile or a player's own bindings loaded while the graph runs; and the
// journal of what the binder acted on. `input::control` is what comes out.
//
// All integers are little-endian. A name travels as `fnv1a32`.
//
// DEVICE PATHS. One input of a device is a `device` byte and a `code`:
//
//   device   [kind:4][slot:4]. `kind` is the binder input it comes in on,
//            INPUT_KEYS to INPUT_SCREEN. `slot` 0 is any device of the
//            kind; n + 1 names pad slot or switch bank n.
//
//   INPUT_KEYS          the key's USB HID usage (page 0x07), the
//                       `scan_code` of `input::key`
//   INPUT_PADS,         CODE_BUTTON | W3C button index (16 is the centre)
//   INPUT_VIRTUAL_PADS  CODE_LABEL | LABEL_A.., by what the pad prints
//                       CODE_STICK | side << 4 | STICK_BOTH, _X or _Y
//                       CODE_TRIGGER | 0 for the left, 1 for the right
//                       CODE_RUMBLE, the motors
//   INPUT_POINTER       CODE_MOTION, surface pixels; CODE_WHEEL, 1/120
//                       detent; CODE_POINTER_BUTTON | `BTN_*` bit position
//   INPUT_SWITCHES      the pin's place in its bank
//   INPUT_SCREEN        `fnv1a32` of the element's id
//
// THE MAP IMAGE is a 28-byte header and eight tables, back to back in the
// order the header counts them:
//
//   [0..4]    magic "FXBM"
//   [4..8]    length     u32  the whole image
//   [8]       seats      u8   SEATS_*: how seats are given out
//   [9]       seat_count u8   seats the binder keeps, 1..=8
//   [10..12]  controls   u16  rows of each table, in order
//   [12..14]  sets       u16
//   [14..16]  profiles   u16
//   [16..18]  bindings   u16
//   [18..20]  nodes      u16
//   [20..22]  screen     u16
//   [22..24]  seat_rows  u16
//   [24..26]  curves     u16
//   [26..28]  0
//
//   control (8)  [name u32][kind u8][out u8][sources u8][0]
//                `out` is OUT_*; `sources` a bit per accepted SOURCE_*
//   set (8)      [name u32][flags u8][0;3]   SET_ALWAYS, SET_START
//   profile (4)  [name u32]
//   binding (12) [control u16][set u8][profile u8][first u16][count u8]
//                [types u8][replaces u8][0;3]
//                `count` nodes from `first`, the last its root. `profile`
//                NO_PROFILE for the map's own. `types` a bit per device
//                kind its paths name; `replaces`, in a profile's row, the
//                kinds whose default bindings it takes the place of. A
//                profile that removes and adds nothing has `count` 0. The
//                rows are in the order of their controls
//   node (12)    [op u8][arg u8][a u16][b u16][c u16][d u16][e u16]
//                a node reads only nodes before it in its binding, by
//                their place in the binding
//   screen (8)   [id u32][kind u8][0;3]
//   seat row (4) [input u8][contact u8][seat u8][0]  contact 0xFF is any
//   curve (66)   33 x i16: the output at i/32 of full, i from 0
//
// NODES, by `op`:
//
//   OP_PATH       arg device; a|b code (u32); c the rest radius; d the
//                 screen table's row, for a screen path
//   OP_DPAD       a up, b down, c left, d right: buttons to a stick
//   OP_AXIS       a negative, b positive: buttons to an axis
//   OP_SPLIT      a stick; arg DIR_* | SPLIT_FOUR; b at; c release
//   OP_THRESHOLD  a axis; b at; c release
//   OP_CHORD      a, b: buttons
//   OP_TOGGLE     a button
//   OP_DEADZONE   a; b radius
//   OP_CURVE      a; b curve row
//   OP_INVERT     a; arg AXIS_X | AXIS_Y
//   OP_SWAP       a: x and y change places
//   OP_SCALE      a; b|c factor, 16.16 signed
//
// A radius, `at` and `release` are Q15: a share of VALUE_MAX.
//
// COMMANDS reach the binder as FMP messages whose type is the hash of the
// command's name and whose payload is fixed (`Command`). A seat of
// SEAT_ALL is every seat.
//
// FACTS (`BindingFacts`), 16 bytes, sent when they change (`Fact`).
//
// LOADED RECORDS, 16 bytes, on the binder's `load` input: a player's
// overrides as the binder gave them out, and profiles compiled apart from
// the map (`LOAD_*`).
//
// JOURNAL (`InputJournal`), 32 bytes: what the binder acted on, with the
// host's clock in milliseconds (`JournalRecord`).

use super::control::{self, fnv1a32, KIND_COUNT, MAX_SEATS};
use crate::wire::le;

// ── Inputs of the binder ─────────────────────────────────────────────

pub const INPUT_KEYS: u8 = 1;
pub const INPUT_PADS: u8 = 2;
pub const INPUT_VIRTUAL_PADS: u8 = 3;
pub const INPUT_POINTER: u8 = 4;
pub const INPUT_SWITCHES: u8 = 5;
pub const INPUT_SCREEN: u8 = 6;
/// The last input a device path can name.
pub const INPUT_LAST_DEVICE: u8 = INPUT_SCREEN;
pub const INPUT_REMOTE: u8 = 7;
pub const INPUT_AGENT: u8 = 8;
pub const INPUT_KEYS_CLAIMED: u8 = 9;
pub const INPUT_COMMANDS: u8 = 10;
pub const INPUT_LOAD: u8 = 11;
pub const INPUT_REMOTE_SESSIONS: u8 = 12;
/// Number of allocated inputs, counting the unused 0.
pub const INPUT_COUNT: u8 = 13;

/// The bit of a device kind in `types` and `replaces`.
pub const fn type_bit(input: u8) -> u8 {
    if input == 0 || input > INPUT_LAST_DEVICE {
        0
    } else {
        1 << (input - 1)
    }
}

/// Every device kind.
pub const TYPES_ALL: u8 = (1 << INPUT_LAST_DEVICE) - 1;

/// The device byte of `slot` (`None` for any) of `input`.
pub const fn device(input: u8, slot: Option<u8>) -> u8 {
    match slot {
        Some(n) => input << 4 | (n + 1) & 0x0F,
        None => input << 4,
    }
}

/// The input a device byte names.
pub const fn device_input(device: u8) -> u8 {
    device >> 4
}

/// The slot a device byte names, or `None` for any.
pub const fn device_slot(device: u8) -> Option<u8> {
    match device & 0x0F {
        0 => None,
        n => Some(n - 1),
    }
}

// ── Codes ────────────────────────────────────────────────────────────

/// The bits of a pad's or a pointer's code that say what its low byte
/// counts.
pub const CODE_CLASS: u32 = 0xFF << 8;
pub const CODE_BUTTON: u32 = 1 << 8;
pub const CODE_LABEL: u32 = 2 << 8;
pub const CODE_STICK: u32 = 3 << 8;
pub const CODE_TRIGGER: u32 = 4 << 8;
pub const CODE_RUMBLE: u32 = 5 << 8;
pub const CODE_POINTER_BUTTON: u32 = 1 << 8;
/// A pointer's codes with nothing to count.
pub const CODE_MOTION: u32 = 1;
pub const CODE_WHEEL: u32 = 2;

/// Pad buttons a code can name: the sixteen of the standard pad, and the
/// centre.
pub const PAD_BUTTONS: u32 = 17;
/// Printed labels.
pub const LABEL_A: u32 = 0;
pub const LABEL_B: u32 = 1;
pub const LABEL_X: u32 = 2;
pub const LABEL_Y: u32 = 3;
pub const LABELS: u32 = 4;
/// Which of a stick's axes a code names.
pub const STICK_BOTH: u32 = 0;
pub const STICK_X: u32 = 1;
pub const STICK_Y: u32 = 2;
/// Keys a usage can name.
pub const KEY_USAGES: u32 = 256;
/// Pointer buttons a code can name.
pub const POINTER_BUTTONS: u32 = 5;

/// The kind of value a path gives, or `None` for a code its device does not
/// have. A screen element's is what its map declares, so it is `None` here.
pub const fn path_kind(input: u8, code: u32) -> Option<u8> {
    let low = code & 0xFF;
    match input {
        INPUT_KEYS if code < KEY_USAGES && code != 0 => Some(control::KIND_BUTTON),
        INPUT_PADS | INPUT_VIRTUAL_PADS => match code & !0xFF {
            CODE_BUTTON if low < PAD_BUTTONS => Some(control::KIND_BUTTON),
            CODE_LABEL if low < LABELS => Some(control::KIND_BUTTON),
            CODE_STICK if low >> 4 < 2 && low & 0x0F == STICK_BOTH => Some(control::KIND_STICK),
            CODE_STICK if low >> 4 < 2 && low & 0x0F <= STICK_Y => Some(control::KIND_AXIS),
            CODE_TRIGGER if low < 2 => Some(control::KIND_AXIS),
            CODE_RUMBLE if low == 0 => Some(control::KIND_FEEDBACK),
            _ => None,
        },
        INPUT_POINTER => match code {
            CODE_MOTION | CODE_WHEEL => Some(control::KIND_DELTA),
            _ if code & !0xFF == CODE_POINTER_BUTTON && low < POINTER_BUTTONS => {
                Some(control::KIND_BUTTON)
            }
            _ => None,
        },
        INPUT_SWITCHES if code < super::switches::MAX_PINS as u32 => Some(control::KIND_BUTTON),
        _ => None,
    }
}

// ── The map image ────────────────────────────────────────────────────

pub const MAP_MAGIC: u32 = u32::from_le_bytes(*b"FXBM");
pub const MAP_HEADER: usize = 28;
/// The longest image: a blob param's ceiling.
pub const MAP_MAX: usize = 65_535;

pub const OFF_MAP_LENGTH: usize = 4;
pub const OFF_MAP_SEATS: usize = 8;
pub const OFF_MAP_SEAT_COUNT: usize = 9;
pub const OFF_MAP_CONTROLS: usize = 10;
pub const OFF_MAP_SETS: usize = 12;
pub const OFF_MAP_PROFILES: usize = 14;
pub const OFF_MAP_BINDINGS: usize = 16;
pub const OFF_MAP_NODES: usize = 18;
pub const OFF_MAP_SCREEN: usize = 20;
pub const OFF_MAP_SEAT_ROWS: usize = 22;
pub const OFF_MAP_CURVES: usize = 24;

pub const CONTROL_ROW: usize = 8;
pub const SET_ROW: usize = 8;
pub const PROFILE_ROW: usize = 4;
pub const BINDING_ROW: usize = 12;
pub const NODE_ROW: usize = 12;
pub const SCREEN_ROW: usize = 8;
pub const SEAT_ROW: usize = 4;
pub const CURVE_POINTS: usize = 33;
pub const CURVE_ROW: usize = CURVE_POINTS * 2;

/// How seats are given out: everything is seat 0; a pad takes the lowest
/// free seat at its first press; or the map's seat rows say.
pub const SEATS_SINGLE: u8 = 0;
pub const SEATS_FIRST_PRESS: u8 = 1;
pub const SEATS_FIXED: u8 = 2;

pub const OUT_CONTROLS: u8 = 0;
pub const OUT_SHELL: u8 = 1;
pub const OUT_UI: u8 = 2;
pub const OUT_COUNT: u8 = 3;

/// The set that cannot be turned off.
pub const SET_ALWAYS: u8 = 0x01;
/// A set that is on when the binder starts.
pub const SET_START: u8 = 0x02;

/// Sets and profiles a map holds, each named by a byte, and the nodes of
/// one binding.
pub const MAX_SETS: usize = 32;
pub const MAX_PROFILES: usize = 254;
pub const MAX_BINDING_NODES: usize = 16;

/// The `profile` of a map's own binding, and of a loaded profile's.
pub const NO_PROFILE: u8 = 0xFF;
pub const LOADED_PROFILE: u8 = 0xFE;

pub const OP_PATH: u8 = 1;
pub const OP_DPAD: u8 = 2;
pub const OP_AXIS: u8 = 3;
pub const OP_SPLIT: u8 = 4;
pub const OP_THRESHOLD: u8 = 5;
pub const OP_CHORD: u8 = 6;
pub const OP_TOGGLE: u8 = 7;
pub const OP_DEADZONE: u8 = 8;
pub const OP_CURVE: u8 = 9;
pub const OP_INVERT: u8 = 10;
pub const OP_SWAP: u8 = 11;
pub const OP_SCALE: u8 = 12;

pub const DIR_UP: u8 = 0;
pub const DIR_DOWN: u8 = 1;
pub const DIR_LEFT: u8 = 2;
pub const DIR_RIGHT: u8 = 3;
pub const DIR_MASK: u8 = 0x03;
/// The circle is cut in four, one direction at a time, rather than eight,
/// where a diagonal is two.
pub const SPLIT_FOUR: u8 = 0x10;

pub const AXIS_X: u8 = 0x01;
pub const AXIS_Y: u8 = 0x02;

/// A control a map declares.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Control {
    pub name: u32,
    pub kind: u8,
    pub out: u8,
    pub sources: u8,
}

/// A set of bindings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Set {
    pub name: u32,
    pub flags: u8,
}

/// One binding of a control in a set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Binding {
    pub control: u16,
    pub set: u8,
    pub profile: u8,
    pub first: u16,
    pub count: u8,
    pub types: u8,
    pub replaces: u8,
}

/// One node of a binding, undecoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Node {
    pub op: u8,
    pub arg: u8,
    pub a: u16,
    pub b: u16,
    pub c: u16,
    pub d: u16,
    pub e: u16,
}

impl Node {
    /// The code of an `OP_PATH`.
    pub const fn code(&self) -> u32 {
        self.a as u32 | (self.b as u32) << 16
    }

    /// The factor of an `OP_SCALE`.
    pub const fn factor(&self) -> i32 {
        (self.b as u32 | (self.c as u32) << 16) as i32
    }

    /// How many of `a`, `b`, `c`, `d` name nodes.
    pub const fn inputs(&self) -> usize {
        match self.op {
            OP_PATH => 0,
            OP_DPAD => 4,
            OP_AXIS | OP_CHORD => 2,
            _ => 1,
        }
    }

    pub const fn encode(&self) -> [u8; NODE_ROW] {
        let (a, b, c) = (
            self.a.to_le_bytes(),
            self.b.to_le_bytes(),
            self.c.to_le_bytes(),
        );
        let (d, e) = (self.d.to_le_bytes(), self.e.to_le_bytes());
        [
            self.op, self.arg, a[0], a[1], b[0], b[1], c[0], c[1], d[0], d[1], e[0], e[1],
        ]
    }

    pub const fn decode(b: &[u8; NODE_ROW]) -> Node {
        Node {
            op: b[0],
            arg: b[1],
            a: u16::from_le_bytes([b[2], b[3]]),
            b: u16::from_le_bytes([b[4], b[5]]),
            c: u16::from_le_bytes([b[6], b[7]]),
            d: u16::from_le_bytes([b[8], b[9]]),
            e: u16::from_le_bytes([b[10], b[11]]),
        }
    }

    /// Whether the node stands on its own: a known op, arguments it can
    /// have, and only nodes before `at` in its binding. A path's device and
    /// code must be ones a map can bind; `screen_rows` bounds a screen
    /// path's row, and `curves` a curve's.
    fn valid(&self, at: usize, screen_rows: usize, curves: usize) -> bool {
        let refs = [self.a, self.b, self.c, self.d];
        for r in refs.iter().take(self.inputs()) {
            if *r as usize >= at {
                return false;
            }
        }
        let q15 = |v: u16| v <= control::VALUE_MAX as u16;
        match self.op {
            OP_PATH => {
                let input = device_input(self.arg);
                let slot = self.arg & 0x0F;
                if !q15(self.c) {
                    return false;
                }
                match input {
                    INPUT_SCREEN => slot == 0 && (self.d as usize) < screen_rows,
                    INPUT_PADS | INPUT_VIRTUAL_PADS => {
                        slot as usize <= super::gamepad::MAX_GAMEPADS
                            && path_kind(input, self.code()).is_some()
                    }
                    INPUT_SWITCHES => {
                        slot >= 1
                            && slot as usize <= super::switches::MAX_BANKS
                            && path_kind(input, self.code()).is_some()
                    }
                    _ => slot == 0 && path_kind(input, self.code()).is_some(),
                }
            }
            OP_DPAD | OP_AXIS | OP_CHORD | OP_TOGGLE | OP_SWAP | OP_SCALE => true,
            OP_SPLIT => self.arg & !(DIR_MASK | SPLIT_FOUR) == 0 && q15(self.b) && self.c < self.b,
            OP_THRESHOLD => q15(self.b) && self.c < self.b,
            OP_DEADZONE => q15(self.b),
            OP_CURVE => (self.b as usize) < curves,
            OP_INVERT => self.arg & !(AXIS_X | AXIS_Y) == 0,
            _ => false,
        }
    }
}

/// Why an image is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum MapFault {
    /// Not a map, or not all of one.
    Header = 1,
    /// Its tables do not fill it exactly.
    Length = 2,
    /// More sets or profiles than a byte can name, or no seat.
    Count = 3,
    Control = 4,
    Set = 5,
    Binding = 6,
    Node = 7,
    Screen = 8,
    Seat = 9,
}

/// A map image, checked whole.
#[derive(Clone, Copy, Debug)]
pub struct Map<'a> {
    bytes: &'a [u8],
    pub seats: u8,
    pub seat_count: u8,
    pub controls: u16,
    pub sets: u16,
    pub profiles: u16,
    pub bindings: u16,
    pub nodes: u16,
    pub screen: u16,
    pub seat_rows: u16,
    pub curves: u16,
}

impl<'a> Map<'a> {
    /// Admit an image: every count, reference, kind and range in it holds,
    /// so what acts on it need not ask again.
    pub fn parse(bytes: &'a [u8]) -> Result<Map<'a>, MapFault> {
        if bytes.len() < MAP_HEADER
            || le::u32_at(bytes, 0) != Some(MAP_MAGIC)
            || le::u32_at(bytes, OFF_MAP_LENGTH) != Some(bytes.len() as u32)
            || le::u16_at(bytes, 26) != Some(0)
        {
            return Err(MapFault::Header);
        }
        let count = |at: usize| le::u16_at(bytes, at).unwrap_or(0);
        let map = Map {
            bytes,
            seats: bytes.get(OFF_MAP_SEATS).copied().unwrap_or(0xFF),
            seat_count: bytes.get(OFF_MAP_SEAT_COUNT).copied().unwrap_or(0),
            controls: count(OFF_MAP_CONTROLS),
            sets: count(OFF_MAP_SETS),
            profiles: count(OFF_MAP_PROFILES),
            bindings: count(OFF_MAP_BINDINGS),
            nodes: count(OFF_MAP_NODES),
            screen: count(OFF_MAP_SCREEN),
            seat_rows: count(OFF_MAP_SEAT_ROWS),
            curves: count(OFF_MAP_CURVES),
        };
        if map.curves_at() + map.curves as usize * CURVE_ROW != bytes.len() {
            return Err(MapFault::Length);
        }
        if map.sets as usize > MAX_SETS
            || map.profiles as usize > MAX_PROFILES
            || map.seat_count == 0
            || map.seat_count as usize > MAX_SEATS
            || map.seats > SEATS_FIXED
        {
            return Err(MapFault::Count);
        }
        map.check()?;
        Ok(map)
    }

    fn check(&self) -> Result<(), MapFault> {
        for i in 0..self.controls {
            let c = self.control(i).ok_or(MapFault::Control)?;
            if c.name == 0 || c.kind >= KIND_COUNT || c.out >= OUT_COUNT || c.sources == 0 {
                return Err(MapFault::Control);
            }
        }
        for i in 0..self.sets {
            if self.set(i as u8).is_none_or(|s| s.name == 0) {
                return Err(MapFault::Set);
            }
        }
        for i in 0..self.screen {
            if self
                .screen_row(i)
                .is_none_or(|(id, kind)| id == 0 || kind >= KIND_COUNT)
            {
                return Err(MapFault::Screen);
            }
        }
        for i in 0..self.seat_rows {
            if self.seat_row(i).is_none_or(|(input, _, seat)| {
                input == 0 || input > INPUT_LAST_DEVICE || seat >= self.seat_count
            }) {
                return Err(MapFault::Seat);
            }
        }
        let mut control = 0;
        for i in 0..self.bindings {
            let b = self.binding(i).ok_or(MapFault::Binding)?;
            let end = b.first as usize + b.count as usize;
            if b.control < control
                || b.control >= self.controls
                || b.set as u16 >= self.sets
                || (b.profile != NO_PROFILE && b.profile as u16 >= self.profiles)
                || (b.profile == NO_PROFILE && b.count == 0)
                || b.count as usize > MAX_BINDING_NODES
                || end > self.nodes as usize
            {
                return Err(MapFault::Binding);
            }
            control = b.control;
            for n in 0..b.count as usize {
                let node = self.node(b.first + n as u16).ok_or(MapFault::Node)?;
                if !node.valid(n, self.screen as usize, self.curves as usize) {
                    return Err(MapFault::Node);
                }
            }
        }
        Ok(())
    }

    const fn sets_at(&self) -> usize {
        MAP_HEADER + self.controls as usize * CONTROL_ROW
    }
    const fn profiles_at(&self) -> usize {
        self.sets_at() + self.sets as usize * SET_ROW
    }
    const fn bindings_at(&self) -> usize {
        self.profiles_at() + self.profiles as usize * PROFILE_ROW
    }
    const fn nodes_at(&self) -> usize {
        self.bindings_at() + self.bindings as usize * BINDING_ROW
    }
    const fn screen_at(&self) -> usize {
        self.nodes_at() + self.nodes as usize * NODE_ROW
    }
    const fn seat_rows_at(&self) -> usize {
        self.screen_at() + self.screen as usize * SCREEN_ROW
    }
    const fn curves_at(&self) -> usize {
        self.seat_rows_at() + self.seat_rows as usize * SEAT_ROW
    }

    pub fn control(&self, i: u16) -> Option<Control> {
        if i >= self.controls {
            return None;
        }
        let r = self
            .bytes
            .get(MAP_HEADER + i as usize * CONTROL_ROW..)?
            .get(..CONTROL_ROW)?;
        Some(Control {
            name: le::u32_at(r, 0)?,
            kind: *r.get(4)?,
            out: *r.get(5)?,
            sources: *r.get(6)?,
        })
    }

    /// The row of the control named `name`.
    pub fn find_control(&self, name: u32) -> Option<u16> {
        (0..self.controls).find(|i| self.control(*i).is_some_and(|c| c.name == name))
    }

    pub fn set(&self, i: u8) -> Option<Set> {
        if i as u16 >= self.sets {
            return None;
        }
        let r = self.bytes.get(self.sets_at() + i as usize * SET_ROW..)?;
        Some(Set {
            name: le::u32_at(r, 0)?,
            flags: *r.get(4)?,
        })
    }

    pub fn find_set(&self, name: u32) -> Option<u8> {
        (0..self.sets as u8).find(|i| self.set(*i).is_some_and(|s| s.name == name))
    }

    pub fn find_profile(&self, name: u32) -> Option<u8> {
        (0..self.profiles as u8).find(|i| {
            le::u32_at(self.bytes, self.profiles_at() + *i as usize * PROFILE_ROW) == Some(name)
        })
    }

    pub fn binding(&self, i: u16) -> Option<Binding> {
        if i >= self.bindings {
            return None;
        }
        let r = self
            .bytes
            .get(self.bindings_at() + i as usize * BINDING_ROW..)?
            .get(..BINDING_ROW)?;
        Some(Binding {
            control: le::u16_at(r, 0)?,
            set: *r.get(2)?,
            profile: *r.get(3)?,
            first: le::u16_at(r, 4)?,
            count: *r.get(6)?,
            types: *r.get(7)?,
            replaces: *r.get(8)?,
        })
    }

    pub fn node(&self, i: u16) -> Option<Node> {
        if i >= self.nodes {
            return None;
        }
        let r = self
            .bytes
            .get(self.nodes_at() + i as usize * NODE_ROW..)?
            .first_chunk::<NODE_ROW>()?;
        Some(Node::decode(r))
    }

    /// A screen element's id and kind.
    pub fn screen_row(&self, i: u16) -> Option<(u32, u8)> {
        if i >= self.screen {
            return None;
        }
        let r = self
            .bytes
            .get(self.screen_at() + i as usize * SCREEN_ROW..)?;
        Some((le::u32_at(r, 0)?, *r.get(4)?))
    }

    pub fn find_screen(&self, id: u32) -> Option<u16> {
        (0..self.screen).find(|i| self.screen_row(*i).is_some_and(|(s, _)| s == id))
    }

    /// An input, a contact (0xFF for any) and the seat the map gives them.
    pub fn seat_row(&self, i: u16) -> Option<(u8, u8, u8)> {
        if i >= self.seat_rows {
            return None;
        }
        let r = self
            .bytes
            .get(self.seat_rows_at() + i as usize * SEAT_ROW..)?;
        Some((*r.first()?, *r.get(1)?, *r.get(2)?))
    }

    /// Point `at` of curve `i`.
    pub fn curve_point(&self, i: u16, at: usize) -> Option<i16> {
        if i >= self.curves || at >= CURVE_POINTS {
            return None;
        }
        le::i16_at(
            self.bytes,
            self.curves_at() + i as usize * CURVE_ROW + at * 2,
        )
    }

    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }
}

impl Control {
    pub const fn encode(&self) -> [u8; CONTROL_ROW] {
        let n = self.name.to_le_bytes();
        [n[0], n[1], n[2], n[3], self.kind, self.out, self.sources, 0]
    }
}

impl Set {
    pub const fn encode(&self) -> [u8; SET_ROW] {
        let n = self.name.to_le_bytes();
        [n[0], n[1], n[2], n[3], self.flags, 0, 0, 0]
    }
}

impl Binding {
    pub const fn encode(&self) -> [u8; BINDING_ROW] {
        let c = self.control.to_le_bytes();
        let f = self.first.to_le_bytes();
        [
            c[0],
            c[1],
            self.set,
            self.profile,
            f[0],
            f[1],
            self.count,
            self.types,
            self.replaces,
            0,
            0,
            0,
        ]
    }
}

/// The bit of `source` in a control's `sources`.
pub const fn source_bit(source: u8) -> u8 {
    if source >= control::SOURCE_DEVICE && source <= control::SOURCE_AGENT {
        1 << (source - 1)
    } else {
        0
    }
}

/// Every source.
pub const SOURCES_ALL: u8 = 0x0F;

/// The source of what arrives on `input`.
pub const fn input_source(input: u8) -> u8 {
    match input {
        INPUT_SCREEN => control::SOURCE_SCREEN,
        INPUT_REMOTE => control::SOURCE_REMOTE,
        INPUT_AGENT => control::SOURCE_AGENT,
        _ => control::SOURCE_DEVICE,
    }
}

// ── Commands ─────────────────────────────────────────────────────────

pub const CMD_SET_ON: u32 = fnv1a32(b"set.on");
pub const CMD_SET_OFF: u32 = fnv1a32(b"set.off");
pub const CMD_SET_SWAP: u32 = fnv1a32(b"set.swap");
pub const CMD_PROFILE_USE: u32 = fnv1a32(b"profile.use");
pub const CMD_SEAT_ASSIGN: u32 = fnv1a32(b"seat.assign");
pub const CMD_OVERRIDE_SET: u32 = fnv1a32(b"override.set");
pub const CMD_OVERRIDE_CLEAR: u32 = fnv1a32(b"override.clear");
pub const CMD_CAPTURE_NEXT: u32 = fnv1a32(b"capture.next");
pub const CMD_CAPTURE_CANCEL: u32 = fnv1a32(b"capture.cancel");

/// A command's `seat` for every seat.
pub const SEAT_ALL: u8 = 0xFF;
/// The longest command payload.
pub const COMMAND_MAX: usize = 16;

/// Which part of a binding an override replaces.
pub const PART_WHOLE: u8 = 0;
pub const PART_UP: u8 = 1;
pub const PART_DOWN: u8 = 2;
pub const PART_LEFT: u8 = 3;
pub const PART_RIGHT: u8 = 4;
pub const PART_NEG: u8 = 5;
pub const PART_POS: u8 = 6;
pub const PART_COUNT: u8 = 7;

/// A binding a player chose in place of the map's: `part` of `control` in
/// `set`, for `seat`, is now the device input (`device`, `code`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Override {
    pub seat: u8,
    pub part: u8,
    pub device: u8,
    pub set: u32,
    pub control: u32,
    pub code: u32,
}

/// A command, by field. Its FMP type is the hash of its name; its payload:
///
///   set.on, set.off    [seat][0;3][set u32]
///   set.swap           [seat][0;3][off u32][on u32]
///   profile.use        [name u32]              0 for none
///   seat.assign        [input][seat][contact u16]
///   override.set       [seat][part][device][0][set u32][control u32][code u32]
///   override.clear     [seat]
///   capture.next       [seat]
///   capture.cancel     [seat]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    SetOn { seat: u8, set: u32 },
    SetOff { seat: u8, set: u32 },
    SetSwap { seat: u8, off: u32, on: u32 },
    ProfileUse { name: u32 },
    SeatAssign { input: u8, seat: u8, contact: u16 },
    OverrideSet(Override),
    OverrideClear { seat: u8 },
    CaptureNext { seat: u8 },
    CaptureCancel { seat: u8 },
}

/// Whether `seat` names one seat, or every one.
const fn seat_named(seat: u8) -> bool {
    (seat as usize) < MAX_SEATS || seat == SEAT_ALL
}

impl Command {
    /// Read a command; `None` for a type that is not one, or a payload it
    /// cannot have.
    pub fn decode(ty: u32, p: &[u8]) -> Option<Command> {
        let seat = p.first().copied()?;
        match ty {
            CMD_SET_ON | CMD_SET_OFF if p.len() == 8 && seat_named(seat) => {
                let set = le::u32_at(p, 4)?;
                Some(if ty == CMD_SET_ON {
                    Command::SetOn { seat, set }
                } else {
                    Command::SetOff { seat, set }
                })
            }
            CMD_SET_SWAP if p.len() == 12 && seat_named(seat) => Some(Command::SetSwap {
                seat,
                off: le::u32_at(p, 4)?,
                on: le::u32_at(p, 8)?,
            }),
            CMD_PROFILE_USE if p.len() == 4 => Some(Command::ProfileUse {
                name: le::u32_at(p, 0)?,
            }),
            CMD_SEAT_ASSIGN if p.len() == 4 => {
                let to = *p.get(1)?;
                if seat == 0 || seat > INPUT_AGENT || to as usize >= MAX_SEATS {
                    return None;
                }
                Some(Command::SeatAssign {
                    input: seat,
                    seat: to,
                    contact: le::u16_at(p, 2)?,
                })
            }
            CMD_OVERRIDE_SET if p.len() == 16 => Some(Command::OverrideSet(Override::fields(p)?)),
            CMD_OVERRIDE_CLEAR if p.len() == 1 && seat_named(seat) => {
                Some(Command::OverrideClear { seat })
            }
            CMD_CAPTURE_NEXT if p.len() == 1 && (seat as usize) < MAX_SEATS => {
                Some(Command::CaptureNext { seat })
            }
            CMD_CAPTURE_CANCEL if p.len() == 1 && (seat as usize) < MAX_SEATS => {
                Some(Command::CaptureCancel { seat })
            }
            _ => None,
        }
    }

    /// The command's FMP type and payload.
    pub fn encode(&self) -> (u32, [u8; COMMAND_MAX], usize) {
        let mut p = [0u8; COMMAND_MAX];
        match *self {
            Command::SetOn { seat, set } => {
                p[0] = seat;
                p[4..8].copy_from_slice(&set.to_le_bytes());
                (CMD_SET_ON, p, 8)
            }
            Command::SetOff { seat, set } => {
                p[0] = seat;
                p[4..8].copy_from_slice(&set.to_le_bytes());
                (CMD_SET_OFF, p, 8)
            }
            Command::SetSwap { seat, off, on } => {
                p[0] = seat;
                p[4..8].copy_from_slice(&off.to_le_bytes());
                p[8..12].copy_from_slice(&on.to_le_bytes());
                (CMD_SET_SWAP, p, 12)
            }
            Command::ProfileUse { name } => {
                p[..4].copy_from_slice(&name.to_le_bytes());
                (CMD_PROFILE_USE, p, 4)
            }
            Command::SeatAssign {
                input,
                seat,
                contact,
            } => {
                p[0] = input;
                p[1] = seat;
                p[2..4].copy_from_slice(&contact.to_le_bytes());
                (CMD_SEAT_ASSIGN, p, 4)
            }
            Command::OverrideSet(o) => (CMD_OVERRIDE_SET, o.record(0), 16),
            Command::OverrideClear { seat } => {
                p[0] = seat;
                (CMD_OVERRIDE_CLEAR, p, 1)
            }
            Command::CaptureNext { seat } => {
                p[0] = seat;
                (CMD_CAPTURE_NEXT, p, 1)
            }
            Command::CaptureCancel { seat } => {
                p[0] = seat;
                (CMD_CAPTURE_CANCEL, p, 1)
            }
        }
    }
}

impl Override {
    /// The fields of `override.set`'s payload and of a loaded record, which
    /// differ in the byte at 3.
    fn fields(p: &[u8]) -> Option<Override> {
        let o = Override {
            seat: *p.first()?,
            part: *p.get(1)?,
            device: *p.get(2)?,
            set: le::u32_at(p, 4)?,
            control: le::u32_at(p, 8)?,
            code: le::u32_at(p, 12)?,
        };
        let input = device_input(o.device);
        let named = input == INPUT_SCREEN && o.code != 0 || path_kind(input, o.code).is_some();
        ((o.seat as usize) < MAX_SEATS && o.part < PART_COUNT && named).then_some(o)
    }

    fn record(&self, tag: u8) -> [u8; LOAD_RECORD] {
        let s = self.set.to_le_bytes();
        let c = self.control.to_le_bytes();
        let k = self.code.to_le_bytes();
        [
            self.seat,
            self.part,
            self.device,
            tag,
            s[0],
            s[1],
            s[2],
            s[3],
            c[0],
            c[1],
            c[2],
            c[3],
            k[0],
            k[1],
            k[2],
            k[3],
        ]
    }
}

// ── Loaded records ───────────────────────────────────────────────────

/// Bytes of a record on the binder's `load` input and `overrides` output.
/// Byte 3 says what it is.
///
///   LOAD_OVERRIDE  [seat][part][device][tag][set u32][control u32][code u32]
///   LOAD_CLEAR     [seat][0][0][tag][0;12]   drop the seat's overrides
///                  (SEAT_ALL: every seat's)
///   LOAD_PROFILE   [0][0][0][tag][name u32][0;8]   a profile begins; one is
///                  held at a time, and this one takes its place
///   LOAD_BINDING   [count][types][replaces][tag][set u32][control u32][0;4]
///                  the profile's next binding, `count` LOAD_NODEs after it
///   LOAD_NODE      [place][0][0][tag][node 12]   `OP_CURVE`'s row is the
///                  place of a LOAD_CURVE run in the profile; a screen
///                  path's row is unused, its element found by its id
///   LOAD_CURVE     [curve][first point][0][tag][6 x i16]
///   LOAD_END       [0][0][0][tag][0;12]   the profile is whole and may be
///                  used
pub const LOAD_RECORD: usize = 16;
pub const OFF_LOAD_TAG: usize = 3;
pub const LOAD_OVERRIDE: u8 = 1;
pub const LOAD_CLEAR: u8 = 2;
pub const LOAD_PROFILE: u8 = 3;
pub const LOAD_BINDING: u8 = 4;
pub const LOAD_NODE: u8 = 5;
pub const LOAD_CURVE: u8 = 6;
pub const LOAD_END: u8 = 7;
/// Points one LOAD_CURVE carries.
pub const LOAD_CURVE_POINTS: usize = 6;

/// One loaded record, by field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Load {
    Override(Override),
    Clear {
        seat: u8,
    },
    Profile {
        name: u32,
    },
    Binding {
        count: u8,
        types: u8,
        replaces: u8,
        set: u32,
        control: u32,
    },
    Node {
        place: u8,
        node: Node,
    },
    Curve {
        curve: u8,
        first: u8,
        points: [i16; LOAD_CURVE_POINTS],
    },
    End,
}

impl Load {
    pub fn decode(b: &[u8; LOAD_RECORD]) -> Option<Load> {
        let word = |at: usize| le::u32_at(b, at);
        match b[OFF_LOAD_TAG] {
            LOAD_OVERRIDE => Some(Load::Override(Override::fields(b)?)),
            LOAD_CLEAR if seat_named(b[0]) => Some(Load::Clear { seat: b[0] }),
            LOAD_PROFILE => Some(Load::Profile { name: word(4)? }).filter(|_| word(4) != Some(0)),
            LOAD_BINDING if b[0] as usize <= MAX_BINDING_NODES => Some(Load::Binding {
                count: b[0],
                types: b[1],
                replaces: b[2],
                set: word(4)?,
                control: word(8)?,
            }),
            LOAD_NODE if (b[0] as usize) < MAX_BINDING_NODES => Some(Load::Node {
                place: b[0],
                node: Node::decode(b.last_chunk::<NODE_ROW>()?),
            }),
            LOAD_CURVE if (b[1] as usize) < CURVE_POINTS => {
                let mut points = [0i16; LOAD_CURVE_POINTS];
                for (i, p) in points.iter_mut().enumerate() {
                    *p = le::i16_at(b, 4 + i * 2)?;
                }
                Some(Load::Curve {
                    curve: b[0],
                    first: b[1],
                    points,
                })
            }
            LOAD_END => Some(Load::End),
            _ => None,
        }
    }

    pub fn encode(&self) -> [u8; LOAD_RECORD] {
        let mut b = [0u8; LOAD_RECORD];
        match *self {
            Load::Override(o) => return o.record(LOAD_OVERRIDE),
            Load::Clear { seat } => {
                b[0] = seat;
                b[OFF_LOAD_TAG] = LOAD_CLEAR;
            }
            Load::Profile { name } => {
                b[OFF_LOAD_TAG] = LOAD_PROFILE;
                b[4..8].copy_from_slice(&name.to_le_bytes());
            }
            Load::Binding {
                count,
                types,
                replaces,
                set,
                control,
            } => {
                b[0] = count;
                b[1] = types;
                b[2] = replaces;
                b[OFF_LOAD_TAG] = LOAD_BINDING;
                b[4..8].copy_from_slice(&set.to_le_bytes());
                b[8..12].copy_from_slice(&control.to_le_bytes());
            }
            Load::Node { place, node } => {
                b[0] = place;
                b[OFF_LOAD_TAG] = LOAD_NODE;
                b[4..].copy_from_slice(&node.encode());
            }
            Load::Curve {
                curve,
                first,
                points,
            } => {
                b[0] = curve;
                b[1] = first;
                b[OFF_LOAD_TAG] = LOAD_CURVE;
                for (out, p) in b[4..].chunks_exact_mut(2).zip(points) {
                    out.copy_from_slice(&p.to_le_bytes());
                }
            }
            Load::End => b[OFF_LOAD_TAG] = LOAD_END,
        }
        b
    }
}

/// Whether `node`, at `place` in a loaded binding, stands on its own; its
/// curve is one of `curves`. A screen path is held to the map by its id.
pub fn loaded_node_valid(node: &Node, place: usize, curves: usize) -> bool {
    node.valid(place, usize::from(u16::MAX) + 1, curves)
}

// ── Facts ────────────────────────────────────────────────────────────

pub const FACT_RECORD: usize = 16;
pub const FACT_BOUND: u8 = 1;
pub const FACT_LAST_USED: u8 = 2;
pub const FACT_SEAT: u8 = 3;
pub const FACT_CAPTURED: u8 = 4;

/// A BOUND's `index` byte: this is the control's last binding on the seat.
pub const BOUND_LAST: u8 = 0x80;

/// What the binder tells the application. Layout, by the first byte:
///
///   BOUND      [1][seat][index | LAST][part][control u32][code u32]
///              [device][set][label u16]
///              one path of one binding. A control's facts on a seat come
///              together, `index` counting from 0, and replace the ones
///              before; `device` 0 with LAST is a control nothing is bound
///              to. `set` is the set's place in the map, and `part` what
///              the path is of its binding (`PART_*`): for a stick a map
///              takes one direction of, that direction
///   LAST_USED  [2][seat][input][family][contact u16][0;10]
///   SEAT       [3][seat][input][family][contact u16][connected][0]
///              [vendor u16][product u16][0;4]
///              seat 0xFF is a device that has none yet: a pad nobody has
///              pressed a button on
///   CAPTURED   [4][seat][0][0][0;4][code u32][device][0][label u16]
///
/// A `label` is a code point: the character printed on the key or button,
/// or, for one with a name or a symbol, a code point of the private use
/// area from `LABEL_FIRST` (`LABEL_*`). 0 is none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fact {
    Bound {
        seat: u8,
        index: u8,
        last: bool,
        part: u8,
        control: u32,
        device: u8,
        code: u32,
        set: u8,
        label: u16,
    },
    LastUsed {
        seat: u8,
        input: u8,
        family: u8,
        contact: u16,
    },
    Seat {
        seat: u8,
        input: u8,
        family: u8,
        contact: u16,
        connected: bool,
        vendor: u16,
        product: u16,
    },
    Captured {
        seat: u8,
        device: u8,
        code: u32,
        label: u16,
    },
}

impl Fact {
    pub fn encode(&self) -> [u8; FACT_RECORD] {
        let mut b = [0u8; FACT_RECORD];
        match *self {
            Fact::Bound {
                seat,
                index,
                last,
                part,
                control,
                device,
                code,
                set,
                label,
            } => {
                b[0] = FACT_BOUND;
                b[1] = seat;
                b[2] = index & !BOUND_LAST | if last { BOUND_LAST } else { 0 };
                b[3] = part;
                b[4..8].copy_from_slice(&control.to_le_bytes());
                b[8..12].copy_from_slice(&code.to_le_bytes());
                b[12] = device;
                b[13] = set;
                b[14..].copy_from_slice(&label.to_le_bytes());
            }
            Fact::LastUsed {
                seat,
                input,
                family,
                contact,
            } => {
                b[0] = FACT_LAST_USED;
                b[1] = seat;
                b[2] = input;
                b[3] = family;
                b[4..6].copy_from_slice(&contact.to_le_bytes());
            }
            Fact::Seat {
                seat,
                input,
                family,
                contact,
                connected,
                vendor,
                product,
            } => {
                b[0] = FACT_SEAT;
                b[1] = seat;
                b[2] = input;
                b[3] = family;
                b[4..6].copy_from_slice(&contact.to_le_bytes());
                b[6] = connected as u8;
                b[8..10].copy_from_slice(&vendor.to_le_bytes());
                b[10..12].copy_from_slice(&product.to_le_bytes());
            }
            Fact::Captured {
                seat,
                device,
                code,
                label,
            } => {
                b[0] = FACT_CAPTURED;
                b[1] = seat;
                b[8..12].copy_from_slice(&code.to_le_bytes());
                b[12] = device;
                b[14..].copy_from_slice(&label.to_le_bytes());
            }
        }
        b
    }

    pub fn decode(b: &[u8; FACT_RECORD]) -> Option<Fact> {
        let seat = b[1];
        match b[0] {
            FACT_BOUND => Some(Fact::Bound {
                seat,
                index: b[2] & !BOUND_LAST,
                last: b[2] & BOUND_LAST != 0,
                part: b[3],
                control: le::read_u32(b, 4),
                device: b[12],
                code: le::read_u32(b, 8),
                set: b[13],
                label: le::read_u16(b, 14),
            }),
            FACT_LAST_USED => Some(Fact::LastUsed {
                seat,
                input: b[2],
                family: b[3],
                contact: le::read_u16(b, 4),
            }),
            FACT_SEAT => Some(Fact::Seat {
                seat,
                input: b[2],
                family: b[3],
                contact: le::read_u16(b, 4),
                connected: b[6] != 0,
                vendor: le::read_u16(b, 8),
                product: le::read_u16(b, 10),
            }),
            FACT_CAPTURED => Some(Fact::Captured {
                seat,
                device: b[12],
                code: le::read_u32(b, 8),
                label: le::read_u16(b, 14),
            }),
            _ => None,
        }
    }
}

/// Device families: which labels a pad prints. A keyboard, a pointer, a
/// screen and a switch are FAMILY_NONE.
pub const FAMILY_NONE: u8 = 0;
/// A pad whose maker is not known.
pub const FAMILY_GENERIC: u8 = 1;
pub const FAMILY_XBOX: u8 = 2;
pub const FAMILY_PLAYSTATION: u8 = 3;
pub const FAMILY_NINTENDO: u8 = 4;
pub const FAMILY_COUNT: u8 = 5;

/// Labels with no character of their own, from the private use area. The
/// text each stands for is `fluxor_sdk::input::label_text`.
pub const LABEL_FIRST: u16 = 0xE000;
pub const LABEL_L1: u16 = 0xE000;
pub const LABEL_R1: u16 = 0xE001;
pub const LABEL_L2: u16 = 0xE002;
pub const LABEL_R2: u16 = 0xE003;
pub const LABEL_L3: u16 = 0xE004;
pub const LABEL_R3: u16 = 0xE005;
pub const LABEL_LB: u16 = 0xE006;
pub const LABEL_RB: u16 = 0xE007;
pub const LABEL_LT: u16 = 0xE008;
pub const LABEL_RT: u16 = 0xE009;
pub const LABEL_LS: u16 = 0xE00A;
pub const LABEL_RS: u16 = 0xE00B;
pub const LABEL_L: u16 = 0xE00C;
pub const LABEL_R: u16 = 0xE00D;
pub const LABEL_ZL: u16 = 0xE00E;
pub const LABEL_ZR: u16 = 0xE00F;
pub const LABEL_SELECT: u16 = 0xE010;
pub const LABEL_START: u16 = 0xE011;
pub const LABEL_VIEW: u16 = 0xE012;
pub const LABEL_MENU: u16 = 0xE013;
pub const LABEL_SHARE: u16 = 0xE014;
pub const LABEL_OPTIONS: u16 = 0xE015;
pub const LABEL_HOME: u16 = 0xE016;
pub const LABEL_DPAD_UP: u16 = 0xE017;
pub const LABEL_DPAD_DOWN: u16 = 0xE018;
pub const LABEL_DPAD_LEFT: u16 = 0xE019;
pub const LABEL_DPAD_RIGHT: u16 = 0xE01A;
pub const LABEL_LEFT_STICK: u16 = 0xE01B;
pub const LABEL_RIGHT_STICK: u16 = 0xE01C;
pub const LABEL_SOUTH: u16 = 0xE01D;
pub const LABEL_EAST: u16 = 0xE01E;
pub const LABEL_WEST: u16 = 0xE01F;
pub const LABEL_NORTH: u16 = 0xE020;
pub const LABEL_ENTER: u16 = 0xE021;
pub const LABEL_ESCAPE: u16 = 0xE022;
pub const LABEL_BACKSPACE: u16 = 0xE023;
pub const LABEL_TAB: u16 = 0xE024;
pub const LABEL_SPACE: u16 = 0xE025;
pub const LABEL_CAPS_LOCK: u16 = 0xE026;
pub const LABEL_SHIFT: u16 = 0xE027;
pub const LABEL_CTRL: u16 = 0xE028;
pub const LABEL_ALT: u16 = 0xE029;
pub const LABEL_META: u16 = 0xE02A;
pub const LABEL_INSERT: u16 = 0xE02B;
pub const LABEL_DELETE: u16 = 0xE02C;
pub const LABEL_KEY_HOME: u16 = 0xE02D;
pub const LABEL_END: u16 = 0xE02E;
pub const LABEL_PAGE_UP: u16 = 0xE02F;
pub const LABEL_PAGE_DOWN: u16 = 0xE030;
pub const LABEL_MOUSE: u16 = 0xE031;
pub const LABEL_WHEEL: u16 = 0xE032;
pub const LABEL_MOUSE_PRIMARY: u16 = 0xE033;
pub const LABEL_MOUSE_SECONDARY: u16 = 0xE034;
pub const LABEL_MOUSE_MIDDLE: u16 = 0xE035;
/// F1; F2 to F24 follow it.
pub const LABEL_F1: u16 = 0xE040;
pub const LABEL_F24: u16 = LABEL_F1 + 23;

// ── Journal ──────────────────────────────────────────────────────────

pub const JOURNAL_RECORD: usize = 32;
/// The most a journal record carries: a command's type and payload.
pub const JOURNAL_PAYLOAD: usize = 24;

/// A device's, a peer's or an agent's record, as it arrived.
pub const JOURNAL_INPUT: u8 = 1;
/// The input closed: everything held on it was released.
pub const JOURNAL_CLOSED: u8 = 2;

/// One thing the binder acted on:
///
///   [0]      kind    JOURNAL_*
///   [1]      input   INPUT_*
///   [2]      len     payload bytes, 0..=JOURNAL_PAYLOAD
///   [3]      0
///   [4..8]   time    u32  the host's clock, milliseconds, wrapping
///   [8..32]  payload the record in its own contract's bytes: a command as
///            [type u32] and its payload; a remote record as
///            [peer u16][0;2] and the `ControlEvents` record, and the end
///            of a peer's session, on INPUT_REMOTE_SESSIONS, as [peer u16],
///            `peer` being the binder's own number for it. Zeros past
///            `len`
///
/// The binder leaves out every key that arrives while the keyboard is
/// claimed, but for the release of a key recorded as pressed before the
/// claim: typed text is never in a journal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JournalRecord {
    pub kind: u8,
    pub input: u8,
    pub len: u8,
    pub time: u32,
    pub payload: [u8; JOURNAL_PAYLOAD],
}

impl JournalRecord {
    /// A record carrying `payload`; `None` when it is longer than one
    /// record holds.
    pub fn new(kind: u8, input: u8, time: u32, payload: &[u8]) -> Option<JournalRecord> {
        let mut p = [0u8; JOURNAL_PAYLOAD];
        p.get_mut(..payload.len())?.copy_from_slice(payload);
        Some(JournalRecord {
            kind,
            input,
            len: payload.len() as u8,
            time,
            payload: p,
        })
    }

    pub fn encode(&self) -> [u8; JOURNAL_RECORD] {
        let mut b = [0u8; JOURNAL_RECORD];
        b[0] = self.kind;
        b[1] = self.input;
        b[2] = self.len;
        b[4..8].copy_from_slice(&self.time.to_le_bytes());
        b[8..].copy_from_slice(&self.payload);
        b
    }

    pub fn decode(b: &[u8; JOURNAL_RECORD]) -> Option<JournalRecord> {
        let r = JournalRecord {
            kind: b[0],
            input: b[1],
            len: b[2],
            time: le::read_u32(b, 4),
            payload: *b.last_chunk::<JOURNAL_PAYLOAD>()?,
        };
        let known = matches!(r.kind, JOURNAL_INPUT | JOURNAL_CLOSED)
            && r.input != 0
            && r.input < INPUT_COUNT
            && r.len as usize <= JOURNAL_PAYLOAD
            && b[3] == 0;
        known.then_some(r)
    }

    /// The bytes the record carries.
    pub fn bytes(&self) -> &[u8] {
        self.payload.get(..self.len as usize).unwrap_or(&[])
    }
}

const _: () = assert!(4 + COMMAND_MAX <= JOURNAL_PAYLOAD);
const _: () = assert!(4 + control::EVENT_SIZE <= JOURNAL_PAYLOAD);
const _: () = assert!(OFF_MAP_CURVES + 4 == MAP_HEADER);
