//! The binder without its channels: device records in, the application's
//! controls out.
//!
//! The engine keeps what each device holds (`device.rs`) and works a
//! control's value out from that whenever something it is bound to changes:
//! every binding of the control that is active on the seat gives a value,
//! and `fluxor_sdk::input::merge` makes one of them. So a binding holds
//! nothing of its own but a few bits for each of its nodes: whether it is
//! past its press point, whether a toggle is latched, and whether a source
//! that was held when the binding started to work is still waited out.
//!
//! What goes out waits in a [`Cell`] for each control and seat until its
//! channel takes it. A cell remembers what the consumer was last told, so a
//! press and its release that both waited go out as a pulse, and a release
//! and a new press that both waited go out as both.

use fluxor_abi::contracts::input::binding::*;
use fluxor_abi::contracts::input::control::{self, fnv1a32, released, Event, VALUE_MAX};
use fluxor_abi::contracts::input::{gamepad, key, pointer, switches};
use fluxor_sdk::input::devices as names;
use fluxor_sdk::input::merge::{reach2, Applied, Holder, Holders, Merge, Sum};

use super::device::{home_seat, Devices, NO_SEAT, PADS, PEERS};
use super::shape;

/// Keys a host's own label is kept for: the ones that write something.
pub const LABELLED_KEYS: usize = 0x65;
/// How far a stick or a trigger with no dead zone of its own goes before it
/// counts as used.
const REST: u16 = 3932;
/// Where a stick or a trigger a player bound to a button presses and lets
/// go.
const PRESS_AT: u16 = 16_383;
const PRESS_RELEASE: u16 = 13_106;
/// Curves a loaded profile holds.
pub const LOADED_CURVES: usize = 4;
/// Lanes a binding's nodes keep bits for: one for each pad of a binding
/// that names any pad, one for each seat of one that does not.
const LANES: usize = control::MAX_SEATS;

/// In a holder's seat: `control` is a screen element's id. An element and a
/// control may share a name.
const ELEMENT: u8 = 0x80;

/// Something a graph's author should hear about once, as bits of
/// [`Engine::trouble`].
pub const TROUBLE_RECORD: u8 = 1 << 0;
pub const TROUBLE_HOLDERS: u8 = 1 << 1;
pub const TROUBLE_NAME: u8 = 1 << 2;
pub const TROUBLE_OVERRIDES: u8 = 1 << 3;
pub const TROUBLE_LOAD: u8 = 1 << 4;
pub const TROUBLE_PEERS: u8 = 1 << 5;

/// One control on one seat: its value, and what is still to be said of it.
/// A delta's four value fields are the motion still to be sent (`Sum`), and
/// its two pulse fields the fraction carried to the next.
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct Cell {
    x: i16,
    y: i16,
    sent_x: i16,
    sent_y: i16,
    pulse_x: i16,
    pulse_y: i16,
    contact: u16,
    /// The input the latest change came in on.
    origin: u8,
    /// Pulses still to be sent, and `RELEASE`.
    owed: u8,
}

/// The consumer has yet to hear of a release that a new press followed.
const RELEASE: u8 = 0x80;

impl Cell {
    fn sum(&self) -> Sum {
        let word = |l: i16, h: i16| i32::from(l as u16) | i32::from(h) << 16;
        Sum {
            x: word(self.x, self.y),
            y: word(self.sent_x, self.sent_y),
        }
    }

    fn set_sum(&mut self, s: Sum) {
        (self.x, self.y) = (s.x as i16, (s.x >> 16) as i16);
        (self.sent_x, self.sent_y) = (s.y as i16, (s.y >> 16) as i16);
    }
}

/// A player's own binding, and what it takes the place of.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Chosen {
    pub o: Override,
    /// The map's rows, or `NO_ROW` for a name this map does not have.
    control: u16,
    set: u8,
    used: bool,
    /// The binding whose device input this one's takes the place of, or
    /// `NO_ROW` when it stands on its own.
    row: u16,
    /// Bits by lane, as a node's.
    wait: u8,
    down: u8,
}

const NO_ROW: u16 = 0xFFFF;

impl Default for Chosen {
    fn default() -> Chosen {
        Chosen {
            o: Override {
                seat: 0,
                part: 0,
                device: 0,
                set: 0,
                control: 0,
                code: 0,
            },
            control: NO_ROW,
            set: 0,
            used: false,
            row: NO_ROW,
            wait: 0,
            down: 0,
        }
    }
}

/// What a node remembers, a bit for each lane.
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct Memory {
    /// A path: held since before its binding started to work, so nothing
    /// until it is let go. A toggle: its button was down.
    wait: u8,
    /// Past its press point, or latched.
    down: u8,
}

/// The rows the engine works in, given by whoever holds its memory. How
/// many of each is [`Sizes`].
pub struct Store<'a> {
    /// First binding of each control, and one past the last.
    pub first: &'a mut [u16],
    /// The seats each binding is active on, a bit each.
    pub active: &'a mut [u8],
    pub memory: &'a mut [Memory],
    pub cells: &'a mut [Cell],
    pub holders: &'a mut [Holder],
    /// What the facts of each control and seat were when last sent.
    pub said: &'a mut [u32],
    pub chosen: &'a mut [Chosen],
    /// A loaded profile.
    pub loaded: &'a mut [Binding],
    pub loaded_nodes: &'a mut [Node],
    pub loaded_curves: &'a mut [[i16; CURVE_POINTS]],
}

/// Rows of each table of a [`Store`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sizes {
    pub first: usize,
    pub active: usize,
    pub memory: usize,
    pub cells: usize,
    pub holders: usize,
    pub chosen: usize,
    pub loaded: usize,
    pub loaded_nodes: usize,
    pub loaded_curves: usize,
}

impl Sizes {
    /// What `map` takes, with room for `holders` things held on the screen
    /// and by remote devices, `chosen` bindings of the players' own, and a
    /// loaded profile of `loaded` nodes.
    pub fn of(map: &Map<'_>, holders: usize, chosen: usize, loaded: usize) -> Sizes {
        // A binding has a node or more, or takes others away.
        Sizes {
            first: usize::from(map.controls) + 1,
            active: usize::from(map.bindings) + loaded,
            memory: usize::from(map.nodes) + loaded,
            cells: usize::from(map.controls) * usize::from(map.seat_count),
            holders,
            chosen,
            loaded,
            loaded_nodes: loaded,
            loaded_curves: if loaded == 0 { 0 } else { LOADED_CURVES },
        }
    }

    pub fn bytes(&self) -> usize {
        use core::mem::size_of;
        self.first * size_of::<u16>()
            + self.active
            + self.memory * size_of::<Memory>()
            + self.cells * (size_of::<Cell>() + size_of::<u32>())
            + self.holders * size_of::<Holder>()
            + self.chosen * size_of::<Chosen>()
            + self.loaded * size_of::<Binding>()
            + self.loaded_nodes * size_of::<Node>()
            + self.loaded_curves * size_of::<[i16; CURVE_POINTS]>()
    }
}

/// What a change came in on.
#[derive(Clone, Copy)]
struct Cause {
    input: u8,
    contact: u16,
}

/// What a path gives: its value, its kind, and when it last changed.
#[derive(Clone, Copy, Default)]
struct Value {
    x: i16,
    y: i16,
    order: u32,
}

pub struct Engine<'a> {
    pub map: Map<'a>,
    store: Store<'a>,
    pub devices: Devices,
    /// Sets on, a bit each, by seat.
    on: [u32; control::MAX_SEATS],
    /// The profile in use: the map's row, `LOADED_PROFILE` or `NO_PROFILE`.
    profile: u8,
    /// The profile last asked for, by name, which may not be loaded yet.
    wanted: u32,
    loaded_name: u32,
    loaded_whole: bool,
    /// Rows of the loaded profile, its curves, and how many nodes its last
    /// binding still has to come.
    loaded_len: u16,
    loaded_nodes: u16,
    loaded_curves: u8,
    loaded_owed: u8,
    /// Seats whose keyboard is claimed, and seats whose next press is
    /// caught.
    claimed: u8,
    catching: u8,
    /// Keys pressed while the keyboard was claimed: what was typed.
    typed: [u32; 8],
    /// What the host says each key prints.
    labels: [u16; LABELLED_KEYS],
    /// Changes so far, which is what "latest" goes by.
    clock: u32,
    /// Outputs with something to say, a bit each.
    waiting: u8,
    pub trouble: u8,
    used: [Used; control::MAX_SEATS],
    /// Seats whose last use is still to be told.
    used_owed: u8,
    /// Devices whose seat is still to be told, by `seat_bit`.
    seats_owed: u32,
    caught: [(u8, u32); control::MAX_SEATS],
    caught_owed: u8,
    /// The facts have to be gone through, and where that has come to.
    facts_owed: bool,
    fact_cell: u16,
    fact_index: u8,
    /// Seats whose overrides are still to be given out, and how far the
    /// lowest has come.
    overrides_owed: u8,
    override_at: u8,
    /// Motor levels each pad was last told.
    motors: [(u8, u8); PADS],
}

/// The device a seat was last played with.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Used {
    input: u8,
    family: u8,
    contact: u16,
}

/// The bit of a device in `seats_owed`; `None` for one whose seat is not
/// told.
fn seat_bit(input: u8, contact: u16) -> Option<u32> {
    let at = match input {
        INPUT_PADS => contact,
        INPUT_VIRTUAL_PADS => PADS as u16 + contact,
        INPUT_REMOTE => 2 * PADS as u16 + contact,
        INPUT_KEYS => 16,
        INPUT_POINTER => 17,
        INPUT_SCREEN => 18,
        INPUT_SWITCHES => 19 + contact,
        _ => return None,
    };
    (at < 32).then(|| 1 << at)
}

impl<'a> Engine<'a> {
    /// The engine at rest: every device let go, the sets the map starts
    /// with on. `store` has the rows `Sizes` says, all zero.
    pub fn new(map: Map<'a>, store: Store<'a>) -> Engine<'a> {
        let mut e = Engine {
            devices: Devices::new(&map),
            map,
            store,
            on: [0; control::MAX_SEATS],
            profile: NO_PROFILE,
            wanted: 0,
            loaded_name: 0,
            loaded_whole: false,
            loaded_len: 0,
            loaded_nodes: 0,
            loaded_curves: 0,
            loaded_owed: 0,
            claimed: 0,
            catching: 0,
            typed: [0; 8],
            labels: [0; LABELLED_KEYS],
            clock: 0,
            waiting: 0,
            trouble: 0,
            used: [Used::default(); control::MAX_SEATS],
            used_owed: 0,
            seats_owed: 0,
            caught: [(0, 0); control::MAX_SEATS],
            caught_owed: 0,
            facts_owed: true,
            fact_cell: 0,
            fact_index: 0,
            overrides_owed: 0,
            override_at: 0,
            motors: [(0, 0); PADS],
        };
        let mut row = 0;
        for c in 0..=e.map.controls {
            while row < e.map.bindings && e.map.binding(row).is_some_and(|b| b.control < c) {
                row += 1;
            }
            if let Some(at) = e.store.first.get_mut(usize::from(c)) {
                *at = row;
            }
        }
        for c in 0..e.map.controls {
            let (x, y) = released(e.kind(c));
            for s in 0..e.map.seat_count {
                if let Some(cell) = e.cell(c, s) {
                    if x != 0 {
                        (cell.x, cell.y, cell.sent_x, cell.sent_y) = (x, y, x, y);
                    }
                }
            }
        }
        e.begin();
        e
    }

    /// The sets the map starts with, no profile, no choice of a player's.
    fn begin(&mut self) {
        let mut start = 0u32;
        for i in 0..self.map.sets {
            if self
                .map
                .set(i as u8)
                .is_some_and(|s| s.flags & (SET_START | SET_ALWAYS) != 0)
            {
                start |= 1 << i;
            }
        }
        self.on = [start; control::MAX_SEATS];
        self.profile = NO_PROFILE;
        self.wanted = 0;
        self.loaded_name = 0;
        self.loaded_whole = false;
        self.loaded_len = 0;
        self.loaded_nodes = 0;
        for row in self.store.chosen.iter_mut() {
            *row = Chosen::default();
        }
        self.claimed = 0;
        self.catching = 0;
        self.typed = [0; 8];
        self.rebind(INPUT_COMMANDS);
    }

    /// Start over, as a recording does: everything held is let go and every
    /// switch is as the map has it. What hosts said their keys print stays.
    pub fn restart(&mut self) {
        for holder in self.store.holders.iter_mut() {
            *holder = Holder::default();
        }
        self.devices = Devices::new(&self.map);
        for row in self.store.active.iter_mut() {
            *row = 0;
        }
        self.begin();
        self.facts_owed = true;
    }

    // ── Rows ─────────────────────────────────────────────────────────

    fn kind(&self, control: u16) -> u8 {
        self.map.control(control).map_or(0, |c| c.kind)
    }

    fn seat_count(&self) -> u8 {
        self.map.seat_count
    }

    fn cell_at(&self, control: u16, seat: u8) -> usize {
        usize::from(control) * usize::from(self.map.seat_count) + usize::from(seat)
    }

    fn cell(&mut self, control: u16, seat: u8) -> Option<&mut Cell> {
        let at = self.cell_at(control, seat);
        self.store.cells.get_mut(at)
    }

    /// Binding `r`: the map's rows, and a loaded profile's after them.
    fn row(&self, r: u16) -> Option<Binding> {
        match r.checked_sub(self.map.bindings) {
            None => self.map.binding(r),
            Some(l) if l < self.loaded_len => self.store.loaded.get(usize::from(l)).copied(),
            Some(_) => None,
        }
    }

    fn node(&self, r: u16, row: &Binding, n: u8) -> Option<Node> {
        let at = row.first + u16::from(n);
        if r < self.map.bindings {
            self.map.node(at)
        } else {
            self.store.loaded_nodes.get(usize::from(at)).copied()
        }
    }

    /// Where node `n` of binding `r` keeps its bits.
    fn memory_at(&self, r: u16, row: &Binding, n: u8) -> usize {
        let base = if r < self.map.bindings {
            0
        } else {
            usize::from(self.map.nodes)
        };
        base + usize::from(row.first) + usize::from(n)
    }

    fn rows(&self) -> u16 {
        self.map.bindings + self.loaded_len
    }

    /// The bindings of `control`: the map's run of them, and every row of a
    /// loaded profile, which the caller asks about one by one.
    fn rows_of(&self, control: u16) -> (u16, u16) {
        let at = |i: u16| self.store.first.get(usize::from(i)).copied().unwrap_or(0);
        (at(control), at(control + 1))
    }

    /// The `i`th binding of `control`, and its row.
    fn nth_row(&self, control: u16, i: u16) -> Option<(u16, Option<Binding>)> {
        let (from, to) = self.rows_of(control);
        if i < to - from {
            return Some((from + i, self.map.binding(from + i)));
        }
        let l = i - (to - from);
        if l >= self.loaded_len {
            return None;
        }
        let r = self.map.bindings + l;
        Some((r, self.row(r).filter(|b| b.control == control)))
    }

    /// Whether a binding names any pad, and so has a lane for each.
    fn any_pad(&self, r: u16, row: &Binding) -> bool {
        row.types & (type_bit(INPUT_PADS) | type_bit(INPUT_VIRTUAL_PADS)) != 0
            && (0..row.count)
                .filter_map(|n| self.node(r, row, n))
                .any(|n| n.op == OP_PATH && any_pad_path(n.arg))
    }

    /// The seat lane `lane` of a binding is played from.
    fn lane_seat(&self, row: &Binding, any_pad: bool, lane: u8) -> u8 {
        if !any_pad {
            return lane;
        }
        let slot = usize::from(lane);
        let seat = |input: u8| {
            self.devices
                .pad(input, slot)
                .filter(|p| row.types & type_bit(input) != 0 && p.present)
                .map(|p| p.seat)
        };
        let other = row.types & !(type_bit(INPUT_PADS) | type_bit(INPUT_VIRTUAL_PADS)) != 0;
        match seat(INPUT_PADS).or_else(|| seat(INPUT_VIRTUAL_PADS)) {
            Some(seat) => seat,
            // A binding that also names a key works without a pad.
            None if lane == 0 && other => self.devices.keys_seat,
            None => NO_SEAT,
        }
    }

    // ── What is bound ────────────────────────────────────────────────

    /// The device kinds whose default bindings the profile in use replaces,
    /// for `control` in `set`.
    fn replaced(&self, control: u16, set: u8) -> u8 {
        if self.profile == NO_PROFILE {
            return 0;
        }
        let mut types = 0;
        let mut i = 0;
        while let Some((_, row)) = self.nth_row(control, i) {
            i += 1;
            if let Some(b) = row.filter(|b| b.set == set && b.profile == self.profile) {
                types |= b.replaces;
            }
        }
        types
    }

    /// Whether binding `r` is one of the seat's: not one a profile or the
    /// player's own choice took the place of. Whether its set is on is
    /// another matter.
    fn stands(&self, r: u16, row: &Binding, seat: u8) -> bool {
        let layer = if row.profile == NO_PROFILE {
            row.types & self.replaced(row.control, row.set) == 0
        } else {
            row.profile == self.profile
        };
        layer
            && row.count > 0
            && !self.store.chosen.iter().any(|c| {
                c.used
                    && c.o.part == PART_WHOLE
                    && c.o.seat == seat
                    && (c.control, c.set) == (row.control, row.set)
                    && row.types & type_bit(device_input(c.o.device)) != 0
                    && c.row != r
            })
    }

    /// The device input node `n` of binding `r` reads on `seat`: the map's,
    /// or the one the player chose in its place.
    fn path(&self, r: u16, row: &Binding, n: u8, node: &Node, seat: u8) -> (u8, u32) {
        let own = (node.arg, node.code());
        if self.store.chosen.is_empty() {
            return own;
        }
        let part = self.part(r, row, n);
        self.store
            .chosen
            .iter()
            .find(|c| {
                c.used
                    && c.o.seat == seat
                    && (c.control, c.set) == (row.control, row.set)
                    && device_input(c.o.device) == device_input(node.arg)
                    && if c.o.part == PART_WHOLE {
                        c.row == r
                    } else {
                        c.o.part == part
                    }
            })
            .map_or(own, |c| (c.o.device, c.o.code))
    }

    /// The part of its composite that node `n` is, or `PART_WHOLE`.
    fn part(&self, r: u16, row: &Binding, n: u8) -> u8 {
        let Some(root) = row.count.checked_sub(1).and_then(|n| self.node(r, row, n)) else {
            return PART_WHOLE;
        };
        let n = u16::from(n);
        match root.op {
            OP_DPAD if root.a == n => PART_UP,
            OP_DPAD if root.b == n => PART_DOWN,
            OP_DPAD if root.c == n => PART_LEFT,
            OP_DPAD if root.d == n => PART_RIGHT,
            OP_AXIS if root.a == n => PART_NEG,
            OP_AXIS if root.b == n => PART_POS,
            _ => PART_WHOLE,
        }
    }

    /// Work out again which bindings are active where, after a set, a
    /// profile, a loaded profile or a player's choice changed. What is held
    /// already waits in a binding that starts to work, and everything is
    /// settled as one change.
    fn rebind(&mut self, input: u8) {
        self.place_choices();
        for r in 0..self.rows() {
            let Some(row) = self.row(r) else { continue };
            let mut now = 0u8;
            for seat in 0..self.seat_count() {
                let on = self.on.get(usize::from(seat)).copied().unwrap_or(0);
                if on & 1 << row.set != 0 && self.stands(r, &row, seat) {
                    now |= 1 << seat;
                }
            }
            let was = match self.store.active.get_mut(usize::from(r)) {
                Some(active) => core::mem::replace(active, now),
                None => 0,
            };
            let new = now & !was;
            if new != 0 {
                self.start(r, &row, new);
            }
        }
        for i in 0..self.store.chosen.len() {
            self.start_choice(i);
        }
        self.settle_all(Cause { input, contact: 0 });
    }

    /// Binding `r` starts to work on `seats`: a source held now is waited
    /// out, and no press or latch is left from before.
    fn start(&mut self, r: u16, row: &Binding, seats: u8) {
        let any = self.any_pad(r, row);
        for lane in 0..LANES as u8 {
            let seat = self.lane_seat(row, any, lane);
            if any && usize::from(lane) >= PADS {
                break;
            }
            // A lane with no pad on it has nothing held; its pad's binding
            // starts when it takes a seat.
            if seat != NO_SEAT && seats & 1u8.checked_shl(u32::from(seat)).unwrap_or(0) == 0 {
                continue;
            }
            for n in 0..row.count {
                let Some(node) = self.node(r, row, n) else {
                    continue;
                };
                let held = node.op == OP_PATH
                    && seat != NO_SEAT
                    && self.held(r, row, n, &node, lane, seat);
                let at = self.memory_at(r, row, n);
                if let Some(m) = self.store.memory.get_mut(at) {
                    let bit = 1 << lane;
                    m.down &= !bit;
                    m.wait = if held { m.wait | bit } else { m.wait & !bit };
                }
            }
        }
    }

    /// Whether the device input path node `n` reads is held on `lane`.
    fn held(&self, r: u16, row: &Binding, n: u8, node: &Node, lane: u8, seat: u8) -> bool {
        let (device, code) = self.path(r, row, n, node, seat);
        let (kind, value) = self.read(device, code, lane, seat);
        is_held(kind, value, node.c)
    }

    /// Make every active binding wait out the held sources that `which`
    /// names: a claim or a catch ended, or a device took a seat.
    fn wait_out(&mut self, which: impl Fn(u8, u8) -> bool) {
        for r in 0..self.rows() {
            let Some(row) = self.row(r) else { continue };
            let active = self.store.active.get(usize::from(r)).copied().unwrap_or(0);
            let any = self.any_pad(r, &row);
            for lane in 0..LANES as u8 {
                let seat = self.lane_seat(&row, any, lane);
                if active & 1u8.checked_shl(u32::from(seat)).unwrap_or(0) == 0 {
                    continue;
                }
                for n in 0..row.count {
                    let Some(node) = self.node(r, &row, n).filter(|n| n.op == OP_PATH) else {
                        continue;
                    };
                    let (device, _) = self.path(r, &row, n, &node, seat);
                    // The slot a path without one reads is its lane's.
                    let slot = device_slot(device).unwrap_or(lane);
                    if which(device_input(device) << 4 | slot & 0x0F, seat)
                        && self.held(r, &row, n, &node, lane, seat)
                    {
                        let at = self.memory_at(r, &row, n);
                        if let Some(m) = self.store.memory.get_mut(at) {
                            m.wait |= 1 << lane;
                        }
                    }
                }
            }
        }
        for i in 0..self.store.chosen.len() {
            let Some(c) = self.store.chosen.get(i).copied().filter(|c| c.used) else {
                continue;
            };
            for lane in self.choice_lanes(&c) {
                let slot = device_slot(c.o.device).unwrap_or(lane);
                let (kind, value) = self.read(c.o.device, c.o.code, lane, c.o.seat);
                if which(device_input(c.o.device) << 4 | slot & 0x0F, c.o.seat)
                    && is_held(kind, value, REST)
                {
                    if let Some(c) = self.store.chosen.get_mut(i) {
                        c.wait |= 1 << lane;
                    }
                }
            }
        }
    }

    // ── Reading devices ──────────────────────────────────────────────

    /// The value of a device input on `seat`, whoever is bound to it: at
    /// rest when its device is another seat's. `lane` is the pad a path to
    /// any pad reads.
    fn read(&self, device: u8, code: u32, lane: u8, seat: u8) -> (u8, Value) {
        let input = device_input(device);
        let d = &self.devices;
        let button = |down: bool| Value {
            x: shape::button(down),
            ..Value::default()
        };
        if input == INPUT_SCREEN {
            let kind = self
                .map
                .find_screen(code)
                .and_then(|r| self.map.screen_row(r))
                .map_or(control::KIND_BUTTON, |(_, kind)| kind);
            let mut m = Merge::new(kind);
            let mut order = 0;
            for h in self.store.holders.iter() {
                if h.control == code && h.seat == seat | ELEMENT && m.add(h.x, h.y, h.order) {
                    order = h.order;
                }
            }
            let (x, y) = m.value();
            // A level nobody has set has no value to give.
            let kind = if kind == control::KIND_LEVEL && !m.held() {
                NO_KIND
            } else {
                kind
            };
            return (kind, Value { x, y, order });
        }
        let kind = path_kind(input, code).unwrap_or(NO_KIND);
        let value = match input {
            INPUT_KEYS => button(d.keys_seat == seat && d.key(code)),
            INPUT_PADS | INPUT_VIRTUAL_PADS => {
                let slot = usize::from(device_slot(device).unwrap_or(lane));
                let (x, y) = d
                    .pad(input, slot)
                    .filter(|p| p.present && p.seat == seat)
                    .map_or((0, 0), |p| p.read(code));
                Value { x, y, order: 0 }
            }
            INPUT_POINTER => button(
                d.pointer_seat == seat
                    && code & !0xFF == CODE_POINTER_BUTTON
                    && d.pointer_button(code & 0xFF),
            ),
            INPUT_SWITCHES => {
                let bank = usize::from(device_slot(device).unwrap_or(0));
                let on = |b: &[u8]| b.get(bank) == Some(&seat);
                button(
                    on(&d.bank_seats)
                        && d.banks.get(bank).copied().unwrap_or(0)
                            & 1u32.checked_shl(code).unwrap_or(0)
                            != 0,
                )
            }
            _ => Value::default(),
        };
        (kind, value)
    }

    /// Whether bindings on `seat` may read `input` now.
    fn open(&self, input: u8, seat: u8) -> bool {
        let bit = 1u8.checked_shl(u32::from(seat)).unwrap_or(0);
        self.catching & bit == 0 && (input != INPUT_KEYS || self.claimed & bit == 0)
    }

    /// Whether `control` takes what comes in on `input`.
    fn admits(&self, control: u16, input: u8) -> bool {
        self.map
            .control(control)
            .is_some_and(|c| c.sources & source_bit(input_source(input)) != 0)
    }

    // ── Working a control out ────────────────────────────────────────

    /// What binding `r` makes of its sources on `lane`, or `None` when it
    /// has no value to give.
    fn eval(&mut self, r: u16, row: &Binding, lane: u8, seat: u8) -> Option<Value> {
        let mut values = [Value::default(); MAX_BINDING_NODES];
        let mut out = None;
        let bit = 1u8 << lane;
        for n in 0..row.count {
            let node = self.node(r, row, n)?;
            let at = self.memory_at(r, row, n);
            let mut m = self.store.memory.get(at).copied().unwrap_or_default();
            let of = |i: u16| values.get(usize::from(i)).copied().unwrap_or_default();
            let a = of(node.a);
            let down = |i: u16| of(i).x != 0;
            let pressed = |on: bool| Value {
                x: shape::button(on),
                order: a.order,
                ..a
            };
            let value = match node.op {
                OP_PATH => {
                    let (device, code) = self.path(r, row, n, &node, seat);
                    let input = device_input(device);
                    let (kind, value) = self.read(device, code, lane, seat);
                    if kind == NO_KIND {
                        return None;
                    }
                    let held = is_held(kind, value, node.c);
                    if !held {
                        m.wait &= !bit;
                    }
                    if m.wait & bit != 0
                        || !self.open(input, seat)
                        || !self.admits(row.control, input)
                    {
                        let (x, y) = released(kind);
                        Value { x, y, order: 0 }
                    } else {
                        value
                    }
                }
                OP_DPAD => {
                    let (x, y) =
                        shape::dpad(down(node.a), down(node.b), down(node.c), down(node.d));
                    Value { x, y, order: 0 }
                }
                OP_AXIS => Value {
                    x: shape::axis(down(node.a), down(node.b)),
                    ..Value::default()
                },
                OP_SPLIT | OP_THRESHOLD => {
                    let held = m.down & bit != 0;
                    let on = if node.op == OP_SPLIT {
                        shape::split((a.x, a.y), node.arg, node.b, node.c, held)
                    } else {
                        shape::threshold(a.x, node.b, node.c, held)
                    };
                    m.down = if on { m.down | bit } else { m.down & !bit };
                    pressed(on)
                }
                OP_CHORD => pressed(down(node.a) && down(node.b)),
                OP_TOGGLE => {
                    let was = m.wait & bit != 0;
                    if a.x != 0 && !was {
                        m.down ^= bit;
                    }
                    m.wait = if a.x != 0 {
                        m.wait | bit
                    } else {
                        m.wait & !bit
                    };
                    pressed(m.down & bit != 0)
                }
                OP_DEADZONE => {
                    let (x, y) = shape::deadzone((a.x, a.y), node.b);
                    Value { x, y, ..a }
                }
                OP_CURVE => {
                    let (x, y) = shape::curve((a.x, a.y), |i| self.curve(r, node.b, i));
                    Value { x, y, ..a }
                }
                OP_INVERT => Value {
                    x: flip(a.x, node.arg & AXIS_X != 0),
                    y: flip(a.y, node.arg & AXIS_Y != 0),
                    ..a
                },
                OP_SWAP => Value {
                    x: a.y,
                    y: a.x,
                    ..a
                },
                OP_SCALE => Value {
                    x: shape::scale(a.x, node.factor()),
                    y: shape::scale(a.y, node.factor()),
                    ..a
                },
                _ => return None,
            };
            if let Some(at) = self.store.memory.get_mut(at) {
                *at = m;
            }
            if let Some(at) = values.get_mut(usize::from(n)) {
                *at = value;
            }
            out = Some(value);
        }
        out
    }

    fn curve(&self, r: u16, curve: u16, i: usize) -> i16 {
        if r < self.map.bindings {
            return self.map.curve_point(curve, i).unwrap_or(0);
        }
        self.store
            .loaded_curves
            .get(usize::from(curve))
            .and_then(|c| c.get(i))
            .copied()
            .unwrap_or(0)
    }

    /// Work out `control` on `seat` from everything bound to it.
    fn settle(&mut self, control: u16, seat: u8, cause: Cause) {
        let Some(c) = self.map.control(control) else {
            return;
        };
        if matches!(c.kind, control::KIND_DELTA | control::KIND_FEEDBACK) {
            return;
        }
        let mut merge = Merge::new(c.kind);
        let mut i = 0;
        while let Some((r, row)) = self.nth_row(control, i) {
            i += 1;
            let Some(row) = row else { continue };
            let active = self.store.active.get(usize::from(r)).copied().unwrap_or(0);
            if active & 1 << seat == 0 {
                continue;
            }
            if self.any_pad(r, &row) {
                for lane in 0..PADS as u8 {
                    if self.lane_seat(&row, true, lane) == seat {
                        if let Some(v) = self.eval(r, &row, lane, seat) {
                            merge.add(v.x, v.y, v.order);
                        }
                    }
                }
            } else if let Some(v) = self.eval(r, &row, seat, seat) {
                merge.add(v.x, v.y, v.order);
            }
        }
        self.settle_choices(control, c.kind, seat, &mut merge);
        for h in self.store.holders.iter() {
            if h.input != 0 && h.control == c.name && h.seat == seat {
                merge.add(h.x, h.y, h.order);
            }
        }
        // A level stays where it was last set.
        if c.kind == control::KIND_LEVEL && !merge.held() {
            return;
        }
        self.put(control, c.out, c.kind, seat, merge.value(), cause);
    }

    /// Every control with a binding that reads `types`, on every seat.
    fn settle_types(&mut self, types: u8, cause: Cause) {
        for c in 0..self.map.controls {
            let mut i = 0;
            let mut reads = false;
            while let Some((_, row)) = self.nth_row(c, i) {
                i += 1;
                reads |= row.is_some_and(|b| b.types & types != 0);
            }
            reads |= self.store.chosen.iter().any(|o| {
                o.used && o.control == c && type_bit(device_input(o.o.device)) & types != 0
            });
            if reads {
                for s in 0..self.seat_count() {
                    self.settle(c, s, cause);
                }
            }
        }
    }

    fn settle_all(&mut self, cause: Cause) {
        for c in 0..self.map.controls {
            for s in 0..self.seat_count() {
                self.settle(c, s, cause);
            }
        }
        self.facts_owed = true;
        (self.fact_cell, self.fact_index) = (0, 0);
    }

    /// `control` is now at `value`: note what its consumer has to hear.
    fn put(&mut self, control: u16, out: u8, kind: u8, seat: u8, value: (i16, i16), cause: Cause) {
        let Some(cell) = self.cell(control, seat) else {
            return;
        };
        let was = (cell.x, cell.y);
        if was == value {
            return;
        }
        let rest = released(kind);
        if kind != control::KIND_LEVEL {
            let told = (cell.sent_x, cell.sent_y);
            if value == rest && (told == rest || cell.owed & RELEASE != 0) {
                // The press this ends was never sent.
                (cell.pulse_x, cell.pulse_y) = was;
                cell.owed = more(cell.owed);
            } else if was == rest && told != rest {
                cell.owed |= RELEASE;
            }
        }
        (cell.x, cell.y) = value;
        (cell.origin, cell.contact) = (cause.input, cause.contact);
        self.waiting |= 1 << out;
    }

    /// `control` was pressed and let go in one record.
    fn pulse(&mut self, control: u16, seat: u8, (x, y): (i16, i16), cause: Cause) {
        let Some(c) = self.map.control(control) else {
            return;
        };
        let rest = released(c.kind);
        let Some(cell) = self.cell(control, seat) else {
            return;
        };
        if (cell.x, cell.y) != rest || (x, y) == rest || c.kind == control::KIND_LEVEL {
            // Held by another: the press changes nothing.
            return;
        }
        (cell.pulse_x, cell.pulse_y) = (x, y);
        cell.owed = more(cell.owed);
        (cell.origin, cell.contact) = (cause.input, cause.contact);
        self.waiting |= 1 << c.out;
    }

    /// Add motion to a delta, in 1/65536 of its unit.
    fn moved(&mut self, control: u16, seat: u8, (x, y): (i64, i64), cause: Cause) {
        let Some(c) = self.map.control(control) else {
            return;
        };
        let Some(cell) = self.cell(control, seat) else {
            return;
        };
        // What is less than a unit is carried, so slow motion adds up.
        let x = x + i64::from(cell.pulse_x as u16);
        let y = y + i64::from(cell.pulse_y as u16);
        (cell.pulse_x, cell.pulse_y) = (x as i16, y as i16);
        let whole = |v: i64| (v >> 16).max(i64::from(i32::MIN)).min(i64::from(i32::MAX)) as i32;
        let mut sum = cell.sum();
        sum.add(whole(x), whole(y));
        cell.set_sum(sum);
        if sum.next().is_some() {
            (cell.origin, cell.contact) = (cause.input, cause.contact);
            self.waiting |= 1 << c.out;
        }
    }

    /// Relative motion on a device input: add it to every delta bound to
    /// it.
    fn motion(&mut self, device: u8, code: u32, seat: u8, by: (i64, i64), cause: Cause) {
        let input = device_input(device);
        if !self.open(input, seat) {
            return;
        }
        for r in 0..self.rows() {
            let Some(row) = self.row(r) else { continue };
            let active = self.store.active.get(usize::from(r)).copied().unwrap_or(0);
            if active & 1u8.checked_shl(u32::from(seat)).unwrap_or(0) == 0
                || self.kind(row.control) != control::KIND_DELTA
                || !self.admits(row.control, input)
            {
                continue;
            }
            let mut v = by;
            let mut reads = false;
            for n in 0..row.count {
                let Some(node) = self.node(r, &row, n) else {
                    break;
                };
                match node.op {
                    OP_PATH => {
                        let (d, c) = self.path(r, &row, n, &node, seat);
                        reads = device_input(d) == input && c == code;
                    }
                    OP_INVERT => {
                        if node.arg & AXIS_X != 0 {
                            v.0 = -v.0;
                        }
                        if node.arg & AXIS_Y != 0 {
                            v.1 = -v.1;
                        }
                    }
                    OP_SWAP => v = (v.1, v.0),
                    OP_SCALE => {
                        let f = i64::from(node.factor());
                        v = (v.0.saturating_mul(f) >> 16, v.1.saturating_mul(f) >> 16);
                    }
                    _ => {}
                }
            }
            if reads {
                self.moved(row.control, seat, v, cause);
            }
        }
    }

    // ── Records in ───────────────────────────────────────────────────

    fn tick(&mut self) -> u32 {
        self.clock = self.clock.wrapping_add(1);
        self.clock
    }

    /// Whether what `input` says next may be written to a journal: never a
    /// key that was typed into something that has the keyboard.
    pub fn may_record(&self, input: u8, record: &[u8]) -> bool {
        if input != INPUT_KEYS {
            return true;
        }
        let Some(record) = record.first_chunk::<{ key::EVENT_SIZE }>() else {
            return false;
        };
        let Some(k) = key::decode(record) else {
            return key::decode_label(record).is_some();
        };
        let usage = u32::from(k.scan_code);
        let typed = self
            .typed
            .get((usage >> 5) as usize)
            .is_some_and(|w| w & 1 << (usage & 31) != 0);
        let open = self.open_keys();
        if k.kind == key::KIND_UP {
            !typed && (open || self.devices.key(usage))
        } else {
            open && !(typed && k.repeat)
        }
    }

    /// Whether the keyboard's seat has it.
    fn open_keys(&self) -> bool {
        self.claimed
            & 1u8
                .checked_shl(u32::from(self.devices.keys_seat))
                .unwrap_or(0)
            == 0
    }

    /// Take one record of `input`, in its own contract's bytes. `peer` is
    /// the row of the remote device it came from.
    pub fn input(&mut self, input: u8, record: &[u8], peer: u16) {
        let known = match input {
            INPUT_KEYS => self.keyboard(record),
            INPUT_PADS | INPUT_VIRTUAL_PADS => record
                .first_chunk::<{ gamepad::EVENT_SIZE }>()
                .and_then(gamepad::decode)
                .map(|e| self.pad(input, &e)),
            INPUT_POINTER => record
                .first_chunk::<{ pointer::EVENT_SIZE }>()
                .and_then(pointer::decode)
                .map(|e| self.pointer(&e)),
            INPUT_SWITCHES => record
                .first_chunk::<{ switches::EVENT_SIZE }>()
                .and_then(switches::decode)
                .map(|e| self.switches(&e)),
            INPUT_SCREEN => event(record).map(|e| self.screen(&e)),
            INPUT_REMOTE => event(record).map(|e| self.remote(peer, &e)),
            INPUT_AGENT => event(record).map(|e| {
                if e.seat < self.seat_count() {
                    self.direct(INPUT_AGENT, e.contact, e.seat, &e);
                }
            }),
            INPUT_KEYS_CLAIMED => event(record).map(|e| self.claim(&e)),
            INPUT_LOAD => record
                .first_chunk::<LOAD_RECORD>()
                .and_then(Load::decode)
                .map(|l| self.load(&l)),
            _ => None,
        };
        if known.is_none() {
            self.trouble |= TROUBLE_RECORD;
        }
    }

    /// `input` closed: let go of everything that came in on it.
    pub fn closed(&mut self, input: u8) {
        let cause = Cause { input, contact: 0 };
        match input {
            INPUT_KEYS => {
                self.devices.keys = [0; 8];
                self.typed = [0; 8];
            }
            INPUT_PADS | INPUT_VIRTUAL_PADS => {
                for slot in 0..PADS as u8 {
                    self.pad(
                        input,
                        &gamepad::Event::Connection {
                            gamepad_id: slot,
                            connected: false,
                            mapping: 0,
                            vendor_id: 0,
                            product_id: 0,
                        },
                    );
                }
                return;
            }
            INPUT_POINTER => {
                self.devices.set_pointer(0);
                self.devices.captured = false;
            }
            INPUT_SWITCHES => self.devices.banks = [0; switches::MAX_BANKS],
            INPUT_SCREEN | INPUT_REMOTE | INPUT_AGENT => {
                self.release(input, None, cause);
                return;
            }
            INPUT_KEYS_CLAIMED => {
                self.unclaim(0);
                return;
            }
            _ => return,
        }
        self.settle_types(type_bit(input), cause);
    }

    fn keyboard(&mut self, record: &[u8]) -> Option<()> {
        let record = record.first_chunk::<{ key::EVENT_SIZE }>()?;
        if let Some((usage, label)) = key::decode_label(record) {
            if let Some(at) = self.labels.get_mut(usize::from(usage)) {
                if *at != label {
                    *at = label;
                    self.facts_owed = true;
                    (self.fact_cell, self.fact_index) = (0, 0);
                }
            }
            return Some(());
        }
        let k = key::decode(record)?;
        let usage = u32::from(k.scan_code);
        if usage == 0 || usage >= KEY_USAGES {
            return Some(());
        }
        let cause = Cause {
            input: INPUT_KEYS,
            contact: 0,
        };
        let held = self.devices.key(usage);
        let seat = self.devices.keys_seat;
        let word = (usage >> 5) as usize;
        let bit = 1u32 << (usage & 31);
        match k.kind {
            key::KIND_DOWN => {
                if held && k.repeat {
                    return Some(());
                }
                if held {
                    // The release was missed.
                    self.devices.set_key(usage, false);
                    self.settle_types(type_bit(INPUT_KEYS), cause);
                }
                let open = self.open_keys();
                if let Some(w) = self.typed.get_mut(word) {
                    *w = if open { *w & !bit } else { *w | bit };
                }
                self.devices.set_key(usage, true);
                self.touched(seat, INPUT_KEYS, FAMILY_NONE, 0);
                if self.catch(seat, device(INPUT_KEYS, None), usage) {
                    return Some(());
                }
            }
            key::KIND_UP => {
                if let Some(w) = self.typed.get_mut(word) {
                    *w &= !bit;
                }
                if !held {
                    return Some(());
                }
                self.devices.set_key(usage, false);
            }
            _ => return None,
        }
        self.settle_types(type_bit(INPUT_KEYS), cause);
        Some(())
    }

    fn pad(&mut self, input: u8, e: &gamepad::Event) {
        use gamepad::Event as Pad;
        let (slot, connected) = match *e {
            Pad::State {
                gamepad_id,
                connected,
                ..
            }
            | Pad::StateExt {
                gamepad_id,
                connected,
                ..
            }
            | Pad::Connection {
                gamepad_id,
                connected,
                ..
            } => (gamepad_id, connected),
            Pad::Rumble { .. } => return,
        };
        let cause = Cause {
            input,
            contact: u16::from(slot),
        };
        let at = usize::from(slot);
        let Some(was) = self.devices.pad(input, at).copied() else {
            return;
        };
        if let Pad::Connection {
            connected,
            vendor_id,
            product_id,
            ..
        } = *e
        {
            let same = was.present && (was.vendor, was.product) == (vendor_id, product_id);
            // A pad first heard from before its connection is that pad.
            let named = was.present && (was.vendor, was.product) == (0, 0);
            if was.present && !(connected && (same || named)) {
                self.pad_gone(input, slot, cause);
            }
            if connected {
                self.pad_came(input, slot, vendor_id, product_id);
            }
            return;
        }
        if connected && !was.present {
            self.pad_came(input, slot, 0, 0);
        }
        let mut now = self.devices.pad(input, at).copied().unwrap_or(was);
        match *e {
            Pad::State {
                button_bits,
                axis_lx,
                axis_ly,
                axis_rx,
                axis_ry,
                ..
            } if connected => {
                now.buttons = now.buttons & !0xFFFF | u32::from(button_bits);
                now.axes = [axis_lx, axis_ly, axis_rx, axis_ry];
            }
            Pad::StateExt {
                button_bits_ext,
                l2,
                r2,
                ..
            } if connected => {
                now.buttons = now.buttons & 0xFFFF | u32::from(button_bits_ext) << 16;
                let travel = |v: u16| v.min(gamepad::TRIGGER_MAX) as i16;
                now.triggers = [travel(l2), travel(r2)];
                now.travel = true;
            }
            _ => now.rest(),
        }
        let pressed = now.buttons & !was.buttons;
        if now.seat == NO_SEAT && pressed != 0 {
            now.seat = self.devices.free_seat(self.seat_count());
            if now.seat != NO_SEAT {
                // What the pad held before this press is no press of the
                // seat's.
                if let Some(p) = self.devices.pad_mut(input, at) {
                    p.seat = now.seat;
                }
                self.seated(input, u16::from(slot));
            }
        }
        if let Some(p) = self.devices.pad_mut(input, at) {
            *p = now;
        }
        let pushed = (0..2).find(|side| {
            let reach = |p: &super::device::Pad| reach2(p.axes[side * 2], p.axes[side * 2 + 1]);
            reach(&now) > shape::square(REST) && now.axes != was.axes
        });
        let pulled = (0..2).find(|side| {
            now.triggers[*side] > REST as i16 && now.triggers[*side] != was.triggers[*side]
        });
        if now.seat != NO_SEAT {
            if pressed != 0 || pushed.is_some() || pulled.is_some() {
                self.touched(now.seat, input, now.family, u16::from(slot));
            }
            let half = |side: &usize| {
                reach2(now.axes[side * 2], now.axes[side * 2 + 1]) >= shape::square(PRESS_AT)
            };
            let caught = if pressed != 0 {
                Some(CODE_BUTTON | pressed.trailing_zeros())
            } else {
                pushed
                    .filter(half)
                    .map(|side| CODE_STICK | (side as u32) << 4)
                    .or(pulled
                        .filter(|side| now.triggers[*side] >= PRESS_AT as i16)
                        .map(|side| CODE_TRIGGER | side as u32))
            };
            if caught.is_some_and(|code| self.catch(now.seat, device(input, None), code)) {
                return;
            }
        }
        self.settle_types(type_bit(input), cause);
    }

    /// A pad is in `slot` that was not there before, or now says who it is.
    fn pad_came(&mut self, input: u8, slot: u8, vendor: u16, product: u16) {
        let first = home_seat(&self.map, input, slot) == NO_SEAT;
        let known = self
            .devices
            .pad(input, usize::from(slot))
            .is_some_and(|p| p.present);
        let kept = if first && (!known || vendor != 0) {
            self.devices
                .pad(input, usize::from(slot))
                .filter(|p| !p.present || p.seat == NO_SEAT)
                .is_some()
                .then(|| self.devices.returned(vendor, product))
                .flatten()
        } else {
            None
        };
        let Some(p) = self.devices.pad_mut(input, usize::from(slot)) else {
            return;
        };
        if !p.present {
            p.rest();
            p.travel = false;
            if first {
                p.seat = NO_SEAT;
            }
        }
        p.present = true;
        (p.vendor, p.product) = (vendor, product);
        p.family = names::family(vendor);
        if let Some(seat) = kept {
            p.seat = seat;
            self.seated(input, u16::from(slot));
        }
        if let Some(bit) = seat_bit(input, u16::from(slot)) {
            self.seats_owed |= bit;
        }
        self.facts_owed = true;
        (self.fact_cell, self.fact_index) = (0, 0);
    }

    fn pad_gone(&mut self, input: u8, slot: u8, cause: Cause) {
        let first = home_seat(&self.map, input, slot) == NO_SEAT;
        let Some(p) = self.devices.pad_mut(input, usize::from(slot)) else {
            return;
        };
        p.rest();
        let gone = *p;
        // Its controls are let go while its seat is still its own.
        self.settle_types(type_bit(input), cause);
        if let Some(p) = self.devices.pad_mut(input, usize::from(slot)) {
            p.present = false;
        }
        if first && gone.seat != NO_SEAT {
            self.devices.keep_seat(gone.vendor, gone.product, gone.seat);
        }
        if let Some(bit) = seat_bit(input, u16::from(slot)) {
            self.seats_owed |= bit;
        }
    }

    /// A device took a seat: what it holds already waits.
    fn seated(&mut self, input: u8, contact: u16) {
        self.wait_out(|device, _| {
            device_input(device) == input
                && (!matches!(input, INPUT_PADS | INPUT_VIRTUAL_PADS | INPUT_SWITCHES)
                    || u16::from(device & 0x0F) == contact)
        });
        if let Some(bit) = seat_bit(input, contact) {
            self.seats_owed |= bit;
        }
        self.facts_owed = true;
        (self.fact_cell, self.fact_index) = (0, 0);
    }

    fn pointer(&mut self, e: &pointer::Event) {
        let cause = Cause {
            input: INPUT_POINTER,
            contact: u16::from(e.pointer_id),
        };
        let seat = self.devices.pointer_seat;
        match e.kind {
            pointer::KIND_CAPTURE_START => {
                self.devices.captured = true;
                self.devices.set_pointer(e.buttons);
                self.devices.before = self.devices.buttons;
                return;
            }
            pointer::KIND_CAPTURE_END => {
                self.devices.captured = false;
                self.devices.set_pointer(0);
                self.settle_types(type_bit(INPUT_POINTER), cause);
                return;
            }
            // A pointer that is not captured belongs to the page.
            _ if !self.devices.captured => return,
            _ => {}
        }
        let was = self.devices.buttons;
        self.devices.set_pointer(e.buttons);
        let pressed = self.devices.buttons & !was;
        let of = device(INPUT_POINTER, None);
        if pressed != 0 {
            self.touched(seat, INPUT_POINTER, FAMILY_NONE, cause.contact);
            if self.catch(seat, of, CODE_POINTER_BUTTON | pressed.trailing_zeros()) {
                return;
            }
        }
        if self.devices.buttons != was {
            self.settle_types(type_bit(INPUT_POINTER), cause);
        }
        match e.kind {
            pointer::KIND_MOVE_REL => {
                let by = (i64::from(e.x) << 16, i64::from(e.y) << 16);
                self.motion(of, CODE_MOTION, seat, by, cause);
            }
            pointer::KIND_WHEEL => {
                // A detent is 120 units, or a hundred pixels of eight.
                let units = |v: i16| {
                    if e.wheel_unit == pointer::WHEEL_PIXELS {
                        (i64::from(v) << 16) * 3 / 20
                    } else {
                        i64::from(v) << 16
                    }
                };
                self.motion(of, CODE_WHEEL, seat, (units(e.dx), units(e.dy)), cause);
            }
            _ => {}
        }
    }

    fn switches(&mut self, e: &switches::Event) {
        let bank = usize::from(e.bank);
        let Some(row) = self.devices.banks.get_mut(bank) else {
            return;
        };
        let pressed = e.state & !*row;
        *row = e.state;
        let seat = self.devices.bank_seats.get(bank).copied().unwrap_or(0);
        let cause = Cause {
            input: INPUT_SWITCHES,
            contact: u16::from(e.bank),
        };
        if pressed != 0 {
            self.touched(seat, INPUT_SWITCHES, FAMILY_NONE, cause.contact);
            let of = device(INPUT_SWITCHES, Some(e.bank));
            if self.catch(seat, of, pressed.trailing_zeros()) {
                return;
            }
        }
        self.settle_types(type_bit(INPUT_SWITCHES), cause);
    }

    fn screen(&mut self, e: &Event) {
        let seat = if self.devices.screen_seat == NO_SEAT {
            e.seat
        } else {
            self.devices.screen_seat
        };
        if seat >= self.seat_count() {
            return;
        }
        let cause = Cause {
            input: INPUT_SCREEN,
            contact: e.contact,
        };
        if e.msg == control::MSG_RELEASE_ALL {
            self.release(INPUT_SCREEN, Some(e.contact), cause);
            return;
        }
        let Some((_, kind)) = self
            .map
            .find_screen(e.control)
            .and_then(|r| self.map.screen_row(r))
        else {
            // An element of the document the map does not bind.
            self.touched(seat, INPUT_SCREEN, FAMILY_NONE, e.contact);
            return;
        };
        let of = device(INPUT_SCREEN, None);
        let pushed = (e.x, e.y) != released(kind);
        if pushed || e.msg != control::MSG_STATE {
            self.touched(seat, INPUT_SCREEN, FAMILY_NONE, e.contact);
        }
        if e.msg == control::MSG_DELTA {
            let by = (i64::from(e.x) << 16, i64::from(e.y) << 16);
            self.motion(of, e.control, seat, by, cause);
            return;
        }
        if pushed && self.catch(seat, of, e.control) {
            return;
        }
        let mut holder = Holder {
            control: e.control,
            order: self.tick(),
            x: e.x,
            y: e.y,
            contact: e.contact,
            input: INPUT_SCREEN,
            seat: seat | ELEMENT,
        };
        match self.holders().set(kind, holder) {
            Applied::Same => return,
            Applied::Full => {
                self.trouble |= TROUBLE_HOLDERS;
                return;
            }
            Applied::Changed => {}
        }
        self.settle_types(type_bit(INPUT_SCREEN), cause);
        if e.msg == control::MSG_PULSE && kind != control::KIND_LEVEL {
            (holder.x, holder.y) = released(kind);
            self.holders().set(kind, holder);
            self.settle_types(type_bit(INPUT_SCREEN), cause);
        }
    }

    fn holders(&mut self) -> Holders<'_> {
        Holders::new(self.store.holders)
    }

    /// The peer whose records carry `key`: its row, for [`Engine::input`].
    pub fn peer(&mut self, key: &[u8; 32]) -> Option<u16> {
        let seat = home_seat(&self.map, INPUT_REMOTE, 0);
        let row = self.devices.peer(key, seat);
        if row.is_none() {
            self.trouble |= TROUBLE_PEERS;
        }
        row.map(|i| i as u16)
    }

    /// The row of a peer that has one.
    pub fn known_peer(&self, key: &[u8; 32]) -> Option<u16> {
        self.devices
            .peers
            .iter()
            .position(|p| p.known && &p.key == key)
            .map(|i| i as u16)
    }

    /// The peer in row `peer` left: let go of what it held, and nothing
    /// else.
    pub fn peer_gone(&mut self, peer: u16) {
        self.release(
            INPUT_REMOTE,
            Some(peer),
            Cause {
                input: INPUT_REMOTE,
                contact: peer,
            },
        );
        if let Some(p) = self.devices.peers.get_mut(usize::from(peer)) {
            p.up = false;
        }
        if let Some(bit) = seat_bit(INPUT_REMOTE, peer) {
            self.seats_owed |= bit;
        }
    }

    fn remote(&mut self, peer: u16, e: &Event) {
        let count = self.seat_count();
        let Some(p) = self.devices.peers.get(usize::from(peer)).copied() else {
            return;
        };
        let mut seat = p.seat;
        let presses = e.msg == control::MSG_PULSE
            || e.msg == control::MSG_STATE
                && self
                    .map
                    .find_control(e.control)
                    .is_some_and(|c| (e.x, e.y) != released(self.kind(c)));
        if seat == NO_SEAT && presses {
            seat = self.devices.free_seat(count);
        }
        if let Some(row) = self.devices.peers.get_mut(usize::from(peer)) {
            // A row a recording names has no key of its own.
            if (row.seat, row.up, row.known) != (seat, true, true) {
                (row.seat, row.up, row.known) = (seat, true, true);
                if let Some(bit) = seat_bit(INPUT_REMOTE, peer) {
                    self.seats_owed |= bit;
                }
            }
        }
        if seat < count {
            self.direct(INPUT_REMOTE, peer, seat, e);
        }
    }

    /// A record that names the application's own control: a remote binder's,
    /// or an agent's.
    fn direct(&mut self, input: u8, contact: u16, seat: u8, e: &Event) {
        let cause = Cause { input, contact };
        if e.msg == control::MSG_RELEASE_ALL {
            self.release(input, Some(contact), cause);
            return;
        }
        let Some(c) = self.map.find_control(e.control) else {
            self.trouble |= TROUBLE_NAME;
            return;
        };
        if !self.admits(c, input) {
            return;
        }
        let kind = self.kind(c);
        let pushed = (e.x, e.y) != released(kind);
        if pushed {
            self.touched(seat, input, FAMILY_NONE, contact);
        }
        match e.msg {
            control::MSG_DELTA if kind == control::KIND_DELTA => {
                let by = (i64::from(e.x) << 16, i64::from(e.y) << 16);
                self.moved(c, seat, by, cause);
            }
            control::MSG_PULSE => self.pulse(c, seat, (e.x, e.y), cause),
            control::MSG_STATE if !matches!(kind, control::KIND_DELTA | control::KIND_FEEDBACK) => {
                let holder = Holder {
                    control: e.control,
                    order: self.tick(),
                    x: e.x,
                    y: e.y,
                    contact,
                    input,
                    seat,
                };
                match self.holders().set(kind, holder) {
                    Applied::Changed => self.settle(c, seat, cause),
                    Applied::Same => {}
                    Applied::Full => self.trouble |= TROUBLE_HOLDERS,
                }
            }
            _ => self.trouble |= TROUBLE_RECORD,
        }
    }

    /// Let go of what `contact` (`None` for all) of `input` holds.
    fn release(&mut self, input: u8, contact: Option<u16>, cause: Cause) {
        let map = self.map;
        let level = |name: u32| {
            let kind = if input == INPUT_SCREEN {
                map.find_screen(name)
                    .and_then(|r| map.screen_row(r))
                    .map(|(_, kind)| kind)
            } else {
                map.find_control(name)
                    .and_then(|c| map.control(c))
                    .map(|c| c.kind)
            };
            kind == Some(control::KIND_LEVEL)
        };
        let mut any = false;
        self.holders()
            .release(input, contact, level, |_| any = true);
        if !any {
            return;
        }
        if input == INPUT_SCREEN {
            self.settle_types(type_bit(INPUT_SCREEN), cause);
        } else {
            for c in 0..self.map.controls {
                for s in 0..self.seat_count() {
                    self.settle(c, s, cause);
                }
            }
        }
    }

    /// The keyboard was claimed, or given back, on a seat.
    fn claim(&mut self, e: &Event) {
        let seat = if self.map.seats == SEATS_SINGLE {
            0
        } else {
            e.seat
        };
        let bit = 1u8.checked_shl(u32::from(seat)).unwrap_or(0);
        if e.msg == control::MSG_STATE && e.x != 0 {
            self.claimed |= bit;
            self.settle_types(
                type_bit(INPUT_KEYS),
                Cause {
                    input: INPUT_KEYS_CLAIMED,
                    contact: 0,
                },
            );
        } else if matches!(e.msg, control::MSG_STATE | control::MSG_RELEASE_ALL) {
            self.unclaim(self.claimed & !bit);
        }
    }

    /// The seats in `claimed` keep their claim, and the others' keyboards
    /// are free: a key still held from the typing is waited out.
    fn unclaim(&mut self, claimed: u8) {
        let freed = self.claimed & !claimed;
        self.claimed = claimed;
        if freed == 0 {
            return;
        }
        self.wait_out(|device, seat| {
            device_input(device) == INPUT_KEYS
                && freed & 1u8.checked_shl(u32::from(seat)).unwrap_or(0) != 0
        });
        self.settle_types(
            type_bit(INPUT_KEYS),
            Cause {
                input: INPUT_KEYS_CLAIMED,
                contact: 0,
            },
        );
    }

    /// Whether a seat's next press is being caught, and this was it: it is
    /// told, and binds nothing.
    fn catch(&mut self, seat: u8, device: u8, code: u32) -> bool {
        let bit = 1u8.checked_shl(u32::from(seat)).unwrap_or(0);
        if self.catching & bit == 0 {
            return false;
        }
        if let Some(at) = self.caught.get_mut(usize::from(seat)) {
            *at = (device, code);
            self.caught_owed |= bit;
        }
        self.catching &= !bit;
        if device_input(device) != INPUT_SCREEN {
            // The press caught waits like any other thing held.
            self.wait_out(|_, s| s == seat);
        }
        self.settle_all(Cause {
            input: INPUT_COMMANDS,
            contact: 0,
        });
        true
    }

    /// `seat` was played with this device.
    fn touched(&mut self, seat: u8, input: u8, family: u8, contact: u16) {
        let now = Used {
            input,
            family,
            contact,
        };
        let Some(was) = self.used.get_mut(usize::from(seat)) else {
            return;
        };
        if *was == now {
            return;
        }
        let relabel = was.family != family && family != FAMILY_NONE;
        *was = now;
        self.used_owed |= 1 << seat;
        if relabel {
            self.facts_owed = true;
            (self.fact_cell, self.fact_index) = (0, 0);
        }
    }

    // ── Commands ─────────────────────────────────────────────────────

    pub fn command(&mut self, command: &Command) {
        match *command {
            Command::SetOn { seat, set } => self.switch_sets(seat, 0, set),
            Command::SetOff { seat, set } => self.switch_sets(seat, set, 0),
            Command::SetSwap { seat, off, on } => self.switch_sets(seat, off, on),
            Command::ProfileUse { name } => self.use_profile(name),
            Command::SeatAssign {
                input,
                seat,
                contact,
            } => self.assign(input, contact, seat),
            Command::OverrideSet(o) => {
                if self.choose(&o, true) {
                    self.overrides_out(o.seat);
                    self.rebind(INPUT_COMMANDS);
                }
            }
            Command::OverrideClear { seat } => {
                self.forget(seat);
                for s in 0..self.seat_count() {
                    if seat == s || seat == SEAT_ALL {
                        self.overrides_out(s);
                    }
                }
                self.rebind(INPUT_COMMANDS);
            }
            Command::CaptureNext { seat } if seat < self.seat_count() => {
                self.catching |= 1 << seat;
                self.settle_all(Cause {
                    input: INPUT_COMMANDS,
                    contact: 0,
                });
            }
            Command::CaptureCancel { seat } if seat < self.seat_count() => {
                if self.catching & 1 << seat != 0 {
                    self.catching &= !(1 << seat);
                    self.wait_out(|_, s| s == seat);
                    self.settle_all(Cause {
                        input: INPUT_COMMANDS,
                        contact: 0,
                    });
                }
            }
            _ => self.trouble |= TROUBLE_NAME,
        }
    }

    /// Turn the set named `off` off and the one named `on` on, as one
    /// change; 0 for neither.
    fn switch_sets(&mut self, seat: u8, off: u32, on: u32) {
        let row = |name: u32| (name != 0).then(|| self.map.find_set(name)).flatten();
        let (off_row, on_row) = (row(off), row(on));
        if off != 0 && off_row.is_none() || on != 0 && on_row.is_none() {
            self.trouble |= TROUBLE_NAME;
        }
        let always = |i: u8| self.map.set(i).is_some_and(|s| s.flags & SET_ALWAYS != 0);
        let off_bit = off_row.filter(|i| !always(*i)).map_or(0, |i| 1u32 << i);
        let on_bit = on_row.map_or(0, |i| 1u32 << i);
        for (s, sets) in self.on.iter_mut().enumerate() {
            if seat == SEAT_ALL || usize::from(seat) == s {
                *sets = *sets & !off_bit | on_bit;
            }
        }
        self.rebind(INPUT_COMMANDS);
    }

    fn use_profile(&mut self, name: u32) {
        self.wanted = name;
        self.profile = if name == 0 {
            NO_PROFILE
        } else if self.loaded_whole && self.loaded_name == name {
            LOADED_PROFILE
        } else if let Some(p) = self.map.find_profile(name) {
            p
        } else {
            // One still to be loaded is used once it is whole.
            self.trouble |= TROUBLE_NAME;
            NO_PROFILE
        };
        self.rebind(INPUT_COMMANDS);
    }

    fn assign(&mut self, input: u8, contact: u16, seat: u8) {
        let at = usize::from(contact);
        let cause = Cause {
            input: INPUT_COMMANDS,
            contact: 0,
        };
        if seat >= self.seat_count() {
            self.trouble |= TROUBLE_NAME;
            return;
        }
        let d = &mut self.devices;
        let moved = match input {
            INPUT_KEYS => {
                d.keys_seat = seat;
                true
            }
            INPUT_POINTER => {
                d.pointer_seat = seat;
                true
            }
            INPUT_SCREEN => {
                d.screen_seat = seat;
                for h in self.store.holders.iter_mut() {
                    if h.input == INPUT_SCREEN {
                        h.seat = seat | ELEMENT;
                    }
                }
                true
            }
            INPUT_SWITCHES => d.bank_seats.get_mut(at).map(|s| *s = seat).is_some(),
            INPUT_PADS | INPUT_VIRTUAL_PADS => {
                d.pad_mut(input, at).map(|p| p.seat = seat).is_some()
            }
            INPUT_REMOTE => {
                for h in self.store.holders.iter_mut() {
                    if h.input == INPUT_REMOTE && h.contact == contact {
                        h.seat = seat;
                    }
                }
                d.peers.get_mut(at).map(|p| p.seat = seat).is_some()
            }
            _ => false,
        };
        if !moved {
            self.trouble |= TROUBLE_NAME;
            return;
        }
        self.seated(input, contact);
        self.settle_all(cause);
    }

    // ── A player's own bindings ──────────────────────────────────────

    /// Take `o` in place of the choice it repeats, if any. With `strict` it
    /// has to name a set and a control of the map and an input the control
    /// can use; without, what the map does not have is kept for one that
    /// does.
    fn choose(&mut self, o: &Override, strict: bool) -> bool {
        let control = self.map.find_control(o.control);
        let set = self.map.find_set(o.set);
        let input = device_input(o.device);
        let leaf = if input == INPUT_SCREEN {
            self.map
                .find_screen(o.code)
                .and_then(|r| self.map.screen_row(r))
                .map(|(_, kind)| kind)
        } else {
            path_kind(input, o.code)
        };
        let fits = match (control, leaf) {
            (Some(c), Some(leaf)) => fits(self.kind(c), o.part, leaf),
            _ => false,
        };
        if o.seat >= self.seat_count() || strict && (set.is_none() || !fits) {
            self.trouble |= TROUBLE_NAME;
            return false;
        }
        let row = Chosen {
            o: *o,
            control: control.filter(|_| fits && set.is_some()).unwrap_or(NO_ROW),
            set: set.unwrap_or(0),
            used: true,
            ..Chosen::default()
        };
        let same = |c: &Chosen| {
            c.used
                && (c.o.seat, c.o.part, c.o.set, c.o.control) == (o.seat, o.part, o.set, o.control)
                && device_input(c.o.device) == input
        };
        let at = self
            .store
            .chosen
            .iter()
            .position(same)
            .or_else(|| self.store.chosen.iter().position(|c| !c.used));
        match at.and_then(|i| self.store.chosen.get_mut(i)) {
            Some(at) => {
                *at = row;
                true
            }
            None => {
                self.trouble |= TROUBLE_OVERRIDES;
                false
            }
        }
    }

    /// Drop the choices of `seat`.
    fn forget(&mut self, seat: u8) {
        for c in self.store.chosen.iter_mut() {
            if seat == SEAT_ALL || c.o.seat == seat {
                *c = Chosen::default();
            }
        }
    }

    /// Find what each choice takes the place of. A whole binding keeps the
    /// shaping of the one it replaces when that has one input of the same
    /// kind.
    fn place_choices(&mut self) {
        for i in 0..self.store.chosen.len() {
            let Some(c) = self.store.chosen.get(i).copied() else {
                break;
            };
            let mut place = NO_ROW;
            if c.used && c.control != NO_ROW {
                let input = device_input(c.o.device);
                let mut k = 0;
                while let Some((r, row)) = self.nth_row(c.control, k) {
                    k += 1;
                    let Some(row) = row.filter(|b| b.set == c.set && b.count > 0) else {
                        continue;
                    };
                    let layer = if row.profile == NO_PROFILE {
                        row.types & self.replaced(row.control, row.set) == 0
                    } else {
                        row.profile == self.profile
                    };
                    if layer && row.types & type_bit(input) != 0 && self.takes(r, &row, &c) {
                        place = r;
                        break;
                    }
                }
            }
            if let Some(c) = self.store.chosen.get_mut(i) {
                c.row = place;
            }
        }
        // A binding whose device input changed starts afresh.
        for r in 0..self.rows() {
            let Some(row) = self.row(r) else { continue };
            let changed = self
                .store
                .chosen
                .iter()
                .filter(|c| c.used && (c.control, c.set) == (row.control, row.set))
                .fold(0u8, |seats, c| seats | 1 << (c.o.seat & 7));
            if let Some(active) = self.store.active.get_mut(usize::from(r)) {
                *active &= !changed;
            }
        }
    }

    /// Whether binding `r` has a place for choice `c`.
    fn takes(&self, r: u16, row: &Binding, c: &Chosen) -> bool {
        let input = device_input(c.o.device);
        let mut paths = 0;
        let mut place = false;
        for n in 0..row.count {
            let Some(node) = self.node(r, row, n).filter(|n| n.op == OP_PATH) else {
                continue;
            };
            paths += 1;
            let same = device_input(node.arg) == input;
            place |= if c.o.part == PART_WHOLE {
                same && path_kind(input, node.code()) == path_kind(input, c.o.code)
                    && !self.is_split(r, row)
            } else {
                same && self.part(r, row, n) == c.o.part
            };
        }
        place && (c.o.part != PART_WHOLE || paths == 1)
    }

    /// Whether binding `r` turns part of a stick or a trigger into a
    /// button: its input says which part, so another's does not fit it.
    fn is_split(&self, r: u16, row: &Binding) -> bool {
        (0..row.count)
            .filter_map(|n| self.node(r, row, n))
            .any(|n| matches!(n.op, OP_SPLIT))
    }

    /// The lanes a choice of its own is played from.
    fn choice_lanes(&self, c: &Chosen) -> core::ops::Range<u8> {
        if any_pad_path(c.o.device) {
            0..PADS as u8
        } else {
            c.o.seat..c.o.seat + 1
        }
    }

    /// A choice that stands on its own starts to work.
    fn start_choice(&mut self, i: usize) {
        let Some(c) = self.store.chosen.get(i).copied().filter(|c| c.used) else {
            return;
        };
        let mut wait = 0;
        for lane in self.choice_lanes(&c) {
            let (kind, value) = self.read(c.o.device, c.o.code, lane, c.o.seat);
            if is_held(kind, value, REST) {
                wait |= 1 << lane;
            }
        }
        if let Some(c) = self.store.chosen.get_mut(i) {
            (c.wait, c.down) = (wait, 0);
        }
    }

    /// Add the choices that stand on their own to what `control` is.
    fn settle_choices(&mut self, control: u16, kind: u8, seat: u8, merge: &mut Merge) {
        let mut parts = 0u8;
        for i in 0..self.store.chosen.len() {
            let Some(mut c) = self.store.chosen.get(i).copied() else {
                break;
            };
            let on = self.on.get(usize::from(seat)).copied().unwrap_or(0) & 1 << c.set != 0;
            if !c.used || c.control != control || c.o.seat != seat || c.row != NO_ROW || !on {
                continue;
            }
            let input = device_input(c.o.device);
            for lane in self.choice_lanes(&c) {
                let bit = 1u8 << lane;
                let (leaf, value) = self.read(c.o.device, c.o.code, lane, seat);
                if !is_held(leaf, value, REST) {
                    c.wait &= !bit;
                }
                if leaf == NO_KIND
                    || c.wait & bit != 0
                    || !self.open(input, seat)
                    || !self.admits(control, input)
                {
                    c.down &= !bit;
                    continue;
                }
                if c.o.part == PART_WHOLE && leaf == kind {
                    merge.add(value.x, value.y, value.order);
                    continue;
                }
                let held = c.down & bit != 0;
                let at = if held { PRESS_RELEASE } else { PRESS_AT };
                let down = leaf == control::KIND_BUTTON && value.x != 0
                    || leaf != control::KIND_BUTTON && reach2(value.x, value.y) > shape::square(at);
                c.down = if down { c.down | bit } else { c.down & !bit };
                if down {
                    parts |= 1 << c.o.part;
                }
            }
            if let Some(at) = self.store.chosen.get_mut(i) {
                *at = c;
            }
        }
        let has = |part: u8| parts & 1 << part != 0;
        match kind {
            control::KIND_BUTTON if has(PART_WHOLE) => {
                merge.add(VALUE_MAX, 0, 0);
            }
            control::KIND_STICK => {
                let (x, y) = shape::dpad(
                    has(PART_UP),
                    has(PART_DOWN),
                    has(PART_LEFT),
                    has(PART_RIGHT),
                );
                merge.add(x, y, 0);
            }
            control::KIND_AXIS => {
                merge.add(shape::axis(has(PART_NEG), has(PART_POS)), 0, 0);
            }
            _ => {}
        }
    }

    fn overrides_out(&mut self, seat: u8) {
        let bit = 1u8.checked_shl(u32::from(seat)).unwrap_or(0);
        self.overrides_owed |= bit;
        self.override_at = 0;
    }

    // ── Loaded records ───────────────────────────────────────────────

    fn load(&mut self, l: &Load) {
        match *l {
            Load::Override(o) => {
                if self.choose(&o, false) {
                    self.rebind(INPUT_LOAD);
                }
            }
            Load::Clear { seat } => {
                self.forget(seat);
                self.rebind(INPUT_LOAD);
            }
            Load::Profile { name } => {
                let used = self.profile == LOADED_PROFILE;
                if used {
                    self.profile = NO_PROFILE;
                }
                self.loaded_whole = false;
                self.loaded_name = name;
                (self.loaded_len, self.loaded_nodes) = (0, 0);
                (self.loaded_curves, self.loaded_owed) = (0, 0);
                if used {
                    self.rebind(INPUT_LOAD);
                }
            }
            Load::Curve {
                curve,
                first,
                points,
            } => match self.store.loaded_curves.get_mut(usize::from(curve)) {
                Some(row) => {
                    for (to, from) in row.iter_mut().skip(usize::from(first)).zip(points) {
                        *to = from;
                    }
                    self.loaded_curves = self.loaded_curves.max(curve + 1);
                }
                None => self.load_failed(),
            },
            Load::Binding {
                count,
                types,
                replaces,
                set,
                control,
            } => {
                let row = Binding {
                    // A name this map does not have binds nothing in it.
                    control: self.map.find_control(control).unwrap_or(NO_ROW),
                    set: self.map.find_set(set).unwrap_or(0),
                    profile: LOADED_PROFILE,
                    first: self.loaded_nodes,
                    count,
                    types,
                    replaces,
                };
                let row = Binding {
                    control: if self.map.find_set(set).is_some() {
                        row.control
                    } else {
                        NO_ROW
                    },
                    ..row
                };
                let at = usize::from(self.loaded_len);
                match self.store.loaded.get_mut(at) {
                    Some(to) if self.loaded_owed == 0 => {
                        *to = row;
                        self.loaded_len += 1;
                        self.loaded_owed = count;
                    }
                    _ => self.load_failed(),
                }
            }
            Load::Node { place, mut node } => {
                let owed = self.loaded_owed;
                let count = self
                    .loaded_len
                    .checked_sub(1)
                    .and_then(|l| self.store.loaded.get(usize::from(l)))
                    .map_or(0, |b| b.count);
                let screen = node.op == OP_PATH && device_input(node.arg) == INPUT_SCREEN;
                if screen {
                    match self.map.find_screen(node.code()) {
                        Some(row) => node.d = row,
                        None => {
                            // An element this map does not declare is never
                            // pressed.
                            node.d = 0;
                        }
                    }
                }
                let whole = owed > 0
                    && place == count - owed
                    && loaded_node_valid(
                        &node,
                        usize::from(place),
                        usize::from(self.loaded_curves),
                    );
                let at = usize::from(self.loaded_nodes);
                match self.store.loaded_nodes.get_mut(at) {
                    Some(to) if whole => {
                        *to = node;
                        self.loaded_nodes += 1;
                        self.loaded_owed -= 1;
                    }
                    _ => self.load_failed(),
                }
            }
            Load::End => {
                if self.loaded_name == 0 || self.loaded_owed != 0 {
                    self.load_failed();
                    return;
                }
                self.loaded_whole = true;
                for l in 0..self.loaded_len {
                    if let Some(a) = self
                        .store
                        .active
                        .get_mut(usize::from(self.map.bindings) + usize::from(l))
                    {
                        *a = 0;
                    }
                }
                if self.wanted == self.loaded_name {
                    self.use_profile(self.wanted);
                }
            }
        }
    }

    /// A loaded profile that is too large, or not one: none of it is used.
    fn load_failed(&mut self) {
        self.loaded_name = 0;
        (self.loaded_len, self.loaded_nodes, self.loaded_owed) = (0, 0, 0);
        self.trouble |= TROUBLE_LOAD;
    }

    // ── Records out ──────────────────────────────────────────────────

    /// The next record of output `out`, and its cell for [`Engine::sent`].
    pub fn next(&mut self, out: u8) -> Option<(usize, Event)> {
        if self.waiting & 1 << out == 0 {
            return None;
        }
        for c in 0..self.map.controls {
            let Some(control) = self.map.control(c).filter(|c| c.out == out) else {
                continue;
            };
            for seat in 0..self.seat_count() {
                let at = self.cell_at(c, seat);
                let Some(cell) = self.store.cells.get(at) else {
                    continue;
                };
                if let Some((msg, (x, y))) = owed(cell, control.kind) {
                    return Some((
                        at,
                        Event {
                            msg,
                            seat,
                            source: input_source(cell.origin),
                            control: control.name,
                            x,
                            y,
                            origin: u16::from(cell.origin),
                            contact: cell.contact,
                        },
                    ));
                }
            }
        }
        self.waiting &= !(1 << out);
        None
    }

    /// `event`, from [`Engine::next`], was taken.
    pub fn sent(&mut self, at: usize, event: &Event) {
        let Some(cell) = self.store.cells.get_mut(at) else {
            return;
        };
        match event.msg {
            control::MSG_DELTA => {
                let mut sum = cell.sum();
                sum.sent((event.x, event.y));
                cell.set_sum(sum);
            }
            control::MSG_PULSE => cell.owed -= 1,
            _ => {
                (cell.sent_x, cell.sent_y) = (event.x, event.y);
                cell.owed &= !RELEASE;
            }
        }
    }

    // ── Motors ───────────────────────────────────────────────────────

    /// The application set a feedback output's levels.
    pub fn feedback(&mut self, e: &Event) {
        let Some(c) = self.map.find_control(e.control) else {
            self.trouble |= TROUBLE_NAME;
            return;
        };
        if e.msg != control::MSG_FEEDBACK
            || self.kind(c) != control::KIND_FEEDBACK
            || e.seat >= self.seat_count()
        {
            self.trouble |= TROUBLE_RECORD;
            return;
        }
        if let Some(cell) = self.cell(c, e.seat) {
            (cell.x, cell.y) = (e.x.max(0), e.y.max(0));
        }
    }

    /// The application's end of `feedback` closed: stop every motor.
    pub fn feedback_closed(&mut self) {
        for c in 0..self.map.controls {
            if self.kind(c) == control::KIND_FEEDBACK {
                for s in 0..self.seat_count() {
                    if let Some(cell) = self.cell(c, s) {
                        (cell.x, cell.y) = (0, 0);
                    }
                }
            }
        }
    }

    /// The levels pad `slot`'s motors should be at: what the application
    /// asks of each feedback output that is bound to them.
    fn motor(&self, slot: u8) -> (u8, u8) {
        let Some(pad) = self
            .devices
            .pads
            .get(usize::from(slot))
            .filter(|p| p.present && p.seat != NO_SEAT)
        else {
            return (0, 0);
        };
        let mut levels = Merge::new(control::KIND_FEEDBACK);
        for r in 0..self.rows() {
            let Some(row) = self.row(r) else { continue };
            let active = self.store.active.get(usize::from(r)).copied().unwrap_or(0);
            if active & 1u8.checked_shl(u32::from(pad.seat)).unwrap_or(0) == 0
                || self.kind(row.control) != control::KIND_FEEDBACK
            {
                continue;
            }
            let bound = self.node(r, &row, 0).is_some_and(|n| {
                n.op == OP_PATH
                    && device_input(n.arg) == INPUT_PADS
                    && device_slot(n.arg).is_none_or(|s| s == slot)
            });
            if let Some(cell) = self
                .store
                .cells
                .get(self.cell_at(row.control, pad.seat))
                .filter(|_| bound)
            {
                levels.add(cell.x, cell.y, 0);
            }
        }
        let (strong, weak) = levels.value();
        ((strong >> 7) as u8, (weak >> 7) as u8)
    }

    /// The next command for a pad's motors.
    pub fn next_rumble(&self) -> Option<gamepad::Event> {
        (0..PADS as u8).find_map(|slot| {
            let (strong, weak) = self.motor(slot);
            (self.motors.get(usize::from(slot)) != Some(&(strong, weak))).then(|| {
                gamepad::Event::Rumble {
                    gamepad_id: slot,
                    effect_kind: if (strong, weak) == (0, 0) {
                        gamepad::EFFECT_STOP
                    } else {
                        gamepad::EFFECT_DUAL_RUMBLE
                    },
                    duration_ms: 0,
                    strong,
                    weak,
                }
            })
        })
    }

    pub fn rumble_sent(&mut self, e: &gamepad::Event) {
        if let gamepad::Event::Rumble {
            gamepad_id,
            strong,
            weak,
            ..
        } = *e
        {
            if let Some(at) = self.motors.get_mut(usize::from(gamepad_id)) {
                *at = (strong, weak);
            }
        }
    }

    // ── Facts ────────────────────────────────────────────────────────

    /// The next fact, which [`Engine::fact_sent`] says was taken.
    pub fn next_fact(&mut self) -> Option<Fact> {
        if self.caught_owed != 0 {
            let seat = self.caught_owed.trailing_zeros() as u8;
            let (device, code) = self
                .caught
                .get(usize::from(seat))
                .copied()
                .unwrap_or_default();
            return Some(Fact::Captured {
                seat,
                device,
                code,
                label: self.label(device, code, seat),
            });
        }
        if self.seats_owed != 0 {
            return Some(self.seat_fact(self.seats_owed.trailing_zeros() as u16));
        }
        if self.used_owed != 0 {
            let seat = self.used_owed.trailing_zeros() as u8;
            let u = self
                .used
                .get(usize::from(seat))
                .copied()
                .unwrap_or_default();
            return Some(Fact::LastUsed {
                seat,
                input: u.input,
                family: u.family,
                contact: u.contact,
            });
        }
        while self.facts_owed {
            let count = usize::from(self.seat_count()).max(1);
            let cell = usize::from(self.fact_cell);
            if cell >= usize::from(self.map.controls) * count {
                self.facts_owed = false;
                break;
            }
            let (control, seat) = ((cell / count) as u16, (cell % count) as u8);
            if self.fact_index == 0 {
                let mut said = 0x811C_9DC5u32;
                self.bound(control, seat, |f| {
                    for b in f.encode() {
                        said = (said ^ u32::from(b)).wrapping_mul(0x0100_0193);
                    }
                });
                if !self.seat_in_use(seat) || self.store.said.get(cell) == Some(&said) {
                    self.fact_cell += 1;
                    continue;
                }
            }
            let mut left = self.fact_index;
            let mut fact = None;
            self.bound(control, seat, |f| {
                if left == 0 {
                    fact = Some(f);
                }
                left = left.wrapping_sub(1);
            });
            if fact.is_some() {
                return fact;
            }
            (self.fact_cell, self.fact_index) = (self.fact_cell + 1, 0);
        }
        None
    }

    pub fn fact_sent(&mut self, fact: &Fact) {
        match *fact {
            Fact::Captured { seat, .. } => self.caught_owed &= !(1 << seat),
            Fact::LastUsed { seat, .. } => self.used_owed &= !(1 << seat),
            Fact::Seat { input, contact, .. } => {
                self.seats_owed &= !seat_bit(input, contact).unwrap_or(0);
            }
            Fact::Bound { last: false, .. } => self.fact_index += 1,
            Fact::Bound {
                control: _, seat, ..
            } => {
                let cell = usize::from(self.fact_cell);
                let count = usize::from(self.seat_count()).max(1);
                let mut said = 0x811C_9DC5u32;
                self.bound((cell / count) as u16, seat, |f| {
                    for b in f.encode() {
                        said = (said ^ u32::from(b)).wrapping_mul(0x0100_0193);
                    }
                });
                if let Some(at) = self.store.said.get_mut(cell) {
                    *at = said;
                }
                (self.fact_cell, self.fact_index) = (self.fact_cell + 1, 0);
            }
        }
    }

    /// Whether anybody sits, or sat, on `seat`: the first always counts.
    fn seat_in_use(&self, seat: u8) -> bool {
        let d = &self.devices;
        seat == 0
            || self.map.seats == SEATS_FIXED
            || d.pads.iter().any(|p| p.present && p.seat == seat)
            || d.peers.iter().any(|p| p.known && p.seat == seat)
            || d.keys_seat == seat
            || self
                .used
                .get(usize::from(seat))
                .is_some_and(|u| u.input != 0)
    }

    fn seat_fact(&self, bit: u16) -> Fact {
        let d = &self.devices;
        let pads = PADS as u16;
        let plain = |input: u8, contact: u16, seat: u8| Fact::Seat {
            seat,
            input,
            family: FAMILY_NONE,
            contact,
            connected: true,
            vendor: 0,
            product: 0,
        };
        match bit {
            _ if bit < 2 * pads => {
                let (input, slot) = if bit < pads {
                    (INPUT_PADS, bit)
                } else {
                    (INPUT_VIRTUAL_PADS, bit - pads)
                };
                let p = d.pad(input, usize::from(slot)).copied().unwrap_or_default();
                Fact::Seat {
                    seat: p.seat,
                    input,
                    family: p.family,
                    contact: slot,
                    connected: p.present,
                    vendor: p.vendor,
                    product: p.product,
                }
            }
            _ if bit < 2 * pads + PEERS as u16 => {
                let row = bit - 2 * pads;
                let p = d.peers.get(usize::from(row)).copied().unwrap_or_default();
                Fact::Seat {
                    seat: p.seat,
                    input: INPUT_REMOTE,
                    family: FAMILY_NONE,
                    contact: row,
                    connected: p.up,
                    vendor: 0,
                    product: 0,
                }
            }
            16 => plain(INPUT_KEYS, 0, d.keys_seat),
            17 => plain(INPUT_POINTER, 0, d.pointer_seat),
            18 => plain(INPUT_SCREEN, 0, d.screen_seat),
            _ => {
                let bank = bit.wrapping_sub(19);
                let seat = d.bank_seats.get(usize::from(bank)).copied().unwrap_or(0);
                plain(INPUT_SWITCHES, bank, seat)
            }
        }
    }

    /// Every path bound to `control` on `seat`, in whichever set, as facts:
    /// one that names no device when there is none.
    fn bound(&self, control: u16, seat: u8, mut each: impl FnMut(Fact)) {
        let name = self.map.control(control).map_or(0, |c| c.name);
        // Each fact is held back until it is known whether another follows.
        let mut index = 0u8;
        let mut held: Option<(u8, u32, u8, u8)> = None;
        let mut give = |next: Option<(u8, u32, u8, u8)>| {
            if let Some((device, code, set, part)) = held {
                each(Fact::Bound {
                    seat,
                    index,
                    last: next.is_none(),
                    part,
                    control: name,
                    device,
                    code,
                    set,
                    label: self.label(device, code, seat),
                });
                index = (index + 1) & !BOUND_LAST;
            } else if next.is_none() {
                each(Fact::Bound {
                    seat,
                    index: 0,
                    last: true,
                    part: PART_WHOLE,
                    control: name,
                    device: 0,
                    code: 0,
                    set: 0,
                    label: 0,
                });
            }
            held = next;
        };
        let mut i = 0;
        while let Some((r, row)) = self.nth_row(control, i) {
            i += 1;
            let Some(row) = row.filter(|b| self.stands(r, b, seat)) else {
                continue;
            };
            let split = (0..row.count)
                .filter_map(|n| self.node(r, &row, n))
                .find(|n| n.op == OP_SPLIT)
                .map(|n| PART_UP + (n.arg & DIR_MASK));
            for n in 0..row.count {
                if let Some(node) = self.node(r, &row, n).filter(|n| n.op == OP_PATH) {
                    let (device, code) = self.path(r, &row, n, &node, seat);
                    let part = split.unwrap_or_else(|| self.part(r, &row, n));
                    give(Some((device, code, row.set, part)));
                }
            }
        }
        for c in self.store.chosen.iter() {
            if c.used && c.control == control && c.o.seat == seat && c.row == NO_ROW {
                give(Some((c.o.device, c.o.code, c.set, c.o.part)));
            }
        }
        give(None);
    }

    /// What is printed on a device input, on the device `seat` plays with.
    fn label(&self, device: u8, code: u32, seat: u8) -> u16 {
        match device_input(device) {
            INPUT_KEYS => match self.labels.get(code as usize) {
                Some(&label) if label != 0 => label,
                _ => names::key_label(code),
            },
            input @ (INPUT_PADS | INPUT_VIRTUAL_PADS) => {
                let used = self
                    .used
                    .get(usize::from(seat))
                    .copied()
                    .unwrap_or_default();
                let pad = |slot: usize| self.devices.pad(input, slot).filter(|p| p.present);
                let family = match device_slot(device) {
                    Some(slot) => pad(usize::from(slot)).map(|p| p.family),
                    // The seat's pad in hand, or any it has.
                    None if used.input == input => Some(used.family),
                    None => (0..PADS)
                        .filter_map(pad)
                        .find(|p| p.seat == seat)
                        .map(|p| p.family),
                };
                names::pad_label(family.unwrap_or(FAMILY_GENERIC), code)
            }
            INPUT_POINTER => names::pointer_label(code),
            _ => 0,
        }
    }

    // ── Overrides out ────────────────────────────────────────────────

    /// The next record for `overrides`: all of one seat's choices, after a
    /// record that says to drop the ones before.
    pub fn next_override(&self) -> Option<Load> {
        if self.overrides_owed == 0 {
            return None;
        }
        let seat = self.overrides_owed.trailing_zeros() as u8;
        let Some(nth) = self.override_at.checked_sub(1) else {
            return Some(Load::Clear { seat });
        };
        self.store
            .chosen
            .iter()
            .filter(|c| c.used && c.o.seat == seat)
            .nth(usize::from(nth))
            .map(|c| Load::Override(c.o))
    }

    /// The record was taken; true while the seat has more.
    pub fn override_sent(&mut self) {
        self.override_at += 1;
        while self.overrides_owed != 0 && self.next_override().is_none() {
            self.overrides_owed &= self.overrides_owed - 1;
            self.override_at = 0;
        }
    }
}

/// A read of a device input that has no value.
const NO_KIND: u8 = 0xFF;

/// Whether a path of this kind is held at `value`: a button while down, a
/// stick or a trigger past `rest`. A level never lets go and a delta holds
/// nothing, so neither is ever waited out.
fn is_held(kind: u8, value: Value, rest: u16) -> bool {
    match kind {
        control::KIND_BUTTON => value.x != 0,
        control::KIND_AXIS | control::KIND_STICK => reach2(value.x, value.y) > shape::square(rest),
        control::KIND_POINT => value.x >= 0,
        _ => false,
    }
}

/// Whether a path names any pad rather than one slot.
const fn any_pad_path(device: u8) -> bool {
    matches!(device_input(device), INPUT_PADS | INPUT_VIRTUAL_PADS) && device_slot(device).is_none()
}

/// Whether `part` of a control of `kind` can be bound to an input of kind
/// `leaf`: one of its own kind, or anything that can press.
fn fits(kind: u8, part: u8, leaf: u8) -> bool {
    let presses = matches!(
        leaf,
        control::KIND_BUTTON | control::KIND_AXIS | control::KIND_STICK
    );
    match part {
        PART_WHOLE => leaf == kind || kind == control::KIND_BUTTON && presses,
        PART_NEG | PART_POS => kind == control::KIND_AXIS && presses,
        _ => kind == control::KIND_STICK && presses,
    }
}

fn flip(v: i16, on: bool) -> i16 {
    if on {
        v.saturating_neg()
    } else {
        v
    }
}

/// One more pulse owed, up to as many as the count holds.
const fn more(owed: u8) -> u8 {
    if owed & !RELEASE == !RELEASE {
        owed
    } else {
        owed + 1
    }
}

fn event(record: &[u8]) -> Option<Event> {
    record
        .first_chunk::<{ control::EVENT_SIZE }>()
        .and_then(control::decode)
}

/// What `cell`, of a control of `kind`, has to say next.
fn owed(cell: &Cell, kind: u8) -> Option<(u8, (i16, i16))> {
    match kind {
        control::KIND_DELTA => return cell.sum().next().map(|v| (control::MSG_DELTA, v)),
        control::KIND_FEEDBACK => return None,
        _ => {}
    }
    let rest = released(kind);
    let told = (cell.sent_x, cell.sent_y);
    if cell.owed != 0 && told != rest {
        return Some((control::MSG_STATE, rest));
    }
    if cell.owed & !RELEASE != 0 {
        return Some((control::MSG_PULSE, (cell.pulse_x, cell.pulse_y)));
    }
    let now = (cell.x, cell.y);
    (now != told).then_some((control::MSG_STATE, now))
}

const _: () = assert!(core::mem::size_of::<Cell>() == 16);
const _: () = assert!(PEERS <= 8 && LANES == 8);
/// The hash the command names go by is the one maps and records use.
const _: () = assert!(CMD_SET_ON == fnv1a32(b"set.on"));
