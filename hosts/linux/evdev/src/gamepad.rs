//! `linux_input_gamepad`: the host's gamepads as pad records
//! (`abi::contracts::input::gamepad`), in the standard layout.
//!
//! THE LAYOUT. A pad listed in `gamepads.txt` is read by its row there: the
//! row says which of the device's buttons, axes and hats each part of the
//! standard pad is, counted in the order the kernel lists them. Any other pad
//! whose driver uses the kernel's gamepad codes (`BTN_SOUTH` and the rest) is
//! read by those. A device with neither, a joystick, is reported as it is, in
//! its own numbering, and says so (`MAPPING_LEGACY`).
//!
//! AXES. A stick is scaled from the device's range to -32767..=32767, its
//! middle at 0, and a trigger to 0..=`TRIGGER_MAX`. The device's flat zone is
//! not applied: what counts as rest is the consumer's to say. A trigger is
//! pressed past half its travel when the pad has no button for it, and is
//! pulled all the way when it has only a button. The kernel says 0 for an
//! axis no report has moved yet, which on most pads is an end of the range
//! and not its rest, so an axis that reads 0 when the pad is opened stands at
//! rest until it says otherwise.
//!
//! RECORDS. A pad that arrives sends `MSG_CONNECTION` and its two states; a
//! report sends the states it changed, once. A pad that goes sends states
//! with nothing held and then `MSG_CONNECTION`. What the lane refuses waits,
//! pad by pad: newer states take the place of one that waits, except where
//! that would lose a press or a release. So a tap whose both ends waited
//! arrives as both, and a stick swept while the lane was full as its last
//! position.

use std::collections::VecDeque;

use fluxor_abi::contracts::input::gamepad::{
    self as pad, BTN_CENTRE, BTN_DPAD_DOWN, BTN_DPAD_LEFT, BTN_DPAD_RIGHT, BTN_DPAD_UP, BTN_L2,
    BTN_R2, MAPPING_LEGACY, MAPPING_STANDARD, MAX_GAMEPADS, TRIGGER_MAX,
};

use crate::event::{Event, EV_ABS, EV_KEY};

/// Pads whose own numbering is not the kernel's gamepad codes'; its header
/// states the format.
const TABLE: &str = include_str!("../../../../src/platform/wasm/host/gamepads.txt");

/// The first code of a joystick's buttons, and of a gamepad's.
pub const BTN_JOYSTICK: u16 = 0x120;
pub const BTN_SOUTH: u16 = 0x130;
pub const BTN_EAST: u16 = 0x131;
/// Also `BTN_X`: see [`names_faces_by_place`].
pub const BTN_NORTH: u16 = 0x133;
/// Also `BTN_Y`.
pub const BTN_WEST: u16 = 0x134;
pub const BTN_TL: u16 = 0x136;
pub const BTN_TR: u16 = 0x137;
pub const BTN_TL2: u16 = 0x138;
pub const BTN_TR2: u16 = 0x139;
pub const BTN_SELECT: u16 = 0x13a;
pub const BTN_START: u16 = 0x13b;
pub const BTN_MODE: u16 = 0x13c;
pub const BTN_THUMBL: u16 = 0x13d;
pub const BTN_THUMBR: u16 = 0x13e;
pub const BTN_DPAD_UP_KEY: u16 = 0x220;
pub const BTN_DPAD_DOWN_KEY: u16 = 0x221;
pub const BTN_DPAD_LEFT_KEY: u16 = 0x222;
pub const BTN_DPAD_RIGHT_KEY: u16 = 0x223;

pub const ABS_X: u16 = 0x00;
pub const ABS_Y: u16 = 0x01;
pub const ABS_Z: u16 = 0x02;
pub const ABS_RX: u16 = 0x03;
pub const ABS_RY: u16 = 0x04;
pub const ABS_RZ: u16 = 0x05;
pub const ABS_GAS: u16 = 0x09;
pub const ABS_BRAKE: u16 = 0x0a;
pub const ABS_HAT0X: u16 = 0x10;
pub const ABS_HAT0Y: u16 = 0x11;
pub const ABS_HAT2X: u16 = 0x14;
pub const ABS_HAT2Y: u16 = 0x15;
/// The last code of the hats' axes, which come in pairs from `ABS_HAT0X`.
pub const ABS_HAT3Y: u16 = 0x17;

/// States of one pad that may wait for the lane before no more of its events
/// are read: past it the kernel holds them, and says so when it has to drop
/// some.
pub const WAITING_MAX: usize = 64;

/// Buttons of the standard pad.
const BUTTONS: usize = BTN_CENTRE as usize + 1;
/// The buttons that are triggers, in the order of their pulls.
const TRIGGERS: [u8; 2] = [BTN_L2, BTN_R2];
/// Parts of a row of the table: the buttons, then two axes a stick.
const PARTS: usize = BUTTONS + 4;

/// One absolute axis as the kernel describes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AxisInfo {
    pub code: u16,
    pub min: i32,
    pub max: i32,
    pub value: i32,
}

/// What a device says of itself when it is opened.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Description {
    pub vendor: u16,
    pub product: u16,
    pub version: u16,
    /// The keys and buttons it has, by the kernel's codes, ascending.
    pub keys: Vec<u16>,
    /// Its absolute axes, by code, ascending.
    pub axes: Vec<AxisInfo>,
    /// The keys it holds now.
    pub held: Vec<u16>,
}

impl Description {
    /// The pad a FIFO is taken for, which can say nothing of itself: every
    /// button of the kernel's gamepad codes, sticks of the full 16 bits,
    /// triggers of 0 to 1023 on `ABS_Z` and `ABS_RZ`, and the D-pad on
    /// `ABS_HAT0X` and `ABS_HAT0Y`.
    pub fn of_stream() -> Description {
        let axis = |code, min, max| AxisInfo {
            code,
            min,
            max,
            value: 0,
        };
        let stick = |code| axis(code, i32::from(i16::MIN), i32::from(i16::MAX));
        Description {
            keys: vec![
                BTN_SOUTH, BTN_EAST, BTN_NORTH, BTN_WEST, BTN_TL, BTN_TR, BTN_SELECT, BTN_START,
                BTN_MODE, BTN_THUMBL, BTN_THUMBR,
            ],
            axes: vec![
                stick(ABS_X),
                stick(ABS_Y),
                axis(ABS_Z, 0, 1023),
                stick(ABS_RX),
                stick(ABS_RY),
                axis(ABS_RZ, 0, 1023),
                axis(ABS_HAT0X, -1, 1),
                axis(ABS_HAT0Y, -1, 1),
            ],
            ..Description::default()
        }
    }

    fn has_key(&self, code: u16) -> bool {
        self.keys.contains(&code)
    }

    fn has_axis(&self, code: u16) -> bool {
        self.axes.iter().any(|a| a.code == code)
    }
}

/// Whether a device is a gamepad or a joystick: it has a gamepad's or a
/// joystick's buttons and a stick, a wheel or a hat to go with them.
pub fn is_pad(d: &Description) -> bool {
    [BTN_JOYSTICK, BTN_SOUTH, BTN_DPAD_UP_KEY]
        .iter()
        .any(|&b| d.has_key(b))
        && d.axes
            .iter()
            .any(|a| a.code <= ABS_RZ || (ABS_HAT0X..=ABS_HAT3Y).contains(&a.code))
}

/// Which part of an axis a source is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Side {
    Whole,
    /// From the middle to the low end, or to the high one.
    Low,
    High,
}

/// Where the device has a part of the standard pad.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Source {
    Key(u16),
    Axis {
        code: u16,
        side: Side,
        /// The axis runs the other way.
        turned: bool,
    },
}

const fn whole(code: u16) -> Source {
    Source::Axis {
        code,
        side: Side::Whole,
        turned: false,
    }
}

const fn half(code: u16, side: Side) -> Source {
    Source::Axis {
        code,
        side,
        turned: false,
    }
}

/// Where the device has every part of the standard pad.
#[derive(Debug, Default)]
struct Layout {
    /// A button is pressed while any of its sources is.
    buttons: [Vec<Source>; BUTTONS],
    /// Left x and y, right x and y.
    sticks: [Option<Source>; 4],
    /// How far L2 and R2 are pulled, when an axis says.
    triggers: [Option<Source>; 2],
    /// `MAPPING_*`.
    mapping: u8,
}

/// Whether this vendor's drivers name the face buttons by place: `BTN_NORTH`
/// the top one, `BTN_WEST` the left one. Every other driver names them by
/// letter, `BTN_X` the left one and `BTN_Y` the top one, and the kernel gave
/// `BTN_X` the code of `BTN_NORTH` and `BTN_Y` that of `BTN_WEST`.
fn names_faces_by_place(vendor: u16) -> bool {
    const SONY: u16 = 0x054c;
    const NINTENDO: u16 = 0x057e;
    vendor == SONY || vendor == NINTENDO
}

/// The device's buttons and plain axes in the order the kernel's drivers
/// number them, and its hats, each by the code of its x axis: buttons from
/// `BTN_JOYSTICK` up and then the keys below it, axes by code.
fn numbered(d: &Description) -> (Vec<u16>, Vec<u16>, Vec<u16>) {
    let (low, mut buttons): (Vec<u16>, Vec<u16>) = d.keys.iter().partition(|&&k| k < BTN_JOYSTICK);
    buttons.extend(low);
    let is_hat = |code: u16| (ABS_HAT0X..=ABS_HAT3Y).contains(&code);
    let axes = d
        .axes
        .iter()
        .map(|a| a.code)
        .filter(|&code| !is_hat(code))
        .collect();
    let hats = (ABS_HAT0X..=ABS_HAT3Y)
        .step_by(2)
        .filter(|&x| d.has_axis(x) || d.has_axis(x + 1))
        .collect();
    (buttons, axes, hats)
}

impl Layout {
    fn of(d: &Description) -> Layout {
        if let Some(parts) = row(d) {
            return Layout::from_row(d, parts);
        }
        if d.has_key(BTN_SOUTH) || d.has_key(BTN_DPAD_UP_KEY) {
            return Layout::standard(d);
        }
        Layout::own(d)
    }

    /// By the kernel's gamepad codes.
    fn standard(d: &Description) -> Layout {
        let (left, top) = if names_faces_by_place(d.vendor) {
            (BTN_WEST, BTN_NORTH)
        } else {
            (BTN_NORTH, BTN_WEST)
        };
        let keys = [
            BTN_SOUTH,
            BTN_EAST,
            left,
            top,
            BTN_TL,
            BTN_TR,
            BTN_TL2,
            BTN_TR2,
            BTN_SELECT,
            BTN_START,
            BTN_THUMBL,
            BTN_THUMBR,
            BTN_DPAD_UP_KEY,
            BTN_DPAD_DOWN_KEY,
            BTN_DPAD_LEFT_KEY,
            BTN_DPAD_RIGHT_KEY,
            BTN_MODE,
        ];
        let mut layout = Layout {
            mapping: MAPPING_STANDARD,
            ..Layout::default()
        };
        for (button, key) in layout.buttons.iter_mut().zip(keys) {
            if d.has_key(key) {
                button.push(Source::Key(key));
            }
        }
        layout.hat_as_dpad(d);
        let both = |x: u16, y: u16| (d.has_axis(x) && d.has_axis(y)).then_some((x, y));
        let right = layout.take_sticks(d);
        // The axes a right stick leaves free are the triggers'.
        let triggers = both(ABS_Z, ABS_RZ)
            .filter(|&at| Some(at) != right)
            .or_else(|| both(ABS_BRAKE, ABS_GAS))
            .or_else(|| both(ABS_HAT2Y, ABS_HAT2X));
        if let Some((l2, r2)) = triggers {
            layout.set_trigger(0, whole(l2));
            layout.set_trigger(1, whole(r2));
        }
        layout
    }

    /// As the device numbers itself.
    fn own(d: &Description) -> Layout {
        let mut layout = Layout {
            mapping: MAPPING_LEGACY,
            ..Layout::default()
        };
        let (buttons, ..) = numbered(d);
        for (button, &key) in layout.buttons.iter_mut().zip(&buttons) {
            button.push(Source::Key(key));
        }
        // The hat is the D-pad where the buttons leave that free.
        if buttons.len() <= usize::from(BTN_DPAD_UP) {
            layout.hat_as_dpad(d);
        }
        layout.take_sticks(d);
        layout
    }

    /// By a row of the table.
    fn from_row(d: &Description, parts: &str) -> Layout {
        let numbers = numbered(d);
        let mut layout = Layout {
            mapping: MAPPING_STANDARD,
            ..Layout::default()
        };
        for (i, text) in parts.split(',').enumerate().take(PARTS) {
            let Some(source) = part(text, &numbers) else {
                continue;
            };
            if i >= BUTTONS {
                layout.sticks[i - BUTTONS] = Some(source);
                continue;
            }
            let trigger = TRIGGERS.iter().position(|&b| usize::from(b) == i);
            match (trigger, source) {
                (Some(t), Source::Axis { .. }) => layout.set_trigger(t, source),
                _ => layout.buttons[i].push(source),
            }
        }
        layout
    }

    /// The first hat, as the D-pad.
    fn hat_as_dpad(&mut self, d: &Description) {
        for (button, code, side) in [
            (BTN_DPAD_UP, ABS_HAT0Y, Side::Low),
            (BTN_DPAD_DOWN, ABS_HAT0Y, Side::High),
            (BTN_DPAD_LEFT, ABS_HAT0X, Side::Low),
            (BTN_DPAD_RIGHT, ABS_HAT0X, Side::High),
        ] {
            if d.has_axis(code) {
                self.buttons[usize::from(button)].push(half(code, side));
            }
        }
    }

    /// The sticks where most pads have them: the left on x and y, the right
    /// on rx and ry, or on z and rz of a pad without those. The right one's
    /// axes.
    fn take_sticks(&mut self, d: &Description) -> Option<(u16, u16)> {
        let right = [(ABS_RX, ABS_RY), (ABS_Z, ABS_RZ)]
            .into_iter()
            .find(|&(x, y)| d.has_axis(x) && d.has_axis(y));
        let at = |code: u16| d.has_axis(code).then_some(whole(code));
        self.sticks = [
            at(ABS_X),
            at(ABS_Y),
            right.map(|(x, _)| whole(x)),
            right.map(|(_, y)| whole(y)),
        ];
        right
    }

    /// Trigger `t` (0 the left, 1 the right) is pulled along `source`, which
    /// presses its button too when no key does.
    fn set_trigger(&mut self, t: usize, source: Source) {
        self.triggers[t] = Some(source);
        let button = &mut self.buttons[usize::from(TRIGGERS[t])];
        if button.is_empty() {
            button.push(source);
        }
    }
}

/// The parts of the row for a device: that of its vendor, product and
/// version. A device whose driver does not use the kernel's gamepad codes
/// takes another version's row when none is its own, because without one it
/// has no layout.
fn row(d: &Description) -> Option<&'static str> {
    let ids = format!("{:04x} {:04x} ", d.vendor, d.product);
    let ids = ids.as_str();
    let version = format!("{:04x}", d.version);
    // The rest of each of the pad's rows: a version, the parts and a name.
    let rows = || TABLE.lines().filter_map(move |l| l.strip_prefix(ids));
    let parts = |rest: &'static str| rest.split(' ').nth(1);
    rows()
        .find(|rest| rest.starts_with(version.as_str()))
        .or_else(|| rows().next().filter(|_| !d.has_key(BTN_SOUTH)))
        .and_then(parts)
}

/// One part of a row, as a source of the device numbered so. `None` for an
/// empty one, and for a button or an axis the device does not have.
fn part(text: &str, (buttons, axes, hats): &(Vec<u16>, Vec<u16>, Vec<u16>)) -> Option<Source> {
    if let Ok(n) = text.parse::<usize>() {
        return buttons.get(n).map(|&code| Source::Key(code));
    }
    if let Some(hat) = text.strip_prefix('h') {
        let (n, direction) = hat.split_once('.')?;
        let &x = hats.get(n.parse::<usize>().ok()?)?;
        return match direction {
            "1" => Some(half(x + 1, Side::Low)),
            "2" => Some(half(x, Side::High)),
            "4" => Some(half(x + 1, Side::High)),
            "8" => Some(half(x, Side::Low)),
            _ => None,
        };
    }
    let (side, axis) = match text.split_at_checked(1)? {
        ("+", rest) => (Side::High, rest),
        ("-", rest) => (Side::Low, rest),
        _ => (Side::Whole, text),
    };
    let axis = axis.strip_prefix('a')?;
    let (axis, turned) = match axis.strip_suffix('~') {
        Some(axis) => (axis, true),
        None => (axis, false),
    };
    let &code = axes.get(axis.parse::<usize>().ok()?)?;
    Some(Source::Axis { code, side, turned })
}

/// One axis of an open pad.
#[derive(Clone, Copy, Debug)]
struct Axis {
    code: u16,
    min: i32,
    max: i32,
    /// `None` until the axis has said where it is.
    value: Option<i32>,
}

impl Axis {
    /// Where the axis is between its ends, -32767..=32767.
    fn stick(&self) -> i32 {
        let range = i64::from(self.max) - i64::from(self.min);
        let Some(value) = self.value else {
            return 0;
        };
        if range <= 0 {
            return 0;
        }
        let value = i64::from(value.clamp(self.min, self.max));
        let from_middle = 2 * value - i64::from(self.min) - i64::from(self.max);
        (from_middle * 65_535 / (2 * range)) as i32
    }

    /// How far the axis is from its low end, 0..=`TRIGGER_MAX`.
    fn pull(&self, turned: bool) -> u16 {
        let range = i64::from(self.max) - i64::from(self.min);
        let Some(value) = self.value else {
            return 0;
        };
        if range <= 0 {
            return 0;
        }
        let value = i64::from(value.clamp(self.min, self.max)) - i64::from(self.min);
        let pull = (value * i64::from(TRIGGER_MAX) / range) as u16;
        if turned {
            TRIGGER_MAX - pull
        } else {
            pull
        }
    }
}

/// What a pad holds, as both of its states carry it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct State {
    /// Bit i is the standard pad's button i.
    buttons: u32,
    sticks: [i16; 4],
    triggers: [u16; 2],
}

/// What `MSG_STATE` carries of a state.
type Low = (u16, [i16; 4]);
/// What `MSG_STATE_EXT` carries of it.
type High = (u16, [u16; 2]);

impl State {
    fn low(&self) -> Low {
        (self.buttons as u16, self.sticks)
    }

    fn high(&self) -> High {
        ((self.buttons >> 16) as u16, self.triggers)
    }
}

fn low_record(gamepad_id: u8, connected: bool, (button_bits, axes): Low) -> Record {
    pad::encode(&pad::Event::State {
        gamepad_id,
        connected,
        button_bits,
        axis_lx: axes[0],
        axis_ly: axes[1],
        axis_rx: axes[2],
        axis_ry: axes[3],
    })
}

fn high_record(gamepad_id: u8, connected: bool, (button_bits_ext, pulls): High) -> Record {
    pad::encode(&pad::Event::StateExt {
        gamepad_id,
        connected,
        button_bits_ext,
        l2: pulls[0],
        r2: pulls[1],
    })
}

/// An open pad: its layout, and what it holds.
struct Pad {
    vendor: u16,
    product: u16,
    layout: Layout,
    keys: Vec<u16>,
    axes: Vec<Axis>,
}

impl Pad {
    fn new(d: &Description) -> Pad {
        Pad {
            vendor: d.vendor,
            product: d.product,
            layout: Layout::of(d),
            keys: d.held.clone(),
            axes: d
                .axes
                .iter()
                .map(|a| Axis {
                    code: a.code,
                    min: a.min,
                    max: a.max,
                    value: Some(a.value).filter(|&v| v != 0),
                })
                .collect(),
        }
    }

    fn set_key(&mut self, code: u16, down: bool) {
        self.keys.retain(|&k| k != code);
        if down {
            self.keys.push(code);
        }
    }

    fn set_axis(&mut self, code: u16, value: i32) {
        if let Some(axis) = self.axes.iter_mut().find(|a| a.code == code) {
            axis.value = Some(value);
        }
    }

    fn axis(&self, code: u16) -> Option<&Axis> {
        self.axes.iter().find(|a| a.code == code)
    }

    /// How far `source` is pressed, 0..=`TRIGGER_MAX`.
    fn pull(&self, source: Source) -> u16 {
        match source {
            Source::Key(code) if self.keys.contains(&code) => TRIGGER_MAX,
            Source::Key(_) => 0,
            Source::Axis { code, side, turned } => {
                let Some(axis) = self.axis(code) else {
                    return 0;
                };
                let along = match (side, turned) {
                    (Side::Whole, _) => return axis.pull(turned),
                    (Side::High, false) | (Side::Low, true) => axis.stick(),
                    (Side::Low, false) | (Side::High, true) => -axis.stick(),
                };
                along.clamp(0, i32::from(TRIGGER_MAX)) as u16
            }
        }
    }

    fn stick(&self, source: Option<Source>) -> i16 {
        let Some(Source::Axis { code, turned, .. }) = source else {
            return 0;
        };
        let at = self.axis(code).map_or(0, Axis::stick);
        (if turned { -at } else { at }) as i16
    }

    fn state(&self) -> State {
        let mut buttons = 0;
        for (i, sources) in self.layout.buttons.iter().enumerate() {
            if sources.iter().any(|&s| self.pull(s) > TRIGGER_MAX / 2) {
                buttons |= 1 << i;
            }
        }
        let trigger = |t: usize| match self.layout.triggers[t] {
            Some(source) => self.pull(source),
            None if buttons & (1 << TRIGGERS[t]) != 0 => TRIGGER_MAX,
            None => 0,
        };
        State {
            buttons,
            sticks: self.layout.sticks.map(|source| self.stick(source)),
            triggers: [trigger(0), trigger(1)],
        }
    }
}

type Record = [u8; pad::EVENT_SIZE];

/// What waits for the lane.
enum Item {
    /// A record that says what it says whatever came before it.
    Record(Record),
    /// A state, sent as the parts of it the consumer does not have.
    State(State),
}

/// A slot of the contract: the pad in it, and what waits to be said of it.
/// The queue is the slot's, so a pad that takes a slot over is told after
/// the end of the one that had it.
#[derive(Default)]
struct Slot {
    pad: Option<Pad>,
    waiting: VecDeque<Item>,
    /// The parts of the state the consumer was last sent; `None` when it has
    /// none since the pad's connection.
    low: Option<Low>,
    high: Option<High>,
}

impl Slot {
    /// The buttons held in the state before the newest one that waits.
    fn buttons_before(&self) -> u32 {
        match self.waiting.len().checked_sub(2) {
            Some(i) => match &self.waiting[i] {
                Item::State(state) => state.buttons,
                Item::Record(_) => 0,
            },
            None => {
                let low = self.low.map_or(0, |(bits, _)| u32::from(bits));
                let high = self.high.map_or(0, |(bits, _)| u32::from(bits));
                (high << 16) | low
            }
        }
    }

    fn push(&mut self, now: State) {
        match self.waiting.back() {
            None if self.low == Some(now.low()) && self.high == Some(now.high()) => return,
            Some(Item::State(last)) => {
                if *last == now {
                    return;
                }
                // A button that differs in the state that waits from both the
                // one before it and this one went down and up again, or up
                // and down: that state is sent, not replaced.
                let before = self.buttons_before();
                if (before ^ last.buttons) & (last.buttons ^ now.buttons) == 0 {
                    self.waiting.pop_back();
                }
            }
            _ => {}
        }
        self.waiting.push_back(Item::State(now));
    }

    /// Hand what waits to `write` while it takes it; whether it took all.
    fn relay(&mut self, id: u8, write: &mut impl FnMut(&[u8]) -> bool) -> bool {
        while let Some(front) = self.waiting.front() {
            match front {
                Item::Record(record) => {
                    if !write(record) {
                        return false;
                    }
                    self.low = None;
                    self.high = None;
                }
                Item::State(state) => {
                    let (low, high) = (state.low(), state.high());
                    if self.low != Some(low) {
                        if !write(&low_record(id, true, low)) {
                            return false;
                        }
                        self.low = Some(low);
                    }
                    if self.high != Some(high) {
                        if !write(&high_record(id, true, high)) {
                            return false;
                        }
                        self.high = Some(high);
                    }
                }
            }
            self.waiting.pop_front();
        }
        true
    }
}

/// The pads read, by slot.
#[derive(Default)]
pub struct Pads {
    slots: [Slot; MAX_GAMEPADS],
    /// The slot the lane refused a record of, which goes first when it takes
    /// records again.
    first: usize,
}

impl Pads {
    /// Whether a pad more would find a slot.
    pub fn has_room(&self) -> bool {
        self.slots.iter().any(|s| s.pad.is_none())
    }

    /// A pad arrived: it takes the lowest free slot, which is returned.
    /// `None` when every slot is taken.
    pub fn attach(&mut self, d: &Description) -> Option<usize> {
        let id = self.slots.iter().position(|s| s.pad.is_none())?;
        let slot = &mut self.slots[id];
        let new = Pad::new(d);
        slot.waiting
            .push_back(Item::Record(pad::encode(&pad::Event::Connection {
                gamepad_id: id as u8,
                connected: true,
                mapping: new.layout.mapping,
                vendor_id: new.vendor,
                product_id: new.product,
            })));
        slot.push(new.state());
        slot.pad = Some(new);
        Some(id)
    }

    /// The pad in slot `id` is gone.
    pub fn detach(&mut self, id: usize) {
        let Some(slot) = self.slots.get_mut(id) else {
            return;
        };
        let Some(old) = slot.pad.take() else {
            return;
        };
        let rest = State::default();
        let id = id as u8;
        for record in [
            low_record(id, false, rest.low()),
            high_record(id, false, rest.high()),
            pad::encode(&pad::Event::Connection {
                gamepad_id: id,
                connected: false,
                mapping: old.layout.mapping,
                vendor_id: old.vendor,
                product_id: old.product,
            }),
        ] {
            slot.waiting.push_back(Item::Record(record));
        }
    }

    /// Take an event of the pad in slot `id`. What a report changed is said
    /// at its end.
    pub fn event(&mut self, id: usize, event: Event) {
        let Some(slot) = self.slots.get_mut(id) else {
            return;
        };
        let Some(pad) = slot.pad.as_mut() else {
            return;
        };
        match event.kind {
            EV_KEY => pad.set_key(event.code, event.value != 0),
            EV_ABS => pad.set_axis(event.code, event.value),
            _ if event.ends_report() => {
                let now = pad.state();
                slot.push(now);
            }
            _ => {}
        }
    }

    /// The pad in slot `id` holds exactly the keys `held`, and its axes are
    /// at `axes`: what it was asked after the kernel dropped events.
    pub fn resync(&mut self, id: usize, held: &[u16], axes: &[AxisInfo]) {
        let Some(slot) = self.slots.get_mut(id) else {
            return;
        };
        let Some(pad) = slot.pad.as_mut() else {
            return;
        };
        pad.keys = held.to_vec();
        for axis in axes {
            // One that has said nothing yet still reads 0.
            if axis.value != 0 || pad.axis(axis.code).is_some_and(|a| a.value.is_some()) {
                pad.set_axis(axis.code, axis.value);
            }
        }
        let now = pad.state();
        slot.push(now);
    }

    /// States and records of slot `id` the lane has not taken.
    pub fn waiting(&self, id: usize) -> usize {
        self.slots.get(id).map_or(0, |s| s.waiting.len())
    }

    /// Whether the lane has taken everything.
    pub fn is_empty(&self) -> bool {
        self.slots.iter().all(|s| s.waiting.is_empty())
    }

    /// Hand what waits to `write` while it takes it, each slot's records in
    /// order.
    pub fn relay(&mut self, mut write: impl FnMut(&[u8]) -> bool) {
        for i in 0..MAX_GAMEPADS {
            let id = (self.first + i) % MAX_GAMEPADS;
            if !self.slots[id].relay(id as u8, &mut write) {
                self.first = id;
                return;
            }
        }
        self.first = 0;
    }
}
