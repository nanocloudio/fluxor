//! What each device holds now: the raw state every binding reads.
//!
//! A device's state is kept whether or not anything is bound to it, so a
//! binding that starts to work knows what is held already.

use fluxor_abi::contracts::input::binding::*;
use fluxor_abi::contracts::input::control::VALUE_MAX;
use fluxor_abi::contracts::input::{gamepad, pointer, switches};
use fluxor_sdk::input::devices;

/// No seat: a pad nobody has pressed a button on yet.
pub const NO_SEAT: u8 = 0xFF;
/// Pads of each kind, and the most peers a `remote` input tells apart.
pub const PADS: usize = gamepad::MAX_GAMEPADS;
pub const PEERS: usize = 8;
/// Pads that went and whose seats are kept for them.
const AWAY: usize = 8;

const _: () = assert!(PADS + PEERS <= 16);

#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct Pad {
    pub present: bool,
    /// The host reports how far its triggers are pulled.
    pub travel: bool,
    pub seat: u8,
    pub family: u8,
    pub vendor: u16,
    pub product: u16,
    /// Bit i is standard-pad button i; bit 16 the centre.
    pub buttons: u32,
    /// Left x and y, right x and y.
    pub axes: [i16; 4],
    /// Left and right trigger, 0 to `VALUE_MAX`.
    pub triggers: [i16; 2],
}

impl Pad {
    /// The value of what `code` names on this pad.
    pub fn read(&self, code: u32) -> (i16, i16) {
        let low = code & 0xFF;
        let button = |b: u32| {
            if self.buttons & 1u32.checked_shl(b).unwrap_or(0) != 0 {
                VALUE_MAX
            } else {
                0
            }
        };
        match code & CODE_CLASS {
            CODE_BUTTON => (button(low), 0),
            CODE_LABEL => (
                button(u32::from(devices::labelled_button(self.family, low))),
                0,
            ),
            CODE_STICK => {
                let (x, y) = if low >> 4 == 0 {
                    (self.axes[0], self.axes[1])
                } else {
                    (self.axes[2], self.axes[3])
                };
                match low & 0x0F {
                    STICK_X => (x, 0),
                    STICK_Y => (y, 0),
                    _ => (x, y),
                }
            }
            CODE_TRIGGER => {
                let right = low == 1;
                let digital = button(u32::from(if right {
                    gamepad::BTN_R2
                } else {
                    gamepad::BTN_L2
                }));
                // A host that says only whether a trigger is pulled says it
                // is pulled all the way.
                let travel = if right {
                    self.triggers[1]
                } else {
                    self.triggers[0]
                };
                (if self.travel { travel } else { digital }, 0)
            }
            _ => (0, 0),
        }
    }

    /// Let everything go.
    pub fn rest(&mut self) {
        self.buttons = 0;
        self.axes = [0; 4];
        self.triggers = [0; 2];
    }
}

/// A pad that went, and the seat kept for it.
#[derive(Clone, Copy, Default)]
#[repr(C)]
struct Away {
    vendor: u16,
    product: u16,
    seat: u8,
    kept: bool,
}

/// One remote device, by its key.
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct Peer {
    pub key: [u8; 32],
    pub seat: u8,
    /// Its session is up.
    pub up: bool,
    /// The row is some peer's.
    pub known: bool,
}

#[repr(C)]
pub struct Devices {
    /// Keys down, a bit per HID usage.
    pub keys: [u32; 8],
    pub pads: [Pad; PADS],
    pub virtual_pads: [Pad; PADS],
    pub banks: [u32; switches::MAX_BANKS],
    pub peers: [Peer; PEERS],
    away: [Away; AWAY],
    /// Pointer buttons held, and the ones held since before the capture.
    pub buttons: u8,
    pub before: u8,
    pub captured: bool,
    pub keys_seat: u8,
    pub pointer_seat: u8,
    /// The seat of the whole screen, or `NO_SEAT` for each element's own.
    pub screen_seat: u8,
    pub bank_seats: [u8; switches::MAX_BANKS],
}

impl Devices {
    /// Everything at rest, on the seats `map` gives.
    pub fn new(map: &Map<'_>) -> Devices {
        let mut d = Devices {
            keys: [0; 8],
            pads: [Pad::default(); PADS],
            virtual_pads: [Pad::default(); PADS],
            banks: [0; switches::MAX_BANKS],
            peers: [Peer::default(); PEERS],
            away: [Away::default(); AWAY],
            buttons: 0,
            before: 0,
            captured: false,
            keys_seat: home_seat(map, INPUT_KEYS, 0),
            pointer_seat: home_seat(map, INPUT_POINTER, 0),
            screen_seat: match map.seats {
                SEATS_SINGLE => 0,
                SEATS_FIXED => fixed_seat(map, INPUT_SCREEN, 0).unwrap_or(NO_SEAT),
                _ => NO_SEAT,
            },
            bank_seats: [0; switches::MAX_BANKS],
        };
        for (i, seat) in d.bank_seats.iter_mut().enumerate() {
            *seat = home_seat(map, INPUT_SWITCHES, i as u8);
        }
        for i in 0..PADS {
            d.pads[i].seat = home_seat(map, INPUT_PADS, i as u8);
            d.virtual_pads[i].seat = home_seat(map, INPUT_VIRTUAL_PADS, i as u8);
        }
        d
    }

    pub fn key(&self, usage: u32) -> bool {
        self.keys
            .get((usage >> 5) as usize)
            .is_some_and(|w| w & 1 << (usage & 31) != 0)
    }

    pub fn set_key(&mut self, usage: u32, down: bool) {
        if let Some(w) = self.keys.get_mut((usage >> 5) as usize) {
            let bit = 1 << (usage & 31);
            *w = if down { *w | bit } else { *w & !bit };
        }
    }

    pub fn pad(&self, input: u8, slot: usize) -> Option<&Pad> {
        if input == INPUT_PADS {
            self.pads.get(slot)
        } else {
            self.virtual_pads.get(slot)
        }
    }

    pub fn pad_mut(&mut self, input: u8, slot: usize) -> Option<&mut Pad> {
        if input == INPUT_PADS {
            self.pads.get_mut(slot)
        } else {
            self.virtual_pads.get_mut(slot)
        }
    }

    /// Whether pointer button `bit` is down, pressed since the capture.
    pub fn pointer_button(&self, bit: u32) -> bool {
        self.captured
            && u32::from(self.buttons & !self.before) & 1u32.checked_shl(bit).unwrap_or(0) != 0
    }

    /// The pointer's buttons as a record of any kind gives them.
    pub fn set_pointer(&mut self, buttons: u8) {
        self.buttons = buttons & POINTER_MASK;
        self.before &= buttons;
    }

    /// Whether a physical pad or a peer has `seat`, there now or not.
    fn taken(&self, seat: u8) -> bool {
        self.pads.iter().any(|p| p.present && p.seat == seat)
            || self.away.iter().any(|a| a.kept && a.seat == seat)
            || self.peers.iter().any(|p| p.known && p.seat == seat)
    }

    /// The lowest seat of `count` that no pad and no peer has.
    pub fn free_seat(&self, count: u8) -> u8 {
        (0..count).find(|s| !self.taken(*s)).unwrap_or(NO_SEAT)
    }

    /// Keep `seat` for the pad that has gone.
    pub fn keep_seat(&mut self, vendor: u16, product: u16, seat: u8) {
        if let Some(row) = self.away.iter_mut().find(|a| !a.kept) {
            *row = Away {
                vendor,
                product,
                seat,
                kept: true,
            };
        }
    }

    /// The seat kept for a pad with these ids, the lowest of several, which
    /// is then no longer kept.
    pub fn returned(&mut self, vendor: u16, product: u16) -> Option<u8> {
        let row = self
            .away
            .iter_mut()
            .filter(|a| a.kept && (a.vendor, a.product) == (vendor, product))
            .min_by_key(|a| a.seat)?;
        row.kept = false;
        Some(row.seat)
    }

    /// The row of the peer with `key`, added when it is new. A peer whose
    /// session ended keeps its row until a new one needs it.
    pub fn peer(&mut self, key: &[u8; 32], seat: u8) -> Option<usize> {
        if let Some(i) = self.peers.iter().position(|p| p.known && &p.key == key) {
            return Some(i);
        }
        let i = self
            .peers
            .iter()
            .position(|p| !p.known)
            .or_else(|| self.peers.iter().position(|p| !p.up))?;
        *self.peers.get_mut(i)? = Peer {
            key: *key,
            seat,
            up: true,
            known: true,
        };
        Some(i)
    }
}

/// The pointer buttons a path can name.
const POINTER_MASK: u8 = pointer::BTN_PRIMARY
    | pointer::BTN_SECONDARY
    | pointer::BTN_TERTIARY
    | pointer::BTN_BACK
    | pointer::BTN_FORWARD;

/// The seat the map's rows give `contact` of `input`.
fn fixed_seat(map: &Map<'_>, input: u8, contact: u8) -> Option<u8> {
    let row = |exact: bool| {
        (0..map.seat_rows)
            .filter_map(|i| map.seat_row(i))
            .find(|(i, c, _)| *i == input && if exact { *c == contact } else { *c == 0xFF })
    };
    row(true).or_else(|| row(false)).map(|(_, _, seat)| seat)
}

/// The seat a device starts on: none for a pad or a peer that has to press
/// a button first.
pub fn home_seat(map: &Map<'_>, input: u8, contact: u8) -> u8 {
    match map.seats {
        SEATS_FIXED => fixed_seat(map, input, contact).unwrap_or(0),
        SEATS_FIRST_PRESS if matches!(input, INPUT_PADS | INPUT_REMOTE) => NO_SEAT,
        _ => 0,
    }
}
