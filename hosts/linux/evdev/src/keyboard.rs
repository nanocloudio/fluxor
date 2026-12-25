//! `linux_input_keyboard`: the host's keyboards as one stream of key records
//! (`abi::contracts::input::key`).
//!
//! Several keyboards are one keyboard to the consumer. A key is down while
//! any of them holds it, so its release goes out with the last of them that
//! lets go.
//!
//! NO KEY STAYS DOWN. A keyboard that goes away releases what it held. After
//! the kernel has dropped events, the keyboard is asked what it holds, and
//! what changed meanwhile goes out as presses and releases.
//!
//! `scan_code` is the key's HID usage and `key_code` its code on a US layout
//! ([`fluxor_host_lane::key_table`]). A key with neither has no record. The
//! kernel says nothing of the layout, so no record says what a key prints
//! (`MSG_LABEL`), and none is flagged `KEY_TEXT`: nothing is sent as text.

use std::collections::{BTreeMap, VecDeque};

use fluxor_abi::contracts::input::key;
use fluxor_host_lane::key_table;

use crate::event::{Event, EV_KEY};

/// The kernel's codes of the letters, which tell a keyboard from every other
/// device with keys: a power button, a headset, a mouse with a wheel.
const LETTERS: [std::ops::RangeInclusive<u16>; 3] = [16..=25, 30..=38, 44..=50];

/// Whether a device with `keys` (the kernel's codes) is a keyboard: it has
/// every letter.
pub fn is_keyboard(keys: &[u16]) -> bool {
    LETTERS
        .iter()
        .cloned()
        .flatten()
        .all(|code| keys.contains(&code))
}

/// Records that may wait for the lane before no more events are read: past
/// it the kernel holds them, and says so when it has to drop some.
pub const WAITING_MAX: usize = 256;

/// The keyboards read, as one.
#[derive(Default)]
pub struct Keyboards {
    /// The keys held, by the kernel's code, each with the devices holding it.
    held: BTreeMap<u16, Vec<u32>>,
    /// Records the lane has not taken.
    waiting: VecDeque<[u8; key::EVENT_SIZE]>,
}

impl Keyboards {
    /// Take an event of `device`.
    pub fn event(&mut self, device: u32, event: Event) {
        if event.kind != EV_KEY {
            return;
        }
        match event.value {
            0 => self.release(device, event.code),
            1 => self.press(device, event.code, false),
            _ => {
                // A repeat of a key not held here is its press: it went down
                // before the device was opened.
                let held = self
                    .held
                    .get(&event.code)
                    .is_some_and(|by| by.contains(&device));
                self.press(device, event.code, held);
            }
        }
    }

    /// `device` holds exactly the keys `now`: release what it held and does
    /// not, and press what it holds and was not known to.
    pub fn resync(&mut self, device: u32, now: &[u16]) {
        for code in self.held_by(device) {
            if !now.contains(&code) {
                self.release(device, code);
            }
        }
        let known = self.held_by(device);
        for &code in now {
            if !known.contains(&code) {
                self.press(device, code, false);
            }
        }
    }

    /// `device` is gone: it holds nothing.
    pub fn gone(&mut self, device: u32) {
        self.resync(device, &[]);
    }

    /// Records the lane has not taken.
    pub fn waiting(&self) -> usize {
        self.waiting.len()
    }

    /// Hand the records that wait to `write`, oldest first, while it takes
    /// them.
    pub fn relay(&mut self, mut write: impl FnMut(&[u8]) -> bool) {
        while let Some(front) = self.waiting.front() {
            if !write(front) {
                return;
            }
            self.waiting.pop_front();
        }
    }

    fn held_by(&self, device: u32) -> Vec<u16> {
        self.held
            .iter()
            .filter(|(_, by)| by.contains(&device))
            .map(|(&code, _)| code)
            .collect()
    }

    /// A press is sent for each keyboard's own, and even for a key it already
    /// holds: its release was missed.
    fn press(&mut self, device: u32, code: u16, repeat: bool) {
        if key_table::scan_code(code) == 0 && key_table::key_code(code) == 0 {
            return;
        }
        let by = self.held.entry(code).or_default();
        if !by.contains(&device) {
            by.push(device);
        }
        self.send(key::KIND_DOWN, code, repeat);
    }

    fn release(&mut self, device: u32, code: u16) {
        let Some(by) = self.held.get_mut(&code) else {
            return;
        };
        by.retain(|&d| d != device);
        if by.is_empty() {
            self.held.remove(&code);
            self.send(key::KIND_UP, code, false);
        }
    }

    fn send(&mut self, kind: u8, code: u16, repeat: bool) {
        let modifiers = self.held.keys().fold(0, |bits, &held| {
            bits | key_table::modifier(key_table::scan_code(held))
        });
        self.waiting.push_back(key::encode(&key::KeyEvent {
            kind,
            modifiers,
            repeat,
            text: false,
            key_code: key_table::key_code(code),
            scan_code: key_table::scan_code(code),
        }));
    }
}
