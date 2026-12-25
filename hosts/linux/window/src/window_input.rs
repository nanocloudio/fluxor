//! What a host window's input becomes on the wire: pointer, key and text
//! records from window events, as plain functions of the event's values.
//!
//! The window thread calls these and queues what they produce; the
//! provider's serve loop sends the queues up the lane to the display's
//! `pointer`, `keys` and `text` outputs. Nothing here names the windowing library, so the mappings are
//! exercised without a window.
//!
//! Positions and pixel wheel deltas are in surface pixels: the pixels of
//! the raster the window presents, each drawn as `scale` x `scale` window
//! pixels.
//!
//! KEYS AND TEXT. A window has no text field of its own, so a key record is
//! flagged `KEY_TEXT` only when that key press produced a COMMIT here: text
//! with no control character while neither Ctrl nor Meta is held. Every
//! other key (Backspace, Enter, arrows, shortcuts) reaches the application
//! unflagged and is the application's to act on. While an input method is
//! composing it owns the keyboard: a key pressed then produces no record
//! until the composition ends.
//!
//! NO KEY STAYS DOWN. A window stops hearing the keyboard when it loses the
//! focus, so every key held is released there ([`TextInput::release_all`]).
//! A release is sent for the keys whose press was, whatever happened in
//! between, and for no others.

use fluxor_abi::contracts::input::{key, pointer, text};
use fluxor_host_lane::input_queue::RecordQueue;
pub use fluxor_host_lane::key_table::{key_code_for_char, key_codes};

/// Wheel deltas for a window's line scroll of `(x, y)` lines, in 1/120
/// detent. A window reports the way the content moves (positive: right and
/// down); the record says where the view scrolls (positive: toward the
/// right and the end), so both axes change sign.
pub fn wheel_from_lines(x: f32, y: f32) -> (i32, i32) {
    let unit = f32::from(pointer::WHEEL_UNITS_PER_DETENT);
    ((-x * unit).round() as i32, (-y * unit).round() as i32)
}

/// Wheel deltas for a window's smooth scroll of `(x, y)` window pixels, in
/// eighths of a surface pixel. Signs as `wheel_from_lines`.
pub fn wheel_from_pixels(x: f64, y: f64, scale: u32) -> (i32, i32) {
    let unit = f64::from(pointer::WHEEL_UNITS_PER_PIXEL) / f64::from(scale.max(1));
    ((-x * unit).round() as i32, (-y * unit).round() as i32)
}

/// The surface pixel under a window position: window pixels divided by the
/// integer magnification, kept within the record's range.
pub fn surface_point(x: f64, y: f64, scale: u32) -> (i16, i16) {
    let scale = f64::from(scale.max(1));
    let cut = |v: f64| {
        (v / scale)
            .floor()
            .clamp(f64::from(i16::MIN), f64::from(i16::MAX)) as i16
    };
    (cut(x), cut(y))
}

/// A pointer record other than a wheel record. Pressure is the default
/// while a button is held and zero otherwise: a mouse reports none.
pub fn pointer_record(
    kind: u8,
    pointer_id: u8,
    buttons: u8,
    modifiers: u8,
    x: i16,
    y: i16,
) -> [u8; pointer::EVENT_SIZE] {
    let event = pointer::Event {
        pointer_id,
        kind,
        buttons,
        modifiers,
        wheel_unit: 0,
        pressure: if buttons != 0 {
            pointer::PRESSURE_DEFAULT
        } else {
            0
        },
        x,
        y,
        dx: 0,
        dy: 0,
    };
    // Only wheel fields are refused, and none is set.
    pointer::encode(&event).unwrap_or([0; pointer::EVENT_SIZE])
}

/// The text a key press commits: what the window reports for the key, when
/// it has no control character and neither Ctrl nor Meta is held. A window
/// reports Backspace, Enter and Escape as control characters; those are
/// keys.
pub fn key_text(reported: Option<&str>, modifiers: u8) -> Option<&str> {
    let reported = reported?;
    if reported.is_empty()
        || modifiers & (key::MOD_CTRL | key::MOD_META) != 0
        || reported.chars().any(char::is_control)
    {
        return None;
    }
    Some(reported)
}

/// One key transition as the window reports it.
#[derive(Clone, Copy, Debug)]
pub struct KeyInput<'a> {
    pub pressed: bool,
    pub repeat: bool,
    pub modifiers: u8,
    pub key_code: u16,
    /// The key's HID usage; 0 for a key that has none.
    pub scan_code: u16,
    /// The text the window says the key produced.
    pub text: Option<&'a str>,
}

/// A key whose press was sent and whose release was not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Held {
    scan_code: u16,
    key_code: u16,
}

/// The window's keyboard state: the keys held, and whether an input method is
/// composing.
#[derive(Default)]
pub struct TextInput {
    composing: bool,
    held: Vec<Held>,
}

impl TextInput {
    pub fn is_composing(&self) -> bool {
        self.composing
    }

    /// Where the key of `input` stands among those held: keys are told apart
    /// by position, and by key code when they have none.
    fn held_at(&self, input: &KeyInput<'_>) -> Option<usize> {
        self.held.iter().position(|h| {
            if input.scan_code != 0 {
                h.scan_code == input.scan_code
            } else {
                h.scan_code == 0 && h.key_code == input.key_code
            }
        })
    }

    /// The records of one key transition: its text as COMMITs on `texts`
    /// (when `text_wired`), and the key record on `keys`, flagged `KEY_TEXT`
    /// when a COMMIT was sent for it.
    ///
    /// A press while a composition is in progress sends nothing. A press that
    /// is no repeat is sent as one even for a key held here: its release was
    /// missed. A repeat of a key not held here is its press: the press itself
    /// went elsewhere. A key with neither a position nor a code has no key
    /// record, only its text.
    pub fn key(
        &mut self,
        input: &KeyInput<'_>,
        text_wired: bool,
        keys: &mut RecordQueue,
        texts: &mut RecordQueue,
    ) {
        let held = self.held_at(input);
        if !input.pressed {
            if let Some(i) = held {
                let key = self.held.swap_remove(i);
                keys.push(&released(key, input.modifiers));
            }
            return;
        }
        if self.composing {
            return;
        }
        let committed =
            text_wired && key_text(input.text, input.modifiers).is_some_and(|t| commit(t, texts));
        if input.scan_code == 0 && input.key_code == 0 {
            return;
        }
        keys.push(&key::encode(&key::KeyEvent {
            kind: key::KIND_DOWN,
            modifiers: input.modifiers,
            repeat: input.repeat && held.is_some(),
            text: committed,
            key_code: input.key_code,
            scan_code: input.scan_code,
        }));
        if held.is_none() {
            self.held.push(Held {
                scan_code: input.scan_code,
                key_code: input.key_code,
            });
        }
    }

    /// The window hears the keyboard no more: every key held is released.
    pub fn release_all(&mut self, keys: &mut RecordQueue) {
        for key in self.held.drain(..) {
            keys.push(&released(key, 0));
        }
    }

    /// The input method's preedit changed. `cursor` is its highlighted
    /// range as byte offsets into `preedit`. An empty preedit ends the
    /// composition.
    pub fn preedit(
        &mut self,
        preedit: &str,
        cursor: Option<(usize, usize)>,
        texts: &mut RecordQueue,
    ) {
        if preedit.is_empty() {
            self.end(texts);
            return;
        }
        let shown = text::prefix_within(preedit, text::TEXT_MAX);
        let count = text::scalars(shown);
        let scalar_at = |byte: usize| match preedit.get(..byte) {
            Some(head) => text::scalars(head).min(count),
            None => count,
        };
        let (hl_start, hl_end) = match cursor {
            Some((a, b)) => {
                let (a, b) = (scalar_at(a.min(b)), scalar_at(a.max(b)));
                (a as u16, b as u16)
            }
            // No highlight reported: the caret stands after the preedit.
            None => (count as u16, count as u16),
        };
        let mut record = [0u8; text::MAX_RECORD];
        if let Some(n) = text::write_compose(
            &mut record,
            text::NO_TARGET,
            !self.composing,
            false,
            hl_start,
            hl_end,
            shown,
        ) {
            texts.push(&record[..n]);
            self.composing = true;
        }
    }

    /// The input method committed `committed`: the composition in progress
    /// ends, then the text arrives as COMMITs.
    pub fn commit(&mut self, committed: &str, texts: &mut RecordQueue) {
        self.end(texts);
        commit(committed, texts);
    }

    /// The composition is over (the input method closed, or focus left).
    pub fn end(&mut self, texts: &mut RecordQueue) {
        if !self.composing {
            return;
        }
        self.composing = false;
        let mut record = [0u8; text::HEADER + 4];
        if let Some(n) = text::write_compose(&mut record, text::NO_TARGET, false, true, 0, 0, "") {
            texts.push(&record[..n]);
        }
    }
}

/// The release of `key`, with the code its press had.
fn released(key: Held, modifiers: u8) -> [u8; key::EVENT_SIZE] {
    key::encode(&key::KeyEvent {
        kind: key::KIND_UP,
        modifiers,
        repeat: false,
        text: false,
        key_code: key.key_code,
        scan_code: key.scan_code,
    })
}

/// Queue `committed` as COMMIT records, split at scalar boundaries with
/// `CONTINUES` on all but the last. Whether any was queued.
fn commit(mut committed: &str, texts: &mut RecordQueue) -> bool {
    let mut any = false;
    let mut record = [0u8; text::MAX_RECORD];
    while !committed.is_empty() {
        let head = text::prefix_within(committed, text::TEXT_MAX);
        if head.is_empty() {
            break;
        }
        let rest = &committed[head.len()..];
        let Some(n) = text::write_commit(&mut record, text::NO_TARGET, !rest.is_empty(), head)
        else {
            break;
        };
        texts.push(&record[..n]);
        any = true;
        committed = rest;
    }
    any
}
