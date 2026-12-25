//! The device paths a map can write, as `input::binding` codes.

use fluxor_abi::contracts::input::binding::*;
use fluxor_abi::contracts::input::{gamepad, pointer, switches};

fluxor_rt::name_table!(
    pub PAD_BUTTON_NAMES = [
        b"south",
        b"east",
        b"west",
        b"north",
        b"l1",
        b"r1",
        b"l2",
        b"r2",
        b"select",
        b"start",
        b"l3",
        b"r3",
        b"dpad_up",
        b"dpad_down",
        b"dpad_left",
        b"dpad_right",
        b"home",
    ]
);

// Keys by position, as `KeyboardEvent.code` names them, that no rule below
// covers; `KEY_USAGE` has the HID usage of each.
fluxor_rt::name_table!(
    KEY_NAMES = [
        b"Enter",
        b"Escape",
        b"Backspace",
        b"Tab",
        b"Space",
        b"Minus",
        b"Equal",
        b"BracketLeft",
        b"BracketRight",
        b"Backslash",
        b"Semicolon",
        b"Quote",
        b"Backquote",
        b"Comma",
        b"Period",
        b"Slash",
        b"CapsLock",
        b"PrintScreen",
        b"ScrollLock",
        b"Pause",
        b"Insert",
        b"Home",
        b"PageUp",
        b"Delete",
        b"End",
        b"PageDown",
        b"ArrowRight",
        b"ArrowLeft",
        b"ArrowDown",
        b"ArrowUp",
        b"NumLock",
        b"NumpadDivide",
        b"NumpadMultiply",
        b"NumpadSubtract",
        b"NumpadAdd",
        b"NumpadEnter",
        b"NumpadDecimal",
        b"IntlBackslash",
        b"ContextMenu",
        b"Power",
        b"NumpadEqual",
        b"Open",
        b"Help",
        b"Props",
        b"Select",
        b"Again",
        b"Undo",
        b"Cut",
        b"Copy",
        b"Paste",
        b"Find",
        b"AudioVolumeMute",
        b"AudioVolumeUp",
        b"AudioVolumeDown",
        b"NumpadComma",
        b"IntlRo",
        b"KanaMode",
        b"IntlYen",
        b"Convert",
        b"NonConvert",
        b"Lang1",
        b"Lang2",
        b"Lang3",
        b"Lang4",
        b"Lang5",
        b"ControlLeft",
        b"ShiftLeft",
        b"AltLeft",
        b"MetaLeft",
        b"ControlRight",
        b"ShiftRight",
        b"AltRight",
        b"MetaRight",
    ]
);

static KEY_USAGE: [u8; 73] = [
    0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F, 0x30, 0x31, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38,
    0x39, 0x46, 0x47, 0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F, 0x50, 0x51, 0x52, 0x53, 0x54,
    0x55, 0x56, 0x57, 0x58, 0x63, 0x64, 0x65, 0x66, 0x67, 0x74, 0x75, 0x76, 0x77, 0x79, 0x7A, 0x7B,
    0x7C, 0x7D, 0x7E, 0x7F, 0x80, 0x81, 0x85, 0x87, 0x88, 0x89, 0x8A, 0x8B, 0x90, 0x91, 0x92, 0x93,
    0x94, 0xE0, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7,
];

/// `text` as a number without a sign or a leading zero.
pub fn decimal(text: &[u8]) -> Option<u32> {
    if text.is_empty() || text.len() > 9 || text.len() > 1 && text.first() == Some(&b'0') {
        return None;
    }
    let mut n = 0u32;
    for b in text {
        if !b.is_ascii_digit() {
            return None;
        }
        n = n * 10 + u32::from(b - b'0');
    }
    Some(n)
}

/// The key `KeyboardEvent.code` names `code`, by its HID usage.
pub fn key_usage(code: &[u8]) -> Option<u32> {
    if let [b'K', b'e', b'y', c @ b'A'..=b'Z'] = code {
        return Some(0x04 + u32::from(c - b'A'));
    }
    let digit = |d: u8, one: u32| {
        if d == b'0' {
            one + 9
        } else {
            one + u32::from(d - b'1')
        }
    };
    if let [b'D', b'i', b'g', b'i', b't', d @ b'0'..=b'9'] = code {
        return Some(digit(*d, 0x1E));
    }
    if let [b'N', b'u', b'm', b'p', b'a', b'd', d @ b'0'..=b'9'] = code {
        return Some(digit(*d, 0x59));
    }
    if let Some(n) = code.strip_prefix(b"F").and_then(decimal) {
        return match n {
            1..=12 => Some(0x3A + n - 1),
            13..=24 => Some(0x68 + n - 13),
            _ => None,
        };
    }
    (0..KEY_USAGE.len())
        .find(|i| KEY_NAMES.get(*i) == code)
        .and_then(|i| KEY_USAGE.get(i))
        .map(|u| u32::from(*u))
}

/// One device path, as a map writes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Path<'a> {
    /// A device input: `input::binding`'s device byte and code.
    Input { device: u8, code: u32 },
    /// An element of the screen, by its id.
    Screen(&'a [u8]),
    /// `<type>/none`: nothing of this device type.
    None(u8),
}

/// The part of a pad `name` is, as a code.
fn pad_code(name: &[u8]) -> Option<u32> {
    if let Some(i) = (0..PAD_BUTTONS as usize).find(|i| PAD_BUTTON_NAMES.get(*i) == name) {
        return Some(CODE_BUTTON | i as u32);
    }
    let stick = |side: u32, axis: u32| Some(CODE_STICK | side << 4 | axis);
    match name {
        b"stick_left" => stick(0, STICK_BOTH),
        b"stick_left.x" => stick(0, STICK_X),
        b"stick_left.y" => stick(0, STICK_Y),
        b"stick_right" => stick(1, STICK_BOTH),
        b"stick_right.x" => stick(1, STICK_X),
        b"stick_right.y" => stick(1, STICK_Y),
        b"l2.value" => Some(CODE_TRIGGER),
        b"r2.value" => Some(CODE_TRIGGER | 1),
        b"rumble" => Some(CODE_RUMBLE),
        _ => None,
    }
}

fn label_code(name: &[u8]) -> Option<u32> {
    let label = match name {
        b"a" => LABEL_A,
        b"b" => LABEL_B,
        b"x" => LABEL_X,
        b"y" => LABEL_Y,
        _ => return None,
    };
    Some(CODE_LABEL | label)
}

fn pointer_code(name: &[u8]) -> Option<u32> {
    let bit = |mask: u8| Some(CODE_POINTER_BUTTON | mask.trailing_zeros());
    match name {
        b"motion" => Some(CODE_MOTION),
        b"wheel" => Some(CODE_WHEEL),
        b"primary" => bit(pointer::BTN_PRIMARY),
        b"secondary" => bit(pointer::BTN_SECONDARY),
        b"tertiary" => bit(pointer::BTN_TERTIARY),
        b"back" => bit(pointer::BTN_BACK),
        b"forward" => bit(pointer::BTN_FORWARD),
        _ => None,
    }
}

/// A device's name at the front of a path: the input it comes in on, its
/// slot, and whether the path goes by a pad's printed labels.
pub fn device_name(name: &[u8]) -> Option<(u8, Option<u8>, bool)> {
    let (name, labels) = match name.strip_suffix(b".label") {
        Some(name) => (name, true),
        None => (name, false),
    };
    let input = match name {
        b"key" if !labels => return Some((INPUT_KEYS, None, false)),
        b"pointer" if !labels => return Some((INPUT_POINTER, None, false)),
        b"switch" if !labels => return Some((INPUT_SWITCHES, None, false)),
        b"screen" if !labels => return Some((INPUT_SCREEN, None, false)),
        _ if name.starts_with(b"vpad") => INPUT_VIRTUAL_PADS,
        _ if name.starts_with(b"pad") => INPUT_PADS,
        _ => return None,
    };
    let slot = name.get(if input == INPUT_PADS { 3 } else { 4 }..)?;
    if slot.is_empty() {
        return Some((input, None, labels));
    }
    let slot = decimal(slot).filter(|n| (*n as usize) < gamepad::MAX_GAMEPADS)?;
    Some((input, Some(slot as u8), labels))
}

/// Read a device path; `None` for one no device has.
pub fn path(text: &[u8]) -> Option<Path<'_>> {
    let at = text.iter().position(|b| *b == b'/')?;
    let (input, slot, labels) = device_name(text.get(..at)?)?;
    let rest = text.get(at + 1..)?;
    if rest == b"none" && slot.is_none() && !labels {
        return Some(Path::None(type_bit(input)));
    }
    let code = match input {
        INPUT_KEYS => key_usage(rest)?,
        INPUT_PADS | INPUT_VIRTUAL_PADS if labels => label_code(rest)?,
        INPUT_PADS | INPUT_VIRTUAL_PADS => pad_code(rest)?,
        INPUT_POINTER => pointer_code(rest)?,
        INPUT_SWITCHES => {
            let cut = rest.iter().position(|b| *b == b'/')?;
            let bank = decimal(rest.get(..cut)?)?;
            let pin = decimal(rest.get(cut + 1..)?)?;
            if bank as usize >= switches::MAX_BANKS || pin as usize >= switches::MAX_PINS {
                return None;
            }
            return Some(Path::Input {
                device: device(INPUT_SWITCHES, Some(bank as u8)),
                code: pin,
            });
        }
        _ => {
            return if rest.is_empty() {
                None
            } else {
                Some(Path::Screen(rest))
            };
        }
    };
    Some(Path::Input {
        device: device(input, slot),
        code,
    })
}
