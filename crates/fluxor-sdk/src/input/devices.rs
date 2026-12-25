//! What devices are and what they print: a pad's family from its maker, the
//! label on each of its buttons, and the label on a key of a US keyboard,
//! for a host that does not say what its own keyboard prints.
//!
//! A label is `input::binding`'s: the character printed, or a `LABEL_*` code
//! point for a name or a symbol with none.

use fluxor_abi::contracts::input::binding::*;
use fluxor_abi::contracts::input::gamepad;

const VENDOR_MICROSOFT: u16 = 0x045E;
const VENDOR_SONY: u16 = 0x054C;
const VENDOR_NINTENDO: u16 = 0x057E;

/// The family of a pad by its USB vendor id: whose labels it prints. Another
/// maker's pad, and one whose host gives no id, is generic.
pub const fn family(vendor: u16) -> u8 {
    match vendor {
        VENDOR_MICROSOFT => FAMILY_XBOX,
        VENDOR_SONY => FAMILY_PLAYSTATION,
        VENDOR_NINTENDO => FAMILY_NINTENDO,
        _ => FAMILY_GENERIC,
    }
}

/// The standard-pad button on which a pad of `family` prints `label`
/// (`LABEL_A` to `LABEL_Y`). Nintendo prints A on the right and X at the
/// top; a pad that prints none of the four has them where most do.
pub const fn labelled_button(family: u8, label: u32) -> u8 {
    let nintendo = family == FAMILY_NINTENDO;
    match label {
        LABEL_A if nintendo => gamepad::BTN_B,
        LABEL_B if nintendo => gamepad::BTN_A,
        LABEL_X if nintendo => gamepad::BTN_Y,
        LABEL_Y if nintendo => gamepad::BTN_X,
        LABEL_A => gamepad::BTN_A,
        LABEL_B => gamepad::BTN_B,
        LABEL_X => gamepad::BTN_X,
        _ => gamepad::BTN_Y,
    }
}

/// The label a pad of `family` prints on standard-pad button `button`.
fn button_label(family: u8, button: u8) -> u16 {
    use gamepad::*;
    let by = |xbox: u16, playstation: u16, nintendo: u16, generic: u16| match family {
        FAMILY_XBOX => xbox,
        FAMILY_PLAYSTATION => playstation,
        FAMILY_NINTENDO => nintendo,
        _ => generic,
    };
    match button {
        BTN_A => by(b'A' as u16, 0x00D7, b'B' as u16, LABEL_SOUTH),
        BTN_B => by(b'B' as u16, 0x25CB, b'A' as u16, LABEL_EAST),
        BTN_X => by(b'X' as u16, 0x25A1, b'Y' as u16, LABEL_WEST),
        BTN_Y => by(b'Y' as u16, 0x25B3, b'X' as u16, LABEL_NORTH),
        BTN_L1 => by(LABEL_LB, LABEL_L1, LABEL_L, LABEL_L1),
        BTN_R1 => by(LABEL_RB, LABEL_R1, LABEL_R, LABEL_R1),
        BTN_L2 => by(LABEL_LT, LABEL_L2, LABEL_ZL, LABEL_L2),
        BTN_R2 => by(LABEL_RT, LABEL_R2, LABEL_ZR, LABEL_R2),
        BTN_SELECT => by(LABEL_VIEW, LABEL_SHARE, b'-' as u16, LABEL_SELECT),
        BTN_START => by(LABEL_MENU, LABEL_OPTIONS, b'+' as u16, LABEL_START),
        BTN_L3 => by(LABEL_LS, LABEL_L3, LABEL_LS, LABEL_L3),
        BTN_R3 => by(LABEL_RS, LABEL_R3, LABEL_RS, LABEL_R3),
        BTN_DPAD_UP => LABEL_DPAD_UP,
        BTN_DPAD_DOWN => LABEL_DPAD_DOWN,
        BTN_DPAD_LEFT => LABEL_DPAD_LEFT,
        BTN_DPAD_RIGHT => LABEL_DPAD_RIGHT,
        BTN_CENTRE => LABEL_HOME,
        _ => 0,
    }
}

/// The label a pad of `family` prints on what `code` (`input::binding`'s
/// `CODE_*`) names; 0 for none.
pub fn pad_label(family: u8, code: u32) -> u16 {
    let low = code & 0xFF;
    match code & CODE_CLASS {
        CODE_BUTTON => button_label(family, low as u8),
        CODE_LABEL => button_label(family, labelled_button(family, low)),
        CODE_STICK if low >> 4 == 0 => LABEL_LEFT_STICK,
        CODE_STICK => LABEL_RIGHT_STICK,
        CODE_TRIGGER if low == 0 => button_label(family, gamepad::BTN_L2),
        CODE_TRIGGER => button_label(family, gamepad::BTN_R2),
        _ => 0,
    }
}

/// The label of what `code` names on a pointer; 0 for none.
pub const fn pointer_label(code: u32) -> u16 {
    match code {
        CODE_MOTION => LABEL_MOUSE,
        CODE_WHEEL => LABEL_WHEEL,
        CODE_POINTER_BUTTON => LABEL_MOUSE_PRIMARY,
        _ if code == CODE_POINTER_BUTTON + 1 => LABEL_MOUSE_SECONDARY,
        _ if code == CODE_POINTER_BUTTON + 2 => LABEL_MOUSE_MIDDLE,
        _ => 0,
    }
}

/// The label a US keyboard prints on the key with HID usage `usage`; 0 for
/// one it does not have.
pub fn key_label(usage: u32) -> u16 {
    const DIGITS: [u8; 10] = *b"1234567890";
    // 0x2D to 0x38, and the keypad's 0x54 to 0x57.
    const SYMBOLS: [u8; 12] = *b"-=[]\\#;'`,./";
    const PAD: [u8; 4] = *b"/*-+";
    let nth = |row: &[u8], first: u32| {
        row.get(usage.wrapping_sub(first) as usize)
            .copied()
            .map_or(0, u16::from)
    };
    match usage {
        0x04..=0x1D => b'A' as u16 + (usage - 0x04) as u16,
        0x1E..=0x27 => nth(&DIGITS, 0x1E),
        0x28 | 0x58 => LABEL_ENTER,
        0x29 => LABEL_ESCAPE,
        0x2A => LABEL_BACKSPACE,
        0x2B => LABEL_TAB,
        0x2C => LABEL_SPACE,
        0x2D..=0x38 => nth(&SYMBOLS, 0x2D),
        0x39 => LABEL_CAPS_LOCK,
        0x3A..=0x45 => LABEL_F1 + (usage - 0x3A) as u16,
        0x49 => LABEL_INSERT,
        0x4A => LABEL_KEY_HOME,
        0x4B => LABEL_PAGE_UP,
        0x4C => LABEL_DELETE,
        0x4D => LABEL_END,
        0x4E => LABEL_PAGE_DOWN,
        0x4F => 0x2192,
        0x50 => 0x2190,
        0x51 => 0x2193,
        0x52 => 0x2191,
        0x54..=0x57 => nth(&PAD, 0x54),
        0x59..=0x62 => nth(&DIGITS, 0x59),
        0x63 => b'.' as u16,
        0x64 => b'\\' as u16,
        0x67 => b'=' as u16,
        0x68..=0x73 => LABEL_F1 + 12 + (usage - 0x68) as u16,
        0xE0 | 0xE4 => LABEL_CTRL,
        0xE1 | 0xE5 => LABEL_SHIFT,
        0xE2 | 0xE6 => LABEL_ALT,
        0xE3 | 0xE7 => LABEL_META,
        _ => 0,
    }
}
