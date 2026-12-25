//! The keys of a Linux keyboard as the key contract
//! (`fluxor_abi::contracts::input::key`) carries them: a key's `scan_code`,
//! its usage on the USB HID keyboard page, and its `key_code` on a US layout.
//! Shared by the providers that produce key records: one reads the input
//! devices, the other a window, and both are told keys by the kernel's own
//! codes (`KEY_*`, `linux/input-event-codes.h`).

use fluxor_abi::contracts::input::key;

/// Key codes of keys that are named, not typed: the values the key
/// contract's `key_code` carries for them.
pub mod key_codes {
    pub const BACKSPACE: u16 = 8;
    pub const TAB: u16 = 9;
    pub const ENTER: u16 = 13;
    pub const SHIFT: u16 = 16;
    pub const CONTROL: u16 = 17;
    pub const ALT: u16 = 18;
    pub const PAUSE: u16 = 19;
    pub const CAPS_LOCK: u16 = 20;
    pub const ESCAPE: u16 = 27;
    pub const SPACE: u16 = 32;
    pub const PAGE_UP: u16 = 33;
    pub const PAGE_DOWN: u16 = 34;
    pub const END: u16 = 35;
    pub const HOME: u16 = 36;
    pub const ARROW_LEFT: u16 = 37;
    pub const ARROW_UP: u16 = 38;
    pub const ARROW_RIGHT: u16 = 39;
    pub const ARROW_DOWN: u16 = 40;
    pub const PRINT_SCREEN: u16 = 44;
    pub const INSERT: u16 = 45;
    pub const DELETE: u16 = 46;
    pub const META: u16 = 91;
    pub const CONTEXT_MENU: u16 = 93;
    /// F1; F2 to F24 follow it.
    pub const F1: u16 = 112;
    pub const NUM_LOCK: u16 = 144;
    pub const SCROLL_LOCK: u16 = 145;
}

/// The key code of the key that types `c` on a US layout, or 0 for a
/// character no key code is allocated for.
pub fn key_code_for_char(c: char) -> u16 {
    let code = match c {
        'a'..='z' => c.to_ascii_uppercase() as u32,
        'A'..='Z' | '0'..='9' | ' ' => c as u32,
        ')' => '0' as u32,
        '!' => '1' as u32,
        '@' => '2' as u32,
        '#' => '3' as u32,
        '$' => '4' as u32,
        '%' => '5' as u32,
        '^' => '6' as u32,
        '&' => '7' as u32,
        '*' => '8' as u32,
        '(' => '9' as u32,
        ';' | ':' => 186,
        '=' | '+' => 187,
        ',' | '<' => 188,
        '-' | '_' => 189,
        '.' | '>' => 190,
        '/' | '?' => 191,
        '`' | '~' => 192,
        '[' | '{' => 219,
        '\\' | '|' => 220,
        ']' | '}' => 221,
        '\'' | '"' => 222,
        _ => 0,
    };
    code as u16
}

/// One key: the kernel's code for it, its HID usage and its US key code.
#[derive(Clone, Copy)]
struct Key {
    kernel: u16,
    usage: u8,
    key_code: u16,
}

const fn k(kernel: u16, usage: u8, key_code: u16) -> Key {
    Key {
        kernel,
        usage,
        key_code,
    }
}

/// Every key that has a place on the HID keyboard page, in the page's order:
/// the kernel's own translation of a USB keyboard, read backwards. A key code
/// is 0 for a key a US keyboard does not have. The comments are the kernel's
/// names, less their `KEY_`.
const KEYS: [Key; 148] = [
    // Letters.
    k(30, 0x04, 65), // A
    k(48, 0x05, 66), // B
    k(46, 0x06, 67), // C
    k(32, 0x07, 68), // D
    k(18, 0x08, 69), // E
    k(33, 0x09, 70), // F
    k(34, 0x0a, 71), // G
    k(35, 0x0b, 72), // H
    k(23, 0x0c, 73), // I
    k(36, 0x0d, 74), // J
    k(37, 0x0e, 75), // K
    k(38, 0x0f, 76), // L
    k(50, 0x10, 77), // M
    k(49, 0x11, 78), // N
    k(24, 0x12, 79), // O
    k(25, 0x13, 80), // P
    k(16, 0x14, 81), // Q
    k(19, 0x15, 82), // R
    k(31, 0x16, 83), // S
    k(20, 0x17, 84), // T
    k(22, 0x18, 85), // U
    k(47, 0x19, 86), // V
    k(17, 0x1a, 87), // W
    k(45, 0x1b, 88), // X
    k(21, 0x1c, 89), // Y
    k(44, 0x1d, 90), // Z
    // Digits.
    k(2, 0x1e, 49),  // 1
    k(3, 0x1f, 50),  // 2
    k(4, 0x20, 51),  // 3
    k(5, 0x21, 52),  // 4
    k(6, 0x22, 53),  // 5
    k(7, 0x23, 54),  // 6
    k(8, 0x24, 55),  // 7
    k(9, 0x25, 56),  // 8
    k(10, 0x26, 57), // 9
    k(11, 0x27, 48), // 0
    // The rest of the typing keys.
    k(28, 0x28, 13),  // ENTER
    k(1, 0x29, 27),   // ESC
    k(14, 0x2a, 8),   // BACKSPACE
    k(15, 0x2b, 9),   // TAB
    k(57, 0x2c, 32),  // SPACE
    k(12, 0x2d, 189), // MINUS
    k(13, 0x2e, 187), // EQUAL
    k(26, 0x2f, 219), // LEFTBRACE
    k(27, 0x30, 221), // RIGHTBRACE
    k(43, 0x31, 220), // BACKSLASH
    k(39, 0x33, 186), // SEMICOLON
    k(40, 0x34, 222), // APOSTROPHE
    k(41, 0x35, 192), // GRAVE
    k(51, 0x36, 188), // COMMA
    k(52, 0x37, 190), // DOT
    k(53, 0x38, 191), // SLASH
    k(58, 0x39, 20),  // CAPSLOCK
    // Function keys, and the keys right of them.
    k(59, 0x3a, 112), // F1
    k(60, 0x3b, 113), // F2
    k(61, 0x3c, 114), // F3
    k(62, 0x3d, 115), // F4
    k(63, 0x3e, 116), // F5
    k(64, 0x3f, 117), // F6
    k(65, 0x40, 118), // F7
    k(66, 0x41, 119), // F8
    k(67, 0x42, 120), // F9
    k(68, 0x43, 121), // F10
    k(87, 0x44, 122), // F11
    k(88, 0x45, 123), // F12
    k(99, 0x46, 44),  // SYSRQ
    k(70, 0x47, 145), // SCROLLLOCK
    k(119, 0x48, 19), // PAUSE
    // Editing and arrow keys.
    k(110, 0x49, 45), // INSERT
    k(102, 0x4a, 36), // HOME
    k(104, 0x4b, 33), // PAGEUP
    k(111, 0x4c, 46), // DELETE
    k(107, 0x4d, 35), // END
    k(109, 0x4e, 34), // PAGEDOWN
    k(106, 0x4f, 39), // RIGHT
    k(105, 0x50, 37), // LEFT
    k(108, 0x51, 40), // DOWN
    k(103, 0x52, 38), // UP
    // The keypad.
    k(69, 0x53, 144), // NUMLOCK
    k(98, 0x54, 111), // KPSLASH
    k(55, 0x55, 106), // KPASTERISK
    k(74, 0x56, 109), // KPMINUS
    k(78, 0x57, 107), // KPPLUS
    k(96, 0x58, 13),  // KPENTER
    k(79, 0x59, 97),  // KP1
    k(80, 0x5a, 98),  // KP2
    k(81, 0x5b, 99),  // KP3
    k(75, 0x5c, 100), // KP4
    k(76, 0x5d, 101), // KP5
    k(77, 0x5e, 102), // KP6
    k(71, 0x5f, 103), // KP7
    k(72, 0x60, 104), // KP8
    k(73, 0x61, 105), // KP9
    k(82, 0x62, 96),  // KP0
    k(83, 0x63, 110), // KPDOT
    // The key between left Shift and Z, the menu and power keys, more keypad.
    k(86, 0x64, 226),  // 102ND
    k(127, 0x65, 93),  // COMPOSE
    k(116, 0x66, 0),   // POWER
    k(117, 0x67, 187), // KPEQUAL
    // F13 to F24.
    k(183, 0x68, 124), // F13
    k(184, 0x69, 125), // F14
    k(185, 0x6a, 126), // F15
    k(186, 0x6b, 127), // F16
    k(187, 0x6c, 128), // F17
    k(188, 0x6d, 129), // F18
    k(189, 0x6e, 130), // F19
    k(190, 0x6f, 131), // F20
    k(191, 0x70, 132), // F21
    k(192, 0x71, 133), // F22
    k(193, 0x72, 134), // F23
    k(194, 0x73, 135), // F24
    // Keys of older keyboards, and the volume keys.
    k(134, 0x74, 0),   // OPEN
    k(138, 0x75, 47),  // HELP
    k(130, 0x76, 0),   // PROPS
    k(132, 0x77, 0),   // FRONT
    k(128, 0x78, 0),   // STOP
    k(129, 0x79, 0),   // AGAIN
    k(131, 0x7a, 0),   // UNDO
    k(137, 0x7b, 0),   // CUT
    k(133, 0x7c, 0),   // COPY
    k(135, 0x7d, 0),   // PASTE
    k(136, 0x7e, 0),   // FIND
    k(113, 0x7f, 173), // MUTE
    k(115, 0x80, 175), // VOLUMEUP
    k(114, 0x81, 174), // VOLUMEDOWN
    // The keypad comma, and the keys of Japanese and Korean keyboards.
    k(121, 0x85, 108), // KPCOMMA
    k(89, 0x87, 0),    // RO
    k(93, 0x88, 0),    // KATAKANAHIRAGANA
    k(124, 0x89, 0),   // YEN
    k(92, 0x8a, 0),    // HENKAN
    k(94, 0x8b, 0),    // MUHENKAN
    k(95, 0x8c, 0),    // KPJPCOMMA
    k(122, 0x90, 0),   // HANGEUL
    k(123, 0x91, 0),   // HANJA
    k(90, 0x92, 0),    // KATAKANA
    k(91, 0x93, 0),    // HIRAGANA
    k(85, 0x94, 0),    // ZENKAKUHANKAKU
    // Rarer keypad keys.
    k(179, 0xb6, 0), // KPLEFTPAREN
    k(180, 0xb7, 0), // KPRIGHTPAREN
    k(118, 0xd7, 0), // KPPLUSMINUS
    // Modifiers, left and then right.
    k(29, 0xe0, 17),  // LEFTCTRL
    k(42, 0xe1, 16),  // LEFTSHIFT
    k(56, 0xe2, 18),  // LEFTALT
    k(125, 0xe3, 91), // LEFTMETA
    k(97, 0xe4, 17),  // RIGHTCTRL
    k(54, 0xe5, 16),  // RIGHTSHIFT
    k(100, 0xe6, 18), // RIGHTALT
    k(126, 0xe7, 91), // RIGHTMETA
];

/// The HID usage of the key the kernel calls `kernel`: the key contract's
/// `scan_code`, 0 for a key the keyboard page has no place for.
pub fn scan_code(kernel: u16) -> u16 {
    KEYS.iter()
        .find(|key| key.kernel == kernel)
        .map_or(0, |key| u16::from(key.usage))
}

/// The key code, on a US layout, of the key the kernel calls `kernel`; 0 for
/// one with none. A keypad key has the keypad's own code, whatever Num Lock
/// says.
pub fn key_code(kernel: u16) -> u16 {
    KEYS.iter()
        .find(|key| key.kernel == kernel)
        .map_or(0, |key| key.key_code)
}

/// The HID usage of the first key with `key_code`: the left of two
/// modifiers, and a main key before the keypad's. 0 when no key has it.
pub fn scan_code_of(key_code: u16) -> u16 {
    if key_code == 0 {
        return 0;
    }
    KEYS.iter()
        .find(|key| key.key_code == key_code)
        .map_or(0, |key| u16::from(key.usage))
}

/// The `key::MOD_*` bit the key at `scan_code` holds; 0 for a key that is no
/// modifier.
pub fn modifier(scan_code: u16) -> u8 {
    match scan_code {
        0xe0 | 0xe4 => key::MOD_CTRL,
        0xe1 | 0xe5 => key::MOD_SHIFT,
        0xe2 | 0xe6 => key::MOD_ALT,
        0xe3 | 0xe7 => key::MOD_META,
        _ => 0,
    }
}
