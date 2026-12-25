//! One Linux `input_event`, the record every module here reads its devices
//! in: from an evdev node, or from a FIFO that carries the same layout.

/// Linux `struct input_event` on a 64-bit host: a 16-byte time, then type
/// (`u16`), code (`u16`) and value (`i32`).
pub const EVENT_SIZE: usize = 24;
const OFF_TYPE: usize = 16;
const OFF_CODE: usize = 18;
const OFF_VALUE: usize = 20;

pub const EV_SYN: u16 = 0x00;
pub const EV_KEY: u16 = 0x01;
pub const EV_REL: u16 = 0x02;
pub const EV_ABS: u16 = 0x03;
/// Force feedback: written to a device, never read from one.
pub const EV_FF: u16 = 0x15;

/// A report is whole.
pub const SYN_REPORT: u16 = 0x00;
/// The kernel dropped events this reader was too slow for.
pub const SYN_DROPPED: u16 = 0x03;

/// One event, without its time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Event {
    pub kind: u16,
    pub code: u16,
    pub value: i32,
}

impl Event {
    /// The event in `bytes`; `None` when they are not a whole one.
    pub fn read(bytes: &[u8]) -> Option<Event> {
        let bytes: &[u8; EVENT_SIZE] = bytes.try_into().ok()?;
        Some(Event {
            kind: u16::from_ne_bytes([bytes[OFF_TYPE], bytes[OFF_TYPE + 1]]),
            code: u16::from_ne_bytes([bytes[OFF_CODE], bytes[OFF_CODE + 1]]),
            value: i32::from_ne_bytes([
                bytes[OFF_VALUE],
                bytes[OFF_VALUE + 1],
                bytes[OFF_VALUE + 2],
                bytes[OFF_VALUE + 3],
            ]),
        })
    }

    /// The event as it is written to a device, its time zero.
    pub fn write(&self) -> [u8; EVENT_SIZE] {
        let mut out = [0u8; EVENT_SIZE];
        out[OFF_TYPE..OFF_CODE].copy_from_slice(&self.kind.to_ne_bytes());
        out[OFF_CODE..OFF_VALUE].copy_from_slice(&self.code.to_ne_bytes());
        out[OFF_VALUE..].copy_from_slice(&self.value.to_ne_bytes());
        out
    }

    /// Whether this is the end of a report.
    pub fn ends_report(&self) -> bool {
        self.kind == EV_SYN && self.code == SYN_REPORT
    }

    /// Whether the kernel dropped events before this one: what the reader
    /// knows of the device is no longer true, and is asked for again.
    pub fn is_drop(&self) -> bool {
        self.kind == EV_SYN && self.code == SYN_DROPPED
    }
}
