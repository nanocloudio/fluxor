// Contract: transfer — how far a body has come (`TransferProgress`).
//
// Layer: contracts (public, stable).
//
// A module that brings a body in from elsewhere (a download, a copy) says
// how much of it has arrived and how much there is, beside the bytes
// themselves, so what draws the progress need not be what takes the bytes.
//
// Record (fixed 24 bytes, little-endian):
//
//   [0]       msg_type  MSG_PROGRESS
//   [1]       state     STATE_*
//   [2]       flags     FLAG_TOTAL
//   [3..8]    0
//   [8..16]   moved     u64  bytes handed on so far
//   [16..24]  total     u64  bytes in the whole body; 0 without FLAG_TOTAL
//
// A body's first record goes out once its source has answered, before any
// byte is handed on, and its last, `STATE_DONE` or `STATE_FAILED`, after
// the last byte; a body that arrived whole ends with `moved` for its total.
// The records between are for drawing: a producer sends them
// as far apart as it likes, and may drop one its reader has no room for, but
// never the last. `moved` only grows.
//
// A source may give no size, or a wrong one: a server that compresses a
// body in flight may state the compressed length. A producer leaves
// `FLAG_TOTAL` out when it knows the size is not the body's, and drops it
// once `moved` passes the total.

/// Bytes a record takes.
pub const RECORD_SIZE: usize = 24;

pub const OFF_MSG: usize = 0;
pub const OFF_STATE: usize = 1;
pub const OFF_FLAGS: usize = 2;
pub const OFF_RESERVED: usize = 3;
pub const OFF_MOVED: usize = 8;
pub const OFF_TOTAL: usize = 16;

pub const MSG_PROGRESS: u8 = 0x01;

/// The body is arriving.
pub const STATE_MOVING: u8 = 0;
/// The whole body was handed on.
pub const STATE_DONE: u8 = 1;
/// The body will not be complete.
pub const STATE_FAILED: u8 = 2;

/// `total` is the body's size.
pub const FLAG_TOTAL: u8 = 0x01;

/// How far a body has come.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Progress {
    /// `STATE_*`.
    pub state: u8,
    pub moved: u64,
    /// The size of the body, when its source gave one.
    pub total: Option<u64>,
}

const fn u64_at(b: &[u8; RECORD_SIZE], at: usize) -> u64 {
    u64::from_le_bytes([
        b[at],
        b[at + 1],
        b[at + 2],
        b[at + 3],
        b[at + 4],
        b[at + 5],
        b[at + 6],
        b[at + 7],
    ])
}

/// Read a record. `None` for one that is not a `MSG_PROGRESS` this contract
/// describes.
pub const fn decode(b: &[u8; RECORD_SIZE]) -> Option<Progress> {
    let mut i = OFF_RESERVED;
    while i < OFF_MOVED {
        if b[i] != 0 {
            return None;
        }
        i += 1;
    }
    if b[OFF_MSG] != MSG_PROGRESS || b[OFF_STATE] > STATE_FAILED || b[OFF_FLAGS] & !FLAG_TOTAL != 0
    {
        return None;
    }
    let (moved, total) = (u64_at(b, OFF_MOVED), u64_at(b, OFF_TOTAL));
    let known = b[OFF_FLAGS] & FLAG_TOTAL != 0;
    if (known && moved > total) || (!known && total != 0) {
        return None;
    }
    Some(Progress {
        state: b[OFF_STATE],
        moved,
        total: if known { Some(total) } else { None },
    })
}

/// The record for `progress`. A total the body has passed is left out.
pub const fn encode(progress: &Progress) -> [u8; RECORD_SIZE] {
    let (flags, total) = match progress.total {
        Some(total) if progress.moved <= total => (FLAG_TOTAL, total),
        _ => (0, 0),
    };
    let m = progress.moved.to_le_bytes();
    let t = total.to_le_bytes();
    [
        MSG_PROGRESS,
        progress.state,
        flags,
        0,
        0,
        0,
        0,
        0,
        m[0],
        m[1],
        m[2],
        m[3],
        m[4],
        m[5],
        m[6],
        m[7],
        t[0],
        t[1],
        t[2],
        t[3],
        t[4],
        t[5],
        t[6],
        t[7],
    ]
}

const _: () = assert!(OFF_FLAGS + 1 == OFF_RESERVED && OFF_RESERVED + 5 == OFF_MOVED);
const _: () = assert!(OFF_MOVED + 8 == OFF_TOTAL && OFF_TOTAL + 8 == RECORD_SIZE);
