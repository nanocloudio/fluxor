//! input_binder — device input in, an application's named controls out
//! (`abi::contracts::input::{binding, control}`).
//!
//! What is bound to what is the application's map, the image
//! `binding_compiler` makes of its text, in the `map` param. The binder
//! knows devices and carries names; what a control does is up to whoever
//! reads it.
//!
//! This file is the channels, the memory and the journal. What a record
//! does is `engine.rs`: it takes one record at a time, and everything that
//! follows from it is written before the next is read, so records come out
//! in the order of what caused them. A write that is refused stays owed and
//! goes out when the channel drains; meanwhile the engine folds what
//! changes, and loses no press and no release.
//!
//! JOURNAL. With `journal` wired, each record is written there before it is
//! acted on, and none is read while the last one waits. REPLAY. The first
//! record on `replay` puts the binder at rest, and until that channel closes
//! it acts on the recording alone, at the pace of its stamps.
//!
//! What a map says is in `docs/guides/input-maps.md`.

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;
use core::mem::{align_of, size_of};
use core::ptr;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

use abi::contracts::input::binding::*;
use abi::contracts::input::{control, gamepad, key, pointer, switches};
use abi::contracts::mesh::remote_session as session;

#[path = "device.rs"]
pub mod device;
#[path = "engine.rs"]
pub mod engine;
#[path = "shape.rs"]
pub mod shape;

use engine::{Engine, Sizes, Store};

/// Records taken in one step, so a full input holds nobody else up.
const BURST: usize = 64;
/// Bytes a remote record has ahead of its own under `peer_tag`.
const TAG: usize = session::PEER_LEN;
/// The longest record read: a tagged remote one.
const RECORD_MAX: usize = TAG + control::EVENT_SIZE;
/// Milliseconds a recording may be waited on at a time.
const PACE_MAX_MS: u32 = 1000;

/// A command is all of a record's payload with its type.
const COMMAND_HDR: usize = 4;

// Ports, by index.
const INPUTS: usize = 14;
const OUTPUTS: usize = 7;

/// The inputs in the order they are taken: what says how to read a record
/// before the records. The end of a claim and of a peer's session is the
/// other way round: what came in under them is taken first.
const ORDER: [u8; INPUTS - 1] = [
    PORT_LOAD,
    PORT_KEYS_CLAIMED,
    PORT_COMMANDS,
    PORT_KEYS,
    PORT_PADS,
    PORT_VIRTUAL_PADS,
    PORT_POINTER,
    PORT_SWITCHES,
    PORT_SCREEN,
    PORT_REMOTE,
    PORT_SESSIONS,
    PORT_AGENT,
    PORT_FEEDBACK,
];

const PORT_KEYS: u8 = 0;
const PORT_PADS: u8 = 1;
const PORT_VIRTUAL_PADS: u8 = 2;
const PORT_SCREEN: u8 = 3;
const PORT_KEYS_CLAIMED: u8 = 4;
const PORT_COMMANDS: u8 = 5;
const PORT_POINTER: u8 = 6;
const PORT_SWITCHES: u8 = 7;
const PORT_FEEDBACK: u8 = 8;
const PORT_LOAD: u8 = 9;
const PORT_REMOTE: u8 = 10;
const PORT_SESSIONS: u8 = 11;
const PORT_AGENT: u8 = 12;
const PORT_REPLAY: u8 = 13;

/// The first three are `OUT_CONTROLS`, `OUT_SHELL` and `OUT_UI`.
const PORT_FACTS: usize = 3;
const PORT_RUMBLE: usize = 4;
const PORT_OVERRIDES: usize = 5;
const PORT_JOURNAL: usize = 6;

/// The input a port is, 0 for one the engine never sees.
fn input_of(port: u8) -> u8 {
    match port {
        PORT_KEYS => INPUT_KEYS,
        PORT_PADS => INPUT_PADS,
        PORT_VIRTUAL_PADS => INPUT_VIRTUAL_PADS,
        PORT_SCREEN => INPUT_SCREEN,
        PORT_KEYS_CLAIMED => INPUT_KEYS_CLAIMED,
        PORT_COMMANDS => INPUT_COMMANDS,
        PORT_POINTER => INPUT_POINTER,
        PORT_SWITCHES => INPUT_SWITCHES,
        PORT_LOAD => INPUT_LOAD,
        PORT_REMOTE => INPUT_REMOTE,
        PORT_SESSIONS => INPUT_REMOTE_SESSIONS,
        PORT_AGENT => INPUT_AGENT,
        _ => 0,
    }
}

/// Bytes of one record of a port, for the ones whose records are all alike.
fn record_of(port: u8) -> usize {
    match port {
        PORT_KEYS => key::EVENT_SIZE,
        PORT_PADS | PORT_VIRTUAL_PADS => gamepad::EVENT_SIZE,
        PORT_POINTER => pointer::EVENT_SIZE,
        PORT_SWITCHES => switches::EVENT_SIZE,
        PORT_LOAD => LOAD_RECORD,
        _ => control::EVENT_SIZE,
    }
}

#[repr(C)]
pub struct State {
    syscalls: *const SyscallTable,
    inputs: [i32; INPUTS],
    outputs: [i32; OUTPUTS],
    /// The compiled map on the heap, and how much of it the params gave.
    map: *mut u8,
    map_len: usize,
    map_given: usize,
    state_bytes: u32,
    holders: u16,
    overrides: u16,
    profile_nodes: u16,
    peer_tag: bool,
    /// Inputs seen closed, a bit each, so each is told of once.
    closed: u16,
    /// Troubles already logged.
    said: u8,
    /// A journal record still to be written.
    owed: bool,
    record: [u8; JOURNAL_RECORD],
    replaying: bool,
    /// The recording's next record, once read.
    next: Option<JournalRecord>,
    /// The recording's clock and the host's at its last record.
    stamp: u32,
    then: u32,
    /// The session of an untagged remote, 0 for none.
    session: u32,
    /// The end of a claim, read while `keys` still had records.
    claim: [u8; control::EVENT_SIZE],
    claim_ends: bool,
    /// A session frame read while `remote` still had records.
    frame: [u8; session::PEER_FRAME_LEN],
    frame_len: u8,
    engine: Option<Engine<'static>>,
}

/// Heap past `state_bytes`: the headers of the map's block and the tables'.
const HEAP_BASE: u32 = 128;

fluxor_rt::module_facts! { state: State, arena: HEAP_BASE }

mod params_def {
    use super::*;

    fluxor_rt::define_params! {
        State;

        1, map, blob, 0
            => |s, d, len| { take_map(s, d, len); };
        2, state_bytes, u32, STATE_BYTES
            => |s, d, len| { s.state_bytes = p_u32(d, len, 0, STATE_BYTES); };
        3, holders, u16, HOLDERS
            => |s, d, len| { s.holders = p_u16(d, len, 0, HOLDERS); };
        4, overrides, u16, OVERRIDES
            => |s, d, len| { s.overrides = p_u16(d, len, 0, OVERRIDES); };
        5, profile_nodes, u16, 0
            => |s, d, len| { s.profile_nodes = p_u16(d, len, 0, 0); };
        6, peer_tag, u8, 0, enum { off=0, on=1 }
            => |s, d, len| { s.peer_tag = p_u8(d, len, 0, 0) != 0; };
    }
}

/// The `state_bytes` default, as `manifest.toml`'s `heap_per_param` has it.
const STATE_BYTES: u32 = if cfg!(target_arch = "arm") {
    8 * 1024
} else {
    64 * 1024
};
const HOLDERS: u16 = 32;
const OVERRIDES: u16 = if cfg!(target_arch = "arm") { 8 } else { 32 };

// What `Engine::trouble` stands for, a bit each.
fluxor_rt::name_table!(
    TROUBLES = [
        b"input_binder: a record that is not its port's, ignored",
        b"input_binder: more held at once than `holders` has rows for",
        b"input_binder: a set, profile, control or seat the map does not have",
        b"input_binder: more bindings of players' own than `overrides` has rows for",
        b"input_binder: a loaded profile that is not one, or larger than `profile_nodes`",
        b"input_binder: more remote devices than it tells apart",
    ]
);

/// Rows of the heap block at `at`, and where the next begin.
///
/// # Safety
/// `at` points into a zeroed block with room for `n` rows of `T` past its
/// alignment, which nothing else uses; zero is a value of `T`.
unsafe fn carve<T>(at: &mut *mut u8, n: usize) -> &'static mut [T] {
    let from = at.add(at.align_offset(align_of::<T>()));
    *at = from.add(n * size_of::<T>());
    core::slice::from_raw_parts_mut(from as *mut T, n)
}

/// Rows a [`Store`] is carved into, each up to its alignment.
const CARVED: usize = 10;

/// Take one piece of the `map` param. The first has the map's length ahead
/// of its bytes.
///
/// # Safety
/// `d` is valid for reads of `len` bytes.
unsafe fn take_map(s: &mut State, d: *const u8, len: usize) {
    let mut piece = core::slice::from_raw_parts(d, len);
    if s.map.is_null() {
        let Some((total, rest)) = piece.split_first_chunk::<2>() else {
            return;
        };
        s.map_len = usize::from(u16::from_le_bytes(*total));
        s.map = ((*s.syscalls).heap_alloc)(s.map_len as u32);
        piece = rest;
    }
    if !s.map.is_null() && piece.len() <= s.map_len - s.map_given {
        ptr::copy_nonoverlapping(piece.as_ptr(), s.map.add(s.map_given), piece.len());
        s.map_given += piece.len();
    }
}

/// Set the engine up over the map.
fn set_up(s: &mut State, sys: &SyscallTable) -> Result<(), &'static [u8]> {
    if s.map_len == 0 {
        return Err(b"input_binder: no `map`");
    }
    if s.map.is_null() {
        return Err(b"input_binder: no room on the heap");
    }
    if s.map_given != s.map_len {
        return Err(b"input_binder: `map` is not whole");
    }
    // SAFETY: the block `take_map` filled, held to the module's end and not
    // written again.
    let bytes: &'static [u8] = unsafe { core::slice::from_raw_parts(s.map, s.map_len) };
    let Ok(map) = Map::parse(bytes) else {
        return Err(b"input_binder: `map` is not a compiled binding map");
    };
    let sizes = Sizes::of(
        &map,
        usize::from(s.holders),
        usize::from(s.overrides),
        usize::from(s.profile_nodes),
    );
    let bytes = sizes.bytes() + CARVED * align_of::<u64>();
    if s.map_len + bytes > s.state_bytes as usize {
        return Err(b"input_binder: `state_bytes` is less than its map takes");
    }
    // SAFETY: a plain heap allocation, checked for null and zeroed; `carve`
    // takes the rows `sizes` counts out of it, each once.
    let store = unsafe {
        let block = (sys.heap_alloc)(bytes as u32);
        if block.is_null() {
            return Err(b"input_binder: no room on the heap");
        }
        ptr::write_bytes(block, 0, bytes);
        let mut at = block;
        Store {
            first: carve(&mut at, sizes.first),
            active: carve(&mut at, sizes.active),
            memory: carve(&mut at, sizes.memory),
            cells: carve(&mut at, sizes.cells),
            holders: carve(&mut at, sizes.holders),
            said: carve(&mut at, sizes.cells),
            chosen: carve(&mut at, sizes.chosen),
            loaded: carve(&mut at, sizes.loaded),
            loaded_nodes: carve(&mut at, sizes.loaded_nodes),
            loaded_curves: carve(&mut at, sizes.loaded_curves),
        }
    };
    s.engine = Some(Engine::new(map, store));
    Ok(())
}

// ── Outputs ──────────────────────────────────────────────────────────

/// Write one whole record; true once it is taken, or nobody is there to
/// take it.
fn give(sys: &SyscallTable, chan: i32, record: &[u8]) -> bool {
    // SAFETY: writes from `record`, its whole length.
    chan < 0
        || unsafe { (sys.channel_write)(chan, record.as_ptr(), record.len()) }
            == record.len() as i32
}

/// Write everything the engine has to say, as far as each channel takes it.
fn flush(s: &mut State, sys: &SyscallTable) {
    let Some(e) = s.engine.as_mut() else { return };
    let chan = |port: usize| s.outputs.get(port).copied().unwrap_or(-1);
    for out in 0..OUT_COUNT {
        while let Some((at, event)) = e.next(out) {
            if !give(sys, chan(usize::from(out)), &control::encode(&event)) {
                break;
            }
            e.sent(at, &event);
        }
    }
    if chan(PORT_RUMBLE) >= 0 {
        while let Some(event) = e.next_rumble() {
            if !give(sys, chan(PORT_RUMBLE), &gamepad::encode(&event)) {
                break;
            }
            e.rumble_sent(&event);
        }
    }
    if chan(PORT_FACTS) >= 0 {
        while let Some(fact) = e.next_fact() {
            if !give(sys, chan(PORT_FACTS), &fact.encode()) {
                break;
            }
            e.fact_sent(&fact);
        }
    }
    if chan(PORT_OVERRIDES) >= 0 {
        while let Some(load) = e.next_override() {
            if !give(sys, chan(PORT_OVERRIDES), &load.encode()) {
                break;
            }
            e.override_sent();
        }
    }
    let new = e.trouble & !s.said;
    s.said |= new;
    for bit in 0..8 {
        if new & 1 << bit != 0 {
            let text = TROUBLES.get(bit);
            // SAFETY: logs the bytes of `text`.
            unsafe { dev_log(sys, 2, text.as_ptr(), text.len()) };
        }
    }
}

// ── The journal ──────────────────────────────────────────────────────

fn now_ms(sys: &SyscallTable) -> u32 {
    // SAFETY: reads the host's clock.
    unsafe { dev_millis(sys) as u32 }
}

/// Write the journal record in hand; true when none is left.
fn journal_free(s: &mut State, sys: &SyscallTable) -> bool {
    if s.owed {
        let chan = s.outputs.get(PORT_JOURNAL).copied().unwrap_or(-1);
        s.owed = !give(sys, chan, &s.record);
    }
    !s.owed
}

fn note(s: &mut State, sys: &SyscallTable, kind: u8, input: u8, payload: &[u8]) {
    if s.replaying || s.outputs.get(PORT_JOURNAL).copied().unwrap_or(-1) < 0 {
        return;
    }
    if let Some(r) = JournalRecord::new(kind, input, now_ms(sys), payload) {
        s.record = r.encode();
        s.owed = true;
        journal_free(s, sys);
    }
}

/// Act on one record of `input` in the form a journal has it.
fn act(e: &mut Engine<'_>, input: u8, payload: &[u8]) {
    let peer = |p: &[u8]| {
        p.first_chunk::<2>()
            .map_or(u16::MAX, |b| u16::from_le_bytes(*b))
    };
    match input {
        INPUT_REMOTE => e.input(input, payload.get(4..).unwrap_or(&[]), peer(payload)),
        INPUT_REMOTE_SESSIONS => e.peer_gone(peer(payload)),
        INPUT_COMMANDS => {
            let ty = payload.first_chunk::<COMMAND_HDR>();
            let command = ty.and_then(|ty| {
                Command::decode(
                    u32::from_le_bytes(*ty),
                    payload.get(COMMAND_HDR..).unwrap_or(&[]),
                )
            });
            if let Some(command) = command {
                e.command(&command);
            }
        }
        _ => e.input(input, payload, 0),
    }
}

/// Note a live record, act on it, and write what follows from it.
fn take(s: &mut State, sys: &SyscallTable, input: u8, payload: &[u8]) {
    let recorded = s
        .engine
        .as_ref()
        .is_some_and(|e| e.may_record(input, payload));
    if recorded {
        note(s, sys, JOURNAL_INPUT, input, payload);
    }
    if let Some(e) = s.engine.as_mut() {
        act(e, input, payload);
    }
    flush(s, sys);
}

// ── Inputs ───────────────────────────────────────────────────────────

/// Read one record of `port` into `buf`: its length, 0 for none.
fn read(s: &State, sys: &SyscallTable, port: u8, buf: &mut [u8]) -> usize {
    let chan = s.inputs.get(usize::from(port)).copied().unwrap_or(-1);
    if chan < 0 {
        return 0;
    }
    // SAFETY: reads at most `buf.len()` bytes into `buf`.
    let n = unsafe { (sys.channel_read)(chan, buf.as_mut_ptr(), buf.len()) };
    if n < 0 {
        0
    } else {
        n as usize
    }
}

/// Take the next record of `port`; false when it has none.
fn take_one(s: &mut State, sys: &SyscallTable, port: u8) -> bool {
    match port {
        PORT_KEYS_CLAIMED => take_claim(s, sys),
        PORT_COMMANDS => take_command(s, sys),
        PORT_REMOTE => take_remote(s, sys),
        PORT_SESSIONS => take_session(s, sys),
        _ => {
            let mut buf = [0u8; RECORD_MAX];
            let Some(record) = buf.get_mut(..record_of(port)) else {
                return false;
            };
            if read(s, sys, port, record) != record.len() {
                return false;
            }
            if port == PORT_FEEDBACK {
                // Levels are the application's answer and not an input of
                // its, so they are in no recording and work during one.
                if let (Some(e), Some(event)) = (
                    s.engine.as_mut(),
                    record.first_chunk().and_then(control::decode),
                ) {
                    e.feedback(&event);
                }
                flush(s, sys);
            } else if !s.replaying {
                take(s, sys, input_of(port), record);
            }
            true
        }
    }
}

/// Take the keys that wait: true once there are none, and the last of them
/// is in the journal.
fn drain_keys(s: &mut State, sys: &SyscallTable) -> bool {
    while take_one(s, sys, PORT_KEYS) {
        if !journal_free(s, sys) {
            return false;
        }
    }
    true
}

/// The keyboard is claimed, or given back. The key that ends the typing and
/// the end of the claim come in one pass, on two channels: the keys were
/// typed first, so the claim still holds for them.
fn take_claim(s: &mut State, sys: &SyscallTable) -> bool {
    if !s.claim_ends {
        let mut record = [0u8; control::EVENT_SIZE];
        if read(s, sys, PORT_KEYS_CLAIMED, &mut record) != record.len() {
            return false;
        }
        if s.replaying {
            return true;
        }
        let holds =
            control::decode(&record).is_some_and(|e| e.msg == control::MSG_STATE && e.x != 0);
        if holds {
            take(s, sys, INPUT_KEYS_CLAIMED, &record);
            return true;
        }
        (s.claim, s.claim_ends) = (record, true);
    }
    if drain_keys(s, sys) {
        s.claim_ends = false;
        let record = s.claim;
        take(s, sys, INPUT_KEYS_CLAIMED, &record);
    }
    true
}

fn take_command(s: &mut State, sys: &SyscallTable) -> bool {
    let chan = s
        .inputs
        .get(usize::from(PORT_COMMANDS))
        .copied()
        .unwrap_or(-1);
    let mut buf = [0u8; COMMAND_HDR + COMMAND_MAX];
    let (ty, payload) = buf.split_at_mut(COMMAND_HDR);
    // SAFETY: reads at most a command's payload into `payload`.
    let (name, len) = unsafe { msg_read(sys, chan, payload.as_mut_ptr(), payload.len()) };
    if name == 0 {
        return false;
    }
    ty.copy_from_slice(&name.to_le_bytes());
    let len = usize::from(len);
    // The application's other commands are not the binder's.
    let known = payload
        .get(..len)
        .is_some_and(|p| Command::decode(name, p).is_some());
    if known && !s.replaying {
        if let Some(record) = buf.get(..COMMAND_HDR + len) {
            take(s, sys, INPUT_COMMANDS, record);
        }
    }
    true
}

/// A remote device's record, as a journal has it: its row, then the record.
fn take_remote(s: &mut State, sys: &SyscallTable) -> bool {
    let mut buf = [0u8; RECORD_MAX];
    let tag = if s.peer_tag { TAG } else { 0 };
    let Some(record) = buf.get_mut(..tag + control::EVENT_SIZE) else {
        return false;
    };
    if read(s, sys, PORT_REMOTE, record) != record.len() {
        return false;
    }
    if s.replaying {
        return true;
    }
    let (key, event) = record.split_at(tag);
    let mut peer = [0u8; TAG];
    for (to, from) in peer.iter_mut().zip(key) {
        *to = *from;
    }
    let row = s.engine.as_mut().and_then(|e| e.peer(&peer));
    if let Some(row) = row {
        let mut payload = [0u8; 4 + control::EVENT_SIZE];
        let (head, body) = payload.split_at_mut(4);
        let row = row.to_le_bytes();
        (head[0], head[1]) = (row[0], row[1]);
        body.copy_from_slice(event);
        take(s, sys, INPUT_REMOTE, &payload);
    }
    true
}

/// The end of a remote device's session. Its records are on another
/// channel, and what waits there came first.
fn take_session(s: &mut State, sys: &SyscallTable) -> bool {
    if s.frame_len == 0 {
        let chan = s
            .inputs
            .get(usize::from(PORT_SESSIONS))
            .copied()
            .unwrap_or(-1);
        if chan < 0 {
            return false;
        }
        let mut frame = [0u8; session::PEER_FRAME_LEN];
        let (head, body) = frame.split_at_mut(session::FRAME_HDR);
        if read(s, sys, PORT_SESSIONS, head) != head.len() {
            return false;
        }
        let len = usize::from(head[1]);
        let Some(body) = body.get_mut(..len) else {
            return true;
        };
        if read(s, sys, PORT_SESSIONS, body) != len {
            return true;
        }
        s.frame = frame;
        s.frame_len = (session::FRAME_HDR + len) as u8;
    }
    while take_remote(s, sys) {
        if !journal_free(s, sys) {
            // The frame waits until the record before it is written.
            return true;
        }
    }
    let frame = s.frame;
    let frame = frame.get(..usize::from(s.frame_len)).unwrap_or(&[]);
    s.frame_len = 0;
    let gone = if s.peer_tag {
        session::decode_peer(frame)
            .filter(|p| !p.up)
            .map(|p| p.fingerprint)
    } else {
        session::decode(frame).and_then(|(up, ordinal)| {
            // A session that opened in the place of another ended it.
            let last = core::mem::replace(&mut s.session, if up { ordinal } else { 0 });
            (last != 0 && last != s.session).then_some([0; TAG])
        })
    };
    let row = gone.and_then(|key| s.engine.as_ref()?.known_peer(&key));
    if let Some(row) = row.filter(|_| !s.replaying) {
        take(s, sys, INPUT_REMOTE_SESSIONS, &row.to_le_bytes());
    }
    true
}

/// An input whose producer closed it, or went, lets go of what came in on
/// it, once.
fn close(s: &mut State, sys: &SyscallTable, port: u8) {
    let chan = s.inputs.get(usize::from(port)).copied().unwrap_or(-1);
    if chan < 0 {
        return;
    }
    // SAFETY: reads the channel's state.
    let ready = unsafe { (sys.channel_poll)(chan, POLL_IN | POLL_HUP) };
    let ready = if ready > 0 { ready as u32 } else { 0 };
    let bit = 1u16 << port;
    if ready & POLL_HUP == 0 {
        s.closed &= !bit;
        return;
    }
    if ready & POLL_IN != 0 || s.closed & bit != 0 {
        return;
    }
    if port == PORT_KEYS_CLAIMED && !drain_keys(s, sys) {
        return;
    }
    s.closed |= bit;
    if port == PORT_FEEDBACK {
        if let Some(e) = s.engine.as_mut() {
            e.feedback_closed();
        }
        flush(s, sys);
        return;
    }
    if s.replaying {
        return;
    }
    let input = input_of(port);
    note(s, sys, JOURNAL_CLOSED, input, &[]);
    if let Some(e) = s.engine.as_mut() {
        e.closed(input);
    }
    flush(s, sys);
}

// ── Replaying ────────────────────────────────────────────────────────

/// Act on what the recording has due. True while it has more than one step
/// takes.
fn replay(s: &mut State, sys: &SyscallTable) -> bool {
    for _ in 0..BURST {
        if s.next.is_none() {
            let mut record = [0u8; JOURNAL_RECORD];
            if read(s, sys, PORT_REPLAY, &mut record) != record.len() {
                break;
            }
            let Some(r) = JournalRecord::decode(&record) else {
                if let Some(e) = s.engine.as_mut() {
                    e.trouble |= engine::TROUBLE_RECORD;
                }
                continue;
            };
            if !s.replaying {
                s.replaying = true;
                (s.stamp, s.then) = (r.time, now_ms(sys));
                if let Some(e) = s.engine.as_mut() {
                    e.restart();
                }
            }
            s.next = Some(r);
        }
        let Some(r) = s.next else { break };
        let after = r.time.wrapping_sub(s.stamp);
        let passed = now_ms(sys).wrapping_sub(s.then);
        if after > passed {
            // SAFETY: arms this module's wake.
            unsafe { dev_wake_in(sys, (after - passed).min(PACE_MAX_MS) * 1000) };
            return false;
        }
        s.next = None;
        if let Some(e) = s.engine.as_mut() {
            if r.kind == JOURNAL_CLOSED {
                e.closed(r.input);
            } else {
                act(e, r.input, r.bytes());
            }
        }
        flush(s, sys);
    }
    if s.next.is_some() {
        return true;
    }
    let chan = s
        .inputs
        .get(usize::from(PORT_REPLAY))
        .copied()
        .unwrap_or(-1);
    // SAFETY: reads the channel's state.
    let ready = unsafe { (sys.channel_poll)(chan, POLL_IN | POLL_HUP) };
    let ready = if ready > 0 { ready as u32 } else { 0 };
    if ready & POLL_IN != 0 {
        return true;
    }
    if s.replaying && ready & POLL_HUP != 0 {
        // What the recording left held is let go, and the devices are the
        // players' again.
        s.replaying = false;
        if let Some(e) = s.engine.as_mut() {
            for port in ORDER {
                e.closed(input_of(port));
            }
        }
        flush(s, sys);
    }
    false
}

/// One step: the recording, or the inputs in their order. True when there
/// is more to take.
fn step(s: &mut State, sys: &SyscallTable) -> bool {
    flush(s, sys);
    let mut more = false;
    if s.inputs
        .get(usize::from(PORT_REPLAY))
        .is_some_and(|c| *c >= 0)
    {
        more = replay(s, sys);
    }
    let mut left = BURST;
    for port in ORDER {
        loop {
            // A record is taken once the one before is in the journal.
            if !journal_free(s, sys) {
                return more;
            }
            if left == 0 {
                return true;
            }
            if !take_one(s, sys, port) {
                break;
            }
            left -= 1;
        }
        close(s, sys, port);
    }
    more
}

/// `module_new`: read the params and set the engine up over the map.
///
/// # Safety
/// The kernel loader's contract: `state` is this module's zeroed block of
/// `state_size` bytes, `params` its `params_len` bytes.
#[cfg_attr(not(feature = "host-test"), no_mangle)]
#[cfg_attr(not(feature = "host-test"), link_section = ".text.module_new")]
pub unsafe extern "C" fn module_new(
    in_chan: i32,
    out_chan: i32,
    _ctrl_chan: i32,
    params: *const u8,
    params_len: usize,
    state: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    if syscalls.is_null() || state.is_null() || state_size < size_of::<State>() {
        return abi::answer::INVALID;
    }
    ptr::write_bytes(state, 0, size_of::<State>());
    let s = &mut *(state as *mut State);
    s.syscalls = syscalls as *const SyscallTable;
    ptr::write(&mut s.engine, None);
    ptr::write(&mut s.next, None);
    let sys = &*s.syscalls;
    if !params.is_null() && params_len >= 4 && *params == 0xFE && *params.add(1) == 0x01 {
        params_def::parse_tlv(s, params, params_len);
    } else {
        params_def::set_defaults(s);
    }
    for (i, chan) in s.inputs.iter_mut().enumerate() {
        *chan = if i == 0 {
            in_chan
        } else {
            dev_channel_port(sys, 0, i as u8)
        };
    }
    for (i, chan) in s.outputs.iter_mut().enumerate() {
        *chan = if i == 0 {
            out_chan
        } else {
            dev_channel_port(sys, 1, i as u8)
        };
    }
    match set_up(s, sys) {
        Ok(()) => 0,
        Err(why) => {
            dev_log(sys, 1, why.as_ptr(), why.len());
            abi::answer::INVALID
        }
    }
}

/// `module_step`.
///
/// # Safety
/// The kernel's contract: `state` is the block `module_new` set up.
#[cfg_attr(not(feature = "host-test"), no_mangle)]
#[cfg_attr(not(feature = "host-test"), link_section = ".text.module_step")]
pub unsafe extern "C" fn module_step(state: *mut c_void) -> StepReturn {
    if state.is_null() {
        return StepReturn::error(abi::answer::FAILED);
    }
    let s = &mut *(state as *mut State);
    let sys = &*s.syscalls;
    if step(s, sys) {
        dev_wake_self(sys);
    }
    StepReturn::Continue
}

const _: () = assert!(JOURNAL_PAYLOAD >= COMMAND_HDR + COMMAND_MAX);

fluxor_rt::wasm_entry!();
