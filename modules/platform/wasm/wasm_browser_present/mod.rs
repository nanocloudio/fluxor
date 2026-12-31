//! wasm_browser_present: the GPU-resident display sink on a WebGPU canvas.
//!
//! Reads `video_scanout` frame records on `frames` and answers each with one
//! outcome record on `outcomes`. A frame is presented by the page binding
//! (`wasm_browser_present` in `host_shims.js`): it resolves the frame's
//! lease, which the exporting GPU provider lodged with the page's one device,
//! and copies the leased texture into the canvas on that device. Nothing is
//! read back, so a presented frame reports `TRANSFER_DEVICE_COPY` and the
//! bytes the copy moved, and completion means queued.
//!
//! A frame with a time is presented in the browser's refresh for it, which
//! only the page is told of: the binding keeps the frame until then, and says
//! afterwards what became of it. The sink has no clock of its own, so a
//! frame's time is in the kernel's microseconds.
//!
//! A frame may bring the set of layers under it (`video_placement`): where the
//! page's other display surfaces show through its picture. The set is checked
//! here and goes to the page with the frame, which moves those surfaces as it
//! shows it. A spoilt set places nothing, and is counted.
//!
//! The configuration is the canvas extent from `width` and `height` and a
//! generation that advances whenever the binding reports its endpoint lost or
//! replaced; the rules for it are every sink's (`fluxor_sdk::video::scanout`).
//! With `extent: frame` the two are the largest extent, and the canvas takes
//! each frame's own.
//! A frame for another generation or extent is answered stale, carrying the
//! current ones, which is how its producer learns what to target.
//!
//! A record that does not decode names no lease to answer, so it is counted,
//! told of, and passed over with as many bytes behind it as it says its set
//! has, whether or not a set can have so many: the next record is read from
//! its own first byte. Every frame that decodes gets exactly one outcome.
//! While an outcome is still being written, or as many frames wait as the sink
//! keeps, no further frame is read.

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;

use abi::contracts::video_placement::{self, Placement};
use abi::contracts::video_scanout::{
    frame, placement_set, whole_len, Frame, Outcome, COMPLETION_QUEUED, DISPOSITION_PRESENTED,
    DISPOSITION_REFUSED, FRAME_LEN, FRAME_MAGIC, FRAME_MAX, OUTCOME_LEN, TRANSFER_DEVICE_COPY,
};
use abi::wire::le;
use abi::SyscallTable;
use fluxor_abi as abi;
use fluxor_rt::*;
use fluxor_sdk::video::scanout::Sink;

extern "C" {
    /// Which of the page's display surfaces this sink presents on, by its
    /// `presentation.surfaces` id; a length of 0 names none and takes the
    /// lowest. Answers 0, or `NOT_FOUND` when the page has no such surface.
    fn host_display_surface(ptr: *const u8, len: usize) -> i32;
    /// Present one checked frame on a `width` × `height` canvas: its record,
    /// and its set behind it. Answers a `DISPOSITION_*`: presented, dropped or refused; or
    /// [`HELD`] for a frame that waits for its refresh.
    fn host_present_frame(frame: *const u8, frame_len: usize, width: u32, height: u32) -> i32;
    /// Write at `lease` the lease of the next frame that has stopped waiting.
    /// Answers its `DISPOSITION_*`, or 0 when there is none. The host wakes
    /// this module when there is one.
    fn host_present_settled(lease: *mut u8) -> i32;
    /// How many times the endpoint's configuration has ended.
    fn host_present_epoch() -> u32;
}

/// `host_present_frame`'s answer for a frame the page keeps for its refresh.
const HELD: i32 = 0;
/// How many frames may wait at once.
const WAITING_MAX: usize = 4;

/// The longest `presentation.surfaces` id.
const SURFACE_MAX: usize = 32;

/// Log level of a warning (`LOG_WRITE`).
const WARN: u8 = 2;

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    in_chan: i32,
    out_chan: i32,
    width: u16,
    height: u16,
    /// Each frame's extent is the canvas's: `extent`.
    follows: u8,
    /// The page's name for the surface it presents on.
    surface: [u8; SURFACE_MAX],
    surface_len: u8,
    /// The configuration frames must target: the canvas extent, the one
    /// mode this sink has, and its generation.
    sink: Sink,
    /// A frame arriving, its record and its set, and its bytes so far.
    frame: [u8; FRAME_MAX],
    frame_got: u16,
    /// Bytes to pass over before the next record.
    passing: u32,
    /// The outcome being written, and how much of it has gone.
    outcome: [u8; OUTCOME_LEN],
    outcome_sent: u8,
    outcome_pending: bool,
    /// Records that did not decode.
    malformed: u32,
    /// Sets that were spoilt.
    spoilt: u32,
    /// The frames the page keeps, and the mode each goes by.
    waiting: [Option<(Frame, u32)>; WAITING_MAX],
}

mod params_def {
    use super::{p_u16, p_u8};
    use super::{State, SURFACE_MAX};

    fluxor_rt::define_params! {
        State;

        1, width, u16, 0
            => |s, d, len| { s.width = p_u16(d, len, 0, 0); };

        2, height, u16, 0
            => |s, d, len| { s.height = p_u16(d, len, 0, 0); };

        3, surface, str, 0, max SURFACE_MAX
            => |s, d, len| {
                let n = len.min(SURFACE_MAX);
                for i in 0..n { s.surface[i] = *d.add(i); }
                s.surface_len = n as u8;
            };

        4, extent, u8, 0, enum { fixed = 0, frame = 1 }
            => |s, d, len| { s.follows = p_u8(d, len, 0, 0); };
    }
}

fluxor_rt::module_facts! { state: State }

fn warn(sys: &SyscallTable, line: &[u8]) {
    // SAFETY: `line.len()` readable bytes.
    unsafe { dev_log(sys, WARN, line.as_ptr(), line.len()) };
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes, `syscalls` the kernel's syscall table, and `params`
/// the config TLV blob of `params_len` bytes (may be null when it is empty).
#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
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
    if state.is_null() || syscalls.is_null() {
        return abi::answer::INVALID;
    }
    if state_size < core::mem::size_of::<State>() {
        return abi::answer::NO_MEMORY;
    }
    // SAFETY: the caller's contract: `state` is `state_size` writable bytes
    // and `params` is `params_len` readable bytes when it is not null.
    unsafe {
        core::ptr::write(
            state as *mut State,
            State {
                syscalls: syscalls as *const SyscallTable,
                in_chan,
                out_chan,
                width: 0,
                height: 0,
                follows: 0,
                surface: [0; SURFACE_MAX],
                surface_len: 0,
                sink: Sink::new(0, 0, TRANSFER_DEVICE_COPY, host_present_epoch()),
                frame: [0; FRAME_MAX],
                frame_got: 0,
                passing: 0,
                outcome: [0; OUTCOME_LEN],
                outcome_sent: 0,
                outcome_pending: false,
                malformed: 0,
                spoilt: 0,
                waiting: [None; WAITING_MAX],
            },
        );
        let s = &mut *(state as *mut State);
        let is_tlv =
            !params.is_null() && params_len >= 4 && *params == 0xFE && *params.add(1) == 0x01;
        if is_tlv {
            params_def::parse_tlv(s, params, params_len);
        } else {
            params_def::set_defaults(s);
        }
        if s.width == 0 || s.height == 0 {
            warn(&*s.syscalls, b"[present] `width` and `height` are required");
            return abi::registry::answer::INVALID;
        }
        if host_display_surface(s.surface.as_ptr(), s.surface_len as usize) < 0 {
            warn(&*s.syscalls, b"[present] the page shows no such `surface`");
            return abi::registry::answer::NOT_FOUND;
        }
        let sink = if s.follows != 0 {
            Sink::following
        } else {
            Sink::new
        };
        s.sink = sink(
            s.width as u32,
            s.height as u32,
            TRANSFER_DEVICE_COPY,
            host_present_epoch(),
        );
    }
    0
}

#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
#[cfg_attr(not(feature = "host-test"), link_section = ".text.module_step")]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    // SAFETY: the state `module_new` built, the step's alone for its duration.
    let st = unsafe { &mut *(state as *mut State) };
    if st.in_chan < 0 || st.out_chan < 0 {
        return StepReturn::Done;
    }
    // SAFETY: the syscall table the kernel handed `module_new`.
    let sys = unsafe { &*st.syscalls };
    while !st.outcome_pending || flush(sys, st) {
        if let Some(outcome) = settled(st) {
            answer(st, &outcome);
            continue;
        }
        if st.waiting.iter().all(Option::is_some) {
            break;
        }
        let due = match st.passing {
            0 => usize::from(st.frame_got)..frame_due(st),
            n => 0..FRAME_MAX.min(n as usize),
        };
        let room = st.frame.get_mut(due).unwrap_or(&mut []);
        // SAFETY: `room.len()` writable bytes.
        let n = unsafe { (sys.channel_read)(st.in_chan, room.as_mut_ptr(), room.len()) };
        if n <= 0 {
            break;
        }
        if st.passing > 0 {
            st.passing = st.passing.saturating_sub(n as u32);
            continue;
        }
        st.frame_got = st.frame_got.saturating_add(n as u16);
        if usize::from(st.frame_got) < frame_due(st) {
            continue;
        }
        st.frame_got = 0;
        let Some(frame) = Frame::decode(&st.frame) else {
            st.passing = left_behind(&st.frame);
            st.malformed = st.malformed.saturating_add(1);
            let text = b"[present] a record is no frame; passed over so far: ";
            warn_counted(sys, text, st.malformed);
            continue;
        };
        if let Some(outcome) = present(sys, st, frame) {
            answer(st, &outcome);
        }
    }
    StepReturn::Continue
}

/// The bytes of the frame arriving: its record's until that is here, and then
/// its set's as well, which the record measures.
fn frame_due(st: &State) -> usize {
    if usize::from(st.frame_got) < FRAME_LEN {
        return FRAME_LEN;
    }
    whole_len(&st.frame).unwrap_or(FRAME_LEN)
}

/// The bytes still to come behind `record`, which is no frame: what it says
/// its set has, when no set can have that many. One that a set can have is here
/// already, and a record without the magic says nothing of what follows it.
fn left_behind(record: &[u8]) -> u32 {
    if le::u32_at(record, frame::MAGIC) != Some(FRAME_MAGIC) || whole_len(record).is_some() {
        return 0;
    }
    le::u32_at(record, frame::PLACEMENT).unwrap_or(0)
}

/// Start writing `outcome`.
fn answer(st: &mut State, outcome: &Outcome) {
    st.outcome = outcome.encode();
    st.outcome_sent = 0;
    st.outcome_pending = true;
}

/// What became of one decoded frame, or `None` while it waits for its refresh.
fn present(sys: &SyscallTable, st: &mut State, mut frame: Frame) -> Option<Outcome> {
    // SAFETY: a host import with no arguments.
    st.sink.observe_endpoint(unsafe { host_present_epoch() });
    let mode = match st.sink.admit(&frame) {
        Ok(mode) => mode,
        Err(answer) => return Some(answer),
    };
    if frame.placement != 0 && placement_set(set_of(st, &frame)).is_none() {
        place_nothing(st, &mut frame);
        st.spoilt = st.spoilt.saturating_add(1);
        let text = b"[present] layers refused; sets refused so far: ";
        warn_counted(sys, text, st.spoilt);
    }
    let (width, height) = st.sink.extent(&frame);
    let whole = FRAME_LEN + frame.placement as usize;
    let bytes = st.frame.get(..whole).unwrap_or(&[]);
    // SAFETY: a host import reading the bytes it is given.
    let made = unsafe { host_present_frame(bytes.as_ptr(), bytes.len(), width, height) };
    if made == HELD {
        let free = st.waiting.iter_mut().find(|slot| slot.is_none())?;
        *free = Some((frame, mode));
        return None;
    }
    Some(outcome_of(&st.sink, &frame, mode, made))
}

/// The set behind the record of `frame`, the frame in hand.
fn set_of<'a>(st: &'a State, frame: &Frame) -> &'a [u8] {
    let whole = FRAME_LEN + frame.placement as usize;
    st.frame.get(FRAME_LEN..whole).unwrap_or(&[])
}

/// Give `frame`, the frame in hand, the set that places nothing.
fn place_nothing(st: &mut State, frame: &mut Frame) {
    frame.placement = video_placement::RECORD_SIZE as u32;
    let none = video_placement::encode(&Placement {
        // The frame has been admitted, so it is within the canvas.
        surface_w: frame.width as u16,
        surface_h: frame.height as u16,
        last: true,
        layer: None,
    });
    let bytes = frame.encode().into_iter().chain(none);
    for (to, from) in st.frame.iter_mut().zip(bytes) {
        *to = from;
    }
}

/// Log `text` and `count` behind it, at the first and whenever the count has
/// doubled.
fn warn_counted(sys: &SyscallTable, text: &[u8], count: u32) {
    /// Room for a text.
    const TEXT_MAX: usize = 64;
    /// Digits of the largest count.
    const DIGITS: usize = 10;
    if !count.is_power_of_two() {
        return;
    }
    let mut line = [0u8; TEXT_MAX + DIGITS];
    let len = text.len().min(TEXT_MAX);
    for (to, from) in line.iter_mut().zip(text.iter().take(len)) {
        *to = *from;
    }
    // SAFETY: `len` is at most `TEXT_MAX`, so `DIGITS` writable bytes follow.
    let digits = unsafe { fmt_u32_raw(line.as_mut_ptr().add(len), count) };
    warn(sys, line.get(..len + digits).unwrap_or(text));
}

/// What became of the next frame that has stopped waiting.
fn settled(st: &mut State) -> Option<Outcome> {
    loop {
        let mut lease = [0u8; 8];
        // SAFETY: a host import writing the 8 bytes it is given.
        let made = unsafe { host_present_settled(lease.as_mut_ptr()) };
        if made == 0 {
            return None;
        }
        // SAFETY: a host import with no arguments.
        st.sink.observe_endpoint(unsafe { host_present_epoch() });
        let lease = u64::from_le_bytes(lease);
        let held = |slot: &&mut Option<(Frame, u32)>| slot.is_some_and(|(f, _)| f.lease == lease);
        // One that is not here was an earlier instance's.
        if let Some((frame, mode)) = st.waiting.iter_mut().find(held).and_then(Option::take) {
            return Some(outcome_of(&st.sink, &frame, mode, made));
        }
    }
}

/// The outcome of `frame` for the `DISPOSITION_*` the page gave it.
fn outcome_of(sink: &Sink, frame: &Frame, mode: u32, made: i32) -> Outcome {
    match u16::try_from(made) {
        Ok(DISPOSITION_PRESENTED) => {
            let bytes = u64::from(frame.stride).saturating_mul(u64::from(frame.height));
            sink.presented(frame, mode, COMPLETION_QUEUED, bytes)
        }
        Ok(DISPOSITION_REFUSED) => sink.answer(frame, DISPOSITION_REFUSED),
        _ => sink.dropped(frame),
    }
}

/// Write what is left of the pending outcome. Answers whether it has all
/// gone.
fn flush(sys: &SyscallTable, st: &mut State) -> bool {
    let from = st.outcome_sent as usize;
    let rest = st.outcome.get(from..).unwrap_or(&[]);
    // SAFETY: `rest.len()` readable bytes.
    let n = unsafe { (sys.channel_write)(st.out_chan, rest.as_ptr(), rest.len()) };
    if n > 0 {
        st.outcome_sent = st.outcome_sent.saturating_add(n as u8);
    }
    if st.outcome_sent as usize >= OUTCOME_LEN {
        st.outcome_pending = false;
        st.outcome_sent = 0;
        return true;
    }
    false
}

fluxor_rt::wasm_entry!();
