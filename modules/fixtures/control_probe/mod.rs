//! control_probe: stands where an application does behind an `input_binder`.
//! It logs its controls and what is bound to them, switches the binder's
//! sets when its `menu` control is pressed, and sends one control's value
//! back as a motor's level.

#![no_std]

use core::ffi::c_void;

use abi::contracts::input::binding::{Command, Fact, FACT_RECORD, SEAT_ALL};
use abi::contracts::input::control::{self, fnv1a32, Event};
use abi::SyscallTable;
use fluxor_abi as abi;
use fluxor_rt::*;
use fluxor_sdk::input::labels::{label_text, LABEL_TEXT_MAX};

const TEXT_MAX: usize = 240;
const NAME_MAX: usize = 48;
/// The labels of one control kept while its facts come in.
const LABELS_MAX: usize = 8;

#[repr(C)]
pub struct State {
    syscalls: *const SyscallTable,
    controls: i32,
    shell: i32,
    facts: i32,
    commands: i32,
    feedback: i32,
    names: [u8; TEXT_MAX],
    names_len: usize,
    menu: u32,
    sets: [u32; 2],
    motor: u32,
    rumble: u32,
    /// Which of the two sets is on.
    second: bool,
    labels: [u16; LABELS_MAX],
    label_count: usize,
    /// A command and a level the binder has yet to take.
    owed: Option<Command>,
    level: Option<Event>,
}

fluxor_rt::module_facts! { state: State }

mod params_def {
    use super::*;

    fluxor_rt::define_params! {
        State;

        1, names, str, 0, max TEXT_MAX
            => |s, d, len| {
                let given = core::slice::from_raw_parts(d, len);
                if let Some(to) = s.names.get_mut(..len) {
                    to.copy_from_slice(given);
                    s.names_len = len;
                }
            };
        2, menu, str, 0, max NAME_MAX
            => |s, d, len| { s.menu = fnv1a32(core::slice::from_raw_parts(d, len)); };
        3, sets, str, 0, max TEXT_MAX
            => |s, d, len| {
                let sets = core::slice::from_raw_parts(d, len).split(|c| *c == b',');
                for (to, name) in s.sets.iter_mut().zip(sets) {
                    *to = fnv1a32(name.trim_ascii());
                }
            };
        4, motor, str, 0, max NAME_MAX
            => |s, d, len| { s.motor = fnv1a32(core::slice::from_raw_parts(d, len)); };
        5, rumble, str, 0, max NAME_MAX
            => |s, d, len| { s.rumble = fnv1a32(core::slice::from_raw_parts(d, len)); };
    }
}

/// A log line, cut where it is full.
struct Line {
    buf: [u8; 160],
    len: usize,
}

impl Line {
    fn new() -> Self {
        Self {
            buf: [0; 160],
            len: 0,
        }
    }

    fn text(&mut self, s: &[u8]) -> &mut Self {
        for &b in s {
            if let Some(to) = self.buf.get_mut(self.len) {
                *to = b;
                self.len += 1;
            }
        }
        self
    }

    fn num(&mut self, v: i32) -> &mut Self {
        if v < 0 {
            self.text(b"-");
        }
        let mut v = v.unsigned_abs();
        let mut digits = [0u8; 10];
        let mut at = digits.len();
        loop {
            at -= 1;
            if let Some(d) = digits.get_mut(at) {
                *d = b'0' + (v % 10) as u8;
            }
            v /= 10;
            if v == 0 {
                break;
            }
        }
        self.text(digits.get(at..).unwrap_or(&[]))
    }

    fn name(&mut self, names: &[u8], hash: u32) -> &mut Self {
        let known = names
            .split(|c| *c == b',')
            .map(<[u8]>::trim_ascii)
            .find(|n| fnv1a32(n) == hash);
        match known {
            Some(name) => self.text(name),
            None => {
                for i in (0..8).rev() {
                    let digit = (hash >> (i * 4) & 0xF) as u8;
                    self.text(&[if digit < 10 {
                        b'0' + digit
                    } else {
                        b'a' + digit - 10
                    }]);
                }
                self
            }
        }
    }

    fn label(&mut self, label: u16) -> &mut Self {
        let mut text = [0u8; LABEL_TEXT_MAX];
        let n = label_text(label, &mut text);
        self.text(text.get(..n).unwrap_or(&[]))
    }

    fn log(&self, sys: &SyscallTable) {
        // SAFETY: `len` readable bytes of `buf`.
        unsafe { dev_log(sys, 3, self.buf.as_ptr(), self.len) };
    }
}

/// Read one fixed record of `chan`.
fn read<const N: usize>(sys: &SyscallTable, chan: i32) -> Option<[u8; N]> {
    let mut b = [0u8; N];
    if chan < 0 {
        return None;
    }
    // SAFETY: `b` is N writable bytes.
    let n = unsafe { (sys.channel_read)(chan, b.as_mut_ptr(), N) };
    (n == N as i32).then_some(b)
}

fn control(s: &mut State, sys: &SyscallTable, e: &Event) {
    let mut line = Line::new();
    line.text(b"[control] ")
        .name(s.names.get(..s.names_len).unwrap_or(&[]), e.control);
    if e.msg == control::MSG_PULSE {
        line.text(b"!");
    } else {
        line.text(if e.msg == control::MSG_DELTA {
            b"+"
        } else {
            b"="
        })
        .num(i32::from(e.x))
        .text(b",")
        .num(i32::from(e.y));
    }
    line.text(b" seat=")
        .num(i32::from(e.seat))
        .text(b" source=")
        .num(i32::from(e.source))
        .log(sys);
    let pressed = e.msg == control::MSG_PULSE || e.msg == control::MSG_STATE && e.x != 0;
    if e.control == s.menu && pressed && s.menu != 0 {
        let [first, second] = s.sets;
        let (off, on) = if s.second {
            (second, first)
        } else {
            (first, second)
        };
        s.second = !s.second;
        s.owed = Some(Command::SetSwap {
            seat: SEAT_ALL,
            off,
            on,
        });
    }
    if e.control == s.motor && s.rumble != 0 && e.msg == control::MSG_STATE {
        s.level = Some(Event {
            msg: control::MSG_FEEDBACK,
            source: control::SOURCE_DEVICE,
            control: s.rumble,
            x: e.x,
            y: 0,
            ..*e
        });
    }
}

fn fact(s: &mut State, sys: &SyscallTable, f: &Fact) {
    match *f {
        Fact::Bound {
            index,
            last,
            control,
            device,
            label,
            ..
        } => {
            if index == 0 {
                s.label_count = 0;
            }
            if let Some(to) = s.labels.get_mut(s.label_count).filter(|_| device != 0) {
                *to = label;
                s.label_count += 1;
            }
            if last {
                let mut line = Line::new();
                line.text(b"[bound] ")
                    .name(s.names.get(..s.names_len).unwrap_or(&[]), control)
                    .text(b":");
                for (i, label) in s.labels.iter().take(s.label_count).enumerate() {
                    line.text(if i == 0 { b" " } else { b", " }).label(*label);
                }
                line.log(sys);
            }
        }
        Fact::Captured { label, .. } => {
            Line::new().text(b"[caught] ").label(label).log(sys);
        }
        _ => {}
    }
}

/// Give the binder what it is owed: a command, then a level.
fn answer(s: &mut State, sys: &SyscallTable) {
    if let Some(c) = s.owed {
        let (ty, payload, len) = c.encode();
        // SAFETY: `payload` holds `len` bytes.
        let taken = s.commands < 0
            || unsafe { msg_write(sys, s.commands, ty, payload.as_ptr(), len as u16) } == 0;
        if taken {
            s.owed = None;
        }
    }
    if let Some(e) = s.level {
        let record = control::encode(&e);
        // SAFETY: writes the whole of `record`.
        let taken = s.feedback < 0
            || unsafe { (sys.channel_write)(s.feedback, record.as_ptr(), record.len()) }
                == record.len() as i32;
        if taken {
            s.level = None;
        }
    }
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes, `params` its `params_len` bytes and `syscalls` the
/// kernel's syscall table.
#[no_mangle]
#[link_section = ".text.module_new"]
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
    if state.is_null() || syscalls.is_null() || state_size < core::mem::size_of::<State>() {
        return abi::answer::INVALID;
    }
    let sys = &*(syscalls as *const SyscallTable);
    core::ptr::write(
        state as *mut State,
        State {
            syscalls: sys,
            controls: in_chan,
            shell: dev_channel_port(sys, 0, 1),
            facts: dev_channel_port(sys, 0, 2),
            commands: out_chan,
            feedback: dev_channel_port(sys, 1, 1),
            names: [0; TEXT_MAX],
            names_len: 0,
            menu: 0,
            sets: [0; 2],
            motor: 0,
            rumble: 0,
            second: false,
            labels: [0; LABELS_MAX],
            label_count: 0,
            owed: None,
            level: None,
        },
    );
    if !params.is_null() && params_len >= 4 {
        params_def::parse_tlv(&mut *(state as *mut State), params, params_len);
    }
    0
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the block `module_new` set up.
#[no_mangle]
#[link_section = ".text.module_step"]
pub unsafe extern "C" fn module_step(state: *mut u8) -> StepReturn {
    let s = &mut *(state as *mut State);
    let sys = &*s.syscalls;
    while let Some(f) = read::<FACT_RECORD>(sys, s.facts) {
        if let Some(f) = Fact::decode(&f) {
            fact(s, sys, &f);
        }
    }
    for chan in [s.controls, s.shell] {
        while let Some(e) = read::<{ control::EVENT_SIZE }>(sys, chan) {
            if let Some(e) = control::decode(&e) {
                control(s, sys, &e);
            }
        }
    }
    answer(s, sys);
    StepReturn::Continue
}

fluxor_rt::wasm_entry!();
