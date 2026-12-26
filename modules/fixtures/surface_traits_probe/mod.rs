//! surface_traits_probe: logs the fields of each `input::surface_traits`
//! record that arrives on `events`, read through the contract's own decoder,
//! so a test or a demo sees the round trip from the trait authority to a
//! consumer. A record the contract refuses is counted and logged as refused.

#![no_std]

use core::ffi::c_void;

use abi::contracts::input::surface_traits;
use abi::SyscallTable;
use fluxor_abi as abi;
use fluxor_rt::*;

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    in_chan: i32,
    refused: u32,
}

fluxor_rt::module_facts! { state: State }

/// A log line built from text and decimal numbers.
struct Line {
    buf: [u8; 96],
    len: usize,
}

impl Line {
    fn new() -> Self {
        Self {
            buf: [0; 96],
            len: 0,
        }
    }
    fn text(&mut self, s: &[u8]) -> &mut Self {
        for &b in s {
            if self.len < self.buf.len() {
                self.buf[self.len] = b;
                self.len += 1;
            }
        }
        self
    }
    fn num(&mut self, v: u64) -> &mut Self {
        let mut digits = [0u8; 20];
        let mut n = 0;
        let mut v = v;
        loop {
            digits[n] = b'0' + (v % 10) as u8;
            n += 1;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        while n > 0 {
            n -= 1;
            self.text(&[digits[n]]);
        }
        self
    }
    fn log(&self, sys: &SyscallTable) {
        // SAFETY: `len` readable bytes of `buf`.
        unsafe { dev_log(sys, 3, self.buf.as_ptr(), self.len) };
    }
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes and `syscalls` the kernel's syscall table.
#[no_mangle]
#[link_section = ".text.module_new"]
pub unsafe extern "C" fn module_new(
    in_chan: i32,
    _out_chan: i32,
    _ctrl_chan: i32,
    _params: *const u8,
    _params_len: usize,
    state: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    if state.is_null() || syscalls.is_null() || state_size < core::mem::size_of::<State>() {
        return abi::answer::INVALID;
    }
    // SAFETY: the caller's contract: `state` is `state_size` writable bytes.
    unsafe {
        core::ptr::write(
            state as *mut State,
            State {
                syscalls: syscalls as *const SyscallTable,
                in_chan,
                refused: 0,
            },
        )
    };
    0
}

#[no_mangle]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    // SAFETY: the state `module_new` built, the step's alone for its duration.
    let s = unsafe { &mut *(state as *mut State) };
    // SAFETY: the syscall table the kernel handed `module_new`.
    let sys = unsafe { &*s.syscalls };
    let mut b = [0u8; surface_traits::EVENT_SIZE];
    loop {
        // SAFETY: `b` is EVENT_SIZE writable bytes.
        let n = unsafe { (sys.channel_read)(s.in_chan, b.as_mut_ptr(), b.len()) };
        if n != surface_traits::EVENT_SIZE as i32 {
            return StepReturn::Continue;
        }
        if let Some(c) = surface_traits::decode_conditions(&b) {
            Line::new()
                .text(b"[surface_traits] conditions epoch=")
                .num(c.epoch as u64)
                .text(b" audio=")
                .num(c.audio_state as u64)
                .text(b" offered=")
                .num(c.offered as u64)
                .text(b" held=")
                .num(c.held as u64)
                .text(b" insets=")
                .num(c.inset_left_px as u64)
                .text(b",")
                .num(c.inset_top_px as u64)
                .text(b",")
                .num(c.inset_right_px as u64)
                .text(b",")
                .num(c.inset_bottom_px as u64)
                .log(sys);
            continue;
        }
        let Some(t) = surface_traits::decode(&b) else {
            s.refused = s.refused.wrapping_add(1);
            Line::new()
                .text(b"[surface_traits] record refused; ")
                .num(s.refused as u64)
                .text(b" refused so far")
                .log(sys);
            continue;
        };
        Line::new()
            .text(b"[surface_traits] epoch=")
            .num(t.epoch as u64)
            .text(b" w=")
            .num(t.viewport_w_px as u64)
            .log(sys);
        Line::new()
            .text(b"[surface_traits]   h=")
            .num(t.viewport_h_px as u64)
            .text(b" orient=")
            .num(t.orientation as u64)
            .log(sys);
        Line::new()
            .text(b"[surface_traits]   sizeW=")
            .num(t.size_class_w as u64)
            .text(b" sizeH=")
            .num(t.size_class_h as u64)
            .log(sys);
        Line::new()
            .text(b"[surface_traits]   modalities=")
            .num(t.modalities as u64)
            .text(b" displays=")
            .num(t.display_count as u64)
            .log(sys);
        // The whole record on one line, so a reader ties its fields together.
        Line::new()
            .text(b"[surface_traits] record epoch=")
            .num(t.epoch as u64)
            .text(b" ")
            .num(t.viewport_w_px as u64)
            .text(b"x")
            .num(t.viewport_h_px as u64)
            .text(b" audio=")
            .num(t.audio_channels as u64)
            .text(b"ch@")
            .num(t.audio_rate_hz as u64)
            .text(b" dpr_eighths=")
            .num(t.dpr_eighths as u64)
            .text(b" modalities=")
            .num(t.modalities as u64)
            .log(sys);
    }
}

fluxor_rt::wasm_entry!();
