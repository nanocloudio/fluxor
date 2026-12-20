//! Microphone Source PIC Module (I2S RX via PIO)
//!
//! Captures audio from an I2S MEMS microphone (INMP441 or similar) using
//! PIO RX stream with continuous DMA. Outputs raw i16 stereo PCM to channel.
//!
//! **Params (TLV v2):**
//!   tag 1: in_pin (u8, default 22) — GPIO for microphone data
//!   tag 2: clock_base (u8, default 18) — GPIO for BCLK (LRCLK = clock_base+1)
//!   tag 3: sample_rate (u32, default 16000) — sample rate in Hz
//!
//! Output: raw u32 words from PIO (I2S stereo frames, 4 bytes each)

#![no_std]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

mod pio;

// ============================================================================
// Provider contract id + PIO RX opcodes (mirror
// `kernel::module::provider::contract::HAL_PIO` and `abi::platform::rp::pio`).
// ============================================================================

const HAL_PIO_CONTRACT: u32 = abi::registry::pio::ID as u32;
const DEV_PIO_RX_STREAM_ALLOC: u32 = abi::registry::pio::RX_STREAM_ALLOC;
const DEV_PIO_RX_STREAM_LOAD_PROGRAM: u32 = abi::registry::pio::RX_STREAM_LOAD_PROGRAM;
const DEV_PIO_RX_STREAM_CONFIGURE: u32 = abi::registry::pio::RX_STREAM_CONFIGURE;
const DEV_PIO_RX_STREAM_CAN_PULL: u32 = abi::registry::pio::RX_STREAM_CAN_PULL;
const DEV_PIO_RX_STREAM_PULL: u32 = abi::registry::pio::RX_STREAM_PULL;
const DEV_PIO_RX_STREAM_FREE: u32 = abi::registry::pio::RX_STREAM_FREE;
const DEV_PIO_RX_STREAM_SET_RATE: u32 = abi::registry::pio::RX_STREAM_SET_RATE;

// ============================================================================
// HAL_PIO argument structs
// ============================================================================

#[repr(C)]
struct PioRxConfigureArgs {
    clock_div: u32,
    in_pin: u8,
    sideset_base: u8,
    shift_bits: u8,
    _pad: u8,
}

// ============================================================================
// State
// ============================================================================

/// Microphone capture phases.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq)]
enum MicPhase {
    Init = 0,
    Running = 1,
    Error = 2,
}

/// Output buffer size in bytes (matches RX_BUFFER_WORDS * 4)
const OUT_BUF_SIZE: usize = pio::RX_BUFFER_WORDS * 4;

/// `n / d` by binary long division (no runtime divide instruction).
fn udiv(n: u32, d: u32) -> u32 {
    if d == 0 {
        return u32::MAX;
    }
    let mut q = 0u32;
    let mut r = 0u64;
    let mut bit = 32u32;
    while bit > 0 {
        bit -= 1;
        r = (r << 1) | ((n >> bit) & 1) as u64;
        if r >= d as u64 {
            r -= d as u64;
            q |= 1 << bit;
        }
    }
    q
}

/// Rate assumed while none is known.
const DEFAULT_RATE: u32 = 16_000;

/// Microseconds for half an RX buffer to fill at `rate` Hz: the capture
/// raises no event, so a running stream is checked on this window.
fn half_buffer_us(rate: u32) -> u32 {
    let rate = if rate == 0 { DEFAULT_RATE } else { rate };
    let us = udiv((pio::RX_BUFFER_WORDS as u32 >> 1) * 1_000_000, rate);
    if us == 0 {
        1
    } else {
        us
    }
}

#[repr(C)]
struct MicState {
    syscalls: *const SyscallTable,
    out_chan: i32,
    rx_handle: i32,
    phase: MicPhase,
    in_pin: u8,
    clock_base: u8,
    _pad: u8,
    sample_rate: u32,
    pending_out: u16,
    pending_offset: u16,
    io_buf: [u8; OUT_BUF_SIZE],
}

impl MicState {
    fn init(&mut self, syscalls: *const SyscallTable) {
        self.syscalls = syscalls;
        self.out_chan = -1;
        self.rx_handle = -1;
        self.phase = MicPhase::Init;
        self.in_pin = 22;
        self.clock_base = 18;
        self._pad = 0;
        self.sample_rate = 16000;
        self.pending_out = 0;
        self.pending_offset = 0;
    }
}

// ============================================================================
// Parameters
// ============================================================================

mod params_def {
    use super::MicState;

    use super::{p_u32, p_u8};

    fluxor_rt::define_params! {
        MicState;

        1, in_pin, u8, 22
            => |s, d, len| {
                let v = p_u8(d, len, 0, 22);
                s.in_pin = if v == 0 { 22 } else { v };
            };

        2, clock_base, u8, 18
            => |s, d, len| {
                let v = p_u8(d, len, 0, 18);
                s.clock_base = if v == 0 { 18 } else { v };
            };

        3, sample_rate, u32, 16000
            => |s, d, len| {
                let v = p_u32(d, len, 0, 16000);
                s.sample_rate = if v == 0 { 16000 } else { v };
            };
    }
}

// ============================================================================
// PIC Module Interface
// ============================================================================

fluxor_rt::module_facts! { state: MicState }

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes, `syscalls` the kernel's syscall table, and `params`
/// the config TLV blob of `params_len` bytes (may be null when it is empty).
#[no_mangle]
#[link_section = ".text.module_new"]
pub unsafe extern "C" fn module_new(
    _in_chan: i32,
    out_chan: i32,
    _ctrl_chan: i32,
    params: *const u8,
    params_len: usize,
    state: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    unsafe {
        if syscalls.is_null() {
            return abi::answer::INVALID;
        }
        if state.is_null() || state_size < core::mem::size_of::<MicState>() {
            return abi::answer::INVALID;
        }

        let s = &mut *(state as *mut MicState);
        s.init(syscalls as *const SyscallTable);
        s.out_chan = out_chan;

        // Parse params
        let is_tlv =
            !params.is_null() && params_len >= 4 && *params == 0xFE && *params.add(1) == 0x01;

        if is_tlv {
            params_def::parse_tlv(s, params, params_len);
        } else {
            params_def::set_defaults(s);
        }

        let sys = &*s.syscalls;
        dev_log(sys, 3, b"[mic] ready".as_ptr(), 11);

        0
    }
}

#[no_mangle]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    unsafe {
        if state.is_null() {
            return StepReturn::error(abi::answer::FAILED);
        }
        let s = &mut *(state as *mut MicState);
        if s.syscalls.is_null() {
            return StepReturn::error(abi::answer::FAILED);
        }

        match s.phase {
            MicPhase::Init => {
                let r = step_init(s);
                if r.is_error() {
                    return r;
                }
                step_running(s)
            }
            MicPhase::Running => step_running(s),
            MicPhase::Error => StepReturn::error(abi::answer::FAILED),
        }
    }
}

// ============================================================================
// Init: allocate PIO RX stream, load program, configure
// ============================================================================

unsafe fn step_init(s: &mut MicState) -> StepReturn {
    let sys = &*s.syscalls;
    let provider_open = sys.provider_open;
    let provider_call = sys.provider_call;

    // Allocate PIO RX stream — tracked against HAL_PIO contract.
    let handle = (provider_open)(
        HAL_PIO_CONTRACT,
        DEV_PIO_RX_STREAM_ALLOC,
        core::ptr::null_mut(),
        0,
    );
    if handle < 0 {
        dev_log(sys, 1, b"[mic] alloc fail".as_ptr(), 16);
        s.phase = MicPhase::Error;
        return StepReturn::error(abi::answer::FAILED);
    }

    // Load RX PIO program
    let mut load_arg = abi::platform::rp::pio::load_program::encode(
        pio::WRAP_TARGET,
        pio::WRAP,
        pio::SIDESET_BITS,
        pio::OPTIONS,
    );
    let mut program = [0u8; 2 * pio::RX_PROGRAM.len()];
    let mut i = 0usize;
    while i < pio::RX_PROGRAM.len() {
        let w = pio::RX_PROGRAM[i].to_le_bytes();
        program[2 * i] = w[0];
        program[2 * i + 1] = w[1];
        i += 1;
    }
    let result = (provider_call)(
        handle,
        DEV_PIO_RX_STREAM_LOAD_PROGRAM,
        load_arg.as_mut_ptr(),
        load_arg.len(),
        program.as_mut_ptr(),
        program.len(),
    );
    if result < 0 {
        dev_log(sys, 1, b"[mic] load fail".as_ptr(), 15);
        (provider_call)(
            handle,
            DEV_PIO_RX_STREAM_FREE,
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
            0,
        );
        s.phase = MicPhase::Error;
        return StepReturn::error(abi::answer::FAILED);
    }

    // Configure RX stream (pins, clock divider, shift width)
    let sys_freq = dev_sys_clock_hz(sys);
    let clock_div = pio::calc_clock_div_88(sys_freq, s.sample_rate);
    let cfg_args = PioRxConfigureArgs {
        clock_div,
        in_pin: s.in_pin,
        sideset_base: s.clock_base,
        shift_bits: pio::SHIFT_BITS,
        _pad: 0,
    };
    let result = (provider_call)(
        handle,
        DEV_PIO_RX_STREAM_CONFIGURE,
        &cfg_args as *const _ as *mut u8,
        core::mem::size_of::<PioRxConfigureArgs>(),
        core::ptr::null_mut(),
        0,
    );
    if result < 0 {
        dev_log(sys, 1, b"[mic] cfg fail".as_ptr(), 14);
        (provider_call)(
            handle,
            DEV_PIO_RX_STREAM_FREE,
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
            0,
        );
        s.phase = MicPhase::Error;
        return StepReturn::error(abi::answer::FAILED);
    }

    // Set stream rate (Q16.16)
    let rate_q16 = s.sample_rate << 16;
    let mut rate_arg = rate_q16.to_le_bytes();
    (provider_call)(
        handle,
        DEV_PIO_RX_STREAM_SET_RATE,
        rate_arg.as_mut_ptr(),
        4,
        core::ptr::null_mut(),
        0,
    );

    s.rx_handle = handle;
    s.phase = MicPhase::Running;

    dev_log(sys, 3, b"[mic] running".as_ptr(), 13);
    StepReturn::Continue
}

// ============================================================================
// Running: pull captured audio and write to output channel
// ============================================================================

unsafe fn step_running(s: &mut MicState) -> StepReturn {
    let sys = &*s.syscalls;
    let provider_call = sys.provider_call;
    let out_chan = s.out_chan;
    let rx_handle = s.rx_handle;

    // Drain any pending output from previous step
    if !drain_pending(
        sys,
        out_chan,
        s.io_buf.as_ptr(),
        &mut s.pending_out,
        &mut s.pending_offset,
    ) {
        return StepReturn::Continue;
    }

    // Check output channel ready
    let out_poll = (sys.channel_poll)(out_chan, POLL_OUT);
    if out_poll <= 0 || ((out_poll as u32) & POLL_OUT) == 0 {
        return StepReturn::Continue;
    }

    // The next buffer is due within half a buffer's fill time.
    dev_wake_in(sys, half_buffer_us(s.sample_rate));

    // Check if RX buffer is ready
    let can_pull = (provider_call)(
        rx_handle,
        DEV_PIO_RX_STREAM_CAN_PULL,
        core::ptr::null_mut(),
        0,
        core::ptr::null_mut(),
        0,
    );
    if can_pull <= 0 {
        return StepReturn::Continue;
    }

    // Take the captured buffer (the provider recycles it either way).
    let copy_len = (provider_call)(
        rx_handle,
        DEV_PIO_RX_STREAM_PULL,
        core::ptr::null_mut(),
        0,
        s.io_buf.as_mut_ptr(),
        OUT_BUF_SIZE,
    );
    if copy_len <= 0 {
        return StepReturn::Continue;
    }
    let copy_len = copy_len as usize;

    // Write to output channel
    let written = (sys.channel_write)(out_chan, s.io_buf.as_ptr(), copy_len);
    if written < 0 && written != answer::RETRY {
        return StepReturn::error(abi::answer::FAILED);
    }

    track_pending(written, copy_len, &mut s.pending_out, &mut s.pending_offset);

    StepReturn::Continue
}

// ============================================================================
// Panic Handler
// ============================================================================

// Wasm entry-point wrappers — no-op on non-wasm targets. See
// `crates/fluxor-rt/src/wasm_entry.rs` for the wasm32 module_init_wasm /
// module_step_wasm definitions.
fluxor_rt::wasm_entry!();
