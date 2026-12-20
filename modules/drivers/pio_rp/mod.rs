//! PIO Stream Provider — the PIC module that owns the PIO blocks
//!
//! Handles three PIO service modes via polling + kernel bridges:
//!   - **TX Stream** (mode 0): double-buffered DMA to PIO TX FIFO
//!   - **Cmd** (mode 1): bidirectional PIO transfers (gSPI-style): the
//!     state machine runs from setup on, stalled on its empty TX FIFO
//!     between frames; a frame is two DMA channel starts, the TX channel
//!     feeding the frame's bit counts and words, the RX channel draining
//!     what comes back
//!   - **RX Stream** (mode 2): continuous DMA capture from PIO RX FIFO
//!
//! Consumers (i2s, cyw43, st7701s, mic_source) call through the HAL_PIO
//! contract (0x04, opcodes `pio::STREAM_ALLOC`-`pio::RX_STREAM_SET_RATE`). This module registers as
//! the HAL_PIO provider and dispatches to internal slot management.
//!
//! All hardware access goes through kernel bridges:
//!   - PIO register bridge (`pio_raw::*`, `rp_raw::PIO_SM_EXEC`-`rp_raw::PIO_SM_RESTART`): SM config,
//!     instruction memory, forced instructions
//!   - PLATFORM_DMA `channel::*`: the command transfers' two channels
//!   - PLATFORM_DMA_HANDLE `handle::*` (`platform_dma_handle::CREATE`-`platform_dma_handle::QUEUE`): DMA handle lifecycle + transfers
//!   - HANDLE_POLL (`kernel::HANDLE_POLL`): non-blocking DMA completion check

#![no_std]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

// ============================================================================
// Constants
// ============================================================================

const MAX_STREAM_SLOTS: usize = 2;
const MAX_CMD_SLOTS: usize = 2;
const MAX_RX_SLOTS: usize = 1;

/// Is this a 64 KiB-arena die (RP2040)?
///
/// The slot buffers dominate this module's resident state, and at the large-die
/// sizes they carry it to 41,600 B: more than the whole IP stack (20,608 B) and
/// most of an RP2040 arena. The tiny-die sizes keep it a minor term. A PIO
/// driver on the die whose PIO blocks are its distinguishing feature should not
/// be the arena's dominant term.
///
/// What the arena is charged is `size_of` rounded up to the manifest's 64-byte
/// granule; `fluxor build` prints the figure for each target.
///
/// The trade is real and is throughput, not correctness: a smaller TX buffer
/// holds less ahead of the state machine, so a high-rate stream underruns
/// sooner. It is the right trade here because the large-die sizes are set for
/// audio-rate streaming, and a die with 64 KiB of arena cannot host a media
/// graph at all — on RP2040 this module drives LED strips, bit-banged buses and
/// similar, which are orders of magnitude slower.
///
/// The `small_stream` variant takes the same sizes on any die, for a graph
/// whose state machines carry commands rather than streams -- a radio's gSPI
/// bus, which uses the command slots only -- and whose arena has a better use
/// for the 27 KiB the audio-rate buffers would hold.
const TINY_ARENA: bool =
    cfg!(feature = "small_stream") || abi::config::TARGET_CLASS == abi::config::target_class::TINY;

/// TX stream buffer size in u32 words. Two per slot (front and back), so at
/// 2048 words this pair is 16 KiB of every stream slot; 512 words on a 64 KiB
/// arena.
const STREAM_BUF_WORDS: usize = if TINY_ARENA { 512 } else { 2048 };
/// The largest frame a command transfer carries, in u32 words: 1600 bytes,
/// a full Ethernet frame with the gSPI caller's headers, the size of that
/// caller's transaction buffers. A request beyond it is refused, so the DMA
/// can never run past the scratch it lands in. The same on every die: a
/// frame is the same size on a small arena.
const CMD_FRAME_WORDS: usize = 400;
/// Words a command transfer adds around the frame: the two bit counts and
/// the command word on the way out; the response, a padding word and the
/// status word on the way in.
const CMD_HEADER_WORDS: usize = 4;
/// Words ahead of the caller's frame in the TX scratch: the write and read
/// bit counts (each less one) the command program pulls first.
const CMD_COUNT_WORDS: usize = 2;
/// TX scratch per command slot: the words the DMA pushes to the state machine.
const CMD_TX_WORDS: usize = CMD_FRAME_WORDS + CMD_HEADER_WORDS;
/// RX scratch per command slot: the words the DMA pulls from the state machine.
const CMD_RX_WORDS: usize = CMD_FRAME_WORDS + CMD_HEADER_WORDS;
/// RX stream buffer size in u32 words, also two per slot (512 words = 2 KiB
/// each; 128 on a 64 KiB arena).
const RX_BUF_WORDS: usize = if TINY_ARENA { 128 } else { 512 };

// Slot states
const SLOT_FREE: u8 = 0;
const SLOT_ALLOCATED: u8 = 1;
const SLOT_READY: u8 = 2;
const SLOT_BUSY: u8 = 3;

// PIO provider opcodes (from abi.rs dev_pio)
const STREAM_ALLOC: u32 = abi::registry::pio::STREAM_ALLOC;
const STREAM_LOAD_PROGRAM: u32 = abi::registry::pio::STREAM_LOAD_PROGRAM;
const STREAM_CONFIGURE: u32 = abi::registry::pio::STREAM_CONFIGURE;
const STREAM_CAN_PUSH: u32 = abi::registry::pio::STREAM_CAN_PUSH;
const STREAM_PUSH: u32 = abi::registry::pio::STREAM_PUSH;
const STREAM_FREE: u32 = abi::registry::pio::STREAM_FREE;
const STREAM_TIME: u32 = abi::registry::pio::STREAM_TIME;
const PROGRAM_STATUS: u32 = abi::registry::pio::PROGRAM_STATUS;
const STREAM_SET_RATE: u32 = abi::registry::pio::STREAM_SET_RATE;

const CMD_ALLOC: u32 = abi::registry::pio::CMD_ALLOC;
const CMD_LOAD_PROGRAM: u32 = abi::registry::pio::CMD_LOAD_PROGRAM;
const CMD_CONFIGURE: u32 = abi::registry::pio::CMD_CONFIGURE;
const CMD_TRANSFER: u32 = abi::registry::pio::CMD_TRANSFER;
const CMD_POLL: u32 = abi::registry::pio::CMD_POLL;
const CMD_FREE: u32 = abi::registry::pio::CMD_FREE;
const CMD_LEVEL: u32 = abi::registry::pio::CMD_LEVEL;

const RX_STREAM_ALLOC: u32 = abi::registry::pio::RX_STREAM_ALLOC;
const RX_STREAM_LOAD_PROGRAM: u32 = abi::registry::pio::RX_STREAM_LOAD_PROGRAM;
const RX_STREAM_CONFIGURE: u32 = abi::registry::pio::RX_STREAM_CONFIGURE;
const RX_STREAM_CAN_PULL: u32 = abi::registry::pio::RX_STREAM_CAN_PULL;
const RX_STREAM_PULL: u32 = abi::registry::pio::RX_STREAM_PULL;
const RX_STREAM_FREE: u32 = abi::registry::pio::RX_STREAM_FREE;
const RX_STREAM_SET_RATE: u32 = abi::registry::pio::RX_STREAM_SET_RATE;

// Kernel bridge opcodes imported from the layered ABI.
use abi::platform::rp::pio_raw::{
    INPUT_SYNC_BYPASS as PIO_INPUT_SYNC_BYPASS, INSTR_ALLOC as PIO_INSTR_ALLOC,
    INSTR_FREE as PIO_INSTR_FREE, INSTR_WRITE as PIO_INSTR_WRITE, PIN_LEVEL as PIO_PIN_LEVEL,
    PIN_SETUP as PIO_PIN_SETUP, SM_ENABLE as PIO_SM_ENABLE, SM_EXEC as PIO_SM_EXEC,
    SM_RESTART as PIO_SM_RESTART, SM_WRITE_REG as PIO_SM_WRITE_REG,
};
// pio_rp uses BOTH DMA families:
//   * `dma_handle::*` for stream transfers (ping-pong queued) — see the
//     dma_fd_* helpers below.
//   * `dma_channel::*` for CMD transfers — see raw_dma_* helpers.
// Both families live under the single PLATFORM_DMA contract.
use abi::kernel_abi::HANDLE_POLL;
use abi::platform::rp::dma_raw::{channel as dma_channel, handle as dma_handle};
use abi::platform::rp::raw_claim;

// DMA flags: the memory side advances, in words.
const DMA_FLAG_INCR: u8 = abi::platform::rp::dma_raw::flags::INCR;
const DMA_FLAG_SIZE_32: u8 = abi::platform::rp::dma_raw::flags::SIZE_WORD;

// SM register indices (for PIO_SM_WRITE_REG / PIO_SM_READ_REG)
const REG_CLKDIV: u8 = 0;
const REG_EXECCTRL: u8 = 1;
const REG_SHIFTCTRL: u8 = 2;
const REG_PINCTRL: u8 = 3;

// POLL_IN defined in pic_runtime.rs

// ============================================================================
// PIO program (stored in slot, max 32 instructions)
// ============================================================================

const MAX_PIO_INSTRUCTIONS: usize = abi::platform::rp::pio::PROGRAM_MAX;

#[repr(C)]
struct PioProgram {
    instructions: [u16; MAX_PIO_INSTRUCTIONS],
    length: u8,
    wrap_target: u8,
    wrap: u8,
    sideset_bits: u8,
    sideset_optional: u8,
    sideset_pindirs: u8,
    _pad: [u8; 2],
}

// ============================================================================
// TX Stream Slot
// ============================================================================

#[repr(C)]
struct StreamSlot {
    state: u8,
    pio: PioRef,
    sm_num: u8,     // assigned at configure time, on PIO 0 by default
    active_buf: u8, // 0=A is front (DMA source), 1=B is front
    dma_handle: i32,
    push_pending: u8,
    push_count: u16, // words pending in back buffer
    _pad0: u8,
    instr_mask: u32, // allocated instruction slots
    instr_origin: u8,
    program_loaded: u8,
    program_status: u8, // 0=none, 1=pending, 2=loaded, 3=error
    dma_active: u8,
    out_pin: u8,
    sideset_base: u8,
    shift_bits: u8,
    _pad1: u8,
    clock_div: u32,
    program: PioProgram,
    // Stream timing
    consumed_lo: u32,
    consumed_hi: u32,
    queued_units: u32,
    rate_q16: u32,
    t0_lo: u32,
    t0_hi: u32,
    // Double buffers
    buf_a: [u32; STREAM_BUF_WORDS],
    buf_b: [u32; STREAM_BUF_WORDS],
}

// ============================================================================
// CMD Slot
// ============================================================================

#[repr(C)]
struct CmdSlot {
    state: u8,
    pio: PioRef,
    sm_num: u8,
    program_loaded: u8,
    program_status: u8,
    data_pin: u8,
    clk_pin: u8,
    _pad0: u8,
    clock_div: u32,
    instr_mask: u32,
    instr_origin: u8,
    /// Where the slot's setup stands (`SETUP_*`): run by this module's step
    /// after `CMD_CONFIGURE`, one stage a step.
    setup: u8,
    _pad1: [u8; 2],
    /// The TX and RX DMA channels' handles (-1 none): separate, so both
    /// directions run at once.
    dma_h_tx: i32,
    dma_h_rx: i32,
    /// `tx_scratch` lent on the TX channel and `rx_scratch` on the RX
    /// channel (cookie [`CMD_LEND`]), each lend's handle (-1 none).
    lend_tx: i32,
    lend_rx: i32,
    /// The transfer in flight: the words it receives, its frame's total
    /// bytes, and when a poll first found it still moving (µs; 0 until
    /// then).
    xfer_rx_words: u32,
    xfer_total: u32,
    xfer_moving_since_us: u64,
    program: PioProgram,
    tx_scratch: [u32; CMD_TX_WORDS],
    rx_scratch: [u32; CMD_RX_WORDS],
}

/// Cookie of a command slot's scratch lend on each of its channels.
const CMD_LEND: u32 = 1;

/// A command machine's SHIFTCTRL: autopull and autopush, MSB first, 32-bit
/// thresholds.
const CMD_SHIFTCTRL: u32 = (1 << 17) | (1 << 16);
/// SHIFTCTRL `FJOIN_RX`: changing it empties both FIFOs.
const SHIFTCTRL_FJOIN_RX: u32 = 1 << 31;

/// Longest a command transfer may be seen moving before `CMD_POLL` gives it
/// up. A full frame at the slowest configured clock is well under a
/// millisecond, so this only fires for a transfer that has stopped.
const XFER_LIMIT_US: u64 = 50_000;

/// Window for a stream DMA whose rate is not yet set, in microseconds.
const UNRATED_DMA_US: u32 = 1_000;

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

/// Microseconds `units` take at a Q16.16 units-per-second rate: when a
/// stream DMA started now has run its course. The DMA raises no event, so
/// the step looks again after this long.
fn dma_us(units: u32, rate_q16: u32) -> u32 {
    let rate = rate_q16 >> 16;
    if rate == 0 {
        return UNRATED_DMA_US;
    }
    let us = udiv(units.saturating_mul(1_000_000), rate);
    if us == 0 {
        1
    } else {
        us
    }
}

/// Keep the earliest of two windows (0 = none).
fn earliest(a: u32, b: u32) -> u32 {
    if a == 0 || (b != 0 && b < a) {
        b
    } else {
        a
    }
}

// ============================================================================
// RX Stream Slot
// ============================================================================

#[repr(C)]
struct RxSlot {
    state: u8,
    pio: PioRef,
    sm_num: u8,
    active_buf: u8, // which buffer DMA is filling (0=A, 1=B)
    dma_handle: i32,
    instr_mask: u32,
    instr_origin: u8,
    program_loaded: u8,
    program_status: u8,
    dma_active: u8,
    pull_ready: u8,  // 1 = readable buffer available
    pull_count: u16, // words in readable buffer
    in_pin: u8,
    sideset_base: u8,
    shift_bits: u8,
    _pad0: u8,
    clock_div: u32,
    rate_q16: u32,
    overflow_count: u32,
    program: PioProgram,
    buf_a: [u32; RX_BUF_WORDS],
    buf_b: [u32; RX_BUF_WORDS],
}

// ============================================================================
// Module State
// ============================================================================

#[repr(C)]
struct PioState {
    syscalls: *const SyscallTable,
    in_chan: i32,
    out_chan: i32,
    ctrl_chan: i32,
    step_count: u32,
    streams: [StreamSlot; MAX_STREAM_SLOTS],
    cmds: [CmdSlot; MAX_CMD_SLOTS],
    rxs: [RxSlot; MAX_RX_SLOTS],
    ready_reported: u8,
}

// ============================================================================
// Kernel bridge helpers
// ============================================================================

/// A PIO block this module has claimed: its number and the claim's handle,
/// which every raw PIO op on the block takes.
#[derive(Clone, Copy)]
struct PioRef {
    h: i32,
    num: u8,
}

/// No claim: the state of a slot between its alloc and its configure.
const NO_PIO: PioRef = PioRef { h: -1, num: 0 };

/// Claim PIO block `num` for this module. Every claim mints a new kernel
/// handle, so a slot holds one claim at a time and [`release_pio`] gives it
/// back. A refused claim leaves the handle negative, and every op on it is
/// refused in turn.
unsafe fn claim_pio(sys: &SyscallTable, num: u8) -> PioRef {
    let mut arg = [raw_claim::family::PIO, num];
    let h = (sys.provider_call)(
        -1,
        raw_claim::CLAIM,
        arg.as_mut_ptr(),
        2,
        core::ptr::null_mut(),
        0,
    );
    PioRef { h, num }
}

/// Give back a slot's claim, if it holds one.
unsafe fn release_pio(sys: &SyscallTable, pio: &mut PioRef) {
    if pio.h >= 0 {
        (sys.provider_close)(pio.h);
    }
    *pio = NO_PIO;
}

#[inline(always)]
unsafe fn pio_sm_exec(sys: &SyscallTable, pio: PioRef, sm: u8, instr: u16) {
    let mut buf = [0u8; 4];
    let p = buf.as_mut_ptr();
    *p = pio.num;
    *p.add(1) = sm;
    let ib = instr.to_le_bytes();
    *p.add(2) = ib[0];
    *p.add(3) = ib[1];
    (sys.provider_call)(pio.h, PIO_SM_EXEC, p, 4, core::ptr::null_mut(), 0);
}

#[inline(always)]
unsafe fn pio_sm_write_reg(sys: &SyscallTable, pio: PioRef, sm: u8, reg: u8, value: u32) {
    let mut buf = [0u8; 7];
    let p = buf.as_mut_ptr();
    *p = pio.num;
    *p.add(1) = sm;
    *p.add(2) = reg;
    let vb = value.to_le_bytes();
    *p.add(3) = vb[0];
    *p.add(4) = vb[1];
    *p.add(5) = vb[2];
    *p.add(6) = vb[3];
    (sys.provider_call)(pio.h, PIO_SM_WRITE_REG, p, 7, core::ptr::null_mut(), 0);
}

#[inline(always)]
unsafe fn pio_sm_enable(sys: &SyscallTable, pio: PioRef, sm_mask: u8, enable: bool) {
    let mut buf = [pio.num, sm_mask, if enable { 1 } else { 0 }];
    (sys.provider_call)(
        pio.h,
        PIO_SM_ENABLE,
        buf.as_mut_ptr(),
        3,
        core::ptr::null_mut(),
        0,
    );
}

unsafe fn pio_instr_alloc(sys: &SyscallTable, pio: PioRef, count: u8) -> (i32, u32) {
    let mut buf = [0u8; 6];
    let p = buf.as_mut_ptr();
    *p = pio.num;
    *p.add(1) = count;
    let origin = (sys.provider_call)(pio.h, PIO_INSTR_ALLOC, p, 6, core::ptr::null_mut(), 0);
    let mask = u32::from_le_bytes([*p.add(2), *p.add(3), *p.add(4), *p.add(5)]);
    (origin, mask)
}

#[inline(always)]
unsafe fn pio_instr_write(sys: &SyscallTable, pio: PioRef, addr: u8, instr: u16) {
    let mut buf = [0u8; 4];
    let p = buf.as_mut_ptr();
    *p = pio.num;
    *p.add(1) = addr;
    let ib = instr.to_le_bytes();
    *p.add(2) = ib[0];
    *p.add(3) = ib[1];
    (sys.provider_call)(pio.h, PIO_INSTR_WRITE, p, 4, core::ptr::null_mut(), 0);
}

unsafe fn pio_instr_free(sys: &SyscallTable, pio: PioRef, mask: u32) {
    let mut buf = [0u8; 5];
    let p = buf.as_mut_ptr();
    *p = pio.num;
    let mb = mask.to_le_bytes();
    *p.add(1) = mb[0];
    *p.add(2) = mb[1];
    *p.add(3) = mb[2];
    *p.add(4) = mb[3];
    (sys.provider_call)(pio.h, PIO_INSTR_FREE, p, 5, core::ptr::null_mut(), 0);
}

unsafe fn pio_pin_setup(sys: &SyscallTable, pin: u8, pio: PioRef, pull: u8) {
    let mut buf = [pin, pio.num, pull];
    (sys.provider_call)(
        pio.h,
        PIO_PIN_SETUP,
        buf.as_mut_ptr(),
        3,
        core::ptr::null_mut(),
        0,
    );
}

unsafe fn pio_sm_restart(sys: &SyscallTable, pio: PioRef, sm_mask: u8) {
    let mut buf = [pio.num, sm_mask];
    (sys.provider_call)(
        pio.h,
        PIO_SM_RESTART,
        buf.as_mut_ptr(),
        2,
        core::ptr::null_mut(),
        0,
    );
}

// DMA handle helpers — open against PLATFORM_DMA_HANDLE.

/// Cookie of a slot's double buffer, lent on its DMA handle.
const DMA_LEND: u32 = 1;

/// A DMA handle with a slot's double buffer (`span[..len]`) lent on it in
/// direction `dir`; -1 when either cannot be had.
unsafe fn dma_handle_create(sys: &SyscallTable, span: *mut u8, len: usize, dir: u8) -> i32 {
    const PLATFORM_DMA_HANDLE: u32 = abi::registry::platform_dma_handle::ID as u32;
    let handle = (sys.provider_open)(
        PLATFORM_DMA_HANDLE,
        dma_handle::CREATE,
        core::ptr::null(),
        0,
    );
    if handle < 0 {
        return handle;
    }
    if dev_lend_open(sys, handle, dir, DMA_LEND, span, len) < 0 {
        dma_handle_free(sys, handle);
        return abi::answer::FAILED;
    }
    handle
}

/// Start `count` units at `offset` in the handle's lend, paced by `dreq` (which
/// names the FIFO and the direction).
unsafe fn dma_handle_start(
    sys: &SyscallTable,
    handle: i32,
    offset: u32,
    count: u32,
    dreq: u8,
    flags: u8,
) -> i32 {
    let mut arg = abi::platform::rp::dma_raw::start::encode(DMA_LEND, offset, count, dreq, flags);
    (sys.provider_call)(
        handle,
        dma_handle::START,
        arg.as_mut_ptr(),
        arg.len(),
        core::ptr::null_mut(),
        0,
    )
}

unsafe fn dma_handle_free(sys: &SyscallTable, handle: i32) {
    (sys.provider_call)(
        handle,
        dma_handle::FREE,
        core::ptr::null_mut(),
        0,
        core::ptr::null_mut(),
        0,
    );
}

unsafe fn dma_handle_poll(sys: &SyscallTable, handle: i32) -> bool {
    let ev = POLL_IN as u8; // HANDLE_POLL takes a 1-byte events arg
    (sys.provider_call)(
        handle,
        HANDLE_POLL,
        &ev as *const u8 as *mut u8,
        1,
        core::ptr::null_mut(),
        0,
    ) & (POLL_IN as i32)
        != 0
}

// Raw DMA helpers (for CMD transfers) — opcodes imported.

/// Allocate a DMA channel on PLATFORM_DMA: its handle, or <0.
unsafe fn raw_dma_alloc(sys: &SyscallTable) -> i32 {
    const PLATFORM_DMA: u32 = abi::registry::platform_dma::ID as u32;
    (sys.provider_open)(PLATFORM_DMA, dma_channel::ALLOC, core::ptr::null(), 0)
}

/// Start `count` words of channel `h`'s lend, paced by `dreq`.
unsafe fn raw_dma_start(sys: &SyscallTable, h: i32, count: u32, dreq: u8) -> i32 {
    let mut arg = abi::platform::rp::dma_raw::start::encode(
        CMD_LEND,
        0,
        count,
        dreq,
        DMA_FLAG_INCR | DMA_FLAG_SIZE_32,
    );
    (sys.provider_call)(
        h,
        dma_channel::START,
        arg.as_mut_ptr(),
        arg.len(),
        core::ptr::null_mut(),
        0,
    )
}

/// Channel `h`'s state: 1 moving, 0 stopped, <0 refused.
unsafe fn raw_dma_op(sys: &SyscallTable, h: i32, op: u32) -> i32 {
    (sys.provider_call)(h, op, core::ptr::null_mut(), 0, core::ptr::null_mut(), 0)
}

/// Free a channel [`raw_dma_alloc`] gave, through its handle.
unsafe fn raw_dma_free(sys: &SyscallTable, h: i32) {
    (sys.provider_call)(
        h,
        dma_channel::FREE,
        core::ptr::null_mut(),
        0,
        core::ptr::null_mut(),
        0,
    );
}

// ============================================================================
// Program loading + SM configuration
// ============================================================================

/// Load program instructions into PIO instruction memory.
/// Returns origin on success, -1 on failure.
unsafe fn load_program(
    sys: &SyscallTable,
    pio: PioRef,
    prog: &PioProgram,
    old_mask: u32,
) -> (i32, u32) {
    // Free old slots
    if old_mask != 0 {
        pio_instr_free(sys, pio, old_mask);
    }
    // Allocate new
    let (origin, mask) = pio_instr_alloc(sys, pio, prog.length);
    if origin < 0 {
        return (origin, 0);
    }
    // Write instructions
    let mut i = 0u8;
    while (i as usize) < prog.length as usize {
        let addr = ((origin as u8).wrapping_add(i)) & 31;
        let instr_ptr = prog.instructions.as_ptr().add(i as usize);
        pio_instr_write(sys, pio, addr, core::ptr::read_volatile(instr_ptr));
        i += 1;
    }
    (origin, mask)
}

/// Configure SM for TX streaming (autopull, MSB-first, join TX FIFO)
unsafe fn configure_stream_sm(sys: &SyscallTable, slot: &StreamSlot, origin: u8) {
    let pio = slot.pio;
    let sm = slot.sm_num;
    let sm_mask = 1u8 << sm;

    // Disable SM
    pio_sm_enable(sys, pio, sm_mask, false);

    // Restart SM
    pio_sm_restart(sys, pio, sm_mask);

    // EXECCTRL: wrap boundaries + sideset config
    let wrap_bottom = origin + slot.program.wrap_target;
    let wrap_top = origin + slot.program.wrap;
    // Build execctrl value:
    // wrap_bottom[11:7], wrap_top[16:12], side_en[30], side_pindir[29]
    let mut execctrl: u32 = 0;
    execctrl |= (wrap_bottom as u32) << 7; // WRAP_BOTTOM
    execctrl |= (wrap_top as u32) << 12; // WRAP_TOP
    if slot.program.sideset_optional != 0 {
        execctrl |= 1 << 30; // SIDE_EN
    }
    if slot.program.sideset_pindirs != 0 {
        execctrl |= 1 << 29; // SIDE_PINDIR
    }
    pio_sm_write_reg(sys, pio, sm, REG_EXECCTRL, execctrl);

    // PINCTRL: RP2350 layout
    //  [4:0]   = OUT_BASE
    //  [9:5]   = SET_BASE
    //  [14:10] = SIDESET_BASE
    //  [19:15] = IN_BASE
    //  [25:20] = OUT_COUNT
    //  [28:26] = SET_COUNT
    //  [31:29] = SIDESET_COUNT
    let mut pinctrl: u32 = 0;
    pinctrl |= slot.out_pin as u32; // [4:0] OUT_BASE
    pinctrl |= (slot.out_pin as u32) << 5; // [9:5] SET_BASE
    pinctrl |= (slot.sideset_base as u32) << 10; // [14:10] SIDESET_BASE
    pinctrl |= 1u32 << 20; // [25:20] OUT_COUNT=1
    pinctrl |= 1u32 << 26; // [28:26] SET_COUNT=1
    pinctrl |= (slot.program.sideset_bits as u32) << 29; // [31:29] SIDESET_COUNT
    pio_sm_write_reg(sys, pio, sm, REG_PINCTRL, pinctrl);

    // CLKDIV: integer part shifted left by 16, frac by 8
    // The kernel bridge expects the raw register value
    pio_sm_write_reg(sys, pio, sm, REG_CLKDIV, slot.clock_div << 8);

    // SHIFTCTRL: join TX, autopull, MSB-first, pull_thresh
    let mut shiftctrl: u32 = 0;
    shiftctrl |= 1 << 30; // FJOIN_TX
    shiftctrl |= 1 << 17; // AUTOPULL
                          // OUT_SHIFTDIR=0 (shift left = MSB first) — bit 19
                          // PULL_THRESH [24:20]
    shiftctrl |= (slot.shift_bits as u32 & 0x1F) << 20;
    pio_sm_write_reg(sys, pio, sm, REG_SHIFTCTRL, shiftctrl);

    // Set pin directions: force SET PINDIRS, 1
    // First set pinctrl for SET to point at out_pin
    let set_pinctrl = (slot.out_pin as u32) | ((slot.out_pin as u32) << 5) | (1u32 << 26);
    pio_sm_write_reg(sys, pio, sm, REG_PINCTRL, set_pinctrl);
    pio_sm_exec(sys, pio, sm, 0xE081); // SET PINDIRS, 1

    // SET PINS, 0 (drive low)
    pio_sm_exec(sys, pio, sm, 0xE000); // SET PINS, 0

    // If sideset pins differ from out, set their directions too
    if slot.sideset_base != slot.out_pin && slot.program.sideset_bits > 0 {
        let ss_pinctrl = (slot.sideset_base as u32) << 5 | (slot.program.sideset_bits as u32) << 26;
        pio_sm_write_reg(sys, pio, sm, REG_PINCTRL, ss_pinctrl);
        let ss_mask = (1u16 << slot.program.sideset_bits) - 1;
        pio_sm_exec(sys, pio, sm, 0xE080 | ss_mask); // SET PINDIRS, mask
    }

    // Restore full pinctrl
    pio_sm_write_reg(sys, pio, sm, REG_PINCTRL, pinctrl);

    // Jump to entry point (wrap top)
    let entry = origin + slot.program.wrap;
    pio_sm_exec(sys, pio, sm, entry as u16); // JMP entry

    // Enable
    pio_sm_enable(sys, pio, sm_mask, true);
}

/// Configure SM for CMD mode (bidirectional: autopull+autopush, MSB-first)
unsafe fn configure_cmd_sm(sys: &SyscallTable, slot: &CmdSlot, origin: u8) {
    let pio = slot.pio;
    let sm = slot.sm_num;
    let sm_mask = 1u8 << sm;

    pio_sm_enable(sys, pio, sm_mask, false);
    pio_sm_restart(sys, pio, sm_mask);

    // EXECCTRL
    let wrap_bottom = origin + slot.program.wrap_target;
    let wrap_top = origin + slot.program.wrap;
    let mut execctrl: u32 = 0;
    execctrl |= (wrap_bottom as u32) << 7;
    execctrl |= (wrap_top as u32) << 12;
    if slot.program.sideset_optional != 0 {
        execctrl |= 1 << 30;
    }
    if slot.program.sideset_pindirs != 0 {
        execctrl |= 1 << 29;
    }
    pio_sm_write_reg(sys, pio, sm, REG_EXECCTRL, execctrl);

    // PINCTRL: out=data, in=data, set=data, sideset=clk
    let mut pinctrl: u32 = 0;
    pinctrl |= slot.data_pin as u32; // [4:0] OUT_BASE
    pinctrl |= (slot.data_pin as u32) << 5; // [9:5] SET_BASE
    pinctrl |= (slot.clk_pin as u32) << 10; // [14:10] SIDESET_BASE
    pinctrl |= (slot.data_pin as u32) << 15; // [19:15] IN_BASE
    pinctrl |= 1u32 << 20; // [25:20] OUT_COUNT=1
    pinctrl |= 1u32 << 26; // [28:26] SET_COUNT=1
    pinctrl |= (slot.program.sideset_bits as u32) << 29; // [31:29] SIDESET_COUNT
    pio_sm_write_reg(sys, pio, sm, REG_PINCTRL, pinctrl);

    // CLKDIV
    pio_sm_write_reg(sys, pio, sm, REG_CLKDIV, slot.clock_div << 8);

    pio_sm_write_reg(sys, pio, sm, REG_SHIFTCTRL, CMD_SHIFTCTRL);

    // Force data+clk pins as output LOW
    // Set data pin direction
    let set_pc = (slot.data_pin as u32) | ((slot.data_pin as u32) << 5) | (1u32 << 26);
    pio_sm_write_reg(sys, pio, sm, REG_PINCTRL, set_pc);
    pio_sm_exec(sys, pio, sm, 0xE081); // SET PINDIRS, 1
    pio_sm_exec(sys, pio, sm, 0xE000); // SET PINS, 0

    // Set clk pin direction
    let clk_pc = (slot.clk_pin as u32) | ((slot.clk_pin as u32) << 5) | (1u32 << 26);
    pio_sm_write_reg(sys, pio, sm, REG_PINCTRL, clk_pc);
    pio_sm_exec(sys, pio, sm, 0xE081); // SET PINDIRS, 1
    pio_sm_exec(sys, pio, sm, 0xE000); // SET PINS, 0

    // Restore pinctrl
    pio_sm_write_reg(sys, pio, sm, REG_PINCTRL, pinctrl);

    // Enable input sync bypass on data pin for reduced input latency.
    // Bypasses the 2-flipflop synchronizer — critical for gSPI RX bit alignment.
    {
        let pin_mask = 1u32 << slot.data_pin;
        let mask_bytes = pin_mask.to_le_bytes();
        let mut buf = [
            slot.pio.num,
            mask_bytes[0],
            mask_bytes[1],
            mask_bytes[2],
            mask_bytes[3],
        ];
        (sys.provider_call)(
            slot.pio.h,
            PIO_INPUT_SYNC_BYPASS,
            buf.as_mut_ptr(),
            5,
            core::ptr::null_mut(),
            0,
        );
    }

    // Jump to entry point (wrap_target for cmd)
    let entry = origin + slot.program.wrap_target;
    pio_sm_exec(sys, pio, sm, entry as u16); // JMP entry

    // The machine is enabled once its channels are lent their scratch
    // (`cmd_setup_step`); from then on it waits at its entry, stalled on
    // the empty TX FIFO, for the next frame's bit counts.
}

/// Put a command machine back at its entry with both FIFOs empty, after a
/// transfer that stopped part way (its channels already aborted): whatever
/// it had pulled or pushed of that frame is dropped.
unsafe fn rearm_cmd_sm(sys: &SyscallTable, slot: &CmdSlot) {
    let pio = slot.pio;
    let sm = slot.sm_num;
    let sm_mask = 1u8 << sm;
    pio_sm_enable(sys, pio, sm_mask, false);
    pio_sm_write_reg(
        sys,
        pio,
        sm,
        REG_SHIFTCTRL,
        CMD_SHIFTCTRL | SHIFTCTRL_FJOIN_RX,
    );
    pio_sm_write_reg(sys, pio, sm, REG_SHIFTCTRL, CMD_SHIFTCTRL);
    pio_sm_restart(sys, pio, sm_mask);
    pio_sm_exec(sys, pio, sm, 0xE080); // SET PINDIRS, 0: release the data pin
    let entry = slot.instr_origin + slot.program.wrap_target;
    pio_sm_exec(sys, pio, sm, entry as u16); // JMP entry
    pio_sm_enable(sys, pio, sm_mask, true);
}

/// Configure SM for RX streaming (autopush, MSB-first, join RX FIFO)
unsafe fn configure_rx_sm(sys: &SyscallTable, slot: &RxSlot, origin: u8) {
    let pio = slot.pio;
    let sm = slot.sm_num;
    let sm_mask = 1u8 << sm;

    pio_sm_enable(sys, pio, sm_mask, false);
    pio_sm_restart(sys, pio, sm_mask);

    // EXECCTRL
    let wrap_bottom = origin + slot.program.wrap_target;
    let wrap_top = origin + slot.program.wrap;
    let mut execctrl: u32 = 0;
    execctrl |= (wrap_bottom as u32) << 7;
    execctrl |= (wrap_top as u32) << 12;
    if slot.program.sideset_optional != 0 {
        execctrl |= 1 << 30;
    }
    if slot.program.sideset_pindirs != 0 {
        execctrl |= 1 << 29;
    }
    pio_sm_write_reg(sys, pio, sm, REG_EXECCTRL, execctrl);

    // PINCTRL: in=in_pin, sideset=sideset_base
    let mut pinctrl: u32 = 0;
    pinctrl |= (slot.in_pin as u32) << 5; // [9:5] SET_BASE
    pinctrl |= (slot.sideset_base as u32) << 10; // [14:10] SIDESET_BASE
    pinctrl |= (slot.in_pin as u32) << 15; // [19:15] IN_BASE
    pinctrl |= 1u32 << 26; // [28:26] SET_COUNT=1
    pinctrl |= (slot.program.sideset_bits as u32) << 29; // [31:29] SIDESET_COUNT
    pio_sm_write_reg(sys, pio, sm, REG_PINCTRL, pinctrl);

    // CLKDIV
    pio_sm_write_reg(sys, pio, sm, REG_CLKDIV, slot.clock_div << 8);

    // SHIFTCTRL: join RX, autopush, MSB-first, push_thresh
    let mut shiftctrl: u32 = 0;
    shiftctrl |= 1 << 31; // FJOIN_RX
    shiftctrl |= 1 << 16; // AUTOPUSH
                          // IN_SHIFTDIR=0 (shift left = MSB first) — bit 18
    shiftctrl |= (slot.shift_bits as u32 & 0x1F) << 20; // PUSH_THRESH [24:20]
    pio_sm_write_reg(sys, pio, sm, REG_SHIFTCTRL, shiftctrl);

    // Setup sideset pins as outputs
    if slot.sideset_base != slot.in_pin && slot.program.sideset_bits > 0 {
        // Setup sideset pins for PIO
        let mut ss_pin = slot.sideset_base;
        let mut n = 0u8;
        while n < slot.program.sideset_bits {
            pio_pin_setup(sys, ss_pin, pio, 2); // PullUp
                                                // Set as output
            let ss_pc = (ss_pin as u32) | ((ss_pin as u32) << 5) | (1u32 << 26);
            pio_sm_write_reg(sys, pio, sm, REG_PINCTRL, ss_pc);
            pio_sm_exec(sys, pio, sm, 0xE081); // SET PINDIRS, 1
            ss_pin = ss_pin.wrapping_add(1);
            n += 1;
        }
    }

    // Setup input pin
    pio_pin_setup(sys, slot.in_pin, pio, 2); // PullUp

    // Restore pinctrl
    pio_sm_write_reg(sys, pio, sm, REG_PINCTRL, pinctrl);

    // Jump to entry
    let entry = origin + slot.program.wrap;
    pio_sm_exec(sys, pio, sm, entry as u16);

    // Enable
    pio_sm_enable(sys, pio, sm_mask, true);
}

// ============================================================================
// Program loading from a `*_LOAD_PROGRAM` call
// ============================================================================

/// Copy the program a `*_LOAD_PROGRAM` call carries — header in `arg`,
/// instructions (u16 LE) in `data` — into `prog`. False when either is
/// malformed.
fn take_program(prog: &mut PioProgram, arg: &[u8], data: &[u8]) -> bool {
    use abi::platform::rp::pio::load_program::{self, options};
    let Some((wrap_target, wrap, sideset_bits, opts)) = load_program::decode(arg) else {
        return false;
    };
    let len = data.len() / 2;
    if !data.len().is_multiple_of(2) || len == 0 || len > MAX_PIO_INSTRUCTIONS {
        return false;
    }
    if wrap_target as usize >= len || wrap as usize >= len || sideset_bits > 5 {
        return false;
    }
    prog.length = len as u8;
    prog.wrap_target = wrap_target;
    prog.wrap = wrap;
    prog.sideset_bits = sideset_bits;
    prog.sideset_optional = u8::from(opts & options::SIDESET_OPTIONAL != 0);
    prog.sideset_pindirs = u8::from(opts & options::SIDESET_PINDIRS != 0);
    let mut i = 0usize;
    while i < len {
        prog.instructions[i] = u16::from_le_bytes([data[2 * i], data[2 * i + 1]]);
        i += 1;
    }
    true
}

/// The slot a handle names (its tag stripped); out of every slot range for
/// a negative handle.
fn slot(handle: i32) -> usize {
    if handle < 0 {
        usize::MAX
    } else {
        handle as usize
    }
}

// ============================================================================
// Provider dispatch
// ============================================================================

/// # Safety
/// Kernel provider-dispatch entry point: `state` is the instance block this
/// module's `module_new` initialised, `arg` points to `arg_len` bytes and
/// `data` to `data_len` bytes (either may be null when its length is 0),
/// both valid for the call.
#[link_section = ".text.module_provider_dispatch"]
#[export_name = "module_provider_dispatch"]
pub unsafe extern "C" fn pio_dispatch(
    state: *mut u8,
    handle: i32,
    opcode: u32,
    arg: *mut u8,
    arg_len: usize,
    data: *mut u8,
    data_len: usize,
) -> i32 {
    if state.is_null() {
        return abi::answer::INVALID;
    }
    let s = &mut *(state as *mut PioState);
    let sys = &*s.syscalls;
    let arg_bytes: &[u8] = if arg.is_null() {
        &[]
    } else {
        core::slice::from_raw_parts(arg, arg_len)
    };
    let data_bytes: &[u8] = if data.is_null() {
        &[]
    } else {
        core::slice::from_raw_parts(data, data_len)
    };

    match opcode {
        // ==== TX Stream ====
        STREAM_ALLOC => {
            // Find free stream slot
            let mut i = 0usize;
            while i < MAX_STREAM_SLOTS {
                let sp = s.streams.as_mut_ptr().add(i);
                if (*sp).state == SLOT_FREE {
                    (*sp).state = SLOT_ALLOCATED;
                    (*sp).pio = NO_PIO;
                    (*sp).dma_handle = -1;
                    (*sp).push_pending = 0;
                    (*sp).dma_active = 0;
                    (*sp).program_loaded = 0;
                    (*sp).program_status = 0;
                    (*sp).instr_mask = 0;
                    (*sp).active_buf = 0;
                    (*sp).consumed_lo = 0;
                    (*sp).consumed_hi = 0;
                    (*sp).queued_units = 0;
                    (*sp).rate_q16 = 0;
                    (*sp).t0_lo = 0;
                    (*sp).t0_hi = 0;
                    return i as i32;
                }
                i += 1;
            }
            abi::answer::NO_MEMORY
        }
        STREAM_LOAD_PROGRAM => {
            let idx = slot(handle);
            if idx >= MAX_STREAM_SLOTS {
                return abi::answer::INVALID;
            }
            let sp = s.streams.as_mut_ptr().add(idx);
            if (*sp).state == SLOT_FREE || (*sp).state == SLOT_BUSY {
                return abi::answer::BUSY;
            }
            if !take_program(&mut (*sp).program, arg_bytes, data_bytes) {
                return abi::answer::INVALID;
            }
            (*sp).program_status = 1; // pending
                                      // A configured stream loads it in the next step.
            dev_wake_self(sys);
            0
        }
        STREAM_CONFIGURE => {
            // PioConfigureArgs: clock_div:u32, data_pin:u8, clock_base:u8, shift_bits:u8, pad:u8
            if arg.is_null() || arg_len < 8 {
                return abi::answer::INVALID;
            }
            let idx = slot(handle);
            if idx >= MAX_STREAM_SLOTS {
                return abi::answer::INVALID;
            }
            let sp = s.streams.as_mut_ptr().add(idx);
            if (*sp).state == SLOT_FREE {
                return abi::answer::IO_FAILED;
            }
            (*sp).clock_div = u32::from_le_bytes([*arg, *arg.add(1), *arg.add(2), *arg.add(3)]);
            (*sp).out_pin = *arg.add(4);
            (*sp).sideset_base = *arg.add(5);
            (*sp).shift_bits = *arg.add(6);
            release_pio(sys, &mut (*sp).pio);
            (*sp).pio = claim_pio(sys, 0); // default PIO0
            (*sp).sm_num = idx as u8; // SM = slot index
            (*sp).state = SLOT_READY;
            // Try to load program now if pending
            if (*sp).program_status == 1 && (*sp).program.length > 0 {
                let (origin, mask) = load_program(sys, (*sp).pio, &(*sp).program, (*sp).instr_mask);
                if origin >= 0 {
                    (*sp).instr_mask = mask;
                    (*sp).instr_origin = origin as u8;
                    // Setup pin for PIO
                    pio_pin_setup(sys, (*sp).out_pin, (*sp).pio, 2); // PullUp
                    if (*sp).sideset_base != (*sp).out_pin {
                        pio_pin_setup(sys, (*sp).sideset_base, (*sp).pio, 2);
                        // Also setup second sideset pin if sideset_bits > 1
                        if (*sp).program.sideset_bits > 1 {
                            pio_pin_setup(sys, (*sp).sideset_base.wrapping_add(1), (*sp).pio, 2);
                        }
                    }
                    configure_stream_sm(sys, &*sp, origin as u8);
                    (*sp).program_loaded = 1;
                    (*sp).program_status = 2; // loaded
                                              // Create DMA handle
                    (*sp).dma_handle = dma_handle_create(
                        sys,
                        (*sp).buf_a.as_mut_ptr() as *mut u8,
                        STREAM_BUF_WORDS * 8,
                        LEND_IN,
                    );
                } else {
                    (*sp).program_status = 3; // error
                }
            }
            0
        }
        STREAM_CAN_PUSH => {
            let idx = slot(handle);
            if idx >= MAX_STREAM_SLOTS {
                return 0;
            }
            let sp = s.streams.as_ptr().add(idx);
            if (*sp).state == SLOT_FREE {
                return 0;
            }
            if (*sp).push_pending != 0 {
                0
            } else {
                1
            }
        }
        STREAM_PUSH => {
            // `data` = the words, copied into the back buffer.
            let idx = slot(handle);
            if idx >= MAX_STREAM_SLOTS {
                return abi::answer::INVALID;
            }
            let sp = s.streams.as_mut_ptr().add(idx);
            if (*sp).state != SLOT_READY && (*sp).state != SLOT_BUSY {
                return abi::answer::IO_FAILED;
            }
            if (*sp).push_pending != 0 {
                return abi::answer::BUSY;
            }
            let bytes = data_bytes.len();
            if bytes == 0 || !bytes.is_multiple_of(4) || bytes > STREAM_BUF_WORDS * 4 {
                return abi::answer::INVALID;
            }
            let count = (bytes / 4) as u16;
            // Capture t0 on first push
            if (*sp).t0_lo == 0 && (*sp).t0_hi == 0 {
                // Get current micros via kernel_abi::timer::MICROS.
                let mut time_buf = [0u8; 8];
                let _r = (sys.provider_call)(
                    -1,
                    abi::kernel_abi::timer::MICROS,
                    time_buf.as_mut_ptr(),
                    8,
                    core::ptr::null_mut(),
                    0,
                );
                let us = u64::from_le_bytes(time_buf);
                (*sp).t0_lo = us as u32;
                (*sp).t0_hi = (us >> 32) as u32;
            }
            // A is the DMA source while `active_buf` is 0, so B is written.
            let back = if (*sp).active_buf == 0 {
                (*sp).buf_b.as_mut_ptr()
            } else {
                (*sp).buf_a.as_mut_ptr()
            };
            core::ptr::copy_nonoverlapping(data_bytes.as_ptr(), back as *mut u8, bytes);
            (*sp).queued_units = (*sp).queued_units.wrapping_add(count as u32);
            (*sp).push_pending = 1;
            (*sp).push_count = count;
            // The buffer goes to the DMA from the next step.
            dev_wake_self(sys);
            0
        }
        STREAM_FREE => {
            let idx = slot(handle);
            if idx >= MAX_STREAM_SLOTS {
                return 0;
            }
            let sp = s.streams.as_mut_ptr().add(idx);
            if (*sp).state == SLOT_FREE {
                return 0;
            }
            // Stop SM
            pio_sm_enable(sys, (*sp).pio, 1 << (*sp).sm_num, false);
            // Free DMA handle
            if (*sp).dma_handle >= 0 {
                dma_handle_free(sys, (*sp).dma_handle);
                (*sp).dma_handle = -1;
            }
            // Free instruction memory
            if (*sp).instr_mask != 0 {
                pio_instr_free(sys, (*sp).pio, (*sp).instr_mask);
                (*sp).instr_mask = 0;
            }
            release_pio(sys, &mut (*sp).pio);
            (*sp).state = SLOT_FREE;
            0
        }
        STREAM_TIME => {
            // Write StreamTime to arg: consumed_units:u64, queued_units:u32, rate_q16:u32, t0_micros:u64
            // handle < 0: caller doesn't own a stream, so return the
            // first active stream's time (documented "first active PIO
            // stream" path in kernel_abi::STREAM_TIME).
            if arg.is_null() || arg_len < 24 {
                return abi::answer::INVALID;
            }
            let idx = if handle < 0 {
                let mut found: usize = MAX_STREAM_SLOTS;
                let mut i = 0usize;
                while i < MAX_STREAM_SLOTS {
                    let sp = s.streams.as_ptr().add(i);
                    if (*sp).state != SLOT_FREE {
                        found = i;
                        break;
                    }
                    i += 1;
                }
                if found >= MAX_STREAM_SLOTS {
                    return abi::answer::NO_DEVICE;
                } // NO_DEVICE
                found
            } else {
                slot(handle)
            };
            if idx >= MAX_STREAM_SLOTS {
                return abi::answer::INVALID;
            }
            let sp = s.streams.as_ptr().add(idx);
            if (*sp).state == SLOT_FREE {
                return abi::answer::IO_FAILED;
            }
            // consumed_units (u64 LE)
            let lo = (*sp).consumed_lo.to_le_bytes();
            let hi = (*sp).consumed_hi.to_le_bytes();
            *arg = lo[0];
            *arg.add(1) = lo[1];
            *arg.add(2) = lo[2];
            *arg.add(3) = lo[3];
            *arg.add(4) = hi[0];
            *arg.add(5) = hi[1];
            *arg.add(6) = hi[2];
            *arg.add(7) = hi[3];
            // queued_units (u32 LE)
            let qb = (*sp).queued_units.to_le_bytes();
            *arg.add(8) = qb[0];
            *arg.add(9) = qb[1];
            *arg.add(10) = qb[2];
            *arg.add(11) = qb[3];
            // rate_q16 (u32 LE)
            let rb = (*sp).rate_q16.to_le_bytes();
            *arg.add(12) = rb[0];
            *arg.add(13) = rb[1];
            *arg.add(14) = rb[2];
            *arg.add(15) = rb[3];
            // t0_micros (u64 LE)
            let t0l = (*sp).t0_lo.to_le_bytes();
            let t0h = (*sp).t0_hi.to_le_bytes();
            *arg.add(16) = t0l[0];
            *arg.add(17) = t0l[1];
            *arg.add(18) = t0l[2];
            *arg.add(19) = t0l[3];
            *arg.add(20) = t0h[0];
            *arg.add(21) = t0h[1];
            *arg.add(22) = t0h[2];
            *arg.add(23) = t0h[3];
            0
        }
        PROGRAM_STATUS => {
            // Return program status for stream or cmd based on handle range
            // Stream handles are 0..MAX_STREAM_SLOTS, cmd handles offset by that
            let idx = slot(handle);
            if idx < MAX_STREAM_SLOTS {
                let sp = s.streams.as_ptr().add(idx);
                return (*sp).program_status as i32;
            }
            // Check cmd slots (handle >= 0x100 convention)
            abi::answer::INVALID
        }
        STREAM_SET_RATE => {
            if arg.is_null() || arg_len < 4 {
                return abi::answer::INVALID;
            }
            let rate = u32::from_le_bytes([*arg, *arg.add(1), *arg.add(2), *arg.add(3)]);
            let idx = slot(handle);
            if idx >= MAX_STREAM_SLOTS {
                return abi::answer::INVALID;
            }
            let sp = s.streams.as_mut_ptr().add(idx);
            (*sp).rate_q16 = rate;
            0
        }

        // ==== CMD ====
        CMD_ALLOC => {
            if arg.is_null() || arg_len < 2 {
                return abi::answer::INVALID;
            }
            let pio_idx = *arg;
            let sm_idx = *arg.add(1);
            if pio_idx > 2 || sm_idx > 3 {
                return abi::answer::INVALID;
            }
            let mut i = 0usize;
            while i < MAX_CMD_SLOTS {
                let cp = s.cmds.as_mut_ptr().add(i);
                if (*cp).state == SLOT_FREE {
                    (*cp).state = SLOT_ALLOCATED;
                    (*cp).pio = claim_pio(sys, pio_idx);
                    (*cp).sm_num = sm_idx;
                    (*cp).program_loaded = 0;
                    (*cp).program_status = 0;
                    (*cp).instr_mask = 0;
                    (*cp).dma_h_tx = -1;
                    (*cp).dma_h_rx = -1;
                    (*cp).lend_tx = -1;
                    (*cp).lend_rx = -1;
                    return i as i32;
                }
                i += 1;
            }
            abi::answer::NO_MEMORY
        }
        CMD_LOAD_PROGRAM => {
            let idx = slot(handle);
            if idx >= MAX_CMD_SLOTS {
                return abi::answer::INVALID;
            }
            let cp = s.cmds.as_mut_ptr().add(idx);
            if (*cp).state == SLOT_FREE || (*cp).state == SLOT_BUSY {
                return abi::answer::BUSY;
            }
            if !take_program(&mut (*cp).program, arg_bytes, data_bytes) {
                return abi::answer::INVALID;
            }
            (*cp).program_status = 1;
            0
        }
        CMD_CONFIGURE => {
            // PioCmdConfigureArgs: data_pin:u8, clk_pin:u8, pad:[u8;2], clock_div:u32
            if arg.is_null() || arg_len < 8 {
                return abi::answer::INVALID;
            }
            let idx = slot(handle);
            if idx >= MAX_CMD_SLOTS {
                return abi::answer::INVALID;
            }
            let cp = s.cmds.as_mut_ptr().add(idx);
            if (*cp).state == SLOT_FREE {
                return abi::answer::IO_FAILED;
            }
            (*cp).data_pin = *arg;
            (*cp).clk_pin = *arg.add(1);
            (*cp).clock_div =
                u32::from_le_bytes([*arg.add(4), *arg.add(5), *arg.add(6), *arg.add(7)]);
            (*cp).state = SLOT_READY;
            // The program is loaded, the pins and state machine set and the
            // DMA channels and lend taken by this module's own steps, a stage
            // a step (`cmd_setup_step`): together they are more than a
            // caller's step can hold on an M0+.
            if (*cp).program_status == 1 && (*cp).program.length > 0 {
                (*cp).setup = SETUP_LOAD;
                dev_wake_self(sys);
            }
            0
        }
        CMD_TRANSFER => {
            // `data` in: [tx_words u32][tx words][rx_words u32], copied into
            // the slot's scratch during the call.
            if data.is_null() || data_len < 8 {
                return abi::answer::INVALID;
            }
            let idx = slot(handle);
            if idx >= MAX_CMD_SLOTS {
                return abi::answer::INVALID;
            }
            let cp = s.cmds.as_mut_ptr().add(idx);
            if (*cp).state != SLOT_READY {
                return abi::answer::BUSY;
            }
            if (*cp).setup != SETUP_DONE {
                return abi::answer::RETRY;
            }
            if (*cp).program_loaded == 0 || (*cp).lend_tx < 0 || (*cp).lend_rx < 0 {
                return abi::answer::IO_FAILED;
            }

            let frame = data_bytes;
            let word_at = |at: usize| match frame.get(at..at + 4) {
                Some(w) => u32::from_le_bytes([w[0], w[1], w[2], w[3]]) as usize,
                None => 0,
            };
            let tx_words = word_at(0);
            let rw_off = 4 + tx_words * 4;
            if tx_words == 0 || tx_words + CMD_COUNT_WORDS > CMD_TX_WORDS || rw_off > data_len {
                return abi::answer::INVALID;
            }
            let rx_words = word_at(rw_off);
            if rx_words > CMD_RX_WORDS {
                return abi::answer::INVALID;
            }
            // The program completes the full TX→RX cycle, so at least one
            // word always comes back.
            let read_words = if rx_words > 0 { rx_words } else { 1 };

            // The TX scratch is the frame the machine pulls: the bits to
            // write and the bits to read (each less one), then the words.
            let scratch = (*cp).tx_scratch.as_mut_ptr();
            *scratch = ((tx_words << 5) - 1) as u32;
            *scratch.add(1) = ((read_words << 5) - 1) as u32;
            core::ptr::copy_nonoverlapping(
                frame.as_ptr().add(4),
                scratch.add(CMD_COUNT_WORDS) as *mut u8,
                tx_words << 2,
            );

            // Both directions on their own channels, and return without
            // waiting. RX is armed first, so its DREQ watches the FIFO
            // before the machine fills it.
            let pio = (*cp).pio;
            let tx_dreq = (pio.num << 3) + (*cp).sm_num;
            let rc = raw_dma_start(sys, (*cp).dma_h_rx, read_words as u32, tx_dreq + 4);
            if rc < 0 {
                return rc;
            }
            let rc = raw_dma_start(
                sys,
                (*cp).dma_h_tx,
                (tx_words + CMD_COUNT_WORDS) as u32,
                tx_dreq,
            );
            if rc < 0 {
                raw_dma_op(sys, (*cp).dma_h_rx, dma_channel::ABORT);
                return rc;
            }
            // Started, not finished: `CMD_POLL` copies the RX scratch out
            // once the RX channel has stopped.
            (*cp).xfer_moving_since_us = 0;
            (*cp).xfer_rx_words = rx_words as u32;
            (*cp).xfer_total = data_len as u32 + ((rx_words as u32) << 2);
            (*cp).state = SLOT_BUSY;
            // The step watches the channels and wakes the poller.
            dev_wake_self(sys);
            0
        }
        CMD_POLL => {
            // Completion of the transfer started by `CMD_TRANSFER`: `RETRY`
            // while it runs, the byte count once it has finished and its RX
            // words have been copied to `data`, 0 when nothing is in flight,
            // and `TIMED_OUT` once it has been seen moving for
            // [`XFER_LIMIT_US`] (both channels aborted, the machine
            // re-armed), or a channel's refusal.
            //
            // The RX channel alone is asked: the machine reads only after
            // it has pulled every word the TX channel feeds it, so RX
            // stopping means both have.
            use abi::answer::RETRY;
            let idx = slot(handle);
            if idx >= MAX_CMD_SLOTS {
                return abi::answer::INVALID;
            }
            let cp = s.cmds.as_mut_ptr().add(idx);
            if (*cp).state != SLOT_BUSY {
                return if (*cp).state == SLOT_READY {
                    0
                } else {
                    abi::answer::IO_FAILED
                };
            }
            let rx = raw_dma_op(sys, (*cp).dma_h_rx, dma_channel::BUSY);
            if rx < 0 {
                raw_dma_op(sys, (*cp).dma_h_tx, dma_channel::ABORT);
                rearm_cmd_sm(sys, &*cp);
                (*cp).state = SLOT_READY;
                return rx;
            }
            if rx == 1 {
                let now = dev_micros(sys);
                if (*cp).xfer_moving_since_us == 0 {
                    (*cp).xfer_moving_since_us = now.max(1);
                    return RETRY;
                }
                if now.wrapping_sub((*cp).xfer_moving_since_us) <= XFER_LIMIT_US {
                    return RETRY;
                }
                let tx = raw_dma_op(sys, (*cp).dma_h_tx, dma_channel::BUSY);
                raw_dma_op(sys, (*cp).dma_h_tx, dma_channel::ABORT);
                raw_dma_op(sys, (*cp).dma_h_rx, dma_channel::ABORT);
                rearm_cmd_sm(sys, &*cp);
                (*cp).state = SLOT_READY;
                let line = if tx == 1 {
                    b"[pio] cmd transfer timed out, tx busy".as_slice()
                } else {
                    b"[pio] cmd transfer timed out, rx busy".as_slice()
                };
                dev_log(sys, 1, line.as_ptr(), line.len());
                return abi::answer::TIMED_OUT;
            }
            (*cp).state = SLOT_READY;
            let rx_bytes = ((*cp).xfer_rx_words as usize) << 2;
            let n = if rx_bytes < data_len {
                rx_bytes
            } else {
                data_len
            };
            if n > 0 && !data.is_null() {
                core::ptr::copy_nonoverlapping((*cp).rx_scratch.as_ptr() as *const u8, data, n);
            }
            (*cp).xfer_total as i32
        }
        CMD_LEVEL => {
            let idx = slot(handle);
            if idx >= MAX_CMD_SLOTS {
                return abi::answer::INVALID;
            }
            let cp = s.cmds.as_mut_ptr().add(idx);
            if (*cp).state == SLOT_BUSY {
                return abi::answer::BUSY;
            }
            if (*cp).state != SLOT_READY {
                return abi::answer::IO_FAILED;
            }
            let mut pin = [(*cp).data_pin];
            (sys.provider_call)(
                -1,
                PIO_PIN_LEVEL,
                pin.as_mut_ptr(),
                1,
                core::ptr::null_mut(),
                0,
            )
        }
        CMD_FREE => {
            let idx = slot(handle);
            if idx >= MAX_CMD_SLOTS {
                return 0;
            }
            let cp = s.cmds.as_mut_ptr().add(idx);
            if (*cp).state == SLOT_FREE {
                return 0;
            }
            (*cp).setup = SETUP_DONE;
            pio_sm_enable(sys, (*cp).pio, 1 << (*cp).sm_num, false);
            // The channels stop before the scratch they move is taken back.
            if (*cp).dma_h_tx >= 0 {
                raw_dma_free(sys, (*cp).dma_h_tx);
                (*cp).dma_h_tx = -1;
            }
            if (*cp).dma_h_rx >= 0 {
                raw_dma_free(sys, (*cp).dma_h_rx);
                (*cp).dma_h_rx = -1;
            }
            if (*cp).lend_tx >= 0 {
                dev_lend_close(sys, (*cp).lend_tx);
                (*cp).lend_tx = -1;
            }
            if (*cp).lend_rx >= 0 {
                dev_lend_close(sys, (*cp).lend_rx);
                (*cp).lend_rx = -1;
            }
            if (*cp).instr_mask != 0 {
                pio_instr_free(sys, (*cp).pio, (*cp).instr_mask);
                (*cp).instr_mask = 0;
            }
            release_pio(sys, &mut (*cp).pio);
            (*cp).state = SLOT_FREE;
            0
        }

        // ==== RX Stream ====
        RX_STREAM_ALLOC => {
            let mut i = 0usize;
            while i < MAX_RX_SLOTS {
                let rp = s.rxs.as_mut_ptr().add(i);
                if (*rp).state == SLOT_FREE {
                    (*rp).state = SLOT_ALLOCATED;
                    (*rp).pio = NO_PIO;
                    (*rp).dma_handle = -1;
                    (*rp).dma_active = 0;
                    (*rp).pull_ready = 0;
                    (*rp).program_loaded = 0;
                    (*rp).program_status = 0;
                    (*rp).instr_mask = 0;
                    (*rp).active_buf = 0;
                    (*rp).overflow_count = 0;
                    (*rp).rate_q16 = 0;
                    return i as i32;
                }
                i += 1;
            }
            abi::answer::NO_MEMORY
        }
        RX_STREAM_LOAD_PROGRAM => {
            let idx = slot(handle);
            if idx >= MAX_RX_SLOTS {
                return abi::answer::INVALID;
            }
            let rp = s.rxs.as_mut_ptr().add(idx);
            if (*rp).state == SLOT_FREE || (*rp).state == SLOT_BUSY {
                return abi::answer::BUSY;
            }
            if !take_program(&mut (*rp).program, arg_bytes, data_bytes) {
                return abi::answer::INVALID;
            }
            (*rp).program_status = 1;
            0
        }
        RX_STREAM_CONFIGURE => {
            // PioRxConfigureArgs: clock_div:u32, in_pin:u8, sideset_base:u8, shift_bits:u8, pad:u8
            if arg.is_null() || arg_len < 8 {
                return abi::answer::INVALID;
            }
            let idx = slot(handle);
            if idx >= MAX_RX_SLOTS {
                return abi::answer::INVALID;
            }
            let rp = s.rxs.as_mut_ptr().add(idx);
            if (*rp).state == SLOT_FREE {
                return abi::answer::IO_FAILED;
            }
            (*rp).clock_div = u32::from_le_bytes([*arg, *arg.add(1), *arg.add(2), *arg.add(3)]);
            (*rp).in_pin = *arg.add(4);
            (*rp).sideset_base = *arg.add(5);
            (*rp).shift_bits = *arg.add(6);
            release_pio(sys, &mut (*rp).pio);
            (*rp).pio = claim_pio(sys, 1); // RX typically on PIO1
            (*rp).sm_num = 0;
            (*rp).state = SLOT_READY;
            // Try program load
            if (*rp).program_status == 1 && (*rp).program.length > 0 {
                let (origin, mask) = load_program(sys, (*rp).pio, &(*rp).program, (*rp).instr_mask);
                if origin >= 0 {
                    (*rp).instr_mask = mask;
                    (*rp).instr_origin = origin as u8;
                    configure_rx_sm(sys, &*rp, origin as u8);
                    (*rp).dma_handle = dma_handle_create(
                        sys,
                        (*rp).buf_a.as_mut_ptr() as *mut u8,
                        RX_BUF_WORDS * 8,
                        LEND_OUT,
                    );
                    (*rp).program_loaded = 1;
                    (*rp).program_status = 2;
                } else {
                    (*rp).program_status = 3;
                }
            }
            0
        }
        RX_STREAM_CAN_PULL => {
            let idx = slot(handle);
            if idx >= MAX_RX_SLOTS {
                return 0;
            }
            let rp = s.rxs.as_ptr().add(idx);
            if (*rp).state == SLOT_FREE {
                return 0;
            }
            if (*rp).pull_ready != 0 {
                1
            } else {
                0
            }
        }
        RX_STREAM_PULL => {
            // The captured buffer into `data`, as much as fits; the buffer
            // goes back to the DMA either way.
            let idx = slot(handle);
            if idx >= MAX_RX_SLOTS {
                return abi::answer::INVALID;
            }
            let rp = s.rxs.as_mut_ptr().add(idx);
            if (*rp).state == SLOT_FREE || (*rp).pull_ready == 0 {
                return 0;
            }
            // The DMA fills the buffer `active_buf` names; the other is done.
            let ready = if (*rp).active_buf == 0 {
                (*rp).buf_b.as_ptr()
            } else {
                (*rp).buf_a.as_ptr()
            };
            let have = (*rp).pull_count as usize * 4;
            let n = if have < data_len { have } else { data_len };
            if n > 0 && !data.is_null() {
                core::ptr::copy_nonoverlapping(ready as *const u8, data, n);
            }
            (*rp).pull_ready = 0;
            n as i32
        }
        RX_STREAM_FREE => {
            let idx = slot(handle);
            if idx >= MAX_RX_SLOTS {
                return 0;
            }
            let rp = s.rxs.as_mut_ptr().add(idx);
            if (*rp).state == SLOT_FREE {
                return 0;
            }
            pio_sm_enable(sys, (*rp).pio, 1 << (*rp).sm_num, false);
            if (*rp).dma_handle >= 0 {
                dma_handle_free(sys, (*rp).dma_handle);
                (*rp).dma_handle = -1;
            }
            if (*rp).instr_mask != 0 {
                pio_instr_free(sys, (*rp).pio, (*rp).instr_mask);
                (*rp).instr_mask = 0;
            }
            release_pio(sys, &mut (*rp).pio);
            (*rp).state = SLOT_FREE;
            0
        }
        RX_STREAM_SET_RATE => {
            if arg.is_null() || arg_len < 4 {
                return abi::answer::INVALID;
            }
            let rate = u32::from_le_bytes([*arg, *arg.add(1), *arg.add(2), *arg.add(3)]);
            let idx = slot(handle);
            if idx >= MAX_RX_SLOTS {
                return abi::answer::INVALID;
            }
            let rp = s.rxs.as_mut_ptr().add(idx);
            (*rp).rate_q16 = rate;
            0
        }

        _ => abi::answer::UNKNOWN_OP, // UNKNOWN_OP
    }
}

// ============================================================================
// PIO register address helpers (for DMA targets)
// ============================================================================

// ============================================================================
// Module ABI
// ============================================================================

fluxor_rt::module_facts! { state: PioState }

// Same figure as data, so `pack` records it in the manifest and a graph's
// state-arena demand is summable host-side.

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes, `syscalls` the kernel's syscall table, and `params`
/// the config TLV blob of `params_len` bytes (may be null when it is empty).
#[unsafe(no_mangle)]
#[link_section = ".text.module_new"]
pub unsafe extern "C" fn module_new(
    in_chan: i32,
    out_chan: i32,
    ctrl_chan: i32,
    _params: *const u8,
    _params_len: usize,
    state: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    unsafe {
        if syscalls.is_null() || state.is_null() {
            return abi::answer::INVALID;
        }
        if state_size < core::mem::size_of::<PioState>() {
            return abi::answer::NO_MEMORY;
        }

        let s = &mut *(state as *mut PioState);
        s.syscalls = syscalls as *const SyscallTable;
        s.in_chan = in_chan;
        s.out_chan = out_chan;
        s.ctrl_chan = ctrl_chan;
        s.step_count = 0;

        let sys = &*s.syscalls;
        dev_log(sys, 3, b"[pio] ready".as_ptr(), b"[pio] ready".len());
        0
    }
}

/// A command slot's setup stages (`CmdSlot::setup`).
const SETUP_DONE: u8 = 0;
const SETUP_LOAD: u8 = 1;
const SETUP_SM: u8 = 2;
const SETUP_DMA: u8 = 3;

/// Log `msg` followed by `rc`'s magnitude (the message carries the sign).
unsafe fn log_rc(sys: &SyscallTable, msg: &[u8], rc: i32) {
    let mut line = [0u8; 64];
    let n = msg.len().min(line.len() - 10);
    line[..n].copy_from_slice(&msg[..n]);
    let mut digits = [0u8; 10];
    let mut v = rc.unsigned_abs();
    let mut k = 0;
    loop {
        digits[k] = b'0' + (v % 10) as u8;
        k += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    let mut at = n;
    while k > 0 {
        k -= 1;
        line[at] = digits[k];
        at += 1;
    }
    dev_log(sys, 1, line.as_ptr(), at);
}

/// Advance a command slot's setup by one stage: load the program, then set
/// the pins and the state machine, then take the two DMA channels and lend
/// each its scratch. A transfer before the last stage is answered `RETRY`;
/// a failed load leaves the slot unusable and says so.
unsafe fn cmd_setup_step(sys: &SyscallTable, cp: *mut CmdSlot) {
    match (*cp).setup {
        SETUP_LOAD => {
            let (origin, mask) = load_program(sys, (*cp).pio, &(*cp).program, (*cp).instr_mask);
            if origin < 0 {
                (*cp).program_status = 3;
                (*cp).setup = SETUP_DONE;
                log_rc(sys, b"[pio] cmd program load refused rc=-", origin);
                return;
            }
            (*cp).instr_mask = mask;
            (*cp).instr_origin = origin as u8;
            (*cp).setup = SETUP_SM;
        }
        SETUP_SM => {
            pio_pin_setup(sys, (*cp).data_pin, (*cp).pio, 1); // PullDown for DIO
            pio_pin_setup(sys, (*cp).clk_pin, (*cp).pio, 0); // None for CLK
            configure_cmd_sm(sys, &*cp, (*cp).instr_origin);
            (*cp).setup = SETUP_DMA;
        }
        SETUP_DMA => {
            // Two raw DMA channels, TX and RX, for full-duplex gSPI, each
            // lent the scratch it moves: TX reads `tx_scratch`, RX writes
            // `rx_scratch`.
            if (*cp).dma_h_tx < 0 {
                (*cp).dma_h_tx = raw_dma_alloc(sys);
            }
            if (*cp).dma_h_rx < 0 {
                (*cp).dma_h_rx = raw_dma_alloc(sys);
            }
            if (*cp).dma_h_tx >= 0 && (*cp).lend_tx < 0 {
                let span = (*cp).tx_scratch.as_mut_ptr() as *mut u8;
                let rc = dev_lend_open(
                    sys,
                    (*cp).dma_h_tx,
                    LEND_IN,
                    CMD_LEND,
                    span,
                    CMD_TX_WORDS * 4,
                );
                if rc >= 0 {
                    (*cp).lend_tx = rc;
                } else {
                    log_rc(sys, b"[pio] cmd lend refused rc=-", rc);
                }
            }
            if (*cp).dma_h_rx >= 0 && (*cp).lend_rx < 0 {
                let span = (*cp).rx_scratch.as_mut_ptr() as *mut u8;
                let rc = dev_lend_open(
                    sys,
                    (*cp).dma_h_rx,
                    LEND_OUT,
                    CMD_LEND,
                    span,
                    CMD_RX_WORDS * 4,
                );
                if rc >= 0 {
                    (*cp).lend_rx = rc;
                } else {
                    log_rc(sys, b"[pio] cmd lend refused rc=-", rc);
                }
            }
            // From here the machine runs: it stalls at its entry on the
            // empty TX FIFO until a transfer's channels feed it.
            pio_sm_enable(sys, (*cp).pio, 1 << (*cp).sm_num, true);
            (*cp).program_loaded = 1;
            (*cp).program_status = 2;
            (*cp).setup = SETUP_DONE;
        }
        _ => {}
    }
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the instance block this module's
/// `module_new` initialised, live and exclusively this module's for the call.
#[unsafe(no_mangle)]
#[link_section = ".text.module_step"]
pub unsafe extern "C" fn module_step(state: *mut c_void) -> StepReturn {
    let s = &mut *(state as *mut PioState);
    let sys = &*s.syscalls;
    s.step_count = s.step_count.wrapping_add(1);
    let mut has_work = false;
    // Something a caller was told to call again about has changed.
    let mut notify = false;
    // Step again next pass (a command transfer in flight, a push waiting).
    let mut again = false;
    // Earliest stream DMA window, microseconds (0 = none).
    let mut next_us = 0u32;

    // ── Command slot setup, a stage a step ──
    {
        let mut i = 0usize;
        while i < MAX_CMD_SLOTS {
            let cp = s.cmds.as_mut_ptr().add(i);
            if (*cp).state != SLOT_FREE && (*cp).setup != SETUP_DONE {
                cmd_setup_step(sys, cp);
                if (*cp).setup == SETUP_DONE {
                    notify = true;
                } else {
                    has_work = true;
                }
            }
            // A transfer in flight: its poller is woken once the RX channel
            // stops, or once it has been seen moving past the limit so the
            // poll can give it up.
            if (*cp).state == SLOT_BUSY && (*cp).dma_h_rx >= 0 {
                let rx = raw_dma_op(sys, (*cp).dma_h_rx, dma_channel::BUSY);
                let since = (*cp).xfer_moving_since_us;
                if rx != 1 || (since != 0 && dev_micros(sys).wrapping_sub(since) > XFER_LIMIT_US) {
                    notify = true;
                } else {
                    again = true;
                }
            }
            i += 1;
        }
    }

    // ── TX Stream polling ──
    {
        let mut i = 0usize;
        while i < MAX_STREAM_SLOTS {
            let sp = s.streams.as_mut_ptr().add(i);

            if (*sp).state == SLOT_FREE {
                i += 1;
                continue;
            }

            // Check if DMA completed
            if (*sp).dma_active != 0 && (*sp).dma_handle >= 0 {
                if dma_handle_poll(sys, (*sp).dma_handle) {
                    // DMA done — track consumed units
                    let count = (*sp).push_count as u32;
                    let lo = (*sp).consumed_lo;
                    let hi = (*sp).consumed_hi;
                    let total = ((hi as u64) << 32) | (lo as u64);
                    let updated = total.wrapping_add(count as u64);
                    (*sp).consumed_lo = updated as u32;
                    (*sp).consumed_hi = (updated >> 32) as u32;
                    (*sp).queued_units = (*sp).queued_units.wrapping_sub(count);
                    (*sp).dma_active = 0;
                    (*sp).state = SLOT_READY;
                } else {
                    next_us = earliest(next_us, dma_us((*sp).push_count as u32, (*sp).rate_q16));
                }
            }

            // Process pending push
            if (*sp).push_pending != 0 && (*sp).dma_active == 0 && (*sp).program_loaded != 0 {
                // Swap buffers: back becomes front (DMA source)
                (*sp).active_buf ^= 1;
                (*sp).push_pending = 0;

                let count = (*sp).push_count as u32;
                // `buf_b` follows `buf_a` in the lend.
                let offset = if (*sp).active_buf == 0 {
                    0
                } else {
                    (STREAM_BUF_WORDS * 4) as u32
                };

                let tx_dreq = ((*sp).pio.num << 3) + (*sp).sm_num;

                // If DMA handle not created yet, create now
                if (*sp).dma_handle < 0 {
                    (*sp).dma_handle = dma_handle_create(
                        sys,
                        (*sp).buf_a.as_mut_ptr() as *mut u8,
                        STREAM_BUF_WORDS * 8,
                        LEND_IN,
                    );
                }
                if (*sp).dma_handle >= 0 {
                    let rc = dma_handle_start(
                        sys,
                        (*sp).dma_handle,
                        offset,
                        count,
                        tx_dreq,
                        DMA_FLAG_INCR | DMA_FLAG_SIZE_32,
                    );
                    if rc >= 0 {
                        (*sp).dma_active = 1;
                        (*sp).state = SLOT_BUSY;
                        next_us = earliest(next_us, dma_us(count, (*sp).rate_q16));
                    }
                }
                // The back buffer is free again: a refused push may retry.
                notify = true;
            }

            // Try program load if pending and now configured
            if (*sp).program_status == 1 && (*sp).state >= SLOT_READY && (*sp).program.length > 0 {
                let (origin, mask) = load_program(sys, (*sp).pio, &(*sp).program, (*sp).instr_mask);
                if origin >= 0 {
                    (*sp).instr_mask = mask;
                    (*sp).instr_origin = origin as u8;
                    pio_pin_setup(sys, (*sp).out_pin, (*sp).pio, 2);
                    if (*sp).sideset_base != (*sp).out_pin {
                        pio_pin_setup(sys, (*sp).sideset_base, (*sp).pio, 2);
                    }
                    configure_stream_sm(sys, &*sp, origin as u8);
                    (*sp).program_loaded = 1;
                    (*sp).program_status = 2;
                    if (*sp).dma_handle < 0 {
                        (*sp).dma_handle = dma_handle_create(
                            sys,
                            (*sp).buf_a.as_mut_ptr() as *mut u8,
                            STREAM_BUF_WORDS * 8,
                            LEND_IN,
                        );
                    }
                } else {
                    (*sp).program_status = 3;
                }
            }

            // A push still waiting (the program just loaded) starts next.
            if (*sp).push_pending != 0 && (*sp).dma_active == 0 && (*sp).program_loaded != 0 {
                again = true;
            }

            i += 1;
        }
    }

    // ── RX Stream polling ──
    {
        let mut i = 0usize;
        while i < MAX_RX_SLOTS {
            let rp = s.rxs.as_mut_ptr().add(i);

            if (*rp).state == SLOT_FREE || (*rp).program_loaded == 0 {
                i += 1;
                continue;
            }

            // Check DMA completion
            if (*rp).dma_active != 0
                && (*rp).dma_handle >= 0
                && dma_handle_poll(sys, (*rp).dma_handle)
            {
                // DMA buffer full
                if (*rp).pull_ready != 0 {
                    // Overflow — module hasn't read previous buffer
                    (*rp).overflow_count = (*rp).overflow_count.wrapping_add(1);
                }
                // Swap: module can now read the completed buffer
                (*rp).active_buf ^= 1;
                (*rp).pull_ready = 1;
                (*rp).pull_count = RX_BUF_WORDS as u16;
                (*rp).dma_active = 0;
                notify = true;
            }

            // Start next DMA capture if idle
            if (*rp).dma_active == 0 && (*rp).dma_handle >= 0 {
                // `buf_b` follows `buf_a` in the lend.
                let offset = if (*rp).active_buf == 0 {
                    0
                } else {
                    (RX_BUF_WORDS * 4) as u32
                };
                let rx_dreq = ((*rp).pio.num << 3) + (*rp).sm_num + 4;
                let rc = dma_handle_start(
                    sys,
                    (*rp).dma_handle,
                    offset,
                    RX_BUF_WORDS as u32,
                    rx_dreq,
                    DMA_FLAG_INCR | DMA_FLAG_SIZE_32,
                );
                if rc >= 0 {
                    (*rp).dma_active = 1;
                    (*rp).state = SLOT_BUSY;
                }
            }
            if (*rp).dma_active != 0 {
                next_us = earliest(next_us, dma_us(RX_BUF_WORDS as u32, (*rp).rate_q16));
            }

            // Try program load if pending
            if (*rp).program_status == 1 && (*rp).state >= SLOT_READY && (*rp).program.length > 0 {
                let (origin, mask) = load_program(sys, (*rp).pio, &(*rp).program, (*rp).instr_mask);
                if origin >= 0 {
                    (*rp).instr_mask = mask;
                    (*rp).instr_origin = origin as u8;
                    configure_rx_sm(sys, &*rp, origin as u8);
                    if (*rp).dma_handle < 0 {
                        (*rp).dma_handle = dma_handle_create(
                            sys,
                            (*rp).buf_a.as_mut_ptr() as *mut u8,
                            RX_BUF_WORDS * 8,
                            LEND_OUT,
                        );
                    }
                    (*rp).program_loaded = 1;
                    (*rp).program_status = 2;
                } else {
                    (*rp).program_status = 3;
                }
            }

            i += 1;
        }
    }

    // CMD slots are polled by their owners (`CMD_POLL`); the step only
    // wakes them.
    if notify {
        dev_notify_waiters(sys);
    }
    if again {
        dev_wake_self(sys);
    } else if next_us != 0 {
        dev_wake_in(sys, next_us);
    }

    // Ready on the first step: nothing is brought up before a consumer's
    // first open, and the scheduler holds this provider's consumers until
    // it reports Ready.
    if s.ready_reported == 0 {
        s.ready_reported = 1;
        return StepReturn::Ready;
    }
    if has_work {
        StepReturn::Burst
    } else {
        StepReturn::Continue
    }
}

// Wasm entry-point wrappers — no-op on non-wasm targets. See
// `crates/fluxor-rt/src/wasm_entry.rs` for the wasm32 module_init_wasm /
// module_step_wasm definitions.
fluxor_rt::wasm_entry!();
