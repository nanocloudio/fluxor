//! SD Card PIC Module
//!
//! A reference implementation of a PIC (Position-Independent Code) module for
//! reading raw data from an SD card over SPI.
//!
//! # Architecture
//!
//! This module uses a poll-based state machine architecture suitable for
//! cooperative multitasking. All operations are non-blocking and return:
//! - `0` = pending (call again)
//! - `1` = complete
//! - `<0` = error
//!
//! # State Machine Overview
//!
//! ```text
//! INIT: CLAIMING → PRECLOCKING → CMD0 → CMD8 ─┬→ V2 path (SDHC/SDXC)
//!                                              └→ V1 path (older cards)
//!
//! V2:  CMD55 → ACMD41 (retry with timer) → CMD58 → CMD9 → CSD → CMD16 → DONE
//! V1:  CMD55 → ACMD41 (retry with timer) → CMD9 → CSD → CMD16 → DONE
//!
//! READ: Start CMD17 → Wait R1 → Wait Token → Read 512 bytes → Read CRC → Done
//! ```
//!
//! # PIC Safety
//!
//! This module is designed for position-independent execution:
//! - No panicking operations (no array indexing, no unwrap)
//! - Explicit match statements (no function pointer tables)
//! - Macro-based code reuse (compile-time expansion)
//! - All syscalls through function pointer table

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{compiler_fence, Ordering};

use abi::contracts::hal::spi::{open as spi_open, transfer_start};
use abi::SyscallTable;
use fluxor_abi as abi;

// Provider contract ids (mirror kernel::module::provider::contract::*).
const HAL_SPI_CONTRACT: u32 = abi::registry::spi::ID as u32;
const TIMER_CONTRACT: u32 = abi::registry::timer::ID as u32;

// ============================================================================
// Module Parameters
// ============================================================================

/// Parameters for SD module (from YAML config).
/// Channels are passed as direct arguments to module_new.
/// Layout:
///   [0]     spi_bus: u8
///   [1]     cs_pin: u8
///   [2-3]   padding
///   [4-7]   start_block: u32
///   [8-11]  block_count: u32
#[repr(C)]
struct SdParams {
    spi_bus: u8,
    cs_pin: u8,
    _pad: [u8; 2],
    start_block: u32,
    block_count: u32,
}

use fluxor_rt::*;

// ============================================================================
// SD Protocol Constants
// ============================================================================

/// SPI clock during initialization (must be ≤400kHz per SD spec)
const INIT_FREQ: u32 = 400_000;

/// SPI clock during data transfer
const DATA_FREQ: u32 = 12_000_000;

/// Maximum attempts waiting for R1 response
const CMD_TIMEOUT: u32 = 100;

/// Data token indicating start of block data
const TOKEN_DATA: u8 = 0xFE;

/// Timeout for SPI bus claim
const CLAIM_TIMEOUT_MS: u64 = 50;

/// Window while the card is worked: neither the SPI transfer poll nor the
/// card's busy and response bytes raise an event, so the step polls them
/// again after this long.
const CARD_POLL_US: u32 = 250;

/// Telemetry emit period.
const OBS_INTERVAL_MS: u32 = 5_000;

// SD Commands
const CMD0: u8 = 0; // GO_IDLE_STATE
const CMD8: u8 = 8; // SEND_IF_COND
const CMD9: u8 = 9; // SEND_CSD
const CMD16: u8 = 16; // SET_BLOCKLEN
const CMD17: u8 = 17; // READ_SINGLE_BLOCK
const CMD24: u8 = 24; // WRITE_BLOCK
const CMD55: u8 = 55; // APP_CMD prefix
const ACMD41: u8 = 41; // SD_SEND_OP_COND (app command)
const CMD58: u8 = 58; // READ_OCR

// R1 Response bits
const R1_IDLE_STATE: u8 = 1 << 0;
const R1_ILLEGAL_COMMAND: u8 = 1 << 2;

/// SD block size (always 512 bytes)
const BLOCK_SIZE: usize = 512;

// ============================================================================
// State Machine Enums
// ============================================================================

/// SPI bus transfer state.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq)]
enum SpiXfer {
    Idle = 0,
    Pending = 1,
}

/// Command send state machine (send_cmd_poll).
///
// Idle → Selecting → SendingCmd → WaitingR1 → [ReadingExtra] → SendingDummy → Idle
#[repr(u8)]
#[derive(Clone, Copy, PartialEq)]
enum CmdState {
    Idle = 0,
    Selecting = 1,
    SendingCmd = 2,
    WaitingR1 = 3,
    ReadingExtra = 4,
    SendingDummy = 5,
}

/// Data block read state machine (read_data_block_poll).
///
// Idle → Selecting → WaitingToken → ReadingData → ReadingCrc → SendingDummy → Idle
#[repr(u8)]
#[derive(Clone, Copy, PartialEq)]
enum DataReadState {
    Idle = 0,
    Selecting = 1,
    WaitingToken = 2,
    ReadingData = 3,
    ReadingCrc = 4,
    SendingDummy = 5,
}

/// Block read state machine (read_block_poll).
///
// Idle → Selecting → SendingCmd → WaitingR1 → ReadingDataBlock → Idle
#[repr(u8)]
#[derive(Clone, Copy, PartialEq)]
enum BlockReadState {
    Idle = 0,
    Selecting = 1,
    SendingCmd = 2,
    WaitingR1 = 3,
    ReadingDataBlock = 4,
}

/// Block write state machine (write_block_poll): CMD24, the block, and the
/// card's busy period, after which the block is on the card.
///
// Idle → Selecting → SendingCmd → WaitingR1 → SendingToken → SendingData →
// SendingCrc → WaitingResponse → WaitingBusy → SendingDummy → Idle
#[repr(u8)]
#[derive(Clone, Copy, PartialEq)]
enum BlockWriteState {
    Idle = 0,
    Selecting = 1,
    SendingCmd = 2,
    WaitingR1 = 3,
    SendingToken = 4,
    SendingData = 5,
    SendingCrc = 6,
    WaitingResponse = 7,
    WaitingBusy = 8,
    SendingDummy = 9,
}

/// The longest a card may hold the line busy after a block: the write
/// timeout of the SD Physical Layer Simplified Specification (§4.6.2.2),
/// whose largest value, any card's, is 500 ms.
const WRITE_BUSY_MS: u64 = 500;

/// The one `storage.block` request the source holds.
///
/// Empty → Queued (`SUBMIT`) → Running (the step owns the read machine) →
/// Done (`REAP` takes the completion) → Empty.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq)]
enum ReqState {
    Empty = 0,
    Queued = 1,
    Running = 2,
    Done = 3,
}

/// SD card initialization state machine (SD Physical Layer Simplified Spec §4.2).
///
// ════════════════════════════════════════════════════════════════
// SD Init Phase Transitions
// ════════════════════════════════════════════════════════════════
//
// Phase               | Trigger                | Next                | Notes
// ────────────────────|────────────────────────|─────────────────────|──────────────
// Idle                | always                 | Claiming            |
// Claiming            | SPI handle acquired    | Preclocking         | 400kHz
// Preclocking         | SPI xfer started       | PreclockingWait     | ≥74 clocks
// PreclockingWait     | SPI xfer done          | Cmd0Start           |
// Cmd0Start           | send CMD0              | Cmd0Wait            |
// Cmd0Wait            | R1=0x01 (idle)         | Cmd8Start           |
// Cmd0Wait            | timeout                | Cmd0Timer → retry   | 1s timeout
// Cmd8Start           | send CMD8              | Cmd8Wait            |
// Cmd8Wait            | R1=0x01 (V2 card)      | Cmd55v2Start        |
// Cmd8Wait            | R1=0x05 (V1 card)      | Cmd55v1Start        |
// Cmd55v2Start..      | ACMD41 loop            | Cmd58Start          | ready bit set
// Cmd58Start          | send CMD58             | Cmd58Wait           | check CCS bit
// Cmd55v1Start..      | ACMD41 loop            | Cmd9Start           | ready bit set
// Cmd9Start           | send CMD9              | Cmd9Wait            |
// ReadingCsdStart     | data block read        | ReadingCsdWait      |
// Cmd16Start          | send CMD16(512)        | Cmd16Wait           | set block size
// ConfigureDataFreq   | set SPI freq           | Done                | 12MHz
// Done                | (terminal)             | —                   | card ready
//
#[repr(u8)]
#[derive(Clone, Copy, PartialEq)]
enum SdInitPhase {
    Idle = 0,
    Claiming = 1,
    Preclocking = 2,
    PreclockingWait = 3,
    // CMD0 — reset to SPI mode
    Cmd0Start = 4,
    Cmd0Wait = 5,
    Cmd0Timer = 6,
    // CMD8 — voltage check (V1 vs V2)
    Cmd8Start = 7,
    Cmd8Wait = 8,
    // V2 path (SDHC/SDXC)
    Cmd55v2Start = 9,
    Cmd55v2Wait = 10,
    Acmd41v2Start = 11,
    Acmd41v2Wait = 12,
    Acmd41v2Timer = 13,
    Cmd58Start = 14,
    Cmd58Wait = 15,
    // V1 path (older cards)
    Cmd55v1Start = 16,
    Cmd55v1Wait = 17,
    Acmd41v1Start = 18,
    Acmd41v1Wait = 19,
    Acmd41v1Timer = 20,
    // Common final sequence
    Cmd9Start = 21,
    Cmd9Wait = 22,
    ReadingCsdStart = 23,
    ReadingCsdWait = 24,
    Cmd16Start = 25,
    Cmd16Wait = 26,
    ConfigureDataFreq = 27,
    Done = 28,
}

/// Top-level module phase.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq)]
enum SdModPhase {
    Reading = 0,
    Writing = 1,
    Done = 2,
    WritingPending = 3,
}

// ============================================================================
// State Struct
// ============================================================================

#[repr(C)]
struct SdState {
    // Syscall table pointer
    syscalls: *const SyscallTable,
    spi_handle: i32,
    /// Base of this state: the SPI lends cover all of it, and a transfer
    /// names its bytes by their offset from here.
    spi_base: usize,
    /// Card-dependent multiplier (1 for SDHC, 512 for older cards)
    cdv: u32,

    // SPI transfer state
    spi_state: SpiXfer,

    // Command state (send_cmd_poll)
    cmd_state: CmdState,
    cmd_release: u8,
    cmd_extra_count: u8,
    cmd_extra_idx: u8,
    cmd_buf: [u8; 6],
    cmd_response: u8,
    cmd_attempts: u8,
    cmd_start_ms_lo: u32,
    cmd_start_ms_hi: u32,
    cmd_extra: [u8; 4],
    r1_buf: [u8; 1],
    _pad1: [u8; 3],

    // Data block read state
    rd_state: DataReadState,
    rd_attempts_lo: u8,
    rd_attempts_hi: u8,
    _pad3: u8,
    /// Landing buffer of the data block read in flight.
    rd_buf: *mut u8,
    crc_buf: [u8; 2],
    /// The card's R1 byte of the last read it refused, for the log.
    rb_r1: u8,
    _pad4: u8,

    // Block read state
    rb_state: BlockReadState,
    rb_attempts: u8,
    rb_addr: u32,
    /// Landing buffer of the block read in flight.
    rb_buf: *mut u8,

    // Init state
    init_state: SdInitPhase,
    init_retry: u8,
    init_preclk_count: u8,
    _pad6: u8,
    init_start_ms_lo: u32,
    init_start_ms_hi: u32,

    // Module state
    mod_state: SdModPhase,
    /// SPI bus number (stored for TLV v2)
    spi_bus: u8,
    /// Pending write offset into block_buf
    pending_offset: u16,
    out_chan: i32,
    /// Cumulative full blocks delivered, emitted every `OBS_INTERVAL_MS`.
    blocks_read: u32,
    /// When the telemetry was last emitted (low 32 bits of the ms clock).
    obs_at_ms: u32,
    start_block: u32,
    block_count: u32,
    current_block: u32,
    /// The block a `storage.block` `READ_STREAM` restarts the stream at,
    /// while `seek_pending` is set.
    seek_block: u32,
    /// CS pin number (stored for TLV v2)
    cs_pin: u8,
    /// A `READ_STREAM` is waiting for the stream to take it.
    seek_pending: u8,
    /// 1 when this step found the output full: its drain wakes the step.
    out_blocked: u8,
    _pad5: u8,
    /// Timer handle for init retry delays (handle-based timer API)
    timer_handle: i32,

    /// The `storage.block` request in flight (queue depth 1).
    req_state: ReqState,
    /// `op::*` of the request.
    req_op: u8,
    _pad7: [u8; 2],
    /// Completion status once `req_state` is `Done`.
    req_status: i32,
    /// Request tag, little-endian halves (the state carries no 8-aligned
    /// field).
    req_tag_lo: u32,
    req_tag_hi: u32,
    /// Card address of the block the request reads.
    req_addr: u32,
    /// A read's buffer, borrowed from its consumer's lend until the block
    /// has landed in it; null when nothing is borrowed.
    req_buf: *mut u8,
    /// The port reference the request came through and its lend's cookie:
    /// the borrow `req_buf` is given back under.
    req_session: i32,
    req_lend: u32,

    // Block write state
    wb_state: BlockWriteState,
    _pad8: u8,
    wb_attempts: u16,
    /// What the write sends besides the block: the gap byte and start token,
    /// then the (unchecked, SPI mode) CRC.
    wb_token: [u8; 2],
    wb_crc: [u8; 2],

    // Buffers (at end for alignment)
    block_buf: [u8; BLOCK_SIZE],
    csd_buf: [u8; BLOCK_SIZE],
    /// Landing buffer for requested reads, copied to the caller only when the
    /// whole block has arrived intact.
    req_data: [u8; BLOCK_SIZE],
    /// What a transfer that neither sends nor keeps bytes clocks in.
    spi_sink: [u8; SPI_SINK],
}

/// Longest transfer that neither sends nor keeps bytes (the 74+ wake-up
/// clocks).
const SPI_SINK: usize = 64;

/// The SPI lends over this state: one the provider reads (transmit), one it
/// writes (receive).
const SPI_LEND_TX: u32 = 1;
const SPI_LEND_RX: u32 = 2;

impl SdState {
    fn init(&mut self, syscalls: *const SyscallTable) {
        self.syscalls = syscalls;
        self.spi_handle = -1;
        self.cdv = 512;
        self.spi_state = SpiXfer::Idle;
        self.cmd_state = CmdState::Idle;
        self.cmd_release = 0;
        self.cmd_extra_count = 0;
        self.cmd_extra_idx = 0;
        self.cmd_buf = [0; 6];
        self.cmd_response = 0xFF;
        self.cmd_attempts = 0;
        self.cmd_start_ms_lo = 0;
        self.cmd_start_ms_hi = 0;
        self.cmd_extra = [0xFF; 4];
        self.r1_buf = [0xFF];
        self._pad1 = [0; 3];
        self.rd_state = DataReadState::Idle;
        self.rd_attempts_lo = 0;
        self.rd_attempts_hi = 0;
        self._pad3 = 0;
        self.rd_buf = ptr::null_mut();
        self.crc_buf = [0xFF; 2];
        self.rb_r1 = 0;
        self._pad4 = 0;
        self.rb_state = BlockReadState::Idle;
        self.rb_attempts = 0;
        self.rb_addr = 0;
        self.rb_buf = ptr::null_mut();
        self.req_state = ReqState::Empty;
        self.req_op = 0;
        self._pad7 = [0; 2];
        self.req_status = 0;
        self.req_tag_lo = 0;
        self.req_tag_hi = 0;
        self.req_addr = 0;
        self.req_buf = ptr::null_mut();
        self.req_session = -1;
        self.req_lend = 0;
        self.wb_state = BlockWriteState::Idle;
        self._pad8 = 0;
        self.wb_attempts = 0;
        self.wb_token = [0xFF, TOKEN_DATA];
        self.wb_crc = [0xFF, 0xFF];
        self.init_state = SdInitPhase::Idle;
        self.init_retry = 0;
        self.init_preclk_count = 0;
        self._pad6 = 0;
        self.init_start_ms_lo = 0;
        self.init_start_ms_hi = 0;
        self.mod_state = SdModPhase::Reading;
        self.spi_bus = 0;
        self.pending_offset = 0;
        self.cs_pin = 5; // default CS pin
        self.seek_pending = 0;
        self.out_blocked = 0;
        self._pad5 = 0;
        self.timer_handle = -1;
        self.out_chan = -1;
        self.blocks_read = 0;
        self.obs_at_ms = 0;
        self.start_block = 0;
        self.block_count = 0;
        self.current_block = 0;
        self.seek_block = 0;
    }

    #[inline(always)]
    unsafe fn sys(&self) -> &SyscallTable {
        &*self.syscalls
    }
}

// ============================================================================
// Parameter Definitions
// ============================================================================

mod params_def {
    use super::SdState;

    use super::{p_u32, p_u8};

    fluxor_rt::define_params! {
        SdState;

        1, spi_bus, u8, 0
            => |s, d, len| { s.spi_bus = p_u8(d, len, 0, 0); };

        2, cs_pin, u8, 5
            => |s, d, len| { s.cs_pin = p_u8(d, len, 0, 5); };

        3, start_block, u32, 0
            => |s, d, len| { s.start_block = p_u32(d, len, 0, 0); };

        4, block_count, u32, 0
            => |s, d, len| { s.block_count = p_u32(d, len, 0, 0); };
    }
}

// ============================================================================
// PIC-Safe Macros
// ============================================================================
//
// These macros provide code reuse without runtime dispatch. They expand to
// explicit control flow at compile time, avoiding any panic-generating code.

/// Wait for send_cmd_poll to complete.
/// On error: sets init_state to SdInitPhase::Idle and returns -1.
/// On done: executes $on_done block.
/// On pending: returns 0.
macro_rules! wait_cmd {
    ($s:expr, $on_done:expr) => {{
        let res = send_cmd_poll($s);
        if res < 0 {
            $s.init_state = SdInitPhase::Idle;
            return abi::answer::FAILED;
        }
        if res > 0 {
            $on_done
        }
        return 0;
    }};
}

/// Wait for send_cmd_poll, then transition to next state.
/// Simpler form for commands with no special handling.
macro_rules! wait_cmd_then {
    ($s:expr, $next:expr) => {{
        let res = send_cmd_poll($s);
        if res < 0 {
            $s.init_state = SdInitPhase::Idle;
            return abi::answer::FAILED;
        }
        if res > 0 {
            $s.init_state = $next;
            continue;
        }
        return 0;
    }};
}

/// Wait for SPI transfer to complete.
/// On error: sets init_state to SdInitPhase::Idle and returns -1.
/// On done: executes $on_done block.
/// On pending: returns 0.
macro_rules! wait_xfer {
    ($s:expr, $on_done:expr) => {{
        let res = spi_transfer_poll($s);
        if res < 0 {
            $s.init_state = SdInitPhase::Idle;
            return abi::answer::FAILED;
        }
        if res > 0 {
            $on_done
        }
        return 0;
    }};
}

/// Wait for timer handle, then increment retry counter and go to retry state.
macro_rules! wait_timer {
    ($s:expr, $retry_state:expr) => {{
        // handle_poll returns POLL_IN (0x01) when timer expired, 0 when pending
        if dev_handle_poll($s.sys(), $s.timer_handle, 0x01) == 0 {
            return 0;
        }
        $s.init_retry += 1;
        $s.init_state = $retry_state;
        continue;
    }};
}

/// Set timer handle delay. If successful, transition to timer state.
/// If timer_set fails, increment retry and go to retry state.
macro_rules! try_start_timer {
    ($s:expr, $delay_ms:expr, $timer_state:expr, $retry_state:expr) => {{
        let mut ms_buf = ($delay_ms as u32).to_le_bytes();
        if ($s.sys().provider_call)(
            $s.timer_handle,
            abi::registry::timer::SET,
            ms_buf.as_mut_ptr(),
            4,
            core::ptr::null_mut(),
            0,
        ) == 0
        {
            $s.init_state = $timer_state;
            return 0;
        }
        $s.init_retry += 1;
        $s.init_state = $retry_state;
        continue;
    }};
}

/// Start a command and transition to wait state.
macro_rules! start_cmd {
    ($s:expr, $cmd:expr, $arg:expr, $crc:expr, $release:expr, $extra:expr, $next:expr) => {{
        send_cmd_start($s, $cmd, $arg, $crc, $release, $extra);
        $s.init_state = $next;
        continue;
    }};
}

/// Fail initialization with error.
macro_rules! fail {
    ($s:expr) => {{
        $s.init_state = SdInitPhase::Idle;
        return abi::answer::FAILED;
    }};
}

// ============================================================================
// Helper Functions
// ============================================================================

#[inline(always)]
fn store_ms(lo: &mut u32, hi: &mut u32, ms: u64) {
    *lo = ms as u32;
    *hi = (ms >> 32) as u32;
}

#[inline(always)]
fn load_ms(lo: u32, hi: u32) -> u64 {
    (lo as u64) | ((hi as u64) << 32)
}

#[inline(always)]
unsafe fn millis(s: &SdState) -> u64 {
    dev_millis(s.sys())
}

#[inline(always)]
unsafe fn deselect(s: &SdState) {
    let mut lvl = [1u8];
    (s.sys().provider_call)(
        s.spi_handle,
        abi::registry::spi::SET_CS,
        lvl.as_mut_ptr(),
        1,
        core::ptr::null_mut(),
        0,
    );
}

#[inline(always)]
unsafe fn release(s: &SdState) {
    (s.sys().provider_call)(
        s.spi_handle,
        abi::registry::spi::END,
        core::ptr::null_mut(),
        0,
        core::ptr::null_mut(),
        0,
    );
}

#[inline(always)]
unsafe fn log_info(s: &SdState, msg: &[u8]) {
    dev_log(s.sys(), 3, msg.as_ptr(), msg.len());
}

/// Claim SPI bus, begin transaction, and assert CS.
/// Returns: 1 = success, 0 = pending, -1 = timeout/error
unsafe fn claim_begin_select(s: &mut SdState, start_ms: u64) -> i32 {
    let mut timeout = 0u32.to_le_bytes();
    if (s.sys().provider_call)(
        s.spi_handle,
        abi::registry::spi::CLAIM,
        timeout.as_mut_ptr(),
        4,
        core::ptr::null_mut(),
        0,
    ) == 0
    {
        if (s.sys().provider_call)(
            s.spi_handle,
            abi::registry::spi::BEGIN,
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
            0,
        ) < 0
        {
            return abi::answer::FAILED;
        }
        let mut lvl = [0u8];
        (s.sys().provider_call)(
            s.spi_handle,
            abi::registry::spi::SET_CS,
            lvl.as_mut_ptr(),
            1,
            core::ptr::null_mut(),
            0,
        );
        return 1;
    }
    if millis(s).wrapping_sub(start_ms) >= CLAIM_TIMEOUT_MS {
        return abi::answer::FAILED;
    }
    0
}

// ============================================================================
// SPI Transfer Layer
// ============================================================================

/// Start one transfer: `tx` sent (with `rx` null), or `rx` received while
/// 0xFF is sent (with `tx` null), or with both null `len` dummy bytes
/// clocked. Every buffer lies in this state, lent on the SPI handle.
unsafe fn spi_transfer_start(s: &mut SdState, tx: *const u8, rx: *mut u8, len: usize) -> bool {
    let (lend, at) = if !tx.is_null() {
        (SPI_LEND_TX, tx as usize)
    } else if !rx.is_null() {
        (SPI_LEND_RX, rx as usize)
    } else {
        if len > SPI_SINK {
            return false;
        }
        (SPI_LEND_RX, s.spi_sink.as_ptr() as usize)
    };
    let Some(offset) = at.checked_sub(s.spi_base) else {
        return false;
    };
    let mut args = transfer_start::encode(lend, offset as u32, len as u32, 0xFF);
    if (s.sys().provider_call)(
        s.spi_handle,
        abi::registry::spi::TRANSFER_START,
        args.as_mut_ptr(),
        args.len(),
        core::ptr::null_mut(),
        0,
    ) < 0
    {
        return false;
    }
    s.spi_state = SpiXfer::Pending;
    true
}

/// Poll for multi-byte SPI transfer completion.
/// Returns: 0 = pending, 1 = done, -1 = error
///
/// Includes compiler_fence(Acquire) on completion because the kernel's
/// poll syscall doesn't take the RX pointer, so the compiler can't see
/// that the buffer was modified by DMA.
unsafe fn spi_transfer_poll(s: &mut SdState) -> i32 {
    if s.spi_state == SpiXfer::Idle {
        return abi::answer::FAILED;
    }
    // Bounded tight polling
    for _ in 0..8 {
        let res = (s.sys().provider_call)(
            s.spi_handle,
            abi::registry::spi::TRANSFER_POLL,
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
            0,
        );
        if res < 0 {
            s.spi_state = SpiXfer::Idle;
            return abi::answer::FAILED;
        }
        if res > 0 {
            compiler_fence(Ordering::Acquire);
            s.spi_state = SpiXfer::Idle;
            return 1;
        }
    }
    0
}

/// Poll for single-byte SPI transfer, returning byte in result.
/// Returns: <0 = error, 0 = pending, 0x100..0x1FF = done + byte value
unsafe fn spi_poll_byte(s: &mut SdState) -> i32 {
    if s.spi_state == SpiXfer::Idle {
        return abi::answer::FAILED;
    }
    for _ in 0..8 {
        let res = (s.sys().provider_call)(
            s.spi_handle,
            abi::registry::spi::POLL_BYTE,
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
            0,
        );
        if res < 0 {
            s.spi_state = SpiXfer::Idle;
            return res;
        }
        if res >= 0x100 {
            s.spi_state = SpiXfer::Idle;
            return res;
        }
    }
    0
}

/// Poll if pending, otherwise start a 1-byte read.
/// Returns: <0 = error, 0 = pending, 0x100..0x1FF = done + byte value
unsafe fn poll_or_start_byte(s: &mut SdState) -> i32 {
    if s.spi_state == SpiXfer::Pending {
        return spi_poll_byte(s);
    }
    let r1_ptr = s.r1_buf.as_mut_ptr();
    if !spi_transfer_start(s, ptr::null(), r1_ptr, 1) {
        return abi::answer::FAILED;
    }
    0
}

// ============================================================================
// Command Layer (send_cmd)
// ============================================================================

unsafe fn send_cmd_start(
    s: &mut SdState,
    cmd: u8,
    arg: u32,
    crc: u8,
    release: bool,
    extra_bytes: u8,
) {
    s.cmd_buf = [
        0x40 | cmd,
        (arg >> 24) as u8,
        (arg >> 16) as u8,
        (arg >> 8) as u8,
        arg as u8,
        crc | 0x01,
    ];
    s.cmd_release = if release { 1 } else { 0 };
    s.cmd_extra_count = if extra_bytes > 4 { 4 } else { extra_bytes };
    s.cmd_extra_idx = 0;
    s.cmd_extra = [0xFF; 4];
    s.cmd_response = 0xFF;
    s.cmd_attempts = 0;
    let ms = millis(s);
    store_ms(&mut s.cmd_start_ms_lo, &mut s.cmd_start_ms_hi, ms);
    s.cmd_state = CmdState::Selecting;
}

/// Poll command completion.
/// Returns: 0 = pending, 1 = done (r1 in cmd_response), -1 = error
unsafe fn send_cmd_poll(s: &mut SdState) -> i32 {
    loop {
        match s.cmd_state {
            CmdState::Idle => return abi::answer::FAILED,

            CmdState::Selecting => {
                let start_ms = load_ms(s.cmd_start_ms_lo, s.cmd_start_ms_hi);
                let claim_res = claim_begin_select(s, start_ms);
                if claim_res > 0 {
                    let cmd_ptr = s.cmd_buf.as_ptr();
                    if !spi_transfer_start(s, cmd_ptr, ptr::null_mut(), 6) {
                        s.cmd_state = CmdState::Idle;
                        return abi::answer::FAILED;
                    }
                    s.cmd_state = CmdState::SendingCmd;
                    continue;
                }
                if claim_res < 0 {
                    s.cmd_state = CmdState::Idle;
                    return abi::answer::FAILED;
                }
                return 0;
            }

            CmdState::SendingCmd => {
                let res = spi_transfer_poll(s);
                if res < 0 {
                    s.cmd_state = CmdState::Idle;
                    return abi::answer::FAILED;
                }
                if res > 0 {
                    s.cmd_attempts = 0;
                    s.cmd_state = CmdState::WaitingR1;
                    continue;
                }
                return 0;
            }

            CmdState::WaitingR1 => {
                let res = poll_or_start_byte(s);
                if res < 0 {
                    s.cmd_state = CmdState::Idle;
                    return abi::answer::FAILED;
                }
                if res >= 0x100 {
                    s.cmd_response = (res & 0xFF) as u8;
                    // Valid R1 has bit 7 clear
                    if s.cmd_response & 0x80 == 0 {
                        if s.cmd_extra_count > 0 {
                            s.cmd_extra_idx = 0;
                            s.cmd_state = CmdState::ReadingExtra;
                            continue;
                        }
                        if s.cmd_release != 0 {
                            deselect(s);
                            if !spi_transfer_start(s, ptr::null(), ptr::null_mut(), 1) {
                                s.cmd_state = CmdState::Idle;
                                return abi::answer::FAILED;
                            }
                            s.cmd_state = CmdState::SendingDummy;
                            continue;
                        }
                        s.cmd_state = CmdState::Idle;
                        return 1;
                    }
                    // Still waiting for valid R1
                    if s.cmd_attempts >= CMD_TIMEOUT as u8 {
                        deselect(s);
                        release(s);
                        s.cmd_state = CmdState::Idle;
                        return abi::answer::FAILED;
                    }
                    s.cmd_attempts += 1;
                }
                return 0;
            }

            CmdState::ReadingExtra => {
                let res = poll_or_start_byte(s);
                if res < 0 {
                    s.cmd_state = CmdState::Idle;
                    return abi::answer::FAILED;
                }
                if res >= 0x100 {
                    let idx = s.cmd_extra_idx as usize;
                    if idx < 4 {
                        s.cmd_extra[idx] = (res & 0xFF) as u8;
                    }
                    s.cmd_extra_idx += 1;
                    if s.cmd_extra_idx >= s.cmd_extra_count {
                        deselect(s);
                        if !spi_transfer_start(s, ptr::null(), ptr::null_mut(), 1) {
                            s.cmd_state = CmdState::Idle;
                            return abi::answer::FAILED;
                        }
                        s.cmd_state = CmdState::SendingDummy;
                        continue;
                    }
                }
                return 0;
            }

            CmdState::SendingDummy => {
                let res = spi_transfer_poll(s);
                if res < 0 {
                    s.cmd_state = CmdState::Idle;
                    return abi::answer::FAILED;
                }
                if res > 0 {
                    release(s);
                    s.cmd_state = CmdState::Idle;
                    if s.cmd_response == 0xFF {
                        return abi::answer::FAILED;
                    }
                    return 1;
                }
                return 0;
            }
        }
    }
}

// ============================================================================
// Data Block Layer (read_data_block)
// ============================================================================

unsafe fn read_data_block_start(s: &mut SdState, buf: *mut u8, selected: bool) {
    s.rd_buf = buf;
    s.rd_attempts_lo = 0;
    s.rd_attempts_hi = 0;
    if selected {
        s.rd_state = DataReadState::WaitingToken;
    } else {
        let ms = millis(s);
        s.cmd_start_ms_lo = ms as u32;
        s.cmd_start_ms_hi = (ms >> 32) as u32;
        s.rd_state = DataReadState::Selecting;
    }
}

#[inline(always)]
fn get_rd_buf(s: &SdState) -> *mut u8 {
    s.rd_buf
}

#[inline(always)]
fn get_rd_attempts(s: &SdState) -> u16 {
    (s.rd_attempts_lo as u16) | ((s.rd_attempts_hi as u16) << 8)
}

#[inline(always)]
fn set_rd_attempts(s: &mut SdState, v: u16) {
    s.rd_attempts_lo = v as u8;
    s.rd_attempts_hi = (v >> 8) as u8;
}

/// Poll data block read.
/// Returns: 0 = pending, 1 = done, -1 = error
unsafe fn read_data_block_poll(s: &mut SdState) -> i32 {
    loop {
        match s.rd_state {
            DataReadState::Idle => return abi::answer::FAILED,

            DataReadState::Selecting => {
                let start_ms = load_ms(s.cmd_start_ms_lo, s.cmd_start_ms_hi);
                let claim_res = claim_begin_select(s, start_ms);
                if claim_res > 0 {
                    set_rd_attempts(s, 0);
                    s.rd_state = DataReadState::WaitingToken;
                    continue;
                }
                if claim_res < 0 {
                    s.rd_state = DataReadState::Idle;
                    return abi::answer::FAILED;
                }
                return 0;
            }

            DataReadState::WaitingToken => {
                let res = poll_or_start_byte(s);
                if res < 0 {
                    s.rd_state = DataReadState::Idle;
                    return abi::answer::FAILED;
                }
                if res >= 0x100 {
                    if (res & 0xFF) as u8 == TOKEN_DATA {
                        let buf = get_rd_buf(s);
                        if !spi_transfer_start(s, ptr::null(), buf, BLOCK_SIZE) {
                            s.rd_state = DataReadState::Idle;
                            return abi::answer::FAILED;
                        }
                        s.rd_state = DataReadState::ReadingData;
                        return 0;
                    }
                    let attempts = get_rd_attempts(s);
                    if attempts >= 1000 {
                        deselect(s);
                        release(s);
                        s.rd_state = DataReadState::Idle;
                        return abi::answer::FAILED;
                    }
                    set_rd_attempts(s, attempts + 1);
                }
                return 0;
            }

            DataReadState::ReadingData => {
                let res = spi_transfer_poll(s);
                if res < 0 {
                    s.rd_state = DataReadState::Idle;
                    return abi::answer::FAILED;
                }
                if res > 0 {
                    let crc_ptr = s.crc_buf.as_mut_ptr();
                    if !spi_transfer_start(s, ptr::null(), crc_ptr, 2) {
                        s.rd_state = DataReadState::Idle;
                        return abi::answer::FAILED;
                    }
                    s.rd_state = DataReadState::ReadingCrc;
                    return 0;
                }
                return 0;
            }

            DataReadState::ReadingCrc => {
                let res = spi_transfer_poll(s);
                if res < 0 {
                    s.rd_state = DataReadState::Idle;
                    return abi::answer::FAILED;
                }
                if res > 0 {
                    deselect(s);
                    if !spi_transfer_start(s, ptr::null(), ptr::null_mut(), 1) {
                        s.rd_state = DataReadState::Idle;
                        return abi::answer::FAILED;
                    }
                    s.rd_state = DataReadState::SendingDummy;
                    return 0;
                }
                return 0;
            }

            DataReadState::SendingDummy => {
                let res = spi_transfer_poll(s);
                if res < 0 {
                    s.rd_state = DataReadState::Idle;
                    return abi::answer::FAILED;
                }
                if res > 0 {
                    release(s);
                    s.rd_state = DataReadState::Idle;
                    return 1;
                }
                return 0;
            }
        }
    }
}

// ============================================================================
// Block Read Layer (read_block)
// ============================================================================

/// The CMD17 argument for logical block `lba`: a block number on a
/// block-addressed card (`cdv` 1), a byte offset on a byte-addressed one
/// (`cdv` 512). `None` when the card's 32-bit argument cannot name the block.
fn card_address(lba: u64, cdv: u32) -> Option<u32> {
    u32::try_from(lba.checked_mul(u64::from(cdv))?).ok()
}

/// Start a read of logical block `block` into `buf`. False, with nothing
/// started, when the card cannot address the block.
unsafe fn read_block_start(s: &mut SdState, block: u64, buf: *mut u8) -> bool {
    match card_address(block, s.cdv) {
        Some(addr) => {
            read_addr_start(s, addr, buf);
            true
        }
        None => false,
    }
}

unsafe fn read_addr_start(s: &mut SdState, addr: u32, buf: *mut u8) {
    s.rb_r1 = 0;
    s.rb_buf = buf;
    s.rb_addr = addr;
    s.cmd_buf = [
        0x40 | CMD17,
        (s.rb_addr >> 24) as u8,
        (s.rb_addr >> 16) as u8,
        (s.rb_addr >> 8) as u8,
        s.rb_addr as u8,
        0x01,
    ];
    let ms = millis(s);
    s.cmd_start_ms_lo = ms as u32;
    s.cmd_start_ms_hi = (ms >> 32) as u32;
    s.rb_state = BlockReadState::Selecting;
}

#[inline(always)]
fn get_rb_buf(s: &SdState) -> *mut u8 {
    s.rb_buf
}

/// Signal end-of-stream on `blocks`: the channel reports `POLL_HUP` once its
/// data drains, which is what a finished module's channels report. The
/// source itself keeps running.
unsafe fn end_stream(s: &SdState) {
    if s.out_chan >= 0 {
        dev_channel_set_hup(s.sys(), s.out_chan);
    }
}

/// Poll block read.
/// Returns: 0 = pending, 1 = done, negative = error
/// Errors: `TIMED_OUT` when the bus claim or the card's R1 never came,
///   `IO_FAILED` when a transfer failed or the card answered an error (its R1 in
///   `rb_r1`), `INVALID` for a block the card cannot address, `FAILED` when
///   no read is in flight.
unsafe fn read_block_poll(s: &mut SdState) -> i32 {
    loop {
        match s.rb_state {
            BlockReadState::Idle => return abi::answer::FAILED,

            BlockReadState::Selecting => {
                let start_ms = load_ms(s.cmd_start_ms_lo, s.cmd_start_ms_hi);
                let claim_res = claim_begin_select(s, start_ms);
                if claim_res > 0 {
                    let cmd_ptr = s.cmd_buf.as_ptr();
                    if !spi_transfer_start(s, cmd_ptr, ptr::null_mut(), 6) {
                        s.rb_state = BlockReadState::Idle;
                        return abi::answer::IO_FAILED; // claim ok but CMD17 transfer start failed
                    }
                    s.rb_state = BlockReadState::SendingCmd;
                    continue;
                }
                if claim_res < 0 {
                    s.rb_state = BlockReadState::Idle;
                    return abi::answer::TIMED_OUT; // SPI claim timeout
                }
                return 0;
            }

            BlockReadState::SendingCmd => {
                let res = spi_transfer_poll(s);
                if res < 0 {
                    s.rb_state = BlockReadState::Idle;
                    return abi::answer::IO_FAILED; // CMD17 SPI transfer error
                }
                if res > 0 {
                    s.rb_attempts = 0;
                    s.rb_state = BlockReadState::WaitingR1;
                    continue;
                }
                return 0;
            }

            BlockReadState::WaitingR1 => {
                let res = poll_or_start_byte(s);
                if res < 0 {
                    s.rb_state = BlockReadState::Idle;
                    return abi::answer::IO_FAILED; // R1 poll byte error
                }
                if res >= 0x100 {
                    s.cmd_response = (res & 0xFF) as u8;
                    if s.cmd_response & 0x80 == 0 {
                        if s.cmd_response != 0 {
                            deselect(s);
                            release(s);
                            s.rb_state = BlockReadState::Idle;
                            s.rb_r1 = s.cmd_response; // stash R1 for logging
                            return abi::answer::IO_FAILED; // R1 error (non-zero response)
                        }
                        let buf = get_rb_buf(s);
                        read_data_block_start(s, buf, true);
                        s.rb_state = BlockReadState::ReadingDataBlock;
                        continue;
                    }
                    if s.rb_attempts >= CMD_TIMEOUT as u8 {
                        deselect(s);
                        release(s);
                        s.rb_state = BlockReadState::Idle;
                        return abi::answer::TIMED_OUT; // R1 timeout (100 attempts)
                    }
                    s.rb_attempts += 1;
                }
                return 0;
            }

            BlockReadState::ReadingDataBlock => {
                let res = read_data_block_poll(s);
                if res < 0 {
                    s.rb_state = BlockReadState::Idle;
                    return abi::answer::IO_FAILED; // data block read error
                }
                if res > 0 {
                    s.rb_state = BlockReadState::Idle;
                    return 1;
                }
                return 0;
            }
        }
    }
}

// ============================================================================
// Block Write Layer (write_block)
// ============================================================================

/// Start a write of `req_data` to card address `addr`.
unsafe fn write_addr_start(s: &mut SdState, addr: u32) {
    s.cmd_buf = [
        0x40 | CMD24,
        (addr >> 24) as u8,
        (addr >> 16) as u8,
        (addr >> 8) as u8,
        addr as u8,
        0x01,
    ];
    let ms = millis(s);
    store_ms(&mut s.cmd_start_ms_lo, &mut s.cmd_start_ms_hi, ms);
    s.wb_attempts = 0;
    s.wb_state = BlockWriteState::Selecting;
}

/// End a write that failed after the card was selected.
unsafe fn write_abort(s: &mut SdState, rc: i32) -> i32 {
    deselect(s);
    release(s);
    s.wb_state = BlockWriteState::Idle;
    rc
}

/// Poll the block write.
/// Returns: 0 = pending, 1 = on the card, negative = failed.
unsafe fn write_block_poll(s: &mut SdState) -> i32 {
    loop {
        match s.wb_state {
            BlockWriteState::Idle => return abi::answer::FAILED,

            BlockWriteState::Selecting => {
                let start_ms = load_ms(s.cmd_start_ms_lo, s.cmd_start_ms_hi);
                let claim = claim_begin_select(s, start_ms);
                if claim > 0 {
                    let cmd = s.cmd_buf.as_ptr();
                    if !spi_transfer_start(s, cmd, ptr::null_mut(), 6) {
                        return write_abort(s, abi::answer::IO_FAILED);
                    }
                    s.wb_state = BlockWriteState::SendingCmd;
                    continue;
                }
                if claim < 0 {
                    s.wb_state = BlockWriteState::Idle;
                    return abi::answer::TIMED_OUT;
                }
                return 0;
            }

            BlockWriteState::SendingCmd => {
                let res = spi_transfer_poll(s);
                if res < 0 {
                    return write_abort(s, abi::answer::IO_FAILED);
                }
                if res > 0 {
                    s.wb_attempts = 0;
                    s.wb_state = BlockWriteState::WaitingR1;
                    continue;
                }
                return 0;
            }

            BlockWriteState::WaitingR1 => {
                let res = poll_or_start_byte(s);
                if res < 0 {
                    return write_abort(s, abi::answer::IO_FAILED);
                }
                if res >= 0x100 {
                    let r1 = (res & 0xFF) as u8;
                    if r1 & 0x80 == 0 {
                        if r1 != 0 {
                            return write_abort(s, abi::answer::IO_FAILED);
                        }
                        // One byte of gap, then the start token.
                        let tok = s.wb_token.as_ptr();
                        if !spi_transfer_start(s, tok, ptr::null_mut(), 2) {
                            return write_abort(s, abi::answer::IO_FAILED);
                        }
                        s.wb_state = BlockWriteState::SendingToken;
                        return 0;
                    }
                    if s.wb_attempts >= CMD_TIMEOUT as u16 {
                        return write_abort(s, abi::answer::TIMED_OUT);
                    }
                    s.wb_attempts += 1;
                }
                return 0;
            }

            BlockWriteState::SendingToken => {
                let res = spi_transfer_poll(s);
                if res < 0 {
                    return write_abort(s, abi::answer::IO_FAILED);
                }
                if res > 0 {
                    let data = s.req_data.as_ptr();
                    if !spi_transfer_start(s, data, ptr::null_mut(), BLOCK_SIZE) {
                        return write_abort(s, abi::answer::IO_FAILED);
                    }
                    s.wb_state = BlockWriteState::SendingData;
                }
                return 0;
            }

            BlockWriteState::SendingData => {
                let res = spi_transfer_poll(s);
                if res < 0 {
                    return write_abort(s, abi::answer::IO_FAILED);
                }
                if res > 0 {
                    let crc = s.wb_crc.as_ptr();
                    if !spi_transfer_start(s, crc, ptr::null_mut(), 2) {
                        return write_abort(s, abi::answer::IO_FAILED);
                    }
                    s.wb_state = BlockWriteState::SendingCrc;
                }
                return 0;
            }

            BlockWriteState::SendingCrc => {
                let res = spi_transfer_poll(s);
                if res < 0 {
                    return write_abort(s, abi::answer::IO_FAILED);
                }
                if res > 0 {
                    s.wb_attempts = 0;
                    s.wb_state = BlockWriteState::WaitingResponse;
                    continue;
                }
                return 0;
            }

            BlockWriteState::WaitingResponse => {
                let res = poll_or_start_byte(s);
                if res < 0 {
                    return write_abort(s, abi::answer::IO_FAILED);
                }
                if res >= 0x100 {
                    let b = (res & 0xFF) as u8;
                    // A data response token is `xxx0sss1`; `010` accepted.
                    if b & 0x11 == 0x01 {
                        if b & 0x1F != 0x05 {
                            return write_abort(s, abi::answer::IO_FAILED);
                        }
                        let ms = millis(s);
                        store_ms(&mut s.cmd_start_ms_lo, &mut s.cmd_start_ms_hi, ms);
                        s.wb_state = BlockWriteState::WaitingBusy;
                        continue;
                    }
                    if s.wb_attempts >= CMD_TIMEOUT as u16 {
                        return write_abort(s, abi::answer::TIMED_OUT);
                    }
                    s.wb_attempts += 1;
                }
                return 0;
            }

            BlockWriteState::WaitingBusy => {
                let res = poll_or_start_byte(s);
                if res < 0 {
                    return write_abort(s, abi::answer::IO_FAILED);
                }
                if res >= 0x100 {
                    if res & 0xFF != 0 {
                        // The card let go of the line: the block is written.
                        deselect(s);
                        if !spi_transfer_start(s, ptr::null(), ptr::null_mut(), 1) {
                            return write_abort(s, abi::answer::IO_FAILED);
                        }
                        s.wb_state = BlockWriteState::SendingDummy;
                        return 0;
                    }
                    let start_ms = load_ms(s.cmd_start_ms_lo, s.cmd_start_ms_hi);
                    if millis(s).wrapping_sub(start_ms) >= WRITE_BUSY_MS {
                        return write_abort(s, abi::answer::TIMED_OUT);
                    }
                }
                return 0;
            }

            BlockWriteState::SendingDummy => {
                let res = spi_transfer_poll(s);
                if res < 0 {
                    s.wb_state = BlockWriteState::Idle;
                    return abi::answer::IO_FAILED;
                }
                if res > 0 {
                    release(s);
                    s.wb_state = BlockWriteState::Idle;
                    return 1;
                }
                return 0;
            }
        }
    }
}

// ============================================================================
// storage.block v1
// ============================================================================
//
// A source of one-block requests: `DESCRIBE`, and `READ` / `WRITE` through
// `SUBMIT` / `REAP` (queue depth 1), run on the read machine the stream uses
// or the write machine, between the stream's own blocks. A write is copied
// at `SUBMIT` (`F_WRITE_COPIES`) and completes once the card has released
// its busy line: in SPI mode the card keeps no write cache (its cache is off
// unless enabled through CMD48/49, which this driver never does), so every
// completed write is `LocalDurable` and `FLUSH` waits for nothing. The
// stream on `blocks` itself is unchanged.
//
// There is no `EXEC`. It must finish inside the call, and a card transfer
// takes as long as the card takes; a call that waits for it holds the whole
// scheduler step. The contract gives `EXEC` no retryable answer, so the
// source answers it `UNKNOWN_OP`, as a source that cannot queue answers `SUBMIT`.
// Every step advances the request by one bounded poll of the read machine.

use abi::contracts::storage::block::{self as blk, Cpl, Description, Req};
use abi::fence::Fence;

/// Logical blocks a card holds, from its CSD register. `None` for a CSD
/// structure this driver does not know.
pub fn csd_block_count(csd: &[u8]) -> Option<u64> {
    let bits = |hi: usize, lo: usize| -> u64 {
        // CSD bit n is bit (n % 8) of byte 15 - n / 8.
        let mut v = 0u64;
        let mut n = hi;
        loop {
            let byte = csd[15 - n / 8];
            v = (v << 1) | u64::from((byte >> (n % 8)) & 1);
            if n == lo {
                return v;
            }
            n -= 1;
        }
    };
    if csd.len() < 16 {
        return None;
    }
    match bits(127, 126) {
        // CSD 2.0 (SDHC/SDXC): (C_SIZE + 1) * 512 KiB.
        1 => Some((bits(69, 48) + 1) * 1024),
        // CSD 1.0: (C_SIZE + 1) * 2^(C_SIZE_MULT + 2) blocks of READ_BL_LEN.
        0 => {
            let c_size = bits(73, 62);
            let mult = bits(49, 47);
            let read_bl_len = bits(83, 80);
            let bytes = (c_size + 1) << (mult + 2 + read_bl_len);
            Some(bytes / BLOCK_SIZE as u64)
        }
        _ => None,
    }
}

/// FNV-1a 64 over the CSD: the device a `LocalDurable` fence names.
pub fn csd_device_id(csd: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in csd.iter().take(16) {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    h
}

fn sd_caps(s: &SdState) -> Option<Description> {
    if s.init_state != SdInitPhase::Done {
        return None;
    }
    let count = csd_block_count(&s.csd_buf)?;
    Some(Description {
        logical_block_size: BLOCK_SIZE as u32,
        block_count: count,
        max_blocks: 1,
        atomic_blocks: 1,
        queue_depth: 1,
        flags: blk::describe::F_ASYNC
            | blk::describe::F_WRITE
            | blk::describe::F_FUA
            | blk::describe::F_WRITE_COPIES,
        device_id: csd_device_id(&s.csd_buf),
    })
}

/// Finish the request that held the read machine: `res` is the machine's
/// result, positive for a block read whole.
unsafe fn request_finish(s: &mut SdState, res: i32) {
    if s.req_op == blk::op::WRITE {
        s.req_status = if res > 0 { 0 } else { answer::IO_FAILED };
        s.req_state = ReqState::Done;
        return;
    }
    if res > 0 {
        let dst = s.req_buf;
        let mut i = 0usize;
        while i < BLOCK_SIZE {
            *dst.add(i) = s.req_data[i];
            i += 1;
        }
        s.blocks_read = s.blocks_read.wrapping_add(1);
        s.req_status = 0;
    } else {
        s.req_status = answer::IO_FAILED;
    }
    // The borrow goes back before the completion is reapable.
    if !s.req_buf.is_null() {
        dev_lend_return(s.sys(), s.req_session, s.req_lend);
        s.req_buf = ptr::null_mut();
    }
    s.req_state = ReqState::Done;
    // The completion is reapable.
    dev_notify_waiters(s.sys());
}

/// Advance the queued request by one bounded poll of the read machine.
/// True when the request holds the machine this step, so the stream waits.
unsafe fn request_step(s: &mut SdState) -> bool {
    if s.req_state == ReqState::Queued {
        // The stream's block in flight finishes first; the request follows
        // it, ahead of the stream's next block.
        if s.rb_state != BlockReadState::Idle {
            return false;
        }
        if s.req_op == blk::op::WRITE {
            write_addr_start(s, s.req_addr);
        } else {
            let buf = s.req_data.as_mut_ptr();
            read_addr_start(s, s.req_addr, buf);
        }
        s.req_state = ReqState::Running;
    }
    if s.req_state != ReqState::Running {
        return false;
    }
    let res = if s.req_op == blk::op::WRITE {
        write_block_poll(s)
    } else {
        read_block_poll(s)
    };
    if res != 0 {
        request_finish(s, res);
    }
    true
}

/// `SUBMIT`: take one request, its buffer in the lend its consumer opened
/// on `handle`. 0 when queued, `RETRY` while the card is not attached or the
/// slot is taken, `INVALID` when the request is refused. A write is copied
/// now and its borrow given back before this returns (`F_WRITE_COPIES`); a
/// read's buffer stays borrowed until the block has landed in it.
unsafe fn request_submit(s: &mut SdState, handle: i32, arg: &[u8]) -> i32 {
    let Some(r) = Req::decode(arg) else {
        return answer::INVALID;
    };
    let Some(c) = sd_caps(s) else {
        return answer::RETRY;
    };
    if !c.admits(&r) {
        return answer::INVALID;
    }
    if s.req_state != ReqState::Empty {
        return answer::RETRY;
    }
    let mut addr = 0u32;
    let mut buf = ptr::null_mut();
    if r.op == blk::op::WRITE {
        let Some(a) = card_address(r.lba, s.cdv) else {
            return answer::INVALID;
        };
        let src = match blk_borrow(s.sys(), handle, &r) {
            Ok(p) => p as *const u8,
            Err(rc) => return rc,
        };
        // Copied now: the caller's buffer is free when this returns.
        let mut i = 0usize;
        while i < BLOCK_SIZE {
            s.req_data[i] = *src.add(i);
            i += 1;
        }
        blk_give_back(s.sys(), handle, &r);
        addr = a;
    }
    if r.op == blk::op::READ {
        // A block the card's command argument cannot name is out of range
        // however large the card claims to be.
        let Some(a) = card_address(r.lba, s.cdv) else {
            return answer::INVALID;
        };
        buf = match blk_borrow(s.sys(), handle, &r) {
            Ok(p) => p,
            Err(rc) => return rc,
        };
        addr = a;
    }
    s.req_op = r.op;
    s.req_tag_lo = r.tag as u32;
    s.req_tag_hi = (r.tag >> 32) as u32;
    s.req_addr = addr;
    s.req_buf = buf;
    s.req_session = handle;
    s.req_lend = r.lend;
    s.req_status = 0;
    // A read or a write touches the card. A write completes on the card,
    // so a flush has nothing to wait for.
    s.req_state = if r.op == blk::op::READ || r.op == blk::op::WRITE {
        // The step runs it.
        dev_wake_self(s.sys());
        ReqState::Queued
    } else {
        ReqState::Done
    };
    0
}

/// `REAP`: hand back the finished request. 1 when a completion was written,
/// 0 when none is ready.
unsafe fn request_reap(s: &mut SdState, arg: &mut [u8]) -> i32 {
    if s.req_state != ReqState::Done {
        // A request still on the card: the caller waits for it.
        return if s.req_state == ReqState::Empty {
            0
        } else {
            answer::RETRY
        };
    }
    let tag = u64::from(s.req_tag_lo) | (u64::from(s.req_tag_hi) << 32);
    let mut cpl = Cpl::bare(tag, s.req_status);
    // A failed write carries no fence: nothing it names is durable.
    if s.req_op != blk::op::READ && s.req_status == 0 {
        if let Some(c) = sd_caps(s) {
            let f = Fence::LocalDurable {
                device_id: c.device_id,
            };
            if let Some(n) = f.encode(&mut cpl.fence) {
                cpl.fence_len = n as u16;
            }
        }
    }
    if !cpl.encode(arg) {
        return answer::INVALID;
    }
    s.req_state = ReqState::Empty;
    1
}

/// Serves `storage.block` to the consumer wired to `blocks`: `DESCRIBE`,
/// `SUBMIT`, `REAP` and `READ_STREAM`. `handle` is this module's own port reference on that
/// edge, the session its consumer's lend is bound to.
///
/// # Safety
/// Kernel provider-dispatch entry point: `state` is the instance block this
/// module's `module_new` initialised; `arg[..arg_len]` is valid for the
/// call.
#[unsafe(no_mangle)]
#[link_section = ".text.module_provider_dispatch"]
pub unsafe extern "C" fn module_provider_dispatch(
    state: *mut u8,
    handle: i32,
    op: u32,
    arg: *mut u8,
    arg_len: usize,
    _data: *mut u8,
    _data_len: usize,
) -> i32 {
    use abi::registry::storage_block as SB;
    if state.is_null() || arg.is_null() {
        return answer::INVALID;
    }
    let s = &mut *(state as *mut SdState);
    let arg = core::slice::from_raw_parts_mut(arg, arg_len);
    match op {
        SB::DESCRIBE => match sd_caps(s) {
            Some(c) if c.encode(arg) => 0,
            Some(_) => answer::INVALID,
            None => answer::RETRY,
        },
        SB::SUBMIT => request_submit(s, handle, arg),
        SB::REAP => request_reap(s, arg),
        SB::READ_STREAM => {
            let rc = stream_request(s, arg);
            if rc == 0 {
                // The step restarts the stream.
                dev_wake_self(s.sys());
            }
            rc
        }
        _ => answer::UNKNOWN_OP,
    }
}

// ============================================================================
// Initialization State Machine
// ============================================================================

unsafe fn init_start(s: &mut SdState) {
    let ms = millis(s);
    store_ms(&mut s.init_start_ms_lo, &mut s.init_start_ms_hi, ms);
    s.init_state = SdInitPhase::Claiming;
}

/// Poll initialization.
/// Returns: 0 = pending, 1 = done, -1 = error
unsafe fn init_poll(s: &mut SdState) -> i32 {
    loop {
        match s.init_state {
            // ----------------------------------------------------------------
            // Error state
            // ----------------------------------------------------------------
            SdInitPhase::Idle => {
                return abi::answer::FAILED;
            }

            // ----------------------------------------------------------------
            // Claim SPI bus
            // ----------------------------------------------------------------
            SdInitPhase::Claiming => {
                let start_ms = load_ms(s.init_start_ms_lo, s.init_start_ms_hi);
                let mut timeout = 0u32.to_le_bytes();
                let claim_rc = (s.sys().provider_call)(
                    s.spi_handle,
                    abi::registry::spi::CLAIM,
                    timeout.as_mut_ptr(),
                    4,
                    core::ptr::null_mut(),
                    0,
                );
                if claim_rc == 0 {
                    let begin_rc = (s.sys().provider_call)(
                        s.spi_handle,
                        abi::registry::spi::BEGIN,
                        core::ptr::null_mut(),
                        0,
                        core::ptr::null_mut(),
                        0,
                    );
                    if begin_rc < 0 {
                        log_info(s, b"[sd] spi_begin failed");
                        fail!(s);
                    }
                    deselect(s);
                    let mut cfg = [0u8; 5];
                    cfg[0..4].copy_from_slice(&INIT_FREQ.to_le_bytes());
                    cfg[4] = 0;
                    (s.sys().provider_call)(
                        s.spi_handle,
                        abi::registry::spi::CONFIGURE,
                        cfg.as_mut_ptr(),
                        5,
                        core::ptr::null_mut(),
                        0,
                    );
                    s.init_preclk_count = 0;
                    s.init_state = SdInitPhase::Preclocking;
                    continue;
                }
                if millis(s).wrapping_sub(start_ms) >= CLAIM_TIMEOUT_MS {
                    log_info(s, b"[sd] claim timeout");
                    fail!(s);
                }
                return 0;
            }

            // ----------------------------------------------------------------
            // Flush card with dummy clocks, CS high (SD spec: ≥74 clocks).
            // After warm reset the card may be mid-block-read, so we send
            // 16 × 64 = 1024 bytes (8192 clocks) to drain any stuck data.
            // ----------------------------------------------------------------
            SdInitPhase::Preclocking => {
                if s.init_preclk_count >= 16 {
                    s.init_retry = 0;
                    s.init_state = SdInitPhase::Cmd0Start;
                    return 0; // Yield
                }
                if !spi_transfer_start(s, ptr::null(), ptr::null_mut(), 64) {
                    fail!(s);
                }
                s.init_state = SdInitPhase::PreclockingWait;
                return 0;
            }

            SdInitPhase::PreclockingWait => {
                wait_xfer!(s, {
                    s.init_preclk_count += 1;
                    s.init_state = SdInitPhase::Preclocking;
                    continue;
                });
            }

            // ----------------------------------------------------------------
            // CMD0: Reset card to SPI mode
            // ----------------------------------------------------------------
            SdInitPhase::Cmd0Start => {
                if s.init_retry >= 5 {
                    log_info(s, b"[sd] cmd0 timeout");
                    fail!(s);
                }
                start_cmd!(s, CMD0, 0, 0x95, true, 0, SdInitPhase::Cmd0Wait);
            }

            SdInitPhase::Cmd0Wait => {
                wait_cmd!(s, {
                    if s.cmd_response == R1_IDLE_STATE {
                        s.init_state = SdInitPhase::Cmd8Start;
                        continue;
                    }
                    try_start_timer!(s, 10, SdInitPhase::Cmd0Timer, SdInitPhase::Cmd0Start);
                });
            }

            SdInitPhase::Cmd0Timer => {
                wait_timer!(s, SdInitPhase::Cmd0Start);
            }

            // ----------------------------------------------------------------
            // CMD8: Check voltage (determines V1 vs V2 card)
            // ----------------------------------------------------------------
            SdInitPhase::Cmd8Start => {
                start_cmd!(s, CMD8, 0x01AA, 0x87, true, 4, SdInitPhase::Cmd8Wait);
            }

            SdInitPhase::Cmd8Wait => {
                wait_cmd!(s, {
                    if s.cmd_response == R1_IDLE_STATE {
                        // V2 card - verify echo pattern
                        if s.cmd_extra[2] != 0x01 || s.cmd_extra[3] != 0xAA {
                            log_info(s, b"[sd] cmd8 bad echo");
                            fail!(s);
                        }
                        s.init_retry = 0;
                        s.init_state = SdInitPhase::Cmd55v2Start;
                        continue;
                    } else if s.cmd_response == (R1_IDLE_STATE | R1_ILLEGAL_COMMAND) {
                        // V1 card - CMD8 not supported
                        s.init_retry = 0;
                        s.init_state = SdInitPhase::Cmd55v1Start;
                        continue;
                    }
                    fail!(s);
                });
            }

            // ----------------------------------------------------------------
            // V2 Path: CMD55 + ACMD41 with HCS bit
            // ----------------------------------------------------------------
            SdInitPhase::Cmd55v2Start => {
                if s.init_retry >= CMD_TIMEOUT as u8 {
                    log_info(s, b"[sd] acmd41v2 timeout");
                    fail!(s);
                }
                start_cmd!(s, CMD55, 0, 0, true, 0, SdInitPhase::Cmd55v2Wait);
            }

            SdInitPhase::Cmd55v2Wait => {
                wait_cmd_then!(s, SdInitPhase::Acmd41v2Start);
            }

            SdInitPhase::Acmd41v2Start => {
                // HCS bit (0x40000000) indicates host supports SDHC
                start_cmd!(
                    s,
                    ACMD41,
                    0x4000_0000,
                    0,
                    true,
                    0,
                    SdInitPhase::Acmd41v2Wait
                );
            }

            SdInitPhase::Acmd41v2Wait => {
                wait_cmd!(s, {
                    if s.cmd_response == 0 {
                        // Card ready - check capacity
                        s.init_state = SdInitPhase::Cmd58Start;
                        continue;
                    }
                    try_start_timer!(s, 50, SdInitPhase::Acmd41v2Timer, SdInitPhase::Cmd55v2Start);
                });
            }

            SdInitPhase::Acmd41v2Timer => {
                wait_timer!(s, SdInitPhase::Cmd55v2Start);
            }

            // ----------------------------------------------------------------
            // CMD58: Read OCR to determine SDHC vs standard capacity
            // ----------------------------------------------------------------
            SdInitPhase::Cmd58Start => {
                start_cmd!(s, CMD58, 0, 0, true, 4, SdInitPhase::Cmd58Wait);
            }

            SdInitPhase::Cmd58Wait => {
                wait_cmd!(s, {
                    // CCS bit indicates SDHC (block addressing)
                    if s.cmd_extra[0] & 0x40 != 0 {
                        s.cdv = 1; // SDHC: address in blocks
                    } else {
                        s.cdv = 512; // Standard: address in bytes
                    }
                    s.init_state = SdInitPhase::Cmd9Start;
                    continue;
                });
            }

            // ----------------------------------------------------------------
            // V1 Path: CMD55 + ACMD41 without HCS bit
            // ----------------------------------------------------------------
            SdInitPhase::Cmd55v1Start => {
                if s.init_retry >= CMD_TIMEOUT as u8 {
                    log_info(s, b"[sd] acmd41v1 timeout");
                    fail!(s);
                }
                start_cmd!(s, CMD55, 0, 0, true, 0, SdInitPhase::Cmd55v1Wait);
            }

            SdInitPhase::Cmd55v1Wait => {
                wait_cmd_then!(s, SdInitPhase::Acmd41v1Start);
            }

            SdInitPhase::Acmd41v1Start => {
                start_cmd!(s, ACMD41, 0, 0, true, 0, SdInitPhase::Acmd41v1Wait);
            }

            SdInitPhase::Acmd41v1Wait => {
                wait_cmd!(s, {
                    if s.cmd_response == 0 {
                        s.cdv = 512; // V1 cards always use byte addressing
                        s.init_state = SdInitPhase::Cmd9Start;
                        continue;
                    }
                    try_start_timer!(s, 10, SdInitPhase::Acmd41v1Timer, SdInitPhase::Cmd55v1Start);
                });
            }

            SdInitPhase::Acmd41v1Timer => {
                wait_timer!(s, SdInitPhase::Cmd55v1Start);
            }

            // ----------------------------------------------------------------
            // CMD9: Read CSD register
            // ----------------------------------------------------------------
            SdInitPhase::Cmd9Start => {
                // release=false keeps CS asserted for data read
                start_cmd!(s, CMD9, 0, 0, false, 0, SdInitPhase::Cmd9Wait);
            }

            SdInitPhase::Cmd9Wait => {
                wait_cmd!(s, {
                    if s.cmd_response != 0 {
                        log_info(s, b"[sd] cmd9 failed");
                        deselect(s);
                        release(s);
                        fail!(s);
                    }
                    s.init_state = SdInitPhase::ReadingCsdStart;
                    continue;
                });
            }

            SdInitPhase::ReadingCsdStart => {
                let csd_ptr = s.csd_buf.as_mut_ptr();
                read_data_block_start(s, csd_ptr, false);
                s.init_state = SdInitPhase::ReadingCsdWait;
                continue;
            }

            SdInitPhase::ReadingCsdWait => {
                let res = read_data_block_poll(s);
                if res < 0 {
                    log_info(s, b"[sd] csd read failed");
                    fail!(s);
                }
                if res > 0 {
                    s.init_state = SdInitPhase::Cmd16Start;
                    continue;
                }
                return 0;
            }

            // ----------------------------------------------------------------
            // CMD16: Set block length to 512 bytes
            // ----------------------------------------------------------------
            SdInitPhase::Cmd16Start => {
                start_cmd!(
                    s,
                    CMD16,
                    BLOCK_SIZE as u32,
                    0,
                    true,
                    0,
                    SdInitPhase::Cmd16Wait
                );
            }

            SdInitPhase::Cmd16Wait => {
                wait_cmd!(s, {
                    if s.cmd_response != 0 {
                        log_info(s, b"[sd] cmd16 failed");
                        fail!(s);
                    }
                    s.init_state = SdInitPhase::ConfigureDataFreq;
                    continue;
                });
            }

            // ----------------------------------------------------------------
            // Switch to data transfer frequency
            // ----------------------------------------------------------------
            SdInitPhase::ConfigureDataFreq => {
                let freq_bytes = DATA_FREQ.to_le_bytes();
                let mut cfg_arg = [
                    freq_bytes[0],
                    freq_bytes[1],
                    freq_bytes[2],
                    freq_bytes[3],
                    0u8,
                ];
                let sys = &*s.syscalls;
                let _ = (sys.provider_call)(
                    s.spi_handle,
                    abi::registry::spi::CONFIGURE,
                    cfg_arg.as_mut_ptr(),
                    5,
                    core::ptr::null_mut(),
                    0,
                );
                s.init_state = SdInitPhase::Done;
                return 1;
            }

            SdInitPhase::Done => return 1,
        }
    }
}

// ============================================================================
// Exported PIC Module Interface
// ============================================================================

fluxor_rt::module_facts! { state: SdState }

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes, `syscalls` the kernel's syscall table, and `params`
/// the config TLV blob of `params_len` bytes (may be null when it is empty).
#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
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
        if state.is_null() {
            return abi::answer::INVALID;
        }
        if state_size < core::mem::size_of::<SdState>() {
            return abi::answer::NO_MEMORY;
        }

        let s = &mut *(state as *mut SdState);
        s.init(syscalls as *const SyscallTable);

        s.out_chan = out_chan;

        // Parse params
        let is_tlv =
            !params.is_null() && params_len >= 4 && *params == 0xFE && *params.add(1) == 0x01;

        if is_tlv {
            params_def::parse_tlv(s, params, params_len);
        } else if !params.is_null() && params_len >= core::mem::size_of::<SdParams>() {
            let cfg = &*(params as *const SdParams);
            s.spi_bus = cfg.spi_bus;
            s.cs_pin = cfg.cs_pin;
            s.start_block = cfg.start_block;
            s.block_count = cfg.block_count;
        } else {
            params_def::set_defaults(s);
        }

        s.current_block = s.start_block;

        // Open SPI with the card's chip select: the provider claims the pin
        // and drives it (`SET_CS`).
        let spi_args = spi_open::encode(&spi_open::Open {
            bus: s.spi_bus,
            cs_pin: s.cs_pin,
            mode: 0,
            freq_hz: INIT_FREQ,
        });
        s.spi_handle = (s.sys().provider_open)(
            HAL_SPI_CONTRACT,
            abi::registry::spi::OPEN,
            spi_args.as_ptr(),
            spi_args.len(),
        );
        if s.spi_handle < 0 {
            return abi::answer::NO_MEMORY;
        }
        // Every transfer's bytes lie in this state: lend it on the SPI
        // handle once each way.
        s.spi_base = state as usize;
        let size = core::mem::size_of::<SdState>();
        if dev_lend_open(s.sys(), s.spi_handle, LEND_IN, SPI_LEND_TX, state, size) < 0
            || dev_lend_open(s.sys(), s.spi_handle, LEND_OUT, SPI_LEND_RX, state, size) < 0
        {
            return abi::answer::NO_MEMORY;
        }

        // Open a timer handle for init retry delays (`timer::CREATE`).
        s.timer_handle = (s.sys().provider_open)(
            TIMER_CONTRACT,
            abi::registry::timer::CREATE,
            core::ptr::null_mut(),
            0,
        );
        if s.timer_handle < 0 {
            return abi::answer::DENIED;
        }

        s.init_state = SdInitPhase::Idle;
        s.mod_state = SdModPhase::Reading;

        0
    }
}

/// Write result
enum WriteResult {
    /// All data written
    Complete,
    /// Partial write - need to retry remaining
    Partial,
    /// Channel full - retry later
    WouldBlock,
    /// Error
    Error(i32),
}

/// Try to write block buffer (or remaining portion) to output channel.
#[inline]
unsafe fn try_write_block(s: &mut SdState) -> WriteResult {
    if s.out_chan < 0 {
        return WriteResult::Complete;
    }

    let offset = s.pending_offset as usize;
    let remaining = BLOCK_SIZE - offset;

    let written = (s.sys().channel_write)(s.out_chan, s.block_buf.as_ptr().add(offset), remaining);

    if written < 0 {
        if written == answer::RETRY {
            return WriteResult::WouldBlock;
        }
        return WriteResult::Error(abi::answer::IO_FAILED);
    }

    let w = written as usize;
    if w >= remaining {
        // All done — a full block was delivered downstream.
        s.pending_offset = 0;
        s.blocks_read = s.blocks_read.wrapping_add(1);
        WriteResult::Complete
    } else if w > 0 {
        // Partial write - track remainder
        s.pending_offset += w as u16;
        WriteResult::Partial
    } else {
        WriteResult::WouldBlock
    }
}

/// `READ_STREAM`: restart the stream on `blocks` at the request's LBA. The
/// stream runs on sequentially from there (`nblocks` bounds nothing: the
/// consumer reads what it needs and asks again). A block in flight for the
/// old position is dropped when it lands.
fn stream_request(s: &mut SdState, arg: &[u8]) -> i32 {
    let Some(r) = Req::decode_stream(arg) else {
        return answer::INVALID;
    };
    let Ok(lba) = u32::try_from(r.lba) else {
        return answer::INVALID;
    };
    s.seek_block = lba;
    s.seek_pending = 1;
    0
}

/// The block a pending `READ_STREAM` restarts the stream at, taking it.
#[inline]
fn take_seek(s: &mut SdState) -> Option<u32> {
    if s.seek_pending == 0 {
        return None;
    }
    s.seek_pending = 0;
    Some(s.seek_block)
}

#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    unsafe {
        if state.is_null() {
            return StepReturn::error(abi::answer::FAILED);
        }
        let s = &mut *(state as *mut SdState);
        if s.syscalls.is_null() {
            return StepReturn::error(abi::answer::FAILED);
        }
        let was_ready = s.init_state == SdInitPhase::Done;
        let rc = step_body(s);
        if !was_ready && s.init_state == SdInitPhase::Done {
            // Callers told RETRY while the card attached may proceed.
            dev_notify_waiters(s.sys());
        }
        arm_wake(s);
        rc
    }
}

/// Whether the step has card work it must poll for: an init stage that is
/// not a timer wait, a request on the card, a stream block in flight, or a
/// stream about to start its next block.
unsafe fn card_busy(s: &SdState) -> bool {
    match s.init_state {
        SdInitPhase::Done => {}
        SdInitPhase::Idle => return false,
        // The timer handle steps this module when the delay ends.
        SdInitPhase::Cmd0Timer | SdInitPhase::Acmd41v2Timer | SdInitPhase::Acmd41v1Timer => {
            return false
        }
        _ => return true,
    }
    if s.req_state == ReqState::Queued || s.req_state == ReqState::Running {
        return true;
    }
    if s.rb_state != BlockReadState::Idle {
        return true;
    }
    s.mod_state == SdModPhase::Reading && s.out_blocked == 0
}

/// Arm the next step: the card poll window while the card is worked, else
/// the telemetry period when telemetry is collected. A full output arms its
/// own drain wake.
unsafe fn arm_wake(s: &mut SdState) {
    let sys = s.sys();
    if card_busy(s) {
        dev_wake_in(sys, CARD_POLL_US);
    } else if dev_telemetry_enabled(sys) {
        let since = (dev_millis(sys) as u32).wrapping_sub(s.obs_at_ms);
        let left = OBS_INTERVAL_MS.saturating_sub(since);
        dev_wake_in(sys, left.max(1) * 1000);
    }
}

unsafe fn step_body(s: &mut SdState) -> StepReturn {
    s.out_blocked = 0;

    // Module-scope telemetry: emit cumulative blocks delivered on a slow
    // cadence (no-op when the telemetry port is unwired). id 0 = blocks_read.
    let now_ms = dev_millis(&*s.syscalls) as u32;
    if dev_telemetry_enabled(&*s.syscalls) && now_ms.wrapping_sub(s.obs_at_ms) >= OBS_INTERVAL_MS {
        s.obs_at_ms = now_ms;
        let tsys = &*s.syscalls;
        let me = dev_self_index(tsys);
        if me >= 0 {
            dev_telemetry_metric(
                tsys,
                -1,
                me as u16,
                dev_micros(tsys),
                abi::contracts::telemetry::METRIC_COUNTER,
                0,
                s.blocks_read as u64,
            );
        }
    }

    // Run init if not done
    if s.init_state != SdInitPhase::Done {
        if s.init_state == SdInitPhase::Idle {
            init_start(s);
        }
        let res = init_poll(s);
        if res < 0 {
            log_info(s, b"[sd] init failed");
            return StepReturn::error(abi::answer::IO_FAILED);
        }
        if res == 0 {
            return StepReturn::Continue;
        }
        log_info(s, b"[sd] init done");
    }

    // A `storage.block` request runs between the stream's blocks.
    if request_step(s) {
        return StepReturn::Continue;
    }

    // A restart takes effect between reads (when not mid-SPI-read).
    if s.rb_state == BlockReadState::Idle {
        if let Some(seek_pos) = take_seek(s) {
            // Seek to the requested block — discard any pending write
            s.current_block = seek_pos;
            s.pending_offset = 0;
            s.mod_state = SdModPhase::Reading;
        }
    }

    // Read blocks
    match s.mod_state {
        SdModPhase::Reading => {
            let mut res = 0;
            // Check if we've read all blocks (block_count=0 means unlimited)
            if s.block_count > 0 && s.current_block >= s.start_block + s.block_count {
                s.mod_state = SdModPhase::Done;
                log_info(s, b"[sd] all read");
                end_stream(s);
                return StepReturn::Continue;
            }

            // Start a new read if idle (with backpressure check)
            if s.rb_state == BlockReadState::Idle {
                if s.out_chan >= 0 {
                    let poll = (s.sys().channel_poll)(s.out_chan, POLL_OUT);
                    if poll <= 0 || (poll as u32 & POLL_OUT) == 0 {
                        // Channel not ready: its drain wakes the step.
                        s.out_blocked = 1;
                        return StepReturn::Continue;
                    }
                }
                let buf = s.block_buf.as_mut_ptr();
                if !read_block_start(s, u64::from(s.current_block), buf) {
                    res = abi::answer::INVALID; // a block the card cannot address
                }
            }

            // Poll the read
            if res == 0 {
                res = read_block_poll(s);
            }
            if res < 0 {
                // Log: [sd] E<code> @<block>
                let mut lb = [0u8; 40];
                let tag = b"[sd] E";
                let mut p = 0usize;
                let mut t = 0usize;
                while t < tag.len() {
                    *lb.as_mut_ptr().add(p) = *tag.as_ptr().add(t);
                    p += 1;
                    t += 1;
                }
                // Error code (negate to get positive)
                let ecode = (0i32.wrapping_sub(res)) as u32;
                p += fmt_u32_raw(lb.as_mut_ptr().add(p), ecode);
                let at = b" @";
                t = 0;
                while t < at.len() {
                    *lb.as_mut_ptr().add(p) = *at.as_ptr().add(t);
                    p += 1;
                    t += 1;
                }
                p += fmt_u32_raw(lb.as_mut_ptr().add(p), s.current_block);
                if s.rb_r1 != 0 {
                    // Also log R1 response byte
                    let r1t = b" R1=";
                    t = 0;
                    while t < r1t.len() {
                        *lb.as_mut_ptr().add(p) = *r1t.as_ptr().add(t);
                        p += 1;
                        t += 1;
                    }
                    p += fmt_u32_raw(lb.as_mut_ptr().add(p), s.rb_attempts as u32);
                }
                dev_log(s.sys(), 3, lb.as_ptr(), p);
                return StepReturn::error(abi::answer::IO_FAILED);
            }
            if res > 0 {
                // Block read complete — a restart that arrived during
                // the read makes this block stale.
                if let Some(seek_pos) = take_seek(s) {
                    // Discard this stale block — the restart overrides
                    s.current_block = seek_pos;
                    s.pending_offset = 0;
                } else {
                    // No seek — write the block normally
                    s.pending_offset = 0;
                    match try_write_block(s) {
                        WriteResult::Complete => s.current_block += 1,
                        WriteResult::Partial => s.mod_state = SdModPhase::WritingPending,
                        WriteResult::WouldBlock => s.mod_state = SdModPhase::Writing,
                        WriteResult::Error(e) => return StepReturn::error(e),
                    }
                }
            }
            StepReturn::Continue
        }

        SdModPhase::Writing => {
            // Retry writing the full block (nothing written yet)
            match try_write_block(s) {
                WriteResult::Complete => {
                    s.current_block += 1;
                    s.mod_state = SdModPhase::Reading;
                }
                WriteResult::Partial => s.mod_state = SdModPhase::WritingPending,
                WriteResult::WouldBlock => {}
                WriteResult::Error(e) => return StepReturn::error(e),
            }
            StepReturn::Continue
        }

        SdModPhase::WritingPending => {
            // Retry writing remaining portion of partial write
            match try_write_block(s) {
                WriteResult::Complete => {
                    s.current_block += 1;
                    s.mod_state = SdModPhase::Reading;
                }
                WriteResult::Partial => {} // Still more to write
                WriteResult::WouldBlock => {}
                WriteResult::Error(e) => return StepReturn::error(e),
            }
            StepReturn::Continue
        }

        // The stream is over but the source stays alive: a finished module
        // is no longer stepped, and requests are served from the step.
        SdModPhase::Done => StepReturn::Continue,
    }
}

// Wasm entry-point wrappers — no-op on non-wasm targets. See
// `crates/fluxor-rt/src/wasm_entry.rs` for the wasm32 module_init_wasm /
// module_step_wasm definitions.
fluxor_rt::wasm_entry!();
