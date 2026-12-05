//! CYW43 WiFi Driver PIC Module
//!
//! Hardware driver for the CYW43439 WiFi chip (Pico W).
//! Implements gSPI communication as a state machine driven by `module_step()`:
//! a step starts at most one bus transaction and collects it on a later
//! step, so no step waits on the bus.
//!
//! # State Machine
//!
//! ```text
//! Init → PowerOn → GspiInit → LoadFW → LoadCLM → WaitReady
//!                                                      ↓
//!                                            InitWifi → RegisterNetif → Running
//! ```
//!
//! Each phase may span many `module_step()` calls. gSPI transactions within a phase
//! use substep tracking (start transfer, poll, process result).
//!
//! # Channels
//!
//! - `out_chan`: Received ethernet frames → IP stack module
//! - `in_chan`:  Transmit ethernet frames ← IP stack module
//!
//! # Firmware
//!
//! The ~230KB firmware blob is `include_bytes!` in .rodata (flash XIP, no RAM cost).
//!
//! # Config Parameters
//!
//! | Tag | Name    | Type | Default | Description           |
//! |-----|---------|------|---------|-----------------------|
//! | 1   | pio_idx | u8   | 1       | PIO instance (0-2)    |
//! | 2   | dio_pin | u8   | 24      | gSPI data pin         |
//! | 3   | clk_pin | u8   | 29      | gSPI clock pin        |
//! | 4   | cs_pin  | u8   | 25      | Chip select pin       |
//! | 5   | pwr_pin | u8   | 23      | Power control pin     |

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

mod constants;
mod gspi;
mod wifi_ops;

use constants::*;

use abi::contracts::hal::gpio as dev_gpio;
use abi::platform::rp::pio as dev_pio;

// Provider contract ids (mirror kernel::module::provider::contract::*).
/// The control-request status recorded when the firmware flags an error but carries
/// no code (a firmware status, not an answer).
const IOCTL_FAILED_NO_CODE: i16 = -2;
/// The control-request status while the answer to the CDC command in
/// `pending_cmd_id` has not arrived.
const IOCTL_UNANSWERED: i16 = -1;
/// F2/F3 reads started between two frames sent: the share the receive path
/// takes of the bus while a frame waits to go. Once this many reads have
/// gone since the last send, the next turn is the frame's although the
/// status still shows a packet pending, so a flood of received packets
/// cannot hold every acknowledgement, ARP reply and lease renewal in the
/// channel. Two, because a TCP receiver acknowledges every other segment.
pub const TX_TURN_AFTER_RX: u8 = 2;

/// The pure parts of the driver's decisions, exported under `host-test`.
#[cfg(feature = "host-test")]
pub use gspi::status_word_at;
#[cfg(feature = "host-test")]
pub use wifi_ops::{
    comeback_wait_ms, ASSOC_RETRY_MAX, COMEBACK_MARGIN_MS, COMEBACK_MAX_MS, IOCTL_BARRIER_MS,
    SCAN_COLLECT_MS,
};
const HAL_GPIO_CONTRACT: u32 = abi::registry::gpio::ID as u32;
const HAL_PIO_CONTRACT: u32 = abi::registry::pio::ID as u32;

// ============================================================================
// Firmware Blobs (in .rodata, read from flash XIP)
// ============================================================================

/// CYW43439 main firmware (~230KB)
static FIRMWARE: &[u8] = include_bytes!("../../../firmware/43439A0.bin");
/// CYW43439 CLM blob (~1KB)
static CLM: &[u8] = include_bytes!("../../../firmware/43439A0_clm.bin");

// ============================================================================
// Module State
// ============================================================================

#[repr(C)]
pub struct Cyw43State {
    // Core module fields
    pub syscalls: *const SyscallTable,
    pub in_chan: i32,
    pub out_chan: i32,
    pub ctrl_chan: i32,

    // Hardware handles
    pub pio_handle: i32,
    pub cs_handle: i32,
    pub pwr_handle: i32,

    // State machine
    pub phase: Cyw43Phase,
    pub substep: u8,
    pub wifi_substep: u8,
    _pad0: u8,
    pub last_time_ms: u64,

    // Config parameters
    pub pio_idx: u8,
    pub dio_pin: u8,
    pub clk_pin: u8,
    pub cs_pin: u8,
    pub pwr_pin: u8,
    _pad1: [u8; 3],

    // gSPI transaction state
    pub txn_step: gspi::TxnStep,
    pub txn_rx_skip_words: u8, // response words to skip in RX (1=bus/wlan, 2=backplane)
    pub txn_len: u16,
    pub txn_rx_payload_len: u16,
    _pad2: [u8; 2],
    /// TX buffer for gSPI commands (tx_words + cmd + data + rx_words).
    pub txn_buf: [u8; TXN_BUF_LEN],
    /// RX buffer for gSPI responses: any packet the status register can
    /// announce, whole.
    pub rxn_buf: [u8; RXN_BUF_LEN],

    // Backplane window tracking
    pub bp_window: u32,
    pub bp_window_target: u32,

    // Firmware upload tracking
    pub fw_offset: u32,
    /// What the upload transaction in flight writes (`UPLOAD_*`).
    pub upload_txn: u8,
    /// The level the LED write in flight sets.
    pub led_txn_val: u8,
    /// Bytes of the image the upload data write in flight covers.
    pub upload_len: u16,

    // SDPCM state
    pub sdpcm_seq: u8,
    pub sdpcm_rx_seq: u8,
    _pad3: [u8; 2],

    // WiFi credentials (from the netif control channel or config)
    pub ssid: [u8; MAX_SSID_LEN],
    pub ssid_len: u8,
    pub password: [u8; MAX_PASS_LEN],
    pub pass_len: u8,
    pub security: u8,      // 0=WPA2, 1=WPA3
    pub mac_retries: u8,   // MAC read + ctrl frame retries (limit 50/30)
    pub assoc_retries: u8, // WiFi association retries (limit 3)

    /// WiFi connection state
    pub wifi_state: Cyw43WifiState,
    pub pending_wifi_op: wifi_ops::WifiOp,
    pub mac_addr: [u8; 6],
    pub delay_start: u64,

    /// F2/F3 reads started since the last frame sent (`TX_TURN_AFTER_RX`).
    pub rx_since_tx: u8,
    /// The firmware reports the link up (`WLC_E_LINK`, link flag set).
    pub link_up: bool,
    /// The firmware's supplicant reports the keys installed
    /// (`WLC_E_PSK_SUP`, `WLC_SUP_KEYED`). Connected is both.
    pub keyed: bool,
    pub ioctl_error_seen: bool, // CDC error flag seen during connect

    // Association Comeback: AP sent Timeout Interval IE (0x38 type 3)
    // Value in ms (or TUs, ~1ms each). 0 = no comeback requested.
    pub comeback_ms: u32,
    /// A MAC announcement to `ip` is owed (set on link up, cleared when it
    /// has actually been written to the channel).
    pub mac_announce_due: u8,
    /// Last time the wait-ready phase reported its position.
    pub wait_report_ms: u64,
    /// Transactions completed by `step_rx` on behalf of a caller that
    /// abandoned them. Non-zero means a start-and-forget somewhere.
    pub orphan_txns: u32,
    /// Status reads the bus refused to start, and the last refusal.
    pub status_start_fail: u32,
    pub status_start_rc: i32,
    /// F2 packets announced with a length this driver cannot read.
    pub rx_len_bad: u32,
    /// F2 packets discarded on the chip (`FRAME_CONTROL_RF_TERM`) because
    /// their read could not be started.
    pub rx_aborted: u32,
    /// Consecutive `Burst` returns without a transaction completing.
    pub burst_idle: u32,
    /// When the burst-without-progress state was last reported.
    pub burst_report_ms: u64,
    /// Events traced so far this boot (the first few are logged).
    pub evt_trace: u32,

    // Netif state output channel (out[5]) — emits MSG_NETIF_STATE frames
    // on state transitions. Consumers (wifi, ip) read from their wired
    // input port.
    pub netif_state_chan: i32,

    // Frame I/O buffer (shared between RX and TX operations)
    pub frame_buf: [u8; MAX_FRAME_SIZE],
    pub frame_len: u16,
    pub frame_pending_tx: bool,
    /// A frame is waiting in `in_chan` this step.
    pub tx_waiting: bool,
    pub frame_pending_rx: bool,
    pub out_stalled: bool,
    /// TX path counters, read by inspecting module state. Every stage
    /// between `ip`'s channel and the radio is counted separately, because
    /// a frame that vanishes leaves nothing else behind: no error, no
    /// event, and `ip` has already counted it as sent. They are not logged
    /// on a cadence — this driver carries the log transport, so a periodic
    /// line about the TX path would itself become TX traffic.
    pub tx_frames_read: u32,
    pub tx_write_ok: u32,
    pub tx_write_fail: u32,
    pub tx_done: u32,
    /// Steps on which a frame was waiting in `in_chan` but the TX gate
    /// (a previous TX still pending, or RX pending on F2/F3) held it.
    pub tx_gate_blocked: u32,
    /// Length-prefixed records that could not be read whole: a short
    /// prefix, a length too large to be an ethernet frame, or a body that
    /// had not arrived. Nothing is transmitted from one, because the
    /// stream's record alignment is no longer known.
    pub tx_frame_malformed: u32,
    /// Received frames the channel to `ip` accepted only in part. The
    /// record `ip` then reads is truncated, so this counts a resynchronise
    /// it has to recover from rather than a frame merely lost.
    pub rx_frame_truncated: u32,
    /// Received data packets whose ethernet frame was shorter than a header
    /// or longer than `ip` takes; dropped before the channel.
    pub rx_eth_bad: u32,
    /// Steps on which a frame was ready to send but the bus status did not
    /// show `F2_RX_READY`. The gSPI contract requires that bit before every
    /// F2 write; a write made without it is discarded by the chip and
    /// reported as nothing at all.
    pub tx_f2_notready: u32,
    /// SDPCM flow-control and bus-credit bytes from the most recent RX
    /// frame. The TX path does not gate on them — the bus status bit is
    /// what it waits for — so they are carried for inspection: read beside
    /// the TX sequence number they say whether the chip is withholding
    /// credit.
    pub last_flow: u8,
    pub last_credit: u8,

    // Status register cache
    pub last_status: u32,

    // Params buffer
    pub params: [u8; 16],
    pub params_len: u16,
    _pad5: [u8; 2],

    // Scan state
    pub scan_active: bool,
    pub scan_count: u8,
    pub scan_sync_id: u16,
    pub scan_out_chan: i32, // out[1]: scan results (text)
    pub scan_bin_chan: i32, // out[2]: scan results (binary, 36B records)
    pub status_chan: i32,   // out[3]: status events

    // LED control
    pub led_chan: i32,        // in[1]: LED FMP commands
    pub led_state: u8,        // cached LED level (0=off, 1=on)
    pub led_gpio_ready: bool, // CYW43 GPIO0 configured as output
    pub wifi_active: bool,    // true when WiFi output is wired
    pub led_op: u8,           // LED state machine: 0=idle, 1-6=init, 7=send

    pub led_brightness: u8,  // target brightness 0-255 (software PWM)
    pub poll_turn: u8,       // alternating F2/F3 priority (0 or 1)
    pub led_pwm_counter: u8, // PWM cycle position
    pub led_pwm_period: u8,  // PWM period in steps (default 20 = 50Hz)

    // BT transport (groundwork — not yet active)
    pub bt_in_chan: i32,           // in[2]: HCI commands from host
    pub bt_out_chan: i32,          // out[4]: HCI events/data to host
    pub frame_pending_bt_rx: bool, // F3 read in progress
    /// The transaction in flight is a WiFi operation's CDC command.
    pub op_txn: bool,
    /// The transaction in flight is the LED state machine's.
    pub led_txn: bool,
    /// A running step has started or collected a transaction: it does
    /// nothing more on the bus (`step_running`).
    pub bus_used: bool,
    /// A status read announced a frame, read on a later step.
    pub rx_read_due: bool,
    /// `last_status` was read since the last F2 write: a frame may go on
    /// what it says.
    pub status_fresh: bool,
    _pad8: [u8; 2],

    // Ioctl response tracking
    pub pending_cmd_id: u16, // CDC id of the last CDC command sent
    /// CDC id of the first command of the sequence under way: an errored
    /// answer counts against the sequence only when its id lies between
    /// this and `pending_cmd_id` (`cdc_id_in_sequence`).
    pub sequence_first_id: u16,
    pub pending_ioctl_status: i16, // CDC status from response (-1 = no response yet)
}

// ============================================================================
// Parameter Definitions
// ============================================================================

mod params_def {
    use super::*;

    fluxor_rt::define_params! {
        Cyw43State;

        1, pio_idx, u8, 1, enum { pio0=0, pio1=1, pio2=2 }
            => |s, d, len| { s.pio_idx = p_u8(d, len, 0, 1); };

        2, dio_pin, u8, 24
            => |s, d, len| { s.dio_pin = p_u8(d, len, 0, 24); };

        3, clk_pin, u8, 29
            => |s, d, len| { s.clk_pin = p_u8(d, len, 0, 29); };

        4, cs_pin, u8, 25
            => |s, d, len| { s.cs_pin = p_u8(d, len, 0, 25); };

        5, pwr_pin, u8, 23
            => |s, d, len| { s.pwr_pin = p_u8(d, len, 0, 23); };
    }
}

// ============================================================================
// Helpers
// ============================================================================

// Elapsed-time computations throughout this module use `saturating_sub`
// rather than plain subtraction. They compare `now` against a mark taken
// earlier, and an unchecked `u64` subtraction underflows to ~1.8e19 the
// instant `now` reads back lower than the mark — which collapses every
// retry window to zero and sends the phase machine straight to `Error` on
// its first attempt. `Error` is terminal, so the module then never drains
// its input again and the failure presents as a driver that was simply
// never there.
//
// Saturating is the fail-safe direction for all three shapes used here: a
// "wait for delay" keeps waiting, a "fail after timeout" keeps retrying, and
// a bounded retry window stays open. None of them can be made to fire early
// by a clock that momentarily disagrees with itself.

unsafe fn log_error(s: &Cyw43State, msg: &[u8]) {
    let sys = &*s.syscalls;
    dev_log(sys, 1, msg.as_ptr(), msg.len());
}

unsafe fn log_info(s: &Cyw43State, msg: &[u8]) {
    let sys = &*s.syscalls;
    dev_log(sys, 3, msg.as_ptr(), msg.len());
}

// ============================================================================
// Decisions on bytes and status words, with no state behind them
// ============================================================================

/// A firmware event message: the fields of the `EVT_MSG_MIN_LEN`-byte
/// message that follows the `EVT_MSG_PREAMBLE`, big-endian on the wire.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct EventMsg {
    pub event_type: u32,
    pub flags: u16,
    pub status: u32,
    pub reason: u32,
    /// Bytes of event data after the message.
    pub datalen: u32,
}

fn be_u32(b: &[u8], at: usize) -> u32 {
    ((b[at] as u32) << 24)
        | ((b[at + 1] as u32) << 16)
        | ((b[at + 2] as u32) << 8)
        | (b[at + 3] as u32)
}

/// Parse the event message in `msg`, the bytes from the preamble on.
/// `None` when they do not hold a whole message.
pub fn parse_event_msg(msg: &[u8]) -> Option<EventMsg> {
    if msg.len() < EVT_MSG_PREAMBLE + EVT_MSG_MIN_LEN {
        return None;
    }
    let m = &msg[EVT_MSG_PREAMBLE..];
    Some(EventMsg {
        event_type: be_u32(m, EVT_TYPE_OFF),
        flags: ((m[EVT_FLAGS_OFF] as u16) << 8) | (m[EVT_FLAGS_OFF + 1] as u16),
        status: be_u32(m, EVT_STATUS_OFF),
        reason: be_u32(m, EVT_REASON_OFF),
        datalen: be_u32(m, EVT_DATALEN_OFF),
    })
}

/// Whether a `WLC_E_LINK` event reports the link up. The same event with
/// the flag clear reports it lost; its status is 0 either way.
pub fn link_event_up(flags: u16) -> bool {
    flags & WLC_EVENT_MSG_LINK != 0
}

/// Whether a `WLC_E_PSK_SUP` event reports the handshake failed: a key
/// exchange state ended by the supplicant's timeout.
pub fn sup_event_failed(status: u32, reason: u32) -> bool {
    (status == WLC_SUP_KEYXCHANGE
        || status == WLC_SUP_KEYXCHANGE_WAIT_M1
        || status == WLC_SUP_KEYXCHANGE_PREP_M4)
        && reason == WLC_E_SUP_WPA_PSK_TMO
}

/// Connected is the link up and the keys installed: a link without keys
/// passes no frame, and declaring it would start `ip`'s lease on a link
/// the handshake may still fail.
pub fn join_complete(link_up: bool, keyed: bool) -> bool {
    link_up && keyed
}

/// The Association Comeback time, in TUs, an association response's
/// information elements ask for, if they do: the first Timeout Interval
/// element of the comeback type. The TLV walk stops at the first element
/// that overruns `ies`.
pub fn comeback_from_ies(ies: &[u8]) -> Option<u32> {
    let mut off = 0usize;
    while off + 2 <= ies.len() {
        let tag = ies[off];
        let tlen = ies[off + 1] as usize;
        if off + 2 + tlen > ies.len() {
            return None;
        }
        if tag == IE_TIMEOUT_INTERVAL && tlen == 5 && ies[off + 2] == TIE_ASSOC_COMEBACK {
            let v = &ies[off + 3..off + 7];
            return Some(u32::from_le_bytes([v[0], v[1], v[2], v[3]]));
        }
        off += 2 + tlen;
    }
    None
}

/// The F2 packet length a status word advertises (0 with none pending).
pub fn f2_pkt_len(status: u32) -> usize {
    if status & STATUS_F2_PKT_AVAILABLE == 0 {
        return 0;
    }
    ((status >> STATUS_F2_PKT_LEN_SHIFT) & STATUS_F2_PKT_LEN_MASK) as usize
}

/// The F3 packet length a status word advertises (0 with none pending).
pub fn f3_pkt_len(status: u32) -> usize {
    if status & STATUS_F3_PKT_AVAILABLE == 0 {
        return 0;
    }
    ((status >> STATUS_F3_PKT_LEN_SHIFT) & STATUS_F3_PKT_LEN_MASK) as usize
}

/// Whether a status word shows a packet pending on F2 or F3.
pub fn rx_pending(status: u32) -> bool {
    status & (STATUS_F2_PKT_AVAILABLE | STATUS_F3_PKT_AVAILABLE) != 0
}

/// Whether the bus turn goes to a waiting frame although `status` shows a
/// packet pending: the chip takes an F2 write, and `rx_since_tx` reads have
/// gone since the last frame sent (`TX_TURN_AFTER_RX`). With nothing
/// pending the frame needs no turn; the gate is open to it.
pub fn tx_turn(status: u32, rx_since_tx: u8) -> bool {
    rx_pending(status) && status & STATUS_F2_RX_READY != 0 && rx_since_tx >= TX_TURN_AFTER_RX
}

/// Whether a CDC answer's `id` belongs to the command sequence whose first
/// command took `first` and whose latest took `last`. Ids are the SDPCM
/// sequence byte, so the window is compared in that byte's arithmetic and
/// survives its wrap.
pub fn cdc_id_in_sequence(first: u16, last: u16, id: u16) -> bool {
    let span = (last as u8).wrapping_sub(first as u8);
    let at = (id as u8).wrapping_sub(first as u8);
    at <= span
}

// LED state machine steps — direct backplane GPIO register access.
// Uses CHIPCOMMON_GPIO_* registers (0x18000064/68/6C) via gSPI backplane
// function, bypassing firmware CDC commands entirely. No WLC_UP, no SDPCM, no
// CDC response needed. Each step is one gSPI transaction.
//
// Init: WINDOW → CONTROL → OUTEN → OUT → ready (4 steps)
// Runtime: WINDOW (if needed) → READ → WRITE (read-modify-write, 1-3 steps)
const LED_OP_IDLE: u8 = 0;
const LED_OP_INIT_WINDOW: u8 = 1; // Set backplane window to CHIPCOMMON_BASE
const LED_OP_INIT_CONTROL: u8 = 2; // Clear GPIO_CONTROL bit 0 (GPIO mode, not peripheral)
const LED_OP_INIT_OUTEN: u8 = 3; // Set GPIO_OUTPUT_EN bit 0 (output enable)
const LED_OP_INIT_OUT: u8 = 4; // Clear GPIO_OUTPUT bit 0 (LED off)
const LED_OP_SEND_WINDOW: u8 = 5; // Set backplane window (if needed)
const LED_OP_SEND_WRITE: u8 = 6; // Write GPIO_OUTPUT bit 0

// What the upload transaction in flight writes. An upload runs one
// transaction a step: the one in flight is collected, then the next is
// started, so no step waits on the bus.
const UPLOAD_IDLE: u8 = 0;
/// The backplane window register, ahead of data outside the current window.
const UPLOAD_WINDOW: u8 = 1;
/// A chunk of the image (at most `FW_CHUNK_SIZE`, the backplane's block).
const UPLOAD_DATA: u8 = 2;

// ============================================================================
// Module API
// ============================================================================

fluxor_rt::module_facts! { state: Cyw43State }

// Same figure as data, for `pack` to record in the manifest so a graph's
// state-arena demand is summable host-side.

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes, `syscalls` the kernel's syscall table, and `params`
/// the config TLV blob of `params_len` bytes (may be null when it is empty).
#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
#[link_section = ".text.module_new"]
pub unsafe extern "C" fn module_new(
    in_chan: i32,
    out_chan: i32,
    ctrl_chan: i32,
    params: *const u8,
    params_len: usize,
    state: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    unsafe {
        if syscalls.is_null() || state.is_null() {
            return abi::answer::INVALID;
        }
        if state_size < core::mem::size_of::<Cyw43State>() {
            return abi::answer::NO_MEMORY;
        }

        // State memory is already zeroed by kernel's alloc_state()
        let s = &mut *(state as *mut Cyw43State);

        s.syscalls = syscalls as *const SyscallTable;
        s.in_chan = in_chan;
        s.out_chan = out_chan;
        s.ctrl_chan = ctrl_chan;

        // WiFi mode requires primary output; LED-only mode does not
        s.wifi_active = out_chan >= 0;

        // Discover secondary input/output ports
        s.led_chan = dev_channel_port(&*s.syscalls, 0, 1); // in[1]: LED control
        if s.led_chan >= 0 {
            log_info(s, b"[cyw43] led_chan wired");
        }
        s.led_pwm_period = 20; // 50Hz software PWM at 1ms step rate
        s.bt_in_chan = dev_channel_port(&*s.syscalls, 0, 2); // in[2]: BT HCI commands

        // Discover secondary output ports
        s.scan_out_chan = dev_channel_port(&*s.syscalls, 1, 1); // out[1]: scan text
        s.scan_bin_chan = dev_channel_port(&*s.syscalls, 1, 2); // out[2]: scan binary
        s.status_chan = dev_channel_port(&*s.syscalls, 1, 3); // out[3]: status events
        s.bt_out_chan = dev_channel_port(&*s.syscalls, 1, 4); // out[4]: BT HCI events
        s.netif_state_chan = dev_channel_port(&*s.syscalls, 1, 5); // out[5]: netif state

        // Parse TLV params (sets defaults from schema if not in config)
        if !params.is_null() && params_len > 0 {
            params_def::parse_tlv(s, params, params_len);
        } else {
            // Apply schema defaults when no params provided
            s.pio_idx = 1;
            s.dio_pin = 24;
            s.clk_pin = 29;
            s.cs_pin = 25;
            s.pwr_pin = 23;
        }
        s.pending_ioctl_status = IOCTL_UNANSWERED;
        s.phase = Cyw43Phase::Init;
        s.substep = 0;

        0
    }
}

#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    unsafe {
        if state.is_null() {
            return StepReturn::error(abi::answer::FAILED);
        }
        let s = &mut *(state as *mut Cyw43State);
        if s.syscalls.is_null() {
            return StepReturn::error(abi::answer::FAILED);
        }

        // ════════════════════════════════════════════════════════════════
        // CYW43439 bring-up phases (gSPI init sequence)
        // ════════════════════════════════════════════════════════════════
        //
        // Phase          | Trigger                  | Next            | Notes
        // ───────────────|──────────────────────────|─────────────────|──────────────────
        // Init           | always                   | PowerOn         | claim PIO + GPIO
        // PowerOn        | power-on delay elapsed   | GspiInit        | WL_REG_ON high, 150ms
        // GspiInit       | gSPI test pattern ok     | ChipPrep        | bus config + ALP clk
        // ChipPrep       | cores reset, RAM cleared | LoadFw          | multi-substep
        // LoadFw         | firmware uploaded         | LoadNvram       | 64B backplane chunks
        // LoadNvram      | NVRAM uploaded            | WaitReady       | + NVRAM length token
        // WaitReady      | HT clock available       | InitWifi        | poll HT_AVAILABLE
        // InitWifi       | CDC command sequence complete  | RegisterNetif   | multi-substep
        // RegisterNetif  | netif + events created   | Running         |
        // Running        | (steady state)           | —               | event/frame loop
        // Error          | (terminal)               | —               | returns -1
        //
        // Every phase → Error on any failed substep (r < 0).
        // substep: u8 counter within a phase (sequential, not named states).
        //
        let phase_before = s.phase;
        let substep_before = s.substep;
        let r = match s.phase {
            Cyw43Phase::Init => step_init(s),
            Cyw43Phase::PowerOn => step_power_on(s),
            Cyw43Phase::GspiInit => step_gspi_init(s),
            Cyw43Phase::ChipPrep => step_chip_prep(s),
            Cyw43Phase::LoadFw => step_load_fw(s),
            Cyw43Phase::LoadNvram => step_load_nvram(s),
            Cyw43Phase::WaitReady => step_wait_ready(s),
            Cyw43Phase::LoadClm => step_load_clm(s),
            Cyw43Phase::InitWifi => step_init_wifi(s),
            Cyw43Phase::RegisterNetif => step_register_netif(s),
            Cyw43Phase::Running => step_running(s),
            Cyw43Phase::Error => StepReturn::error(abi::answer::FAILED),
        };
        // A halt says where it happened. Every phase turns a failed substep
        // into `Error` and `-1`, and a module that returns `-1` is retired
        // by the scheduler without a word; the phase and substep it was in
        // are the only clue there is, and they are gone with it.
        if r.is_error() && phase_before as u8 != Cyw43Phase::Error as u8 {
            let mut line = *b"[cyw43] halt phase=00 substep=000";
            let ph = phase_before as u8 as u32;
            line[19] = b'0' + ((ph / 10) % 10) as u8;
            line[20] = b'0' + (ph % 10) as u8;
            let sub = substep_before as u32;
            line[30] = b'0' + ((sub / 100) % 10) as u8;
            line[31] = b'0' + ((sub / 10) % 10) as u8;
            line[32] = b'0' + (sub % 10) as u8;
            log_error(s, &line);
        }
        // Until the driver is running, say where bring-up is once a second:
        // a wait that never ends is otherwise indistinguishable from one
        // that has not started, and most waits here have no timeout.
        if phase_before as u8 != Cyw43Phase::Running as u8 {
            let sys = &*s.syscalls;
            let now = dev_millis(sys);
            if now.saturating_sub(s.wait_report_ms) >= 1000 {
                s.wait_report_ms = now;
                let mut line = *b"[cyw43] bringup phase=00 substep=000 txn=0 status=00000000";
                let ph = s.phase as u8 as u32;
                line[22] = b'0' + ((ph / 10) % 10) as u8;
                line[23] = b'0' + (ph % 10) as u8;
                let sub = s.substep as u32;
                line[33] = b'0' + ((sub / 100) % 10) as u8;
                line[34] = b'0' + ((sub / 10) % 10) as u8;
                line[35] = b'0' + (sub % 10) as u8;
                line[41] = b'0' + (s.txn_step as u8);
                let st = s.last_status;
                let mut k = 0;
                while k < 8 {
                    let nib = ((st >> (28 - 4 * k)) & 0xF) as u8;
                    line[50 + k] = hex::digit(nib);
                    k += 1;
                }
                log_info(s, &line);
            }
        }
        r
    }
}

// ============================================================================
// Bring-up steps
// ============================================================================

/// Acquire the hardware handles the rest of bring-up drives.
unsafe fn step_init(s: &mut Cyw43State) -> StepReturn {
    let sys = &*s.syscalls;

    match s.substep {
        0 => {
            // Claim power pin (output, initially low = off)
            let mut pwr_arg = [s.pwr_pin];
            let h = (sys.provider_open)(
                HAL_GPIO_CONTRACT,
                dev_gpio::SET_OUTPUT,
                pwr_arg.as_mut_ptr(),
                1,
            );
            if h < 0 {
                log_error(s, b"[cyw43] pwr pin fail");
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.pwr_handle = h;
            let mut lvl = [0u8];
            (sys.provider_call)(
                h,
                dev_gpio::SET_LEVEL,
                lvl.as_mut_ptr(),
                1,
                core::ptr::null_mut(),
                0,
            );

            // Claim CS pin (output, initially high = deasserted)
            let mut cs_arg = [s.cs_pin];
            let h = (sys.provider_open)(
                HAL_GPIO_CONTRACT,
                dev_gpio::SET_OUTPUT,
                cs_arg.as_mut_ptr(),
                1,
            );
            if h < 0 {
                log_error(s, b"[cyw43] cs pin fail");
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.cs_handle = h;
            let mut lvl = [1u8];
            (sys.provider_call)(
                h,
                dev_gpio::SET_LEVEL,
                lvl.as_mut_ptr(),
                1,
                core::ptr::null_mut(),
                0,
            );

            // Allocate PIO command slot — tracked against HAL_PIO.
            let mut alloc_arg = [s.pio_idx, 0u8];
            let h = (sys.provider_open)(
                HAL_PIO_CONTRACT,
                dev_pio::CMD_ALLOC,
                alloc_arg.as_mut_ptr(),
                2,
            );
            if h < 0 {
                log_error(s, b"[cyw43] pio alloc fail");
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.pio_handle = h;

            s.substep = 1;
            StepReturn::Continue
        }
        1 => {
            // Load gSPI PIO program
            let mut load_arg = abi::platform::rp::pio::load_program::encode(
                GSPI_PIO_WRAP_TARGET,
                GSPI_PIO_WRAP,
                GSPI_PIO_SIDESET_BITS,
                0,
            );
            let mut program = [0u8; 2 * GSPI_PIO_PROGRAM.len()];
            let mut i = 0usize;
            while i < GSPI_PIO_PROGRAM.len() {
                let w = GSPI_PIO_PROGRAM[i].to_le_bytes();
                program[2 * i] = w[0];
                program[2 * i + 1] = w[1];
                i += 1;
            }
            let r = (sys.provider_call)(
                s.pio_handle,
                dev_pio::CMD_LOAD_PROGRAM,
                load_arg.as_mut_ptr(),
                load_arg.len(),
                program.as_mut_ptr(),
                program.len(),
            );
            if r < 0 {
                log_error(s, b"[cyw43] pio prog fail");
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }

            // Configure PIO pins
            let cfg_args = abi::platform::rp::pio::CmdConfigureArgs {
                data_pin: s.dio_pin,
                clk_pin: s.clk_pin,
                _pad: [0; 2],
                clock_div: DEFAULT_CLOCK_DIV,
            };
            let r = (sys.provider_call)(
                s.pio_handle,
                dev_pio::CMD_CONFIGURE,
                &cfg_args as *const _ as *mut u8,
                core::mem::size_of::<abi::platform::rp::pio::CmdConfigureArgs>(),
                core::ptr::null_mut(),
                0,
            );
            if r < 0 {
                log_error(s, b"[cyw43] pio cfg fail");
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }

            log_info(s, b"[cyw43] pio ok, powering on");
            s.phase = Cyw43Phase::PowerOn;
            s.substep = 0;
            s.last_time_ms = dev_millis(sys);
            StepReturn::Continue
        }
        _ => {
            s.substep = 0;
            StepReturn::Continue
        }
    }
}

/// Power the chip on and wait out its startup time.
unsafe fn step_power_on(s: &mut Cyw43State) -> StepReturn {
    let sys = &*s.syscalls;

    match s.substep {
        0 => {
            // Assert power (high)
            let mut lvl = [1u8];
            (sys.provider_call)(
                s.pwr_handle,
                dev_gpio::SET_LEVEL,
                lvl.as_mut_ptr(),
                1,
                core::ptr::null_mut(),
                0,
            );
            s.last_time_ms = dev_millis(sys);
            s.substep = 1;
            StepReturn::Continue
        }
        1 => {
            // Wait for power-on delay
            let now = dev_millis(sys);
            if now.saturating_sub(s.last_time_ms) >= POWER_ON_DELAY_MS {
                log_info(s, b"[cyw43] pwr delay done, gspi init");
                s.phase = Cyw43Phase::GspiInit;
                s.substep = 0;
            }
            StepReturn::Continue
        }
        _ => {
            s.substep = 0;
            StepReturn::Continue
        }
    }
}

/// Bring up the gSPI bus and confirm the chip answers on it.
///
/// Sequence (the cyw43-driver's init_bus):
///   0-1: Read TEST_RO with swap16 until FEEDBEAD (chip ready, still in 16-bit mode)
///   2-3: Write combined bus config (BUS_CONFIG_INIT) with swap16 (sets 32-bit mode)
///   4-5: Write F1 response delay = 4 (now in 32-bit mode, normal write)
///   6-7: Read TEST_RO normal to verify 32-bit mode works
///   8+:  ALP clock, interrupts, etc.
unsafe fn step_gspi_init(s: &mut Cyw43State) -> StepReturn {
    let sys = &*s.syscalls;

    match s.substep {
        // ---- Step 0-1: Poll TEST_RO in 16-bit swapped mode ----
        0 => {
            s.last_time_ms = dev_millis(sys);
            s.substep = 1;
            StepReturn::Continue
        }
        1 => {
            // Read TEST_RO with swap16 (chip still in 16-bit word mode).
            // The PIO provider may still be setting the bus up: retried.
            let r = gspi::bus_read32_swapped_start(s, REG_BUS_TEST_RO);
            if r == abi::answer::RETRY {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 2;
            StepReturn::Continue
        }
        2 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }

            let test_val = gspi::rxn_u32_swapped(s);
            if test_val == TEST_PATTERN {
                log_info(s, b"[cyw43] test_ro ok");
                s.substep = 3;
                return StepReturn::Continue;
            }

            // Retry until timeout
            let elapsed = dev_millis(sys).saturating_sub(s.last_time_ms);
            if elapsed < 1000 {
                s.substep = 1; // retry
                return StepReturn::Continue;
            }

            log_error(s, b"[cyw43] test reg fail");
            s.phase = Cyw43Phase::Error;
            StepReturn::error(abi::answer::FAILED)
        }

        // ---- Step 3-4: Write combined bus config with swap16 ----
        3 => {
            // Write BUS_CONFIG_INIT (ctrl + resp_delay + status_en) as 32-bit swapped
            let r = gspi::bus_write32_swapped_start(s, REG_BUS_CTRL, BUS_CONFIG_INIT);
            if r < 0 {
                log_error(s, b"[cyw43] bus cfg fail");
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 4;
            StepReturn::Continue
        }
        4 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 5;
            StepReturn::Continue
        }

        // ---- Step 5-6: Write F1 response delay (now in 32-bit mode) ----
        5 => {
            // Chip is now in 32-bit word mode; use normal (unswapped) writes
            let r = gspi::bus_write8_start(s, REG_BUS_RESP_DELAY_F1, GSPI_RESPONSE_DELAY as u8);
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 6;
            StepReturn::Continue
        }
        6 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 7;
            StepReturn::Continue
        }

        // ---- Step 7-8: Verify TEST_RO in normal 32-bit mode ----
        7 => {
            let r = gspi::bus_read32_start(s, REG_BUS_TEST_RO);
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 8;
            StepReturn::Continue
        }
        8 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }

            let test_val = gspi::rxn_u32(s);
            if test_val != TEST_PATTERN {
                log_error(s, b"[cyw43] 32bit verify fail");
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 9;
            StepReturn::Continue
        }

        // ---- Step 9+: ALP clock, interrupts ----
        9 => {
            // Enable ALP clock
            let r = gspi::wrapper_write8_start(s, REG_BP_CHIP_CLOCK_CSR, BP_CLK_ALP_REQUEST as u8);
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 10;
            StepReturn::Continue
        }
        10 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.last_time_ms = dev_millis(sys);
            s.substep = 11;
            StepReturn::Continue
        }
        11 => {
            // Poll for ALP clock available
            let r = gspi::wrapper_read8_start(s, REG_BP_CHIP_CLOCK_CSR);
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 12;
            StepReturn::Continue
        }
        12 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }

            let clk = gspi::rxn_u8(s) as u32;
            if clk & BP_CLK_ALP_AVAILABLE != 0 {
                s.substep = 13;
            } else {
                let now = dev_millis(sys);
                if now.saturating_sub(s.last_time_ms) > ALP_TIMEOUT_MS {
                    log_error(s, b"[cyw43] alp timeout");
                    s.phase = Cyw43Phase::Error;
                    return StepReturn::error(abi::answer::FAILED);
                }
                s.substep = 11; // Poll again
            }
            StepReturn::Continue
        }
        13 => {
            // Clear ALP request, force ALP (required before backplane access)
            let r = gspi::wrapper_write8_start(s, REG_BP_CHIP_CLOCK_CSR, BP_CLK_FORCE_ALP as u8);
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 14;
            StepReturn::Continue
        }
        14 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 15;
            StepReturn::Continue
        }
        15 => {
            // Enable F2 packet available interrupt
            let irq_en = IRQ_F2_PACKET_AVAILABLE | IRQ_DATA_UNAVAILABLE;
            let r = gspi::bus_write32_start(s, REG_BUS_INTERRUPT_ENABLE, irq_en);
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 16;
            StepReturn::Continue
        }
        16 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }

            // Always proceed to ChipPrep → firmware loading.
            // CYW43 GPIO needs firmware + HT clock to drive physical pins.
            log_info(s, b"[cyw43] gspi ok, chip prep");
            s.phase = Cyw43Phase::ChipPrep;
            s.substep = 0;
            StepReturn::Continue
        }

        _ => {
            s.substep = 0;
            StepReturn::Continue
        }
    }
}

/// Prepare the chip: disable the WLAN core, reset SOCSRAM, configure remap.
///
/// The init sequence before firmware upload:
///   core_disable(WLAN)      — ensure ARM core is stopped
///   core_disable(SOCSRAM)   — stop SOCSRAM
///   core_reset(SOCSRAM)     — bring SOCSRAM out of reset with clocks
///   SOCSRAM remap disable   — write bankx registers for 4343x
///
/// Each backplane operation uses 2 substeps (start + poll), plus window
/// changes (2 substeps) and 1ms delays where required by the chip.
unsafe fn step_chip_prep(s: &mut Cyw43State) -> StepReturn {
    let sys = &*s.syscalls;

    match s.substep {
        // ================================================================
        // core_disable(WLAN): wrapper base = 0x18103000
        //   IOCTRL   = 0x18103408
        //   RESETCTRL = 0x18103800
        //   Both in window 0x18100000
        // ================================================================

        // Set window for WLAN wrapper registers
        0 => {
            let r = gspi::bp_set_window(s, WLAN_WRAPPER_BASE + AI_RESETCTRL_OFFSET);
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            if r > 0 {
                s.substep = 1;
                return StepReturn::Continue;
            }
            s.substep = 2;
            StepReturn::Continue
        }
        1 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            gspi::bp_window_done(s);
            s.substep = 2;
            StepReturn::Continue
        }
        // Dummy read of RESETCTRL
        2 => {
            let r = gspi::bp_read8_start(s, WLAN_WRAPPER_BASE + AI_RESETCTRL_OFFSET);
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 3;
            StepReturn::Continue
        }
        3 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 4;
            StepReturn::Continue
        }
        // Read RESETCTRL — check if already in reset
        4 => {
            let r = gspi::bp_read8_start(s, WLAN_WRAPPER_BASE + AI_RESETCTRL_OFFSET);
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 5;
            StepReturn::Continue
        }
        5 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            let val = gspi::rxn_u8(s);
            if val & AI_RESETCTRL_BIT_RESET != 0 {
                // Already in reset — skip to core_disable(SOCSRAM)
                s.substep = 16;
                return StepReturn::Continue;
            }
            s.substep = 6;
            StepReturn::Continue
        }
        // Write 0 to IOCTRL (disable clocks)
        6 => {
            let r = gspi::bp_write8_start(s, WLAN_WRAPPER_BASE + AI_IOCTRL_OFFSET, 0);
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 7;
            StepReturn::Continue
        }
        7 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 8;
            StepReturn::Continue
        }
        // Readback IOCTRL
        8 => {
            let r = gspi::bp_read8_start(s, WLAN_WRAPPER_BASE + AI_IOCTRL_OFFSET);
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 9;
            StepReturn::Continue
        }
        9 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            // 1ms delay
            s.last_time_ms = dev_millis(sys);
            s.substep = 10;
            StepReturn::Continue
        }
        10 => {
            if dev_millis(sys).saturating_sub(s.last_time_ms) < 1 {
                return StepReturn::Continue;
            }
            s.substep = 11;
            StepReturn::Continue
        }
        // Assert reset
        11 => {
            let r = gspi::bp_write8_start(
                s,
                WLAN_WRAPPER_BASE + AI_RESETCTRL_OFFSET,
                AI_RESETCTRL_BIT_RESET,
            );
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 12;
            StepReturn::Continue
        }
        12 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 13;
            StepReturn::Continue
        }
        // Readback RESETCTRL
        13 => {
            let r = gspi::bp_read8_start(s, WLAN_WRAPPER_BASE + AI_RESETCTRL_OFFSET);
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 14;
            StepReturn::Continue
        }
        14 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 16;
            StepReturn::Continue // Skip 15, fall through to SOCSRAM
        }

        // ================================================================
        // core_disable(SOCSRAM): wrapper base = 0x18104000
        //   IOCTRL    = 0x18104408
        //   RESETCTRL = 0x18104800
        //   Window = 0x18104000
        // ================================================================

        // Set window for SOCSRAM wrapper registers
        16 => {
            let r = gspi::bp_set_window(s, SOCSRAM_WRAPPER_BASE + AI_RESETCTRL_OFFSET);
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            if r > 0 {
                s.substep = 17;
                return StepReturn::Continue;
            }
            s.substep = 18;
            StepReturn::Continue
        }
        17 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            gspi::bp_window_done(s);
            s.substep = 18;
            StepReturn::Continue
        }
        // Dummy read RESETCTRL
        18 => {
            let r = gspi::bp_read8_start(s, SOCSRAM_WRAPPER_BASE + AI_RESETCTRL_OFFSET);
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 19;
            StepReturn::Continue
        }
        19 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 20;
            StepReturn::Continue
        }
        // Read RESETCTRL — check if already in reset
        20 => {
            let r = gspi::bp_read8_start(s, SOCSRAM_WRAPPER_BASE + AI_RESETCTRL_OFFSET);
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 21;
            StepReturn::Continue
        }
        21 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            let val = gspi::rxn_u8(s);
            if val & AI_RESETCTRL_BIT_RESET != 0 {
                // Already in reset — skip to core_reset enable part
                s.substep = 32;
                return StepReturn::Continue;
            }
            s.substep = 22;
            StepReturn::Continue
        }
        // Write 0 to IOCTRL
        22 => {
            let r = gspi::bp_write8_start(s, SOCSRAM_WRAPPER_BASE + AI_IOCTRL_OFFSET, 0);
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 23;
            StepReturn::Continue
        }
        23 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 24;
            StepReturn::Continue
        }
        // Readback IOCTRL
        24 => {
            let r = gspi::bp_read8_start(s, SOCSRAM_WRAPPER_BASE + AI_IOCTRL_OFFSET);
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 25;
            StepReturn::Continue
        }
        25 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.last_time_ms = dev_millis(sys);
            s.substep = 26;
            StepReturn::Continue
        }
        26 => {
            if dev_millis(sys).saturating_sub(s.last_time_ms) < 1 {
                return StepReturn::Continue;
            }
            s.substep = 27;
            StepReturn::Continue
        }
        // Assert reset
        27 => {
            let r = gspi::bp_write8_start(
                s,
                SOCSRAM_WRAPPER_BASE + AI_RESETCTRL_OFFSET,
                AI_RESETCTRL_BIT_RESET,
            );
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 28;
            StepReturn::Continue
        }
        28 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 29;
            StepReturn::Continue
        }
        // Readback RESETCTRL
        29 => {
            let r = gspi::bp_read8_start(s, SOCSRAM_WRAPPER_BASE + AI_RESETCTRL_OFFSET);
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 30;
            StepReturn::Continue
        }
        30 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 32;
            StepReturn::Continue // Skip 31, fall through to core_reset enable
        }

        // ================================================================
        // core_reset(SOCSRAM) part 2: bring out of reset
        // Still in SOCSRAM wrapper window
        // ================================================================

        // Write FGC | CLOCK_EN to IOCTRL
        32 => {
            let r = gspi::bp_write8_start(
                s,
                SOCSRAM_WRAPPER_BASE + AI_IOCTRL_OFFSET,
                AI_IOCTRL_BIT_FGC | AI_IOCTRL_BIT_CLOCK_EN,
            );
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 33;
            StepReturn::Continue
        }
        33 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 34;
            StepReturn::Continue
        }
        // Readback IOCTRL
        34 => {
            let r = gspi::bp_read8_start(s, SOCSRAM_WRAPPER_BASE + AI_IOCTRL_OFFSET);
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 35;
            StepReturn::Continue
        }
        35 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 36;
            StepReturn::Continue
        }
        // Deassert reset
        36 => {
            let r = gspi::bp_write8_start(s, SOCSRAM_WRAPPER_BASE + AI_RESETCTRL_OFFSET, 0);
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 37;
            StepReturn::Continue
        }
        37 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            // 1ms delay
            s.last_time_ms = dev_millis(sys);
            s.substep = 38;
            StepReturn::Continue
        }
        38 => {
            if dev_millis(sys).saturating_sub(s.last_time_ms) < 1 {
                return StepReturn::Continue;
            }
            s.substep = 39;
            StepReturn::Continue
        }
        // Remove force-clock, keep clock-enable
        39 => {
            let r = gspi::bp_write8_start(
                s,
                SOCSRAM_WRAPPER_BASE + AI_IOCTRL_OFFSET,
                AI_IOCTRL_BIT_CLOCK_EN,
            );
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 40;
            StepReturn::Continue
        }
        40 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 41;
            StepReturn::Continue
        }
        // Readback IOCTRL
        41 => {
            let r = gspi::bp_read8_start(s, SOCSRAM_WRAPPER_BASE + AI_IOCTRL_OFFSET);
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 42;
            StepReturn::Continue
        }
        42 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            // 1ms delay
            s.last_time_ms = dev_millis(sys);
            s.substep = 43;
            StepReturn::Continue
        }
        43 => {
            if dev_millis(sys).saturating_sub(s.last_time_ms) < 1 {
                return StepReturn::Continue;
            }
            s.substep = 44;
            StepReturn::Continue
        }

        // ================================================================
        // SOCSRAM remap: disable SRAM_3 remap (4343x specific)
        //   bp_write32(SOCSRAM_BASE + 0x10, 3)
        //   bp_write32(SOCSRAM_BASE + 0x44, 0)
        //   Window = 0x18000000
        // ================================================================

        // Set window for SOCSRAM core registers
        44 => {
            let r = gspi::bp_set_window(s, SOCSRAM_BASE + SOCSRAM_BANKX_INDEX);
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            if r > 0 {
                s.substep = 45;
                return StepReturn::Continue;
            }
            s.substep = 46;
            StepReturn::Continue
        }
        45 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            gspi::bp_window_done(s);
            s.substep = 46;
            StepReturn::Continue
        }
        // Write BANKX_INDEX = 3
        46 => {
            let r = gspi::bp_write32_start(s, SOCSRAM_BASE + SOCSRAM_BANKX_INDEX, 3);
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 47;
            StepReturn::Continue
        }
        47 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 48;
            StepReturn::Continue
        }
        // Write BANKX_PDA = 0
        48 => {
            let r = gspi::bp_write32_start(s, SOCSRAM_BASE + SOCSRAM_BANKX_PDA, 0);
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 49;
            StepReturn::Continue
        }
        49 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }

            log_info(s, b"[cyw43] chip prep done, loading fw");
            s.phase = Cyw43Phase::LoadFw;
            s.substep = 0;
            s.fw_offset = 0;
            StepReturn::Continue
        }
        _ => {
            s.substep = 0;
            StepReturn::Continue
        }
    }
}

/// Collect the upload transaction in flight. `Ok(true)` when a data write
/// completed (its `upload_len` bytes are on the chip), `Ok(false)` when
/// nothing completed this step or a window write did, `Err` on a bus error.
unsafe fn upload_collect(s: &mut Cyw43State) -> Result<bool, ()> {
    if s.upload_txn == UPLOAD_IDLE {
        return Ok(false);
    }
    let r = gspi::txn_poll(s);
    if r == 0 {
        return Ok(false);
    }
    let was = s.upload_txn;
    s.upload_txn = UPLOAD_IDLE;
    if r < 0 {
        return Err(());
    }
    if was == UPLOAD_WINDOW {
        gspi::bp_window_done(s);
        return Ok(false);
    }
    Ok(true)
}

/// Start the next upload transaction for `len` bytes (one chunk) at
/// backplane `addr`: the window register first when `addr` lies outside the
/// current window, else the data, recorded as covering `advance` bytes of
/// the image.
unsafe fn upload_start(
    s: &mut Cyw43State,
    addr: u32,
    data: *const u8,
    len: usize,
    advance: u16,
) -> Result<(), ()> {
    let r = gspi::bp_set_window(s, addr);
    if r < 0 {
        return Err(());
    }
    if r > 0 {
        s.upload_txn = UPLOAD_WINDOW;
        return Ok(());
    }
    if gspi::bp_write_block_start(s, addr, data, len) < 0 {
        return Err(());
    }
    s.upload_txn = UPLOAD_DATA;
    s.upload_len = advance;
    Ok(())
}

/// Upload firmware into the chip's ATCM RAM, one 64-byte backplane write
/// (or window change) a step.
unsafe fn step_load_fw(s: &mut Cyw43State) -> StepReturn {
    let fw = FIRMWARE;
    let fw_len = fw.len() as u32;

    match upload_collect(s) {
        Err(()) => {
            s.phase = Cyw43Phase::Error;
            return StepReturn::error(abi::answer::FAILED);
        }
        Ok(true) => s.fw_offset += s.upload_len as u32,
        Ok(false) => {}
    }
    if s.upload_txn != UPLOAD_IDLE {
        return StepReturn::Continue;
    }

    if s.fw_offset >= fw_len {
        log_info(s, b"[cyw43] fw loaded, nvram next");
        s.phase = Cyw43Phase::LoadNvram;
        s.substep = 0;
        s.fw_offset = 0;
        return StepReturn::Continue;
    }

    let remaining = fw_len - s.fw_offset;
    let chunk = if remaining > FW_CHUNK_SIZE as u32 {
        FW_CHUNK_SIZE
    } else {
        remaining as usize
    };
    let addr = ATCM_RAM_BASE + s.fw_offset;
    let fw_ptr = fw.as_ptr().add(s.fw_offset as usize);
    if upload_start(s, addr, fw_ptr, chunk, chunk as u16).is_err() {
        s.phase = Cyw43Phase::Error;
        return StepReturn::error(abi::answer::FAILED);
    }
    StepReturn::Continue
}

/// Upload NVRAM to the end of chip RAM, then write its length magic word,
/// one backplane transaction a step like `step_load_fw`.
///
/// substep 0 uploads the image, substep 1 writes the magic word.
unsafe fn step_load_nvram(s: &mut Cyw43State) -> StepReturn {
    let nvram = NVRAM;
    let nvram_len_aligned = ((nvram.len() + 3) & !3) as u32;
    let nvram_base_addr = ATCM_RAM_BASE + CHIP_RAM_SIZE - 4 - nvram_len_aligned;
    let magic_addr = ATCM_RAM_BASE + CHIP_RAM_SIZE - 4;

    let mut wrote = match upload_collect(s) {
        Err(()) => {
            s.phase = Cyw43Phase::Error;
            return StepReturn::error(abi::answer::FAILED);
        }
        Ok(w) => w,
    };
    if s.upload_txn != UPLOAD_IDLE {
        return StepReturn::Continue;
    }

    if s.substep == 0 {
        if wrote {
            s.fw_offset += s.upload_len as u32;
        }
        if s.fw_offset < nvram_len_aligned {
            // The aligned tail past the image is the zero padding
            // `txn_write` adds to the last chunk.
            let remaining = nvram_len_aligned - s.fw_offset;
            let chunk = if remaining > FW_CHUNK_SIZE as u32 {
                FW_CHUNK_SIZE
            } else {
                remaining as usize
            };
            let actual = chunk.min(nvram.len().saturating_sub(s.fw_offset as usize));
            let addr = nvram_base_addr + s.fw_offset;
            let ptr = nvram.as_ptr().add(s.fw_offset as usize);
            if upload_start(s, addr, ptr, actual, chunk as u16).is_err() {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            return StepReturn::Continue;
        }
        s.substep = 1;
        wrote = false;
    }

    if wrote {
        log_info(s, b"[cyw43] nvram done, wait ready");
        s.phase = Cyw43Phase::WaitReady;
        s.substep = 0;
        s.fw_offset = 0;
        return StepReturn::Continue;
    }
    let nvram_len_words = nvram_len_aligned / 4;
    let magic = ((!nvram_len_words << 16) | nvram_len_words).to_le_bytes();
    if upload_start(s, magic_addr, magic.as_ptr(), magic.len(), 0).is_err() {
        s.phase = Cyw43Phase::Error;
        return StepReturn::error(abi::answer::FAILED);
    }
    StepReturn::Continue
}

/// Upload the CLM blob through an iovar.
unsafe fn step_load_clm(s: &mut Cyw43State) -> StepReturn {
    let clm = CLM;
    let clm_len = clm.len() as u32;

    match s.substep {
        0 => {
            if s.fw_offset >= clm_len {
                s.phase = Cyw43Phase::InitWifi;
                s.substep = 0;
                s.fw_offset = 0;
                let sys = &*s.syscalls;
                s.last_time_ms = dev_millis(sys);
                return StepReturn::Continue;
            }

            // Build clm_load iovar: "clmload\0" + header + chunk
            let remaining = clm_len - s.fw_offset;
            let chunk = if remaining > CLM_CHUNK_SIZE as u32 {
                CLM_CHUNK_SIZE
            } else {
                remaining as usize
            };

            // CLM download header (12 bytes): flag(u16), type(u16), len(u32), crc(u32)
            // The flag always includes DOWNLOAD_FLAG_HANDLER_VER (0x1000)
            let mut flag: u16 = 0x1000; // HANDLER_VER
            if s.fw_offset == 0 {
                flag |= 0x0002;
            } // DL_BEGIN
            if s.fw_offset + chunk as u32 >= clm_len {
                flag |= 0x0004;
            } // DL_END

            let iovar_name = b"clmload\0";
            let hdr_len = iovar_name.len() + 12 + chunk;

            // Build SDPCM + CDC header
            let sdpcm_len = gspi::build_ioctl_header(
                &mut s.frame_buf,
                SDPCM_CHAN_CONTROL,
                s.sdpcm_seq,
                WLC_SET_VAR,
                0,
                hdr_len,
            );

            // Copy iovar name (pointer-based to avoid bounds checks)
            let fb = s.frame_buf.as_mut_ptr();
            let mut i = 0;
            let base = sdpcm_len;
            while i < iovar_name.len() {
                *fb.add(base + i) = iovar_name[i];
                i += 1;
            }

            // CLM download header (12 bytes): flag(u16) + type(u16) + len(u32) + crc(u32)
            let hdr_base = base + iovar_name.len();
            *fb.add(hdr_base) = (flag & 0xFF) as u8;
            *fb.add(hdr_base + 1) = ((flag >> 8) & 0xFF) as u8;
            *fb.add(hdr_base + 2) = 0x02; // type = DOWNLOAD_TYPE_CLM
            *fb.add(hdr_base + 3) = 0x00;
            let len_bytes = (chunk as u32).to_le_bytes();
            *fb.add(hdr_base + 4) = len_bytes[0];
            *fb.add(hdr_base + 5) = len_bytes[1];
            *fb.add(hdr_base + 6) = len_bytes[2];
            *fb.add(hdr_base + 7) = len_bytes[3];
            // crc = 0
            *fb.add(hdr_base + 8) = 0;
            *fb.add(hdr_base + 9) = 0;
            *fb.add(hdr_base + 10) = 0;
            *fb.add(hdr_base + 11) = 0;

            // Copy CLM data
            let data_base = hdr_base + 12;
            let clm_ptr = clm.as_ptr().add(s.fw_offset as usize);
            i = 0;
            while i < chunk {
                *fb.add(data_base + i) = *clm_ptr.add(i);
                i += 1;
            }

            let total = sdpcm_len + hdr_len;
            s.sdpcm_seq = s.sdpcm_seq.wrapping_add(1);

            let r = gspi::wlan_write_start(s, s.frame_buf.as_ptr(), total);
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 1;
            StepReturn::Continue
        }
        1 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }

            let remaining = clm_len - s.fw_offset;
            let chunk = if remaining > CLM_CHUNK_SIZE as u32 {
                CLM_CHUNK_SIZE as u32
            } else {
                remaining
            };
            s.fw_offset += chunk;
            s.substep = 0;
            StepReturn::Continue
        }
        _ => {
            s.substep = 0;
            StepReturn::Continue
        }
    }
}

/// Reset the WLAN core, then wait for the HT clock and F2 to come ready.
///
/// The sequence:
///   1. core_disable(WLAN) via wrapper registers at 0x18103000
///   2. Enable WLAN core (FGC|CLOCK_EN → deassert reset → 1ms → CLOCK_EN → 1ms)
///   3. Poll HT_AVAILABLE in chip clock CSR (firmware brings this up, ~29ms)
///   4. Poll F2_RX_READY in bus status
unsafe fn step_wait_ready(s: &mut Cyw43State) -> StepReturn {
    let sys = &*s.syscalls;

    match s.substep {
        // ================================================================
        // core_disable(WLAN) — same pattern as chip_prep but repeated
        // because core_reset always starts with core_disable.
        // WLAN wrapper: IOCTRL=0x18103408, RESETCTRL=0x18103800
        // ================================================================

        // Set window for WLAN wrapper
        0 => {
            let r = gspi::bp_set_window(s, WLAN_WRAPPER_BASE + AI_RESETCTRL_OFFSET);
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            if r > 0 {
                s.substep = 1;
                return StepReturn::Continue;
            }
            s.substep = 2;
            StepReturn::Continue
        }
        1 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            gspi::bp_window_done(s);
            s.substep = 2;
            StepReturn::Continue
        }
        // Dummy read RESETCTRL
        2 => {
            let r = gspi::bp_read8_start(s, WLAN_WRAPPER_BASE + AI_RESETCTRL_OFFSET);
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 3;
            StepReturn::Continue
        }
        3 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 4;
            StepReturn::Continue
        }
        // Read RESETCTRL — check if already in reset
        4 => {
            let r = gspi::bp_read8_start(s, WLAN_WRAPPER_BASE + AI_RESETCTRL_OFFSET);
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 5;
            StepReturn::Continue
        }
        5 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            let val = gspi::rxn_u8(s);
            if val & AI_RESETCTRL_BIT_RESET != 0 {
                // Already in reset — skip to core_reset enable part
                s.substep = 16;
                return StepReturn::Continue;
            }
            s.substep = 6;
            StepReturn::Continue
        }
        // Write 0 to IOCTRL (disable clocks)
        6 => {
            let r = gspi::bp_write8_start(s, WLAN_WRAPPER_BASE + AI_IOCTRL_OFFSET, 0);
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 7;
            StepReturn::Continue
        }
        7 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 8;
            StepReturn::Continue
        }
        // Readback IOCTRL
        8 => {
            let r = gspi::bp_read8_start(s, WLAN_WRAPPER_BASE + AI_IOCTRL_OFFSET);
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 9;
            StepReturn::Continue
        }
        9 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.last_time_ms = dev_millis(sys);
            s.substep = 10;
            StepReturn::Continue
        }
        10 => {
            if dev_millis(sys).saturating_sub(s.last_time_ms) < 1 {
                return StepReturn::Continue;
            }
            s.substep = 11;
            StepReturn::Continue
        }
        // Assert reset
        11 => {
            let r = gspi::bp_write8_start(
                s,
                WLAN_WRAPPER_BASE + AI_RESETCTRL_OFFSET,
                AI_RESETCTRL_BIT_RESET,
            );
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 12;
            StepReturn::Continue
        }
        12 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 13;
            StepReturn::Continue
        }
        // Readback RESETCTRL
        13 => {
            let r = gspi::bp_read8_start(s, WLAN_WRAPPER_BASE + AI_RESETCTRL_OFFSET);
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 14;
            StepReturn::Continue
        }
        14 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 16;
            StepReturn::Continue // Fall through to enable
        }

        // ================================================================
        // core_reset(WLAN) part 2: bring out of reset
        // Still in WLAN wrapper window
        // ================================================================

        // Write FGC | CLOCK_EN to IOCTRL
        16 => {
            let r = gspi::bp_write8_start(
                s,
                WLAN_WRAPPER_BASE + AI_IOCTRL_OFFSET,
                AI_IOCTRL_BIT_FGC | AI_IOCTRL_BIT_CLOCK_EN,
            );
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 17;
            StepReturn::Continue
        }
        17 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 18;
            StepReturn::Continue
        }
        // Readback IOCTRL
        18 => {
            let r = gspi::bp_read8_start(s, WLAN_WRAPPER_BASE + AI_IOCTRL_OFFSET);
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 19;
            StepReturn::Continue
        }
        19 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 20;
            StepReturn::Continue
        }
        // Deassert reset
        20 => {
            let r = gspi::bp_write8_start(s, WLAN_WRAPPER_BASE + AI_RESETCTRL_OFFSET, 0);
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 21;
            StepReturn::Continue
        }
        21 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            // 1ms delay
            s.last_time_ms = dev_millis(sys);
            s.substep = 22;
            StepReturn::Continue
        }
        22 => {
            if dev_millis(sys).saturating_sub(s.last_time_ms) < 1 {
                return StepReturn::Continue;
            }
            s.substep = 23;
            StepReturn::Continue
        }
        // Remove force-clock, keep clock-enable
        23 => {
            let r = gspi::bp_write8_start(
                s,
                WLAN_WRAPPER_BASE + AI_IOCTRL_OFFSET,
                AI_IOCTRL_BIT_CLOCK_EN,
            );
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 24;
            StepReturn::Continue
        }
        24 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 25;
            StepReturn::Continue
        }
        // Readback IOCTRL
        25 => {
            let r = gspi::bp_read8_start(s, WLAN_WRAPPER_BASE + AI_IOCTRL_OFFSET);
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 26;
            StepReturn::Continue
        }
        26 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            // 1ms delay
            s.last_time_ms = dev_millis(sys);
            s.substep = 27;
            StepReturn::Continue
        }
        27 => {
            if dev_millis(sys).saturating_sub(s.last_time_ms) < 1 {
                return StepReturn::Continue;
            }
            s.substep = 28;
            StepReturn::Continue
        }

        // ================================================================
        // Poll HT clock available (firmware brings this up, ~29ms)
        // ================================================================
        28 => {
            s.last_time_ms = dev_millis(sys);
            s.substep = 29;
            StepReturn::Continue
        }
        29 => {
            let r = gspi::wrapper_read8_start(s, REG_BP_CHIP_CLOCK_CSR);
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 30;
            StepReturn::Continue
        }
        30 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }

            let clk = gspi::rxn_u8(s) as u32;
            if clk & BP_CLK_HT_AVAILABLE != 0 {
                s.substep = 31;
            } else {
                let now = dev_millis(sys);
                if now.saturating_sub(s.last_time_ms) > HT_TIMEOUT_MS {
                    log_error(s, b"[cyw43] ht timeout");
                    s.phase = Cyw43Phase::Error;
                    return StepReturn::error(abi::answer::FAILED);
                }
                s.substep = 29; // Poll again
            }
            StepReturn::Continue
        }

        // ================================================================
        // Poll F2 ready
        // ================================================================
        31 => {
            s.last_time_ms = dev_millis(sys);
            s.substep = 32;
            StepReturn::Continue
        }
        32 => {
            let r = gspi::bus_read32_start(s, REG_BUS_STATUS);
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 33;
            StepReturn::Continue
        }
        33 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }

            let status = gspi::rxn_u32(s);
            if status & STATUS_F2_RX_READY != 0 {
                if s.wifi_active {
                    s.phase = Cyw43Phase::LoadClm;
                    s.substep = 0;
                    s.fw_offset = 0;
                } else {
                    // LED-only mode: firmware running, skip WiFi setup
                    log_info(s, b"[cyw43] fw ready, led-only mode");
                    s.phase = Cyw43Phase::Running;
                    s.substep = 0;
                    return StepReturn::Ready; // StepOutcome::Ready
                }
            } else {
                let now = dev_millis(sys);
                if now.saturating_sub(s.last_time_ms) > FW_READY_TIMEOUT_MS {
                    log_error(s, b"[cyw43] fw timeout");
                    s.phase = Cyw43Phase::Error;
                    return StepReturn::error(abi::answer::FAILED);
                }
                s.substep = 32; // Poll again
            }
            StepReturn::Continue
        }
        _ => {
            s.substep = 0;
            StepReturn::Continue
        }
    }
}

/// Initialise the wifi subsystem.
///
/// The cyw43-driver's init sequence:
///   bus:txglom=0 → country → ampdu_ba_wsize=8 → ampdu_mpdu=4
///   → event_msgs → WLC_UP → PM=0 → GMode=1
unsafe fn step_init_wifi(s: &mut Cyw43State) -> StepReturn {
    match s.substep {
        // ── bus:txglom=0 (disable TX glomming) ──────────────────
        0 => {
            let r = wifi_ops::ioctl_set_var(s, IOVAR_BUS_TXGLOM, &0u32.to_le_bytes());
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 1;
            StepReturn::Continue
        }
        1 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 2;
            StepReturn::Continue
        }
        // ── country=XX ──────────────────────────────────────────
        2 => {
            let country = [
                b'X', b'X', 0, 0, // country_abbrev
                b'X', b'X', 0, 0, // country_code
                0xFF, 0xFF, 0xFF, 0xFF, // rev = -1 (i32 LE)
            ];
            let r = wifi_ops::ioctl_set_var(s, IOVAR_COUNTRY, &country);
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 3;
            StepReturn::Continue
        }
        3 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 4;
            StepReturn::Continue
        }
        // ── ampdu_ba_wsize=8 (AMPDU block-ack window) ───────────
        4 => {
            let r = wifi_ops::ioctl_set_var(s, IOVAR_AMPDU_BA_WSIZE, &8u32.to_le_bytes());
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 5;
            StepReturn::Continue
        }
        5 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 6;
            StepReturn::Continue
        }
        // ── ampdu_mpdu=4 (max MPDUs per AMPDU) ──────────────────
        6 => {
            let r = wifi_ops::ioctl_set_var(s, IOVAR_AMPDU_MPDU, &4u32.to_le_bytes());
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 7;
            StepReturn::Continue
        }
        7 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 8;
            StepReturn::Continue
        }
        // ── event_msgs ──────────────────────────────────────────
        8 => {
            // Enable all events except spammy ones.
            // Format: { iface: u32 LE = 0, events: [u8; 24] = bitmap }
            let mut evtmask = [0u8; 28];
            let mut i = 4usize;
            while i < 28 {
                evtmask[i] = 0xFF;
                i += 1;
            }
            evtmask[4 + 19 / 8] &= !(1u8 << (19 % 8)); // ROAM
            evtmask[4 + 40 / 8] &= !(1u8 << (40 % 8)); // RADIO
            evtmask[4 + 44 / 8] &= !(1u8 << (44 % 8)); // PROBREQ_MSG
            evtmask[4 + 54 / 8] &= !(1u8 << (54 % 8)); // IF
            evtmask[4 + 71 / 8] &= !(1u8 << (71 % 8)); // PROBRESP_MSG
            evtmask[4 + 137 / 8] &= !(1u8 << (137 % 8)); // PROBREQ_MSG_RX
            let r = wifi_ops::ioctl_set_var(s, IOVAR_EVT_MASK, &evtmask);
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 9;
            StepReturn::Continue
        }
        9 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 10;
            StepReturn::Continue
        }
        // ── WLC_UP ──────────────────────────────────────────────
        10 => {
            let r = wifi_ops::ioctl_set_u32(s, WLC_UP, 0);
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 11;
            StepReturn::Continue
        }
        11 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 12;
            StepReturn::Continue
        }
        // ── sup_wpa=1 (enable supplicant early so it's ready for SAE) ─
        12 => {
            let mut val = [0u8; 8];
            val[4] = 1; // iface_idx=0, value=1 (enable)
            let r = wifi_ops::ioctl_set_var(s, IOVAR_BSSCFG_SUP_WPA, &val);
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 13;
            StepReturn::Continue
        }
        13 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 14;
            StepReturn::Continue
        }
        // ── sup_wpa2_eapver=-1 (accept any EAP version) ─────────
        14 => {
            let mut val = [0u8; 8];
            val[4] = 0xFF;
            val[5] = 0xFF;
            val[6] = 0xFF;
            val[7] = 0xFF;
            let r = wifi_ops::ioctl_set_var(s, IOVAR_BSSCFG_SUP_WPA2_EAPVER, &val);
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 15;
            StepReturn::Continue
        }
        15 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 16;
            StepReturn::Continue
        }
        // ── sup_wpa_tmo=2500 (WPA handshake timeout) ────────────
        16 => {
            let mut val = [0u8; 8];
            val[4] = 0xC4;
            val[5] = 0x09; // iface_idx=0, value=2500
            let r = wifi_ops::ioctl_set_var(s, IOVAR_BSSCFG_SUP_WPA_TMO, &val);
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 17;
            StepReturn::Continue
        }
        17 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 18;
            StepReturn::Continue
        }
        // ── PM=0 (disable power management) ─────────────────────
        18 => {
            let r = wifi_ops::ioctl_set_u32(s, WLC_SET_PM, 0);
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 19;
            StepReturn::Continue
        }
        19 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 20;
            StepReturn::Continue
        }
        // ── GMode=1 (auto) ──────────────────────────────────────
        20 => {
            let r = wifi_ops::ioctl_set_u32(s, WLC_SET_GMODE, 1);
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 21;
            StepReturn::Continue
        }
        21 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 22;
            StepReturn::Continue
        }
        // ── arp_ol=0 (disable ARP offloading) ────────────────────
        22 => {
            let r = wifi_ops::ioctl_set_var(s, IOVAR_ARP_OL, &0u32.to_le_bytes());
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 23;
            StepReturn::Continue
        }
        23 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 24;
            StepReturn::Continue
        }
        // ── arp_version=0 ────────────────────────────────────────
        24 => {
            let r = wifi_ops::ioctl_set_var(s, IOVAR_ARP_VERSION, &0u32.to_le_bytes());
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 25;
            StepReturn::Continue
        }
        25 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 26;
            StepReturn::Continue
        }
        // ── allmulti=1 (receive all multicast/broadcast frames) ──
        26 => {
            let r = wifi_ops::ioctl_set_var(s, IOVAR_ALLMULTI, &1u32.to_le_bytes());
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 27;
            StepReturn::Continue
        }
        27 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 28;
            StepReturn::Continue
        }
        // ── Read MAC from chip via GET_VAR("cur_etheraddr") ─────
        28 => {
            let name = b"cur_etheraddr\0";
            let r = wifi_ops::ioctl_get_var(s, name, 6);
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.substep = 29;
            StepReturn::Continue
        }
        29 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            s.mac_retries = 0;
            s.substep = 30;
            StepReturn::Continue
        }
        // Poll for CDC command response containing MAC
        30 => {
            // One transaction per step: start the status read, and read it
            // back on a later step once it has completed. A start and a
            // poll in the same step only ever worked while the transfer
            // finished inside the start; with the bus asynchronous, the
            // poll finds it in flight, the next step's start finds it
            // still in flight, and nothing ever polls it again.
            if s.txn_step == gspi::TxnStep::Idle {
                let r = gspi::bus_read32_start(s, REG_BUS_STATUS);
                if r < 0 {
                    s.phase = Cyw43Phase::Error;
                    return StepReturn::error(abi::answer::FAILED);
                }
                return StepReturn::Continue;
            }
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            let status = gspi::rxn_u32(s);
            s.last_status = status;
            if status & STATUS_F2_PKT_AVAILABLE == 0 {
                s.mac_retries += 1;
                if s.mac_retries > 50 {
                    s.phase = Cyw43Phase::RegisterNetif;
                    s.substep = 0;
                    s.wifi_state = Cyw43WifiState::Ready;
                }
                return StepReturn::Continue;
            }
            let pkt_len = f2_pkt_len(status);
            let r = if pkt_len > 0 && pkt_len <= MAX_FRAME_SIZE {
                gspi::wlan_read_start(s, pkt_len)
            } else {
                abi::answer::NOT_FOUND
            };
            if r < 0 {
                // A packet that cannot be read is discarded on the chip
                // (substep 32), as `try_start_f2_read` does once running,
                // and counts against the same bound as a wrong answer: the
                // same packet would otherwise be advertised on every read.
                s.rx_len_bad = s.rx_len_bad.wrapping_add(1);
                s.mac_retries += 1;
                if s.mac_retries > 30 {
                    s.phase = Cyw43Phase::RegisterNetif;
                    s.substep = 0;
                    s.wifi_state = Cyw43WifiState::Ready;
                    return StepReturn::Continue;
                }
                if gspi::wrapper_write8_start(s, REG_BP_FRAME_CONTROL, FRAME_CONTROL_RF_TERM) >= 0 {
                    s.rx_aborted = s.rx_aborted.wrapping_add(1);
                    s.substep = 32;
                }
                return StepReturn::Continue;
            }
            s.frame_len = pkt_len as u16;
            s.substep = 31;
            StepReturn::Continue
        }
        // The discard of an unreadable packet: back to the status read.
        32 => {
            if gspi::txn_poll(s) != 0 {
                s.substep = 30;
            }
            StepReturn::Continue
        }
        31 => {
            let r = gspi::txn_poll(s);
            if r == 0 {
                return StepReturn::Continue;
            }
            if r < 0 {
                s.phase = Cyw43Phase::Error;
                return StepReturn::error(abi::answer::FAILED);
            }
            let pkt_len = s.frame_len as usize;
            let payload = gspi::rxn_payload_ptr(s);
            let (channel, data_offset, data_len) = gspi::parse_sdpcm_header(payload, pkt_len);
            if channel != SDPCM_CHAN_CONTROL as i8 || data_len < CDC_HEADER_LEN + 6 {
                // Not a control response or too small — discard and retry
                s.mac_retries += 1;
                s.substep = 30;
                if s.mac_retries > 30 {
                    s.phase = Cyw43Phase::RegisterNetif;
                    s.substep = 0;
                    s.wifi_state = Cyw43WifiState::Ready;
                }
                return StepReturn::Continue;
            }
            let cdc = payload.add(data_offset);
            // Check CDC cmd — skip stale SET_VAR responses from earlier init CDC commands
            let cmd = u32::from_le_bytes([*cdc, *cdc.add(1), *cdc.add(2), *cdc.add(3)]);
            if cmd != WLC_GET_VAR {
                // Stale CDC command response (SET_VAR etc.) — discard and retry
                s.mac_retries += 1;
                s.substep = 30;
                if s.mac_retries > 30 {
                    s.phase = Cyw43Phase::RegisterNetif;
                    s.substep = 0;
                    s.wifi_state = Cyw43WifiState::Ready;
                }
                return StepReturn::Continue;
            }
            // This is our GET_VAR response — check error flag
            let flags = (*cdc.add(8) as u16) | ((*cdc.add(9) as u16) << 8);
            if flags & 0x01 == 0 {
                // Success — firmware overwrites var name with value at CDC payload start
                let mac_ptr = cdc.add(CDC_HEADER_LEN);
                let mut m = 0;
                while m < 6 {
                    s.mac_addr[m] = *mac_ptr.add(m);
                    m += 1;
                }
                // Log the MAC
                let sys = &*s.syscalls;
                let mut buf = [0u8; 36];
                let prefix = b"[cyw43] mac=";
                let mut p = 0usize;
                while p < prefix.len() {
                    buf[p] = prefix[p];
                    p += 1;
                }
                m = 0;
                while m < 6 {
                    buf[p] = hex::digit(s.mac_addr[m] >> 4);
                    buf[p + 1] = hex::digit(s.mac_addr[m] & 0x0F);
                    p += 2;
                    if m < 5 {
                        buf[p] = b':';
                        p += 1;
                    }
                    m += 1;
                }
                dev_log(sys, 1, buf.as_ptr(), p);
            }
            s.phase = Cyw43Phase::RegisterNetif;
            s.substep = 0;
            s.wifi_state = Cyw43WifiState::Ready;
            StepReturn::Continue
        }
        _ => {
            s.substep = 0;
            StepReturn::Continue
        }
    }
}

/// Signal the radio ready and move to the running state.
unsafe fn step_register_netif(s: &mut Cyw43State) -> StepReturn {
    let sys = &*s.syscalls;

    match s.substep {
        0 => {
            // Emit "radio ready, not connected" so wifi module can proceed.
            emit_netif_state(s, NETIF_STATE_NO_LINK);

            s.phase = Cyw43Phase::Running;
            s.substep = 0;
            // Startup metric: radio ready
            {
                let ms = dev_millis(sys);
                let mut buf = [0u8; 30];
                let bp = buf.as_mut_ptr();
                let prefix = b"[cyw43] ready t+";
                let mut p = 0;
                while p < prefix.len() {
                    *bp.add(p) = *prefix.as_ptr().add(p);
                    p += 1;
                }
                p += fmt_u32_raw(buf.as_mut_ptr().add(p), ms as u32);
                *bp.add(p) = b'm';
                p += 1;
                *bp.add(p) = b's';
                p += 1;
                dev_log(sys, 1, bp, p);
            }
            emit_status_event(s, MSG_RADIO_READY, &[]);
            StepReturn::Ready // StepOutcome::Ready
        }
        _ => {
            s.substep = 0;
            StepReturn::Continue
        }
    }
}

/// Running: poll for events, carry frames, and service wifi operations.
///
/// Architecture: Each section performs at most one gSPI transaction per step()
/// call. F2 polling runs unconditionally (needed for CDC command responses even in
/// LED-only mode). LED operations are a state machine interleaved with WiFi I/O.
///
/// `frame_buf` stages CDC commands; `txn_write()` copies one into `txn_buf`
/// when it starts, so `frame_buf` is free again the moment the call returns.
/// A frame to send is built in `txn_buf` itself (`step_tx`), behind its
/// headers, on a bus the gate has found idle.
///
/// A CDC command's answer is matched on its CDC id (`pending_cmd_id`) in
/// `process_rx_frame`, which sets `pending_ioctl_status`.
///
/// Poll chip status, start F2/F3 reads, handle read completions.
unsafe fn step_rx(s: &mut Cyw43State) {
    // ── Collect: the receive path's transaction in flight ──
    if s.txn_step == gspi::TxnStep::WaitPio && !s.bus_used {
        if s.frame_pending_rx {
            // The status read: what it says is acted on at a later step.
            let r = gspi::txn_poll(s);
            if r > 0 {
                s.frame_pending_rx = false;
                s.last_status = gspi::rxn_u32(s);
                s.rx_read_due = true;
                s.status_fresh = true;
            } else if r < 0 {
                s.frame_pending_rx = false;
            }
        } else if s.substep == 10 || s.substep == 11 {
            // An F2 (WiFi) or F3 (BT, a stub: discarded) frame read. The
            // status word the chip appends to the response is the status
            // register as of the end of the read, so the next packet, if
            // one waits, is known and read without a status transaction
            // between the two.
            let f2 = s.substep == 10;
            let r = gspi::txn_poll(s);
            if r > 0 {
                s.substep = 0;
                s.last_status = gspi::rxn_status(s);
                s.status_fresh = true;
                s.rx_read_due = true;
                if f2 {
                    process_rx_frame(s);
                }
            } else if r < 0 {
                s.substep = 0;
            }
        } else if s.substep == 12 {
            // The frame-terminate write (`try_start_f2_read`): the packet
            // the chip advertised is discarded, and the status that named
            // it no longer holds.
            if gspi::txn_poll(s) != 0 {
                s.substep = 0;
                s.last_status &= !(STATUS_F2_PKT_AVAILABLE
                    | (STATUS_F2_PKT_LEN_MASK << STATUS_F2_PKT_LEN_SHIFT));
                s.status_fresh = false;
            }
        } else if !(s.frame_pending_tx || s.op_txn || s.led_txn) {
            // A transaction nobody is waiting for would otherwise hold the
            // bus for ever: nothing polls it, so it never completes, so
            // nothing else can start. Finish it here and discard the
            // result. One whose starter collects it itself (TX, a WiFi
            // op's CDC command, the LED) is left to it.
            if gspi::txn_poll(s) > 0 {
                s.orphan_txns = s.orphan_txns.wrapping_add(1);
            }
        }
    }

    // ── Start: on a bus this step has not used yet ──
    if s.txn_step != gspi::TxnStep::Idle || s.bus_used || s.frame_pending_rx || s.substep != 0 {
        return;
    }
    // A frame waiting to go takes the bus this step (`step_tx`) when the
    // status shows no packet pending, or when the receive path has had its
    // share of reads since the last frame sent (`tx_turn`).
    let tx_wants_bus = s.wifi_active && s.tx_waiting && !s.frame_pending_tx;
    if s.rx_read_due {
        // The status just read announced a frame: read it.
        s.rx_read_due = false;
        let status = s.last_status;
        let f2_avail = status & STATUS_F2_PKT_AVAILABLE != 0;
        let f3_avail = status & STATUS_F3_PKT_AVAILABLE != 0;
        if !(tx_wants_bus && tx_turn(status, s.rx_since_tx)) {
            // Round-robin: even turns → F2 first, odd → F3 first
            let try_f2_first = s.poll_turn & 1 == 0;
            let mut started = false;
            if try_f2_first {
                if f2_avail {
                    started = try_start_f2_read(s, status);
                }
                if f3_avail && !started {
                    started = try_start_f3_read(s, status);
                }
            } else {
                if f3_avail {
                    started = try_start_f3_read(s, status);
                }
                if f2_avail && !started {
                    started = try_start_f2_read(s, status);
                }
            }
            if started {
                s.poll_turn = s.poll_turn.wrapping_add(1);
                s.rx_since_tx = s.rx_since_tx.saturating_add(1);
                return;
            }
        }
    }
    // A frame waiting to go, on a fresh status that takes it: the bus is
    // the TX path's this step (`step_tx`).
    let tx_ready = tx_wants_bus
        && s.status_fresh
        && s.last_status & STATUS_F2_RX_READY != 0
        && (!rx_pending(s.last_status) || tx_turn(s.last_status, s.rx_since_tx));
    if tx_ready {
        return;
    }
    // The chip raises its data line between transfers when it has a
    // packet for us (`REG_BUS_INTERRUPT_ENABLE`, set during bring-up).
    // With the line low, no packet known to be waiting, and nothing of
    // ours to send, the status register has nothing to say, and reading
    // it is a full bus transaction spent on every idle step.
    let idle_line = !s.tx_waiting
        && s.last_status & (STATUS_F2_PKT_AVAILABLE | STATUS_F3_PKT_AVAILABLE) == 0
        && {
            let sys = &*s.syscalls;
            (sys.provider_call)(
                s.pio_handle,
                dev_pio::CMD_LEVEL,
                core::ptr::null_mut(),
                0,
                core::ptr::null_mut(),
                0,
            ) == 0
        };
    if !idle_line {
        let r = gspi::bus_read32_start(s, REG_BUS_STATUS);
        if r >= 0 {
            s.frame_pending_rx = true;
        } else {
            s.status_start_fail = s.status_start_fail.wrapping_add(1);
            s.status_start_rc = r;
        }
    }
}

/// Poll ctrl channel and drive pending WiFi operations.
unsafe fn step_wifi_ops(s: &mut Cyw43State) {
    let sys = &*s.syscalls;

    // Check for pending WiFi operations from ctrl channel. An op that only
    // waits (a comeback window) has nothing on the bus and holds no
    // transaction, so a new command pre-empts it rather than queueing
    // behind a wait the air chose the length of; `process_wifi_command`
    // replaces it.
    let op_waiting = s.pending_wifi_op == wifi_ops::WifiOp::Connect
        && s.wifi_substep == wifi_ops::ConnectStep::WaitComeback as u8;
    if s.ctrl_chan >= 0
        && (s.pending_wifi_op == wifi_ops::WifiOp::None || op_waiting)
        && s.txn_step == gspi::TxnStep::Idle
    {
        let poll = (sys.channel_poll)(s.ctrl_chan, POLL_IN);
        if poll > 0 && (poll as u32 & POLL_IN) != 0 {
            let mut cmd_buf = [0u8; 128];
            let (ty, len) = msg_read(sys, s.ctrl_chan, cmd_buf.as_mut_ptr(), cmd_buf.len());
            if ty != 0 {
                process_wifi_command(s, ty, cmd_buf.as_ptr(), len as usize);
            }
        }
    }

    // An op's CDC command in flight is collected here; the op's next CDC command waits
    // for a later step, so `step_rx` gets the idle bus first, as it would
    // between any two CDC commands.
    if s.op_txn {
        if s.bus_used {
            return;
        }
        let r = gspi::txn_poll(s);
        if r == 0 {
            return;
        }
        s.op_txn = false;
        if r < 0 && s.pending_wifi_op != wifi_ops::WifiOp::None {
            log_error(s, b"[cyw43] wifi op fail");
            s.pending_wifi_op = wifi_ops::WifiOp::None;
            s.wifi_substep = 0;
        }
        return;
    }

    // Drive pending WiFi operation
    // An op runs only on an idle bus. `step_rx` may have a status read in
    // flight from this very step, and an op's first CDC command would be refused
    // a start — which read as the op failing. `step_tx` keeps the same
    // rule; the op waits a step, the read completes, and it has the bus.
    // A comeback wait is over the moment the link comes up: the firmware's
    // own retry succeeded, and re-associating on top of it would only tear
    // it down.
    if s.pending_wifi_op == wifi_ops::WifiOp::Connect
        && s.wifi_substep == wifi_ops::ConnectStep::WaitComeback as u8
        && s.wifi_state == Cyw43WifiState::Connected
    {
        s.pending_wifi_op = wifi_ops::WifiOp::None;
        s.wifi_substep = 0;
        s.comeback_ms = 0;
        s.delay_start = 0;
        log_info(s, b"[cyw43] comeback: link up, wait over");
    }
    if s.pending_wifi_op != wifi_ops::WifiOp::None
        && s.txn_step == gspi::TxnStep::Idle
        && !s.bus_used
    {
        let result = match s.pending_wifi_op {
            wifi_ops::WifiOp::Connect => wifi_ops::step_connect(s),
            wifi_ops::WifiOp::Disconnect => wifi_ops::step_disconnect(s),
            wifi_ops::WifiOp::Scan => wifi_ops::step_scan(s),
            _ => 1,
        };
        // The bus was idle, so a transaction in flight now is the op's
        // CDC command, collected above on a later step.
        if s.txn_step == gspi::TxnStep::WaitPio {
            s.op_txn = true;
        }

        let completed_op = s.pending_wifi_op;
        if result > 0 {
            s.pending_wifi_op = wifi_ops::WifiOp::None;
            s.wifi_substep = 0;
            if completed_op == wifi_ops::WifiOp::Disconnect {
                emit_netif_state(s, NETIF_STATE_DOWN);
            }
            if completed_op == wifi_ops::WifiOp::Scan && s.scan_out_chan >= 0 {
                let sys = &*s.syscalls;
                let msg = b"--- scan done ---\n";
                (sys.channel_write)(s.scan_out_chan, msg.as_ptr(), msg.len());
            }
            if completed_op == wifi_ops::WifiOp::Connect {
                s.wifi_state = Cyw43WifiState::Connecting;
                log_info(s, b"[cyw43] assoc started");
            } else if completed_op == wifi_ops::WifiOp::Disconnect {
                s.wifi_state = Cyw43WifiState::Ready;
                emit_status_event(s, MSG_DISCONNECTED, &[0]);
            } else if completed_op == wifi_ops::WifiOp::Scan {
                emit_status_event(s, MSG_SCAN_DONE, &[s.scan_count]);
            }
        } else if result < 0 {
            log_error(s, b"[cyw43] wifi op fail");
            s.pending_wifi_op = wifi_ops::WifiOp::None;
            s.wifi_substep = 0;
        }
    }
}

/// Read TX frames from in_chan, build SDPCM headers, send via gSPI.
unsafe fn step_tx(s: &mut Cyw43State) {
    let sys = &*s.syscalls;

    // Asked once per step by the caller, whatever the gate says: the answer
    // is wanted either way, to send or to record that frames are queueing
    // behind a gate that is shut.
    let waiting = s.tx_waiting;

    // TX shares the bus with RX: the gate is shut while packets are pending
    // on F2/F3, until the receive path has had `TX_TURN_AFTER_RX` reads
    // since the last frame sent (`tx_turn`); then one frame goes.
    let gate_open = s.txn_step == gspi::TxnStep::Idle
        && !s.bus_used
        && s.status_fresh
        && !s.frame_pending_tx
        && s.substep == 0
        && (!rx_pending(s.last_status) || tx_turn(s.last_status, s.rx_since_tx));

    if waiting && !gate_open {
        s.tx_gate_blocked = s.tx_gate_blocked.wrapping_add(1);
    } else if waiting {
        // The turn is taken whether or not a frame goes: a record the
        // channel cannot yield whole must not hold the receive path.
        s.rx_since_tx = 0;
        if (s.last_status & STATUS_F2_RX_READY) == 0 {
            // A frame is waiting but the chip is not ready to take an F2
            // write. Leave it in the channel for the next step: writing now
            // would be discarded silently.
            s.tx_f2_notready = s.tx_f2_notready.wrapping_add(1);
        } else {
            // Frames cross this channel length-prefixed in both directions:
            // `ip` writes a 2-byte little-endian length ahead of each frame
            // and every driver reads it the same way (`rp1_gem` is the other
            // implementation). The prefix is not part of the ethernet frame,
            // so it is consumed here and only the frame itself is given a
            // SDPCM header.
            //
            // The channel is a byte stream, so a read that does not yield a
            // whole record leaves the rest of it behind and every later
            // read is one frame out of step. A length this buffer cannot
            // hold, or a body shorter than its prefix promised, is therefore
            // counted and dropped rather than partially consumed.
            //
            // The frame is read straight into the bus transaction buffer,
            // behind the room its SDPCM and BDC headers take, and the
            // headers are built in front of it: one copy from the channel,
            // then the DMA. The buffer is free because the gate above
            // requires an idle bus.
            let hdr_len = SDPCM_HEADER_LEN + BDC_HEADER_LEN;
            let mut fhdr = [0u8; 2];
            let hn = (sys.channel_read)(s.in_chan, fhdr.as_mut_ptr(), 2);
            let want = if hn == 2 {
                (fhdr[0] as usize) | ((fhdr[1] as usize) << 8)
            } else {
                0
            };
            let readable = want > 0 && want <= MAX_FRAME_SIZE - hdr_len;
            let frame = gspi::txn_data_ptr_mut(s);
            let r = if readable {
                (sys.channel_read)(s.in_chan, frame.add(hdr_len), want)
            } else {
                0
            };
            if hn != 0 && (!readable || r as usize != want) {
                // A short header, a length no ethernet frame can have, or a
                // body that had not arrived whole. Any of the three means
                // the stream is no longer aligned to a record boundary, and
                // a frame built from it would be noise on the air.
                s.tx_frame_malformed = s.tx_frame_malformed.wrapping_add(1);
            } else if r > 0 {
                s.tx_frames_read = s.tx_frames_read.wrapping_add(1);
                let eth_len = r as usize;
                gspi::build_data_header(frame, s.sdpcm_seq, eth_len);
                s.sdpcm_seq = s.sdpcm_seq.wrapping_add(1);
                let total = hdr_len + eth_len;
                let r = gspi::txn_write_prepared(s, FUNC_WLAN, 0, total);
                if r >= 0 {
                    s.frame_pending_tx = true;
                    s.status_fresh = false;
                    s.tx_write_ok = s.tx_write_ok.wrapping_add(1);
                } else {
                    s.tx_write_fail = s.tx_write_fail.wrapping_add(1);
                }
            }
        }
    }

    // Check TX completion, on a later step than the start
    if s.frame_pending_tx && !s.bus_used {
        let r = gspi::txn_poll(s);
        if r != 0 {
            s.frame_pending_tx = false;
            s.tx_done = s.tx_done.wrapping_add(1);
        }
    }
}

/// LED state machine (backplane GPIO) + software PWM + LED channel input.
///
/// Software PWM: at each step, advance a counter modulo `led_pwm_period`.
/// Compare counter to duty threshold derived from `led_brightness` (0-255).
/// Only issue gSPI transactions when the physical LED state needs to change.
/// Default period = 20 steps = 50Hz at 1ms step rate (above flicker threshold).
unsafe fn step_led(s: &mut Cyw43State) {
    if s.led_chan < 0 {
        return;
    }

    // --- The LED transaction in flight: collected, then the op advances ---
    if s.led_txn && !s.bus_used {
        let r = gspi::txn_poll(s);
        if r != 0 {
            s.led_txn = false;
            s.led_op = if r < 0 {
                LED_OP_IDLE
            } else {
                match s.led_op {
                    LED_OP_INIT_WINDOW => {
                        gspi::bp_window_done(s);
                        LED_OP_INIT_CONTROL
                    }
                    LED_OP_INIT_CONTROL => LED_OP_INIT_OUTEN,
                    LED_OP_INIT_OUTEN => LED_OP_INIT_OUT,
                    LED_OP_INIT_OUT => {
                        s.led_gpio_ready = true;
                        s.led_state = 0;
                        s.led_pwm_counter = 0;
                        if s.led_pwm_period == 0 {
                            s.led_pwm_period = 20;
                        }
                        log_info(s, b"[cyw43] led bp ready");
                        LED_OP_IDLE
                    }
                    LED_OP_SEND_WINDOW => {
                        gspi::bp_window_done(s);
                        LED_OP_SEND_WRITE
                    }
                    LED_OP_SEND_WRITE => {
                        s.led_state = s.led_txn_val;
                        LED_OP_IDLE
                    }
                    _ => LED_OP_IDLE,
                }
            };
        }
    }
    if s.substep != 0 {
        return;
    }

    // --- gSPI state machine for LED GPIO control: each op one transaction,
    // started on an idle bus and collected above on a later step ---
    let idle = s.txn_step == gspi::TxnStep::Idle && !s.led_txn && !s.bus_used;
    match s.led_op {
        LED_OP_IDLE => {
            if !s.led_gpio_ready {
                s.led_op = LED_OP_INIT_WINDOW;
            }
        }
        LED_OP_INIT_WINDOW | LED_OP_SEND_WINDOW if idle => {
            let addr = if s.led_op == LED_OP_INIT_WINDOW {
                CHIPCOMMON_GPIO_CONTROL
            } else {
                CHIPCOMMON_GPIO_OUTPUT
            };
            let r = gspi::bp_set_window(s, addr);
            if r > 0 {
                s.led_txn = true;
            } else if r == 0 {
                s.led_op = if s.led_op == LED_OP_INIT_WINDOW {
                    LED_OP_INIT_CONTROL
                } else {
                    LED_OP_SEND_WRITE
                };
            } else {
                s.led_op = LED_OP_IDLE;
            }
        }
        LED_OP_INIT_CONTROL | LED_OP_INIT_OUTEN | LED_OP_INIT_OUT | LED_OP_SEND_WRITE if idle => {
            let (reg, val) = match s.led_op {
                LED_OP_INIT_CONTROL => (CHIPCOMMON_GPIO_CONTROL, 0),
                LED_OP_INIT_OUTEN => (CHIPCOMMON_GPIO_OUTPUT_EN, 1),
                LED_OP_INIT_OUT => (CHIPCOMMON_GPIO_OUTPUT, 0),
                _ => {
                    // Target from the current PWM state.
                    let period = s.led_pwm_period as u16;
                    let duty_steps = ((s.led_brightness as u16 * period) + 127) / 255;
                    let target_on = s.led_pwm_counter < duty_steps as u8;
                    (CHIPCOMMON_GPIO_OUTPUT, u32::from(target_on))
                }
            };
            if gspi::bp_write32_start(s, reg, val) >= 0 {
                s.led_txn = true;
                s.led_txn_val = val as u8;
            } else {
                s.led_op = LED_OP_IDLE;
            }
        }
        LED_OP_INIT_WINDOW | LED_OP_SEND_WINDOW | LED_OP_INIT_CONTROL | LED_OP_INIT_OUTEN
        | LED_OP_INIT_OUT | LED_OP_SEND_WRITE => {}
        _ => {
            s.led_op = LED_OP_IDLE;
        }
    }

    // --- Read LED channel input ---
    if s.led_gpio_ready && s.led_op == LED_OP_IDLE {
        let sys = &*s.syscalls;
        let poll = (sys.channel_poll)(s.led_chan, POLL_IN);
        if poll > 0 && (poll as u32 & POLL_IN) != 0 {
            let mut led_buf = [0u8; 8];
            let r = (sys.channel_read)(s.led_chan, led_buf.as_mut_ptr(), 8);
            if r > 0 {
                let len = r as usize;
                let mut handled = false;
                if len >= 6 {
                    let ty = u32::from_le_bytes([led_buf[0], led_buf[1], led_buf[2], led_buf[3]]);
                    match ty {
                        MSG_ON => {
                            s.led_brightness = 255;
                            handled = true;
                        }
                        MSG_OFF => {
                            s.led_brightness = 0;
                            handled = true;
                        }
                        MSG_TOGGLE => {
                            s.led_brightness = if s.led_brightness > 0 { 0 } else { 255 };
                            handled = true;
                        }
                        _ => {}
                    }
                }
                if !handled {
                    // Raw brightness byte: single byte or payload byte
                    s.led_brightness = if len >= 6 {
                        led_buf[4] | led_buf[5]
                    } else {
                        led_buf[0]
                    };
                }
            }
        }
    }

    // --- Software PWM cycle ---
    if s.led_gpio_ready && s.led_op == LED_OP_IDLE {
        let period = s.led_pwm_period;
        if period > 0 {
            s.led_pwm_counter = s.led_pwm_counter.wrapping_add(1);
            if s.led_pwm_counter >= period {
                s.led_pwm_counter = 0;
            }

            let duty_steps = ((s.led_brightness as u16 * period as u16) + 127) / 255;
            let target_on: bool = s.led_pwm_counter < duty_steps as u8;
            let current_on = s.led_state != 0;

            if target_on != current_on {
                s.led_op = LED_OP_SEND_WINDOW;
            }
        }
    }
}

/// Deliver the MAC announcement to `ip`: a 14-byte Ethernet header with
/// EtherType 0x0000, dst and src both our address, length-prefixed like
/// every other frame on the channel. Returns whether it went.
unsafe fn announce_mac(s: &mut Cyw43State) -> bool {
    if s.out_chan < 0 || s.mac_addr[0] == 0 {
        return false;
    }
    let sys = &*s.syscalls;
    let poll = (sys.channel_poll)(s.out_chan, POLL_OUT);
    if poll <= 0 || (poll as u32 & POLL_OUT) == 0 {
        return false;
    }
    let mut mac_frame = [0u8; 16];
    mac_frame[0] = 14;
    mac_frame[1] = 0;
    let mut m = 0;
    while m < 6 {
        mac_frame[2 + m] = s.mac_addr[m];
        mac_frame[8 + m] = s.mac_addr[m];
        m += 1;
    }
    mac_frame[14] = 0;
    mac_frame[15] = 0;
    (sys.channel_write)(s.out_chan, mac_frame.as_ptr(), 16) >= 0
}

unsafe fn step_running(s: &mut Cyw43State) -> StepReturn {
    // One bus action a step: each path below starts a transaction or
    // collects one only while the bus is untouched this step. On RP2040 a
    // provider call costs tens of microseconds and every transaction several
    // of them, so two in a step crowd the step deadline.
    s.out_stalled = false;
    s.bus_used = false;

    if s.mac_announce_due != 0 && announce_mac(s) {
        s.mac_announce_due = 0;
        log_info(s, b"[cyw43] mac announced");
    }

    // Whether a frame is waiting to go out is asked once per step: `step_rx`
    // needs it to decide whether the chip's status is worth reading, and
    // `step_tx` to decide whether to send.
    s.tx_waiting = s.in_chan >= 0 && {
        let sys = &*s.syscalls;
        let poll = (sys.channel_poll)(s.in_chan, POLL_IN);
        poll > 0 && (poll as u32 & POLL_IN) != 0
    };

    step_rx(s);

    if s.wifi_active {
        step_wifi_ops(s);
        step_tx(s);
    }

    step_led(s);

    // Burst: if more F2/F3 packets available, re-step immediately.
    // But if the output channel is full, yield so downstream (ip) can drain.
    // Burst means "more I can start now". With a transfer in flight there
    // is nothing to start — re-stepping would only poll it again — and a
    // burst loop that polls spends the domain's whole budget waiting on
    // DMA. Continue instead; the next tick finds the transfer complete.
    if !s.out_stalled
        && s.txn_step == gspi::TxnStep::Idle
        && s.last_status & (STATUS_F2_PKT_AVAILABLE | STATUS_F3_PKT_AVAILABLE) != 0
    {
        // A burst that never gets a transaction onto the bus is a loop: the
        // status says a packet is waiting, nothing reads it, and the
        // scheduler re-steps until the tick's budget is gone. Say what the
        // driver was looking at, once every few seconds, so the loop has a
        // description and not only a budget line.
        s.burst_idle = s.burst_idle.wrapping_add(1);
        if s.burst_idle >= 64 {
            let now = dev_millis(&*s.syscalls);
            if now.wrapping_sub(s.burst_report_ms) >= 5000 {
                s.burst_report_ms = now;
                let mut line =
                    *b"[cyw43] burst idle st=00000000 sub=000 op=0 ws=0 sf=00000 rc=-000 lb=00000";
                for i in 0..8 {
                    line[22 + i] = hex::digit(((s.last_status >> (28 - 4 * i)) & 0xf) as u8);
                }
                let sub = s.substep as u32;
                line[35] = b'0' + ((sub / 100) % 10) as u8;
                line[36] = b'0' + ((sub / 10) % 10) as u8;
                line[37] = b'0' + (sub % 10) as u8;
                line[42] = b'0' + (s.pending_wifi_op as u8 % 10);
                line[47] = b'0' + (s.wifi_state as u8 % 10);
                const DIV: [u32; 5] = [10000, 1000, 100, 10, 1];
                let sf = s.status_start_fail;
                for i in 0..5 {
                    line[52 + i] = b'0' + ((sf / DIV[i]) % 10) as u8;
                }
                let mag = s.status_start_rc.unsigned_abs();
                line[62] = b'0' + ((mag / 100) % 10) as u8;
                line[63] = b'0' + ((mag / 10) % 10) as u8;
                line[64] = b'0' + (mag % 10) as u8;
                let lb = s.rx_len_bad;
                for i in 0..5 {
                    line[69 + i] = b'0' + ((lb / DIV[i]) % 10) as u8;
                }
                log_error(s, &line);
            }
        }
        return StepReturn::Burst;
    }
    s.burst_idle = 0;
    StepReturn::Continue
}

// ============================================================================
// F2/F3 Read Helpers
// ============================================================================

/// Try to start an F2 (WiFi) frame read, or failing that the discard of
/// the packet on the chip. Returns true if a transaction was started.
///
/// The transaction buffers take every length the status word can name
/// (`RXN_BUF_LEN`), so a read is refused only for a packet of no length or
/// a bus that will not start it. A packet left unread stays at the head of
/// the chip's queue, advertised on every status word and holding every
/// later packet and every frame to send behind it; it is terminated
/// instead (`FRAME_CONTROL_RF_TERM`), collected at substep 12, and
/// counted.
unsafe fn try_start_f2_read(s: &mut Cyw43State, status: u32) -> bool {
    let pkt_len = f2_pkt_len(status);
    if pkt_len > 0 && pkt_len <= MAX_FRAME_SIZE {
        let r = gspi::wlan_read_start(s, pkt_len);
        if r >= 0 {
            s.frame_len = pkt_len as u16;
            s.substep = 10; // F2 frame read in progress
            return true;
        }
    } else {
        s.rx_len_bad = s.rx_len_bad.wrapping_add(1);
    }
    if gspi::wrapper_write8_start(s, REG_BP_FRAME_CONTROL, FRAME_CONTROL_RF_TERM) >= 0 {
        s.rx_aborted = s.rx_aborted.wrapping_add(1);
        s.substep = 12; // F2 packet discard in progress
        return true;
    }
    false
}

/// Try to start an F3 (BT) frame read. Returns true if read was started.
unsafe fn try_start_f3_read(s: &mut Cyw43State, status: u32) -> bool {
    let pkt_len = f3_pkt_len(status);
    if pkt_len > 0 && pkt_len <= MAX_FRAME_SIZE {
        let r = gspi::bt_read_start(s, pkt_len);
        if r >= 0 {
            s.frame_len = pkt_len as u16;
            s.substep = 11; // F3 frame read in progress
            return true;
        }
    }
    false
}

// ============================================================================
// Scan Result Formatting
// ============================================================================

/// Format a scan result as a text line and write to scan_out_chan.
/// Output: "SSID_NAME                        ch:NN rssi:-NN\n"
unsafe fn format_scan_result(
    s: &mut Cyw43State,
    ssid_ptr: *const u8,
    ssid_len: usize,
    channel: u16,
    rssi: i16,
) {
    if s.scan_out_chan < 0 {
        return;
    }
    let sys = &*s.syscalls;

    let mut line = [b' '; 64];
    let mut pos = 0usize;

    // Copy SSID
    let slen = ssid_len.min(32);
    let mut i = 0;
    while i < slen {
        let b = *ssid_ptr.add(i);
        if b == 0 {
            break;
        }
        line[pos] = b;
        pos += 1;
        i += 1;
    }

    // Pad to column 33
    while pos < 33 {
        pos += 1;
    }

    // "ch:"
    line[pos] = b'c';
    pos += 1;
    line[pos] = b'h';
    pos += 1;
    line[pos] = b':';
    pos += 1;

    // Channel (2 digits)
    let ch = channel.min(99);
    line[pos] = b'0' + ((ch / 10) % 10) as u8;
    pos += 1;
    line[pos] = b'0' + (ch % 10) as u8;
    pos += 1;
    line[pos] = b' ';
    pos += 1;

    // "rssi:"
    line[pos] = b'r';
    pos += 1;
    line[pos] = b's';
    pos += 1;
    line[pos] = b's';
    pos += 1;
    line[pos] = b'i';
    pos += 1;
    line[pos] = b':';
    pos += 1;

    // RSSI value (typically negative)
    if rssi < 0 {
        line[pos] = b'-';
        pos += 1;
    }
    let abs_rssi = if rssi < 0 {
        (-rssi) as u16
    } else {
        rssi as u16
    };
    if abs_rssi >= 100 {
        line[pos] = b'0' + ((abs_rssi / 100) % 10) as u8;
        pos += 1;
    }
    line[pos] = b'0' + ((abs_rssi / 10) % 10) as u8;
    pos += 1;
    line[pos] = b'0' + (abs_rssi % 10) as u8;
    pos += 1;

    line[pos] = b'\n';
    pos += 1;

    (sys.channel_write)(s.scan_out_chan, line.as_ptr(), pos);
}

/// Emit a structured binary scan result as FMP message on scan_bin_chan (out[2]).
///
/// Payload (36 bytes):
///   [0]     ssid_len: u8
///   [1..33] ssid: [u8; 32]  (zero-padded)
///   [33]    channel: u8
///   [34]    rssi: i8
///   [35]    security: u8
unsafe fn emit_scan_result_binary(
    s: &mut Cyw43State,
    ssid_ptr: *const u8,
    ssid_len: usize,
    channel: u16,
    rssi: i16,
    _chanspec: u16,
) {
    if s.scan_bin_chan < 0 {
        return;
    }
    let sys = &*s.syscalls;

    let poll = (sys.channel_poll)(s.scan_bin_chan, POLL_OUT);
    if poll <= 0 || (poll as u32 & POLL_OUT) == 0 {
        return;
    }

    let mut rec = [0u8; SCAN_RESULT_SIZE];
    let slen = ssid_len.min(32);
    rec[0] = slen as u8;

    // Copy SSID
    let mut i = 0;
    while i < slen {
        let b = *ssid_ptr.add(i);
        if b == 0 {
            break;
        }
        rec[1 + i] = b;
        i += 1;
    }

    rec[33] = (channel & 0xFF) as u8;
    rec[34] = rssi as i8 as u8;

    // Security: derive from chanspec privacy bit is unreliable;
    // mark as 0 (open) — the wifi module can refine this later
    rec[35] = 0;

    msg_write(
        sys,
        s.scan_bin_chan,
        MSG_SCAN_RESULT,
        rec.as_ptr(),
        SCAN_RESULT_SIZE as u16,
    );
}

/// Emit an FMP status event on status_chan (out[3]).
unsafe fn emit_status_event(s: &mut Cyw43State, msg_type: u32, payload: &[u8]) {
    if s.status_chan < 0 {
        return;
    }
    let sys = &*s.syscalls;

    let poll = (sys.channel_poll)(s.status_chan, POLL_OUT);
    if poll <= 0 || (poll as u32 & POLL_OUT) == 0 {
        return;
    }

    msg_write(
        sys,
        s.status_chan,
        msg_type,
        payload.as_ptr(),
        payload.len() as u16,
    );
}

/// Emit an MSG_NETIF_STATE frame on netif_state_chan (out[5]).
/// Drops silently if the port is unwired or the ring is full; consumers
/// poll for the next transition.
unsafe fn emit_netif_state(s: &Cyw43State, state: u8) {
    if s.netif_state_chan < 0 {
        return;
    }
    let sys = &*s.syscalls;
    let poll = (sys.channel_poll)(s.netif_state_chan, POLL_OUT);
    if poll <= 0 || (poll as u32 & POLL_OUT) == 0 {
        return;
    }
    let payload = [state];
    msg_write(
        sys,
        s.netif_state_chan,
        MSG_NETIF_STATE,
        payload.as_ptr(),
        1,
    );
}

// ============================================================================
// Frame Processing
// ============================================================================

/// Process a received WLAN frame from the chip.
unsafe fn process_rx_frame(s: &mut Cyw43State) {
    let frame_len = s.frame_len as usize;

    // RX payload is in rxn_buf after response/pad words
    if frame_len < SDPCM_HEADER_LEN {
        return;
    }

    let payload = gspi::rxn_payload_ptr(s);

    // SDPCM header bytes 8 and 9: flow control and bus data credit.
    if frame_len >= SDPCM_HEADER_LEN {
        s.last_flow = *payload.add(8);
        s.last_credit = *payload.add(9);
    }

    // Parse SDPCM header
    let (channel, data_offset, data_len) = gspi::parse_sdpcm_header(payload, frame_len);
    if channel < 0 {
        return;
    }
    let channel = channel as u8;

    match channel {
        SDPCM_CHAN_CONTROL => {
            // A CDC command's answer, matched on its id below.
            // CDC header at data_offset: cmd(4) + len(4) + flags(2) + id(2) + status(4)
            if data_len >= CDC_HEADER_LEN {
                let cdc = payload.add(data_offset);
                let flags = (*cdc.add(8) as u16) | ((*cdc.add(9) as u16) << 8);

                // Verify the CDC id matches the request this CDC command is waiting on
                let resp_id = (*cdc.add(10) as u16) | ((*cdc.add(11) as u16) << 8);
                if resp_id == s.pending_cmd_id {
                    // Matched: store status (0 = success, or error code)
                    if flags & 0x01 != 0 {
                        let st = (*cdc.add(12) as i16) | ((*cdc.add(13) as i16) << 8);
                        s.pending_ioctl_status = if st == 0 { IOCTL_FAILED_NO_CODE } else { st };
                    } else {
                        s.pending_ioctl_status = 0; // success
                    }
                }

                if flags & 0x01 != 0 {
                    // CDCF_IOC_ERROR — firmware rejected the CDC command.
                    // An answer from before the sequence under way (the
                    // DISASSOC a comeback ends with) is not the sequence's
                    // failure.
                    if cdc_id_in_sequence(s.sequence_first_id, s.pending_cmd_id, resp_id) {
                        s.ioctl_error_seen = true;
                    }
                    let status = (*cdc.add(12) as u32)
                        | ((*cdc.add(13) as u32) << 8)
                        | ((*cdc.add(14) as u32) << 16)
                        | ((*cdc.add(15) as u32) << 24);
                    let cmd = (*cdc as u32)
                        | ((*cdc.add(1) as u32) << 8)
                        | ((*cdc.add(2) as u32) << 16)
                        | ((*cdc.add(3) as u32) << 24);
                    // Log: "CDC err C=cmd S=status"
                    let sys = &*s.syscalls;
                    let mut buf = [0u8; 50];
                    let p = buf.as_mut_ptr();
                    let prefix = b"[cyw43] CDC err cmd=";
                    let mut i = 0;
                    while i < prefix.len() {
                        *p.add(i) = *prefix.as_ptr().add(i);
                        i += 1;
                    }
                    let mut pos = prefix.len();
                    pos += fmt_u32_raw(buf.as_mut_ptr().add(pos), cmd);
                    let mid = b" S=";
                    i = 0;
                    while i < mid.len() {
                        *p.add(pos + i) = *mid.as_ptr().add(i);
                        i += 1;
                    }
                    pos += mid.len();
                    pos += fmt_u32_raw(buf.as_mut_ptr().add(pos), status);
                    dev_log(sys, 1, buf.as_ptr(), pos);
                }
            }
        }
        SDPCM_CHAN_EVENT => {
            // BDC header at SDPCM data_offset
            // data_offset is used directly (no version check):
            //   packet_start = 4 * bdc_header.data_offset
            let bdc_start = payload.add(data_offset);
            let bdc_data_off = *bdc_start.add(3) as usize;
            let bdc_total = BDC_HEADER_LEN + bdc_data_off * 4;

            // Verify this is a Broadcom event frame (ethertype 0x886C)
            // Some firmware delivers non-event frames on channel 1 (e.g. during SAE)
            if data_len >= bdc_total + EVT_ETH_HDR_LEN {
                let eth = payload.add(data_offset + bdc_total);
                let etype = ((*eth.add(12) as u16) << 8) | (*eth.add(13) as u16);
                if etype != 0x886C {
                    // Not a Broadcom event — skip
                    return;
                }
            }

            // Event structure: BDC(bdc_total) + ETH(14) + EventHdr(10) + EventMsg(48)
            if data_len < bdc_total + EVT_ETH_HDR_LEN {
                return;
            }
            let evt_off = data_offset + bdc_total + EVT_ETH_HDR_LEN;
            // SAFETY: `evt_off + evt_len == data_offset + data_len`, which
            // the SDPCM header check bounded to the frame read into
            // `rxn_buf`.
            let evt_bytes = core::slice::from_raw_parts(
                payload.add(evt_off),
                data_len - bdc_total - EVT_ETH_HDR_LEN,
            );
            let Some(msg) = parse_event_msg(evt_bytes) else {
                return;
            };
            let event_type = msg.event_type;
            let status = msg.status;
            let reason = msg.reason;
            // The first events of a boot, with their status and reason
            // codes: what the firmware and the AP said, not what the
            // driver made of it. A deauth's reason code is the only
            // thing that says whether the AP or this station ended it.
            if s.evt_trace < 24 {
                s.evt_trace += 1;
                let mut line = *b"[cyw43] evt t=000 f=000 st=000 rsn=000";
                let mut put = |at: usize, v: u32| {
                    line[at] = b'0' + ((v / 100) % 10) as u8;
                    line[at + 1] = b'0' + ((v / 10) % 10) as u8;
                    line[at + 2] = b'0' + (v % 10) as u8;
                };
                put(14, event_type.min(999));
                put(20, (msg.flags as u32).min(999));
                put(27, status.min(999));
                put(35, reason.min(999));
                log_info(s, &line);
            }

            // An association response's IEs: an AP that answers with an
            // Association Comeback (Timeout Interval IE, type 3) names how
            // long to wait before associating again.
            if event_type == WLC_E_ASSOC_RESP_IE {
                let ies = &evt_bytes[EVT_MSG_PREAMBLE + EVT_MSG_MIN_LEN..];
                let ie_len = (msg.datalen as usize).min(ies.len());
                // Only the first comeback of an attempt arms a wait.
                if s.comeback_ms == 0 {
                    if let Some(v) = comeback_from_ies(&ies[..ie_len]) {
                        s.comeback_ms = v;
                        if s.wifi_state == Cyw43WifiState::Connecting
                            && s.pending_wifi_op == wifi_ops::WifiOp::None
                        {
                            if s.assoc_retries < wifi_ops::ASSOC_RETRY_MAX {
                                // Arm the wait. Nothing is sent: the
                                // firmware retries the comeback on its own
                                // and usually succeeds within the window; a
                                // DISASSOC from here lands on that new
                                // association and the AP then deauths every
                                // frame after it (reason 7). The op only
                                // waits, and re-associates if no link has
                                // come up by the time the window closes
                                // (`comeback_wait_ms` bounds it, whatever
                                // the IE said).
                                s.assoc_retries += 1;
                                s.wifi_state = Cyw43WifiState::Retrying;
                                s.pending_wifi_op = wifi_ops::WifiOp::Connect;
                                s.wifi_substep = wifi_ops::ConnectStep::WaitComeback as u8;
                                s.delay_start = dev_millis(&*s.syscalls);
                                log_info(s, b"[cyw43] comeback wait");
                            } else {
                                // The attempts this CONNECT has are spent:
                                // the firmware's own retries run on, and
                                // the owner's next CONNECT starts afresh.
                                log_info(s, b"[cyw43] comeback: retries spent");
                            }
                        }
                    }
                }
            }

            match event_type {
                WLC_E_SET_SSID => {
                    if status != WLC_E_STATUS_SUCCESS
                        && (s.wifi_state == Cyw43WifiState::Connecting
                            || s.wifi_state == Cyw43WifiState::Retrying)
                        && s.assoc_retries < wifi_ops::ASSOC_RETRY_MAX
                    {
                        s.assoc_retries += 1;
                        s.wifi_state = Cyw43WifiState::Retrying;
                        s.pending_wifi_op = wifi_ops::WifiOp::Connect;
                        if s.comeback_ms > 0 {
                            // AP sent comeback timer — backoff then retry
                            s.wifi_substep = wifi_ops::ConnectStep::WaitComeback as u8;
                            log_info(s, b"[cyw43] comeback wait");
                        } else {
                            s.wifi_substep = 0;
                            log_info(s, b"[cyw43] join retry");
                        }
                    }
                }
                WLC_E_LINK => {
                    // The link flag says which way: the same event, status
                    // 0 either way, reports the link up and reports it
                    // lost (beacon loss, for one).
                    if link_event_up(msg.flags) {
                        if status == WLC_E_STATUS_SUCCESS {
                            s.link_up = true;
                            log_info(s, b"[cyw43] link up");
                            declare_connected_if_joined(s);
                        }
                    } else {
                        s.link_up = false;
                        s.keyed = false;
                        on_link_lost(s);
                    }
                }
                WLC_E_PSK_SUP => {
                    // The internal supplicant's outcome: keys installed, or
                    // the handshake ended by its timeout.
                    if status == WLC_SUP_KEYED {
                        s.keyed = true;
                        log_info(s, b"[cyw43] keyed");
                        declare_connected_if_joined(s);
                    } else if sup_event_failed(status, reason) {
                        s.keyed = false;
                        log_error(s, b"[cyw43] handshake failed");
                        on_link_lost(s);
                    }
                }
                WLC_E_DEAUTH | WLC_E_DEAUTH_IND | WLC_E_DISASSOC | WLC_E_DISASSOC_IND => {
                    s.link_up = false;
                    s.keyed = false;
                    on_link_lost(s);
                }
                WLC_E_ESCAN_RESULT => {
                    if s.scan_active {
                        if status == WLC_E_STATUS_PARTIAL {
                            // Parse BSS info from escan result, the event
                            // data after the message.
                            let evt_data_start = evt_off + EVT_MSG_PREAMBLE + EVT_MSG_MIN_LEN;
                            let remaining = frame_len.saturating_sub(evt_data_start);

                            if remaining >= ESCAN_RESULT_HDR_LEN + BSS_RSSI_OFF + 2 {
                                let erp = payload.add(evt_data_start);
                                let bss_count = (*erp.add(8) as u16) | ((*erp.add(9) as u16) << 8);

                                if bss_count > 0 {
                                    let bss = erp.add(ESCAN_RESULT_HDR_LEN);
                                    let ssid_len = (*bss.add(BSS_SSID_LEN_OFF) as usize).min(32);

                                    let rssi = (*bss.add(BSS_RSSI_OFF) as i16)
                                        | ((*bss.add(BSS_RSSI_OFF + 1) as i16) << 8);

                                    let chanspec = (*bss.add(BSS_CHANSPEC_OFF) as u16)
                                        | ((*bss.add(BSS_CHANSPEC_OFF + 1) as u16) << 8);
                                    let channel = chanspec & 0xFF;

                                    format_scan_result(
                                        s,
                                        bss.add(BSS_SSID_OFF),
                                        ssid_len,
                                        channel,
                                        rssi,
                                    );
                                    emit_scan_result_binary(
                                        s,
                                        bss.add(BSS_SSID_OFF),
                                        ssid_len,
                                        channel,
                                        rssi,
                                        chanspec,
                                    );
                                    s.scan_count += 1;
                                }
                            }
                        } else {
                            // status == 0 or other: scan complete
                            s.scan_active = false;
                        }
                    }
                }
                _ => {}
            }
        }
        SDPCM_CHAN_DATA => {
            // Data frame — strip BDC header (+ padding) and forward to out_chan
            let bdc_start = payload.add(data_offset);
            let bdc_data_off = *bdc_start.add(3) as usize;
            let bdc_total = BDC_HEADER_LEN + bdc_data_off * 4;
            let eth_len = data_len.saturating_sub(bdc_total);
            if !(14..=ETH_FRAME_MAX).contains(&eth_len) {
                s.rx_eth_bad = s.rx_eth_bad.wrapping_add(1);
            } else {
                let eth_start = data_offset + bdc_total;

                // Check EtherType (bytes 12-13 of ethernet header, big-endian)
                // EAPOL = 0x888E
                {
                    let eth = payload.add(eth_start);
                    let etype = ((*eth.add(12) as u16) << 8) | (*eth.add(13) as u16);
                    if etype == 0x888E {
                        let sys = &*s.syscalls;
                        let mut buf = [0u8; 36];
                        let p = buf.as_mut_ptr();
                        let prefix = b"[cyw43] eapol rx len=";
                        let mut i = 0;
                        while i < prefix.len() {
                            *p.add(i) = *prefix.as_ptr().add(i);
                            i += 1;
                        }
                        let pos = prefix.len()
                            + fmt_u32_raw(buf.as_mut_ptr().add(prefix.len()), eth_len as u32);
                        dev_log(sys, 1, buf.as_ptr(), pos);
                    }
                }

                if s.out_chan >= 0 && eth_start >= 2 {
                    let sys = &*s.syscalls;
                    let poll = (sys.channel_poll)(s.out_chan, POLL_OUT);
                    if poll > 0 && (poll as u32 & POLL_OUT) != 0 {
                        // The channel to `ip` is a byte stream, so each frame
                        // carries its own 2-byte little-endian length and
                        // `ip` reads that before reading the frame. Every
                        // driver on this surface stages the same shape;
                        // `rp1_gem` is the other one.
                        //
                        // The two bytes immediately before the ethernet
                        // frame are the tail of the BDC header, already
                        // parsed, so the prefix goes there rather than into
                        // a staging copy.
                        //
                        // SAFETY: `rxn_payload_ptr_mut` re-derives the
                        // staging buffer from the state that owns it, so the
                        // write has provenance for the region; `eth_start >=
                        // 2` and `eth_start + eth_len` lies within the frame
                        // the header described.
                        let sp = gspi::rxn_payload_ptr_mut(s).add(eth_start - 2);
                        core::ptr::write_volatile(sp, eth_len as u8);
                        core::ptr::write_volatile(sp.add(1), (eth_len >> 8) as u8);
                        let n = (sys.channel_write)(s.out_chan, sp as *const u8, 2 + eth_len);
                        if n as usize != 2 + eth_len {
                            // A partial write leaves a truncated record that
                            // `ip` would read as a length, so the stream is
                            // no longer trustworthy for it.
                            s.rx_frame_truncated = s.rx_frame_truncated.wrapping_add(1);
                        }
                    } else {
                        // Channel full — stop bursting so downstream can drain
                        s.out_stalled = true;
                    }
                }
            }
        }
        _ => {}
    }
}

/// Declare the association connected once the link is up and the keys are
/// installed (`join_complete`), whichever event came last: the interface
/// is announced to `ip`, the MAC is owed, and the owner is told.
unsafe fn declare_connected_if_joined(s: &mut Cyw43State) {
    if !join_complete(s.link_up, s.keyed) || s.wifi_state == Cyw43WifiState::Connected {
        return;
    }
    s.wifi_state = Cyw43WifiState::Connected;
    s.assoc_retries = 0;
    emit_netif_state(s, NETIF_STATE_NO_ADDRESS);
    log_info(s, b"[cyw43] connected");
    // Send MAC to IP module via out_chan as a special frame: a 14-byte
    // Ethernet header with EtherType 0x0000, dst and src both our MAC.
    // Owed until delivered, not attempted once: the channel to `ip` may
    // already be full of the segment's broadcast traffic when the event
    // arrives, and an announcement dropped here leaves `ip` waiting for a
    // MAC that never comes while frames pile up behind it.
    s.mac_announce_due = 1;
    emit_status_event(s, MSG_CONNECTED, &[]);
}

/// The association is gone: a deauth or disassoc, a link-lost `WLC_E_LINK`,
/// or a failed handshake. While an attempt is under way it is retried
/// (through the comeback window when the AP asked for one), up to
/// `ASSOC_RETRY_MAX` times; a loss during a retry's own window is the
/// previous attempt's and changes nothing; otherwise the interface is
/// down and the owner is told.
unsafe fn on_link_lost(s: &mut Cyw43State) {
    if s.wifi_state == Cyw43WifiState::Retrying {
        return;
    }
    if s.wifi_state == Cyw43WifiState::Connecting && s.assoc_retries < wifi_ops::ASSOC_RETRY_MAX {
        s.assoc_retries += 1;
        s.wifi_state = Cyw43WifiState::Retrying;
        s.pending_wifi_op = wifi_ops::WifiOp::Connect;
        if s.comeback_ms > 0 {
            s.wifi_substep = wifi_ops::ConnectStep::WaitComeback as u8;
            log_info(s, b"[cyw43] comeback wait");
        } else {
            s.wifi_substep = 0;
            log_info(s, b"[cyw43] join retry");
        }
        return;
    }
    emit_netif_state(s, NETIF_STATE_DOWN);
    s.wifi_state = Cyw43WifiState::Ready;
    log_error(s, b"[cyw43] link lost");
    emit_status_event(s, MSG_DISCONNECTED, &[1]); // reason=1 (deauth)
}

/// Process an FMP WiFi command from the ctrl channel.
///
/// # Safety
/// `payload` must point to at least `len` valid bytes.
unsafe fn process_wifi_command(s: &mut Cyw43State, msg_type: u32, payload: *const u8, len: usize) {
    match msg_type {
        // Connect: payload = [ssid_len, pass_len, security, ssid..., password...]
        MSG_CONNECT => {
            if len < 3 {
                return;
            }
            let ssid_len = (*payload as usize).min(MAX_SSID_LEN);
            let pass_len = (*payload.add(1) as usize).min(MAX_PASS_LEN);
            s.security = *payload.add(2);

            if len < 3 + ssid_len + pass_len {
                return;
            }

            s.ssid_len = ssid_len as u8;
            let mut i = 0;
            while i < ssid_len {
                s.ssid[i] = *payload.add(3 + i);
                i += 1;
            }

            s.pass_len = pass_len as u8;
            i = 0;
            while i < pass_len {
                s.password[i] = *payload.add(3 + ssid_len + i);
                i += 1;
            }

            s.pending_wifi_op = wifi_ops::WifiOp::Connect;
            s.wifi_substep = 0;
            s.assoc_retries = 0;
        }
        // Disconnect (no payload)
        MSG_DISCONNECT => {
            s.pending_wifi_op = wifi_ops::WifiOp::Disconnect;
            s.wifi_substep = 0;
        }
        // Scan (no payload)
        MSG_SCAN => {
            s.pending_wifi_op = wifi_ops::WifiOp::Scan;
            s.wifi_substep = 0;
            s.scan_active = false;
            s.scan_count = 0;
        }
        _ => return,
    }
    // A comeback wait this command pre-empted (`step_wifi_ops`) is over.
    s.comeback_ms = 0;
    s.delay_start = 0;
}

// ============================================================================
// Panic Handler
// ============================================================================

// Wasm entry-point wrappers — no-op on non-wasm targets. See
// `crates/fluxor-rt/src/wasm_entry.rs` for the wasm32 module_init_wasm /
// module_step_wasm definitions.
fluxor_rt::wasm_entry!();
