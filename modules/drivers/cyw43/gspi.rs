//! gSPI protocol layer for CYW43.
//!
//! Implements the Infineon gSPI half-duplex protocol over pio_cmd syscalls.
//!
//! # Transaction Flow
//!
//! A gSPI transaction spans steps and never waits inside one:
//! 1. `txn_write`/`txn_read`: CS assert (GPIO low), then one `CMD_TRANSFER`
//!    starts the whole frame (command word, payload out or in, status) on
//!    `pio_rp`'s DMA channels, leaving txn_step = WaitPio
//! 2. `txn_poll` on a later step: one `CMD_POLL`, `RETRY` while the frame
//!    moves; once done the response is in `rxn_buf` and CS is deasserted
//!
//! One transaction is in flight at a time; every path that starts one owns
//! its completion and polls it from its own state.

use super::abi::contracts::hal::gpio as dev_gpio;
use super::abi::platform::rp::pio as dev_pio;
use super::constants::*;
use super::Cyw43State;

// ============================================================================
// PIO Word Byte Swap
// ============================================================================

/// Swap the two 16-bit halves of a u32.
/// Required for all gSPI accesses BEFORE 32-bit word mode is configured.
/// The CYW43 chip starts in 16-bit word mode and reassembles two 16-bit
/// halves with swapped order.
#[inline]
pub fn swap16(x: u32) -> u32 {
    x.rotate_left(16)
}

// ============================================================================
// gSPI Command Construction
// ============================================================================

/// Build a gSPI command word.
#[inline]
pub fn make_cmd(write: bool, function: u32, address: u32, size: u32) -> u32 {
    let mut cmd = 0u32;
    if write {
        cmd |= GSPI_CMD_WRITE;
    }
    cmd |= GSPI_CMD_INCR; // auto-increment for multi-byte
    cmd |= (function & 0x3) << GSPI_CMD_FUNC_SHIFT;
    cmd |= (address & 0x1FFFF) << GSPI_CMD_ADDR_SHIFT;
    cmd |= size & GSPI_CMD_SIZE_MASK;
    cmd
}

// ============================================================================
// Transaction State Machine
// ============================================================================

/// Transaction substep tracking
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TxnStep {
    /// No transaction in progress
    Idle = 0,
    /// CS asserted, PIO transfer started, waiting for completion
    WaitPio = 1,
    /// Transfer complete, CS deasserted, result ready
    Done = 2,
}

/// Where a write's data sits in `txn_buf`: after the transfer's word count
/// and the command word. A frame built here goes to the bus with no further
/// copy (`txn_write_prepared`).
pub const TXN_DATA_OFF: usize = 8;

/// The data region of `txn_buf`, for a caller building a frame in place.
/// Valid only while no transaction is in flight (`txn_step == Idle`): the
/// buffer is the DMA source until then. Holds `MAX_FRAME_SIZE` bytes.
pub fn txn_data_ptr_mut(s: &mut Cyw43State) -> *mut u8 {
    // SAFETY: `TXN_DATA_OFF + MAX_FRAME_SIZE + 4 == TXN_BUF_LEN`, so the
    // region lies inside the buffer.
    unsafe { s.txn_buf.as_mut_ptr().add(TXN_DATA_OFF) }
}

/// Start a gSPI write transaction.
///
/// Copies `data` into the TX buffer and starts the transfer
/// (`txn_write_prepared`). Returns 0 once started, <0 on error.
pub unsafe fn txn_write(s: &mut Cyw43State, function: u32, address: u32, data: &[u8]) -> i32 {
    if s.txn_step != TxnStep::Idle {
        return super::abi::answer::FAILED; // Transaction already in progress
    }
    let size = data.len();
    if size > MAX_FRAME_SIZE {
        return super::abi::answer::NOT_FOUND;
    }
    let dst = s.txn_buf.as_mut_ptr().add(TXN_DATA_OFF);
    let mut i = 0;
    while i < size {
        *dst.add(i) = *data.as_ptr().add(i);
        i += 1;
    }
    txn_write_prepared(s, function, address, size)
}

/// Start a gSPI write transaction whose `size` data bytes are already at
/// `txn_buf[TXN_DATA_OFF..]` (`txn_data_ptr_mut`).
///
/// Builds the words around the data, asserts CS and starts the transfer,
/// which runs on DMA. Returns 0 once started, <0 on error.
///
/// TX buffer layout: [tx_words(4)] [cmd(4)] [data(padded)] [rx_words=0(4)]
///
/// Leaves txn_step = WaitPio; `txn_poll()` collects the result on a later
/// step and releases CS.
pub unsafe fn txn_write_prepared(
    s: &mut Cyw43State,
    function: u32,
    address: u32,
    size: usize,
) -> i32 {
    let sys = &*s.syscalls;

    if s.txn_step != TxnStep::Idle {
        return super::abi::answer::FAILED; // Transaction already in progress
    }

    // The frame, padded to a word, plus the transfer's three header words
    // must fit the transaction buffer.
    let data_padded = (size + 3) & !3;
    if size > MAX_FRAME_SIZE || data_padded + 12 > s.txn_buf.len() {
        return super::abi::answer::NOT_FOUND;
    }

    // Build command word
    let cmd = make_cmd(true, function, address, size as u32);

    // Calculate TX words: 1 command + ceil(data_bytes/4) data words
    let data_words = data_padded / 4;
    let tx_words: u32 = (1 + data_words) as u32; // cmd + data

    // tx_words for PIO (native LE so DMA pushes correct u32)
    let tw_bytes = tx_words.to_le_bytes();
    s.txn_buf[0] = tw_bytes[0];
    s.txn_buf[1] = tw_bytes[1];
    s.txn_buf[2] = tw_bytes[2];
    s.txn_buf[3] = tw_bytes[3];

    // Command word (native LE — PIO shifts MSB first from the u32)
    let cmd_bytes = cmd.to_le_bytes();
    s.txn_buf[4] = cmd_bytes[0];
    s.txn_buf[5] = cmd_bytes[1];
    s.txn_buf[6] = cmd_bytes[2];
    s.txn_buf[7] = cmd_bytes[3];

    // Zero-pad the data to a 4-byte boundary
    let mut i = size;
    while i < data_padded {
        s.txn_buf[TXN_DATA_OFF + i] = 0;
        i += 1;
    }

    // No byte-swap needed: PIO shifts each u32 MSB first, and the chip
    // reassembles the same 32-bit value. For 8-bit writes, the data byte
    // sits in bits[7:0] of the u32 (native LE position), which is where
    // the chip expects it; the pico-sdk sends the raw u32 without a swap too.

    // Append rx_words = 0 (no RX phase for writes)
    // Use raw pointer to avoid bounds-check panic in PIC
    let rx_off = 8 + data_padded;
    let rp = s.txn_buf.as_mut_ptr().add(rx_off);
    *rp = 0;
    *rp.add(1) = 0;
    *rp.add(2) = 0;
    *rp.add(3) = 0;

    // Total TX DMA bytes: tx_words(4) + cmd(4) + data(padded) + rx_words(4)
    let tx_bytes = rx_off + 4;

    // Assert CS
    {
        let mut _l = [0u8];
        (sys.provider_call)(
            s.cs_handle,
            dev_gpio::SET_LEVEL,
            _l.as_mut_ptr(),
            1,
            core::ptr::null_mut(),
            0,
        );
    }

    // Start PIO transfer (TX only, no RX)
    // The frame goes in as the call's data; what comes back is
    // collected by `CMD_POLL`.
    let result = (sys.provider_call)(
        s.pio_handle,
        dev_pio::CMD_TRANSFER,
        core::ptr::null_mut(),
        0,
        s.txn_buf.as_mut_ptr(),
        (tx_bytes as u32) as usize,
    );

    if result < 0 {
        // Not started: nothing is on the bus, so release it now.
        {
            let mut _l = [1u8];
            (sys.provider_call)(
                s.cs_handle,
                dev_gpio::SET_LEVEL,
                _l.as_mut_ptr(),
                1,
                core::ptr::null_mut(),
                0,
            );
        }
        return result;
    }

    s.txn_step = TxnStep::WaitPio;
    s.bus_used = true;
    s.txn_len = size as u16;
    s.txn_rx_skip_words = 0; // no RX phase for writes
    0
}

/// Start a gSPI read transaction.
///
/// Builds command into TX buffer, asserts CS and starts the transfer (TX +
/// RX), which runs on DMA. Returns 0 once started, <0 on error.
///
/// TX buffer layout: [tx_words=1(4)] [cmd(4)] [rx_words(4)]
///
/// RX includes response word + optional pad word (backplane) + payload:
///   - Bus/WLAN reads: rx_words = 1 (response) + payload_words
///   - Backplane reads: rx_words = 2 (response + pad) + payload_words
///
/// Leaves txn_step = WaitPio; call `txn_poll()` to retrieve the result.
/// Read payload via `rxn_u32()` / `rxn_payload_ptr()`.
pub unsafe fn txn_read(s: &mut Cyw43State, function: u32, address: u32, read_len: usize) -> i32 {
    let sys = &*s.syscalls;

    if s.txn_step != TxnStep::Idle {
        return super::abi::answer::FAILED;
    }

    if read_len > MAX_FRAME_SIZE {
        return super::abi::answer::NOT_FOUND;
    }

    // Build command word
    let cmd = make_cmd(false, function, address, read_len as u32);

    // RX word count: skip + payload + status.
    // With RESPONSE_DELAY=4, all functions have a padding word before payload.
    // Backplane always has 1 padding word. Bus/WLAN skip depends on RESPONSE_DELAY.
    let skip_words: usize = if function == FUNC_BACKPLANE {
        1 // backplane always has 1 padding word
    } else if function == FUNC_BUS {
        GSPI_SKIP_WORDS_BUS
    } else {
        GSPI_SKIP_WORDS_WLAN
    };
    let payload_padded = (read_len + 3) & !3;
    let payload_words = payload_padded / 4;
    let rx_words: u32 = (skip_words + payload_words + GSPI_STATUS_WORDS) as u32;
    // The response lands in the transaction buffer whole: skip words,
    // payload and status.
    if rx_words as usize * 4 > s.rxn_buf.len() {
        return super::abi::answer::NOT_FOUND;
    }

    // TX buffer: [tx_words(4)] [cmd(4)] [rx_words(4)]
    let tx_words: u32 = 1; // just the command word
    let tw_bytes = tx_words.to_le_bytes();
    s.txn_buf[0] = tw_bytes[0];
    s.txn_buf[1] = tw_bytes[1];
    s.txn_buf[2] = tw_bytes[2];
    s.txn_buf[3] = tw_bytes[3];

    // Command word (native LE — PIO shifts MSB first from the u32)
    let cmd_bytes = cmd.to_le_bytes();
    s.txn_buf[4] = cmd_bytes[0];
    s.txn_buf[5] = cmd_bytes[1];
    s.txn_buf[6] = cmd_bytes[2];
    s.txn_buf[7] = cmd_bytes[3];

    // rx_words (native LE — consumed by PIO internally)
    let rw_bytes = rx_words.to_le_bytes();
    s.txn_buf[8] = rw_bytes[0];
    s.txn_buf[9] = rw_bytes[1];
    s.txn_buf[10] = rw_bytes[2];
    s.txn_buf[11] = rw_bytes[3];

    let tx_bytes: usize = 12; // tx_words(4) + cmd(4) + rx_words(4)

    // Store skip info for txn_poll / rxn accessors
    s.txn_rx_skip_words = skip_words as u8;
    s.txn_rx_payload_len = read_len as u16;

    // Assert CS
    {
        let mut _l = [0u8];
        (sys.provider_call)(
            s.cs_handle,
            dev_gpio::SET_LEVEL,
            _l.as_mut_ptr(),
            1,
            core::ptr::null_mut(),
            0,
        );
    }

    // Start PIO transfer (TX cmd+rx_count, RX response+payload)
    // The frame goes in as the call's data; what comes back is
    // collected by `CMD_POLL`.
    let result = (sys.provider_call)(
        s.pio_handle,
        dev_pio::CMD_TRANSFER,
        core::ptr::null_mut(),
        0,
        s.txn_buf.as_mut_ptr(),
        (tx_bytes as u32) as usize,
    );

    if result < 0 {
        // Not started: nothing is on the bus, so release it now.
        {
            let mut _l = [1u8];
            (sys.provider_call)(
                s.cs_handle,
                dev_gpio::SET_LEVEL,
                _l.as_mut_ptr(),
                1,
                core::ptr::null_mut(),
                0,
            );
        }
        return result;
    }

    s.txn_step = TxnStep::WaitPio;
    s.bus_used = true;
    s.txn_len = read_len as u16;
    0
}

/// Advance a gSPI transaction in flight.
///
/// Returns 0 while the transfer is still running — call again next step —
/// the byte count once it has completed, and a negative value if it
/// failed. CS is held low from start to completion, because the chip's
/// transaction ends when CS rises; releasing it before the DMA has finished
/// ends the transaction with data still in flight.
pub unsafe fn txn_poll(s: &mut Cyw43State) -> i32 {
    use super::abi::answer::RETRY;
    if s.txn_step != TxnStep::WaitPio {
        return super::abi::answer::FAILED;
    }
    let sys = &*s.syscalls;
    // The received words land in `rxn_buf` once the transfer is done.
    let rc = (sys.provider_call)(
        s.pio_handle,
        dev_pio::CMD_POLL,
        core::ptr::null_mut(),
        0,
        s.rxn_buf.as_mut_ptr(),
        s.rxn_buf.len(),
    );
    if rc == RETRY {
        return 0;
    }
    s.bus_used = true;
    {
        let mut _l = [1u8];
        (sys.provider_call)(
            s.cs_handle,
            dev_gpio::SET_LEVEL,
            _l.as_mut_ptr(),
            1,
            core::ptr::null_mut(),
            0,
        );
    }
    s.txn_step = TxnStep::Idle;
    if rc < 0 {
        // The one place a bus error surfaces; every phase above turns it
        // into a silent halt, so it is named here.
        let mut line = *b"[cyw43] txn fail rc=-000 len=00000";
        let mag = (-rc) as u32;
        line[21] = b'0' + ((mag / 100) % 10) as u8;
        line[22] = b'0' + ((mag / 10) % 10) as u8;
        line[23] = b'0' + (mag % 10) as u8;
        let l = s.txn_len as u32;
        line[29] = b'0' + ((l / 10000) % 10) as u8;
        line[30] = b'0' + ((l / 1000) % 10) as u8;
        line[31] = b'0' + ((l / 100) % 10) as u8;
        line[32] = b'0' + ((l / 10) % 10) as u8;
        line[33] = b'0' + (l % 10) as u8;
        super::log_error(s, &line);
        return rc;
    }
    s.txn_len as i32
}

// ============================================================================
// Higher-Level Bus Operations
// ============================================================================

/// Read a 32-bit bus register (function 0).
/// Must be called when txn is idle. Starts read, caller must poll.
pub unsafe fn bus_read32_start(s: &mut Cyw43State, addr: u32) -> i32 {
    txn_read(s, FUNC_BUS, addr, 4)
}

/// Write a 32-bit bus register (function 0).
pub unsafe fn bus_write32_start(s: &mut Cyw43State, addr: u32, value: u32) -> i32 {
    let data = value.to_le_bytes();
    txn_write(s, FUNC_BUS, addr, &data)
}

/// Write an 8-bit bus register.
pub unsafe fn bus_write8_start(s: &mut Cyw43State, addr: u32, value: u8) -> i32 {
    txn_write(s, FUNC_BUS, addr, &[value])
}

/// Write a 32-bit value with swap16 on both cmd and data (pre-init, 16-bit mode).
/// Used for bus config before 32-bit word mode is active.
pub unsafe fn bus_write32_swapped_start(s: &mut Cyw43State, addr: u32, value: u32) -> i32 {
    let sys = &*s.syscalls;

    if s.txn_step != TxnStep::Idle {
        return super::abi::answer::FAILED;
    }

    let cmd = swap16(make_cmd(true, FUNC_BUS, addr, 4));
    let data = swap16(value);
    let tx_words: u32 = 2; // cmd + data

    let tw = tx_words.to_le_bytes();
    s.txn_buf[0] = tw[0];
    s.txn_buf[1] = tw[1];
    s.txn_buf[2] = tw[2];
    s.txn_buf[3] = tw[3];

    let cb = cmd.to_le_bytes();
    s.txn_buf[4] = cb[0];
    s.txn_buf[5] = cb[1];
    s.txn_buf[6] = cb[2];
    s.txn_buf[7] = cb[3];

    let db = data.to_le_bytes();
    s.txn_buf[8] = db[0];
    s.txn_buf[9] = db[1];
    s.txn_buf[10] = db[2];
    s.txn_buf[11] = db[3];

    // rx_words = 0
    s.txn_buf[12] = 0;
    s.txn_buf[13] = 0;
    s.txn_buf[14] = 0;
    s.txn_buf[15] = 0;

    // Assert CS
    {
        let mut _l = [0u8];
        (sys.provider_call)(
            s.cs_handle,
            dev_gpio::SET_LEVEL,
            _l.as_mut_ptr(),
            1,
            core::ptr::null_mut(),
            0,
        );
    }

    // The frame — tx_words(4) + cmd(4) + data(4) + rx_words(4) — goes in as
    // the call's data; what comes back is collected by `CMD_POLL`.
    let result = (sys.provider_call)(
        s.pio_handle,
        dev_pio::CMD_TRANSFER,
        core::ptr::null_mut(),
        0,
        s.txn_buf.as_mut_ptr(),
        16,
    );

    if result < 0 {
        // Not started: nothing is on the bus, so release it now.
        {
            let mut _l = [1u8];
            (sys.provider_call)(
                s.cs_handle,
                dev_gpio::SET_LEVEL,
                _l.as_mut_ptr(),
                1,
                core::ptr::null_mut(),
                0,
            );
        }
        return result;
    }

    s.txn_step = TxnStep::WaitPio;
    s.bus_used = true;
    s.txn_len = 4;
    s.txn_rx_skip_words = 0;
    0
}

/// Read a 32-bit value with swap16 on cmd (pre-init, 16-bit mode).
/// Reads 2 RX words (payload + status), no skip. Caller must swap16 the result.
pub unsafe fn bus_read32_swapped_start(s: &mut Cyw43State, addr: u32) -> i32 {
    let sys = &*s.syscalls;

    if s.txn_step != TxnStep::Idle {
        return super::abi::answer::FAILED;
    }

    let cmd = swap16(make_cmd(false, FUNC_BUS, addr, 4));
    let tx_words: u32 = 1;
    let rx_words: u32 = 2; // payload + status (no skip for bus)

    let tw = tx_words.to_le_bytes();
    s.txn_buf[0] = tw[0];
    s.txn_buf[1] = tw[1];
    s.txn_buf[2] = tw[2];
    s.txn_buf[3] = tw[3];

    let cb = cmd.to_le_bytes();
    s.txn_buf[4] = cb[0];
    s.txn_buf[5] = cb[1];
    s.txn_buf[6] = cb[2];
    s.txn_buf[7] = cb[3];

    let rw = rx_words.to_le_bytes();
    s.txn_buf[8] = rw[0];
    s.txn_buf[9] = rw[1];
    s.txn_buf[10] = rw[2];
    s.txn_buf[11] = rw[3];

    s.txn_rx_skip_words = 0;
    s.txn_rx_payload_len = 4;

    // Assert CS
    {
        let mut _l = [0u8];
        (sys.provider_call)(
            s.cs_handle,
            dev_gpio::SET_LEVEL,
            _l.as_mut_ptr(),
            1,
            core::ptr::null_mut(),
            0,
        );
    }

    // The frame goes in as the call's data; what comes back is
    // collected by `CMD_POLL`.
    let result = (sys.provider_call)(
        s.pio_handle,
        dev_pio::CMD_TRANSFER,
        core::ptr::null_mut(),
        0,
        s.txn_buf.as_mut_ptr(),
        12,
    );

    if result < 0 {
        // Not started: nothing is on the bus, so release it now.
        {
            let mut _l = [1u8];
            (sys.provider_call)(
                s.cs_handle,
                dev_gpio::SET_LEVEL,
                _l.as_mut_ptr(),
                1,
                core::ptr::null_mut(),
                0,
            );
        }
        return result;
    }

    s.txn_step = TxnStep::WaitPio;
    s.bus_used = true;
    s.txn_len = 4;
    0
}

/// Get the u32 result from a swapped read (apply swap16 to undo 16-bit mode).
pub fn rxn_u32_swapped(s: &Cyw43State) -> u32 {
    swap16(rxn_u32(s))
}

/// Get a pointer to the start of payload data in the RX buffer.
/// Skips the response word (and pad word for backplane reads).
pub fn rxn_payload_ptr(s: &Cyw43State) -> *const u8 {
    let skip = s.txn_rx_skip_words as usize * 4;
    unsafe { s.rxn_buf.as_ptr().add(skip) }
}

/// The same payload, writable, for the one caller that edits a parsed
/// header in place rather than staging a copy of the frame behind it.
/// Taking it from `&mut Cyw43State` is what gives the write provenance for
/// the buffer; casting the read pointer above would not.
pub fn rxn_payload_ptr_mut(s: &mut Cyw43State) -> *mut u8 {
    let skip = s.txn_rx_skip_words as usize * 4;
    unsafe { s.rxn_buf.as_mut_ptr().add(skip) }
}

/// Get the u32 result from the RX buffer after a completed read.
/// Skips response/pad words to read actual payload.
pub fn rxn_u32(s: &Cyw43State) -> u32 {
    let p = rxn_payload_ptr(s);
    unsafe { u32::from_le_bytes([*p, *p.add(1), *p.add(2), *p.add(3)]) }
}

/// Get the u8 result from the RX buffer after a completed read.
/// Skips response/pad words to read actual payload.
pub fn rxn_u8(s: &Cyw43State) -> u8 {
    let p = rxn_payload_ptr(s);
    unsafe { *p }
}

/// The status word the chip clocks out after every read response
/// (`STATUS_ENABLE` in `BUS_CONFIG_INIT`): the same register a status read
/// returns, as of the end of this transfer. Taking it from a completed
/// F2/F3 read says whether another packet waits, and how long it is,
/// without a transaction of its own.
pub fn rxn_status(s: &Cyw43State) -> u32 {
    status_word_at(
        &s.rxn_buf,
        s.txn_rx_skip_words as usize,
        s.txn_rx_payload_len as usize,
    )
}

/// The trailing status word of a read response laid out in `buf`:
/// `skip_words` padding words, `payload_len` bytes padded to a word, then
/// the status. Zero when the buffer is too short to hold it.
pub fn status_word_at(buf: &[u8], skip_words: usize, payload_len: usize) -> u32 {
    let off = skip_words * 4 + ((payload_len + 3) & !3);
    if off + 4 > buf.len() {
        return 0;
    }
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

// ============================================================================
// Backplane Operations
// ============================================================================

/// Set the backplane window to access a given address.
/// The window register is function 1, and covers 32KB.
/// Returns: 0 = already in window (no transaction), 1 = transaction started (needs poll),
///          <0 = error.
pub unsafe fn bp_set_window(s: &mut Cyw43State, addr: u32) -> i32 {
    let window = addr & !BP_WIN_MASK;
    if window == s.bp_window {
        return 0; // Already in correct window
    }
    s.bp_window_target = window;

    // Write the window register (3 bytes: bits 31:15 of the address)
    // The window register is at backplane address 0x1000A (3 bytes)
    let win_bytes = [
        ((window >> 8) & 0xFF) as u8,
        ((window >> 16) & 0xFF) as u8,
        ((window >> 24) & 0xFF) as u8,
    ];
    let r = txn_write(s, FUNC_BACKPLANE, REG_BP_WIN, &win_bytes);
    if r < 0 {
        return r;
    }
    1 // Transaction started, caller must poll then call bp_window_done
}

/// Called after bp_set_window transaction completes.
pub fn bp_window_done(s: &mut Cyw43State) {
    s.bp_window = s.bp_window_target;
}

/// Start a backplane read (8-bit).
/// Assumes window is already set correctly.
pub unsafe fn bp_read8_start(s: &mut Cyw43State, addr: u32) -> i32 {
    txn_read(s, FUNC_BACKPLANE, addr & BP_WIN_MASK, 1)
}

/// Start a backplane write (8-bit).
pub unsafe fn bp_write8_start(s: &mut Cyw43State, addr: u32, value: u8) -> i32 {
    txn_write(s, FUNC_BACKPLANE, addr & BP_WIN_MASK, &[value])
}

/// Read 8-bit SPI wrapper register (chip clock CSR, sleep CSR, etc.).
/// Wrapper registers live at 0x1000x and are accessed via FUNC_BACKPLANE
/// with the full address preserved (no BP_WIN_MASK — bit 16 must be set).
pub unsafe fn wrapper_read8_start(s: &mut Cyw43State, addr: u32) -> i32 {
    txn_read(s, FUNC_BACKPLANE, addr, 1)
}

/// Write 8-bit SPI wrapper register.
pub unsafe fn wrapper_write8_start(s: &mut Cyw43State, addr: u32, value: u8) -> i32 {
    txn_write(s, FUNC_BACKPLANE, addr, &[value])
}

/// Start a backplane write (32-bit).
/// BP_32BIT_FLAG (0x8000) is ORed into the address for 32-bit backplane writes.
pub unsafe fn bp_write32_start(s: &mut Cyw43State, addr: u32, value: u32) -> i32 {
    let data = value.to_le_bytes();
    txn_write(
        s,
        FUNC_BACKPLANE,
        (addr & BP_WIN_MASK) | BP_32BIT_FLAG,
        &data,
    )
}

/// Start a backplane block write (for firmware/NVRAM upload).
/// Caller must ensure `len` doesn't cross a 32KB window boundary.
pub unsafe fn bp_write_block_start(
    s: &mut Cyw43State,
    addr: u32,
    data: *const u8,
    len: usize,
) -> i32 {
    let slice = core::slice::from_raw_parts(data, len);
    txn_write(s, FUNC_BACKPLANE, addr & BP_WIN_MASK, slice)
}

// ============================================================================
// WLAN (Function 2) Operations
// ============================================================================

/// Start a WLAN frame write (function 2).
pub unsafe fn wlan_write_start(s: &mut Cyw43State, data: *const u8, len: usize) -> i32 {
    if len > MAX_FRAME_SIZE {
        return super::abi::answer::NOT_FOUND;
    }
    let slice = core::slice::from_raw_parts(data, len);
    txn_write(s, FUNC_WLAN, 0, slice)
}

/// Start a WLAN frame read (function 2).
/// Read len is determined from status register F2 packet length.
pub unsafe fn wlan_read_start(s: &mut Cyw43State, len: usize) -> i32 {
    txn_read(s, FUNC_WLAN, 0, len)
}

// ============================================================================
// BT (Function 3) Operations
// ============================================================================

/// Start a BT frame read (function 3, HCI events/data from chip).
/// Read len is determined from status register F3 packet length.
pub unsafe fn bt_read_start(s: &mut Cyw43State, len: usize) -> i32 {
    txn_read(s, FUNC_BT, 0, len)
}

// ============================================================================
// SDPCM Framing
// ============================================================================

/// Build an SDPCM + CDC command header in the given buffer.
///
/// Returns the total header length (SDPCM + CDC).
/// The caller must append the CDC command payload data after this header.
///
/// # Safety
/// `buf` must point to at least `SDPCM_HEADER_LEN + CDC_HEADER_LEN` writable bytes.
pub unsafe fn build_ioctl_header(
    buf: &mut [u8; super::MAX_FRAME_SIZE],
    channel: u8,
    sdpcm_seq: u8,
    cmd: u32,
    iface: u8,
    payload_len: usize,
) -> usize {
    let total_len = SDPCM_HEADER_LEN + CDC_HEADER_LEN + payload_len;
    let p = buf.as_mut_ptr();

    // SDPCM header (12 bytes)
    *p.add(0) = (total_len & 0xFF) as u8;
    *p.add(1) = ((total_len >> 8) & 0xFF) as u8;
    *p.add(2) = (!total_len & 0xFF) as u8;
    *p.add(3) = ((!total_len >> 8) & 0xFF) as u8;
    *p.add(4) = sdpcm_seq;
    *p.add(5) = channel;
    *p.add(6) = 0;
    *p.add(7) = SDPCM_HEADER_LEN as u8;
    *p.add(8) = 0;
    *p.add(9) = 0;
    *p.add(10) = 0;
    *p.add(11) = 0;

    // CDC header (16 bytes) — starts at offset 12
    // Layout: cmd(u32) + len(u32) + flags(u16) + id(u16) + status(u32)
    let c = SDPCM_HEADER_LEN;
    // cmd: u32 LE [0..4]
    *p.add(c) = (cmd & 0xFF) as u8;
    *p.add(c + 1) = ((cmd >> 8) & 0xFF) as u8;
    *p.add(c + 2) = ((cmd >> 16) & 0xFF) as u8;
    *p.add(c + 3) = ((cmd >> 24) & 0xFF) as u8;
    // len: u32 LE [4..8]
    *p.add(c + 4) = (payload_len & 0xFF) as u8;
    *p.add(c + 5) = ((payload_len >> 8) & 0xFF) as u8;
    *p.add(c + 6) = 0;
    *p.add(c + 7) = 0;
    // flags: u16 LE [8..10] — SET(0x02) + interface bits
    let flags: u16 = 0x02 | ((iface as u16 & 0x07) << 12);
    *p.add(c + 8) = (flags & 0xFF) as u8;
    *p.add(c + 9) = ((flags >> 8) & 0xFF) as u8;
    // id: u16 LE [10..12] — unique per CDC command for response matching
    *p.add(c + 10) = sdpcm_seq;
    *p.add(c + 11) = 0;
    // status: u32 LE [12..16] = 0
    *p.add(c + 12) = 0;
    *p.add(c + 13) = 0;
    *p.add(c + 14) = 0;
    *p.add(c + 15) = 0;

    SDPCM_HEADER_LEN + CDC_HEADER_LEN
}

/// Build an SDPCM + CDC header for a CDC GET command.
/// Same as build_ioctl_header but with SET flag cleared (flags bit 1 = 0).
/// For GET_VAR, payload is the variable name (null-terminated), and the firmware
/// returns the value in the response frame at the same CDC offset.
pub unsafe fn build_ioctl_header_get(
    buf: &mut [u8; super::MAX_FRAME_SIZE],
    channel: u8,
    sdpcm_seq: u8,
    cmd: u32,
    iface: u8,
    payload_len: usize,
) -> usize {
    let total_len = SDPCM_HEADER_LEN + CDC_HEADER_LEN + payload_len;
    let p = buf.as_mut_ptr();

    // SDPCM header (12 bytes)
    *p.add(0) = (total_len & 0xFF) as u8;
    *p.add(1) = ((total_len >> 8) & 0xFF) as u8;
    *p.add(2) = (!total_len & 0xFF) as u8;
    *p.add(3) = ((!total_len >> 8) & 0xFF) as u8;
    *p.add(4) = sdpcm_seq;
    *p.add(5) = channel;
    *p.add(6) = 0;
    *p.add(7) = SDPCM_HEADER_LEN as u8;
    *p.add(8) = 0;
    *p.add(9) = 0;
    *p.add(10) = 0;
    *p.add(11) = 0;

    // CDC header (16 bytes) — GET: flags = interface bits only (no SET bit)
    let c = SDPCM_HEADER_LEN;
    *p.add(c) = (cmd & 0xFF) as u8;
    *p.add(c + 1) = ((cmd >> 8) & 0xFF) as u8;
    *p.add(c + 2) = ((cmd >> 16) & 0xFF) as u8;
    *p.add(c + 3) = ((cmd >> 24) & 0xFF) as u8;
    *p.add(c + 4) = (payload_len & 0xFF) as u8;
    *p.add(c + 5) = ((payload_len >> 8) & 0xFF) as u8;
    *p.add(c + 6) = 0;
    *p.add(c + 7) = 0;
    // flags: GET = no SET bit (0x00) + interface bits
    let flags: u16 = (iface as u16 & 0x07) << 12;
    *p.add(c + 8) = (flags & 0xFF) as u8;
    *p.add(c + 9) = ((flags >> 8) & 0xFF) as u8;
    *p.add(c + 10) = sdpcm_seq;
    *p.add(c + 11) = 0;
    *p.add(c + 12) = 0;
    *p.add(c + 13) = 0;
    *p.add(c + 14) = 0;
    *p.add(c + 15) = 0;

    SDPCM_HEADER_LEN + CDC_HEADER_LEN
}

/// Build an SDPCM data frame header (for TX ethernet frames) at `p`, ahead
/// of a payload the caller has already placed at `p + SDPCM_HEADER_LEN +
/// BDC_HEADER_LEN`.
///
/// Returns the total header length (SDPCM + BDC).
///
/// # Safety
/// `p` must point to at least `SDPCM_HEADER_LEN + BDC_HEADER_LEN` writable
/// bytes.
pub unsafe fn build_data_header(p: *mut u8, sdpcm_seq: u8, payload_len: usize) -> usize {
    let total_len = SDPCM_HEADER_LEN + BDC_HEADER_LEN + payload_len;

    *p.add(0) = (total_len & 0xFF) as u8;
    *p.add(1) = ((total_len >> 8) & 0xFF) as u8;
    *p.add(2) = (!total_len & 0xFF) as u8;
    *p.add(3) = ((!total_len >> 8) & 0xFF) as u8;
    *p.add(4) = sdpcm_seq;
    *p.add(5) = SDPCM_CHAN_DATA;
    *p.add(6) = 0;
    *p.add(7) = SDPCM_HEADER_LEN as u8;
    *p.add(8) = 0;
    *p.add(9) = 0;
    *p.add(10) = 0;
    *p.add(11) = 0;

    // BDC header (4 bytes)
    let b = SDPCM_HEADER_LEN;
    *p.add(b) = 0x20; // BDC version 2
    *p.add(b + 1) = 0;
    *p.add(b + 2) = 0;
    *p.add(b + 3) = 0;

    SDPCM_HEADER_LEN + BDC_HEADER_LEN
}

/// The channel of a frame that is not a valid SDPCM frame.
pub const NO_CHANNEL: i8 = -1;

/// Parse an SDPCM header from received data.
///
/// Returns (channel, data_offset, data_len), or `NO_CHANNEL` and zeros if
/// invalid.
///
/// # Safety
/// `data` must point to at least `len` valid bytes.
pub unsafe fn parse_sdpcm_header(data: *const u8, len: usize) -> (i8, usize, usize) {
    if len < SDPCM_HEADER_LEN {
        return (NO_CHANNEL, 0, 0);
    }

    let frame_len = (*data as u16 | ((*data.add(1) as u16) << 8)) as usize;
    let check = (*data.add(2) as u16 | ((*data.add(3) as u16) << 8)) as usize;

    // Validate checksum (~length)
    if (frame_len ^ check) != 0xFFFF {
        return (NO_CHANNEL, 0, 0);
    }

    if frame_len > len || frame_len < SDPCM_HEADER_LEN {
        return (NO_CHANNEL, 0, 0);
    }

    let channel = *data.add(5) & 0x0F;
    let data_offset = *data.add(7) as usize;

    if data_offset < SDPCM_HEADER_LEN || data_offset > frame_len {
        return (NO_CHANNEL, 0, 0);
    }

    let data_len = frame_len - data_offset;
    (channel as i8, data_offset, data_len)
}
