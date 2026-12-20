//! RP1 Cadence GEM NIC Driver PIC Module
//!
//! Kernel-bypass Ethernet driver for the Cadence GEM MAC on the RP1 chip
//! (Pi 5). Uses known RP1 GEM register base, creates DMA rings via
//! NIC_RING_CREATE, and drives the MAC directly from poll-mode (`poll`).
//!
//! # Channels
//!
//! - `in[0]`: TX packets from upstream (e.g. IP stack)
//! - `out[0]`: RX packets to downstream (e.g. IP stack)
//!
//! # Init Sequence
//!
//! 1. Use known RP1 GEM base address
//! 2. NIC_RING_CREATE for RX + TX descriptor rings
//! 3. NIC_RING_INFO to get descriptor/buffer addresses
//! 4. Program GEM registers (DMA config, MAC address, enable RX/TX)
//! 5. Return Ready when the PHY reports link
//!
//! Declares `deferred_ready` — gates downstream until link up.
//!
//! # Link
//!
//! The PHY is read over MDIO one register at a time, each read issued in
//! one step and collected in a later one, so no step waits on the
//! management bus. Link state comes from BMSR; the negotiated speed and
//! duplex are resolved from the link partner's advertisement and programmed
//! into the MAC and the RP1 clock generator each time the link comes up.
//! A link lost while running is logged and polled for; frames the MAC
//! cannot send meanwhile are dropped by it.
//!
//! # Receive
//!
//! The MAC writes each frame two bytes into its buffer (`NWCFG` receive
//! buffer offset) without its FCS, so the `[len:u16 LE][frame]` record the
//! `ip` module reads is written in place in the DMA buffer: one copy, from
//! the arena to the channel. A frame the channel has no room for is
//! counted and dropped, and its descriptor returned to the MAC, because
//! the receiver halts on a buffer-not-available condition.

#![no_std]

use core::ffi::c_void;
use core::ptr::{read_volatile, write_volatile};

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

// ============================================================================
// Cadence GEM Register Offsets
// ============================================================================

// Network control/config
const GEM_NWCTRL: usize = 0x000; // Network control
const GEM_NWCFG: usize = 0x004; // Network config
const GEM_NWSR: usize = 0x008; // Network status
const GEM_DMACFG: usize = 0x010; // DMA config
const GEM_TXSTATUS: usize = 0x014; // TX status
const GEM_RXQBASE: usize = 0x018; // RX queue base addr
const GEM_TXQBASE: usize = 0x01C; // TX queue base addr
const GEM_RXSTATUS: usize = 0x020; // RX status (RSR): BNA/RXREC/RXOVR
const GEM_ISR: usize = 0x024; // Interrupt status
const GEM_IDR: usize = 0x02C; // Interrupt disable
const GEM_PHYMGMT: usize = 0x034; // PHY management
const GEM_HASHBOT: usize = 0x080; // Hash register bottom
const GEM_HASHTOP: usize = 0x084; // Hash register top
const GEM_SA1B: usize = 0x088; // Specific addr 1 bottom (MAC lo)
const GEM_SA1T: usize = 0x08C; // Specific addr 1 top (MAC hi)
const GEM_USRIO: usize = 0x0C0; // User IO (RGMII mode select)
const GEM_MID: usize = 0x0FC; // Module ID (RO)

// Hardware statistics counters. Each is RW1C (read, auto-clear) on
// most Cadence GEM revisions; treat reads as monotonic deltas between
// heartbeats without assuming persistence across reads.
const GEM_FRAMES_RX: usize = 0x0158; // frames received OK
const GEM_FRAMES_TX: usize = 0x0108; // frames transmitted OK
const GEM_RX_RESOURCE: usize = 0x01A0; // RX resource errors (BNA)
const GEM_RX_OVERRUN: usize = 0x01A4; // RX overrun errors

// Network / RX status register bits (RSR @ 0x020):
const RSR_BNA: u32 = 1 << 0; // buffer not available on RX
const RSR_FRMREC: u32 = 1 << 1; // frame received
const RSR_RXOVR: u32 = 1 << 2; // RX overrun

// TX status register bits (TXSR @ 0x014). All sticky (RW1C). The
// drop-causing bits (URUN/RLE/LCOL/HRESP) accumulate into
// `txsr_sticky` so silent TX loss is visible in the heartbeat.
const TXSR_USED: u32 = 1 << 0; // descriptor USED=1 (no work)
const TXSR_COL: u32 = 1 << 1; // collision
const TXSR_RLE: u32 = 1 << 2; // retry limit exceeded — frame DROPPED
const TXSR_HRESP: u32 = 1 << 4; // AHB transfer error — frame DROPPED
const TXSR_TXCOMPL: u32 = 1 << 5; // TX complete
const TXSR_URUN: u32 = 1 << 6; // TX FIFO under-run — frame ABORTED
const TXSR_LCOL: u32 = 1 << 7; // late collision — frame ABORTED

// Upper base address registers (64-bit DMA)
const GEM_RBQPH: usize = 0x04D4; // RX queue base addr high
const GEM_TBQPH: usize = 0x04C8; // TX queue base addr high

// Network config bits
const NWCFG_SPEED100: u32 = 1 << 0; // 100 Mb/s (10 Mb/s when clear and GBE clear)
const NWCFG_FD: u32 = 1 << 1; // full duplex
const NWCFG_RX1536: u32 = 1 << 8; // receive frames up to 1536 bytes
const NWCFG_GBE: u32 = 1 << 10; // gigabit
const NWCFG_RXBUF_OFFSET_SHIFT: u32 = 14; // bits [15:14]: receive buffer offset
const NWCFG_FCS_REMOVE: u32 = 1 << 17; // frames stored without their FCS
const NWCFG_MDC_DIV_SHIFT: u32 = 18; // bits [20:18]: MDC clock divisor
const NWCFG_DBW_SHIFT: u32 = 21; // bits [22:21]: data bus width
const NWCFG_NO_PAUSE_COPY: u32 = 1 << 23; // pause frames are not stored

/// Bytes the MAC leaves ahead of each received frame in its buffer: the
/// record's length prefix is written there.
const RX_OFFSET: usize = 2;

// Network control bits
const NWCTRL_RXEN: u32 = 1 << 2;
const NWCTRL_TXEN: u32 = 1 << 3;
const NWCTRL_MDIO_EN: u32 = 1 << 4;
const NWCTRL_CLRSTAT: u32 = 1 << 5;
const NWCTRL_STARTTX: u32 = 1 << 9;

/// TX polls with frames queued and nothing completing before the
/// transmitter is restarted. A full ring of maximum frames leaves the
/// wire in under a millisecond; a queue that has not moved in this many
/// steps is a halted DMA, not a slow one.
const TX_STALL_STEPS: u16 = 200;
/// Transmit status bits on which the DMA halts and the frame is lost.
const TXSR_HALT: u32 = TXSR_RLE | TXSR_HRESP | TXSR_URUN | TXSR_LCOL;

// DMA config bits
const DMACFG_RXBUF_SIZE_SHIFT: u32 = 16;
const DMACFG_ADDR64: u32 = 1 << 30; // 64-bit address bus

// NIC syscall opcodes
const NIC_RING_CREATE: u32 = abi::registry::platform_nic_ring::NIC_RING_CREATE;

// ============================================================================
// GEM RX descriptor (Cadence native, 64-bit addressing)
// ============================================================================
//
// Word 0: [31:2] buffer address low, [1] wrap, [0] ownership
//         ownership: 0 = owned by GEM (free), 1 = owned by SW (frame written)
// Word 1: [12:0] frame length (set by GEM), [31] global broadcast, etc.
// Word 2: [31:0] buffer address high
// Word 3: reserved
//
// Total: 16 bytes per descriptor, must be 16-byte aligned.

const RX_DESC_OWNERSHIP: u32 = 1 << 0; // set by GEM when frame stored
const RX_DESC_WRAP: u32 = 1 << 1; // last descriptor in ring
const RX_DESC_LEN_MASK: u32 = (1 << 13) - 1; // bits [12:0] of word 1

// ============================================================================
// GEM TX descriptor (Cadence native, 64-bit addressing)
// ============================================================================
//
// Word 0: [31:0] buffer address low
// Word 1: [13:0] length, [15] last buffer, [30] wrap, [31] used
//         used: 0 = owned by GEM (pending TX), 1 = owned by SW (GEM done)
// Word 2: [31:0] buffer address high
// Word 3: reserved

const TX_DESC_LEN_MASK: u32 = 0x3FFF; // bits [13:0]
const TX_DESC_LAST: u32 = 1 << 15; // last buffer of frame
const TX_DESC_WRAP: u32 = 1 << 30; // last descriptor in ring
const TX_DESC_USED: u32 = 1 << 31; // set by GEM when TX complete

mod ring;

// ============================================================================
// Constants
// ============================================================================

/// RX descriptors: the burst the MAC can absorb between two driver steps.
/// A step drains the whole ring, so at a 100 µs tick this is the number
/// of back-to-back minimum-size frames (each ~0.7 µs on the wire) that
/// arrive faster than the ring is emptied before the MAC counts a
/// buffer-not-available drop. The platform's DMA arena holds 256 buffers
/// (`MAX_BUFS`), shared with TX.
const RX_DESC_COUNT: u16 = 192;
const TX_DESC_COUNT: u16 = 64;
const BUF_SIZE: u16 = 2048;
const BUF_COUNT: u16 = 256; // 192 RX + 64 TX

/// Maximum Ethernet frame size (MTU 1500 + headers).
const MAX_FRAME: usize = 1514;

/// Steps between two reads of the PHY's status while the link is being
/// watched; one read is a few microseconds of MDC clocking collected a
/// step later.
const LINK_POLL_STEPS: u32 = 1000;

// IEEE 802.3 clause 22 PHY registers.
const PHY_BMCR: u8 = 0;
const PHY_BMSR: u8 = 1;
const PHY_ID1: u8 = 2;
const PHY_ANLPAR: u8 = 5;
const PHY_1000T_STATUS: u8 = 10;
const BMSR_LINK: u16 = 1 << 2;
const ANLPAR_100FD: u16 = 1 << 8;
const ANLPAR_100HD: u16 = 1 << 7;
const ANLPAR_10FD: u16 = 1 << 6;
const STATUS_1000T_LP_FD: u16 = 1 << 11;
const STATUS_1000T_LP_HD: u16 = 1 << 10;

/// Link speed as the RP1 clock generator's `SPEED_OVERRIDE` encodes it.
const SPEED_10: u8 = 0;
const SPEED_100: u8 = 1;
const SPEED_1000: u8 = 2;

// Default MAC address (locally administered)
const DEFAULT_MAC: [u8; 6] = [0x02, 0xCA, 0xDE, 0x00, 0x00, 0x01];

/// PCIe inbound window identity-maps ARM physical addresses.
/// DMA addresses equal ARM physical addresses.
const DMA_OFFSET: u64 = 0;

// ============================================================================
// State
// ============================================================================

#[repr(C)]
struct GemState {
    syscalls: *const SyscallTable,
    in_chan: i32,
    out_chan: i32,
    ctrl_chan: i32,
    gem_base: usize,
    ring_handle: i32,
    // Ring info (from NIC_RING_INFO)
    rx_desc_addr: u64,
    rx_desc_count: u16,
    tx_desc_addr: u64,
    tx_desc_count: u16,
    buf_pool_addr: u64,
    buf_size: u16,
    buf_count: u16,
    // Tracking
    rx_tail: u16,
    tx_head: u16,
    tx_tail: u16,
    mac: [u8; 6],
    phase: u8, // 0=init, 1=wait_link, 2=running
    /// MDIO address of the PHY found at bring-up.
    phy_addr: u8,
    /// Non-zero once a PHY answered on MDIO.
    phy_ok: u8,
    /// Non-zero while the PHY reports link.
    link_up: u8,
    /// PHY register whose read is in flight on the management bus; 0xFF
    /// when the bus is idle.
    mdio_reg: u8,
    /// Negotiated speed (`SPEED_*`) and duplex, as last programmed.
    speed: u8,
    full_duplex: u8,
    /// A `DRAINED` caller was answered `RETRY` and is owed a notice.
    drain_owed: u8,
    /// The partner's 1000BASE-T status word, kept between the two reads
    /// that resolve a speed.
    lp_1000: u16,
    /// Link transitions seen while running; `lnk=` on the heartbeat.
    link_changes: u16,
    /// When the last heartbeat went (`dev_millis`, low 32 bits).
    beat_ms: u32,
    rx_packets: u32,
    /// Frames received but dropped because `out_chan` (→ conn_guard)
    /// was full. Surfaced as `cdr=N` on the heartbeat.
    rx_chan_drops: u32,
    /// Frames the MAC stored with a length no record carries (0, or over
    /// `MAX_FRAME`); dropped, `lbad=` on the heartbeat.
    rx_len_bad: u32,
    tx_packets: u32,
    /// TX records whose length prefix no frame has (`note_tx_malformed`).
    tx_malformed: u32,
    link_poll_counter: u32,
    /// Cumulative RX resource errors (BNA). Cadence GEM RW1Cs the HW
    /// counter on read, so we accumulate into state so the heartbeat
    /// still shows the total over the run.
    rx_resource_total: u32,
    /// Cumulative RX overrun errors.
    rx_overrun_total: u32,
    /// Consecutive RX polls that drained nothing while the MAC reported
    /// a buffer-not-available condition; two in a row is a halted receiver.
    rx_stall_polls: u8,
    /// Receiver restarts (`restart_rx`), on the heartbeat as `rxrs=`.
    rx_restarts: u32,
    /// Consecutive TX polls with frames queued and no completion.
    tx_stall_steps: u16,
    /// Transmitter restarts (`restart_tx`), on the heartbeat as `txrs=`.
    tx_restarts: u32,
    /// Cumulative RX frames at hardware level (may exceed
    /// `rx_packets` if some frames couldn't be forwarded upstream).
    rx_frames_hw_total: u32,
    /// Transmit descriptors the GEM has reported complete (reclaimed at
    /// `poll_tx`). What the drain query reports as the wire index.
    tx_completed: u32,
    /// Cumulative TX frames at the hardware level (`GEM_FRAMES_TX`).
    /// `tx_packets - tx_frames_hw_total` is the silent-loss count —
    /// frames the driver queued but the MAC never emitted.
    tx_frames_hw_total: u32,
    /// OR-accumulated TXSR bits since boot. Surfaces transient
    /// URUN/RLE/LCOL events that the per-heartbeat snapshot might
    /// miss between polls.
    txsr_sticky: u32,
    /// Times the submit loop bailed because the TX descriptor ring
    /// was full (`used >= tx_desc_count`). Sustained growth means
    /// reclaim is stuck on a USED bit GEM never set.
    tx_ring_full_breaks: u32,
    /// Times a TX-frame body read returned fewer bytes than the
    /// 2-byte length header advertised. Should stay zero — atomic
    /// channel writes prevent torn frames in normal operation.
    tx_short_reads: u32,
}

// ============================================================================
// MMIO helpers
// ============================================================================

#[inline(always)]
unsafe fn gem_read(base: usize, offset: usize) -> u32 {
    read_volatile((base + offset) as *const u32)
}

#[inline(always)]
unsafe fn gem_write(base: usize, offset: usize, val: u32) {
    write_volatile((base + offset) as *mut u32, val);
}

// ============================================================================
// Logging helper
// ============================================================================

unsafe fn log_msg(sys: &SyscallTable, msg: &[u8]) {
    dev_log(sys, 3, msg.as_ptr(), msg.len()); // level 3 = info
}

/// Append a `" tag="` prefix followed by `fmt_u32_raw(val)` to the
/// message buffer and advance `pos`. Keeps heartbeat composition flat.
unsafe fn append_dec_field(p: *mut u8, pos: &mut usize, tag: &[u8], val: u32) {
    core::ptr::copy_nonoverlapping(tag.as_ptr(), p.add(*pos), tag.len());
    *pos += tag.len();
    *pos += fmt_u32_raw(p.add(*pos), val);
}

/// Append `tag=0xHHHHHHHH` (8 hex nibbles) to `p[*pos..]` and advance.
unsafe fn append_hex32_field(p: *mut u8, pos: &mut usize, tag: &[u8], val: u32) {
    core::ptr::copy_nonoverlapping(tag.as_ptr(), p.add(*pos), tag.len());
    *pos += tag.len();
    let mut n = 0u32;
    while n < 8 {
        let nib = ((val >> (28 - n * 4)) & 0xF) as u8;
        *p.add(*pos) = hex::digit(nib);
        *pos += 1;
        n += 1;
    }
}

/// Bytes a heartbeat line can need: its fixed text with every decimal
/// field at ten digits and every hex field at eight.
const HB_LINE: usize = 192;

/// Periodic heartbeat (~5 s). Emits two lines:
///
///   `[rp1_gem] rx=N tx=M rsr=0xHH bna=K ovr=J hwrx=H hwtx=T cdr=C lbad=B rxrs=R`
///   `[rp1_gem] th=H tt=T u=U rfb=F shr=S txsr=0xHH txstk=0xHH txrs=R txbad=B lnk=L`
///
/// `tx` vs `hwtx` is the silent-loss signal: every frame the driver
/// counted as queued (`tx_packets`) but the MAC never emitted
/// (`GEM_FRAMES_TX`). Line two adds TX descriptor-ring state plus
/// TXSR (current window + OR-sticky since boot) so MAC-level error
/// bits (URUN, RLE, …) surface even if they cleared between snapshots.
///
/// Read-clear status registers are cleared at the bottom of the
/// heartbeat; module-side sticky accumulators survive.
unsafe fn heartbeat(s: &mut GemState) {
    let base = s.gem_base;
    let rsr = gem_read(base, GEM_RXSTATUS);
    let txsr = gem_read(base, GEM_TXSTATUS);
    s.txsr_sticky |= txsr;

    // HW stat registers are RW1C on read (Cadence convention); each
    // read returns the delta since the last read. Sum into state so
    // the heartbeat shows a monotonic total over the run.
    s.rx_resource_total = s
        .rx_resource_total
        .wrapping_add(gem_read(base, GEM_RX_RESOURCE));
    s.rx_overrun_total = s
        .rx_overrun_total
        .wrapping_add(gem_read(base, GEM_RX_OVERRUN));
    s.rx_frames_hw_total = s
        .rx_frames_hw_total
        .wrapping_add(gem_read(base, GEM_FRAMES_RX));
    s.tx_frames_hw_total = s
        .tx_frames_hw_total
        .wrapping_add(gem_read(base, GEM_FRAMES_TX));

    // Each line's fixed text plus every field at its widest fits HB_LINE.
    {
        let mut msg = [0u8; HB_LINE];
        let p = msg.as_mut_ptr();
        let prefix = b"[rp1_gem] rx=";
        core::ptr::copy_nonoverlapping(prefix.as_ptr(), p, prefix.len());
        let mut pos = prefix.len();
        pos += fmt_u32_raw(p.add(pos), s.rx_packets);
        append_dec_field(p, &mut pos, b" tx=", s.tx_packets);
        append_hex32_field(p, &mut pos, b" rsr=0x", rsr);
        append_dec_field(p, &mut pos, b" bna=", s.rx_resource_total);
        append_dec_field(p, &mut pos, b" ovr=", s.rx_overrun_total);
        append_dec_field(p, &mut pos, b" hwrx=", s.rx_frames_hw_total);
        append_dec_field(p, &mut pos, b" hwtx=", s.tx_frames_hw_total);
        append_dec_field(p, &mut pos, b" cdr=", s.rx_chan_drops);
        append_dec_field(p, &mut pos, b" lbad=", s.rx_len_bad);
        append_dec_field(p, &mut pos, b" rxrs=", s.rx_restarts);
        dev_log(&*s.syscalls, 3, p, pos);
    }

    {
        let mut msg = [0u8; HB_LINE];
        let p = msg.as_mut_ptr();
        let prefix = b"[rp1_gem] th=";
        core::ptr::copy_nonoverlapping(prefix.as_ptr(), p, prefix.len());
        let mut pos = prefix.len();
        pos += fmt_u32_raw(p.add(pos), s.tx_head as u32);
        append_dec_field(p, &mut pos, b" tt=", s.tx_tail as u32);
        let used = ring::used(s.tx_head, s.tx_tail, s.tx_desc_count) as u32;
        append_dec_field(p, &mut pos, b" u=", used);
        append_dec_field(p, &mut pos, b" rfb=", s.tx_ring_full_breaks);
        append_dec_field(p, &mut pos, b" shr=", s.tx_short_reads);
        append_hex32_field(p, &mut pos, b" txsr=0x", txsr);
        append_hex32_field(p, &mut pos, b" txstk=0x", s.txsr_sticky);
        append_dec_field(p, &mut pos, b" txrs=", s.tx_restarts);
        append_dec_field(p, &mut pos, b" txbad=", s.tx_malformed);
        append_dec_field(p, &mut pos, b" lnk=", s.link_changes as u32);
        dev_log(&*s.syscalls, 3, p, pos);
    }

    // Write-1-clear the bits we interpret so the next heartbeat sees
    // a fresh window. Unrelated bits we don't touch stay as-is.
    gem_write(base, GEM_RXSTATUS, rsr & (RSR_BNA | RSR_FRMREC | RSR_RXOVR));
    gem_write(
        base,
        GEM_TXSTATUS,
        txsr & (TXSR_USED
            | TXSR_COL
            | TXSR_RLE
            | TXSR_HRESP
            | TXSR_TXCOMPL
            | TXSR_URUN
            | TXSR_LCOL),
    );
}

// ============================================================================
// MDIO (PHY management interface)
// ============================================================================

/// Issue a clause-22 read of PHY register `reg`; `mdio_poll` collects it.
unsafe fn mdio_start_read(base: usize, phy_addr: u8, reg: u8) {
    // PHYMGMT register format (Cadence GEM / macb):
    // [31:30] = SOF = 0b01 (clause 22 start of frame)
    // [29:28] = RW  = 0b10 (read) or 0b01 (write)
    // [27:23] = PHY address
    // [22:18] = register address
    // [17:16] = 0b10 (clause 22 turnaround)
    // [15:0]  = data (write) / read back
    let val: u32 = (0b0110 << 28)        // SOF=01, RW=10 (read)
        | ((phy_addr as u32 & 0x1F) << 23)
        | ((reg as u32 & 0x1F) << 18)
        | (0b10 << 16); // turnaround
    gem_write(base, GEM_PHYMGMT, val);
}

/// The value of a read `mdio_start_read` issued, once the management bus
/// is idle (NWSR bit 2); `None` while it is still clocking.
unsafe fn mdio_poll(base: usize) -> Option<u16> {
    if gem_read(base, GEM_NWSR) & (1 << 2) == 0 {
        return None;
    }
    Some((gem_read(base, GEM_PHYMGMT) & 0xFFFF) as u16)
}

/// MDIO read: read PHY register via GEM's PHYMGMT register, waiting for
/// the bus. Bring-up only; the running driver uses `mdio_start_read` and
/// `mdio_poll`. Returns register value (u16), or 0xFFFF on timeout.
unsafe fn mdio_read(base: usize, phy_addr: u8, reg: u8) -> u16 {
    mdio_start_read(base, phy_addr, reg);

    // Wait for MDIO idle (NWSR bit 2)
    let mut timeout = 10000u32;
    while timeout > 0 {
        let nwsr = gem_read(base, GEM_NWSR);
        if nwsr & (1 << 2) != 0 {
            break;
        }
        timeout -= 1;
    }
    if timeout == 0 {
        return 0xFFFF;
    }

    (gem_read(base, GEM_PHYMGMT) & 0xFFFF) as u16
}

/// MDIO write: write PHY register via GEM's PHYMGMT register.
unsafe fn mdio_write(base: usize, phy_addr: u8, reg: u8, data: u16) {
    let val: u32 = (0b0101 << 28)        // SOF=01, RW=01 (write)
        | ((phy_addr as u32 & 0x1F) << 23)
        | ((reg as u32 & 0x1F) << 18)
        | (0b10 << 16)                    // turnaround
        | (data as u32);
    gem_write(base, GEM_PHYMGMT, val);

    let mut timeout = 10000u32;
    while timeout > 0 {
        let nwsr = gem_read(base, GEM_NWSR);
        if nwsr & (1 << 2) != 0 {
            break;
        }
        timeout -= 1;
    }
}

// ============================================================================
// GEM init
// ============================================================================

unsafe fn init_gem(s: &mut GemState) -> bool {
    let sys = &*s.syscalls;

    // RP1 GEM base address — VPU firmware maps RP1 to 0x1c_0000_0000 via the
    // PCIe outbound window. GEM core is at offset 0x10_0000 within RP1.
    // Stored as u64 to compile on 32-bit targets (module only runs on aarch64).
    s.gem_base = 0x1c_0010_0000u64 as usize;

    // Read GEM Module ID to verify access
    let mid = gem_read(s.gem_base, GEM_MID);
    if mid == 0 || mid == 0xFFFF_FFFF {
        log_msg(sys, b"[rp1_gem] GEM not accessible (reads 0 or 0xFFFFFFFF)");
        return false;
    }

    // Create NIC DMA ring. PLATFORM_NIC_RING is a first-class contract
    // for ring management; the returned handle names the ring, and
    // NIC_RING_INFO / NIC_RING_DESTROY are ops on it. Access is gated
    // by the module's `platform_raw` permission.
    let mut ring_arg = [0u8; 8];
    let p = ring_arg.as_mut_ptr();
    write_volatile(p as *mut u16, RX_DESC_COUNT.to_le());
    write_volatile(p.add(2) as *mut u16, TX_DESC_COUNT.to_le());
    write_volatile(p.add(4) as *mut u16, BUF_SIZE.to_le());
    write_volatile(p.add(6) as *mut u16, BUF_COUNT.to_le());
    const PLATFORM_NIC_RING: u32 = abi::registry::platform_nic_ring::ID as u32;
    let ring_handle = (sys.provider_open)(PLATFORM_NIC_RING, NIC_RING_CREATE, ring_arg.as_ptr(), 8);
    if ring_handle < 0 {
        log_msg(sys, b"[rp1_gem] RING_CREATE failed");
        return false;
    }
    s.ring_handle = ring_handle;

    // Where the ring's three parts lie.
    use abi::platform::bcm2712::nic_ring::info;
    let (Some(rx), Some(tx), Some(bufs)) = (
        dev_nic_ring_info(sys, ring_handle, info::RX_DESC),
        dev_nic_ring_info(sys, ring_handle, info::TX_DESC),
        dev_nic_ring_info(sys, ring_handle, info::BUFFERS),
    ) else {
        log_msg(sys, b"[rp1_gem] RING_INFO failed");
        return false;
    };
    s.rx_desc_addr = rx.0;
    s.rx_desc_count = rx.2;
    s.tx_desc_addr = tx.0;
    s.tx_desc_count = tx.2;
    s.buf_pool_addr = bufs.0;
    s.buf_count = bufs.2;
    s.buf_size = bufs.3;

    // Reformat descriptors in Cadence GEM native layout
    init_rx_descriptors(s);
    init_tx_descriptors(s);

    // Program GEM registers
    let base = s.gem_base;

    // Disable RX/TX during configuration
    gem_write(base, GEM_NWCTRL, 0);

    // Clear stats
    gem_write(base, GEM_NWCTRL, NWCTRL_CLRSTAT);
    gem_write(base, GEM_NWCTRL, 0);

    // Clear any pending status
    gem_write(base, GEM_RXSTATUS, 0xF);
    gem_write(base, GEM_TXSTATUS, 0xFF);
    let _ = gem_read(base, GEM_ISR); // read-to-clear

    // Network config: GbE, full duplex, 128-bit data bus, MDC /224,
    // unicast hash enable. RX checksum offload disabled (software stack verifies).
    // Gigabit full duplex until the PHY says otherwise (`apply_speed`).
    s.speed = SPEED_1000;
    s.full_duplex = 1;
    gem_write(base, GEM_NWCFG, nwcfg_for(s.speed, s.full_duplex));

    // DMA config: RX buffer size, TX_PBUF, RXBMS=3, FBLDO=16, 64-bit bus.
    // TX checksum offload intentionally disabled — software computes it in
    // the IP module so the transmitted checksum matches the payload.
    let dmacfg = ((BUF_SIZE as u32 >> 6) << DMACFG_RXBUF_SIZE_SHIFT)
        | (1u32 << 10)       // TX_PBUF
        | (3u32 << 8)        // RXBMS=3
        | 0x10u32            // FBLDO=16
        | DMACFG_ADDR64;
    gem_write(base, GEM_DMACFG, dmacfg);

    // Set RX/TX queue base addresses (64-bit: write high first, then low)
    let rx_dma = s.rx_desc_addr + DMA_OFFSET;
    let tx_dma = s.tx_desc_addr + DMA_OFFSET;
    gem_write(base, GEM_RBQPH, (rx_dma >> 32) as u32);
    gem_write(base, GEM_RXQBASE, rx_dma as u32);

    gem_write(base, GEM_TBQPH, (tx_dma >> 32) as u32);
    gem_write(base, GEM_TXQBASE, tx_dma as u32);

    // The board's provisioned MAC, a fact the firmware handed the kernel
    // (the device tree). Fall back to DEFAULT_MAC — a locally-administered
    // address — when the board gave none.
    let mut probed = [0u8; 6];
    probed[0] = abi::kernel_abi::board_fact::ETHERNET_MAC;
    s.mac = if (sys.provider_call)(
        -1,
        abi::kernel_abi::BOARD_FACT,
        probed.as_mut_ptr(),
        6,
        core::ptr::null_mut(),
        0,
    ) == 6
    {
        probed
    } else {
        DEFAULT_MAC
    };
    let mac_lo = (s.mac[0] as u32)
        | ((s.mac[1] as u32) << 8)
        | ((s.mac[2] as u32) << 16)
        | ((s.mac[3] as u32) << 24);
    let mac_hi = (s.mac[4] as u32) | ((s.mac[5] as u32) << 8);
    gem_write(base, GEM_SA1B, mac_lo);
    gem_write(base, GEM_SA1T, mac_hi);

    // Clear hash filter
    gem_write(base, GEM_HASHBOT, 0);
    gem_write(base, GEM_HASHTOP, 0);

    // Select RGMII mode and enable TX clock via USRIO register
    // Bit 0 = GEM_RGMII (RGMII mode)
    // Bit 1 = GEM_CLKEN (clock enable — drives RGMII TX clock from core)
    gem_write(base, GEM_USRIO, 0x03);

    // Disable all interrupts (poll-mode driver)
    gem_write(base, GEM_IDR, 0xFFFF_FFFF);

    // Enable RX + TX + MDIO
    gem_write(base, GEM_NWCTRL, NWCTRL_RXEN | NWCTRL_TXEN | NWCTRL_MDIO_EN);

    // Configure RP1 eth_cfg wrapper for RGMII
    // ETH_CFG_BASE = GEM_BASE + 0x4000 (RP1 datasheet section 7.1)
    let cfg_base = base + 0x4000;

    // Enable the RGMII 125MHz clock in the RP1 clock controller.
    // CLK_ETH_CTRL at offset 0x64, bit 11 = ENABLE
    let clk_base = 0x1c_0001_8000u64 as usize;
    let clk_eth_ctrl = read_volatile((clk_base + 0x64) as *const u32);

    if clk_eth_ctrl & (1 << 11) == 0 {
        // Use atomic set alias (base + 0x2000) to set bit 11 without RMW
        let clk_eth_ctrl_set = clk_base + 0x2000 + 0x64;
        write_volatile(clk_eth_ctrl_set as *mut u32, 1 << 11);
    }

    // Also ensure CLK_ETH_TSU is enabled (offset 0x134, bit 11)
    let clk_tsu_ctrl = read_volatile((clk_base + 0x134) as *const u32);
    if clk_tsu_ctrl & (1 << 11) == 0 {
        let clk_tsu_ctrl_set = clk_base + 0x2000 + 0x134;
        write_volatile(clk_tsu_ctrl_set as *mut u32, 1 << 11);
    }

    // CLKGEN register (offset 0x14) — RP1 datasheet section 7.1 Table 139:
    //   bit 7: ENABLE, bit 3: SPEED_OVERRIDE_EN, bits 1:0: SPEED_OVERRIDE
    // PHY provides TX and RX delays (rgmii-id) — TXCLKDELEN=0.
    write_volatile((cfg_base + 0x14) as *mut u32, clkgen_for(s.speed));

    // CLK2FC register (offset 0x18) — SEL = rgmii_tx_clk
    write_volatile((cfg_base + 0x18) as *mut u32, 1);

    // Probe PHY via MDIO. BCM54213PE is typically at address 1 on Pi 5.
    let mut phy_addr = 0u8;
    s.phy_ok = 0;
    while phy_addr < 4 {
        let id1 = mdio_read(base, phy_addr, PHY_ID1);
        if id1 != 0xFFFF && id1 != 0x0000 {
            s.phy_ok = 1;
            break;
        }
        phy_addr += 1;
    }
    s.phy_addr = phy_addr;
    s.mdio_reg = 0xFF;

    if s.phy_ok != 0 {
        // Restart auto-negotiation: set BMCR bit 9 (AN enable) + bit 12 (AN restart)
        let bmcr = mdio_read(base, phy_addr, PHY_BMCR);
        let new_bmcr = bmcr | (1 << 12) | (1 << 9);
        mdio_write(base, phy_addr, PHY_BMCR, new_bmcr);
    } else {
        log_msg(sys, b"[rp1_gem] no PHY answers on MDIO; waiting for one");
    }

    // Clear OD (output disable) on RGMII pads if needed
    // Pad bits: [7]=OD, [6]=IE, [5:4]=DRIVE, [3]=PUE
    let pads_eth = 0x1c_000f_c000u64 as usize;
    let mut i = 1usize;
    while i < 15 {
        let val = read_volatile((pads_eth + i * 4) as *const u32);
        if val & 0x80 != 0 {
            let new_val = (val & !0x80) | 0x40;
            write_volatile((pads_eth + i * 4) as *mut u32, new_val);
        }
        i += 1;
    }

    s.phase = 1; // wait_link
    true
}

// ============================================================================
// Descriptor initialization (GEM native format)
// ============================================================================

/// Initialize RX descriptors in Cadence GEM 64-bit format.
/// Each descriptor: [addr_lo | flags, ctrl, addr_hi, reserved] = 16 bytes.
/// ownership bit 0 of word 0: 0 = owned by GEM (free buffer).
unsafe fn init_rx_descriptors(s: &GemState) {
    let mut i = 0u16;
    while i < s.rx_desc_count {
        let desc_base = s.rx_desc_addr as usize + (i as usize) * 16;
        // DMA address = ARM physical + DMA_OFFSET (for PCIe inbound translation)
        let buf_dma = s.buf_pool_addr + (i as u64) * (s.buf_size as u64) + DMA_OFFSET;

        // Word 0: buffer address low [31:2], wrap [1], ownership [0]=0 (GEM-owned)
        let mut word0 = (buf_dma as u32) & 0xFFFF_FFFC; // clear bits 0-1
        if i == s.rx_desc_count - 1 {
            word0 |= RX_DESC_WRAP; // bit 1 = wrap on last descriptor
        }
        write_volatile(desc_base as *mut u32, word0);

        // Word 1: cleared (GEM writes length/status here)
        write_volatile((desc_base + 4) as *mut u32, 0);

        // Word 2: buffer address high (DMA address)
        write_volatile((desc_base + 8) as *mut u32, (buf_dma >> 32) as u32);

        // Word 3: reserved
        write_volatile((desc_base + 12) as *mut u32, 0);

        i += 1;
    }
}

/// Initialize TX descriptors in Cadence GEM 64-bit format.
/// All TX descriptors start as "used" (owned by SW) until we submit frames.
unsafe fn init_tx_descriptors(s: &GemState) {
    let mut i = 0u16;
    while i < s.tx_desc_count {
        let desc_base = s.tx_desc_addr as usize + (i as usize) * 16;

        // Word 0: buffer address (will be set on submit)
        write_volatile(desc_base as *mut u32, 0);

        // Word 1: used=1 (SW-owned), wrap on last
        let mut word1 = TX_DESC_USED;
        if i == s.tx_desc_count - 1 {
            word1 |= TX_DESC_WRAP;
        }
        write_volatile((desc_base + 4) as *mut u32, word1);

        // Word 2: address high (set on submit)
        write_volatile((desc_base + 8) as *mut u32, 0);

        // Word 3: reserved
        write_volatile((desc_base + 12) as *mut u32, 0);

        i += 1;
    }
}

// ============================================================================
// RX/TX poll
// ============================================================================

unsafe fn poll_rx(s: &mut GemState) -> u32 {
    if s.out_chan < 0 || s.rx_desc_count == 0 {
        return 0;
    }
    let sys = &*s.syscalls;

    let mut processed = 0u32;
    while processed < s.rx_desc_count as u32 {
        let idx = ring::index(s.rx_tail, s.rx_desc_count);
        let desc_base = s.rx_desc_addr as usize + idx * 16;

        // Word 0: bit 0 = ownership. 1 = GEM has written a frame (SW-owned).
        let word0 = read_volatile(desc_base as *const u32);
        if word0 & RX_DESC_OWNERSHIP == 0 {
            break; // Still owned by GEM — no frame yet
        }

        // Word 1: bits [12:0] = frame length
        let word1 = read_volatile((desc_base + 4) as *const u32);
        let len = (word1 & RX_DESC_LEN_MASK) as usize;

        if len > 0 && len <= MAX_FRAME {
            // The MAC stored the frame `RX_OFFSET` bytes into the buffer:
            // the record `[len:u16 LE][frame]` is completed in place and
            // written whole. The channel is asked for room first, so a
            // frame it cannot take costs no copy; it is dropped and
            // counted, and its descriptor returned below so the ring
            // keeps draining.
            let record = (s.buf_pool_addr as usize + idx * s.buf_size as usize) as *mut u8;
            let room = (sys.channel_poll)(s.out_chan, POLL_OUT);
            if room > 0 && (room as u32 & POLL_OUT) != 0 {
                write_volatile(record, len as u8);
                write_volatile(record.add(1), (len >> 8) as u8);
                if (sys.channel_write)(s.out_chan, record, RX_OFFSET + len) > 0 {
                    s.rx_packets = s.rx_packets.wrapping_add(1);
                } else {
                    s.rx_chan_drops = s.rx_chan_drops.wrapping_add(1);
                }
            } else {
                s.rx_chan_drops = s.rx_chan_drops.wrapping_add(1);
            }
        } else {
            s.rx_len_bad = s.rx_len_bad.wrapping_add(1);
        }

        // Return the descriptor to the MAC: status and address words
        // first, the ownership word last, so a frame the MAC completes the
        // moment it owns the descriptor again is never written under a
        // status clear.
        let buf_dma = s.buf_pool_addr + (idx as u64) * (s.buf_size as u64) + DMA_OFFSET;
        let mut new_word0 = (buf_dma as u32) & 0xFFFF_FFFC;
        if idx == (s.rx_desc_count - 1) as usize {
            new_word0 |= RX_DESC_WRAP;
        }
        write_volatile((desc_base + 4) as *mut u32, 0); // clear status
        write_volatile((desc_base + 8) as *mut u32, (buf_dma >> 32) as u32); // addr high
                                                                             // ownership bit 0 = 0 → owned by GEM again
        write_volatile(desc_base as *mut u32, new_word0);
        s.rx_tail = ring::next(s.rx_tail, s.rx_desc_count);
        processed += 1;
    }

    // The receiver halts on a buffer-not-available condition: once the DMA
    // has read a descriptor it does not own it drops frames until receive
    // is re-enabled, and handing the descriptors back is not enough. A
    // stall is the MAC reporting the condition twice while this driver
    // found nothing to drain — every descriptor is the MAC's and it is
    // still not receiving. The recovery re-arms the ring from its base
    // and toggles receive enable, as the MAC's own driver does; the frames
    // in the ring at that point were already lost to the overflow.
    let rsr = gem_read(s.gem_base, GEM_RXSTATUS);
    if rsr & (RSR_BNA | RSR_RXOVR) != 0 {
        gem_write(s.gem_base, GEM_RXSTATUS, rsr & (RSR_BNA | RSR_RXOVR));
        if processed == 0 {
            s.rx_stall_polls = s.rx_stall_polls.saturating_add(1);
            if s.rx_stall_polls >= 2 {
                restart_rx(s);
                s.rx_stall_polls = 0;
            }
        } else {
            s.rx_stall_polls = 0;
        }
    } else if processed > 0 {
        s.rx_stall_polls = 0;
    }
    processed
}

/// Re-arm the receive ring from its base and re-enable the receiver.
unsafe fn restart_rx(s: &mut GemState) {
    let base = s.gem_base;
    let ctrl = gem_read(base, GEM_NWCTRL);
    gem_write(base, GEM_NWCTRL, ctrl & !NWCTRL_RXEN);
    init_rx_descriptors(s);
    s.rx_tail = 0;
    let rx_dma = s.rx_desc_addr + DMA_OFFSET;
    gem_write(base, GEM_RBQPH, (rx_dma >> 32) as u32);
    gem_write(base, GEM_RXQBASE, rx_dma as u32);
    gem_write(base, GEM_NWCTRL, ctrl | NWCTRL_RXEN);
    s.rx_restarts = s.rx_restarts.wrapping_add(1);
}

/// Re-arm the transmit ring from its base and re-enable the transmitter.
/// Every frame in the ring is dropped.
unsafe fn restart_tx(s: &mut GemState) {
    let base = s.gem_base;
    let ctrl = gem_read(base, GEM_NWCTRL);
    gem_write(base, GEM_NWCTRL, ctrl & !NWCTRL_TXEN);
    init_tx_descriptors(s);
    s.tx_head = 0;
    s.tx_tail = 0;
    let tx_dma = s.tx_desc_addr + DMA_OFFSET;
    gem_write(base, GEM_TBQPH, (tx_dma >> 32) as u32);
    gem_write(base, GEM_TXQBASE, tx_dma as u32);
    gem_write(
        base,
        GEM_TXSTATUS,
        TXSR_HALT | TXSR_USED | TXSR_COL | TXSR_TXCOMPL,
    );
    gem_write(base, GEM_NWCTRL, ctrl | NWCTRL_TXEN);
    s.tx_restarts = s.tx_restarts.wrapping_add(1);
}

unsafe fn poll_tx(s: &mut GemState) {
    if s.in_chan < 0 || s.tx_desc_count == 0 {
        return;
    }
    let sys = &*s.syscalls;

    // Reclaim completed TX descriptors. Single pass at the top of
    // the step covers descriptors retired since last poll.
    let mut reclaimed = 0u32;
    while s.tx_tail != s.tx_head {
        let idx = ring::index(s.tx_tail, s.tx_desc_count);
        let desc_base = s.tx_desc_addr as usize + idx * 16;
        let word1 = read_volatile((desc_base + 4) as *const u32);
        // TX: used bit (31) set by GEM when transmission complete
        if word1 & TX_DESC_USED == 0 {
            break; // Not yet completed by GEM
        }
        s.tx_tail = ring::next(s.tx_tail, s.tx_desc_count);
        s.tx_completed = s.tx_completed.wrapping_add(1);
        reclaimed += 1;
    }

    // The transmitter halts on a DMA or line error and the frame is lost;
    // it also stops whenever it reads a descriptor it has already used,
    // and only a start kick moves it again. A queue that neither drains
    // nor errs for `TX_STALL_STEPS` is a halted DMA. Recovery follows the
    // MAC's own driver: disable, re-arm the ring, enable; the frames in
    // the ring are lost and TCP retransmits them.
    {
        let base = s.gem_base;
        let txsr = gem_read(base, GEM_TXSTATUS);
        if txsr & TXSR_HALT != 0 {
            s.txsr_sticky |= txsr;
            gem_write(base, GEM_TXSTATUS, txsr & TXSR_HALT);
            restart_tx(s);
            s.tx_stall_steps = 0;
        } else if s.tx_tail != s.tx_head && reclaimed == 0 {
            s.tx_stall_steps = s.tx_stall_steps.saturating_add(1);
            if s.tx_stall_steps >= TX_STALL_STEPS {
                restart_tx(s);
                s.tx_stall_steps = 0;
            } else if txsr & TXSR_USED != 0 {
                // Stopped on a used descriptor with frames still queued
                // behind it: kick it on from where it stands.
                gem_write(base, GEM_TXSTATUS, TXSR_USED);
                let ctrl = gem_read(base, GEM_NWCTRL);
                gem_write(base, GEM_NWCTRL, ctrl | NWCTRL_STARTTX);
            }
        } else {
            s.tx_stall_steps = 0;
        }
    }

    // Submit new TX frames in a tight loop — one frame per descriptor
    // until the ring fills, the input channel runs dry, or the
    // per-step batch limit is reached. Per-step cap matches
    // `tx_desc_count`: a full ring's worth in one go keeps the MAC's
    // DMA engine pipelined, after which the tick yields so IP can
    // process ACKs and rx.
    let mut started = false;
    let batch_cap = s.tx_desc_count as u32;
    let mut emitted: u32 = 0;
    while emitted < batch_cap {
        // tx_head can outpace tx_tail by at most tx_desc_count - 1
        // before a wraparound would clobber a slot the GEM still
        // owns; re-check on every iteration.
        let used = ring::used(s.tx_head, s.tx_tail, s.tx_desc_count);
        if used >= s.tx_desc_count {
            s.tx_ring_full_breaks = s.tx_ring_full_breaks.wrapping_add(1);
            break;
        }

        let idx = ring::index(s.tx_head, s.tx_desc_count);
        let buf_idx = s.rx_desc_count as usize + idx;
        if buf_idx >= s.buf_count as usize {
            break;
        }
        let buf_arm = s.buf_pool_addr as usize + buf_idx * s.buf_size as usize;
        let buf_dma = buf_arm as u64 + DMA_OFFSET;
        let buf_ptr = buf_arm as *mut u8;

        // Length-prefixed framing matches the symmetric write path
        // in the IP module; the loop exits cleanly when the channel
        // has no header to deliver.
        let mut hdr = [0u8; 2];
        let hn = (sys.channel_read)(s.in_chan, hdr.as_mut_ptr(), 2);
        if hn < 2 {
            // Partial-header reads shouldn't happen (IP writes header
            // + body atomically); count any that do for diagnostics.
            if hn > 0 {
                s.tx_short_reads = s.tx_short_reads.wrapping_add(1);
            }
            break;
        }
        let frame_len = (hdr[0] as usize) | ((hdr[1] as usize) << 8);
        if frame_len == 0 || frame_len > MAX_FRAME {
            // `ip` writes each record whole, so a length no frame has is
            // a stream out of step, not a record still arriving: it is
            // counted and reported, and the stream does not find its
            // records again on its own.
            note_tx_malformed(s, sys);
            break;
        }
        let n = (sys.channel_read)(s.in_chan, buf_ptr, frame_len) as i32;
        if n <= 0 {
            break;
        }
        if (n as usize) < frame_len {
            // Body shorter than the header advertised — make the
            // anomaly visible in the heartbeat. The descriptor still
            // TXes whatever bytes did arrive.
            s.tx_short_reads = s.tx_short_reads.wrapping_add(1);
        }

        let desc_base = s.tx_desc_addr as usize + idx * 16;
        write_volatile(desc_base as *mut u32, buf_dma as u32);
        write_volatile((desc_base + 8) as *mut u32, (buf_dma >> 32) as u32);
        let mut word1 = (n as u32) & TX_DESC_LEN_MASK;
        word1 |= TX_DESC_LAST;
        if idx == (s.tx_desc_count - 1) as usize {
            word1 |= TX_DESC_WRAP;
        }
        write_volatile((desc_base + 4) as *mut u32, word1);

        s.tx_head = ring::next(s.tx_head, s.tx_desc_count);
        s.tx_packets = s.tx_packets.wrapping_add(1);
        emitted += 1;
        started = true;
    }

    // One STARTTX kick at the end of the batch covers every
    // descriptor just programmed — the MAC walks the ring once
    // started, so a single doorbell write per batch suffices.
    //
    // DSB SY before the kick so every descriptor write has
    // committed to coherent memory before the MAC fetches the ring.
    // Without this, the GEM has been observed on pi5 bringup
    // reading partially-written descriptors when the CPU bursts the
    // ring then immediately writes NWCTRL — the inner-shareable
    // scope that `core::sync::atomic::fence(Release)` covers
    // doesn't include the PCIe-attached GEM.
    if started {
        #[cfg(target_arch = "aarch64")]
        unsafe {
            core::arch::asm!("dsb sy", options(nostack, preserves_flags));
        }
        let base = s.gem_base;
        let ctrl = gem_read(base, GEM_NWCTRL);
        gem_write(base, GEM_NWCTRL, ctrl | NWCTRL_STARTTX);
    }
}

/// Count a malformed TX record, and say so: on the first, and at every
/// power of two after, so a stream gone out of step is visible without
/// flooding the log.
unsafe fn note_tx_malformed(s: &mut GemState, sys: &SyscallTable) {
    s.tx_malformed = s.tx_malformed.wrapping_add(1);
    if s.tx_malformed.is_power_of_two() {
        let mut line = [0u8; 48];
        let head = b"[rp1_gem] tx malformed n=";
        line[..head.len()].copy_from_slice(head);
        let n = head.len() + fmt_u32_raw(line.as_mut_ptr().add(head.len()), s.tx_malformed);
        dev_log(sys, 2, line.as_ptr(), n);
    }
}

// ============================================================================
// Link
// ============================================================================

/// The network configuration word for a negotiated speed and duplex:
/// frames to 1536 bytes stored `RX_OFFSET` bytes in without their FCS,
/// MDC at the clock ÷224, a 128-bit bus, pause frames not stored.
fn nwcfg_for(speed: u8, full_duplex: u8) -> u32 {
    let mut v = NWCFG_RX1536
        | NWCFG_FCS_REMOVE
        | ((RX_OFFSET as u32) << NWCFG_RXBUF_OFFSET_SHIFT)
        | (5 << NWCFG_MDC_DIV_SHIFT)
        | (2 << NWCFG_DBW_SHIFT)
        | NWCFG_NO_PAUSE_COPY;
    if full_duplex != 0 {
        v |= NWCFG_FD;
    }
    if speed == SPEED_1000 {
        v |= NWCFG_GBE;
    } else if speed == SPEED_100 {
        v |= NWCFG_SPEED100;
    }
    v
}

/// The RP1 ethernet clock generator word (`CLKGEN`, RP1 datasheet section
/// 7.1 Table 139) for a speed: ENABLE, SPEED_OVERRIDE_EN and the speed in
/// `SPEED_OVERRIDE`; the PHY provides the RGMII delays (TXCLKDELEN clear).
fn clkgen_for(speed: u8) -> u32 {
    (1 << 7) | (1 << 3) | (speed as u32 & 3)
}

/// Program the MAC and the clock generator for the speed and duplex the
/// link partner and this PHY agreed.
unsafe fn apply_speed(s: &mut GemState, speed: u8, full_duplex: u8) {
    s.speed = speed;
    s.full_duplex = full_duplex;
    gem_write(s.gem_base, GEM_NWCFG, nwcfg_for(speed, full_duplex));
    write_volatile((s.gem_base + 0x4000 + 0x14) as *mut u32, clkgen_for(speed));
}

/// The speed and duplex resolved from the partner's advertisement: its
/// 1000BASE-T status word and its base-page ability word.
fn resolve_speed(lp_1000: u16, anlpar: u16) -> (u8, u8) {
    if lp_1000 & STATUS_1000T_LP_FD != 0 {
        (SPEED_1000, 1)
    } else if lp_1000 & STATUS_1000T_LP_HD != 0 {
        (SPEED_1000, 0)
    } else if anlpar & ANLPAR_100FD != 0 {
        (SPEED_100, 1)
    } else if anlpar & ANLPAR_100HD != 0 {
        (SPEED_100, 0)
    } else if anlpar & ANLPAR_10FD != 0 {
        (SPEED_10, 1)
    } else {
        (SPEED_10, 0)
    }
}

unsafe fn log_link(s: &mut GemState) {
    let sys = &*s.syscalls;
    if s.link_up == 0 {
        log_msg(sys, b"[rp1_gem] link down");
        return;
    }
    let mut line = [0u8; 40];
    let head = b"[rp1_gem] link up ";
    line[..head.len()].copy_from_slice(head);
    let mut n = head.len();
    let speed: &[u8] = if s.speed == SPEED_1000 {
        b"1000M"
    } else if s.speed == SPEED_100 {
        b"100M"
    } else {
        b"10M"
    };
    line[n..n + speed.len()].copy_from_slice(speed);
    n += speed.len();
    let duplex: &[u8] = if s.full_duplex != 0 {
        b" full"
    } else {
        b" half"
    };
    line[n..n + duplex.len()].copy_from_slice(duplex);
    n += duplex.len();
    dev_log(sys, 3, line.as_ptr(), n);
}

/// One step of watching the PHY. Every `LINK_POLL_STEPS` steps BMSR is
/// read; a link that has come up has its partner's advertisement read next
/// (two more registers) and the speed applied before `link_up` is set, so
/// no frame moves at a speed the MAC is not clocked for. Each read is
/// issued in one step and collected in a later one.
unsafe fn watch_link(s: &mut GemState) {
    if s.phy_ok == 0 {
        return;
    }
    let base = s.gem_base;
    if s.mdio_reg == 0xFF {
        s.link_poll_counter = s.link_poll_counter.wrapping_add(1);
        if s.link_poll_counter >= LINK_POLL_STEPS || s.link_up == 0 && s.link_poll_counter >= 16 {
            s.link_poll_counter = 0;
            mdio_start_read(base, s.phy_addr, PHY_BMSR);
            s.mdio_reg = PHY_BMSR;
        }
        return;
    }
    let value = match mdio_poll(base) {
        Some(v) => v,
        None => return,
    };
    let reg = s.mdio_reg;
    s.mdio_reg = 0xFF;
    if reg == PHY_BMSR {
        // The link bit is latched low: a loss shows once even after the
        // link is back, and the next read says what holds now.
        let up = value & BMSR_LINK != 0;
        if up && s.link_up == 0 {
            mdio_start_read(base, s.phy_addr, PHY_1000T_STATUS);
            s.mdio_reg = PHY_1000T_STATUS;
        } else if !up && s.link_up != 0 {
            s.link_up = 0;
            s.link_changes = s.link_changes.wrapping_add(1);
            log_link(s);
        }
    } else if reg == PHY_1000T_STATUS {
        s.lp_1000 = value;
        mdio_start_read(base, s.phy_addr, PHY_ANLPAR);
        s.mdio_reg = PHY_ANLPAR;
    } else if reg == PHY_ANLPAR {
        let (speed, fd) = resolve_speed(s.lp_1000, value);
        apply_speed(s, speed, fd);
        s.link_up = 1;
        s.link_changes = s.link_changes.wrapping_add(1);
        log_link(s);
    }
}

// ============================================================================
// Module ABI
// ============================================================================

fluxor_rt::module_facts! { state: GemState }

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
    syscalls: *const SyscallTable,
) -> i32 {
    if syscalls.is_null() || state.is_null() {
        return abi::answer::INVALID;
    }
    if state_size < core::mem::size_of::<GemState>() {
        return abi::answer::NO_MEMORY;
    }
    let s = unsafe { &mut *(state as *mut GemState) };
    s.syscalls = syscalls;
    s.in_chan = in_chan;
    s.out_chan = out_chan;
    s.ctrl_chan = ctrl_chan;
    s.ring_handle = -1;
    s.gem_base = 0;
    s.rx_tail = 0;
    s.tx_head = 0;
    s.tx_tail = 0;
    s.phase = 0;
    s.beat_ms = 0;
    s.drain_owed = 0;
    s.rx_packets = 0;
    s.tx_packets = 0;
    s.tx_completed = 0;
    s.link_poll_counter = 0;
    s.phy_ok = 0;
    s.link_up = 0;
    s.mdio_reg = 0xFF;
    s.link_changes = 0;
    s.rx_len_bad = 0;
    s.tx_malformed = 0;
    s.rx_resource_total = 0;
    s.rx_overrun_total = 0;
    s.rx_frames_hw_total = 0;
    s.rx_stall_polls = 0;
    s.rx_restarts = 0;
    s.tx_stall_steps = 0;
    s.tx_restarts = 0;
    0
}

/// Milliseconds between heartbeats.
const HEARTBEAT_MS: u32 = 500;

/// A `DRAINED` caller told to ask again is told the wire is quiet: no frame
/// unread on the edge and every submitted descriptor used by the GEM.
unsafe fn notify_drained(s: &mut GemState) {
    if s.drain_owed == 0 {
        return;
    }
    let sys = &*s.syscalls;
    let unread = (sys.channel_poll)(s.in_chan, POLL_IN);
    if unread > 0 && (unread as u32 & POLL_IN) != 0 {
        return;
    }
    // Descriptors the GEM has used but this side has not reclaimed still
    // count as quiet: the call reclaims them before it answers.
    let mut t = s.tx_tail;
    while t != s.tx_head && s.tx_desc_count != 0 {
        let idx = ring::index(t, s.tx_desc_count);
        let desc_base = s.tx_desc_addr as usize + idx * 16;
        if read_volatile((desc_base + 4) as *const u32) & TX_DESC_USED == 0 {
            return;
        }
        t = ring::next(t, s.tx_desc_count);
    }
    s.drain_owed = 0;
    dev_notify_waiters(sys);
}

/// Serves the edge contract `net_tx_drain` on the frames input (the edge
/// `ip` writes): `DRAINED` answers `0` with the completed transmit count in
/// `arg` once no frame is unread on the edge and every submitted descriptor
/// has been used by the GEM, and `RETRY` until then. A fence upstream
/// learns from it when the wire is quiet.
///
/// # Safety
/// Kernel provider-dispatch entry point: `state` is the instance block this
/// module's `module_new` initialised; `arg[..arg_len]` is valid for the
/// call.
#[unsafe(no_mangle)]
#[link_section = ".text.module_provider_dispatch"]
pub unsafe extern "C" fn module_provider_dispatch(
    state: *mut u8,
    _handle: i32,
    op: u32,
    arg: *mut u8,
    arg_len: usize,
    _data: *mut u8,
    _data_len: usize,
) -> i32 {
    if state.is_null() {
        return answer::INVALID;
    }
    if op != abi::registry::net_tx_drain::DRAINED {
        return answer::UNKNOWN_OP;
    }
    if arg.is_null() || arg_len < abi::contracts::net::identity::tx_drain::ARG_LEN {
        return answer::INVALID;
    }
    let s = &mut *(state as *mut GemState);
    let sys = &*s.syscalls;
    // Reclaim what the GEM has finished since the last step.
    while s.tx_tail != s.tx_head && s.tx_desc_count != 0 {
        let idx = ring::index(s.tx_tail, s.tx_desc_count);
        let desc_base = s.tx_desc_addr as usize + idx * 16;
        let word1 = read_volatile((desc_base + 4) as *const u32);
        if word1 & TX_DESC_USED == 0 {
            break;
        }
        s.tx_tail = ring::next(s.tx_tail, s.tx_desc_count);
        s.tx_completed = s.tx_completed.wrapping_add(1);
    }
    core::slice::from_raw_parts_mut(arg, 4).copy_from_slice(&s.tx_completed.to_le_bytes());
    let unread = (sys.channel_poll)(s.in_chan, POLL_IN);
    if (unread > 0 && (unread as u32 & POLL_IN) != 0) || s.tx_tail != s.tx_head {
        // The step that finds the wire quiet tells the caller to ask again.
        s.drain_owed = 1;
        return answer::RETRY;
    }
    0
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the instance block this module's
/// `module_new` initialised, live and exclusively this module's for the call.
#[unsafe(no_mangle)]
#[link_section = ".text.module_step"]
pub unsafe extern "C" fn module_step(state: *mut c_void) -> StepReturn {
    let s = &mut *(state as *mut GemState);

    match s.phase {
        0 => {
            // Phase 0: Initialize GEM
            if !init_gem(s) {
                return StepReturn::Continue; // retry next step
            }
            // phase is now 1 (set by init_gem)
            StepReturn::Continue
        }
        1 => {
            // Phase 1: wait for the PHY to report link
            watch_link(s);
            if s.link_up != 0 {
                // Send MAC announcement to downstream (ip module).
                // Frame format: dst=our_MAC, src=zeros, ethertype=0x0000.
                // The ip module's process_frame recognizes ethertype=0 as a
                // MAC announcement and extracts the destination MAC.
                if s.out_chan >= 0 {
                    let sys = &*s.syscalls;
                    // Length-prefixed frame: [14][0][dst MAC][src=0][ethertype=0]
                    let mut announce = [0u8; 16];
                    let ap = announce.as_mut_ptr();
                    write_volatile(ap, 14u8);
                    write_volatile(ap.add(1), 0u8);
                    let mut m = 0usize;
                    while m < 6 {
                        write_volatile(ap.add(2 + m), read_volatile(s.mac.as_ptr().add(m)));
                        m += 1;
                    }
                    // Remaining bytes (src MAC + ethertype) stay zero.
                    (sys.channel_write)(s.out_chan, ap, 16);
                }
                s.phase = 2;
                return StepReturn::Ready; // StepOutcome::Ready
            }
            StepReturn::Continue
        }
        _ => {
            // Phase 2: Running — poll RX and TX, and watch the link
            let _ = poll_rx(s);
            poll_tx(s);
            watch_link(s);
            notify_drained(s);

            // Heartbeat every `HEARTBEAT_MS` on the clock. Stat-counter
            // reads are cheap (one MMIO word each) and touch no scheduler
            // state.
            let now = dev_millis(&*s.syscalls) as u32;
            if now.wrapping_sub(s.beat_ms) >= HEARTBEAT_MS {
                s.beat_ms = now;
                heartbeat(s);
            }
            StepReturn::Continue
        }
    }
}

/// Admit frames that arrived while the graph was running so another bounded
/// pipeline pass can process them without waiting for the next outer tick.
///
/// # Safety
/// Kernel module-ABI entry point: `state` is the instance block this module's
/// `module_new` initialised, live and exclusively this module's for the call.
#[unsafe(no_mangle)]
#[link_section = ".text.module_pipeline_refill"]
pub unsafe extern "C" fn module_pipeline_refill(state: *mut c_void) -> i32 {
    let s = &mut *(state as *mut GemState);
    if s.phase == 2 {
        poll_rx(s) as i32
    } else {
        0
    }
}

/// Flush frames produced by the graph pass without polling RX a second time.
/// The scheduler calls this optional hook once after cooperative execution.
///
/// # Safety
/// Kernel module-ABI entry point: `state` is the instance block this module's
/// `module_new` initialised, live and exclusively this module's for the call.
#[unsafe(no_mangle)]
#[link_section = ".text.module_post_tick_flush"]
pub unsafe extern "C" fn module_post_tick_flush(state: *mut c_void) -> i32 {
    let s = &mut *(state as *mut GemState);
    if s.phase == 2 {
        poll_tx(s);
    }
    0
}

// Wasm entry-point wrappers — no-op on non-wasm targets. See
// `crates/fluxor-rt/src/wasm_entry.rs` for the wasm32 module_init_wasm /
// module_step_wasm definitions.
fluxor_rt::wasm_entry!();
