//! PL011 UART driver for BCM2712 (Pi 5).
//!
//! Two write paths, both writing to the same MMIO:
//!   * **Normal**: the kernel log facade's records land in the kernel log
//!     ring; the platform debug drain ([`Bcm2712UartSink`]) drains them
//!     to the wire from core 0 once per scheduler tick.
//!   * **Raw** (`uart_raw_*`): synchronous direct MMIO writes used only
//!     by the boot fail-stop and the exception / panic handler, which
//!     cannot rely on the scheduler still being alive. Callers gate on
//!     [`UART_READY`] so a panic before `uart_init` doesn't poke an
//!     unmapped peripheral. On the Pi 5 the raw path writes every byte to
//!     the debug UART as well, and writes off a port that stops draining.
//!
//! Register layout (PL011):
//!   * `+0x00 DR`    — data register (TX/RX FIFO)
//!   * `+0x18 FR`    — flags (TXFF bit 5 = TX FIFO full)
//!   * `+0x24 IBRD`  — integer baud rate divisor
//!   * `+0x28 FBRD`  — fractional baud rate divisor
//!   * `+0x2c LCRH`  — line control
//!   * `+0x30 CR`    — control (UARTEN | TXE | RXE)
//!   * `+0x38 IMSC`  — interrupt mask
//!   * `+0x44 ICR`   — interrupt clear

use crate::arch::atomic::{AtomicU32, Ordering};

// The console PL011: the board's `[console] uart_base`. On the Pi 5, RP1's
// UART0 on GPIO14/15, which the VPU firmware maps at 0x1c_0000_0000 + its RP1
// offset (PCIe outbound window); it requires enable_uart=1, enable_rp1_uart=1
// and pciex4_reset=0 in config.txt.
pub const UART_BASE: usize = crate::platform::chip::board::UART_BASE;

pub const UART_DR: *mut u32 = UART_BASE as *mut u32;
pub const UART_FR: *const u32 = (UART_BASE + 0x18) as *const u32;
pub const UART_FR_TXFF: u32 = 1 << 5;

/// Set to 1 after `uart_init` completes — exception_dump / panic_handler
/// won't touch the wire before this. Gating keeps an early-boot fault
/// from re-faulting on an unmapped PCIe address.
pub static UART_READY: AtomicU32 = AtomicU32::new(0);

/// Initialise PL011 UART for Pi 5 (RP1 UART0 at 0x1c_0003_0000).
///
/// Depends on `rp1_clocks_init()` having run first to ungate the PL011
/// reference clock. Values are the ones a running Linux kernel programs
/// (captured via devmem) for 115200 baud at RP1's 50 MHz UART ref clock.
///
///   +0x24 IBRD = 0x1B  (27)     -> 50 MHz ref / (16 * (27 + 8/64)) = 115200 baud
///   +0x28 FBRD = 0x08  (8)
///   +0x2c LCRH = 0x70           -> 8N1, FIFO enabled
///   +0x30 CR   = 0x301          -> UARTEN | TXE | RXE (no hardware flow control)
pub unsafe fn uart_init() {
    // VPU firmware (with enable_rp1_uart=1) fully configures PL011 at
    // 115200 8N1 before kernel handoff. We just reprogram to be sure.
    let fr = (UART_BASE + 0x18) as *const u32;
    let ibrd = (UART_BASE + 0x24) as *mut u32;
    let fbrd = (UART_BASE + 0x28) as *mut u32;
    let lcrh = (UART_BASE + 0x2c) as *mut u32;
    let cr = (UART_BASE + 0x30) as *mut u32;
    let imsc = (UART_BASE + 0x38) as *mut u32;
    let icr = (UART_BASE + 0x44) as *mut u32;

    core::ptr::write_volatile(cr, 0);
    let mut retries = 0u32;
    while retries < 10_000 {
        if core::ptr::read_volatile(fr) & (1 << 3) == 0 {
            break;
        }
        retries += 1;
    }
    core::ptr::write_volatile(imsc, 0);
    core::ptr::write_volatile(icr, 0x7FF);
    core::ptr::write_volatile(ibrd, 27);
    core::ptr::write_volatile(fbrd, 8);
    core::ptr::write_volatile(lcrh, 0x70);
    core::ptr::write_volatile(cr, 0x301);
}

// Direct synchronous MMIO path — used only by the exception / panic
// handler, which cannot rely on the scheduler (or therefore the debug
// drain) still being alive. Normal-runtime writes go through the non-
// blocking FIFO-fill path (`uart_nonblocking_write`).
pub fn uart_raw_putc(c: u8) {
    // SAFETY: UART_FR and UART_DR are fixed MMIO registers mapped by
    // boot_mmu::init_page_tables; this is the panic-path synchronous
    // writer with no concurrent access (other cores are halted).
    unsafe {
        {
            raw_put(RAW_PORT_RP1, UART_FR, UART_DR, c);
            raw_put(
                RAW_PORT_DEBUG,
                (DEBUG_UART_BASE + 0x18) as *const u32,
                DEBUG_UART_BASE as *mut u32,
                c,
            );
        }
    }
}

/// The Pi 5's dedicated debug UART: the 3-pin JST header, `uart10` in the
/// board's device tree, and the console a bench cable is usually on. The
/// raw path writes every byte to it as well as to RP1 UART0 on GPIO14/15,
/// so a board that halts before its network is up says why on whichever
/// port is wired. Nothing here configures it: it is used as the firmware
/// left it, and a port left unclocked is written off by [`raw_put`].
const DEBUG_UART_BASE: usize = crate::platform::chip::DEBUG_UART_BASE;
/// Spin bound for one byte's FIFO-full wait on the raw path. Device-memory
/// reads are on the order of 100 ns, so this is about 20 ms: hundreds of
/// character times at 115200 baud, long enough for any live FIFO to drain
/// and the whole cost of finding a dead port.
const RAW_SPIN_MAX: u32 = 200_000;

const RAW_PORT_RP1: usize = 0;
const RAW_PORT_DEBUG: usize = 1;
/// A port that held its FIFO full for a whole spin bound is written off for
/// the rest of the run: its clock is gated or nothing drains it, and
/// waiting the bound again for every byte would turn the fail-stop's log
/// dump into minutes. The raw path alone sets this; the normal path never
/// spins.
static RAW_STALLED: [crate::arch::atomic::AtomicBool; 2] = [
    crate::arch::atomic::AtomicBool::new(false),
    crate::arch::atomic::AtomicBool::new(false),
];

/// Write `c` to the PL011 at `dr` once its FIFO has room, or write the port
/// off if it never makes room.
///
/// # Safety
/// `fr` and `dr` are the FR and DR registers of a PL011 in the SoC or RP1
/// peripheral aperture, mapped as device memory by boot_mmu.
unsafe fn raw_put(port: usize, fr: *const u32, dr: *mut u32, c: u8) {
    use crate::arch::atomic::Ordering::Relaxed;
    if RAW_STALLED[port].load(Relaxed) {
        return;
    }
    let mut spins = 0u32;
    while core::ptr::read_volatile(fr) & UART_FR_TXFF != 0 {
        spins += 1;
        if spins >= RAW_SPIN_MAX {
            RAW_STALLED[port].store(true, Relaxed);
            return;
        }
    }
    core::ptr::write_volatile(dr, c as u32);
}

pub fn uart_raw_puts(s: &[u8]) {
    let mut i = 0;
    while i < s.len() {
        uart_raw_putc(s[i]);
        i += 1;
    }
}

/// Non-blocking UART FIFO fill. Writes as many bytes as the TX FIFO
/// will accept right now, then returns the count. Used as the
/// `DebugTx` backend for the platform debug drain — the drain owns
/// retry/backpressure state so we never spin here.
pub fn uart_nonblocking_write(bytes: &[u8]) -> usize {
    if UART_READY.load(Ordering::Relaxed) == 0 {
        return 0;
    }
    let mut i = 0;
    while i < bytes.len() {
        // SAFETY: UART_FR is a fixed MMIO register; read is side-effect free.
        unsafe {
            if core::ptr::read_volatile(UART_FR) & UART_FR_TXFF != 0 {
                break;
            }
        }
        // SAFETY: UART_DR is a fixed MMIO register mapped by boot_mmu.
        unsafe { core::ptr::write_volatile(UART_DR, bytes[i] as u32) };
        i += 1;
    }
    i
}

/// Raw u32 decimal printer for panic / exception paths (mirrors
/// `uart_put_u32` but goes straight to the wire).
pub fn uart_raw_put_u32(mut n: u32) {
    let mut buf = [0u8; 10];
    let mut i = 0usize;
    if n == 0 {
        uart_raw_putc(b'0');
        return;
    }
    while n > 0 {
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        i += 1;
    }
    while i > 0 {
        i -= 1;
        uart_raw_putc(buf[i]);
    }
}

// --- Platform debug drain (local UART) ---
//
// Normal-runtime path for kernel log output. Drains `log_ring` into
// the UART via `DebugTx`, called from the core-0 domain loop once per
// pass. SPSC against the kernel log
// path — single consumer. Panic / exception handlers do not use this
// path; they hit the wire directly via `uart_raw_puts`.
pub struct Bcm2712UartSink;

impl crate::platform::debug::DebugTx for Bcm2712UartSink {
    fn write(&mut self, bytes: &[u8]) -> usize {
        uart_nonblocking_write(bytes)
    }
}

pub static mut DEBUG_DRAIN: crate::platform::debug::DebugDrain<1024> =
    crate::platform::debug::DebugDrain::new();
pub static mut DEBUG_SINK: Bcm2712UartSink = Bcm2712UartSink;

/// Drain queued log bytes to the UART. MUST only be called from core 0.
#[inline]
pub fn debug_drain_poll_core0() {
    crate::arch::aarch64::exception::report_core_faults();
    // SAFETY: SPSC consumer on log_ring; only called from core 0 in
    // the domain loop or during boot before secondary cores wake.
    unsafe {
        let drain_p = &raw mut DEBUG_DRAIN;
        let sink_p = &raw mut DEBUG_SINK;
        (*drain_p).poll(&mut *sink_p);
    }
}
