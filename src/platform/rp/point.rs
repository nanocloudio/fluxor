//! The RP operating points: clk_sys moved between the target's points
//! (`[[power.points]]`), clk_peri, clk_ref and the microsecond timer left
//! where they are.
//!
//! A switch runs with interrupts masked on the calling core and every other
//! core parked by the kernel. It is refused while a PIO state machine that
//! runs has words waiting in its transmit FIFO: a transfer whose bit timing
//! is divided from clk_sys is in flight. A PIO program whose timing must
//! not move at all is its owner's clock need, held through the kernel.

use crate::platform::chip;
use crate::platform::rp::clocks::bringup;
use crate::platform::rp::pio_regs::{addr, ctrl, STATE_MACHINES};
use crate::platform::rp::regs::read32;
use fluxor_contracts::power::point::Point;

/// `FSTAT.TXEMPTY`, one bit per state machine.
const FSTAT_TXEMPTY_LSB: u32 = 24;

/// The clock the chip last switched to, Hz; 0 while it runs at the boot
/// clock. A warm boot brings the tree up at the boot clock and switches
/// back to it ([`restore`]).
static RUNNING_HZ: crate::arch::atomic::AtomicU32 = crate::arch::atomic::AtomicU32::new(0);

/// Whether a running PIO state machine has a transfer in flight: words
/// left in its transmit FIFO.
fn pio_in_flight() -> bool {
    (0..usize::from(chip::PIO_COUNT)).any(|i| {
        let base = addr::instance(chip::PIO0_BASE as usize, i);
        // SAFETY: the CTRL and FSTAT registers of a PIO block this silicon
        // has; reads only.
        let (enabled, fstat) = unsafe { (read32(base + addr::CTRL), read32(base + addr::FSTAT)) };
        (0..STATE_MACHINES).any(|sm| {
            let on = enabled >> (ctrl::SM_ENABLE_LSB + sm as u32) & 1 != 0;
            let empty = fstat >> (FSTAT_TXEMPTY_LSB + sm as u32) & 1 != 0;
            on && !empty
        })
    })
}

/// `Power::set_point`: run clk_sys at `point`'s clock. Refused while a PIO
/// transfer is in flight.
pub fn set_point(index: usize, point: &Point) -> bool {
    let state = crate::kernel::sys::hal::disable_interrupts();
    let ok = !pio_in_flight() && {
        // SAFETY: interrupts masked here, the other core parked by the
        // kernel, no PIO transfer in flight.
        let switched = unsafe { bringup::switch_sys(chip::XOSC_HZ, point.clock_hz) };
        switched.is_ok()
    };
    if ok {
        let hz = if index == 0 { 0 } else { point.clock_hz };
        RUNNING_HZ.store(hz, crate::arch::atomic::Ordering::Relaxed);
    }
    crate::kernel::sys::hal::restore_interrupts(state);
    ok
}

/// After a warm boot brought the tree up at the boot clock: back to the
/// point the chip ran at before the stay, so the kernel's point and the
/// clock agree. The kernel's other cores are not running yet.
pub fn restore() {
    let hz = RUNNING_HZ.load(crate::arch::atomic::Ordering::Relaxed);
    if hz == 0 {
        return;
    }
    // SAFETY: the warm boot's single core, interrupts not yet enabled, no
    // peripheral programmed yet.
    if unsafe { bringup::switch_sys(chip::XOSC_HZ, hz) }.is_err() {
        // clk_sys runs on clk_ref or the boot clock: keep the record honest.
        RUNNING_HZ.store(0, crate::arch::atomic::Ordering::Relaxed);
    }
}
