//! The flash's read mode for execute-in-place on RP2350.
//!
//! The boot ROM leaves the QMI in the first mode that read the image: a
//! divisor of 3 and, in front of every read that does not follow the last,
//! the 8-bit read command sent on one line. A cache miss then costs 36 SCK
//! cycles for 8 bytes, 108 of clk_sys. Both cores, and every DMA channel
//! that reads flash, share that one interface, so what a miss costs decides
//! how much code that does not fit the 16 KiB cache slows a pass.
//!
//! [`enter`] puts the flash in continuous read: the mode bits after one
//! read's address say that the next read begins at its address, with no
//! command, and the SCK runs at the rate the target's flash facts state
//! (`flash_read_hz`). A miss costs 28 SCK cycles.
//!
//! A flash in continuous read takes the next clocks as an address, so
//! nothing but a read may follow. The boot ROM's `flash_exit_xip`, which
//! every erase and program runs first, ends the mode; its XIP setup function
//! restores the ROM's, and [`enter`] is run again after it. The boot ROM
//! ends the mode at every boot.

#[cfg(feature = "rp")]
use crate::platform::chip;

/// QMI registers of chip select 0, from the block's base.
pub mod reg {
    /// `DIRECT_CSR`: `EN` in bit 0, `BUSY` in bit 1.
    pub const DIRECT_CSR: usize = 0x00;
    /// `M0_TIMING`.
    pub const M0_TIMING: usize = 0x0c;
    /// `M0_RFMT`.
    pub const M0_RFMT: usize = 0x10;
    /// `M0_RCMD`.
    pub const M0_RCMD: usize = 0x14;
}

/// The fast-read quad I/O command.
#[cfg(feature = "rp")]
const READ_QUAD_IO: u32 = 0xEB;
/// The mode bits after the address: the next read carries no command.
#[cfg(feature = "rp")]
const CONTINUOUS: u32 = 0xA0;

/// Every phase after the command on four lines: address, suffix, dummy and
/// data (bits 3:2, 5:4, 7:6 and 9:8), an 8-bit suffix (bits 15:14) and four
/// dummy cycles, 16 bits (bits 18:16).
#[cfg(feature = "rp")]
const FORMAT: u32 = (2 << 2) | (2 << 4) | (2 << 6) | (2 << 8) | (2 << 14) | (4 << 16);
/// The 8-bit command, on one line, in front of the address.
#[cfg(feature = "rp")]
const WITH_COMMAND: u32 = 1 << 12;

/// The SCK divisor that keeps a flash read at or below `read_hz` on a
/// clk_sys of `sys_hz`: at least 1.
pub const fn divisor(sys_hz: u32, read_hz: u32) -> u32 {
    let d = sys_hz.div_ceil(read_hz);
    if d > 0xFF {
        0xFF
    } else if d == 0 {
        1
    } else {
        d
    }
}

/// `M0_TIMING` for a divisor: chip select held 64 cycles for a read that
/// follows on, a break at each 1,024-byte page, one more cycle between two
/// selects, and each sample taken two half cycles of clk_sys late, for the
/// flash's clock-to-output and the pads.
pub const fn timing(divisor: u32) -> u32 {
    (1 << 30) | (2 << 28) | (1 << 12) | (2 << 8) | divisor
}

/// Put the flash in continuous read, from the mode the boot ROM's XIP setup
/// function leaves.
///
/// # Safety
/// XIP is in the boot ROM's mode, interrupts are masked, and nothing else
/// reads flash until this returns: no other core outside RAM, no DMA channel.
#[cfg(feature = "rp")]
#[inline(never)]
#[link_section = ".data.ram_func.xip_enter"]
pub unsafe fn enter(sys_hz: u32) {
    // Everything the switch needs is in registers before it begins, and it
    // calls nothing: between the first write and the last, code in flash is
    // out of reach.
    let base = chip::QMI_BASE as usize;
    let csr = (base + reg::DIRECT_CSR) as *mut u32;
    let format = (base + reg::M0_RFMT) as *mut u32;
    let command = (base + reg::M0_RCMD) as *mut u32;
    let timing_reg = (base + reg::M0_TIMING) as *mut u32;
    let flash = chip::FLASH_UNCACHED_BASE as *const u32;
    let timing = timing(divisor(sys_hz, chip::FLASH_READ_HZ));
    // SAFETY: QMI registers of this silicon, and a read of flash past the
    // cache; the caller's contract keeps everything else off flash.
    unsafe {
        let direct = core::ptr::read_volatile(csr);
        // Direct mode is on once the chip select an XIP read held is
        // released.
        core::ptr::write_volatile(csr, direct | 1);
        while core::ptr::read_volatile(csr) & 2 != 0 {}
        core::ptr::write_volatile(csr, direct);
        core::ptr::write_volatile(timing_reg, timing);
        core::ptr::write_volatile(command, READ_QUAD_IO | (CONTINUOUS << 8));
        core::ptr::write_volatile(format, FORMAT | WITH_COMMAND);
        core::arch::asm!("dsb", options(nostack, preserves_flags));
        // One read with the command puts the flash in the mode.
        core::ptr::read_volatile(flash);
        core::arch::asm!("dsb", options(nostack, preserves_flags));
        core::ptr::write_volatile(format, FORMAT);
        core::arch::asm!("dsb", "isb", options(nostack, preserves_flags));
    }
}
