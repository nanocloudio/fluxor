//! The BCM2712's DMA engines: DMA40 and the RP1's DMA.

// ============================================================================
// DMA40 register bridge (BCM2712)
// ============================================================================

/// BCM2712 DMA40 controller base address (40-bit DMA).
/// 16 channels (0-15), each with a 256-byte register block.
pub const DMA40_BASE: usize = crate::platform::chip::DMA40_BASE;

/// RP1 DMA base address (Synopsys AXI DMA, 8 channels).
/// Accessible via the RP1 PCIe BAR.
pub const RP1_DMA_BASE: usize = 0x1f00_8000;

/// DMA40 channel register offsets (per-channel, 256 bytes apart).
pub mod dma40 {
    /// Control/Status register offset.
    pub const CS: usize = 0x00;
    /// Control Block Address register offset.
    pub const CB_ADDR: usize = 0x04;
    /// Transfer Information register offset.
    pub const TI: usize = 0x08;
    /// Source Address register offset.
    pub const SRC: usize = 0x0C;
    /// Destination Address register offset.
    pub const DST: usize = 0x10;
    /// Transfer Length register offset.
    pub const LEN: usize = 0x14;
    /// Stride register offset.
    pub const STRIDE: usize = 0x18;
    /// Next Control Block Address register offset.
    pub const NEXT_CB: usize = 0x1C;
    /// Debug register offset.
    pub const DEBUG: usize = 0x20;

    /// Channel register block size.
    pub const CHANNEL_SIZE: usize = 0x100;

    /// DMA40 CS bit definitions.
    pub const CS_ACTIVE: u32 = 1 << 0;
    pub const CS_END: u32 = 1 << 1;
    pub const CS_ERROR: u32 = 1 << 8;
    pub const CS_RESET: u32 = 1 << 31;

    /// DMA40 TI: SRC_INC | DEST_INC (basic mem-to-mem).
    pub const TI_SRC_INC: u32 = 1 << 8;
    pub const TI_DEST_INC: u32 = 1 << 4;

    /// Compute base address for a DMA40 channel.
    pub fn channel_base(ch: u8) -> usize {
        super::DMA40_BASE + (ch as usize) * CHANNEL_SIZE
    }

    /// Read a DMA40 channel register.
    ///
    /// # Safety
    /// Caller must ensure the address is valid and mapped.
    pub unsafe fn read_reg(ch: u8, offset: usize) -> u32 {
        let addr = channel_base(ch) + offset;
        core::ptr::read_volatile(addr as *const u32)
    }

    /// Write a DMA40 channel register.
    ///
    /// # Safety
    /// Caller must ensure the address is valid and mapped.
    pub unsafe fn write_reg(ch: u8, offset: usize, val: u32) {
        let addr = channel_base(ch) + offset;
        core::ptr::write_volatile(addr as *mut u32, val);
    }

    /// Start a DMA40 memory-to-memory transfer.
    ///
    /// Programs the channel registers directly (no control block chain).
    /// `ch`: DMA40 channel (0-15).
    /// `src`: source physical address.
    /// `dst`: destination physical address.
    /// `len`: transfer length in bytes.
    ///
    /// # Safety
    /// Addresses must be valid and mapped. Channel must not be in use.
    pub unsafe fn start_transfer(ch: u8, src: usize, dst: usize, len: usize) {
        let base = channel_base(ch);
        // Reset the channel
        core::ptr::write_volatile((base + CS) as *mut u32, CS_RESET);
        // Wait for reset to complete
        while core::ptr::read_volatile((base + CS) as *const u32) & CS_RESET != 0 {}
        // Program transfer
        core::ptr::write_volatile((base + TI) as *mut u32, TI_SRC_INC | TI_DEST_INC);
        core::ptr::write_volatile((base + SRC) as *mut u32, src as u32);
        core::ptr::write_volatile((base + DST) as *mut u32, dst as u32);
        core::ptr::write_volatile((base + LEN) as *mut u32, len as u32);
        core::ptr::write_volatile((base + NEXT_CB) as *mut u32, 0);
        // Start
        core::ptr::write_volatile((base + CS) as *mut u32, CS_ACTIVE);
    }

    /// Poll a DMA40 channel for completion.
    ///
    /// Returns `true` if the transfer is complete (or errored), `false` if still active.
    pub fn poll(ch: u8) -> bool {
        // SAFETY: DMA40 CS register read at a fixed MMIO address mapped
        // by boot_mmu::init_page_tables; `read_reg` does the channel-base
        // arithmetic and the MMIO load.
        unsafe {
            let cs = read_reg(ch, CS);
            // Complete when not active, or END/ERROR flag set
            (cs & CS_ACTIVE == 0) || (cs & (CS_END | CS_ERROR) != 0)
        }
    }
}

/// RP1 DMA register offsets (Synopsys AXI DMA, per-channel).
pub mod rp1_dma {
    /// Source Address Register (low 32 bits).
    pub const SAR_LO: usize = 0x00;
    /// Source Address Register (high 32 bits).
    pub const SAR_HI: usize = 0x04;
    /// Destination Address Register (low 32 bits).
    pub const DAR_LO: usize = 0x08;
    /// Destination Address Register (high 32 bits).
    pub const DAR_HI: usize = 0x0C;
    /// Block Transfer Size.
    pub const BLOCK_TS: usize = 0x10;
    /// Channel Control Register (low).
    pub const CTL_LO: usize = 0x18;
    /// Channel Control Register (high).
    pub const CTL_HI: usize = 0x1C;
    /// Channel Config Register (low).
    pub const CFG_LO: usize = 0x20;
    /// Channel Config Register (high).
    pub const CFG_HI: usize = 0x24;
    /// Channel Enable register (global, not per-channel).
    pub const CH_EN: usize = 0x018;

    /// Per-channel register block size.
    pub const CHANNEL_SIZE: usize = 0x100;

    /// Number of RP1 DMA channels.
    pub const NUM_CHANNELS: usize = 8;

    /// CTL_LO bits for a basic mem-to-mem transfer.
    pub const CTL_SMS_AXI: u32 = 0; // Source master select: AXI
    pub const CTL_DMS_AXI: u32 = 0; // Dest master select: AXI
    pub const CTL_SINC_INC: u32 = 0b00 << 4; // Source increment
    pub const CTL_DINC_INC: u32 = 0b00 << 6; // Dest increment
    pub const CTL_SRC_TR_WIDTH_32: u32 = 0b010 << 1; // 32-bit source width
    pub const CTL_DST_TR_WIDTH_32: u32 = 0b010 << 8; // 32-bit dest width

    /// CFG_LO bits.
    pub const CFG_CH_PRIOR: u32 = 0; // Priority 0 (highest)

    /// Compute base address for an RP1 DMA channel.
    pub fn channel_base(ch: u8) -> usize {
        super::RP1_DMA_BASE + (ch as usize) * CHANNEL_SIZE
    }

    /// Read an RP1 DMA channel register.
    ///
    /// # Safety
    /// Caller must ensure the address is valid and mapped.
    pub unsafe fn read_reg(ch: u8, offset: usize) -> u32 {
        let addr = channel_base(ch) + offset;
        core::ptr::read_volatile(addr as *const u32)
    }

    /// Write an RP1 DMA channel register.
    ///
    /// # Safety
    /// Caller must ensure the address is valid and mapped.
    pub unsafe fn write_reg(ch: u8, offset: usize, val: u32) {
        let addr = channel_base(ch) + offset;
        core::ptr::write_volatile(addr as *mut u32, val);
    }

    /// Start an RP1 DMA memory-to-memory transfer.
    ///
    /// Programs the Synopsys AXI DMA channel for a single-block transfer.
    /// `ch`: RP1 DMA channel (0-7).
    /// `src`: source physical address.
    /// `dst`: destination physical address.
    /// `len`: transfer length in bytes (will be rounded down to 4-byte words).
    ///
    /// # Safety
    /// Addresses must be valid and within RP1-accessible space. Channel must not be in use.
    pub unsafe fn start_transfer(ch: u8, src: usize, dst: usize, len: usize) {
        if ch as usize >= NUM_CHANNELS {
            return;
        }
        let base = channel_base(ch);
        // Source address (64-bit)
        core::ptr::write_volatile((base + SAR_LO) as *mut u32, src as u32);
        core::ptr::write_volatile((base + SAR_HI) as *mut u32, (src >> 32) as u32);
        // Destination address (64-bit)
        core::ptr::write_volatile((base + DAR_LO) as *mut u32, dst as u32);
        core::ptr::write_volatile((base + DAR_HI) as *mut u32, (dst >> 32) as u32);
        // Block transfer size (in src_tr_width units — 32-bit words)
        let block_ts = (len >> 2) as u32;
        core::ptr::write_volatile((base + BLOCK_TS) as *mut u32, block_ts);
        // Control: mem-to-mem, 32-bit width, incrementing
        let ctl_lo = CTL_SINC_INC | CTL_DINC_INC | CTL_SRC_TR_WIDTH_32 | CTL_DST_TR_WIDTH_32;
        core::ptr::write_volatile((base + CTL_LO) as *mut u32, ctl_lo);
        core::ptr::write_volatile((base + CTL_HI) as *mut u32, block_ts);
        // Config
        core::ptr::write_volatile((base + CFG_LO) as *mut u32, CFG_CH_PRIOR);
        // Enable channel: write (1 << ch) to both enable and write-enable bits
        let ch_en_addr = super::RP1_DMA_BASE + CH_EN;
        let en_val = (1u32 << ch) | (1u32 << (ch + 8));
        core::ptr::write_volatile(ch_en_addr as *mut u32, en_val);
    }

    /// Poll an RP1 DMA channel for completion.
    ///
    /// Returns `true` if the channel is no longer enabled (transfer complete).
    pub fn poll(ch: u8) -> bool {
        if ch as usize >= NUM_CHANNELS {
            return true;
        }
        // SAFETY: RP1_DMA_BASE + CH_EN is a fixed MMIO register mapped by
        // boot_mmu::init_page_tables; reading is side-effect-free.
        unsafe {
            let ch_en_addr = super::RP1_DMA_BASE + CH_EN;
            let en_val = core::ptr::read_volatile(ch_en_addr as *const u32);
            en_val & (1u32 << ch) == 0
        }
    }
}
