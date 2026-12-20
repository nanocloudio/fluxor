MEMORY {
    /*
     * RP2040: 256-byte boot2 second-stage bootloader lives at the very start.
     */
    BOOT2 : ORIGIN = 0x10000000, LENGTH = 0x100
    /*
     * RP2040: 2MB Flash, after boot2.
     */
    FLASH : ORIGIN = 0x10000100, LENGTH = 2048K - 0x100
    /*
     * RP2040: 264KB SRAM (6 banks: 4x 64KB striped + 2x 4KB).
     * Striped banks 0-3: 256KB total.
     */
    RAM : ORIGIN = 0x20000000, LENGTH = 256K
    /*
     * SRAM4 and SRAM5: non-striped, 4KB each.
     */
    SRAM4 : ORIGIN = 0x20040000, LENGTH = 4K
    SRAM5 : ORIGIN = 0x20041000, LENGTH = 4K
}

SECTIONS {
    /* ### Boot2 second-stage bootloader (must be at 0x10000000) */
    .boot2 ORIGIN(BOOT2) :
    {
        KEEP(*(.boot2));
    } > BOOT2
}

SECTIONS {
    /* ### Picotool 'Binary Info' Entries */
    .bi_entries : ALIGN(4)
    {
        __bi_entries_start = .;
        KEEP(*(.bi_entries));
        . = ALIGN(4);
        __bi_entries_end = .;
    } > FLASH
} INSERT AFTER .text;

SECTIONS {
    /*
     * Firmware end marker — equivalent to RP2350's end_block.
     * Placed after .uninit: the graph image header follows it.
     */
    .fluxor_end : ALIGN(4)
    {
        __end_block_addr = .;
    } > FLASH
} INSERT AFTER .uninit;

/* Expose flash bounds to platform code so `validate_fn_addr` reads
 * the authoritative size from the linker rather than a hardcoded
 * constant. RP2040 flash includes the BOOT2 region — runtime
 * validation starts from BOOT2 ORIGIN so the boot loader code is
 * also covered. */
PROVIDE(__flash_start__ = ORIGIN(BOOT2));
PROVIDE(__flash_end__ = ORIGIN(FLASH) + LENGTH(FLASH));

/* The Cortex-M0+ MPU (PMSAv6) draws the kernel's read-only RAM
 * (`link-rp.x`) as one power-of-two region with eight subregions, and the
 * block ends on a 2 KiB subregion: 16 KiB is the largest such region. */
ASSERT(__kernel_ro_end - __kernel_ro_start <= 16K, "the kernel's read-only RAM outgrew the 16 KiB region a PMSAv6 MPU draws it with")
