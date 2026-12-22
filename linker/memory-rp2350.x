MEMORY {
    /*
     * Pico 2 / RP2350 has 4MB of Flash (Pico 2 W same)
     */
    FLASH : ORIGIN = 0x10000000, LENGTH = 4096K
    /*
     * SRAM0-SRAM7 (512 KiB, two 256 KiB regions each striped across four
     * banks) and SRAM8-SRAM9 (4 KiB each, direct-mapped) directly above
     * them: one region over two power domains, SRAM0 (the first 256 KiB)
     * and SRAM1 (the rest). One fixed layout, whatever the graph:
     *
     *   0x20000000  core 0's stack (54 KiB, `ram_size` less
     *               `ram_static_max_kb`), growing down to the region's start
     *   0x2000D800  the kernel's fixed statics: .data, .uninit (core 1's
     *               stack, the crash and boot records), .bss
     *   0x2002A000  the kernel pool (`__kernel_pool_base`, `kernel_pool_kb`):
     *               its retained zone to the end of SRAM0, its cold zone all
     *               of SRAM1 (`[[power.pool_zones]]`)
     *   0x20082000  the end of RAM and of the pool
     *
     * So both stacks, every static and the retained zone lie in SRAM0, the
     * domain a reboot state that keeps one SRAM domain keeps.
     */
    RAM : ORIGIN = 0x20000000, LENGTH = 520K
}

/* Where the kernel pool starts: the retained zone's base in
 * `[[power.pool_zones]]`, which build.rs holds this to. */
__kernel_pool_base = 0x2002A000;

/* Core 0's stack opens RAM, below every static: an overflow runs into the
 * stack limit (MSPLIM) and the bottom of SRAM, never into a static. */
SECTIONS {
    .stack (NOLOAD) : ALIGN(8)
    {
        __stack_limit = .;
        . += 54K;
        __stack_top = .;
    } > RAM
    __ram_statics = __stack_top;
} INSERT BEFORE .data;

SECTIONS {
    /* ### Boot ROM info
     *
     * Goes after .vector_table, to keep it in the first 4K of flash
     * where the Boot ROM (and picotool) can find it
     */
    .start_block : ALIGN(4)
    {
        __start_block_addr = .;
        KEEP(*(.start_block));
        KEEP(*(.boot_info));
    } > FLASH

} INSERT AFTER .vector_table;

/* move .text to start /after/ the boot info */
_stext = ADDR(.start_block) + SIZEOF(.start_block);

SECTIONS {
    /* ### Picotool 'Binary Info' Entries
     *
     * Picotool looks through this block (as we have pointers to it in our
     * header) to find interesting information.
     */
    .bi_entries : ALIGN(4)
    {
        /* We put this in the header */
        __bi_entries_start = .;
        /* Here are the entries */
        KEEP(*(.bi_entries));
        /* Keep this block a nice round size */
        . = ALIGN(4);
        /* We put this in the header */
        __bi_entries_end = .;
    } > FLASH
} INSERT AFTER .text;

SECTIONS {
    /* ### Boot ROM extra info
     *
     * Goes after everything in our program, so it can contain a signature.
     */
    .end_block : ALIGN(4)
    {
        __end_block_addr = .;
        KEEP(*(.end_block));
    } > FLASH

} INSERT AFTER .uninit;

PROVIDE(start_to_end = __end_block_addr - __start_block_addr);
PROVIDE(end_to_start = __start_block_addr - __end_block_addr);

/* Expose flash bounds to platform code so `validate_fn_addr` reads
 * the authoritative size from the linker rather than a hardcoded
 * constant. */
PROVIDE(__flash_start__ = ORIGIN(FLASH));
PROVIDE(__flash_end__ = ORIGIN(FLASH) + LENGTH(FLASH));

/* Exclusive accesses are arbitrated between the cores only in main SRAM
 * (0x20000000 to 0x20082000). Every lock word and atomic the two cores share
 * is a static, so all static RAM must lie inside it. */
ASSERT(__sdata >= 0x20000000 && __statics_end <= 0x20082000,
       "static RAM lies outside the SRAM the exclusive monitor covers");

/* Both stacks and every static but the pool lie in SRAM0, and the pool
 * ends at the end of RAM, so its cold zone is the whole of SRAM1. */
ASSERT(__stack_top <= 0x20040000 && __kernel_pool_base <= 0x20040000,
       "a stack or a fixed static lies outside SRAM0");
/* A warm boot runs its code before flash is up, so it lies in RAM that a
 * reboot state keeps: SRAM0, which every state that keeps memory keeps. */
ASSERT(fluxor_warm_vector >= ORIGIN(RAM) && fluxor_warm_pre_flash_end <= 0x20040000,
       "the warm boot's pre-flash code is not in the retained SRAM0");
ASSERT(__ekernel_pool == ORIGIN(RAM) + LENGTH(RAM),
       "the kernel pool does not end at the end of RAM: kernel_pool_kb and __kernel_pool_base disagree");

/* The Cortex-M33 MPU (PMSAv8) draws the kernel's read-only RAM
 * (`link-rp.x`) as one region of any length on a 32-byte granule: the
 * block's only bound is the RAM it leaves the rest of the kernel. */
