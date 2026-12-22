/* The RP link script.
 *
 * The MEMORY block comes from the per-silicon `memory-rp*.x` that build.rs
 * emits as `memory.x`, so flash and RAM bounds stay in one place.
 *
 * # What the layout guarantees
 *
 * The entry point resolves to `Reset`, vector 0 is an 8-byte-aligned stack
 * pointer inside RAM, vector 1 carries its Thumb bit, and
 * `__sdata`/`__edata`/`__sidata`/`__sbss`/`__ebss` come out consistent.
 * Those are exactly the properties
 * `tools/img/verify_firmware_image.py` checks in a built image, so the script and
 * the gate agree on what correct means.
 *
 * # What the ordering is for
 *
 * `.vector_table` must be first, at the very start of flash, because that is
 * where the core reads its initial stack pointer and reset vector from. On
 * RP2040 "the start of flash" is after boot2, which the silicon's memory
 * script already accounts for by starting FLASH at 0x10000100.
 *
 * Entry 0 is `__stack_top`, not code. Entry 1 is `Reset`, and the linker sets
 * its Thumb bit because the symbol is a function — writing the address by
 * hand is how that bit gets lost, and a cleared bit is a UsageFault at reset
 * with no handler yet installed to report it.
 */

/* `Reset` and the exception table are referenced only by the vector table,
 * which nothing calls, so without these they are garbage-collected away and
 * the image boots into nothing. */
/* Brings in the MEMORY block and, on RP2040, the `.boot2` section that
 * places the second-stage bootloader at the very start of flash. RP2350 has
 * no equivalent — its bootrom reads the IMAGE_DEF instead — which is why
 * this is one INCLUDE rather than a branch here. */
INCLUDE memory.x

EXTERN(Reset);
EXTERN(EXCEPTIONS);
EXTERN(__INTERRUPTS);

ENTRY(Reset);

/* Core 0's stack grows down from the top of RAM to the last static, unless
 * the silicon's memory map places it (`memory-rp2350.x`, which defines
 * these and `__ram_statics`, where the statics then start). */
PROVIDE(__stack_top = ORIGIN(RAM) + LENGTH(RAM));
PROVIDE(__stack_limit = __statics_end);
PROVIDE(__ram_statics = ORIGIN(RAM));

SECTIONS
{
    .vector_table ORIGIN(FLASH) :
    {
        /* Entry 0: the initial stack pointer. The core loads this into SP
         * before fetching a single instruction, so it is data, not code. */
        LONG(__stack_top);

        /* Entry 1: the reset handler. */
        KEEP(*(.vector_table.reset_vector));
        LONG(Reset | 1);

        /* Entries 2..15: the system exceptions. */
        __exceptions = .;
        KEEP(*(.vector_table.exceptions));
        __eexceptions = .;

        /* Entries 16..: external interrupts. Empty unless something places
         * an entry — an unowned IRQ is masked by the NVIC rather than
         * dispatched, so a missing entry here cannot fire. */
        KEEP(*(.vector_table.interrupts));
    } > FLASH

    /* RP2350's bootrom looks for the IMAGE_DEF inside the first 4 KiB, and
     * immediately after the vector table is where it fits. */
    .start_block : ALIGN(4)
    {
        __start_block_addr = .;
        KEEP(*(.start_block));
    } > FLASH

    .text : ALIGN(4)
    {
        __stext = .;
        *(.text .text.*);
        . = ALIGN(4);
        __etext = .;
    } > FLASH

    .rodata : ALIGN(4)
    {
        . = ALIGN(4);
        *(.rodata .rodata.*);
        . = ALIGN(4);
    } > FLASH

    /* `.data` is initialised from flash by `Reset`. `__sidata` is its load
     * address; `__sdata`/`__edata` bound where it runs. The two lengths must
     * agree, which is why the copy checks rather than trusts them. */
    .data : ALIGN(4)
    {
        . = ALIGN(4);
        __sdata = .;
        /* The kernel's RAM that is read-only once `Reset` has copied it:
         * functions that run from RAM (the ROM flash wrappers, which must
         * execute with flash disconnected, and the syscall path, which a
         * module's step would otherwise evict from the XIP cache) and the
         * tables they read. After boot one MPU region makes it read-only
         * and executable, privileged only (`protection::protect_kernel_ro`).
         * It opens `.data` at the start of RAM, so it is aligned for that
         * region; it ends on 2 KiB, the subregion of the largest region a
         * PMSAv6/v7 MPU draws it with (and a multiple of a PMSAv8 MPU's
         * 32-byte granule), so no writable data shares one. How large it
         * may grow is the silicon's MPU's to say (`memory-rp*.x`). */
        __kernel_ro_start = .;
        *(.data.ram_func .data.ram_func.*);
        *(.data.kernel_ro .data.kernel_ro.*);
        . = ALIGN(2048);
        __kernel_ro_end = .;
        *(.data .data.*);
        . = ALIGN(4);
        __edata = .;
    } > RAM AT > FLASH

    __sidata = LOADADDR(.data);

    ASSERT(__kernel_ro_start == __ram_statics, "the kernel's read-only RAM must open the statics, aligned for its MPU region")

    /* Deliberately NOT zeroed by `Reset`: the crash record lives here so it
     * survives a reset and can be read by the next boot. Zeroing it would
     * erase the evidence of the fault that caused the reset. */
    .uninit (NOLOAD) : ALIGN(4)
    {
        . = ALIGN(4);
        *(.uninit .uninit.*);
        . = ALIGN(8);
    } > RAM

    /* The kernel's pool (`kernel::mem::zone`, section `.kernel_pool`) is
     * the last of `.bss`, so `Reset` zeroes it with the rest: at
     * `__kernel_pool_base` where the silicon's memory map fixes it, so a
     * graph's plan finds its zones where the target facts say. */
    .bss (NOLOAD) : ALIGN(4)
    {
        . = ALIGN(4);
        __sbss = .;
        *(.bss .bss.*);
        *(COMMON);
        . = ALIGN(256);
        ASSERT(!DEFINED(__kernel_pool_base) || . <= __kernel_pool_base,
               "the kernel's fixed statics reach __kernel_pool_base");
        . = DEFINED(__kernel_pool_base) ? __kernel_pool_base : .;
        __skernel_pool = .;
        KEEP(*(.kernel_pool));
        __ekernel_pool = .;
        . = ALIGN(8);
        __ebss = .;
        /* One past the last static byte. */
        __statics_end = .;
    } > RAM

    /* The end marker the image tools look for. */
    .fluxor_end : ALIGN(4)
    {
        __end_block_addr = .;
    } > FLASH

    PROVIDE(__flash_start__ = ORIGIN(FLASH));
    PROVIDE(__flash_end__ = ORIGIN(FLASH) + LENGTH(FLASH));

    /DISCARD/ :
    {
        *(.ARM.exidx .ARM.exidx.*);
        *(.ARM.extab .ARM.extab.*);
    }
}

/* A build that produced no vector table would link and not boot, so the
 * sizes are asserted rather than assumed. */
ASSERT(SIZEOF(.vector_table) >= 8,
       "the vector table is missing its stack pointer or reset vector");
ASSERT(__sdata % 4 == 0, ".data is not word-aligned; the copy loop assumes it is");
ASSERT(__sbss % 4 == 0, ".bss is not word-aligned; the zero loop assumes it is");
