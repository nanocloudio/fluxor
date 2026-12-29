//! Copying bytes on the paths that must not wait for flash.
//!
//! The compiler's `memcpy` is code like any other: on a chip that runs from
//! flash through one cache for both cores, a loop of it on one core is
//! evicted by what the other runs and fetched again, many times slower than
//! the copy. Where that is so the copy here runs from RAM; elsewhere it is
//! the compiler's.

/// The copy that waits for no flash, `None` where the compiler's does as
/// well.
#[cfg(all(feature = "xip", feature = "smp"))]
pub const RAM_COPY: Option<crate::kernel::sys::hal::RamCopy> = Some(fluxor_ram_copy);
/// The copy that waits for no flash, `None` where the compiler's does as
/// well.
#[cfg(not(all(feature = "xip", feature = "smp")))]
pub const RAM_COPY: Option<crate::kernel::sys::hal::RamCopy> = None;

// r0 = to, r1 = from, r2 = bytes: sixteen a loop, then words, then bytes.
// `ldr` and `str` take any alignment on the Mainline core this is built for.
#[cfg(all(feature = "xip", feature = "smp"))]
core::arch::global_asm!(
    ".section .data.ram_func.fluxor_ram_copy, \"awx\", %progbits",
    ".global fluxor_ram_copy",
    ".type fluxor_ram_copy, %function",
    ".thumb_func",
    ".balign 8",
    "fluxor_ram_copy:",
    "    push {{r4, r5}}",
    "    subs r2, r2, #16",
    "    blo 2f",
    "1:",
    "    ldr r3, [r1], #4",
    "    ldr r4, [r1], #4",
    "    ldr r5, [r1], #4",
    "    ldr r12, [r1], #4",
    "    str r3, [r0], #4",
    "    str r4, [r0], #4",
    "    str r5, [r0], #4",
    "    str r12, [r0], #4",
    "    subs r2, r2, #16",
    "    bhs 1b",
    "2:",
    "    adds r2, r2, #12",
    "    bmi 4f",
    "3:",
    "    ldr r3, [r1], #4",
    "    str r3, [r0], #4",
    "    subs r2, r2, #4",
    "    bpl 3b",
    "4:",
    "    adds r2, r2, #4",
    "    beq 6f",
    "5:",
    "    ldrb r3, [r1], #1",
    "    strb r3, [r0], #1",
    "    subs r2, r2, #1",
    "    bne 5b",
    "6:",
    "    pop {{r4, r5}}",
    "    bx lr",
    ".size fluxor_ram_copy, . - fluxor_ram_copy",
    ".text",
);

#[cfg(all(feature = "xip", feature = "smp"))]
unsafe extern "C" {
    /// The copy in RAM, in assembly above.
    fn fluxor_ram_copy(to: *mut u8, from: *const u8, bytes: usize);
}
