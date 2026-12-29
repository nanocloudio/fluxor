// ============================================================================
// PIC-only runtime intrinsics
// ============================================================================
//
// Everything in `_pic_intrinsics` below exists to resolve symbols the
// compiler emits in PIC builds where libcore's panic / EABI runtime
// is not linked. On a hosted target (a process host) the compiler
// emits calls into libcore / libc directly, and emitting these
// `#[no_mangle]` symbols ourselves would either collide with libc
// (`memset` / `memcpy`) or be unused dead code.
//
// `target_os = "none"` covers ARM bare-metal and aarch64 bare-metal
// (rp2040 / rp2350 / bcm2712); `target_arch = "wasm32"` covers the
// browser host (no libc, but still needs ABI helpers).

/// End the module here with no location (`kernel_abi::trap::ABORT`), as a
/// fault the kernel attributes to it. A gated module (RP unprivileged,
/// bcm2712 EL0) is restarted by the fault path; a privileged one takes the
/// node down through the kernel's own fault vector, with its dump, where a
/// module that parked would hang it silently.
#[cfg(any(target_os = "none", target_arch = "wasm32"))]
pub fn trap() -> ! {
    #[cfg(target_arch = "aarch64")]
    // SAFETY: a breakpoint instruction; it does not return.
    unsafe {
        core::arch::asm!("brk #0xF0", options(noreturn))
    }
    #[cfg(target_arch = "arm")]
    // SAFETY: a permanently undefined instruction; it does not return.
    unsafe {
        core::arch::asm!("udf #0xF0", options(noreturn))
    }
    #[cfg(target_arch = "wasm32")]
    core::arch::wasm32::unreachable()
}

/// End the module here at a source location (`kernel_abi::trap::PANIC`),
/// as a fault the kernel attributes to it: the path as this module
/// addresses it and its length, the line and the column, in the first four
/// argument registers for the kernel to read and log.
#[cfg(target_os = "none")]
pub fn trap_at(loc: &core::panic::Location<'_>) -> ! {
    trap_located(
        loc.file().as_ptr() as usize,
        loc.file().len(),
        loc.line(),
        loc.column(),
    )
}

/// [`trap_at`] with the location already taken apart (a panic without a
/// location passes zeros).
#[cfg(target_os = "none")]
pub fn trap_located(file: usize, len: usize, line: u32, col: u32) -> ! {
    #[cfg(target_arch = "aarch64")]
    // SAFETY: a breakpoint instruction with the location in x0-x3; it does
    // not return.
    unsafe {
        core::arch::asm!(
            "brk #0xF1",
            in("x0") file,
            in("x1") len,
            in("x2") line as u64,
            in("x3") col as u64,
            options(noreturn)
        )
    }
    #[cfg(target_arch = "arm")]
    // SAFETY: a permanently undefined instruction with the location in
    // r0-r3; it does not return.
    unsafe {
        core::arch::asm!(
            "udf #0xF1",
            in("r0") file,
            in("r1") len,
            in("r2") line,
            in("r3") col,
            options(noreturn)
        )
    }
}

/// On wasm the trap carries no registers; the panic handler logs the
/// location itself, and a core panic ends the module as [`trap`] does.
#[cfg(target_arch = "wasm32")]
pub fn trap_at(_loc: &core::panic::Location<'_>) -> ! {
    trap()
}

#[cfg(any(target_os = "none", target_arch = "wasm32"))]
mod _pic_intrinsics {
    use super::trap_at;
    // The compiler emits mangled calls into core::slice::index and core::panicking.
    // Hash suffixes are toolchain-dependent. If a toolchain upgrade changes them,
    // extract new hashes: readelf -Ws module.o | grep UND
    // thumbv8m soft-float (RP2350 modules; the kernel alone is eabihf):
    #[no_mangle]
    pub extern "C" fn _ZN4core5slice5index16slice_index_fail17h5a64794299811427E(
        _start: usize,
        _end: usize,
        _len: usize,
        loc: &core::panic::Location<'_>,
    ) -> ! {
        trap_at(loc)
    }
    #[no_mangle]
    pub extern "C" fn _ZN4core9panicking18panic_bounds_check17h268a8c2aa49f45fbE(
        _index: usize,
        _len: usize,
        loc: &core::panic::Location<'_>,
    ) -> ! {
        trap_at(loc)
    }
    #[export_name = "_ZN4core5slice29_$LT$impl$u20$$u5b$T$u5d$$GT$15copy_from_slice17len_mismatch_fail17h524ae8c903312c68E"]
    pub extern "C" fn copy_from_slice_len_mismatch_fail_524ae8c9(
        _dst_len: usize,
        _src_len: usize,
        loc: &core::panic::Location<'_>,
    ) -> ! {
        trap_at(loc)
    }
    #[no_mangle]
    pub extern "C" fn _ZN4core6option13unwrap_failed17h2f70f61eb01c0b91E(
        loc: &core::panic::Location<'_>,
    ) -> ! {
        trap_at(loc)
    }
    #[no_mangle]
    pub extern "C" fn _ZN4core9panicking11panic_const23panic_const_rem_by_zero17h8a21932cda67d429E(
        loc: &core::panic::Location<'_>,
    ) -> ! {
        trap_at(loc)
    }
    // aarch64 (BCM2712 and the aarch64 process hosts):
    #[no_mangle]
    pub extern "C" fn _ZN4core5slice5index16slice_index_fail17hf6dd4a5d97b8b298E(
        _start: usize,
        _end: usize,
        _len: usize,
        loc: &core::panic::Location<'_>,
    ) -> ! {
        trap_at(loc)
    }
    #[no_mangle]
    pub extern "C" fn _ZN4core9panicking18panic_bounds_check17he29bb21320f32a38E(
        _index: usize,
        _len: usize,
        loc: &core::panic::Location<'_>,
    ) -> ! {
        trap_at(loc)
    }
    #[export_name = "_ZN4core5slice29_$LT$impl$u20$$u5b$T$u5d$$GT$15copy_from_slice17len_mismatch_fail17h9544aa5fd13c64d5E"]
    pub extern "C" fn copy_from_slice_len_mismatch_fail_9544aa5f(
        _dst_len: usize,
        _src_len: usize,
        loc: &core::panic::Location<'_>,
    ) -> ! {
        trap_at(loc)
    }
    #[no_mangle]
    pub extern "C" fn _ZN4core6option13unwrap_failed17h8e8df245a89ec146E(
        loc: &core::panic::Location<'_>,
    ) -> ! {
        trap_at(loc)
    }
    #[no_mangle]
    pub extern "C" fn _ZN4core9panicking11panic_const23panic_const_rem_by_zero17hce913302065341e9E(
        loc: &core::panic::Location<'_>,
    ) -> ! {
        trap_at(loc)
    }
    // thumbv6m (RP2040):
    #[no_mangle]
    pub extern "C" fn _ZN4core5slice5index16slice_index_fail17h9ac54fc02d7db528E(
        _start: usize,
        _end: usize,
        _len: usize,
        loc: &core::panic::Location<'_>,
    ) -> ! {
        trap_at(loc)
    }
    #[no_mangle]
    pub extern "C" fn _ZN4core9panicking18panic_bounds_check17h1329d9c5a4d8cefbE(
        _index: usize,
        _len: usize,
        loc: &core::panic::Location<'_>,
    ) -> ! {
        trap_at(loc)
    }

    #[export_name = "_ZN4core5slice29_$LT$impl$u20$$u5b$T$u5d$$GT$15copy_from_slice17len_mismatch_fail17h396727f8030ff04dE"]
    pub extern "C" fn copy_from_slice_len_mismatch_fail_396727f8(
        _dst_len: usize,
        _src_len: usize,
        loc: &core::panic::Location<'_>,
    ) -> ! {
        trap_at(loc)
    }
    #[no_mangle]
    pub extern "C" fn _ZN4core6option13unwrap_failed17h339b7cd86bffb061E(
        loc: &core::panic::Location<'_>,
    ) -> ! {
        trap_at(loc)
    }
    #[no_mangle]
    pub extern "C" fn _ZN4core9panicking11panic_const23panic_const_rem_by_zero17h8ad2c695e82fd7feE(
        loc: &core::panic::Location<'_>,
    ) -> ! {
        trap_at(loc)
    }
    // ============================================================================
    // Compiler Runtime Intrinsics
    // ============================================================================

    // Count leading zeros, 32-bit.
    //
    // ARMv6-M (RP2040, Cortex-M0+) has no `CLZ` instruction, so LLVM lowers
    // `u32::leading_zeros()` — and the normalisation step of any bignum
    // division — into a call to this compiler-rt symbol. A PIC module links
    // no `compiler_builtins`, so without this definition any module carrying
    // bignum arithmetic fails at link with "undefined reference to
    // `__clzsi2`" — RSA's modulus load and signature verify both normalise.
    //
    // Implemented by explicit bit test, NOT by `leading_zeros()`, for exactly
    // the reason the memclr family uses `write_volatile` above: on this
    // target `leading_zeros()` compiles back into a call to `__clzsi2`, so
    // the obvious one-liner is infinite recursion.
    //
    // ARMv7-M and ARMv8-M have `CLZ` and never emit the call; the symbol is
    // dead there and `--gc-sections` drops it.
    #[cfg(target_arch = "arm")]
    #[no_mangle]
    pub extern "C" fn __clzsi2(x: u32) -> i32 {
        if x == 0 {
            return 32;
        }
        let mut x = x;
        let mut n = 0i32;
        if x & 0xFFFF_0000 == 0 {
            n += 16;
            x <<= 16;
        }
        if x & 0xFF00_0000 == 0 {
            n += 8;
            x <<= 8;
        }
        if x & 0xF000_0000 == 0 {
            n += 4;
            x <<= 4;
        }
        if x & 0xC000_0000 == 0 {
            n += 2;
            x <<= 2;
        }
        if x & 0x8000_0000 == 0 {
            n += 1;
        }
        n
    }

    // The memory routines move a machine word at a time wherever the two ends
    // share an alignment, and a byte at a time only at the edges: a struct a
    // module copies by value costs a load and a store per word, not per
    // byte, and a module that moves a lot of memory (a JavaScript engine
    // spends much of its time here) runs at the bus's pace.
    //
    // Three bodies do all of it — `fill`, `copy_up`, `copy_down` — and every
    // exported name is a call into one of them. They are never inlined: these
    // routines are linked into every module, and a body copied into each name
    // that reaches it would cost a small module more flash than its own code. The accesses stay volatile, so the compiler can
    // recognise none of these loops as the routine it is in and call it from
    // itself.

    /// Bytes in the widest access every target here makes in one instruction.
    const WORD: usize = core::mem::size_of::<usize>();

    /// Set `n` bytes at `dest` to `byte`.
    #[inline(never)]
    unsafe fn fill(dest: *mut u8, n: usize, byte: u8) {
        let word = usize::from(byte).wrapping_mul(usize::MAX / 0xFF);
        let mut i = 0;
        while i < n && !(dest as usize + i).is_multiple_of(WORD) {
            core::ptr::write_volatile(dest.add(i), byte);
            i += 1;
        }
        #[cfg(all(target_arch = "arm", target_has_atomic = "32"))]
        if n - i >= 8 * WORD {
            let blocks = (n - i) / (8 * WORD);
            fill_blocks(dest.add(i), word, blocks);
            i += blocks * 8 * WORD;
        }
        while i + WORD <= n {
            core::ptr::write_volatile(dest.add(i).cast::<usize>(), word);
            i += WORD;
        }
        while i < n {
            core::ptr::write_volatile(dest.add(i), byte);
            i += 1;
        }
    }

    /// Set `blocks` (at least one) of eight words at `dest`, on a word, to
    /// `word`: four instructions a block, as [`move_blocks`].
    #[cfg(all(target_arch = "arm", target_has_atomic = "32"))]
    #[inline(always)]
    unsafe fn fill_blocks(dest: *mut u8, word: usize, blocks: usize) {
        core::arch::asm!(
            "mov r4, r3",
            "mov r5, r3",
            "mov r12, r3",
            "2:",
            "stmia {dest}!, {{r3, r4, r5, r12}}",
            "stmia {dest}!, {{r3, r4, r5, r12}}",
            "subs {left}, {left}, #1",
            "bne 2b",
            dest = inout(reg) dest => _,
            left = inout(reg) blocks => _,
            in("r3") word,
            out("r4") _, out("r5") _, out("r12") _,
            options(nostack),
        );
    }

    /// Copy `blocks` (at least one) of eight words upwards between two
    /// word-aligned ends. Four instructions move a block, so a long copy
    /// neither fetches nor caches more than a few lines of the flash it runs
    /// from. For the cores with wide register lists, which are those with
    /// exclusive accesses.
    #[cfg(all(target_arch = "arm", target_has_atomic = "32"))]
    #[inline(always)]
    unsafe fn move_blocks(dest: *mut u8, src: *const u8, blocks: usize) {
        core::arch::asm!(
            "2:",
            "ldmia {src}!, {{r3, r4, r5, r12}}",
            "stmia {dest}!, {{r3, r4, r5, r12}}",
            "ldmia {src}!, {{r3, r4, r5, r12}}",
            "stmia {dest}!, {{r3, r4, r5, r12}}",
            "subs {left}, {left}, #1",
            "bne 2b",
            src = inout(reg) src => _,
            dest = inout(reg) dest => _,
            left = inout(reg) blocks => _,
            out("r3") _, out("r4") _, out("r5") _, out("r12") _,
            options(nostack),
        );
    }

    /// Copy `n` bytes upwards, for non-overlapping ranges or `dest` below `src`.
    #[inline(never)]
    unsafe fn copy_up(dest: *mut u8, src: *const u8, n: usize) {
        let mut i = 0;
        if (dest as usize ^ src as usize).is_multiple_of(WORD) {
            while i < n && !(dest as usize + i).is_multiple_of(WORD) {
                core::ptr::write_volatile(dest.add(i), core::ptr::read_volatile(src.add(i)));
                i += 1;
            }
            #[cfg(all(target_arch = "arm", target_has_atomic = "32"))]
            if n - i >= 8 * WORD {
                let blocks = (n - i) / (8 * WORD);
                move_blocks(dest.add(i), src.add(i), blocks);
                i += blocks * 8 * WORD;
            }
            // Four words to a test of the count: over a long run the tests
            // cost more than the moves.
            while i + 4 * WORD <= n {
                let from = src.add(i).cast::<usize>();
                let to = dest.add(i).cast::<usize>();
                core::ptr::write_volatile(to, core::ptr::read_volatile(from));
                core::ptr::write_volatile(to.add(1), core::ptr::read_volatile(from.add(1)));
                core::ptr::write_volatile(to.add(2), core::ptr::read_volatile(from.add(2)));
                core::ptr::write_volatile(to.add(3), core::ptr::read_volatile(from.add(3)));
                i += 4 * WORD;
            }
            while i + WORD <= n {
                core::ptr::write_volatile(
                    dest.add(i).cast::<usize>(),
                    core::ptr::read_volatile(src.add(i).cast::<usize>()),
                );
                i += WORD;
            }
        }
        while i < n {
            core::ptr::write_volatile(dest.add(i), core::ptr::read_volatile(src.add(i)));
            i += 1;
        }
    }

    /// Copy `n` bytes downwards, for overlapping ranges with `dest` above `src`.
    #[inline(never)]
    unsafe fn copy_down(dest: *mut u8, src: *const u8, n: usize) {
        let mut i = n;
        if (dest as usize ^ src as usize).is_multiple_of(WORD) {
            while i > 0 && !(dest as usize + i).is_multiple_of(WORD) {
                i -= 1;
                core::ptr::write_volatile(dest.add(i), core::ptr::read_volatile(src.add(i)));
            }
            while i >= WORD {
                i -= WORD;
                core::ptr::write_volatile(
                    dest.add(i).cast::<usize>(),
                    core::ptr::read_volatile(src.add(i).cast::<usize>()),
                );
            }
        }
        while i > 0 {
            i -= 1;
            core::ptr::write_volatile(dest.add(i), core::ptr::read_volatile(src.add(i)));
        }
    }

    /// Copy `n` bytes from `src` to `dest`, whichever way they overlap.
    #[inline(always)]
    unsafe fn move_bytes(dest: *mut u8, src: *const u8, n: usize) {
        if (dest as usize) < (src as usize) {
            copy_up(dest, src, n);
        } else {
            copy_down(dest, src, n);
        }
    }

    // ARM EABI names. The `4` and `8` forms promise an aligned `dest`; the
    // shared bodies find the alignment themselves, so they take the same path.

    #[no_mangle]
    pub unsafe extern "C" fn __aeabi_memclr(dest: *mut u8, n: usize) {
        fill(dest, n, 0);
    }

    #[no_mangle]
    pub unsafe extern "C" fn __aeabi_memclr4(dest: *mut u8, n: usize) {
        fill(dest, n, 0);
    }

    #[no_mangle]
    pub unsafe extern "C" fn __aeabi_memclr8(dest: *mut u8, n: usize) {
        fill(dest, n, 0);
    }

    #[no_mangle]
    #[link_section = ".text.aeabi_memset"]
    pub unsafe extern "C" fn __aeabi_memset(dest: *mut u8, n: usize, val: i32) {
        fill(dest, n, val as u8);
    }

    #[no_mangle]
    #[link_section = ".text.aeabi_memset4"]
    pub unsafe extern "C" fn __aeabi_memset4(dest: *mut u8, n: usize, val: i32) {
        fill(dest, n, val as u8);
    }

    #[no_mangle]
    #[link_section = ".text.aeabi_memset8"]
    pub unsafe extern "C" fn __aeabi_memset8(dest: *mut u8, n: usize, val: i32) {
        fill(dest, n, val as u8);
    }

    // Force retention of memset symbols that LTO might otherwise eliminate
    #[used]
    static _KEEP_MEMSET: [unsafe extern "C" fn(*mut u8, usize, i32); 3] =
        [__aeabi_memset, __aeabi_memset4, __aeabi_memset8];

    #[no_mangle]
    pub unsafe extern "C" fn __aeabi_memcpy(dest: *mut u8, src: *const u8, n: usize) {
        copy_up(dest, src, n);
    }

    #[no_mangle]
    pub unsafe extern "C" fn __aeabi_memcpy4(dest: *mut u8, src: *const u8, n: usize) {
        copy_up(dest, src, n);
    }

    #[no_mangle]
    pub unsafe extern "C" fn __aeabi_memcpy8(dest: *mut u8, src: *const u8, n: usize) {
        copy_up(dest, src, n);
    }

    #[no_mangle]
    #[link_section = ".text.aeabi_memmove"]
    pub unsafe extern "C" fn __aeabi_memmove(dest: *mut u8, src: *const u8, n: usize) {
        move_bytes(dest, src, n);
    }

    #[no_mangle]
    #[link_section = ".text.aeabi_memmove4"]
    pub unsafe extern "C" fn __aeabi_memmove4(dest: *mut u8, src: *const u8, n: usize) {
        move_bytes(dest, src, n);
    }

    #[no_mangle]
    #[link_section = ".text.aeabi_memmove8"]
    pub unsafe extern "C" fn __aeabi_memmove8(dest: *mut u8, src: *const u8, n: usize) {
        move_bytes(dest, src, n);
    }

    #[used]
    static _KEEP_MEMMOVE: [unsafe extern "C" fn(*mut u8, *const u8, usize); 3] =
        [__aeabi_memmove, __aeabi_memmove4, __aeabi_memmove8];

    // ============================================================================
    // Standard C memory functions (required on aarch64 — no __aeabi_* there)
    // ============================================================================

    #[no_mangle]
    pub unsafe extern "C" fn memset(dest: *mut u8, val: i32, n: usize) -> *mut u8 {
        fill(dest, n, val as u8);
        dest
    }

    #[no_mangle]
    pub unsafe extern "C" fn memcpy(dest: *mut u8, src: *const u8, n: usize) -> *mut u8 {
        copy_up(dest, src, n);
        dest
    }

    #[no_mangle]
    pub unsafe extern "C" fn memmove(dest: *mut u8, src: *const u8, n: usize) -> *mut u8 {
        move_bytes(dest, src, n);
        dest
    }

    #[no_mangle]
    pub unsafe extern "C" fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32 {
        let mut i = 0;
        while i < n {
            let va = core::ptr::read_volatile(a.add(i));
            let vb = core::ptr::read_volatile(b.add(i));
            if va != vb {
                return (va as i32) - (vb as i32);
            }
            i += 1;
        }
        0
    }

    // ============================================================================
    // Integer Division (ARM EABI — required on Cortex-M0+ / RP2040)
    // ============================================================================
    //
    // Cortex-M33 (RP2350) emits UDIV/SDIV instructions for variable-divisor
    // divisions and never calls these. Cortex-M0+ (RP2040) has no hardware
    // divide, so any non-constant divisor generates an ARM EABI library call.
    // PIC modules link against no standard library, so we must provide them.
    //
    // Pure bit-shift long-division: no further intrinsic calls, no recursion.

    /// Unsigned 32-bit division: returns n / d. Returns 0 if d == 0.
    #[no_mangle]
    pub unsafe extern "C" fn __aeabi_uidiv(n: u32, d: u32) -> u32 {
        if d == 0 {
            return 0;
        }
        let mut quotient = 0u32;
        let mut remainder = 0u32;
        let mut i = 32u32;
        while i > 0 {
            i -= 1;
            remainder = (remainder << 1) | ((n >> i) & 1);
            if remainder >= d {
                remainder -= d;
                quotient |= 1u32 << i;
            }
        }
        quotient
    }

    /// Unsigned division-and-remainder: quotient in low 32 bits (r0), remainder in high 32 bits (r1).
    #[no_mangle]
    pub unsafe extern "C" fn __aeabi_uidivmod(n: u32, d: u32) -> u64 {
        let q = __aeabi_uidiv(n, d);
        let r = n.wrapping_sub(q.wrapping_mul(d));
        (q as u64) | ((r as u64) << 32)
    }

    /// Signed 32-bit division: returns n / d (truncates toward zero). Returns 0 if d == 0.
    #[no_mangle]
    pub unsafe extern "C" fn __aeabi_idiv(n: i32, d: i32) -> i32 {
        if d == 0 {
            return 0;
        }
        let neg = (n < 0) != (d < 0);
        let un = if n < 0 {
            (n as u32).wrapping_neg()
        } else {
            n as u32
        };
        let ud = if d < 0 {
            (d as u32).wrapping_neg()
        } else {
            d as u32
        };
        let q = __aeabi_uidiv(un, ud);
        if neg {
            (q as i32).wrapping_neg()
        } else {
            q as i32
        }
    }

    /// Signed division-and-remainder: quotient in low 32 bits (r0), remainder in high 32 bits (r1).
    #[no_mangle]
    pub unsafe extern "C" fn __aeabi_idivmod(n: i32, d: i32) -> u64 {
        let q = __aeabi_idiv(n, d);
        let r = n.wrapping_sub(q.wrapping_mul(d));
        (q as u32 as u64) | ((r as u32 as u64) << 32)
    }

    // ============================================================================
    // 64-bit Integer Operations (ARM EABI — required on Cortex-M0+ / RP2040)
    // ============================================================================
    //
    // Cortex-M33 (RP2350) emits UMULL/SDIV/shift instructions natively; these
    // are never called there. Cortex-M0+ (RP2040) has no 64-bit multiply or
    // large-shift hardware, so variable-operand 64-bit ops become library calls.
    //
    // Functions use pairs of u32 parameters (matching ARM EABI r0:r1 convention)
    // so that the bodies contain only 32-bit arithmetic — avoiding any recursion.

    /// Helper: 32×32 → 64-bit unsigned multiply using 16-bit halves.
    /// Returns (lo32, hi32). All inner multiplications are 32-bit (MULS).
    #[inline(always)]
    fn umull32(a: u32, b: u32) -> (u32, u32) {
        let a_lo = a & 0xFFFF;
        let a_hi = a >> 16;
        let b_lo = b & 0xFFFF;
        let b_hi = b >> 16;

        let ll = a_lo * b_lo;
        let lh = a_lo * b_hi;
        let hl = a_hi * b_lo;
        let hh = a_hi * b_hi;

        let mid = lh.wrapping_add(hl);
        let mid_carry = if mid < lh { 1u32 } else { 0u32 };

        let mid_lo = mid << 16;
        let result_lo = ll.wrapping_add(mid_lo);
        let carry_lo = if result_lo < ll { 1u32 } else { 0u32 };

        let result_hi = hh
            .wrapping_add(mid >> 16)
            .wrapping_add(mid_carry << 16)
            .wrapping_add(carry_lo);

        (result_lo, result_hi)
    }

    /// 64-bit multiply (low 64 bits of the 128-bit product).
    /// ARM EABI: r0=a_lo, r1=a_hi, r2=b_lo, r3=b_hi → r0:r1 = result.
    #[no_mangle]
    pub unsafe extern "C" fn __aeabi_lmul(a_lo: u32, a_hi: u32, b_lo: u32, b_hi: u32) -> u64 {
        let (ll, lh) = umull32(a_lo, b_lo);
        // Cross terms only affect the high 32 bits of the 64-bit result
        let cross = a_lo
            .wrapping_mul(b_hi)
            .wrapping_add(a_hi.wrapping_mul(b_lo));
        let result_hi = lh.wrapping_add(cross);
        (ll as u64) | ((result_hi as u64) << 32)
    }

    /// 64-bit logical left shift.
    /// ARM EABI: r0=v_lo, r1=v_hi, r2=shift → r0:r1 = v << shift.
    #[no_mangle]
    pub unsafe extern "C" fn __aeabi_llsl(v_lo: u32, v_hi: u32, shift: u32) -> u64 {
        if shift >= 64 {
            return 0;
        }
        if shift == 0 {
            return (v_lo as u64) | ((v_hi as u64) << 32);
        }
        if shift >= 32 {
            let hi = v_lo << (shift - 32);
            return (hi as u64) << 32;
        }
        let hi = (v_hi << shift) | (v_lo >> (32 - shift));
        let lo = v_lo << shift;
        (lo as u64) | ((hi as u64) << 32)
    }

    /// 64-bit arithmetic right shift (sign-extending).
    /// ARM EABI: r0=v_lo, r1=v_hi, r2=shift → r0:r1 = v >> shift (signed).
    #[no_mangle]
    pub unsafe extern "C" fn __aeabi_lasr(v_lo: u32, v_hi: u32, shift: u32) -> u64 {
        let sign_fill = ((v_hi as i32) >> 31) as u32; // 0x00000000 or 0xFFFFFFFF
        if shift >= 64 {
            return (sign_fill as u64) | ((sign_fill as u64) << 32);
        }
        if shift == 0 {
            return (v_lo as u64) | ((v_hi as u64) << 32);
        }
        if shift >= 32 {
            let lo = ((v_hi as i32) >> (shift - 32)) as u32;
            return (lo as u64) | ((sign_fill as u64) << 32);
        }
        let lo = (v_lo >> shift) | (v_hi << (32 - shift));
        let hi = ((v_hi as i32) >> shift) as u32;
        (lo as u64) | ((hi as u64) << 32)
    }

    /// 64-bit logical right shift (zero-extending).
    /// ARM EABI: r0=v_lo, r1=v_hi, r2=shift → r0:r1 = v >> shift (unsigned).
    #[no_mangle]
    pub unsafe extern "C" fn __aeabi_llsr(v_lo: u32, v_hi: u32, shift: u32) -> u64 {
        if shift >= 64 {
            return 0;
        }
        if shift == 0 {
            return (v_lo as u64) | ((v_hi as u64) << 32);
        }
        if shift >= 32 {
            let lo = v_hi >> (shift - 32);
            return lo as u64;
        }
        let lo = (v_lo >> shift) | (v_hi << (32 - shift));
        let hi = v_hi >> shift;
        (lo as u64) | ((hi as u64) << 32)
    }

    /// Unsigned 64-bit divide, quotient and remainder.
    ///
    /// Restoring long division with the QUOTIENT ACCUMULATED IN THE DIVIDEND'S
    /// VACATED BITS. `n` and `r` form one 128-bit shift register: each pass
    /// shifts the pair left, so the bit leaving the top of `n` enters `r` and
    /// the quotient bit just decided enters the bottom of `n`. After 64 passes
    /// `n` holds the quotient and `r` the remainder. It calls nothing, which is
    /// what a PIC module needs: no `compiler_builtins`, no recursion.
    ///
    /// The point is REGISTER PRESSURE, on a Cortex-M0+ with eight usable low
    /// registers and no divide unit. The obvious form keeps the dividend, the
    /// divisor, a remainder and a quotient live at once: four 64-bit values,
    /// eight registers, before any temporary. That does not fit, so it spills
    /// and reloads every pass — around 132 instructions per pass, 54 of them
    /// `ldr`/`str`, over a 52-byte frame, which is spill-bound rather than
    /// arithmetic-bound. Folding the quotient into the dividend removes one of
    /// the four: three 64-bit values and the counter, seven registers, which
    /// fits.
    ///
    /// SIXTY-FOUR PASSES WHATEVER THE OPERANDS, deliberately. Aligning the
    /// divisor to the dividend's highest set bit would cut the count to the
    /// number of quotient bits that can exist — about 31 passes for a
    /// microsecond timestamp divided by 1000 — and it is left out anyway,
    /// because the pass count would then be a function of the operands and the
    /// time this routine takes would say something about the values it was
    /// given. The 32-bit `__aeabi_uidiv` above holds the same property, and
    /// phasor's softfloat states it outright for its own division loop. A
    /// side-channel property that two places in the tree maintain on purpose
    /// is not something to trade for speed in a third without asking. Likewise
    /// there is no `n < d` early exit: that one branch would leak the
    /// comparison.
    ///
    /// The gain is therefore all spill reduction — the larger of the two terms,
    /// and the one that costs no property.
    #[cfg(target_arch = "arm")]
    fn udivmod64(n: u64, d: u64) -> (u64, u64) {
        let mut n = n;
        let mut r = 0u64;
        let mut i = 64u32;
        while i > 0 {
            i -= 1;
            // Shift the 128-bit pair `r:n` left by one. `r` cannot lose a set
            // bit: the loop maintains `r < d`, and `r` only reaches the top of
            // its range once it has absorbed all 64 of `n`'s bits, by which
            // point no further shift happens.
            let carry = n >> 63;
            n <<= 1;
            r = (r << 1) | carry;
            if r >= d {
                r -= d;
                // The quotient bit, into the position `n` just vacated.
                n |= 1;
            }
        }
        (n, r)
    }

    /// Unsigned 64-bit division-and-remainder.
    ///
    /// AAPCS returns the quotient in `r0:r1` and the remainder in `r2:r3`,
    /// which is exactly how a `u128` return lowers — the same trick
    /// `__aeabi_uidivmod` uses one size down with `u64`. Writing it as two
    /// out-params would need an ABI the compiler does not emit calls for.
    ///
    /// Cortex-M33 and above have `UDIV` but still call this for 64-bit
    /// operands; Cortex-M0+ has no divide at all, so on RP2040 every `u64 /`
    /// and `u64 %` in module code lands here.
    ///
    /// Division by zero returns zero rather than trapping, matching the
    /// 32-bit helpers above — a PIC module has no unwinder and no handler to
    /// trap into, so a fault here is a silent lockup rather than a diagnosis.
    #[cfg(target_arch = "arm")]
    #[no_mangle]
    pub unsafe extern "C" fn __aeabi_uldivmod(n: u64, d: u64) -> u128 {
        if d == 0 {
            return 0;
        }
        let (quotient, remainder) = udivmod64(n, d);
        (quotient as u128) | ((remainder as u128) << 64)
    }

    /// Signed 64-bit division-and-remainder.
    ///
    /// Quotient truncates toward zero and the remainder takes the DIVIDEND's
    /// sign, which is what C and the EABI both require and what Rust's `%`
    /// expects: `(-7) % 2` is `-1`, not `1`. Getting that wrong produces
    /// arithmetic that is correct for positive inputs and silently wrong for
    /// negative ones — and chronicle's expression VM evaluates `int` as `i64`,
    /// so a negative sensor reading is an ordinary input, not an edge case.
    #[cfg(target_arch = "arm")]
    #[no_mangle]
    pub unsafe extern "C" fn __aeabi_ldivmod(n: i64, d: i64) -> u128 {
        if d == 0 {
            return 0;
        }
        let neg_quotient = (n < 0) != (d < 0);
        let un = if n < 0 {
            (n as u64).wrapping_neg()
        } else {
            n as u64
        };
        let ud = if d < 0 {
            (d as u64).wrapping_neg()
        } else {
            d as u64
        };
        let qr = __aeabi_uldivmod(un, ud);
        let q = qr as u64;
        let r = (qr >> 64) as u64;
        let q = if neg_quotient {
            (q as i64).wrapping_neg()
        } else {
            q as i64
        };
        let r = if n < 0 {
            (r as i64).wrapping_neg()
        } else {
            r as i64
        };
        (q as u64 as u128) | ((r as u64 as u128) << 64)
    }

    // ---- 128-bit division, AArch64 ----
    //
    // LLVM lowers `u128`/`i128` division and remainder differently by target.
    // On 32-bit Arm it expands them inline, so an RP module needs nothing here.
    // On AArch64 it calls `__udivti3`, `__umodti3`, `__divti3` and `__modti3`,
    // which a PIC module does not otherwise link — so without these the same
    // source links on an RP die and fails on BCM2712.
    //
    // The same restoring long division as `udivmod64`, widened: 128 passes
    // whatever the operands, the quotient accumulated in the dividend's vacated
    // bits, and no early exit, for the fixed-pass property the narrower helpers
    // keep. It uses only shifts, compares and subtraction on `u128`, which
    // AArch64 performs inline, so it cannot call itself. Division by zero
    // returns zero, matching the narrower helpers: a PIC module has no unwinder
    // and nothing to trap into.

    /// Unsigned 128-bit divide, quotient and remainder.
    #[cfg(target_arch = "aarch64")]
    fn udivmod128(n: u128, d: u128) -> (u128, u128) {
        let mut n = n;
        let mut r = 0u128;
        let mut i = 128u32;
        while i > 0 {
            i -= 1;
            // `r < d` holds at the top of every pass, and `r` reaches the top
            // of its range only once it has absorbed all 128 of `n`'s bits,
            // after which no further shift happens — so the shift below never
            // loses a set bit.
            let carry = n >> 127;
            n <<= 1;
            r = (r << 1) | carry;
            if r >= d {
                r -= d;
                n |= 1;
            }
        }
        (n, r)
    }

    #[cfg(target_arch = "aarch64")]
    #[no_mangle]
    pub extern "C" fn __udivti3(n: u128, d: u128) -> u128 {
        if d == 0 {
            return 0;
        }
        udivmod128(n, d).0
    }

    #[cfg(target_arch = "aarch64")]
    #[no_mangle]
    pub extern "C" fn __umodti3(n: u128, d: u128) -> u128 {
        if d == 0 {
            return 0;
        }
        udivmod128(n, d).1
    }

    /// Signed 128-bit divide, truncating toward zero. `i128::MIN / -1` wraps to
    /// `i128::MIN`, as `wrapping_div` does; the compiler's own overflow check,
    /// where it cannot prove the case away, runs before this is reached.
    #[cfg(target_arch = "aarch64")]
    #[no_mangle]
    pub extern "C" fn __divti3(n: i128, d: i128) -> i128 {
        if d == 0 {
            return 0;
        }
        let q = udivmod128(n.unsigned_abs(), d.unsigned_abs()).0 as i128;
        if (n < 0) != (d < 0) {
            q.wrapping_neg()
        } else {
            q
        }
    }

    /// Signed 128-bit remainder, taking the dividend's sign.
    #[cfg(target_arch = "aarch64")]
    #[no_mangle]
    pub extern "C" fn __modti3(n: i128, d: i128) -> i128 {
        if d == 0 {
            return 0;
        }
        let r = udivmod128(n.unsigned_abs(), d.unsigned_abs()).1 as i128;
        if n < 0 {
            r.wrapping_neg()
        } else {
            r
        }
    }
} // mod _pic_intrinsics — end of PIC-only block

// Exported so module code may call `__aeabi_memcpy` and the rest by name.
// Gated identically: on a hosted target the symbols do not exist.
#[cfg(any(target_os = "none", target_arch = "wasm32"))]
pub use _pic_intrinsics::*;
