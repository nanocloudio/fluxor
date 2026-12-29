//! The rows of a copied band, written by code that runs from RAM.
//!
//! Both cores fetch code through one flash cache, and a core whose code is
//! all cached still waits while the other's misses fill it: with core 0 in
//! cold code, a band copied by code in flash takes up to six times as long.
//! So the driver keeps the loop that writes a band in its own state and
//! runs it there, one call a band.
//!
//! An isolated module may not execute its state, and a build for another
//! core has no such loop: there the raster code in flash writes the rows,
//! the same bytes.

use fluxor_sdk::video::raster::{Picture, Rows};

/// The loop's room, in words.
const WORDS: usize = 72;

/// The loop as the state holds it.
#[repr(C)]
pub struct RamRows {
    code: [u32; WORDS],
    /// Words of `code` that hold the loop; 0 while rows are left to flash.
    len: u32,
}

/// `(picture, from, to)`: writes the picture's rows. `kx` is 1 to 4, `to`
/// starts on a word and `stride` is a multiple of [`BLOCK`].
#[cfg(all(target_arch = "arm", target_has_atomic = "32"))]
type Loop = unsafe extern "C" fn(*const Picture, *const u8, *mut u8);

/// Bytes a row is repeated by.
#[cfg(all(target_arch = "arm", target_has_atomic = "32"))]
const BLOCK: usize = 16;

#[cfg(all(target_arch = "arm", target_has_atomic = "32"))]
impl RamRows {
    /// Bring the loop into the state, if this module may execute it.
    ///
    /// # Safety
    /// `self` stays where it is for as long as it is used.
    pub unsafe fn load(&mut self) {
        let control: u32;
        core::arch::asm!("mrs {}, control", out(reg) control, options(nomem, nostack));
        // An isolated module runs unprivileged, its memory never executed.
        if control & 1 != 0 {
            return;
        }
        let (from, end): (*const u32, *const u32);
        // Every branch is inside the loop and no address is formed, so it
        // runs wherever it is copied to. r0 the picture, r1 the first texel
        // of the row, r2 the next pixel, r6 rows still to write, r7 rows
        // this row of texels still gives.
        core::arch::asm!(
            "adr {from}, 20f",
            "adr {end}, 29f",
            "b 29f",
            ".p2align 2",
            "20:",
            "push {{r4-r11, lr}}",
            "ldr r6, [r0, #{COUNT}]",
            "ldr r7, [r0, #{FIRST}]",
            // One row from its texels.
            "21:",
            "mov r9, r1",
            "ldrh r5, [r0, #{BORDER}]",
            "ldr r3, [r0, #{LEFT}]",
            "cbz r3, 31f",
            "30:",
            "strh r5, [r2], #2",
            "subs r3, r3, #1",
            "bne 30b",
            "31:",
            "ldr r8, [r0, #{KX}]",
            "ldr r10, [r0, #{TEXELS}]",
            "lsrs r3, r10, #1",
            "beq 40f",
            "cmp r8, #2",
            "beq 32f",
            "bhi 33f",
            // Two texels a, b as ab.
            "35:",
            "ldr r4, [r9], #4",
            "str r4, [r2], #4",
            "subs r3, r3, #1",
            "bne 35b",
            "b 40f",
            // aa bb.
            "32:",
            "ldr r4, [r9], #4",
            "uxth r11, r4",
            "orr r11, r11, r11, lsl #16",
            "str r11, [r2], #4",
            "lsr r12, r4, #16",
            "orr r12, r12, r12, lsl #16",
            "str r12, [r2], #4",
            "subs r3, r3, #1",
            "bne 32b",
            "b 40f",
            "33:",
            "cmp r8, #3",
            "bne 36f",
            // aa ab bb.
            "34:",
            "ldr r4, [r9], #4",
            "uxth r11, r4",
            "orr r11, r11, r11, lsl #16",
            "str r11, [r2], #4",
            "str r4, [r2], #4",
            "lsr r12, r4, #16",
            "orr r12, r12, r12, lsl #16",
            "str r12, [r2], #4",
            "subs r3, r3, #1",
            "bne 34b",
            "b 40f",
            // aa aa bb bb.
            "36:",
            "ldr r4, [r9], #4",
            "uxth r11, r4",
            "orr r11, r11, r11, lsl #16",
            "str r11, [r2], #4",
            "str r11, [r2], #4",
            "lsr r12, r4, #16",
            "orr r12, r12, r12, lsl #16",
            "str r12, [r2], #4",
            "str r12, [r2], #4",
            "subs r3, r3, #1",
            "bne 36b",
            // An odd last texel.
            "40:",
            "tst r10, #1",
            "beq 42f",
            "ldrh r4, [r9]",
            "41:",
            "strh r4, [r2], #2",
            "subs r8, r8, #1",
            "bne 41b",
            "42:",
            "ldr r3, [r0, #{RIGHT}]",
            "cbz r3, 44f",
            "43:",
            "strh r5, [r2], #2",
            "subs r3, r3, #1",
            "bne 43b",
            // The row again for each more its texels give.
            "44:",
            "ldr r8, [r0, #{STRIDE}]",
            "sub r9, r2, r8",
            "45:",
            "subs r6, r6, #1",
            "beq 28f",
            "subs r7, r7, #1",
            "beq 47f",
            "mov r3, r8",
            "46:",
            "ldmia r9!, {{r4, r5, r11, r12}}",
            "stmia r2!, {{r4, r5, r11, r12}}",
            "subs r3, r3, #16",
            "bne 46b",
            "b 45b",
            // The next row of texels.
            "47:",
            "ldr r3, [r0, #{FROM_STRIDE}]",
            "add r1, r1, r3",
            "ldr r7, [r0, #{KY}]",
            "b 21b",
            "28:",
            "pop {{r4-r11, pc}}",
            ".p2align 2",
            "29:",
            from = out(reg) from,
            end = out(reg) end,
            STRIDE = const core::mem::offset_of!(Picture, stride),
            FROM_STRIDE = const core::mem::offset_of!(Picture, from_stride),
            LEFT = const core::mem::offset_of!(Picture, left),
            TEXELS = const core::mem::offset_of!(Picture, texels),
            RIGHT = const core::mem::offset_of!(Picture, right),
            KX = const core::mem::offset_of!(Picture, kx),
            KY = const core::mem::offset_of!(Picture, ky),
            FIRST = const core::mem::offset_of!(Picture, first),
            COUNT = const core::mem::offset_of!(Picture, count),
            BORDER = const core::mem::offset_of!(Picture, border),
            options(nomem, nostack, preserves_flags),
        );
        let words = (end as usize).wrapping_sub(from as usize) / 4;
        if words > WORDS {
            return;
        }
        for (i, word) in self.code.iter_mut().enumerate().take(words) {
            *word = from.add(i).read();
        }
        core::arch::asm!("dsb", "isb", options(nostack, preserves_flags));
        self.len = words as u32;
    }
}

#[cfg(all(target_arch = "arm", target_has_atomic = "32"))]
impl Rows for RamRows {
    fn picture(&self, picture: &Picture, from: &[u8], to: &mut [u8]) -> bool {
        let shape = (1..=4).contains(&picture.kx)
            && picture.stride.is_multiple_of(BLOCK)
            && (to.as_ptr() as usize).is_multiple_of(4)
            && (picture.texels == 0 || (from.as_ptr() as usize).is_multiple_of(2));
        if self.len == 0 || !shape {
            return false;
        }
        // SAFETY: `load` put the loop there whole, and the address of Thumb
        // code has bit 0 set. `from` and `to` hold what the picture reads
        // and writes, and are apart, one borrowed mutably.
        unsafe {
            let run = core::mem::transmute::<usize, Loop>(self.code.as_ptr() as usize | 1);
            run(picture, from.as_ptr(), to.as_mut_ptr());
        }
        true
    }
}

#[cfg(not(all(target_arch = "arm", target_has_atomic = "32")))]
impl RamRows {
    /// Nothing to bring: every row is left to flash.
    ///
    /// # Safety
    /// None to keep.
    pub unsafe fn load(&mut self) {
        self.code = [0; WORDS];
        self.len = 0;
    }
}

#[cfg(not(all(target_arch = "arm", target_has_atomic = "32")))]
impl Rows for RamRows {
    fn picture(&self, _picture: &Picture, _from: &[u8], _to: &mut [u8]) -> bool {
        false
    }
}
