// ChaCha20-Poly1305 AEAD (RFC 8439)
// Pure Rust, PIC-safe.
//
// Constant-time on every target this tree builds for, with no
// target-feature gate: ChaCha20 is add-rotate-xor over a fixed
// schedule with no tables, Poly1305's final reduction selects between
// `h` and `h + 5` by arithmetic mask rather than a branch, and tag
// verification folds all 16 bytes before its single branch. No key,
// nonce or plaintext byte becomes a branch condition or a load address
// anywhere in this file. Message *length* is not hidden — it drives
// the block count, as it does for any stream cipher.
//
// This is the portable AEAD with no timing exposure; `aes_gcm.rs` is
// constant-time only on aarch64 targets built with `+aes`, and its
// GHASH is not constant-time even there.

/// ChaCha20 quarter round
use crate::crypto::zeroize::zeroize;

#[inline(always)]
pub fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(7);
}

/// Generate ChaCha20 keystream block
pub fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut state = [0u32; 16];
    // "expand 32-byte k"
    state[0] = 0x61707865;
    state[1] = 0x3320646e;
    state[2] = 0x79622d32;
    state[3] = 0x6b206574;
    // Key
    let mut i = 0;
    while i < 8 {
        state[4 + i] =
            u32::from_le_bytes([key[i * 4], key[i * 4 + 1], key[i * 4 + 2], key[i * 4 + 3]]);
        i += 1;
    }
    // Counter
    state[12] = counter;
    // Nonce
    state[13] = u32::from_le_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]);
    state[14] = u32::from_le_bytes([nonce[4], nonce[5], nonce[6], nonce[7]]);
    state[15] = u32::from_le_bytes([nonce[8], nonce[9], nonce[10], nonce[11]]);

    let initial = state;

    // 20 rounds (10 double rounds)
    let mut r = 0;
    while r < 10 {
        // Column rounds
        quarter_round(&mut state, 0, 4, 8, 12);
        quarter_round(&mut state, 1, 5, 9, 13);
        quarter_round(&mut state, 2, 6, 10, 14);
        quarter_round(&mut state, 3, 7, 11, 15);
        // Diagonal rounds
        quarter_round(&mut state, 0, 5, 10, 15);
        quarter_round(&mut state, 1, 6, 11, 12);
        quarter_round(&mut state, 2, 7, 8, 13);
        quarter_round(&mut state, 3, 4, 9, 14);
        r += 1;
    }

    // Add initial state
    i = 0;
    while i < 16 {
        state[i] = state[i].wrapping_add(initial[i]);
        i += 1;
    }

    // Serialize to bytes
    let mut out = [0u8; 64];
    i = 0;
    while i < 16 {
        let bytes = state[i].to_le_bytes();
        out[i * 4] = bytes[0];
        out[i * 4 + 1] = bytes[1];
        out[i * 4 + 2] = bytes[2];
        out[i * 4 + 3] = bytes[3];
        i += 1;
    }
    out
}

/// One-block ChaCha20 keystream via NEON: 4 row vectors, quarter-
/// round computed across all 4 columns simultaneously, diagonal
/// rounds use `vextq_u32` to rotate rows so diagonals line up as
/// columns. Bit-identical to the scalar `chacha20_block`.
#[cfg(target_arch = "aarch64")]
#[inline]
pub fn chacha20_block_neon(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    use core::arch::aarch64::{
        uint32x4_t, vaddq_u32, veorq_u32, vextq_u32, vld1q_u32, vld1q_u8, vorrq_u32, vqtbl1q_u8,
        vreinterpretq_u16_u32, vreinterpretq_u32_u16, vreinterpretq_u32_u8, vreinterpretq_u8_u32,
        vrev32q_u16, vshlq_n_u32, vshrq_n_u32, vst1q_u8,
    };
    // Per-rotate helpers — split because `vshlq_n_u32::<N>` is a const
    // generic and one fn per N keeps us away from `generic_const_exprs`.
    #[inline(always)]
    unsafe fn rotl12(v: uint32x4_t) -> uint32x4_t {
        // SAFETY: NEON intrinsics, always available on aarch64.
        unsafe { vorrq_u32(vshlq_n_u32::<12>(v), vshrq_n_u32::<20>(v)) }
    }
    #[inline(always)]
    unsafe fn rotl7(v: uint32x4_t) -> uint32x4_t {
        // SAFETY: NEON intrinsics, always available on aarch64.
        unsafe { vorrq_u32(vshlq_n_u32::<7>(v), vshrq_n_u32::<25>(v)) }
    }
    #[inline(always)]
    unsafe fn rotl16(v: uint32x4_t) -> uint32x4_t {
        // SAFETY: NEON intrinsics, always available on aarch64.
        unsafe { vreinterpretq_u32_u16(vrev32q_u16(vreinterpretq_u16_u32(v))) }
    }
    #[inline(always)]
    unsafe fn rotl8(v: uint32x4_t) -> uint32x4_t {
        // Byte-level permutation; faster than shift+or because the
        // lane width matches a single TBL lookup.
        const TBL: [u8; 16] = [3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14];
        // SAFETY: 16-byte aligned load from a 16-byte const; all TBL
        // indices in 0..16 so no zeroing in vqtbl1q_u8.
        unsafe {
            let t = vld1q_u8(TBL.as_ptr());
            vreinterpretq_u32_u8(vqtbl1q_u8(vreinterpretq_u8_u32(v), t))
        }
    }
    // Column-or-diagonal quarter-round on 4 row vectors in parallel.
    #[inline(always)]
    unsafe fn qr(a: &mut uint32x4_t, b: &mut uint32x4_t, c: &mut uint32x4_t, d: &mut uint32x4_t) {
        // SAFETY: pure NEON arithmetic; helpers each carry their
        // own SAFETY justification.
        unsafe {
            *a = vaddq_u32(*a, *b);
            *d = veorq_u32(*d, *a);
            *d = rotl16(*d);
            *c = vaddq_u32(*c, *d);
            *b = veorq_u32(*b, *c);
            *b = rotl12(*b);
            *a = vaddq_u32(*a, *b);
            *d = veorq_u32(*d, *a);
            *d = rotl8(*d);
            *c = vaddq_u32(*c, *d);
            *b = veorq_u32(*b, *c);
            *b = rotl7(*b);
        }
    }
    let mut out = [0u8; 64];
    // SAFETY: 16-byte vector loads from stack-resident arrays
    // (key: 32 B, row3 composite: 16 B); offsets stay in range.
    unsafe {
        let consts: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];
        let row0_init = vld1q_u32(consts.as_ptr());
        let row1_init = vld1q_u32(key.as_ptr() as *const u32);
        let row2_init = vld1q_u32(key.as_ptr().add(16) as *const u32);
        let row3_words: [u32; 4] = [
            counter,
            u32::from_le_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]),
            u32::from_le_bytes([nonce[4], nonce[5], nonce[6], nonce[7]]),
            u32::from_le_bytes([nonce[8], nonce[9], nonce[10], nonce[11]]),
        ];
        let row3_init = vld1q_u32(row3_words.as_ptr());

        let mut r0 = row0_init;
        let mut r1 = row1_init;
        let mut r2 = row2_init;
        let mut r3 = row3_init;

        // 20 rounds = 10 double rounds. Each double round does a
        // column quarter-round then a diagonal quarter-round.
        let mut i = 0;
        while i < 10 {
            // Column round: rows already line up as columns.
            qr(&mut r0, &mut r1, &mut r2, &mut r3);
            // Diagonalise: rotate row N left by N lanes so each
            // diagonal becomes a column.
            r1 = vextq_u32(r1, r1, 1);
            r2 = vextq_u32(r2, r2, 2);
            r3 = vextq_u32(r3, r3, 3);
            // Diagonal round on the rotated state.
            qr(&mut r0, &mut r1, &mut r2, &mut r3);
            // Undo the rotation so the state is back in row-major
            // form for the next column round.
            r1 = vextq_u32(r1, r1, 3);
            r2 = vextq_u32(r2, r2, 2);
            r3 = vextq_u32(r3, r3, 1);
            i += 1;
        }

        // Add initial state back per spec.
        r0 = vaddq_u32(r0, row0_init);
        r1 = vaddq_u32(r1, row1_init);
        r2 = vaddq_u32(r2, row2_init);
        r3 = vaddq_u32(r3, row3_init);

        // Serialise rows to 64-byte output buffer.
        vst1q_u8(out.as_mut_ptr(), vreinterpretq_u8_u32(r0));
        vst1q_u8(out.as_mut_ptr().add(16), vreinterpretq_u8_u32(r1));
        vst1q_u8(out.as_mut_ptr().add(32), vreinterpretq_u8_u32(r2));
        vst1q_u8(out.as_mut_ptr().add(48), vreinterpretq_u8_u32(r3));
    }
    out
}

/// Four ChaCha20 blocks at once via NEON: sixteen row vectors, each
/// holding one state word of the four blocks (lane `j` is block
/// `counter + j`), so a quarter round is four vector adds, xors and
/// rotates with no shuffling between the column and diagonal halves. The
/// keystream is transposed back to block order and XORed into `data`,
/// 256 bytes in place. Bit-identical to four calls of `chacha20_block`.
///
/// # Safety
/// `data` must be valid for 256 bytes of reads and writes.
#[cfg(target_arch = "aarch64")]
pub unsafe fn chacha20_xor4_neon(key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: *mut u8) {
    use core::arch::aarch64::{
        uint32x4_t, vaddq_u32, vdupq_n_u32, veorq_u32, vld1q_u32, vld1q_u8, vorrq_u32, vqtbl1q_u8,
        vreinterpretq_u16_u32, vreinterpretq_u32_u16, vreinterpretq_u32_u64, vreinterpretq_u32_u8,
        vreinterpretq_u64_u32, vreinterpretq_u8_u32, vrev32q_u16, vshlq_n_u32, vshrq_n_u32,
        vst1q_u8, vtrn1q_u32, vtrn1q_u64, vtrn2q_u32, vtrn2q_u64,
    };
    #[inline(always)]
    unsafe fn rotl12(v: uint32x4_t) -> uint32x4_t {
        // SAFETY: NEON intrinsics, always available on aarch64.
        unsafe { vorrq_u32(vshlq_n_u32::<12>(v), vshrq_n_u32::<20>(v)) }
    }
    #[inline(always)]
    unsafe fn rotl7(v: uint32x4_t) -> uint32x4_t {
        // SAFETY: NEON intrinsics, always available on aarch64.
        unsafe { vorrq_u32(vshlq_n_u32::<7>(v), vshrq_n_u32::<25>(v)) }
    }
    #[inline(always)]
    unsafe fn rotl16(v: uint32x4_t) -> uint32x4_t {
        // SAFETY: NEON intrinsics, always available on aarch64.
        unsafe { vreinterpretq_u32_u16(vrev32q_u16(vreinterpretq_u16_u32(v))) }
    }
    #[inline(always)]
    unsafe fn rotl8(v: uint32x4_t, tbl: core::arch::aarch64::uint8x16_t) -> uint32x4_t {
        // SAFETY: a byte permutation whose indices are all below 16.
        unsafe { vreinterpretq_u32_u8(vqtbl1q_u8(vreinterpretq_u8_u32(v), tbl)) }
    }
    /// One quarter round over the four blocks.
    #[inline(always)]
    unsafe fn qr(
        s: &mut [uint32x4_t; 16],
        a: usize,
        b: usize,
        c: usize,
        d: usize,
        tbl: core::arch::aarch64::uint8x16_t,
    ) {
        // SAFETY: pure NEON arithmetic on in-register vectors.
        unsafe {
            s[a] = vaddq_u32(s[a], s[b]);
            s[d] = veorq_u32(s[d], s[a]);
            s[d] = rotl16(s[d]);
            s[c] = vaddq_u32(s[c], s[d]);
            s[b] = veorq_u32(s[b], s[c]);
            s[b] = rotl12(s[b]);
            s[a] = vaddq_u32(s[a], s[b]);
            s[d] = veorq_u32(s[d], s[a]);
            s[d] = rotl8(s[d], tbl);
            s[c] = vaddq_u32(s[c], s[d]);
            s[b] = veorq_u32(s[b], s[c]);
            s[b] = rotl7(s[b]);
        }
    }
    /// XOR the words `w0..w3` of each block (one vector per word, a lane
    /// per block) into the data: a 4×4 transpose, then one 16-byte load,
    /// xor and store per block at byte offset `at` of its 64 bytes.
    #[inline(always)]
    unsafe fn xor_rows(
        w0: uint32x4_t,
        w1: uint32x4_t,
        w2: uint32x4_t,
        w3: uint32x4_t,
        data: *mut u8,
        at: usize,
    ) {
        // SAFETY: the caller's `data` is valid for 256 bytes; every
        // offset here is `at + 64·j + 16` ≤ 256 with `at ≤ 48`.
        unsafe {
            let t0 = vreinterpretq_u64_u32(vtrn1q_u32(w0, w1));
            let t1 = vreinterpretq_u64_u32(vtrn2q_u32(w0, w1));
            let t2 = vreinterpretq_u64_u32(vtrn1q_u32(w2, w3));
            let t3 = vreinterpretq_u64_u32(vtrn2q_u32(w2, w3));
            let b0 = vreinterpretq_u8_u32(vreinterpretq_u32_u64(vtrn1q_u64(t0, t2)));
            let b1 = vreinterpretq_u8_u32(vreinterpretq_u32_u64(vtrn1q_u64(t1, t3)));
            let b2 = vreinterpretq_u8_u32(vreinterpretq_u32_u64(vtrn2q_u64(t0, t2)));
            let b3 = vreinterpretq_u8_u32(vreinterpretq_u32_u64(vtrn2q_u64(t1, t3)));
            let p0 = data.add(at);
            let p1 = data.add(64 + at);
            let p2 = data.add(128 + at);
            let p3 = data.add(192 + at);
            vst1q_u8(p0, veorq_u8(vld1q_u8(p0), b0));
            vst1q_u8(p1, veorq_u8(vld1q_u8(p1), b1));
            vst1q_u8(p2, veorq_u8(vld1q_u8(p2), b2));
            vst1q_u8(p3, veorq_u8(vld1q_u8(p3), b3));
        }
    }
    use core::arch::aarch64::veorq_u8;

    const TBL: [u8; 16] = [3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14];
    // SAFETY: vector loads from stack arrays of the stated sizes; the data
    // accesses are the caller's 256-byte contract, delegated to `xor_rows`.
    unsafe {
        let tbl = vld1q_u8(TBL.as_ptr());
        let mut words = [0u32; 16];
        words[0] = 0x6170_7865;
        words[1] = 0x3320_646e;
        words[2] = 0x7962_2d32;
        words[3] = 0x6b20_6574;
        let mut i = 0;
        while i < 8 {
            words[4 + i] =
                u32::from_le_bytes([key[i * 4], key[i * 4 + 1], key[i * 4 + 2], key[i * 4 + 3]]);
            i += 1;
        }
        words[12] = counter;
        words[13] = u32::from_le_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]);
        words[14] = u32::from_le_bytes([nonce[4], nonce[5], nonce[6], nonce[7]]);
        words[15] = u32::from_le_bytes([nonce[8], nonce[9], nonce[10], nonce[11]]);
        let lanes: [u32; 4] = [0, 1, 2, 3];
        let mut init = [vdupq_n_u32(0); 16];
        i = 0;
        while i < 16 {
            init[i] = vdupq_n_u32(words[i]);
            i += 1;
        }
        init[12] = vaddq_u32(init[12], vld1q_u32(lanes.as_ptr()));
        let mut s = init;
        let mut r = 0;
        while r < 10 {
            qr(&mut s, 0, 4, 8, 12, tbl);
            qr(&mut s, 1, 5, 9, 13, tbl);
            qr(&mut s, 2, 6, 10, 14, tbl);
            qr(&mut s, 3, 7, 11, 15, tbl);
            qr(&mut s, 0, 5, 10, 15, tbl);
            qr(&mut s, 1, 6, 11, 12, tbl);
            qr(&mut s, 2, 7, 8, 13, tbl);
            qr(&mut s, 3, 4, 9, 14, tbl);
            r += 1;
        }
        i = 0;
        while i < 16 {
            s[i] = vaddq_u32(s[i], init[i]);
            i += 1;
        }
        xor_rows(s[0], s[1], s[2], s[3], data, 0);
        xor_rows(s[4], s[5], s[6], s[7], data, 16);
        xor_rows(s[8], s[9], s[10], s[11], data, 32);
        xor_rows(s[12], s[13], s[14], s[15], data, 48);
    }
}

/// XOR 64 bytes of keystream into `data` using NEON `eor` over four
/// 128-bit `q` registers. The scalar loop pegs at ~3 cycles/byte on
/// ARMv8; the NEON path is ~0.3 cycles/byte for the XOR proper
/// (same pattern as the NVMe NC→C memcpy fix), shifting the
/// bottleneck back onto `chacha20_block` itself which dominates
/// total runtime anyway. The block compute is unchanged — only the
/// per-byte XOR step is vectorised.
///
/// # Safety
/// Both pointers must reference 64 valid bytes. They may alias —
/// `ldp` / `stp` against the same address sequence is well-defined
/// when the data window is identical.
#[cfg(target_arch = "aarch64")]
#[inline(always)]
pub unsafe fn xor_64_neon(keystream: *const u8, data: *mut u8) {
    core::arch::asm!(
        "ldp q0, q1, [{ks}]",
        "ldp q2, q3, [{ks}, #32]",
        "ldp q4, q5, [{dst}]",
        "ldp q6, q7, [{dst}, #32]",
        "eor v4.16b, v4.16b, v0.16b",
        "eor v5.16b, v5.16b, v1.16b",
        "eor v6.16b, v6.16b, v2.16b",
        "eor v7.16b, v7.16b, v3.16b",
        "stp q4, q5, [{dst}]",
        "stp q6, q7, [{dst}, #32]",
        ks = in(reg) keystream,
        dst = in(reg) data,
        out("v0") _, out("v1") _, out("v2") _, out("v3") _,
        out("v4") _, out("v5") _, out("v6") _, out("v7") _,
    );
}

/// ChaCha20 encrypt/decrypt (XOR keystream). On aarch64 the keystream is
/// generated four blocks at a time (`chacha20_xor4_neon`) while 256 bytes
/// remain, then one block at a time, both halves vectorised; on other
/// targets the scalar path is used. Every path produces the RFC 8439
/// keystream byte for byte.
pub fn chacha20_xor(key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    let mut ctr = counter;
    let mut offset = 0;
    #[cfg(target_arch = "aarch64")]
    while data.len() - offset >= 256 {
        // SAFETY: `data[offset..offset + 256]` is in bounds by the loop
        // guard.
        unsafe {
            chacha20_xor4_neon(key, ctr, nonce, data.as_mut_ptr().add(offset));
        }
        offset += 256;
        ctr += 4;
    }
    while offset < data.len() {
        #[cfg(target_arch = "aarch64")]
        let block = chacha20_block_neon(key, ctr, nonce);
        #[cfg(not(target_arch = "aarch64"))]
        let block = chacha20_block(key, ctr, nonce);
        let remain = data.len() - offset;
        // Full 64-byte block + aarch64 → NEON eor. Tail bytes
        // (< 64 remaining) take the scalar path so we don't read
        // past the data slice.
        #[cfg(target_arch = "aarch64")]
        {
            if remain >= 64 {
                // SAFETY: `block` is a fixed 64-byte stack buffer; the
                // `remain >= 64` guard and `offset` accounting ensure the
                // `data[offset..offset+64]` slice is in-bounds.
                unsafe {
                    xor_64_neon(block.as_ptr(), data.as_mut_ptr().add(offset));
                }
                offset += 64;
                ctr += 1;
                continue;
            }
        }
        let take = if remain < 64 { remain } else { 64 };
        let mut j = 0;
        while j < take {
            data[offset + j] ^= block[j];
            j += 1;
        }
        offset += take;
        ctr += 1;
    }
}

/// Polymorphic ChaCha20 block — dispatches to the NEON path on
/// aarch64 and the scalar path everywhere else. The Poly1305 key
/// derivation in `chacha20_poly1305_*` calls this directly (one
/// 64-byte block, no XOR), so keeping a single dispatch helper avoids
/// having every call site repeat the `cfg(target_arch)` pair.
#[inline]
pub fn chacha20_block_dispatch(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    #[cfg(target_arch = "aarch64")]
    {
        chacha20_block_neon(key, counter, nonce)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        chacha20_block(key, counter, nonce)
    }
}

// ============================================================================
// Poly1305 MAC (RFC 8439 Section 2.5)
// ============================================================================

/// Poly1305 over `2^130 - 5`. On 64-bit targets the key and accumulator
/// are three limbs of 44, 44 and 42 bits multiplied as `u128` products; on
/// 32-bit targets five 26-bit limbs with `u64` products. Both carry chains
/// are straight-line with fixed trip counts.
pub struct Poly1305 {
    /// Clamped key `r`.
    #[cfg(target_pointer_width = "64")]
    pub r: [u64; 3],
    /// `20·r1`, `20·r2`: the folded upper limbs (`2^132 ≡ 20`).
    #[cfg(target_pointer_width = "64")]
    pub s: [u64; 2],
    /// Accumulator.
    #[cfg(target_pointer_width = "64")]
    pub h: [u64; 3],
    /// Clamped key `r`.
    #[cfg(not(target_pointer_width = "64"))]
    pub r: [u32; 5],
    /// Accumulator.
    #[cfg(not(target_pointer_width = "64"))]
    pub h: [u32; 5],
    /// One-time pad `s`.
    pub pad: [u32; 4],
    /// Partial block buffer.
    pub buf: [u8; 16],
    pub buf_len: usize,
}

impl Drop for Poly1305 {
    fn drop(&mut self) {
        let mut i = 0;
        while i < self.r.len() {
            // SAFETY: volatile stores into owned array slots.
            unsafe {
                core::ptr::write_volatile(&mut self.r[i], 0);
                core::ptr::write_volatile(&mut self.h[i], 0);
            }
            i += 1;
        }
        #[cfg(target_pointer_width = "64")]
        {
            // SAFETY: volatile stores into owned array slots.
            unsafe {
                core::ptr::write_volatile(&mut self.s[0], 0);
                core::ptr::write_volatile(&mut self.s[1], 0);
            }
        }
        i = 0;
        while i < 4 {
            // SAFETY: volatile store into an owned array slot.
            unsafe { core::ptr::write_volatile(&mut self.pad[i], 0) };
            i += 1;
        }
        zeroize(&mut self.buf);
    }
}

#[cfg(target_pointer_width = "64")]
const POLY_MASK44: u64 = (1 << 44) - 1;
#[cfg(target_pointer_width = "64")]
const POLY_MASK42: u64 = (1 << 42) - 1;

impl Poly1305 {
    /// No key in hand: every byte zero, so a holder that resets to it keeps
    /// nothing of the last key it held.
    #[cfg(target_pointer_width = "64")]
    pub const fn empty() -> Self {
        Self {
            r: [0; 3],
            s: [0; 2],
            h: [0; 3],
            pad: [0; 4],
            buf: [0; 16],
            buf_len: 0,
        }
    }

    /// No key in hand: every byte zero, so a holder that resets to it keeps
    /// nothing of the last key it held.
    #[cfg(not(target_pointer_width = "64"))]
    pub const fn empty() -> Self {
        Self {
            r: [0; 5],
            h: [0; 5],
            pad: [0; 4],
            buf: [0; 16],
            buf_len: 0,
        }
    }

    #[cfg(target_pointer_width = "64")]
    pub fn new(key: &[u8; 32]) -> Self {
        let t0 = u64::from_le_bytes([
            key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7],
        ]);
        let t1 = u64::from_le_bytes([
            key[8], key[9], key[10], key[11], key[12], key[13], key[14], key[15],
        ]);
        // `r` clamped (RFC 8439 §2.5) and split into 44, 44 and 42 bits.
        let r0 = t0 & 0x0ffc_0fff_ffff;
        let r1 = ((t0 >> 44) | (t1 << 20)) & 0x0fff_ffc0_ffff;
        let r2 = (t1 >> 24) & 0x000f_ffff_fc0f;
        Self {
            r: [r0, r1, r2],
            s: [r1 * 20, r2 * 20],
            h: [0; 3],
            pad: [
                u32::from_le_bytes([key[16], key[17], key[18], key[19]]),
                u32::from_le_bytes([key[20], key[21], key[22], key[23]]),
                u32::from_le_bytes([key[24], key[25], key[26], key[27]]),
                u32::from_le_bytes([key[28], key[29], key[30], key[31]]),
            ],
            buf: [0; 16],
            buf_len: 0,
        }
    }

    #[cfg(not(target_pointer_width = "64"))]
    pub fn new(key: &[u8; 32]) -> Self {
        // r = key[0..16] with clamping
        let t0 = u32::from_le_bytes([key[0], key[1], key[2], key[3]]);
        let t1 = u32::from_le_bytes([key[4], key[5], key[6], key[7]]);
        let t2 = u32::from_le_bytes([key[8], key[9], key[10], key[11]]);
        let t3 = u32::from_le_bytes([key[12], key[13], key[14], key[15]]);

        Self {
            r: [
                t0 & 0x03ff_ffff,
                ((t0 >> 26) | (t1 << 6)) & 0x03ff_ff03,
                ((t1 >> 20) | (t2 << 12)) & 0x03ff_c0ff,
                ((t2 >> 14) | (t3 << 18)) & 0x03f0_3fff,
                (t3 >> 8) & 0x000f_ffff,
            ],
            h: [0; 5],
            pad: [
                u32::from_le_bytes([key[16], key[17], key[18], key[19]]),
                u32::from_le_bytes([key[20], key[21], key[22], key[23]]),
                u32::from_le_bytes([key[24], key[25], key[26], key[27]]),
                u32::from_le_bytes([key[28], key[29], key[30], key[31]]),
            ],
            buf: [0; 16],
            buf_len: 0,
        }
    }

    /// Fold one 16-byte block into the accumulator; `hibit` is the
    /// `2^128` bit, set for every block but a final partial one.
    #[cfg(target_pointer_width = "64")]
    pub fn block(&mut self, msg: &[u8; 16], hibit: u32) {
        let t0 = u64::from_le_bytes([
            msg[0], msg[1], msg[2], msg[3], msg[4], msg[5], msg[6], msg[7],
        ]);
        let t1 = u64::from_le_bytes([
            msg[8], msg[9], msg[10], msg[11], msg[12], msg[13], msg[14], msg[15],
        ]);
        let mut h0 = self.h[0];
        let mut h1 = self.h[1];
        let mut h2 = self.h[2];
        h0 += t0 & POLY_MASK44;
        h1 += ((t0 >> 44) | (t1 << 20)) & POLY_MASK44;
        h2 += ((t1 >> 24) & POLY_MASK42) | ((hibit as u64) << 40);

        let r0 = self.r[0] as u128;
        let r1 = self.r[1] as u128;
        let r2 = self.r[2] as u128;
        let s1 = self.s[0] as u128;
        let s2 = self.s[1] as u128;
        let (h0w, h1w, h2w) = (h0 as u128, h1 as u128, h2 as u128);
        let d0 = h0w * r0 + h1w * s2 + h2w * s1;
        let d1 = h0w * r1 + h1w * r0 + h2w * s2;
        let d2 = h0w * r2 + h1w * r1 + h2w * r0;

        let c = (d0 >> 44) as u64;
        h0 = (d0 as u64) & POLY_MASK44;
        let d1 = d1 + c as u128;
        let c = (d1 >> 44) as u64;
        h1 = (d1 as u64) & POLY_MASK44;
        let d2 = d2 + c as u128;
        let c = (d2 >> 42) as u64;
        h2 = (d2 as u64) & POLY_MASK42;
        h0 += c * 5;
        let c = h0 >> 44;
        h0 &= POLY_MASK44;
        h1 += c;

        self.h[0] = h0;
        self.h[1] = h1;
        self.h[2] = h2;
    }

    /// Fold one 16-byte block into the accumulator; `hibit` is the
    /// `2^128` bit, set for every block but a final partial one.
    #[cfg(not(target_pointer_width = "64"))]
    pub fn block(&mut self, msg: &[u8; 16], hibit: u32) {
        let r0 = self.r[0] as u64;
        let r1 = self.r[1] as u64;
        let r2 = self.r[2] as u64;
        let r3 = self.r[3] as u64;
        let r4 = self.r[4] as u64;

        let s1 = r1 * 5;
        let s2 = r2 * 5;
        let s3 = r3 * 5;
        let s4 = r4 * 5;

        let mut h0 = self.h[0] as u64;
        let mut h1 = self.h[1] as u64;
        let mut h2 = self.h[2] as u64;
        let mut h3 = self.h[3] as u64;
        let mut h4 = self.h[4] as u64;

        let t0 = u32::from_le_bytes([msg[0], msg[1], msg[2], msg[3]]);
        let t1 = u32::from_le_bytes([msg[4], msg[5], msg[6], msg[7]]);
        let t2 = u32::from_le_bytes([msg[8], msg[9], msg[10], msg[11]]);
        let t3 = u32::from_le_bytes([msg[12], msg[13], msg[14], msg[15]]);

        h0 += (t0 as u64) & 0x03ff_ffff;
        h1 += (((t0 >> 26) | (t1 << 6)) as u64) & 0x03ff_ffff;
        h2 += (((t1 >> 20) | (t2 << 12)) as u64) & 0x03ff_ffff;
        h3 += (((t2 >> 14) | (t3 << 18)) as u64) & 0x03ff_ffff;
        h4 += ((t3 >> 8) as u64) | ((hibit as u64) << 24);

        let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        let d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        let d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        let d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

        let mut c: u64;
        c = d0 >> 26;
        h0 = d0 & 0x03ff_ffff;
        let d1 = d1 + c;
        c = d1 >> 26;
        h1 = d1 & 0x03ff_ffff;
        let d2 = d2 + c;
        c = d2 >> 26;
        h2 = d2 & 0x03ff_ffff;
        let d3 = d3 + c;
        c = d3 >> 26;
        h3 = d3 & 0x03ff_ffff;
        let d4 = d4 + c;
        c = d4 >> 26;
        h4 = d4 & 0x03ff_ffff;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x03ff_ffff;
        h1 += c;

        self.h[0] = h0 as u32;
        self.h[1] = h1 as u32;
        self.h[2] = h2 as u32;
        self.h[3] = h3 as u32;
        self.h[4] = h4 as u32;
    }

    pub fn update(&mut self, data: &[u8]) {
        let mut offset = 0;

        // Fill partial buffer first
        if self.buf_len > 0 {
            let space = 16 - self.buf_len;
            let take = if data.len() < space {
                data.len()
            } else {
                space
            };
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            offset = take;
            if self.buf_len == 16 {
                let buf = self.buf;
                self.block(&buf, 1);
                self.buf_len = 0;
            }
        }

        // Process full blocks
        while offset + 16 <= data.len() {
            let mut m = [0u8; 16];
            m.copy_from_slice(&data[offset..offset + 16]);
            self.block(&m, 1);
            offset += 16;
        }

        // Buffer remainder
        if offset < data.len() {
            let remain = data.len() - offset;
            self.buf[..remain].copy_from_slice(&data[offset..]);
            self.buf_len = remain;
        }
    }

    /// The tag: the fully reduced accumulator plus the pad, mod `2^128`.
    /// The reduction selects between `h` and `h - (2^130 - 5)` by mask.
    pub fn finalize(mut self) -> [u8; 16] {
        // Flush partial buffer
        if self.buf_len > 0 {
            let mut last = [0u8; 16];
            last[..self.buf_len].copy_from_slice(&self.buf[..self.buf_len]);
            last[self.buf_len] = 0x01;
            self.block(&last, 0);
        }
        let (f0, f1) = self.reduced_pair();

        // Add pad
        let pad_lo = (self.pad[0] as u64) | ((self.pad[1] as u64) << 32);
        let pad_hi = (self.pad[2] as u64) | ((self.pad[3] as u64) << 32);
        let (lo, carry) = f0.overflowing_add(pad_lo);
        let hi = f1.wrapping_add(pad_hi).wrapping_add(carry as u64);

        let mut tag = [0u8; 16];
        tag[..8].copy_from_slice(&lo.to_le_bytes());
        tag[8..].copy_from_slice(&hi.to_le_bytes());
        tag
    }

    /// The accumulator fully reduced below `2^130 - 5`, as its low and
    /// high 64 bits (the bits above 128 dropped, as the tag drops them).
    #[cfg(target_pointer_width = "64")]
    fn reduced_pair(&self) -> (u64, u64) {
        let mut h0 = self.h[0];
        let mut h1 = self.h[1];
        let mut h2 = self.h[2];

        // Full carry.
        let mut c = h1 >> 44;
        h1 &= POLY_MASK44;
        h2 += c;
        c = h2 >> 42;
        h2 &= POLY_MASK42;
        h0 += c * 5;
        c = h0 >> 44;
        h0 &= POLY_MASK44;
        h1 += c;
        c = h1 >> 44;
        h1 &= POLY_MASK44;
        h2 += c;
        c = h2 >> 42;
        h2 &= POLY_MASK42;
        h0 += c * 5;
        c = h0 >> 44;
        h0 &= POLY_MASK44;
        h1 += c;

        // g = h - (2^130 - 5) = h + 5 - 2^130.
        let mut g0 = h0.wrapping_add(5);
        c = g0 >> 44;
        g0 &= POLY_MASK44;
        let mut g1 = h1.wrapping_add(c);
        c = g1 >> 44;
        g1 &= POLY_MASK44;
        let g2 = h2.wrapping_add(c).wrapping_sub(1 << 42);

        // Select g where it did not go negative, else h.
        let mask = (g2 >> 63).wrapping_sub(1);
        let nmask = !mask;
        h0 = (h0 & nmask) | (g0 & mask);
        h1 = (h1 & nmask) | (g1 & mask);
        h2 = (h2 & nmask) | (g2 & mask);

        (h0 | (h1 << 44), (h1 >> 20) | (h2 << 24))
    }

    /// The accumulator fully reduced below `2^130 - 5`, as its low and
    /// high 64 bits (the bits above 128 dropped, as the tag drops them).
    #[cfg(not(target_pointer_width = "64"))]
    fn reduced_pair(&self) -> (u64, u64) {
        let mut h0 = self.h[0] as u64;
        let mut h1 = self.h[1] as u64;
        let mut h2 = self.h[2] as u64;
        let mut h3 = self.h[3] as u64;
        let mut h4 = self.h[4] as u64;

        let mut c: u64;
        c = h1 >> 26;
        h1 &= 0x03ff_ffff;
        h2 += c;
        c = h2 >> 26;
        h2 &= 0x03ff_ffff;
        h3 += c;
        c = h3 >> 26;
        h3 &= 0x03ff_ffff;
        h4 += c;
        c = h4 >> 26;
        h4 &= 0x03ff_ffff;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x03ff_ffff;
        h1 += c;

        // Compute h + -(2^130 - 5)
        let mut g0 = h0.wrapping_add(5);
        c = g0 >> 26;
        g0 &= 0x03ff_ffff;
        let mut g1 = h1.wrapping_add(c);
        c = g1 >> 26;
        g1 &= 0x03ff_ffff;
        let mut g2 = h2.wrapping_add(c);
        c = g2 >> 26;
        g2 &= 0x03ff_ffff;
        let mut g3 = h3.wrapping_add(c);
        c = g3 >> 26;
        g3 &= 0x03ff_ffff;
        let mut g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

        // Select h or g (constant time)
        let mask = (g4 >> 63).wrapping_sub(1); // 0 if g4 negative, 0xFFFF.. if positive
        g0 &= mask;
        g1 &= mask;
        g2 &= mask;
        g3 &= mask;
        g4 &= mask;
        let nmask = !mask;
        h0 = (h0 & nmask) | g0;
        h1 = (h1 & nmask) | g1;
        h2 = (h2 & nmask) | g2;
        h3 = (h3 & nmask) | g3;
        h4 = (h4 & nmask) | g4;

        // Reassemble into 4 x 32-bit (must mask to 32 bits since h[] are u64)
        let f0 = (h0 | (h1 << 26)) & 0xFFFFFFFF;
        let f1 = ((h1 >> 6) | (h2 << 20)) & 0xFFFFFFFF;
        let f2 = ((h2 >> 12) | (h3 << 14)) & 0xFFFFFFFF;
        let f3 = ((h3 >> 18) | (h4 << 8)) & 0xFFFFFFFF;
        (f0 | (f1 << 32), f2 | (f3 << 32))
    }
}

// ============================================================================
// ChaCha20-Poly1305 AEAD (RFC 8439 Section 2.8)
// ============================================================================

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;

/// The instructions a whole [`chacha20_poly1305_encrypt`] or
/// [`chacha20_poly1305_decrypt`] of a TLS record executes, as measured under
/// QEMU `-icount` with each figure at most 10% above it: the one-time key,
/// the five-byte header into the MAC, the lengths and the tag (`BASE`), and
/// every 64 bytes of text keyed and authenticated (`BLOCK`). Cortex-M33
/// (thumbv8m.main) figures, and Cortex-M0 (thumbv6m) figures; cores that do
/// the work whole spend an unbounded meter and never read them.
pub mod record_cost {
    #[cfg(not(all(target_arch = "arm", not(target_has_atomic = "ptr"))))]
    mod figures {
        pub const BASE: u32 = 3_200;
        pub const BLOCK: u32 = 3_400;
    }
    #[cfg(all(target_arch = "arm", not(target_has_atomic = "ptr")))]
    mod figures {
        pub const BASE: u32 = 7_800;
        pub const BLOCK: u32 = 9_500;
    }
    pub use figures::*;

    /// A seal or an open of `text` bytes (the record's protected text, its
    /// content type included, its tag not).
    pub const fn of(text: usize) -> u32 {
        BASE + ((text as u32 + 63) >> 6) * BLOCK
    }
}

/// Encrypt in-place and produce authentication tag.
/// `data` contains plaintext; on return contains ciphertext.
/// Returns 16-byte tag.
pub fn chacha20_poly1305_encrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    data: &mut [u8],
) -> [u8; 16] {
    // Generate Poly1305 one-time key (counter=0)
    let poly_key_block = chacha20_block_dispatch(key, 0, nonce);
    let mut poly_key = [0u8; 32];
    // SAFETY: pointer arithmetic over the 64-byte ChaCha20 state and the
    // caller-supplied input/output buffers; offsets stay within the
    // documented length.
    unsafe {
        core::ptr::copy_nonoverlapping(poly_key_block.as_ptr(), poly_key.as_mut_ptr(), 32);
    }

    // Encrypt plaintext (counter starts at 1)
    chacha20_xor(key, 1, nonce, data);

    // Compute tag over: aad || pad || ciphertext || pad || aad_len(8) || ct_len(8)
    let mut mac = Poly1305::new(&poly_key);
    mac.update(aad);
    // Pad AAD to 16-byte boundary
    let aad_pad = (16 - (aad.len() % 16)) % 16;
    if aad_pad > 0 {
        let zeros = [0u8; 16];
        mac.update(&zeros[..aad_pad]);
    }
    mac.update(data);
    let ct_pad = (16 - (data.len() % 16)) % 16;
    if ct_pad > 0 {
        let zeros = [0u8; 16];
        mac.update(&zeros[..ct_pad]);
    }
    // Lengths (little-endian u64)
    let mut lens = [0u8; 16];
    // SAFETY: pointer arithmetic over the 64-byte ChaCha20 state and the
    // caller-supplied input/output buffers; offsets stay within the
    // documented length.
    unsafe {
        let a = (aad.len() as u64).to_le_bytes();
        let d = (data.len() as u64).to_le_bytes();
        core::ptr::copy_nonoverlapping(a.as_ptr(), lens.as_mut_ptr(), 8);
        core::ptr::copy_nonoverlapping(d.as_ptr(), lens.as_mut_ptr().add(8), 8);
    }
    mac.update(&lens);

    let tag = mac.finalize();
    // Zeroise Poly1305 one-time key.
    zeroize(&mut poly_key);
    tag
}

/// Decrypt in-place. Returns true if tag is valid, false otherwise.
/// `data` contains ciphertext; on return contains plaintext (only if valid).
pub fn chacha20_poly1305_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    data: &mut [u8],
    tag: &[u8; 16],
) -> bool {
    // Generate Poly1305 one-time key
    let poly_key_block = chacha20_block_dispatch(key, 0, nonce);
    let mut poly_key = [0u8; 32];
    // SAFETY: pointer arithmetic over the 64-byte ChaCha20 state and the
    // caller-supplied input/output buffers; offsets stay within the
    // documented length.
    unsafe {
        core::ptr::copy_nonoverlapping(poly_key_block.as_ptr(), poly_key.as_mut_ptr(), 32);
    }

    // Verify tag BEFORE decrypting (ciphertext is what's authenticated)
    let mut mac = Poly1305::new(&poly_key);
    mac.update(aad);
    let aad_pad = (16 - (aad.len() % 16)) % 16;
    if aad_pad > 0 {
        mac.update(&[0u8; 16][..aad_pad]);
    }
    mac.update(data);
    let ct_pad = (16 - (data.len() % 16)) % 16;
    if ct_pad > 0 {
        mac.update(&[0u8; 16][..ct_pad]);
    }
    let mut lens = [0u8; 16];
    // SAFETY: pointer arithmetic over the 64-byte ChaCha20 state and the
    // caller-supplied input/output buffers; offsets stay within the
    // documented length.
    unsafe {
        let a = (aad.len() as u64).to_le_bytes();
        let d = (data.len() as u64).to_le_bytes();
        core::ptr::copy_nonoverlapping(a.as_ptr(), lens.as_mut_ptr(), 8);
        core::ptr::copy_nonoverlapping(d.as_ptr(), lens.as_mut_ptr().add(8), 8);
    }
    mac.update(&lens);

    let computed_tag = mac.finalize();

    // Constant-time comparison
    let mut diff = 0u8;
    let mut i = 0;
    while i < 16 {
        diff |= computed_tag[i] ^ tag[i];
        i += 1;
    }

    if diff != 0 {
        return false;
    }

    // Zeroise Poly1305 one-time key.
    zeroize(&mut poly_key);

    // Decrypt
    chacha20_xor(key, 1, nonce, data);
    true
}
