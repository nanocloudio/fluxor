// AES-128/256-GCM AEAD
// Pure Rust, no_std.
//
// # Timing exposure
//
// Three implementations of the block cipher and of GHASH stand behind one
// interface. Which one a build carries is its target's:
//
// - **The AES instructions**, where `target_feature = "aes"` is set on
//   aarch64 (the bcm2712 module build, and every build for the aarch64
//   process-host triple): the block cipher runs on AESE/AESMC, the key
//   schedule's SubWord on AESE against a zero key, and GHASH on
//   PMULL/PMULL2 with a Karatsuba product and one Montgomery reduction per
//   group of blocks.
// - **The bitsliced cipher** (`aes_ct.rs`), on every other target but the
//   two below: rp2350, x86-64 hosts, aarch64 without the extension. The
//   S-box is a circuit over whole words, and GHASH multiplies integers
//   whose carries cannot meet.
// - **The table-driven cipher**, on rp2040 and wasm32. `sub_bytes` and the
//   key schedule index the 256-byte `SBOX` with a byte of the AES state or
//   of a round key; the state is a function of the secret key, so the
//   address of every S-box load is secret-dependent. An adversary who can
//   observe the cache footprint of this code can recover the key by the
//   standard cache-timing attack on table-driven AES. The table living in
//   `.rodata` bounds nothing here: read-only memory is cached like any
//   other. GHASH there is branchless: the accumulator bit and the reduction
//   carry are widened to masks over a fixed 128-iteration schedule, so the
//   GHASH subkey `H` (`AES_K(0^128)`, whose recovery is a tag-forgery
//   capability) drives neither control flow nor a load address. Neither
//   target offers an AES suite; what they encrypt with it (QUIC's Initial
//   packets) is under keys an onlooker derives too.
//
// On the first two no secret byte selects a load address or a branch, and
// `AES_IS_CONSTANT_TIME` says so.
//
// `target_feature = "aes"` comes from the build: `tools/src/modules_build.rs`
// appends `-C target-feature=+aes,+sha2,+neon` for bcm2712, and
// `.cargo/config.toml` carries the same flags for the process host. rustc
// does not infer the build host's CPU features without
// `-C target-cpu=native`.
//
// Key material lives in `AesKey`, `GhashKey`, `AesGcm` and `Aes128Hp`.
// They are plain `Copy` values so a holder may keep them beside the raw
// key and copy them with it; the holder wipes them with `wipe()` (or by
// overwriting with `zeroed()`) when it retires the key.

use crate::crypto::zeroize::zeroize;

/// The block cipher's key schedule: the bitsliced cipher's.
#[cfg(not(any(
    all(target_arch = "aarch64", target_feature = "aes"),
    target_arch = "wasm32",
    all(target_arch = "arm", not(target_has_atomic = "ptr"))
)))]
pub use crate::crypto::aes_ct::AesCtKey as AesKey;
#[cfg(any(
    all(target_arch = "aarch64", target_feature = "aes"),
    target_arch = "wasm32",
    all(target_arch = "arm", not(target_has_atomic = "ptr"))
))]
pub use bytes::*;

/// Advance the 32-bit big-endian counter in `ctr[12..16]`.
#[inline(always)]
pub fn inc_counter(ctr: &mut [u8; 16]) {
    let c = u32::from_be_bytes([ctr[12], ctr[13], ctr[14], ctr[15]]).wrapping_add(1);
    let b = c.to_be_bytes();
    ctr[12] = b[0];
    ctr[13] = b[1];
    ctr[14] = b[2];
    ctr[15] = b[3];
}

#[inline(always)]
pub fn xor_block(a: &mut [u8; 16], b: &[u8; 16]) {
    let mut i = 0;
    while i < 16 {
        a[i] ^= b[i];
        i += 1;
    }
}

// ============================================================================
// AES over bytes: the schedule both the AES instructions and the table-driven
// cipher take, and that cipher.
// ============================================================================
#[cfg(any(
    all(target_arch = "aarch64", target_feature = "aes"),
    target_arch = "wasm32",
    all(target_arch = "arm", not(target_has_atomic = "ptr"))
))]
mod bytes {
    use super::xor_block;
    use crate::crypto::zeroize::zeroize;

    // AES S-box (256 bytes, const — placed in .rodata, safe for PIC)
    pub const SBOX: [u8; 256] = [
        0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab,
        0x76, 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4,
        0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71,
        0xd8, 0x31, 0x15, 0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2,
        0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6,
        0xb3, 0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb,
        0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf, 0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45,
        0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5,
        0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44,
        0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73, 0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a,
        0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49,
        0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d,
        0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08, 0xba, 0x78, 0x25,
        0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a, 0x70, 0x3e,
        0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e, 0xe1,
        0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
        0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb,
        0x16,
    ];

    pub const RCON: [u8; 11] = [
        0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36,
    ];

    // ============================================================================
    // AES core. SubBytes on the table-driven path is a secret-indexed lookup
    // into the `.rodata` S-box — see the timing-exposure note at the top of
    // this file.
    // ============================================================================

    /// Multiply by 2 in GF(2^8)
    #[inline(always)]
    pub fn xtime(a: u8) -> u8 {
        let r = (a as u16) << 1;
        (r ^ (((r >> 8) & 1) * 0x1b)) as u8
    }

    /// SubWord of the key schedule: the S-box applied to each byte of a word.
    /// Table-driven, so the round-key byte is a load address.
    #[cfg(not(all(target_arch = "aarch64", target_feature = "aes")))]
    #[inline(always)]
    fn sub_word(w: [u8; 4]) -> [u8; 4] {
        [
            SBOX[w[0] as usize],
            SBOX[w[1] as usize],
            SBOX[w[2] as usize],
            SBOX[w[3] as usize],
        ]
    }

    /// SubWord of the key schedule on AESE against a zero round key: the
    /// word fills all four columns, so ShiftRows is the identity and the
    /// first column comes out as SubBytes of the word.
    #[cfg(all(target_arch = "aarch64", target_feature = "aes"))]
    #[inline(always)]
    fn sub_word(w: [u8; 4]) -> [u8; 4] {
        // SAFETY: compiled only where the AES extension exists (the cfg above).
        unsafe { super::neon::sub_word(w) }
    }

    /// AES round key schedule — up to AES-256 (15 round keys × 16 bytes).
    /// A plain value: the holder wipes it with `wipe` when the key retires.
    #[derive(Clone, Copy)]
    pub struct AesKey {
        pub round_keys: [[u8; 16]; 15],
        pub rounds: usize,
    }

    impl AesKey {
        /// An all-zero schedule, for holders built before their key is known.
        pub const fn zeroed() -> Self {
            Self {
                round_keys: [[0u8; 16]; 15],
                rounds: 10,
            }
        }

        pub fn expand_128(key: &[u8; 16]) -> Self {
            let mut rk = [[0u8; 16]; 15];
            rk[0] = *key;

            let mut i = 1;
            while i <= 10 {
                let prev = rk[i - 1];
                // RotWord + SubWord + RCON
                let t = sub_word([prev[12], prev[13], prev[14], prev[15]]);
                rk[i][0] = t[1] ^ RCON[i] ^ prev[0];
                rk[i][1] = t[2] ^ prev[1];
                rk[i][2] = t[3] ^ prev[2];
                rk[i][3] = t[0] ^ prev[3];
                let mut j = 4;
                while j < 16 {
                    rk[i][j] = rk[i][j - 4] ^ prev[j];
                    j += 1;
                }
                i += 1;
            }
            Self {
                round_keys: rk,
                rounds: 10,
            }
        }

        pub fn expand_256(key: &[u8; 32]) -> Self {
            let mut rk = [[0u8; 16]; 15];
            let mut j = 0;
            while j < 16 {
                rk[0][j] = key[j];
                rk[1][j] = key[16 + j];
                j += 1;
            }

            let mut i = 2;
            let mut rcon_idx = 1;
            while i <= 14 {
                let prev = rk[i - 1];
                let prev2 = rk[i - 2];
                let t = sub_word([prev[12], prev[13], prev[14], prev[15]]);

                if i % 2 == 0 {
                    // RotWord + SubWord + RCON
                    rk[i][0] = t[1] ^ RCON[rcon_idx] ^ prev2[0];
                    rk[i][1] = t[2] ^ prev2[1];
                    rk[i][2] = t[3] ^ prev2[2];
                    rk[i][3] = t[0] ^ prev2[3];
                    rcon_idx += 1;
                } else {
                    // AES-256 odd-index step: SubWord (no RotWord, no RCON)
                    // applied to the last word of the previous round key
                    // (W[i-1] in FIPS-197 notation), i.e. `prev[12..16]`.
                    rk[i][0] = t[0] ^ prev2[0];
                    rk[i][1] = t[1] ^ prev2[1];
                    rk[i][2] = t[2] ^ prev2[2];
                    rk[i][3] = t[3] ^ prev2[3];
                }

                let mut j = 4;
                while j < 16 {
                    rk[i][j] = rk[i][j - 4] ^ prev2[j];
                    j += 1;
                }
                i += 1;
            }
            Self {
                round_keys: rk,
                rounds: 14,
            }
        }

        /// Encrypt one block in place.
        pub fn encrypt_block(&self, block: &mut [u8; 16]) {
            // ARMv8 Cryptography Extension path. Gated on `target_feature =
            // "aes"` (not just `target_arch = "aarch64"`): ARMv8-A without the
            // extension SIGILLs on AESE/AESMC, and the extension is optional
            // (the Cortex-A76 of the bcm2712 has it).
            //
            // No `return` here: the two arms are mutually exclusive by cfg, so
            // the scalar block below is absent whenever this one is present.
            #[cfg(all(target_arch = "aarch64", target_feature = "aes"))]
            // SAFETY: compiled only where the AES extension exists (the cfg
            // above); the routine reads `rounds + 1` of the 15 round keys and
            // one 16-byte block, both borrowed here.
            unsafe {
                super::neon::encrypt_block(&self.round_keys, self.rounds, block);
            }
            // The path of the targets without a constant-time cipher (rp2040,
            // wasm32).
            #[cfg(not(all(target_arch = "aarch64", target_feature = "aes")))]
            self.encrypt_block_scalar(block);
        }

        /// One block through the table-driven cipher: AddRoundKey, then
        /// SubBytes + ShiftRows + MixColumns + AddRoundKey per round, the last
        /// round without MixColumns. The whole cipher on rp2040 and wasm32, and
        /// present beside the extension path so that the aarch64 known-answer
        /// tests run it too.
        pub fn encrypt_block_scalar(&self, block: &mut [u8; 16]) {
            // AddRoundKey (initial)
            xor_block(block, &self.round_keys[0]);

            // Main rounds
            let mut r = 1;
            while r < self.rounds {
                sub_bytes(block);
                shift_rows(block);
                mix_columns(block);
                xor_block(block, &self.round_keys[r]);
                r += 1;
            }

            // Final round (no MixColumns)
            sub_bytes(block);
            shift_rows(block);
            xor_block(block, &self.round_keys[self.rounds]);
        }

        /// Counter mode over `data` in place: each 16-byte block of `data` is
        /// XORed with `AES_K(ctr)` and the 32-bit big-endian counter in
        /// `ctr[12..16]` advances by one per block, a trailing partial block
        /// included. On return `ctr` holds the next unused counter block.
        pub fn ctr_xor(&self, ctr: &mut [u8; 16], data: &mut [u8]) {
            #[cfg(all(target_arch = "aarch64", target_feature = "aes"))]
            // SAFETY: compiled only where the AES extension exists (the cfg
            // above); the routine reads `rounds + 1` of the 15 round keys and
            // stays within `data` and `ctr`, both borrowed here.
            unsafe {
                super::neon::ctr_xor(&self.round_keys, self.rounds, ctr, data);
            }
            #[cfg(not(all(target_arch = "aarch64", target_feature = "aes")))]
            {
                let mut offset = 0;
                while offset < data.len() {
                    let mut block = *ctr;
                    self.encrypt_block_scalar(&mut block);
                    let remain = data.len() - offset;
                    let take = if remain < 16 { remain } else { 16 };
                    let mut j = 0;
                    while j < take {
                        data[offset + j] ^= block[j];
                        j += 1;
                    }
                    super::inc_counter(ctr);
                    offset += take;
                }
            }
        }

        /// Volatile-zero the schedule.
        pub fn wipe(&mut self) {
            let mut i = 0;
            while i < self.round_keys.len() {
                zeroize(&mut self.round_keys[i]);
                i += 1;
            }
        }
    }

    /// SubBytes. The index is a byte of the AES state and therefore
    /// secret; this is a secret-indexed table lookup, and the load
    /// address it produces is observable through the data cache. See the
    /// timing-exposure note at the top of this file.
    pub fn sub_bytes(block: &mut [u8; 16]) {
        let mut i = 0;
        while i < 16 {
            block[i] = SBOX[block[i] as usize];
            i += 1;
        }
    }

    pub fn shift_rows(s: &mut [u8; 16]) {
        // Row 1: shift left 1
        let t = s[1];
        s[1] = s[5];
        s[5] = s[9];
        s[9] = s[13];
        s[13] = t;
        // Row 2: shift left 2
        let t0 = s[2];
        let t1 = s[6];
        s[2] = s[10];
        s[6] = s[14];
        s[10] = t0;
        s[14] = t1;
        // Row 3: shift left 3 (= right 1)
        let t = s[15];
        s[15] = s[11];
        s[11] = s[7];
        s[7] = s[3];
        s[3] = t;
    }

    pub fn mix_columns(s: &mut [u8; 16]) {
        let mut i = 0;
        while i < 16 {
            let a0 = s[i];
            let a1 = s[i + 1];
            let a2 = s[i + 2];
            let a3 = s[i + 3];
            let t = a0 ^ a1 ^ a2 ^ a3;
            s[i] = a0 ^ xtime(a0 ^ a1) ^ t;
            s[i + 1] = a1 ^ xtime(a1 ^ a2) ^ t;
            s[i + 2] = a2 ^ xtime(a2 ^ a3) ^ t;
            s[i + 3] = a3 ^ xtime(a3 ^ a0) ^ t;
            i += 4;
        }
    }
}

// ============================================================================
// ARMv8 Cryptography Extension: AESE/AESMC block cipher, four-block
// counter mode, PMULL GHASH.
//
// Every function carries `#[target_feature(enable = "aes,neon")]`, which
// is what makes the intrinsic calls inside it safe; the callers above
// enter under `cfg(all(target_arch = "aarch64", target_feature = "aes"))`.
// ============================================================================
#[cfg(all(target_arch = "aarch64", target_feature = "aes"))]
mod neon {
    use core::arch::aarch64::*;

    /// Low 64 bits of the GHASH reduction polynomial in the field's
    /// little-endian layout: x^127 + x^126 + x^121 (the constant term is
    /// the cancelled half).
    const POLY: u64 = 0xc200_0000_0000_0000;

    #[inline]
    #[target_feature(enable = "aes,neon")]
    fn load(b: &[u8; 16]) -> uint8x16_t {
        // SAFETY: `b` is 16 readable bytes.
        unsafe { vld1q_u8(b.as_ptr()) }
    }

    #[inline]
    #[target_feature(enable = "aes,neon")]
    fn store(b: &mut [u8; 16], v: uint8x16_t) {
        // SAFETY: `b` is 16 writable bytes.
        unsafe { vst1q_u8(b.as_mut_ptr(), v) }
    }

    /// `data[off..off + 16]` as a vector; the caller bounds `off`.
    #[inline]
    #[target_feature(enable = "aes,neon")]
    fn load_at(data: &[u8], off: usize) -> uint8x16_t {
        // SAFETY: the caller checked `off + 16 <= data.len()`.
        unsafe { vld1q_u8(data.as_ptr().add(off)) }
    }

    #[inline]
    #[target_feature(enable = "aes,neon")]
    fn store_at(data: &mut [u8], off: usize, v: uint8x16_t) {
        // SAFETY: the caller checked `off + 16 <= data.len()`.
        unsafe { vst1q_u8(data.as_mut_ptr().add(off), v) }
    }

    #[target_feature(enable = "aes,neon")]
    pub fn sub_word(w: [u8; 4]) -> [u8; 4] {
        let v = vreinterpretq_u8_u32(vdupq_n_u32(u32::from_le_bytes(w)));
        let s = vaeseq_u8(v, vdupq_n_u8(0));
        vgetq_lane_u32::<0>(vreinterpretq_u32_u8(s)).to_le_bytes()
    }

    /// `R` rounds over one state. The round-key array holds `R + 1` keys;
    /// the last is the final EOR.
    #[inline]
    #[target_feature(enable = "aes,neon")]
    fn rounds1<const R: usize>(rks: &[[u8; 16]; 15], mut s: uint8x16_t) -> uint8x16_t {
        let mut r = 0;
        while r < R - 1 {
            s = vaesmcq_u8(vaeseq_u8(s, load(&rks[r])));
            r += 1;
        }
        veorq_u8(vaeseq_u8(s, load(&rks[R - 1])), load(&rks[R]))
    }

    /// `R` rounds over four states, interleaved so the AESE/AESMC latency
    /// of one block is hidden behind the other three.
    #[inline]
    #[target_feature(enable = "aes,neon")]
    fn rounds4<const R: usize>(rks: &[[u8; 16]; 15], mut s: [uint8x16_t; 4]) -> [uint8x16_t; 4] {
        let mut r = 0;
        while r < R - 1 {
            let k = load(&rks[r]);
            s[0] = vaesmcq_u8(vaeseq_u8(s[0], k));
            s[1] = vaesmcq_u8(vaeseq_u8(s[1], k));
            s[2] = vaesmcq_u8(vaeseq_u8(s[2], k));
            s[3] = vaesmcq_u8(vaeseq_u8(s[3], k));
            r += 1;
        }
        let k = load(&rks[R - 1]);
        let last = load(&rks[R]);
        s[0] = veorq_u8(vaeseq_u8(s[0], k), last);
        s[1] = veorq_u8(vaeseq_u8(s[1], k), last);
        s[2] = veorq_u8(vaeseq_u8(s[2], k), last);
        s[3] = veorq_u8(vaeseq_u8(s[3], k), last);
        s
    }

    #[target_feature(enable = "aes,neon")]
    pub fn encrypt_block(rks: &[[u8; 16]; 15], rounds: usize, block: &mut [u8; 16]) {
        let s = load(block);
        let o = if rounds == 10 {
            rounds1::<10>(rks, s)
        } else {
            rounds1::<14>(rks, s)
        };
        store(block, o);
    }

    /// The counter block `base` with its 32-bit big-endian counter set to
    /// `c`.
    #[inline]
    #[target_feature(enable = "aes,neon")]
    fn counter(base: uint8x16_t, c: u32) -> uint8x16_t {
        vreinterpretq_u8_u32(vsetq_lane_u32::<3>(c.to_be(), vreinterpretq_u32_u8(base)))
    }

    #[target_feature(enable = "aes,neon")]
    pub fn ctr_xor(rks: &[[u8; 16]; 15], rounds: usize, ctr: &mut [u8; 16], data: &mut [u8]) {
        if rounds == 10 {
            ctr_xor_r::<10>(rks, ctr, data)
        } else {
            ctr_xor_r::<14>(rks, ctr, data)
        }
    }

    #[inline]
    #[target_feature(enable = "aes,neon")]
    fn ctr_xor_r<const R: usize>(rks: &[[u8; 16]; 15], ctr: &mut [u8; 16], data: &mut [u8]) {
        let base = load(ctr);
        let mut c = u32::from_be_bytes([ctr[12], ctr[13], ctr[14], ctr[15]]);
        let len = data.len();
        let mut off = 0;
        while off + 64 <= len {
            let s = rounds4::<R>(
                rks,
                [
                    counter(base, c),
                    counter(base, c.wrapping_add(1)),
                    counter(base, c.wrapping_add(2)),
                    counter(base, c.wrapping_add(3)),
                ],
            );
            store_at(data, off, veorq_u8(load_at(data, off), s[0]));
            store_at(data, off + 16, veorq_u8(load_at(data, off + 16), s[1]));
            store_at(data, off + 32, veorq_u8(load_at(data, off + 32), s[2]));
            store_at(data, off + 48, veorq_u8(load_at(data, off + 48), s[3]));
            c = c.wrapping_add(4);
            off += 64;
        }
        while off + 16 <= len {
            let s = rounds1::<R>(rks, counter(base, c));
            store_at(data, off, veorq_u8(load_at(data, off), s));
            c = c.wrapping_add(1);
            off += 16;
        }
        if off < len {
            let mut ks = [0u8; 16];
            store(&mut ks, rounds1::<R>(rks, counter(base, c)));
            let mut j = 0;
            while off + j < len {
                data[off + j] ^= ks[j];
                j += 1;
            }
            c = c.wrapping_add(1);
            super::zeroize(&mut ks);
        }
        let b = c.to_be_bytes();
        ctr[12] = b[0];
        ctr[13] = b[1];
        ctr[14] = b[2];
        ctr[15] = b[3];
    }

    // ---- GHASH ------------------------------------------------------------
    //
    // GHASH's field element has bit 0 of the byte string (the top bit of
    // byte 0) as the coefficient of x^0. Reversing the 16 bytes gives the
    // same element in the little-endian layout of the reversed polynomial
    // x^128 + x^127 + x^126 + x^121 + 1, where a GCM product a·b is the
    // Montgomery product a'·b'·x^-128 of the reversed operands once the
    // subkey carries one extra factor of x. The accumulator and the subkey
    // powers below live in that layout; `finish` reverses the result back.

    /// The 16-byte reversal between the GHASH byte string and the field's
    /// little-endian layout.
    #[inline]
    #[target_feature(enable = "aes,neon")]
    fn rev(v: uint8x16_t) -> uint8x16_t {
        let r = vrev64q_u8(v);
        vextq_u8(r, r, 8)
    }

    /// The unreduced 256-bit carry-less product of `a` and `h` by
    /// Karatsuba: three PMULLs. `hx` is the XOR of the two halves of `h`.
    /// Returns (bits 0..128, bits 128..256).
    #[inline]
    #[target_feature(enable = "aes,neon")]
    fn mul(a: uint8x16_t, h: uint8x16_t, hx: u64) -> (uint8x16_t, uint8x16_t) {
        let a64 = vreinterpretq_u64_u8(a);
        let h64 = vreinterpretq_u64_u8(h);
        let a0 = vgetq_lane_u64::<0>(a64);
        let a1 = vgetq_lane_u64::<1>(a64);
        let lo = vreinterpretq_u8_p128(vmull_p64(a0, vgetq_lane_u64::<0>(h64)));
        let hi = vreinterpretq_u8_p128(vmull_high_p64(
            vreinterpretq_p64_u64(a64),
            vreinterpretq_p64_u64(h64),
        ));
        let mid = veorq_u8(
            veorq_u8(vreinterpretq_u8_p128(vmull_p64(a0 ^ a1, hx)), lo),
            hi,
        );
        let z = vdupq_n_u8(0);
        (
            veorq_u8(lo, vextq_u8(z, mid, 8)),
            veorq_u8(hi, vextq_u8(mid, z, 8)),
        )
    }

    /// Montgomery reduction of a 256-bit product to a field element:
    /// cancels the low 128 bits in two 64-bit steps and divides by x^128.
    #[inline]
    #[target_feature(enable = "aes,neon")]
    fn reduce(x01: uint8x16_t, x23: uint8x16_t) -> uint8x16_t {
        let a = vreinterpretq_u8_p128(vmull_p64(
            vgetq_lane_u64::<0>(vreinterpretq_u64_u8(x01)),
            POLY,
        ));
        let b = veorq_u8(vextq_u8(x01, x01, 8), a);
        let c = vreinterpretq_u8_p128(vmull_p64(
            vgetq_lane_u64::<0>(vreinterpretq_u64_u8(b)),
            POLY,
        ));
        let d = veorq_u8(vextq_u8(b, b, 8), c);
        veorq_u8(d, x23)
    }

    #[inline]
    #[target_feature(enable = "aes,neon")]
    fn halves_xor(v: uint8x16_t) -> u64 {
        let v64 = vreinterpretq_u64_u8(v);
        vgetq_lane_u64::<0>(v64) ^ vgetq_lane_u64::<1>(v64)
    }

    /// The subkey powers H'^1..H'^4 in the field layout, from the GHASH
    /// subkey `h` (`AES_K(0^128)` as GCM writes it).
    #[target_feature(enable = "aes,neon")]
    pub fn subkey_powers(h: &[u8; 16]) -> [[u8; 16]; 4] {
        // Reversed subkey times x: the extra factor that turns the
        // Montgomery product into the GCM product.
        let hp = u128::from_be_bytes(*h);
        let carry = (hp >> 127).wrapping_neg();
        let hp = (hp << 1) ^ (carry & ((0xc2u128 << 120) | 1));
        let h1 = vreinterpretq_u8_u64(vreinterpretq_u64_p128(hp));
        let hx1 = halves_xor(h1);
        let (l, g) = mul(h1, h1, hx1);
        let h2 = reduce(l, g);
        let (l, g) = mul(h2, h1, hx1);
        let h3 = reduce(l, g);
        let (l, g) = mul(h3, h1, hx1);
        let h4 = reduce(l, g);
        let mut pow = [[0u8; 16]; 4];
        store(&mut pow[0], h1);
        store(&mut pow[1], h2);
        store(&mut pow[2], h3);
        store(&mut pow[3], h4);
        pow
    }

    /// Absorb `data` into the accumulator `y` (field layout): groups of
    /// four blocks under H'^4..H'^1 with one reduction, then single blocks,
    /// then a zero-padded trailing partial block.
    #[target_feature(enable = "aes,neon")]
    pub fn update(pow: &[[u8; 16]; 4], y: &mut [u8; 16], data: &[u8]) {
        let h1 = load(&pow[0]);
        let hx1 = halves_xor(h1);
        let mut acc = load(y);
        let len = data.len();
        let mut off = 0;
        if off + 64 <= len {
            let h2 = load(&pow[1]);
            let h3 = load(&pow[2]);
            let h4 = load(&pow[3]);
            let (hx2, hx3, hx4) = (halves_xor(h2), halves_xor(h3), halves_xor(h4));
            while off + 64 <= len {
                let x1 = veorq_u8(acc, rev(load_at(data, off)));
                let (l1, g1) = mul(x1, h4, hx4);
                let (l2, g2) = mul(rev(load_at(data, off + 16)), h3, hx3);
                let (l3, g3) = mul(rev(load_at(data, off + 32)), h2, hx2);
                let (l4, g4) = mul(rev(load_at(data, off + 48)), h1, hx1);
                let lo = veorq_u8(veorq_u8(l1, l2), veorq_u8(l3, l4));
                let hi = veorq_u8(veorq_u8(g1, g2), veorq_u8(g3, g4));
                acc = reduce(lo, hi);
                off += 64;
            }
        }
        while off + 16 <= len {
            let x = veorq_u8(acc, rev(load_at(data, off)));
            let (l, g) = mul(x, h1, hx1);
            acc = reduce(l, g);
            off += 16;
        }
        if off < len {
            let mut block = [0u8; 16];
            let mut j = 0;
            while off + j < len {
                block[j] = data[off + j];
                j += 1;
            }
            let x = veorq_u8(acc, rev(load(&block)));
            let (l, g) = mul(x, h1, hx1);
            acc = reduce(l, g);
        }
        store(y, acc);
    }

    /// The accumulator back in GHASH byte order.
    #[target_feature(enable = "aes,neon")]
    pub fn finish(y: &[u8; 16]) -> [u8; 16] {
        let mut out = [0u8; 16];
        store(&mut out, rev(load(y)));
        out
    }
}

// ============================================================================
// GHASH (GF(2^128) multiplication for GCM)
// ============================================================================

/// The GHASH subkey, expanded for the hashing path of this build: the
/// powers H^1..H^4 on the PMULL path, the subkey itself elsewhere. A plain
/// value the holder wipes with `wipe`.
#[derive(Clone, Copy)]
pub struct GhashKey {
    #[cfg(all(target_arch = "aarch64", target_feature = "aes"))]
    pow: [[u8; 16]; 4],
    #[cfg(not(all(target_arch = "aarch64", target_feature = "aes")))]
    h: [u8; 16],
}

impl GhashKey {
    pub const fn zeroed() -> Self {
        Self {
            #[cfg(all(target_arch = "aarch64", target_feature = "aes"))]
            pow: [[0u8; 16]; 4],
            #[cfg(not(all(target_arch = "aarch64", target_feature = "aes")))]
            h: [0u8; 16],
        }
    }

    /// Expand the subkey `h` = `AES_K(0^128)`.
    pub fn new(h: &[u8; 16]) -> Self {
        #[cfg(all(target_arch = "aarch64", target_feature = "aes"))]
        {
            // SAFETY: compiled only where the AES extension (and with it
            // PMULL) exists.
            let pow = unsafe { neon::subkey_powers(h) };
            Self { pow }
        }
        #[cfg(not(all(target_arch = "aarch64", target_feature = "aes")))]
        Self { h: *h }
    }

    /// Volatile-zero the expanded subkey.
    pub fn wipe(&mut self) {
        #[cfg(all(target_arch = "aarch64", target_feature = "aes"))]
        {
            let mut i = 0;
            while i < 4 {
                zeroize(&mut self.pow[i]);
                i += 1;
            }
        }
        #[cfg(not(all(target_arch = "aarch64", target_feature = "aes")))]
        zeroize(&mut self.h);
    }
}

/// The accumulator of a GHASH under one key, on the PMULL path.
#[cfg(all(target_arch = "aarch64", target_feature = "aes"))]
struct Accumulator {
    key: GhashKey,
    y: [u8; 16],
}

#[cfg(all(target_arch = "aarch64", target_feature = "aes"))]
impl Accumulator {
    fn new(key: &GhashKey) -> Self {
        Self {
            key: *key,
            y: [0; 16],
        }
    }

    fn absorb(&mut self, data: &[u8]) {
        // SAFETY: compiled only where the AES extension (and with it
        // PMULL) exists; the routine stays within `data` and the
        // accumulator.
        unsafe { neon::update(&self.key.pow, &mut self.y, data) };
    }

    fn value(&self) -> [u8; 16] {
        // SAFETY: compiled only where the AES extension exists.
        unsafe { neon::finish(&self.y) }
    }

    fn wipe(&mut self) {
        zeroize(&mut self.y);
        self.key.wipe();
    }
}

/// The accumulator of a GHASH under one key, by integer multiplication.
#[cfg(not(any(
    all(target_arch = "aarch64", target_feature = "aes"),
    target_arch = "wasm32",
    all(target_arch = "arm", not(target_has_atomic = "ptr"))
)))]
struct Accumulator(crate::crypto::aes_ct::GhashCt);

#[cfg(not(any(
    all(target_arch = "aarch64", target_feature = "aes"),
    target_arch = "wasm32",
    all(target_arch = "arm", not(target_has_atomic = "ptr"))
)))]
impl Accumulator {
    fn new(key: &GhashKey) -> Self {
        Self(crate::crypto::aes_ct::GhashCt::new(&key.h))
    }

    fn absorb(&mut self, data: &[u8]) {
        each_block(data, |b| self.0.block(b));
    }

    fn value(&self) -> [u8; 16] {
        self.0.value()
    }

    fn wipe(&mut self) {
        self.0.wipe();
    }
}

/// The accumulator of a GHASH under one key, bit by bit.
#[cfg(any(
    target_arch = "wasm32",
    all(target_arch = "arm", not(target_has_atomic = "ptr"))
))]
struct Accumulator {
    h: [u8; 16],
    y_hi: u64,
    y_lo: u64,
}

#[cfg(any(
    target_arch = "wasm32",
    all(target_arch = "arm", not(target_has_atomic = "ptr"))
))]
impl Accumulator {
    fn new(key: &GhashKey) -> Self {
        Self {
            h: key.h,
            y_hi: 0,
            y_lo: 0,
        }
    }

    /// Multiply the accumulator by H in GF(2^128) with reduction
    /// polynomial x^128 + x^7 + x^2 + x + 1.
    ///
    /// Branchless. The loop runs a fixed 128 iterations and neither
    /// the accumulator bit nor the reduction carry becomes a branch
    /// condition: each is widened to an all-ones/all-zeros mask, the
    /// mask is ANDed with the operand, and the result is XORed
    /// unconditionally. No secret value selects a control-flow edge
    /// or a memory address here.
    fn gf_mul(&mut self) {
        let h = &self.h;
        let mut v_hi = u64::from_be_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]]);
        let mut v_lo = u64::from_be_bytes([h[8], h[9], h[10], h[11], h[12], h[13], h[14], h[15]]);
        let mut z_hi: u64 = 0;
        let mut z_lo: u64 = 0;
        let y_hi = self.y_hi;
        let y_lo = self.y_lo;

        // Process high 64 bits of Y, then the low 64 bits. Fixed
        // 64-iteration trip counts, no early exit.
        let mut word = 0;
        while word < 2 {
            let y = if word == 0 { y_hi } else { y_lo };
            let mut i: i32 = 63;
            while i >= 0 {
                // mask = 0xffff_ffff_ffff_ffff when the bit is set,
                // 0 when it is clear.
                let mask = ((y >> i as u32) & 1).wrapping_neg();
                z_hi ^= v_hi & mask;
                z_lo ^= v_lo & mask;

                // v >>= 1 with reduction by
                // R = x^128 + x^7 + x^2 + x + 1, applied under the
                // carry mask rather than under an `if`.
                let carry_mask = (v_lo & 1).wrapping_neg();
                v_lo = (v_lo >> 1) | (v_hi << 63);
                v_hi >>= 1;
                v_hi ^= 0xe100000000000000 & carry_mask;
                i -= 1;
            }
            word += 1;
        }

        self.y_hi = z_hi;
        self.y_lo = z_lo;
    }

    fn absorb(&mut self, data: &[u8]) {
        each_block(data, |b| {
            self.y_hi ^= u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
            self.y_lo ^= u64::from_be_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
            self.gf_mul();
        });
    }

    fn value(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[..8].copy_from_slice(&self.y_hi.to_be_bytes());
        out[8..].copy_from_slice(&self.y_lo.to_be_bytes());
        out
    }

    fn wipe(&mut self) {
        zeroize(&mut self.h);
    }
}

/// `data` in blocks of sixteen, the last padded with zeros.
#[cfg(not(all(target_arch = "aarch64", target_feature = "aes")))]
#[inline(always)]
fn each_block(data: &[u8], mut f: impl FnMut(&[u8; 16])) {
    let mut at = 0;
    while at < data.len() {
        let mut block = [0u8; 16];
        let mut j = 0;
        while j < 16 && at + j < data.len() {
            block[j] = data[at + j];
            j += 1;
        }
        f(&block);
        at += 16;
    }
}

/// A GHASH in progress over one key.
pub struct GHash {
    acc: Accumulator,
}

impl GHash {
    /// Start a hash under the subkey `h`, expanding it first.
    pub fn new(h: &[u8; 16]) -> Self {
        Self::with_key(&GhashKey::new(h))
    }

    /// Start a hash under an expanded subkey.
    pub fn with_key(key: &GhashKey) -> Self {
        Self {
            acc: Accumulator::new(key),
        }
    }

    /// Absorb `data`, zero-padding a trailing partial block to the GCM
    /// block boundary.
    pub fn update(&mut self, data: &[u8]) {
        self.acc.absorb(data);
    }

    /// Absorb the concatenation of `parts`, zero-padding its trailing
    /// partial block; where the parts meet does not matter.
    pub fn update_parts(&mut self, parts: &[&[u8]]) {
        let mut block = [0u8; 16];
        let mut fill = 0;
        for part in parts {
            let mut rest = *part;
            while !rest.is_empty() {
                if fill == 0 {
                    let (whole, left) = rest.split_at(rest.len() & !15);
                    self.acc.absorb(whole);
                    rest = left;
                }
                while let [b, left @ ..] = rest {
                    block[fill & 15] = *b;
                    fill += 1;
                    rest = left;
                    if fill == 16 {
                        self.acc.absorb(&block);
                        block = [0; 16];
                        fill = 0;
                        break;
                    }
                }
            }
        }
        if fill > 0 {
            self.acc.absorb(&block);
        }
    }

    /// Absorb the length block and return the hash.
    pub fn finalize_tag(mut self, aad_len: usize, ct_len: usize) -> [u8; 16] {
        let mut len_block = [0u8; 16];
        len_block[..8].copy_from_slice(&((aad_len as u64) * 8).to_be_bytes());
        len_block[8..].copy_from_slice(&((ct_len as u64) * 8).to_be_bytes());
        self.acc.absorb(&len_block);
        let tag = self.acc.value();
        self.acc.wipe();
        tag
    }
}

// ============================================================================
// AES-GCM AEAD
// ============================================================================

pub const AES128_KEY_LEN: usize = 16;
pub const AES256_KEY_LEN: usize = 32;
pub const GCM_NONCE_LEN: usize = 12;
pub const GCM_TAG_LEN: usize = 16;

/// True when this build's AES is data-independent: the AES instructions or
/// the bitsliced cipher, each with a GHASH to match. Derived from the same
/// `cfg` that picks the cipher, so the two cannot drift.
///
/// False means every block encryption and every key expansion indexes
/// `SBOX` with a key-dependent byte: rp2040 and wasm32.
pub const AES_IS_CONSTANT_TIME: bool = !cfg!(any(
    target_arch = "wasm32",
    all(target_arch = "arm", not(target_has_atomic = "ptr"))
));

/// Whether AES-GCM cipher suites may be offered or accepted by suite
/// selection on this target. Consulted by the TLS suite tables; this
/// module does not select suites itself.
///
/// Defaults:
///
///   - rp2040, rp2350 (`target_arch = "arm"`) and wasm32: **off**. These
///     are not general-purpose TLS clients, so RFC 8446 §9.1's
///     mandatory-to-implement argument for `TLS_AES_128_GCM_SHA256` does
///     not bind them. ChaCha20-Poly1305 (`chacha20.rs`) is constant-time on
///     every target and several times faster there than AES without
///     instructions.
///   - Every other target: on. Each must interoperate with arbitrary peers,
///     and a node that cannot speak `TLS_AES_128_GCM_SHA256` is not a TLS
///     1.3 implementation.
pub const AES_GCM_SUITES_ENABLED: bool = !cfg!(any(target_arch = "arm", target_arch = "wasm32"));

/// AES-GCM context: the expanded key and the expanded GHASH subkey
/// `H = AES_K(0^128)`. Built once per traffic key and reused for every
/// record under it; a plain value the holder wipes with `wipe`.
#[derive(Clone, Copy)]
pub struct AesGcm {
    pub aes: AesKey,
    pub ghash: GhashKey,
}

/// Public AES-ECB primitive — encrypts a single 16-byte block under
/// `key`. Expands the key on every call; callers that encrypt repeatedly
/// under one key hold an `Aes128Hp` instead.
pub fn aes128_ecb_encrypt_block(key: &[u8; 16], block: &mut [u8; 16]) {
    let mut aes = AesKey::expand_128(key);
    aes.encrypt_block(block);
    aes.wipe();
}

/// AES-128 encryption context for repeated single-block encryption (QUIC
/// header protection, connection-ID routing). Holds the expanded round
/// keys; a plain value the holder wipes with `wipe`.
#[derive(Clone, Copy)]
pub struct Aes128Hp {
    pub aes: AesKey,
}

impl Aes128Hp {
    pub const fn zeroed() -> Self {
        Self {
            aes: AesKey::zeroed(),
        }
    }

    pub fn new(key: &[u8; 16]) -> Self {
        Self {
            aes: AesKey::expand_128(key),
        }
    }

    /// Encrypt one 16-byte block in place.
    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        self.aes.encrypt_block(block);
    }

    pub fn wipe(&mut self) {
        self.aes.wipe();
    }
}

impl AesGcm {
    /// An all-zero context, for holders built before their key is known.
    pub const fn zeroed() -> Self {
        Self {
            aes: AesKey::zeroed(),
            ghash: GhashKey::zeroed(),
        }
    }

    pub fn new_128(key: &[u8; 16]) -> Self {
        Self::from_schedule(AesKey::expand_128(key))
    }

    pub fn new_256(key: &[u8; 32]) -> Self {
        Self::from_schedule(AesKey::expand_256(key))
    }

    fn from_schedule(aes: AesKey) -> Self {
        let mut h = [0u8; 16];
        aes.encrypt_block(&mut h);
        let ghash = GhashKey::new(&h);
        zeroize(&mut h);
        Self { aes, ghash }
    }

    /// Volatile-zero the schedule and the GHASH subkey.
    pub fn wipe(&mut self) {
        self.aes.wipe();
        self.ghash.wipe();
    }

    /// Generate counter block from nonce (12 bytes) + counter (big-endian u32)
    pub fn make_j0(nonce: &[u8; 12]) -> [u8; 16] {
        let mut j0 = [0u8; 16];
        let mut i = 0;
        while i < 12 {
            j0[i] = nonce[i];
            i += 1;
        }
        j0[15] = 1; // Initial counter = 1
        j0
    }

    pub fn inc_counter(ctr: &mut [u8; 16]) {
        inc_counter(ctr);
    }

    /// The tag's mask (`E(J0)`) and the keystream of the first block, which
    /// a cipher that works on two blocks at once makes together. Elsewhere
    /// the second half is left for [`rest`](Self::rest) to make.
    #[inline(always)]
    fn start(&self, nonce: &[u8; 12]) -> [[u8; 16]; 2] {
        let mut mask = Self::make_j0(nonce);
        let mut first = mask;
        inc_counter(&mut first);
        #[cfg(not(any(
            all(target_arch = "aarch64", target_feature = "aes"),
            target_arch = "wasm32",
            all(target_arch = "arm", not(target_has_atomic = "ptr"))
        )))]
        self.aes.encrypt_pair(&mut mask, &mut first);
        #[cfg(any(
            all(target_arch = "aarch64", target_feature = "aes"),
            target_arch = "wasm32",
            all(target_arch = "arm", not(target_has_atomic = "ptr"))
        ))]
        self.aes.encrypt_block(&mut mask);
        [mask, first]
    }

    /// The payload's keystream over `data`, `first` as
    /// [`start`](Self::start) left it.
    #[inline(always)]
    fn rest(&self, nonce: &[u8; 12], first: &mut [u8; 16], data: &mut [u8]) {
        #[cfg(not(any(
            all(target_arch = "aarch64", target_feature = "aes"),
            target_arch = "wasm32",
            all(target_arch = "arm", not(target_has_atomic = "ptr"))
        )))]
        {
            let n = if data.len() < 16 { data.len() } else { 16 };
            let (head, tail) = data.split_at_mut(n);
            for (d, k) in head.iter_mut().zip(first.iter()) {
                *d ^= *k;
            }
            *first = Self::make_j0(nonce);
            first[15] = 3;
            self.ctr_xor(first, tail);
        }
        #[cfg(any(
            all(target_arch = "aarch64", target_feature = "aes"),
            target_arch = "wasm32",
            all(target_arch = "arm", not(target_has_atomic = "ptr"))
        ))]
        {
            let _ = nonce;
            self.ctr_xor(first, data);
        }
    }

    /// The tag over `aad`'s concatenation and `data`, the ciphertext.
    fn tag(&self, mask: &[u8; 16], aad: &[&[u8]], data: &[u8]) -> [u8; 16] {
        // Each of the two runs is zero-padded to the block boundary on its
        // own, which is the padding GCM requires between them and before
        // the length block.
        let mut ghash = GHash::with_key(&self.ghash);
        ghash.update_parts(aad);
        ghash.update(data);
        let mut aad_len = 0;
        for part in aad {
            aad_len += part.len();
        }
        let mut tag = ghash.finalize_tag(aad_len, data.len());
        xor_block(&mut tag, mask);
        tag
    }

    /// Encrypt `data` in place and return the tag.
    pub fn encrypt(&self, nonce: &[u8; 12], aad: &[u8], data: &mut [u8]) -> [u8; 16] {
        self.encrypt_parts(nonce, &[aad], data)
    }

    /// Encrypt `data` in place and return the tag; the associated data is
    /// the concatenation of `aad`.
    pub fn encrypt_parts(&self, nonce: &[u8; 12], aad: &[&[u8]], data: &mut [u8]) -> [u8; 16] {
        let [mut mask, mut first] = self.start(nonce);
        self.rest(nonce, &mut first, data);
        let tag = self.tag(&mask, aad, data);
        zeroize(&mut mask);
        zeroize(&mut first);
        tag
    }

    /// Decrypt `data` in place. Returns whether the tag matches; `data` is
    /// left as it came when it does not.
    pub fn decrypt(&self, nonce: &[u8; 12], aad: &[u8], data: &mut [u8], tag: &[u8; 16]) -> bool {
        self.decrypt_parts(nonce, &[aad], data, tag)
    }

    /// [`decrypt`](Self::decrypt) with the associated data the
    /// concatenation of `aad`.
    pub fn decrypt_parts(
        &self,
        nonce: &[u8; 12],
        aad: &[&[u8]],
        data: &mut [u8],
        tag: &[u8; 16],
    ) -> bool {
        let [mut mask, mut first] = self.start(nonce);
        let mut computed = self.tag(&mask, aad, data);
        // All 16 bytes are folded into `diff` before any branch, so neither
        // the number of matching bytes nor the place of the first mismatch
        // is observable.
        let mut diff = 0u8;
        let mut i = 0;
        while i < 16 {
            diff |= computed[i] ^ tag[i];
            i += 1;
        }
        if diff == 0 {
            self.rest(nonce, &mut first, data);
        }
        zeroize(&mut mask);
        zeroize(&mut first);
        zeroize(&mut computed);
        diff == 0
    }

    /// Counter-mode keystream XOR over `data`; see `AesKey::ctr_xor`.
    pub fn ctr_xor(&self, ctr: &mut [u8; 16], data: &mut [u8]) {
        self.aes.ctr_xor(ctr, data);
    }
}
