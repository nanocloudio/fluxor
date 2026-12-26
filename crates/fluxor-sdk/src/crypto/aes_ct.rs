//! AES-128 and AES-256, encryption only, in constant time without AES
//! instructions.
//!
//! The cipher is bitsliced: a state is eight words, one per bit of a byte,
//! each holding that bit of two whole blocks, and the S-box is a circuit of
//! ANDs, XORs and NOTs over the eight words. No byte of the key, the state
//! or a round key is ever a load address or a branch condition, so neither
//! a cache nor a flash execution window sees which key is at work.
//!
//! The rounds are fixsliced (Adomnicai and Peyrin, "Fixslicing AES-like
//! Ciphers", 2020): ShiftRows is left out, and what it would have moved is
//! taken from where it still lies. A round's MixColumns therefore comes in
//! four shapes, one per round number modulo four, and each round key is
//! moved to match when the schedule is made. Ten and fourteen rounds both
//! leave the state two ShiftRows behind, which the last round makes up.
//!
//! The S-box is Boyar and Peralta's circuit ("A new combinational logic
//! minimization technique with applications to cryptology", 2009). Its four
//! output NOTs are folded into the round keys.
//!
//! A word's bits, from bit 0: the block (1 bit), the column (2 bits), the
//! row (2 bits). Both blocks of a round key are the same, so a schedule
//! holds every other bit of two words in one: sixteen bytes a round key, as
//! FIPS 197 has it, and one shift and one OR to unfold a word.
//!
//! GCM's hash is here too: a carry-less product built from the core's
//! 32-bit multiplication, whose operands leave three zero bits between the
//! bits that matter, so no carry reaches one of them.

use crate::crypto::aes_gcm::inc_counter;
use crate::crypto::zeroize::zeroize;

/// The round keys of the longest key, and the whitening key before them.
const MAX_ROUND_KEYS: usize = 15;

/// Even bits of a word: the first block's.
const EVEN: u32 = 0x5555_5555;
/// Odd bits of a word.
const ODD: u32 = 0xAAAA_AAAA;

/// The state of two blocks, one word per bit of a byte.
type State = [u32; 8];

/// Swap the bits of `a` under `mask` with the bits of `b` that lie `shift`
/// above them.
#[inline(always)]
fn swap(a: &mut u32, b: &mut u32, shift: u32, mask: u32) {
    let t = (*a ^ (*b >> shift)) & mask;
    *a ^= t;
    *b ^= t << shift;
}

/// The bit transposition between eight words of bytes and eight words of
/// bits. It is its own inverse.
#[inline(always)]
fn transpose(s: &mut State) {
    let [t0, t1, t2, t3, t4, t5, t6, t7] = s;
    swap(t1, t0, 1, EVEN);
    swap(t3, t2, 1, EVEN);
    swap(t5, t4, 1, EVEN);
    swap(t7, t6, 1, EVEN);
    swap(t2, t0, 2, 0x3333_3333);
    swap(t3, t1, 2, 0x3333_3333);
    swap(t6, t4, 2, 0x3333_3333);
    swap(t7, t5, 2, 0x3333_3333);
    swap(t4, t0, 4, 0x0F0F_0F0F);
    swap(t5, t1, 4, 0x0F0F_0F0F);
    swap(t6, t2, 4, 0x0F0F_0F0F);
    swap(t7, t3, 4, 0x0F0F_0F0F);
}

/// The four bytes of `b` from `at`, little-endian.
#[inline(always)]
fn word(b: &[u8; 16], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// Two blocks as a state.
#[inline(always)]
fn slice(a: &[u8; 16], b: &[u8; 16]) -> State {
    let mut s = [
        word(a, 0),
        word(b, 0),
        word(a, 4),
        word(b, 4),
        word(a, 8),
        word(b, 8),
        word(a, 12),
        word(b, 12),
    ];
    transpose(&mut s);
    s
}

/// A state as its two blocks.
#[inline(always)]
fn unslice(mut s: State, a: &mut [u8; 16], b: &mut [u8; 16]) {
    transpose(&mut s);
    let mut i = 0;
    while i < 4 {
        let x = s[2 * i].to_le_bytes();
        let y = s[2 * i + 1].to_le_bytes();
        let mut j = 0;
        while j < 4 {
            a[4 * i + j] = x[j];
            b[4 * i + j] = y[j];
            j += 1;
        }
        i += 1;
    }
}

/// SubBytes less the NOTs of its output bits 0, 1, 5 and 6, which the round
/// key after it carries ([`NOTS`]).
#[inline(never)]
fn sub_bytes(s: &mut State) {
    let [x7, x6, x5, x4, x3, x2, x1, x0] = *s;

    let y14 = x3 ^ x5;
    let y13 = x0 ^ x6;
    let y9 = x0 ^ x3;
    let y8 = x0 ^ x5;
    let t0 = x1 ^ x2;
    let y1 = t0 ^ x7;
    let y4 = y1 ^ x3;
    let y12 = y13 ^ y14;
    let y2 = y1 ^ x0;
    let y5 = y1 ^ x6;
    let y3 = y5 ^ y8;
    let t1 = x4 ^ y12;
    let y15 = t1 ^ x5;
    let y20 = t1 ^ x1;
    let y6 = y15 ^ x7;
    let y10 = y15 ^ t0;
    let y11 = y20 ^ y9;
    let y7 = x7 ^ y11;
    let y17 = y10 ^ y11;
    let y19 = y10 ^ y8;
    let y16 = t0 ^ y11;
    let y21 = y13 ^ y16;
    let y18 = x0 ^ y16;

    let t2 = y12 & y15;
    let t4 = (y3 & y6) ^ t2;
    let t6 = (y4 & x7) ^ t2;
    let t7 = y13 & y16;
    let t9 = (y5 & y1) ^ t7;
    let t11 = (y2 & y7) ^ t7;
    let t12 = y9 & y11;
    let t14 = (y14 & y17) ^ t12;
    let t16 = (y8 & y10) ^ t12;
    let t21 = t4 ^ t14 ^ y20;
    let t22 = t6 ^ t16 ^ y19;
    let t23 = t9 ^ t14 ^ y21;
    let t24 = t11 ^ t16 ^ y18;

    let t25 = t21 ^ t22;
    let t26 = t21 & t23;
    let t27 = t24 ^ t26;
    let t29 = (t25 & t27) ^ t22;
    let t33 = ((t22 ^ t26) & (t23 ^ t24)) ^ t24;
    let t36 = t24 & (t27 ^ t33);
    let t37 = t36 ^ t23 ^ t33;
    let t40 = t25 ^ (t29 & (t27 ^ t36));
    let t41 = t40 ^ t37;
    let t42 = t29 ^ t33;
    let t43 = t29 ^ t40;
    let t44 = t33 ^ t37;
    let t45 = t42 ^ t41;

    let z0 = t44 & y15;
    let z1 = t37 & y6;
    let z2 = t33 & x7;
    let z3 = t43 & y16;
    let z4 = t40 & y1;
    let z5 = t29 & y7;
    let z6 = t42 & y11;
    let z7 = t45 & y17;
    let z8 = t41 & y10;
    let z9 = t44 & y12;
    let z10 = t37 & y3;
    let z11 = t33 & y4;
    let z12 = t43 & y13;
    let z13 = t40 & y5;
    let z14 = t29 & y2;
    let z15 = t42 & y9;
    let z16 = t45 & y14;
    let z17 = t41 & y8;

    let t46 = z15 ^ z16;
    let t48 = z5 ^ z13;
    let t53 = z0 ^ z3;
    let t57 = z2 ^ z12 ^ t53;
    let t58 = z4 ^ t46;
    let t59 = z3 ^ z6 ^ z7;
    let t62 = z7 ^ z8 ^ t58;
    let t63 = z9 ^ z10 ^ t58;
    let t64 = z4 ^ t59;
    let t65 = z14 ^ t57 ^ t62;
    let t66 = z1 ^ t63;
    let s3 = t53 ^ t66;

    *s = [
        t48 ^ t46 ^ t57,
        z12 ^ t48 ^ t62,
        z10 ^ z11 ^ t65,
        z2 ^ z5 ^ t66,
        s3,
        z16 ^ z17 ^ t64 ^ t65,
        t64 ^ s3,
        t59 ^ t63,
    ];
}

/// The words whose NOT [`sub_bytes`] leaves out.
const NOTS: [u32; 8] = [!0, !0, 0, 0, 0, !0, !0, 0];

/// MixColumns, `turn` taking each row's successor and `half` the row two
/// below it from where this round finds them.
#[inline(always)]
fn mix(s: &mut State, turn: impl Fn(u32) -> u32, half: impl Fn(u32) -> u32) {
    let a = *s;
    let b = [
        turn(a[0]),
        turn(a[1]),
        turn(a[2]),
        turn(a[3]),
        turn(a[4]),
        turn(a[5]),
        turn(a[6]),
        turn(a[7]),
    ];
    let c0 = a[0] ^ b[0];
    let c1 = a[1] ^ b[1];
    let c2 = a[2] ^ b[2];
    let c3 = a[3] ^ b[3];
    let c4 = a[4] ^ b[4];
    let c5 = a[5] ^ b[5];
    let c6 = a[6] ^ b[6];
    let c7 = a[7] ^ b[7];
    *s = [
        b[0] ^ c7 ^ half(c0),
        b[1] ^ c0 ^ c7 ^ half(c1),
        b[2] ^ c1 ^ half(c2),
        b[3] ^ c2 ^ c7 ^ half(c3),
        b[4] ^ c3 ^ c7 ^ half(c4),
        b[5] ^ c4 ^ half(c5),
        b[6] ^ c5 ^ half(c6),
        b[7] ^ c6 ^ half(c7),
    ];
}

/// One row down in the same column.
#[inline(always)]
fn row1(x: u32) -> u32 {
    x.rotate_right(8)
}

/// Two rows down in the same column.
#[inline(always)]
fn row2(x: u32) -> u32 {
    x.rotate_right(16)
}

/// One row down, one column on.
#[inline(always)]
fn row1_col1(x: u32) -> u32 {
    (x.rotate_right(10) & 0x3F3F_3F3F) | (x.rotate_right(2) & 0xC0C0_C0C0)
}

/// One row down, two columns on.
#[inline(always)]
fn row1_col2(x: u32) -> u32 {
    (x.rotate_right(12) & 0x0F0F_0F0F) | (x.rotate_right(4) & 0xF0F0_F0F0)
}

/// One row down, three columns on.
#[inline(always)]
fn row1_col3(x: u32) -> u32 {
    (x.rotate_right(14) & 0x0303_0303) | (x.rotate_right(6) & 0xFCFC_FCFC)
}

/// Two rows down, two columns on.
#[inline(always)]
fn row2_col2(x: u32) -> u32 {
    (x.rotate_right(20) & 0x0F0F_0F0F) | (x.rotate_right(12) & 0xF0F0_F0F0)
}

/// Swap the bits of `x` under `mask` with those `shift` above them.
#[inline(always)]
const fn swap_within(x: u32, shift: u32, mask: u32) -> u32 {
    let t = (x ^ (x >> shift)) & mask;
    x ^ t ^ (t << shift)
}

/// One word through ShiftRows `n` times: row `r` turns by `n * r` columns.
#[inline(always)]
const fn shift_rows(x: u32, n: usize) -> u32 {
    match n & 3 {
        1 => swap_within(swap_within(x, 4, 0x0C0F_0300), 2, 0x3300_3300),
        2 => swap_within(x, 4, 0x0F00_0F00),
        3 => swap_within(swap_within(x, 4, 0x030F_0C00), 2, 0x3300_3300),
        _ => x,
    }
}

/// SubWord of the key schedule: the S-box over the four bytes of `w`.
fn sub_word(w: u32) -> u32 {
    let mut s = [w, 0, 0, 0, 0, 0, 0, 0];
    transpose(&mut s);
    sub_bytes(&mut s);
    let mut i = 0;
    while i < 8 {
        s[i] ^= NOTS[i];
        i += 1;
    }
    transpose(&mut s);
    s[0]
}

/// An expanded encryption key: 240 bytes for either key length.
#[derive(Clone, Copy)]
pub struct AesCtKey {
    /// Each round key's eight words, two to a word: the even bits of the
    /// first and the odd bits of the second.
    rk: [[u32; 4]; MAX_ROUND_KEYS],
    rounds: usize,
}

impl AesCtKey {
    /// An all-zero schedule, for holders built before their key is known.
    pub const fn zeroed() -> Self {
        Self {
            rk: [[0; 4]; MAX_ROUND_KEYS],
            rounds: 10,
        }
    }

    /// Expand an AES-128 key.
    pub fn expand_128(key: &[u8; 16]) -> Self {
        let k = [
            word(key, 0),
            word(key, 4),
            word(key, 8),
            word(key, 12),
            0,
            0,
            0,
            0,
        ];
        Self::expand(k, 4, 10)
    }

    /// Expand an AES-256 key.
    pub fn expand_256(key: &[u8; 32]) -> Self {
        let mut k = [0u32; 8];
        let mut i = 0;
        while i < 8 {
            k[i] = u32::from_le_bytes([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]);
            i += 1;
        }
        Self::expand(k, 8, 14)
    }

    /// FIPS 197's key expansion over the last `nk` words of the schedule,
    /// each round key sliced as its fourth word is made.
    fn expand(mut last: [u32; 8], nk: usize, rounds: usize) -> Self {
        let mut out = Self::zeroed();
        out.rounds = rounds;
        let mut round = 0;
        let mut rcon = 1u32;
        // `last` holds words `i - nk .. i` of the schedule, word `j` at
        // `j mod nk`.
        let mut i = 0;
        while i < 4 * (rounds + 1) {
            let at = i & (nk - 1);
            if i >= nk {
                let mut t = last[(i - 1) & (nk - 1)];
                if at == 0 {
                    t = sub_word(t.rotate_right(8)) ^ rcon;
                    rcon = (rcon << 1) ^ ((rcon >> 7) * 0x11B);
                } else if nk == 8 && at == 4 {
                    t = sub_word(t);
                }
                last[at] ^= t;
            }
            if i & 3 == 3 {
                let from = at - 3;
                out.set(
                    round,
                    [last[from], last[from + 1], last[from + 2], last[from + 3]],
                );
                round += 1;
            }
            i += 1;
        }
        wipe_words(&mut last);
        out
    }

    /// Round key `round` from its four words: sliced, moved to where the
    /// round's state lies, and carrying the S-box's NOTs.
    fn set(&mut self, round: usize, w: [u32; 4]) {
        let mut s = [w[0], w[0], w[1], w[1], w[2], w[2], w[3], w[3]];
        transpose(&mut s);
        // Undoing ShiftRows `round` times is doing it the times that are
        // missing to the next multiple of four. The last round key meets a
        // state whose rows are back in place.
        let turns = if round == self.rounds {
            0
        } else {
            4 - (round & 3)
        };
        let mut i = 0;
        while i < 8 {
            let not = if round == 0 { 0 } else { NOTS[i] };
            s[i] = shift_rows(s[i], turns) ^ not;
            i += 1;
        }
        let rk = &mut self.rk[round];
        i = 0;
        while i < 4 {
            rk[i] = (s[2 * i] & EVEN) | (s[2 * i + 1] & ODD);
            i += 1;
        }
        wipe_words(&mut s);
    }

    /// Add round key `round`.
    #[inline(always)]
    fn add(&self, s: &mut State, round: usize) {
        let rk = &self.rk[round];
        let mut i = 0;
        while i < 4 {
            let even = rk[i] & EVEN;
            let odd = rk[i] & ODD;
            s[2 * i] ^= even | (even << 1);
            s[2 * i + 1] ^= odd | (odd >> 1);
            i += 1;
        }
    }

    /// Encrypt two blocks in place.
    pub fn encrypt_pair(&self, a: &mut [u8; 16], b: &mut [u8; 16]) {
        let mut s = slice(a, b);
        self.add(&mut s, 0);
        // Rounds 1, 5, 9, 13 begin a turn of four; the last whole round is
        // one of them for either key length.
        let mut r = 1;
        loop {
            sub_bytes(&mut s);
            mix(&mut s, row1_col1, row2_col2);
            self.add(&mut s, r);
            if r + 1 >= self.rounds {
                break;
            }
            sub_bytes(&mut s);
            mix(&mut s, row1_col2, row2);
            self.add(&mut s, r + 1);
            sub_bytes(&mut s);
            mix(&mut s, row1_col3, row2_col2);
            self.add(&mut s, r + 2);
            sub_bytes(&mut s);
            mix(&mut s, row1, row2);
            self.add(&mut s, r + 3);
            r += 4;
        }
        sub_bytes(&mut s);
        let mut i = 0;
        while i < 8 {
            s[i] = shift_rows(s[i], 2);
            i += 1;
        }
        self.add(&mut s, self.rounds);
        unslice(s, a, b);
        wipe_words(&mut s);
    }

    /// Encrypt one block in place. It costs what two do.
    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        let mut other = [0u8; 16];
        self.encrypt_pair(block, &mut other);
        zeroize(&mut other);
    }

    /// Counter mode over `data` in place: each 16-byte block of `data` is
    /// XORed with `AES_K(ctr)` and the 32-bit big-endian counter in
    /// `ctr[12..16]` advances by one per block, a trailing partial block
    /// included. On return `ctr` holds the next unused counter block.
    pub fn ctr_xor(&self, ctr: &mut [u8; 16], data: &mut [u8]) {
        let mut a = [0u8; 16];
        let mut b = [0u8; 16];
        let mut at = 0;
        while at < data.len() {
            a = *ctr;
            inc_counter(ctr);
            b = *ctr;
            // The second of the pair is used only if data is left for it.
            if at + 16 < data.len() {
                inc_counter(ctr);
            }
            self.encrypt_pair(&mut a, &mut b);
            let mut j = 0;
            while j < 16 && at + j < data.len() {
                data[at + j] ^= a[j];
                j += 1;
            }
            at += 16;
            j = 0;
            while j < 16 && at + j < data.len() {
                data[at + j] ^= b[j];
                j += 1;
            }
            at += 16;
        }
        zeroize(&mut a);
        zeroize(&mut b);
    }

    /// Volatile-zero the schedule.
    pub fn wipe(&mut self) {
        let mut i = 0;
        while i < MAX_ROUND_KEYS {
            wipe_words(&mut self.rk[i]);
            i += 1;
        }
    }
}

/// Zero `w` with writes the optimiser keeps.
fn wipe_words<const N: usize>(w: &mut [u32; N]) {
    let mut i = 0;
    while i < N {
        // SAFETY: `i < N`; an aligned, exclusively borrowed word.
        unsafe { core::ptr::write_volatile(&raw mut w[i], 0) };
        i += 1;
    }
}

// ============================================================================
// GHASH
// ============================================================================

/// Every fourth bit, by the place it starts at.
const LANES: [u32; 4] = [0x1111_1111, 0x2222_2222, 0x4444_4444, 0x8888_8888];

/// One 32-bit word as four, each keeping every fourth bit.
#[inline(always)]
fn lanes(x: u32) -> [u32; 4] {
    [x & LANES[0], x & LANES[1], x & LANES[2], x & LANES[3]]
}

/// The carry-less product of `x` and the word `y` was split from. At most
/// eight products meet in one place of a lane, which the lane's three
/// spare bits hold.
#[inline(always)]
fn clmul(x: u32, y: &[u32; 4]) -> u64 {
    let x = lanes(x);
    let m = |i: usize, j: usize| u64::from(x[i]) * u64::from(y[j]);
    let l0 = m(0, 0) ^ m(1, 3) ^ m(2, 2) ^ m(3, 1);
    let l1 = m(0, 1) ^ m(1, 0) ^ m(2, 3) ^ m(3, 2);
    let l2 = m(0, 2) ^ m(1, 1) ^ m(2, 0) ^ m(3, 3);
    let l3 = m(0, 3) ^ m(1, 2) ^ m(2, 1) ^ m(3, 0);
    (l0 & 0x1111_1111_1111_1111)
        | (l1 & 0x2222_2222_2222_2222)
        | (l2 & 0x4444_4444_4444_4444)
        | (l3 & 0x8888_8888_8888_8888)
}

/// The carry-less product of two 64-bit values, `y` given as its low word,
/// its high word and their XOR. Four words, the lowest first.
#[inline(always)]
fn clmul64(lo: u32, hi: u32, y: &[[u32; 4]; 3]) -> [u32; 4] {
    let l = clmul(lo, &y[0]);
    let h = clmul(hi, &y[1]);
    let m = clmul(lo ^ hi, &y[2]) ^ l ^ h;
    [
        l as u32,
        (l >> 32) as u32 ^ m as u32,
        h as u32 ^ (m >> 32) as u32,
        (h >> 32) as u32,
    ]
}

/// A GHASH in progress: the subkey, split for the products, and the
/// accumulator, its lowest word first.
pub struct GhashCt {
    lo: [[u32; 4]; 3],
    hi: [[u32; 4]; 3],
    mid: [[u32; 4]; 3],
    y: [u32; 4],
}

impl GhashCt {
    /// Start a hash under the subkey `h`.
    pub fn new(h: &[u8; 16]) -> Self {
        let h = Self::words(h);
        let split = |a: u32, b: u32| [lanes(a), lanes(b), lanes(a ^ b)];
        Self {
            lo: split(h[0], h[1]),
            hi: split(h[2], h[3]),
            mid: split(h[0] ^ h[2], h[1] ^ h[3]),
            y: [0; 4],
        }
    }

    #[inline(always)]
    fn words(b: &[u8; 16]) -> [u32; 4] {
        [
            word(b, 12).swap_bytes(),
            word(b, 8).swap_bytes(),
            word(b, 4).swap_bytes(),
            word(b, 0).swap_bytes(),
        ]
    }

    /// Absorb one block.
    #[inline(never)]
    pub fn block(&mut self, block: &[u8; 16]) {
        let b = Self::words(block);
        let y = [
            self.y[0] ^ b[0],
            self.y[1] ^ b[1],
            self.y[2] ^ b[2],
            self.y[3] ^ b[3],
        ];
        let l = clmul64(y[0], y[1], &self.lo);
        let h = clmul64(y[2], y[3], &self.hi);
        let m = clmul64(y[0] ^ y[2], y[1] ^ y[3], &self.mid);
        let z = [
            l[0],
            l[1],
            l[2] ^ m[0] ^ l[0] ^ h[0],
            l[3] ^ m[1] ^ l[1] ^ h[1],
            h[0] ^ m[2] ^ l[2] ^ h[2],
            h[1] ^ m[3] ^ l[3] ^ h[3],
            h[2],
            h[3],
        ];
        // GCM writes a field element with its lowest coefficient first, so
        // the product of two reversed operands is the reversed product one
        // place short.
        let mut w = [z[0] << 1, 0, 0, 0, 0, 0, 0, 0];
        let mut i = 1;
        while i < 8 {
            w[i] = (z[i] << 1) | (z[i - 1] >> 31);
            i += 1;
        }
        // Modulo x^128 + x^7 + x^2 + x + 1.
        i = 0;
        while i < 4 {
            let x = w[i];
            w[i + 4] ^= x ^ (x >> 1) ^ (x >> 2) ^ (x >> 7);
            w[i + 3] ^= (x << 31) ^ (x << 30) ^ (x << 25);
            i += 1;
        }
        self.y = [w[4], w[5], w[6], w[7]];
    }

    /// The accumulator in GHASH byte order.
    pub fn value(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        let mut i = 0;
        while i < 4 {
            let b = self.y[3 - i].to_be_bytes();
            let mut j = 0;
            while j < 4 {
                out[4 * i + j] = b[j];
                j += 1;
            }
            i += 1;
        }
        out
    }

    /// Volatile-zero the subkey and the accumulator.
    pub fn wipe(&mut self) {
        let mut i = 0;
        while i < 3 {
            wipe_words(&mut self.lo[i]);
            wipe_words(&mut self.hi[i]);
            wipe_words(&mut self.mid[i]);
            i += 1;
        }
        wipe_words(&mut self.y);
    }
}
