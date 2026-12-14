//! P-256 (secp256r1) ECDH and ECDSA sized for Armv6-M (RP2040): a quarter
//! the size of [`crate::crypto::p256`], which every other target links, and
//! the only P-256 an RP2040 module image has room for. A signature, a
//! public key's derivation and an ECDH agreement each run as metered units
//! ([`SignJob`], [`PublicKeyState::advance`], [`EcdhJob`]) no larger than
//! one field multiplication, so every unit fits an RP2040 call's budget.
//!
//! Pure Rust, no_std, no heap. Field arithmetic over
//! p = 2^256 - 2^224 + 2^192 + 2^96 - 1. Jacobian coordinates for point
//! ops, a per-bit Montgomery ladder for scalar multiplication, RFC 6979
//! deterministic nonces for ECDSA signing, low-s normalisation, volatile
//! zeroisation of intermediate secrets.
//!
//! The ladder is a program of field operations ([`LADDER`]) that a small
//! interpreter (`Machine`) runs one operation per unit over a register
//! file kept between calls: a ladder bit is a conditional swap, the
//! doubling of `R0`, the generic addition `R0 + R1` (whose doubling case
//! reuses that doubling) and the masked choice between the outcomes.
//!
//! # Timing
//!
//! Every layer that touches secret material is constant-time in its
//! operands. Stated per layer, because a blanket claim asserts more
//! than a reader can check against the code:
//!
//!   1. Field and scalar arithmetic — constant-time. `fp_add`,
//!      `fp_sub`, `mod_n_reduce` and `fn_add` compute the
//!      correction unconditionally and select it with
//!      `ct_select_u256` on a carry/borrow mask. `fp_reduce` applies a
//!      fixed five masked additions then eight masked subtractions
//!      instead of correcting in value-dependent loops, and `mont_n`
//!      is a Montgomery multiplication on 32-bit limbs with fixed trip
//!      counts and one masked final subtraction. A field multiply
//!      therefore costs the same whatever it multiplies.
//!   2. Point arithmetic — constant-time. The ladder program has no
//!      exceptional case to branch on: it computes the doubling, the
//!      generic addition and the identity outcomes and chooses between
//!      them with masked selects. The interpreter dispatches on the
//!      program's bytes, which are constants.
//!   3. Inversion — constant-time. Inversions mod p and mod n are
//!      square-and-multiply over the public exponents p-2 and n-2, so
//!      the schedule (which units square and which multiply) is public,
//!      and each multiply is fixed-cost per (1). The ECDSA nonce `k` is
//!      inverted mod n.
//!
//! This matters because the key vault drives these primitives from its
//! `SIGN` and `ECDH` ops over a long-lived slot key, on behalf of callers
//! that do not hold it.
//!
//! Named exceptions, none of them in the arithmetic stack:
//!
//!   - The RFC 6979 generator retries when a candidate falls outside
//!     [1, n-1], so its duration reveals how many candidates were
//!     rejected. That is the RFC 6979 construction itself, and the retry
//!     probability is about 2^-32 per attempt.
//!   - `decode_private_scalar` and `decode_public_point` branch on
//!     whether an input is admissible. That decision is reported to the
//!     caller regardless.
//!   - ECDSA *verification* is deliberately variable-time; it handles
//!     only public inputs.
//!
//! Not claimed: that the emitted machine code is constant-time. These
//! are source-level properties — no `black_box`-style barriers are
//! placed against an optimiser reintroducing a branch, and nothing in
//! the tree measures cycle counts.

use crate::crypto::pace::Meter;
use crate::crypto::rfc6979::Rfc6979;

/// Load P-256 prime.
#[inline(never)]
fn load_p() -> U256 {
    [
        0xFFFFFFFF_FFFFFFFF,
        0x00000000_FFFFFFFF,
        0x00000000_00000000,
        0xFFFFFFFF_00000001,
    ]
}

/// p - 2, the exponent of an inversion mod p.
#[inline(never)]
fn load_p_minus_2() -> U256 {
    [
        0xFFFFFFFF_FFFFFFFD,
        0x00000000_FFFFFFFF,
        0x00000000_00000000,
        0xFFFFFFFF_00000001,
    ]
}

/// Load P-256 curve coefficient b.
#[inline(never)]
fn load_b() -> U256 {
    [
        0x3BCE3C3E_27D2604B,
        0x651D06B0_CC53B0F6,
        0xB3EBBD55_769886BC,
        0x5AC635D8_AA3A93E7,
    ]
}

/// Load P-256 order n.
#[inline(never)]
fn load_n() -> U256 {
    [
        0xF3B9CAC2_FC632551,
        0xBCE6FAAD_A7179E84,
        0xFFFFFFFF_FFFFFFFF,
        0xFFFFFFFF_00000000,
    ]
}

/// n - 2, the exponent of an inversion mod n.
#[inline(never)]
fn load_n_minus_2() -> U256 {
    [
        0xF3B9CAC2_FC63254F,
        0xBCE6FAAD_A7179E84,
        0xFFFFFFFF_FFFFFFFF,
        0xFFFFFFFF_00000000,
    ]
}

/// `R mod n`, R = 2^256: one, in the Montgomery form mod n.
#[inline(never)]
pub fn load_r_mod_n() -> U256 {
    [
        0x0C46353D_039CDAAF,
        0x43190552_58E8617B,
        0x00000000_00000000,
        0x00000000_FFFFFFFF,
    ]
}

/// `R² mod n`: a multiplication by it enters the Montgomery form mod n.
#[inline(never)]
pub fn load_r2_mod_n() -> U256 {
    [
        0x83244C95_BE79EEA2,
        0x4699799C_49BD6FA6,
        0x2845B239_2B6BEC59,
        0x66E12D94_F3D95620,
    ]
}

/// `-n⁻¹ mod 2³²`, the Montgomery constant of arithmetic mod n.
pub const N0INV32: u32 = 0xEE00BC4F;

/// Load generator point Gx.
#[inline(never)]
fn load_gx() -> U256 {
    [
        0xF4A13945_D898C296,
        0x77037D81_2DEB33A0,
        0xF8BCE6E5_63A440F2,
        0x6B17D1F2_E12C4247,
    ]
}

/// Load generator point Gy.
#[inline(never)]
fn load_gy() -> U256 {
    [
        0xCBB64068_37BF51F5,
        0x2BCE3357_6B315ECE,
        0x8EE7EB4A_7C0F9E16,
        0x4FE342E2_FE1A7F9B,
    ]
}

/// Load N/2 for low-s normalisation.
#[inline(never)]
fn load_n_half() -> U256 {
    [
        0x79DCE561_7E3192A8,
        0xDE737D56_D38BCF42,
        0x7FFFFFFF_FFFFFFFF,
        0x7FFFFFFF_80000000,
    ]
}

// ============================================================================
// 256-bit unsigned integer arithmetic
// ============================================================================

type U256 = [u64; 4];

const ZERO: U256 = [0, 0, 0, 0];
const ONE: U256 = [1, 0, 0, 0];

/// a + b, returns (result, carry)
#[inline]
fn u256_add(a: &U256, b: &U256) -> (U256, u64) {
    let mut r = [0u64; 4];
    let mut carry = 0u64;
    let mut i = 0;
    while i < 4 {
        let sum = (a[i] as u128) + (b[i] as u128) + (carry as u128);
        r[i] = sum as u64;
        carry = (sum >> 64) as u64;
        i += 1;
    }
    (r, carry)
}

/// a - b, returns (result, borrow). Branchless: the borrow-out of each
/// limb is bit 64 of the u128 difference, which is set exactly when the
/// subtraction wrapped.
#[inline]
fn u256_sub(a: &U256, b: &U256) -> (U256, u64) {
    let mut r = [0u64; 4];
    let mut borrow = 0u64;
    let mut i = 0;
    while i < 4 {
        let diff = (a[i] as u128)
            .wrapping_sub(b[i] as u128)
            .wrapping_sub(borrow as u128);
        r[i] = diff as u64;
        borrow = ((diff >> 64) & 1) as u64;
        i += 1;
    }
    (r, borrow)
}

/// Compare: returns 1 if a >= b, 0 otherwise. Constant-time.
fn u256_gte(a: &U256, b: &U256) -> u64 {
    let (_, borrow) = u256_sub(a, b);
    1 - borrow
}

fn u256_is_zero(a: &U256) -> bool {
    a[0] | a[1] | a[2] | a[3] == 0
}

// ============================================================================
// Modular arithmetic mod p (P-256 prime).
//
// Every routine in this section is constant-time in its operands.
// `fp_add` and `fp_sub` compute both the corrected and the
// uncorrected value and choose between them with `ct_select_u256` on a
// mask built from the carry or borrow; `fp_reduce` performs a fixed
// number of masked corrections rather than looping until the value is
// in range.
// ============================================================================

/// Modular addition: (a + b) mod p. The correction is always computed
/// and selected under a mask.
fn fp_add(a: &U256, b: &U256) -> U256 {
    let p = load_p();
    let (sum, carry) = u256_add(a, b);
    let (corrected, _) = u256_sub(&sum, &p);
    // Subtract p when the 256-bit sum overflowed or is already >= p.
    // Both `carry` and `u256_gte` are 0/1 and neither is branched on.
    let need = carry | u256_gte(&sum, &p);
    ct_select_u256(&sum, &corrected, need.wrapping_neg())
}

/// Modular subtraction: (a - b) mod p. The correction is always
/// computed and selected under a mask.
fn fp_sub(a: &U256, b: &U256) -> U256 {
    let p = load_p();
    let (diff, borrow) = u256_sub(a, b);
    let (corrected, _) = u256_add(&diff, &p);
    ct_select_u256(&diff, &corrected, borrow.wrapping_neg())
}

/// 256×256 → 512 bit multiplication
fn u256_mul_wide(a: &U256, b: &U256) -> [u64; 8] {
    let mut r = [0u128; 8];

    let mut i = 0;
    while i < 4 {
        let mut j = 0;
        while j < 4 {
            let prod = (a[i] as u128) * (b[j] as u128);
            r[i + j] += prod;
            // Propagate carry in u128 space
            r[i + j + 1] += r[i + j] >> 64;
            r[i + j] &= 0xFFFFFFFFFFFFFFFF;
            j += 1;
        }
        i += 1;
    }

    let mut out = [0u64; 8];
    i = 0;
    while i < 8 {
        out[i] = r[i] as u64;
        i += 1;
    }
    out
}

/// Reduction mod p of a 512-bit product by the NIST method (FIPS 186-4,
/// D.2.3), which the special form of the P-256 prime allows.
fn fp_reduce(t: &[u64; 8]) -> U256 {
    // p = 2^256 - 2^224 + 2^192 + 2^96 - 1
    // Split 512-bit t into 32-bit words for NIST reduction
    let mut s = [0u32; 16];
    let mut i = 0;
    while i < 8 {
        s[i * 2] = t[i] as u32;
        s[i * 2 + 1] = (t[i] >> 32) as u32;
        i += 1;
    }

    // s1 = (s7, s6, s5, s4, s3, s2, s1, s0)
    // s2 = (s15, s14, s13, s12, s11, 0, 0, 0)   * 2
    // s3 = (0, s15, s14, s13, s12, 0, 0, 0)     * 2
    // s4 = (s15, s14, 0, 0, 0, s10, s9, s8)
    // s5 = (s8, s13, s15, s14, s13, s11, s10, s9)
    // s6 = -(s10, s8, 0, 0, 0, s13, s12, s11)
    // s7 = -(s11, s9, 0, 0, s15, s14, s13, s12)
    // s8 = -(s12, 0, s10, s9, s8, s15, s14, s13)
    // s9 = -(s13, 0, s11, s10, s9, 0, s15, s14)
    // result = s1 + s2 + s3 + s4 + s5 - s6 - s7 - s8 - s9 mod p

    // Accumulate into i64 to handle carries/borrows
    let mut acc = [0i64; 8];

    // s1
    acc[0] += s[0] as i64;
    acc[1] += s[1] as i64;
    acc[2] += s[2] as i64;
    acc[3] += s[3] as i64;
    acc[4] += s[4] as i64;
    acc[5] += s[5] as i64;
    acc[6] += s[6] as i64;
    acc[7] += s[7] as i64;

    // s2 * 2: (s15, s14, s13, s12, s11, 0, 0, 0)
    acc[3] += 2 * s[11] as i64;
    acc[4] += 2 * s[12] as i64;
    acc[5] += 2 * s[13] as i64;
    acc[6] += 2 * s[14] as i64;
    acc[7] += 2 * s[15] as i64;

    // s3 * 2: (0, s15, s14, s13, s12, 0, 0, 0)
    acc[3] += 2 * s[12] as i64;
    acc[4] += 2 * s[13] as i64;
    acc[5] += 2 * s[14] as i64;
    acc[6] += 2 * s[15] as i64;

    // s4: (s15, s14, 0, 0, 0, s10, s9, s8)
    acc[0] += s[8] as i64;
    acc[1] += s[9] as i64;
    acc[2] += s[10] as i64;
    acc[6] += s[14] as i64;
    acc[7] += s[15] as i64;

    // s5: (s8, s13, s15, s14, s13, s11, s10, s9)
    acc[0] += s[9] as i64;
    acc[1] += s[10] as i64;
    acc[2] += s[11] as i64;
    acc[3] += s[13] as i64;
    acc[4] += s[14] as i64;
    acc[5] += s[15] as i64;
    acc[6] += s[13] as i64;
    acc[7] += s[8] as i64;

    // -s6: -(s10, s8, 0, 0, 0, s13, s12, s11)
    acc[0] -= s[11] as i64;
    acc[1] -= s[12] as i64;
    acc[2] -= s[13] as i64;
    acc[6] -= s[8] as i64;
    acc[7] -= s[10] as i64;

    // -s7: -(s11, s9, 0, 0, s15, s14, s13, s12)
    acc[0] -= s[12] as i64;
    acc[1] -= s[13] as i64;
    acc[2] -= s[14] as i64;
    acc[3] -= s[15] as i64;
    acc[6] -= s[9] as i64;
    acc[7] -= s[11] as i64;

    // -s8: -(s12, 0, s10, s9, s8, s15, s14, s13)
    acc[0] -= s[13] as i64;
    acc[1] -= s[14] as i64;
    acc[2] -= s[15] as i64;
    acc[3] -= s[8] as i64;
    acc[4] -= s[9] as i64;
    acc[5] -= s[10] as i64;
    acc[7] -= s[12] as i64;

    // -s9: -(s13, 0, s11, s10, s9, 0, s15, s14)
    acc[0] -= s[14] as i64;
    acc[1] -= s[15] as i64;
    acc[3] -= s[9] as i64;
    acc[4] -= s[10] as i64;
    acc[5] -= s[11] as i64;
    acc[7] -= s[13] as i64;

    // Propagate carries through the 32-bit limbs
    let mut carry: i64 = 0;
    i = 0;
    while i < 8 {
        acc[i] += carry;
        carry = acc[i] >> 32;
        acc[i] &= 0xFFFFFFFF;
        i += 1;
    }

    // Reassemble into U256
    let mut result: U256 = [
        (acc[0] as u64) | ((acc[1] as u64) << 32),
        (acc[2] as u64) | ((acc[3] as u64) << 32),
        (acc[4] as u64) | ((acc[5] as u64) << 32),
        (acc[6] as u64) | ((acc[7] as u64) << 32),
    ];

    // Fixed-trip-count correction. The value being reduced is
    //   V = carry·2^256 + result
    // with `carry` signed. The NIST sum above adds at most
    // (1 + 2 + 2 + 1 + 1) = 7 and subtracts at most 4 full 256-bit
    // terms, so V lies in (-4·2^256, 7·2^256).
    //
    // Both phases run a fixed number of iterations and apply their
    // correction under a mask, so neither the trip count nor the
    // branch pattern depends on V.
    let p = load_p();

    // Phase 1 — lift V to non-negative. Adding p when V < 0 preserves
    // the invariant either way: if `result + p` overflows, the carry-out
    // cancels one unit of 2^256, otherwise `carry` is unchanged and the
    // whole value still rises by p. Since p > 0.99·2^256 and
    // V > -4·2^256, five additions always suffice.
    let mut i2 = 0;
    while i2 < 5 {
        // All-ones exactly when `carry` is negative.
        let neg = (carry >> 63) as u64;
        let (sum, carry_out) = u256_add(&result, &p);
        result = ct_select_u256(&result, &sum, neg);
        carry = carry.wrapping_add((carry_out & neg & 1) as i64);
        i2 += 1;
    }

    // Phase 2 — bring V below p. V is now in [0, 7·2^256), i.e. under
    // 7.01·p, so eight masked subtractions always suffice. The
    // condition is "carry is non-zero" (then V >= 2^256 > p) "or the
    // low 256 bits are already >= p".
    let mut i3 = 0;
    while i3 < 8 {
        let c = carry as u64;
        // All-ones when `carry != 0`.
        let carry_nonzero = !ct_eq_u64(c, 0);
        let need = carry_nonzero | u256_gte(&result, &p).wrapping_neg();
        let (diff, borrow) = u256_sub(&result, &p);
        result = ct_select_u256(&result, &diff, need);
        carry = carry.wrapping_sub((borrow & need & 1) as i64);
        i3 += 1;
    }

    result
}

/// Modular multiplication: (a * b) mod p. One copy, which every caller
/// shares.
#[inline(never)]
fn fp_mul(a: &U256, b: &U256) -> U256 {
    let t = u256_mul_wide(a, b);
    fp_reduce(&t)
}

/// Modular squaring: a^2 mod p
fn fp_sqr(a: &U256) -> U256 {
    fp_mul(a, a)
}

// ============================================================================
// Modular arithmetic mod n (curve order).
//
// Constant-time in its operands, on the same terms as the mod-p
// section: masked corrections instead of conditional ones, and a
// Montgomery multiplication with fixed trip counts. This layer carries
// the ECDSA nonce and the KEY_VAULT slot scalar.
// ============================================================================

/// Reduce mod n, for `a < 2n`. Since `n > 2^255`, any 256-bit input
/// satisfies that, so one masked conditional subtraction is exact.
fn mod_n_reduce(a: &U256) -> U256 {
    let n = load_n();
    let (r, borrow) = u256_sub(a, &n);
    ct_select_u256(&r, a, borrow.wrapping_neg())
}

fn fn_add(a: &U256, b: &U256) -> U256 {
    let n = load_n();
    let (sum, carry) = u256_add(a, b);
    let (corrected, _) = u256_sub(&sum, &n);
    let need = carry | u256_gte(&sum, &n);
    ct_select_u256(&sum, &corrected, need.wrapping_neg())
}

/// `a·b` as 64 bits. Armv6-M multiplies 32 by 32 into 32 bits only, so the
/// product is four 16-bit partial products; elsewhere it is the core's
/// widening multiply.
#[cfg(all(target_arch = "arm", not(target_has_atomic = "ptr")))]
#[inline(always)]
fn mul32(a: u32, b: u32) -> u64 {
    let (al, ah) = (a & 0xFFFF, a >> 16);
    let (bl, bh) = (b & 0xFFFF, b >> 16);
    let mid = (al * bh) as u64 + (ah * bl) as u64;
    (al * bl) as u64 + (mid << 16) + (((ah * bh) as u64) << 32)
}

#[cfg(not(all(target_arch = "arm", not(target_has_atomic = "ptr"))))]
#[inline(always)]
fn mul32(a: u32, b: u32) -> u64 {
    (a as u64) * (b as u64)
}

/// The eight 32-bit limbs of `a`, least significant first.
#[inline(always)]
fn limbs32(a: &U256) -> [u32; 8] {
    [
        a[0] as u32,
        (a[0] >> 32) as u32,
        a[1] as u32,
        (a[1] >> 32) as u32,
        a[2] as u32,
        (a[2] >> 32) as u32,
        a[3] as u32,
        (a[3] >> 32) as u32,
    ]
}

/// Montgomery product mod n, `a·b·2^-256 mod n` (CIOS on 32-bit limbs),
/// for `b < n` and any 256-bit `a`.
///
/// Constant-time: fixed trip counts, and the final reduction from
/// `[0, 2n)` is a masked subtraction.
#[inline(never)]
pub fn mont_n(a: &U256, b: &U256) -> U256 {
    let a = limbs32(a);
    let b = limbs32(b);
    let n = limbs32(&load_n());
    let mut t = [0u32; 10];
    let mut i = 0;
    while i < 8 {
        // t += a[i]·b
        let ai = a[i];
        let mut c = 0u64;
        let mut j = 0;
        while j < 8 {
            let s = t[j] as u64 + mul32(ai, b[j]) + c;
            t[j] = s as u32;
            c = s >> 32;
            j += 1;
        }
        let s = t[8] as u64 + c;
        t[8] = s as u32;
        t[9] = (s >> 32) as u32;
        // t = (t + q·n) / 2^32, with q chosen so the low limb cancels.
        let q = t[0].wrapping_mul(N0INV32);
        let s = t[0] as u64 + mul32(q, n[0]);
        let mut c = s >> 32;
        let mut j = 1;
        while j < 8 {
            let s = t[j] as u64 + mul32(q, n[j]) + c;
            t[j - 1] = s as u32;
            c = s >> 32;
            j += 1;
        }
        let s = t[8] as u64 + c;
        t[7] = s as u32;
        t[8] = t[9] + (s >> 32) as u32;
        i += 1;
    }
    // t < 2n: subtract n unless t was already below it.
    let mut d = [0u32; 8];
    let mut borrow = 0u64;
    let mut j = 0;
    while j < 8 {
        let s = (t[j] as u64).wrapping_sub(n[j] as u64).wrapping_sub(borrow);
        d[j] = s as u32;
        borrow = (s >> 63) & 1;
        j += 1;
    }
    let keep = ((borrow as u32) & (t[8] ^ 1)).wrapping_neg();
    let mut r = ZERO;
    let mut j = 0;
    while j < 4 {
        let lo = (t[2 * j] & keep) | (d[2 * j] & !keep);
        let hi = (t[2 * j + 1] & keep) | (d[2 * j + 1] & !keep);
        r[j] = (lo as u64) | ((hi as u64) << 32);
        j += 1;
    }
    r
}

/// `a·b mod n`: a Montgomery product, then one by `R²` to leave the
/// Montgomery form, for `b < n`.
pub fn fn_mul(a: &U256, b: &U256) -> U256 {
    mont_n(&mont_n(a, b), &load_r2_mod_n())
}

/// Modular inverse mod n, in one call: [`ScalarInverseState`] run to
/// completion.
fn fn_inv(a: &U256) -> U256 {
    let mut st = ScalarInverseState::new(a);
    st.step(0);
    let inv = st.result();
    st.zeroise();
    inv
}

// ============================================================================
// Inversion by Fermat's little theorem, one multiplication a unit
// ============================================================================

/// The field an inversion works in.
const FIELD_P: u8 = 0;
const FIELD_N: u8 = 1;

/// Exponent bits of an inversion.
const EXP_BITS: u16 = 256;

/// `a^(m-2)` for the prime `m` of [`FIELD_P`] or [`FIELD_N`], right to
/// left, one multiplication a [`unit`](Self::unit): the multiply of a set
/// exponent bit, or the squaring that moves to the next bit. The exponent
/// is public, so which units multiply and which square is fixed; the last
/// bit's squaring, which nothing reads, is not made.
///
/// Mod p the values are plain; mod n they are in the Montgomery form, so
/// the input is `a·R` and the result `a⁻¹·R`.
#[derive(Clone, Copy)]
struct Fermat {
    result: U256,
    base: U256,
    /// Next exponent bit, 0 up to [`EXP_BITS`].
    bit: u16,
    /// The current bit's multiply is made (1) or not yet (0).
    mul_done: u8,
    field: u8,
}

impl Fermat {
    const fn empty() -> Self {
        Self {
            result: ZERO,
            base: ZERO,
            bit: EXP_BITS,
            mul_done: 0,
            field: FIELD_P,
        }
    }

    /// `a⁻¹ mod p`; 0 for 0.
    fn mod_p(a: &U256) -> Self {
        Self {
            result: ONE,
            base: *a,
            bit: 0,
            mul_done: 0,
            field: FIELD_P,
        }
    }

    /// `a⁻¹·R mod n` from `a·R mod n`.
    fn mod_n(a_mont: &U256) -> Self {
        Self {
            result: load_r_mod_n(),
            base: *a_mont,
            bit: 0,
            mul_done: 0,
            field: FIELD_N,
        }
    }

    fn complete(&self) -> bool {
        self.bit >= EXP_BITS
    }

    fn mul(&self, a: &U256, b: &U256) -> U256 {
        if self.field == FIELD_P {
            fp_mul(a, b)
        } else {
            mont_n(a, b)
        }
    }

    /// One multiplication; true once the inversion is complete.
    fn unit(&mut self) -> bool {
        if self.complete() {
            return true;
        }
        let e = if self.field == FIELD_P {
            load_p_minus_2()
        } else {
            load_n_minus_2()
        };
        let j = self.bit;
        let set = (e[usize::from(j >> 6) & 3] >> (j & 63)) & 1 == 1;
        if set && self.mul_done == 0 {
            self.result = self.mul(&self.result, &self.base);
            self.mul_done = 1;
            if j == EXP_BITS - 1 {
                self.bit = EXP_BITS;
            }
        } else {
            if j < EXP_BITS - 1 {
                self.base = self.mul(&self.base, &self.base);
            }
            self.bit += 1;
            self.mul_done = 0;
        }
        if self.complete() {
            zeroize_u256(&mut self.base);
        }
        self.complete()
    }

    /// Run units to the end.
    fn run(&mut self) -> U256 {
        while !self.unit() {}
        self.result
    }

    fn zeroise(&mut self) {
        zeroize_u256(&mut self.result);
        zeroize_u256(&mut self.base);
        self.bit = EXP_BITS;
        self.mul_done = 0;
    }
}

/// Fermat bits a stepped inversion folds per ladder bit of its caller's
/// budget.
pub const FERMAT_BITS_PER_LADDER_BIT: u16 = 4;

/// `a⁻¹ mod n` by Fermat's little theorem, `a^(n-2)`, a bounded number of
/// exponent bits per [`step`](Self::step). The exponent is public, so the
/// schedule is fixed. The value enters the Montgomery form mod n when the
/// state is made and leaves it in [`result`](Self::result).
pub struct ScalarInverseState {
    f: Fermat,
}

impl ScalarInverseState {
    /// No inversion: complete, with nothing in it.
    pub const fn empty() -> Self {
        Self { f: Fermat::empty() }
    }

    /// Start inverting `a`.
    pub fn new(a: &U256) -> Self {
        Self {
            f: Fermat::mod_n(&mont_n(a, &load_r2_mod_n())),
        }
    }

    pub fn complete(&self) -> bool {
        self.f.complete()
    }

    /// Fold up to `bits` more exponent bits (0: every one left). True once
    /// the inversion is complete.
    pub fn step(&mut self, bits: u16) -> bool {
        let until = if bits == 0 {
            EXP_BITS
        } else {
            self.f.bit.saturating_add(bits)
        };
        while !self.f.complete() && self.f.bit < until {
            self.f.unit();
        }
        self.f.complete()
    }

    /// The inverse, once [`complete`](Self::complete).
    pub fn result(&self) -> U256 {
        mont_n(&self.f.result, &ONE)
    }

    /// Wipe the value and the inverse.
    pub fn zeroise(&mut self) {
        self.f.zeroise();
    }
}

// ============================================================================
// Constant-time helpers
// ============================================================================

/// Zeroise a byte buffer via volatile writes. `#[inline(never)]` prevents
/// the compiler from eliding the stores after proving the buffer is dead.
#[inline(never)]
fn zeroize(buf: &mut [u8]) {
    let mut i = 0;
    while i < buf.len() {
        // SAFETY: `i < buf.len()` (loop bound); volatile write keeps the
        // store live even when the compiler proves the buffer is dead.
        unsafe {
            core::ptr::write_volatile(buf.as_mut_ptr().add(i), 0);
        }
        i += 1;
    }
}

/// Zeroise a U256 via volatile writes.
#[inline(never)]
fn zeroize_u256(v: &mut U256) {
    let mut i = 0;
    while i < 4 {
        // SAFETY: `i < 4 = U256::len()`; volatile write through fixed-size array.
        unsafe {
            core::ptr::write_volatile(v.as_mut_ptr().add(i), 0);
        }
        i += 1;
    }
}

/// Constant-time u64 equality: returns `0xFFFF_FFFF_FFFF_FFFF` if
/// `a == b`, else 0. No data-dependent branch.
#[inline(always)]
fn ct_eq_u64(a: u64, b: u64) -> u64 {
    let x = a ^ b;
    // `(x | -x) >> 63` is 1 when x != 0 and 0 when x == 0; invert the
    // low bit and sign-extend it to a full mask.
    let bit = !((x | x.wrapping_neg()) >> 63) & 1;
    bit.wrapping_neg()
}

/// Constant-time select on a U256: returns `b` if mask is all-ones,
/// `a` if mask is all-zeros.
#[inline(always)]
fn ct_select_u256(a: &U256, b: &U256, mask: u64) -> U256 {
    let mut r = [0u64; 4];
    let mut i = 0;
    while i < 4 {
        r[i] = (a[i] & !mask) | (b[i] & mask);
        i += 1;
    }
    r
}

/// Constant-time zero test on a U256: returns all-ones if every limb
/// is zero, else 0. Folds all four limbs, so the position of the first
/// non-zero limb is not observable.
#[inline(always)]
fn ct_is_zero_u256(a: &U256) -> u64 {
    ct_eq_u64(a[0] | a[1] | a[2] | a[3], 0)
}

// ============================================================================
// The ladder: a register machine running a program of field operations
// ============================================================================

/// One operation: `[op, a, b, c]`.
///
/// - `MUL`/`ADD`/`SUB d a b`: `reg[d] = reg[a] ∘ reg[b]` mod p.
/// - `ISZ m r`: `mask[m]` = all ones when `reg[r]` is zero.
/// - `AND m a b`: `mask[m] = mask[a] & mask[b]`.
/// - `SELID p m`: the point at `reg[p..p+3]` becomes the identity
///   `(0, 1, 0)` under `mask[m]`.
/// - `SELP p q m`: the point at `p` becomes the point at `q` under
///   `mask[m]`.
/// - `COPYP p q`: the point at `p` becomes the point at `q`.
/// - `MOV d a`: `reg[d] = reg[a]`.
/// - `CSWAP`: `R0` and `R1` swap under the ladder's current scalar bit.
type Op = [u8; 4];

const OP_MUL: u8 = 0;
const OP_ADD: u8 = 1;
const OP_SUB: u8 = 2;
const OP_ISZ: u8 = 3;
const OP_AND: u8 = 4;
const OP_SELID: u8 = 5;
const OP_SELP: u8 = 6;
const OP_COPYP: u8 = 7;
const OP_MOV: u8 = 8;
const OP_CSWAP: u8 = 9;

/// The registers: `R0`, `R1`, the doubling `D` (each a Jacobian point,
/// x, y, z), then temporaries.
const X0: u8 = 0;
const Y0: u8 = 1;
const Z0: u8 = 2;
const X1: u8 = 3;
const Y1: u8 = 4;
const Z1: u8 = 5;
const XD: u8 = 6;
const YD: u8 = 7;
const ZD: u8 = 8;
const T0: u8 = 9;
const T1: u8 = 10;
const T2: u8 = 11;
const T3: u8 = 12;
const T4: u8 = 13;
const T5: u8 = 14;
const T6: u8 = 15;
const NREG: usize = 16;

/// The masks.
const M_HZ: u8 = 0;
const M_RZ: u8 = 1;
const M_SID: u8 = 2;
const M_OID: u8 = 3;
const NMASK: usize = 4;

/// Operations of one ladder bit.
pub const LADDER_OPS: usize = 60;

/// One ladder bit: `(R0, R1) = (2·R0, R0 + R1)` between two swaps by the
/// scalar bit. The doubling is dbl-2001-b (a = -3); the addition is the
/// generic Jacobian addition into `G = (T4, T5, T6)`, its doubling case
/// (`h == 0 && r == 0`, the same point twice) being `D`. Its outcomes are
/// chosen under masks: the identity for inverse points (`h == 0`), `D`
/// for the same point, `R1` when `R0` is the identity and `R0` when `R1`
/// is, the last overriding the rest. Operations 1 to 58 alone are the
/// addition `R1 = R0 + R1`.
pub const LADDER: [Op; LADDER_OPS] = [
    [OP_CSWAP, 0, 0, 0],
    // D = 2·R0.
    [OP_MUL, T0, Y0, Y0], // s = y²
    [OP_MUL, T1, X0, X0], // x²
    [OP_ADD, T2, T1, T1],
    [OP_ADD, T1, T2, T1], // 3x²
    [OP_MUL, T2, Z0, Z0], // z²
    [OP_MUL, T2, T2, T2], // z⁴
    [OP_ADD, T3, T2, T2],
    [OP_ADD, T2, T3, T2], // 3z⁴
    [OP_SUB, T1, T1, T2], // m = 3x² - 3z⁴
    [OP_MUL, T2, X0, T0], // x·s
    [OP_ADD, T2, T2, T2],
    [OP_ADD, T2, T2, T2], // t = 4x·s
    [OP_MUL, T3, T1, T1], // m²
    [OP_ADD, T4, T2, T2], // 2t
    [OP_SUB, XD, T3, T4], // x3 = m² - 2t
    [OP_ADD, T0, T0, T0], // 2s
    [OP_MUL, T0, T0, T0], // 4s²
    [OP_ADD, T0, T0, T0], // 8s²
    [OP_SUB, T2, T2, XD], // t - x3
    [OP_MUL, T2, T1, T2], // m·(t - x3)
    [OP_SUB, YD, T2, T0], // y3
    [OP_ADD, T3, Y0, Y0], // 2y
    [OP_MUL, ZD, T3, Z0], // z3 = 2y·z
    // G = R0 + R1, generic.
    [OP_MUL, T0, Z0, Z0], // z1²
    [OP_MUL, T1, Z1, Z1], // z2²
    [OP_MUL, T2, X0, T1], // u1 = x1·z2²
    [OP_MUL, T3, X1, T0], // u2 = x2·z1²
    [OP_MUL, T1, Z1, T1], // z2³
    [OP_MUL, T1, Y0, T1], // s1 = y1·z2³
    [OP_MUL, T0, Z0, T0], // z1³
    [OP_MUL, T0, Y1, T0], // s2 = y2·z1³
    [OP_SUB, T3, T3, T2], // h = u2 - u1
    [OP_SUB, T0, T0, T1], // r = s2 - s1
    [OP_ISZ, M_HZ, T3, 0],
    [OP_ISZ, M_RZ, T0, 0],
    [OP_MUL, T4, T3, T3], // h²
    [OP_MUL, T5, T3, T4], // h³
    [OP_MUL, T4, T2, T4], // v = u1·h²
    [OP_MUL, T2, T0, T0], // r²
    [OP_SUB, T2, T2, T5], // r² - h³
    [OP_ADD, T6, T4, T4], // 2v
    [OP_SUB, T2, T2, T6], // x3
    [OP_SUB, T6, T4, T2], // v - x3
    [OP_MUL, T6, T0, T6], // r·(v - x3)
    [OP_MUL, T5, T1, T5], // s1·h³
    [OP_SUB, T5, T6, T5], // y3
    [OP_MUL, T6, Z0, Z1], // z1·z2
    [OP_MUL, T6, T6, T3], // z3 = z1·z2·h
    [OP_MOV, T4, T2, 0],
    // The outcome.
    [OP_ISZ, M_SID, Z0, 0],
    [OP_ISZ, M_OID, Z1, 0],
    [OP_SELID, T4, M_HZ, 0],
    [OP_AND, M_RZ, M_HZ, M_RZ],
    [OP_SELP, T4, XD, M_RZ],
    [OP_SELP, T4, X1, M_SID],
    [OP_SELP, T4, X0, M_OID],
    [OP_COPYP, X1, T4, 0],
    [OP_COPYP, X0, XD, 0],
    [OP_CSWAP, 0, 0, 0],
];

/// Every register and mask the program names is in its file, the points'
/// three coordinates included.
const _: () = {
    let mut i = 0;
    while i < LADDER_OPS {
        let [op, a, b, c] = LADDER[i];
        let (a, b, c) = (a as usize, b as usize, c as usize);
        let ok = match op {
            OP_MUL | OP_ADD | OP_SUB => a < NREG && b < NREG && c < NREG,
            OP_ISZ => a < NMASK && b < NREG,
            OP_AND => a < NMASK && b < NMASK && c < NMASK,
            OP_SELID => a + 2 < NREG && b < NMASK,
            OP_SELP => a + 2 < NREG && b + 2 < NREG && c < NMASK,
            OP_COPYP => a + 2 < NREG && b + 2 < NREG,
            OP_MOV => a < NREG && b < NREG,
            _ => op == OP_CSWAP,
        };
        assert!(ok);
        i += 1;
    }
};

/// The ladder's state: the register file, the masks, the scalar and the
/// program counter, kept between units.
struct Machine {
    regs: [U256; NREG],
    masks: [u64; NMASK],
    k: U256,
    /// The ladder bit in hand, 255 down to 0; -1 once done.
    bit: i16,
    /// The next operation of the bit.
    pc: u8,
}

impl Machine {
    const fn empty() -> Self {
        Self {
            regs: [ZERO; NREG],
            masks: [0; NMASK],
            k: ZERO,
            bit: -1,
            pc: 0,
        }
    }

    /// `k·(px, py)` from its first operation.
    fn start(&mut self, k: &U256, px: &U256, py: &U256) {
        self.regs[0] = ZERO;
        self.regs[1] = ONE;
        self.regs[2] = ZERO;
        self.regs[3] = *px;
        self.regs[4] = *py;
        self.regs[5] = ONE;
        self.k = *k;
        self.bit = 255;
        self.pc = 0;
    }

    fn done(&self) -> bool {
        self.bit < 0
    }

    fn reg(&self, i: u8) -> U256 {
        match self.regs.get(usize::from(i)) {
            Some(r) => *r,
            None => ZERO,
        }
    }

    fn set(&mut self, i: u8, v: &U256) {
        if let Some(r) = self.regs.get_mut(usize::from(i)) {
            *r = *v;
        }
    }

    fn mask(&self, i: u8) -> u64 {
        match self.masks.get(usize::from(i)) {
            Some(m) => *m,
            None => 0,
        }
    }

    fn set_mask(&mut self, i: u8, m: u64) {
        if let Some(r) = self.masks.get_mut(usize::from(i)) {
            *r = m;
        }
    }

    /// The point at `p` becomes the point at `q` where `mask` is set.
    fn select_point(&mut self, p: u8, q: u8, mask: u64) {
        let mut i = 0;
        while i < 3 {
            let v = ct_select_u256(&self.reg(p + i), &self.reg(q + i), mask);
            self.set(p + i, &v);
            i += 1;
        }
    }

    fn exec(&mut self, op: Op) {
        let [code, a, b, c] = op;
        match code {
            OP_MUL => {
                let v = fp_mul(&self.reg(b), &self.reg(c));
                self.set(a, &v);
            }
            OP_ADD => {
                let v = fp_add(&self.reg(b), &self.reg(c));
                self.set(a, &v);
            }
            OP_SUB => {
                let v = fp_sub(&self.reg(b), &self.reg(c));
                self.set(a, &v);
            }
            OP_ISZ => self.set_mask(a, ct_is_zero_u256(&self.reg(b))),
            OP_AND => self.set_mask(a, self.mask(b) & self.mask(c)),
            OP_SELID => {
                let m = self.mask(b);
                let x = ct_select_u256(&self.reg(a), &ZERO, m);
                let y = ct_select_u256(&self.reg(a + 1), &ONE, m);
                let z = ct_select_u256(&self.reg(a + 2), &ZERO, m);
                self.set(a, &x);
                self.set(a + 1, &y);
                self.set(a + 2, &z);
            }
            OP_SELP => self.select_point(a, b, self.mask(c)),
            OP_COPYP => self.select_point(a, b, u64::MAX),
            OP_MOV => {
                let v = self.reg(b);
                self.set(a, &v);
            }
            _ => {
                let b = self.bit as u16;
                let word = self.k[usize::from(b >> 6) & 3];
                let mask = ((word >> (b & 63)) & 1).wrapping_neg();
                let mut i = 0;
                while i < 3 {
                    let mut l = 0;
                    while l < 4 {
                        let t = mask & (self.regs[i][l] ^ self.regs[3 + i][l]);
                        self.regs[i][l] ^= t;
                        self.regs[3 + i][l] ^= t;
                        l += 1;
                    }
                    i += 1;
                }
            }
        }
    }

    fn op(pc: u8) -> Op {
        match LADDER.get(usize::from(pc)) {
            Some(op) => *op,
            None => [OP_CSWAP, 0, 0, 0],
        }
    }

    /// The unit the next operation is.
    fn next_unit(&self) -> Unit {
        match Self::op(self.pc)[0] {
            OP_MUL => Unit::FpMul,
            OP_ADD | OP_SUB => Unit::FpAdd,
            _ => Unit::Misc,
        }
    }

    /// One operation; true once the product is done.
    fn step_unit(&mut self) -> bool {
        if self.bit < 0 {
            return true;
        }
        self.exec(Self::op(self.pc));
        self.pc += 1;
        if usize::from(self.pc) >= LADDER_OPS {
            self.pc = 0;
            self.bit -= 1;
        }
        self.bit < 0
    }

    /// The rest of the ladder bit in hand; true once the product is done.
    fn step_bit(&mut self) -> bool {
        loop {
            let last = usize::from(self.pc) + 1 >= LADDER_OPS;
            if self.step_unit() || last {
                return self.done();
            }
        }
    }

    /// `R1 = R0 + R1`, whole.
    fn add(&mut self) {
        let mut pc = 1;
        while pc < LADDER_OPS as u8 - 1 {
            self.exec(Self::op(pc));
            pc += 1;
        }
    }

    /// `R0`'s affine coordinates, whole: `(0, 0)` for the identity.
    fn affine(&self) -> (U256, U256) {
        affine(&self.regs[0], &self.regs[1], &self.regs[2])
    }

    fn zeroise(&mut self) {
        let mut i = 0;
        while i < NREG {
            zeroize_u256(&mut self.regs[i]);
            i += 1;
        }
        let mut i = 0;
        while i < NMASK {
            // SAFETY: `i < NMASK` indexes inside `masks`.
            unsafe { core::ptr::write_volatile(self.masks.as_mut_ptr().add(i), 0) };
            i += 1;
        }
        zeroize_u256(&mut self.k);
        self.bit = -1;
        self.pc = 0;
    }
}

/// The affine coordinates of the Jacobian `(x, y, z)`, whole: `(0, 0)` for
/// the identity, whose inverse `z` is 0.
fn affine(x: &U256, y: &U256, z: &U256) -> (U256, U256) {
    let z_inv = Fermat::mod_p(z).run();
    let z_inv2 = fp_sqr(&z_inv);
    let z_inv3 = fp_mul(&z_inv2, &z_inv);
    (fp_mul(x, &z_inv2), fp_mul(y, &z_inv3))
}

/// Scalar multiplication on the ladder, whole: `k·(px, py)`.
///
/// # Timing
///
/// Constant-time in the scalar. The ladder is regular — the same
/// operations every bit whatever the bit is — the swap masks and XORs
/// every coordinate limb unconditionally, the program has no
/// exceptional-case branch, and the `fp_*` layer underneath has fixed trip
/// counts with masked corrections. No scalar bit selects a control-flow
/// edge or a load address.
///
/// That property is load-bearing rather than hygiene: for ECDSA the
/// multiplied scalar is the per-signature nonce `k`, partial knowledge
/// of which across a set of signatures is the input to
/// hidden-number-problem lattice recovery of the long-term key, and for
/// ECDH it is the vault's private key itself, measured again on every
/// agreement.
fn scalar_mul_ct(k: &U256, px: &U256, py: &U256) -> Machine {
    let mut m = Machine::empty();
    m.start(k, px, py);
    while !m.step_unit() {}
    m
}

// ============================================================================
// Serialization
// ============================================================================

fn u256_from_be(bytes: &[u8]) -> U256 {
    // Input: 32 bytes big-endian
    let mut r = [0u64; 4];
    r[3] = u64::from_be_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    r[2] = u64::from_be_bytes([
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    ]);
    r[1] = u64::from_be_bytes([
        bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
    ]);
    r[0] = u64::from_be_bytes([
        bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
    ]);
    r
}

fn u256_to_be(a: &U256) -> [u8; 32] {
    let mut out = [0u8; 32];
    let b3 = a[3].to_be_bytes();
    let b2 = a[2].to_be_bytes();
    let b1 = a[1].to_be_bytes();
    let b0 = a[0].to_be_bytes();
    // SAFETY: four 8-byte copies into the four 8-byte sub-slices of `out`;
    // disjoint sub-ranges totalling exactly 32 bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(b3.as_ptr(), out.as_mut_ptr(), 8);
        core::ptr::copy_nonoverlapping(b2.as_ptr(), out.as_mut_ptr().add(8), 8);
        core::ptr::copy_nonoverlapping(b1.as_ptr(), out.as_mut_ptr().add(16), 8);
        core::ptr::copy_nonoverlapping(b0.as_ptr(), out.as_mut_ptr().add(24), 8);
    }
    out
}

/// The uncompressed encoding `0x04 || x || y`.
fn encode_point(x: &U256, y: &U256) -> [u8; 65] {
    let mut pk = [0u8; 65];
    pk[0] = 0x04;
    pk[1..33].copy_from_slice(&u256_to_be(x));
    pk[33..65].copy_from_slice(&u256_to_be(y));
    pk
}

// ============================================================================
// Public API
// ============================================================================

/// Public-key validation: is the affine point (x, y) on the P-256 curve
/// y² ≡ x³ - 3x + b (mod p)?
///
/// Without this gate a caller can submit a point on a different curve
/// (different b) whose order has small factors, and use the resulting
/// ECDH agreements to recover bits of the vault's private scalar over
/// repeated calls — the invalid-curve attack. The KEY_VAULT slot key is
/// long-lived and reachable from module code, so the point must be
/// pinned to P-256 before any scalar multiplication touches it.
pub fn is_on_curve(x: &U256, y: &U256) -> bool {
    on_curve_with(x, &fp_sqr(y), &fp_sqr(x))
}

/// [`is_on_curve`] given `y²` and `x²`.
fn on_curve_with(x: &U256, y_sq: &U256, x_sq: &U256) -> bool {
    let x_cubed = fp_mul(x_sq, x);
    let two_x = fp_add(x, x);
    let three_x = fp_add(&two_x, x);
    let rhs = fp_add(&fp_sub(&x_cubed, &three_x), &load_b());
    // Constant-time equality over the U256 limbs.
    let mut diff = 0u64;
    let mut i = 0;
    while i < 4 {
        diff |= y_sq[i] ^ rhs[i];
        i += 1;
    }
    diff == 0
}

/// The encoding checks of [`decode_public_point`], the curve equation
/// aside: the length and prefix, canonical coordinates and not `(0, 0)`.
fn decode_public_coordinates(encoded: &[u8]) -> Option<(U256, U256)> {
    let offset = if encoded.len() == 65 {
        if encoded[0] != 0x04 {
            return None;
        }
        1
    } else if encoded.len() == 64 {
        0
    } else {
        return None;
    };

    let x = u256_from_be(&encoded[offset..offset + 32]);
    let y = u256_from_be(&encoded[offset + 32..offset + 64]);

    let p = load_p();
    if u256_gte(&x, &p) != 0 || u256_gte(&y, &p) != 0 {
        return None;
    }
    if x == ZERO && y == ZERO {
        return None;
    }
    Some((x, y))
}

/// The single decode-and-validate gate for every P-256 public point that
/// arrives from outside the kernel — KEY_VAULT `ECDH` peer shares and
/// `VERIFY` public keys.
///
/// Accepts the SEC 1 uncompressed encoding `0x04 || X || Y` (65 bytes)
/// and the bare `X || Y` form (64 bytes). Compressed prefixes
/// (`0x02`/`0x03`) are not supported; any other prefix or length is
/// malformed.
///
/// A point survives only if all of these hold:
///   - X and Y are canonical, each numerically less than `p` (a
///     non-reduced coordinate has two encodings, so accepting one lets
///     a caller vary the wire bytes without varying the point);
///   - the point is not the affine identity `(0, 0)`;
///   - it satisfies y² ≡ x³ - 3x + b (mod p), pinning it to P-256
///     rather than another curve over the same field with a smooth
///     order;
///   - it is therefore in the prime-order group, P-256 having cofactor
///     1 and every on-curve non-identity point generating it.
fn decode_public_point(encoded: &[u8]) -> Option<(U256, U256)> {
    let (x, y) = decode_public_coordinates(encoded)?;
    if !is_on_curve(&x, &y) {
        return None;
    }
    Some((x, y))
}

/// True when `encoded` is a P-256 public point the kernel will use.
/// Callers holding an encoded key before they need the coordinates gate
/// on this, so a bad point is refused at the boundary it entered through
/// rather than inside a scalar multiplication.
pub fn public_point_is_valid(encoded: &[u8]) -> bool {
    decode_public_point(encoded).is_some()
}

/// [`public_point_is_valid`] in units a meter spends: the encoding at
/// [`start`](Self::start), then `y²`, then `x²`, then the curve equation.
pub struct PointCheck {
    x: U256,
    y: U256,
    y_sq: U256,
    x_sq: U256,
    /// The units run: 0, 1 once `y²` is in hand, 2 once `x²` is.
    done: u8,
}

impl PointCheck {
    /// No check in hand: every byte zero, so a holder that resets to it
    /// keeps nothing of the last point it checked.
    pub const fn empty() -> Self {
        Self {
            x: [0; 4],
            y: [0; 4],
            y_sq: [0; 4],
            x_sq: [0; 4],
            done: 0,
        }
    }

    /// The check of `encoded`; `None` when its encoding is refused.
    pub fn start(encoded: &[u8]) -> Option<Self> {
        let (x, y) = decode_public_coordinates(encoded)?;
        Some(Self {
            x,
            y,
            y_sq: [0; 4],
            x_sq: [0; 4],
            done: 0,
        })
    }

    /// The units [`step`](Self::step) takes.
    pub const STEPS: u32 = 3;

    /// One unit; whether the point is on the curve once the last has run.
    pub fn step(&mut self) -> Option<bool> {
        match self.done {
            0 => {
                self.y_sq = fp_sqr(&self.y);
                self.done = 1;
                None
            }
            1 => {
                self.x_sq = fp_sqr(&self.x);
                self.done = 2;
                None
            }
            _ => Some(on_curve_with(&self.x, &self.y_sq, &self.x_sq)),
        }
    }
}

/// Whether `private_key` is a scalar in `[1, n-1]`, the keys
/// [`SignJob`] signs with.
pub fn private_key_is_valid(private_key: &[u8; 32]) -> bool {
    match decode_private_scalar(private_key) {
        Some(mut d) => {
            zeroize_u256(&mut d);
            true
        }
        None => false,
    }
}

/// Decode a private scalar `d` supplied at an API boundary. `d` must lie
/// in `[1, n-1]`: `d == 0` yields the identity for every input, and
/// `d >= n` is a non-canonical encoding of `d mod n`. Key generation
/// already clamps, but a stored or imported scalar may come from
/// anywhere, so every entry point re-checks.
fn decode_private_scalar(private_key: &[u8; 32]) -> Option<U256> {
    let d = u256_from_be(private_key);
    if u256_is_zero(&d) {
        return None;
    }
    if u256_gte(&d, &load_n()) != 0 {
        return None;
    }
    Some(d)
}

/// Derive the uncompressed P-256 public key (0x04 || X || Y) for the given
/// 32-byte big-endian private scalar.
///
/// Returns None when the scalar is outside `[1, n-1]`.
pub fn public_key_from_scalar(private_key: &[u8; 32]) -> Option<[u8; 65]> {
    let mut d = decode_private_scalar(private_key)?;
    let mut m = scalar_mul_ct(&d, &load_gx(), &load_gy());
    zeroize_u256(&mut d);
    let (x, y) = m.affine();
    m.zeroise();
    Some(encode_point(&x, &y))
}

/// ECDH shared secret: scalar_mult(my_private, peer_public).x
/// peer_pub should be 65 bytes (0x04 || X || Y) or 64 bytes (X || Y)
///
/// Returns None on:
///   - a private scalar outside [1, n-1];
///   - malformed encoding (wrong length, non-uncompressed prefix);
///   - non-canonical coordinates, the identity, or a point not on the
///     curve;
///   - scalar multiplication producing the point at infinity.
pub fn ecdh_shared_secret(my_private: &[u8; 32], peer_pub: &[u8]) -> Option<[u8; 32]> {
    let (px, py) = decode_public_point(peer_pub)?;
    let mut k = decode_private_scalar(my_private)?;
    let mut m = scalar_mul_ct(&k, &px, &py);
    zeroize_u256(&mut k);
    if u256_is_zero(&m.regs[2]) {
        m.zeroise();
        return None;
    }
    let (x, _) = m.affine();
    m.zeroise();
    Some(u256_to_be(&x))
}

/// RFC 6979 deterministic ECDSA nonce (Section 3.2). k is derived via
/// HMAC-DRBG over (private_key, message_hash), eliminating any dependency
/// on runtime randomness for signing and making signatures reproducible.
fn rfc6979_nonce(private_key: &[u8; 32], hash: &[u8]) -> U256 {
    let h1 = Rfc6979::h1(hash);
    let mut gen = Rfc6979::new();
    loop {
        if let Some(mut candidate) = gen.step(private_key, &h1) {
            let k = u256_from_be(&candidate);
            zeroize(&mut candidate);
            if !u256_is_zero(&k) && u256_gte(&k, &load_n()) == 0 {
                gen.zeroise();
                return k;
            }
            gen.reject();
        }
    }
}

/// `z`: the digest's leading 32 bytes (left-padded when shorter), mod n.
fn digest_scalar(digest: &[u8]) -> U256 {
    let mut z = [0u8; 32];
    let n = digest.len().min(32);
    z[32 - n..].copy_from_slice(&digest[..n]);
    mod_n_reduce(&u256_from_be(&z))
}

/// `k·G` on the ladder of [`scalar_mul_ct`], a bounded number of bits per
/// [`ScalarMulState::step`], so a signature can be spread across calls.
pub struct ScalarMulState {
    m: Machine,
    /// Bits one step covers; 0 runs to completion.
    bits_per_step: u8,
}

impl ScalarMulState {
    pub const fn empty() -> Self {
        Self {
            m: Machine::empty(),
            bits_per_step: 0,
        }
    }

    fn new_base(k: &U256, bits_per_step: u8) -> Self {
        let mut s = Self::empty();
        s.m.start(k, &load_gx(), &load_gy());
        s.bits_per_step = bits_per_step;
        s
    }

    pub fn complete(&self) -> bool {
        self.m.done()
    }

    /// Advance up to `bits_per_step` bits; true once the product is done.
    pub fn step(&mut self) -> bool {
        let mut left: i16 = if self.bits_per_step == 0 {
            i16::MAX
        } else {
            self.bits_per_step as i16
        };
        while left > 0 && !self.m.done() {
            self.m.step_bit();
            left -= 1;
        }
        self.complete()
    }
}

/// A resumable ECDSA signature: drive `scalar_mul.step()` until it answers
/// true, then [`ecdsa_sign_finalise`].
pub struct EcdsaSignState {
    pub scalar_mul: ScalarMulState,
    d: U256,
    k: U256,
    z: U256,
}

impl EcdsaSignState {
    pub const fn empty() -> Self {
        Self {
            scalar_mul: ScalarMulState::empty(),
            d: ZERO,
            k: ZERO,
            z: ZERO,
        }
    }

    /// Zeroise the key, the nonce and the ladder.
    pub fn zeroise_secrets(&mut self) {
        zeroize_u256(&mut self.d);
        zeroize_u256(&mut self.k);
        self.scalar_mul.m.zeroise();
    }

    /// The inversion of the nonce a signature needs, to be stepped after
    /// the ladder and handed to [`ecdsa_sign_finalise_with`].
    pub fn nonce_inverse(&self) -> ScalarInverseState {
        ScalarInverseState::new(&self.k)
    }
}

/// Start an ECDSA signature over `hash`: the RFC 6979 nonce now, `k·G` on
/// the ladder, `bits_per_step` bits per step (0: one step). `None` when
/// `private_key` is not a scalar in [1, n-1]: signing under `d == 0`
/// produces a signature that verifies against the identity, and `d >= n`
/// silently signs under `d mod n`.
pub fn ecdsa_sign_init(
    private_key: &[u8; 32],
    hash: &[u8],
    bits_per_step: u8,
) -> Option<EcdsaSignState> {
    let d = decode_private_scalar(private_key)?;
    let k = rfc6979_nonce(private_key, hash);
    Some(EcdsaSignState {
        scalar_mul: ScalarMulState::new_base(&k, bits_per_step),
        d,
        k,
        z: digest_scalar(hash),
    })
}

/// The signature `r || s` (big-endian, low-s) of a state whose ladder is
/// complete. Zeroises the state's secrets.
pub fn ecdsa_sign_finalise(state: EcdsaSignState) -> [u8; 64] {
    let mut k_inv = fn_inv(&state.k);
    let sig = ecdsa_sign_finalise_with(state, &k_inv);
    zeroize_u256(&mut k_inv);
    sig
}

/// `n - s` when `s > n/2`, chosen under a mask.
fn low_s(s: &U256) -> U256 {
    let (ns, _) = u256_sub(&load_n(), s);
    ct_select_u256(s, &ns, u256_gte(s, &load_n_half()).wrapping_neg())
}

/// `r || s`, big-endian.
fn encode_signature(r: &U256, s: &U256) -> [u8; 64] {
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&u256_to_be(r));
    sig[32..].copy_from_slice(&u256_to_be(s));
    sig
}

/// [`ecdsa_sign_finalise`] with the nonce's inverse already computed
/// (`state.nonce_inverse()` stepped to completion, its `result()`).
pub fn ecdsa_sign_finalise_with(mut state: EcdsaSignState, k_inv: &U256) -> [u8; 64] {
    // r = (k * G).x mod n
    let (rx, _) = state.scalar_mul.m.affine();
    let r = mod_n_reduce(&rx);
    // s = k^-1 * (z + r * d) mod n
    let rd = fn_mul(&r, &state.d);
    let mut z_rd = fn_add(&state.z, &rd);
    let mut s = fn_mul(k_inv, &z_rd);
    zeroize_u256(&mut z_rd);
    s = low_s(&s);
    state.zeroise_secrets();
    encode_signature(&r, &s)
}

/// The public key of a private scalar, `d·G` on the ladder, a bounded
/// number of bits per [`step`](Self::step): [`public_key_from_scalar`]
/// spread across calls, or run as metered units by
/// [`advance`](Self::advance).
pub struct PublicKeyState {
    m: Machine,
    inv: Fermat,
    phase: u8,
    bits_per_step: u8,
}

const PK_IDLE: u8 = 0;
const PK_LADDER: u8 = 1;
const PK_INVERSE: u8 = 2;
/// `z⁻²`, `z⁻³`, `x` and `y`, one multiplication each.
const PK_AFFINE: u8 = 3;
const PK_DONE: u8 = 7;

/// Where a derivation keeps `z⁻¹`'s powers and the affine result: the
/// ladder's temporaries, free once it is done.
const A_ZI2: u8 = T0;
const A_ZI3: u8 = T1;
const A_X: u8 = T2;
const A_Y: u8 = T3;

impl PublicKeyState {
    pub const fn empty() -> Self {
        Self {
            m: Machine::empty(),
            inv: Fermat::empty(),
            phase: PK_IDLE,
            bits_per_step: 0,
        }
    }

    pub fn is_initialised(&self) -> bool {
        self.phase != PK_IDLE
    }

    /// Whether the product is computed.
    pub fn complete(&self) -> bool {
        self.phase != PK_IDLE && self.m.done()
    }

    /// Advance by one step's budget of ladder bits; true once the product
    /// is computed.
    pub fn step(&mut self) -> bool {
        if self.phase != PK_LADDER {
            return self.complete();
        }
        let mut left: i16 = if self.bits_per_step == 0 {
            i16::MAX
        } else {
            self.bits_per_step as i16
        };
        while left > 0 && !self.m.done() {
            self.m.step_bit();
            left -= 1;
        }
        self.complete()
    }

    /// The uncompressed key (0x04 || X || Y), once complete.
    pub fn public_key(&self) -> [u8; 65] {
        let (x, y) = self.m.affine();
        encode_point(&x, &y)
    }

    /// The unit [`advance`](Self::advance) runs next.
    pub fn next_unit(&self) -> Option<Unit> {
        match self.phase {
            PK_IDLE => None,
            PK_LADDER => Some(self.m.next_unit()),
            PK_INVERSE => Some(Unit::FermatP),
            PK_DONE => Some(Unit::PublicOut),
            _ => Some(Unit::Affine),
        }
    }

    /// Run units of the derivation ([`cost`]) while `meter` allows: the
    /// encoded key once the last unit, its affine conversion and encoding
    /// included, has run, and again on every call after.
    pub fn advance(&mut self, meter: &mut Meter) -> Option<[u8; 65]> {
        loop {
            if self.phase == PK_LADDER && self.m.done() {
                self.inv = Fermat::mod_p(&self.m.regs[2]);
                self.phase = PK_INVERSE;
            }
            let unit = self.next_unit()?;
            if !meter.take(unit.cost()) {
                return None;
            }
            match self.phase {
                PK_LADDER => {
                    self.m.step_unit();
                }
                PK_INVERSE => {
                    if self.inv.unit() {
                        self.phase = PK_AFFINE;
                    }
                }
                PK_DONE => {
                    return Some(encode_point(&self.m.reg(A_X), &self.m.reg(A_Y)));
                }
                _ => {
                    let (d, a, b) = match self.phase - PK_AFFINE {
                        0 => (A_ZI2, 0xFF, 0xFF),
                        1 => (A_ZI3, A_ZI2, 0xFF),
                        2 => (A_X, X0, A_ZI2),
                        _ => (A_Y, Y0, A_ZI3),
                    };
                    let zi = self.inv.result;
                    let a = if a == 0xFF { zi } else { self.m.reg(a) };
                    let b = if b == 0xFF { zi } else { self.m.reg(b) };
                    let v = fp_mul(&a, &b);
                    self.m.set(d, &v);
                    self.phase += 1;
                }
            }
        }
    }

    /// Wipe the private scalar and the ladder.
    pub fn zeroise(&mut self) {
        self.m.zeroise();
        self.inv.zeroise();
        self.phase = PK_IDLE;
    }
}

/// Start [`PublicKeyState`] for `private_key`, `bits_per_step` ladder bits
/// per step (0: one step), or `None` when the scalar is outside `[1, n-1]`.
pub fn public_key_init(private_key: &[u8; 32], bits_per_step: u8) -> Option<PublicKeyState> {
    let mut d = decode_private_scalar(private_key)?;
    let mut st = PublicKeyState::empty();
    st.m.start(&d, &load_gx(), &load_gy());
    st.phase = PK_LADDER;
    st.bits_per_step = bits_per_step;
    zeroize_u256(&mut d);
    Some(st)
}

/// The kinds of unit of a paced P-256 computation ([`SignJob`],
/// [`PublicKeyState::advance`], [`EcdhJob`]), each priced in [`cost`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unit {
    /// One SHA-256 compression of the RFC 6979 nonce.
    NonceBlock,
    /// The scalar's decode, the hash's reduction and the ladder's set-up.
    Setup,
    /// A ladder multiplication mod p.
    FpMul,
    /// A ladder addition or subtraction mod p.
    FpAdd,
    /// A ladder swap, zero test, mask, select or copy.
    Misc,
    /// One multiplication of an inversion mod p.
    FermatP,
    /// One multiplication of an affine conversion.
    Affine,
    /// `r` from the affine `x`, and `z + r·d` mod n.
    Fold,
    /// The nonce into the Montgomery form mod n.
    InverseStart,
    /// One multiplication of the nonce's inversion mod n.
    FermatN,
    /// `s`, its low-s normalisation and the encoding.
    FinishS,
    /// A derived public key's encoding.
    PublicOut,
    /// A third of the peer point's curve check (`y²`, `x²`, or `x³` and
    /// the comparison) and, after the last, the ladder's set-up.
    EcdhCheck,
    /// The shared secret's identity check and encoding.
    EcdhOut,
}

impl Unit {
    /// The unit's figure in [`cost`].
    pub const fn cost(self) -> u32 {
        match self {
            Unit::NonceBlock => cost::NONCE_BLOCK,
            Unit::Setup => cost::SETUP,
            Unit::FpMul => cost::FP_MUL,
            Unit::FpAdd => cost::FP_ADD,
            Unit::Misc => cost::MISC,
            Unit::FermatP => cost::FERMAT_P,
            Unit::Affine => cost::AFFINE,
            Unit::Fold => cost::FOLD_R,
            Unit::InverseStart => cost::INVERSE_START,
            Unit::FermatN => cost::FERMAT_N,
            Unit::FinishS => cost::FINISH_S,
            Unit::PublicOut => cost::PUBLIC_OUT,
            Unit::EcdhCheck => cost::ECDH_CHECK,
            Unit::EcdhOut => cost::ECDH_OUT,
        }
    }
}

/// What each [`Unit`] costs, in instructions of the thumbv6m module build
/// (`opt-level=2`, one codegen unit, ROPI): an upper bound on the
/// instructions the unit executes, as measured on a Cortex-M0 under QEMU
/// `-icount`, with each figure at most 10% above it. No unit is larger than one field multiplication (two
/// Montgomery products mod n for the fold), so every one fits an RP2040
/// call's budget beside the vault's overhead.
pub mod cost {
    /// One SHA-256 compression of the RFC 6979 nonce.
    pub const NONCE_BLOCK: u32 = 8_700;
    /// The scalar's decode, the hash's reduction and the ladder's set-up.
    pub const SETUP: u32 = 950;
    /// A ladder multiplication mod p.
    pub const FP_MUL: u32 = 7_600;
    /// A ladder addition or subtraction mod p.
    pub const FP_ADD: u32 = 700;
    /// A ladder swap, zero test, mask, select or copy.
    pub const MISC: u32 = 750;
    /// One multiplication of an inversion mod p.
    pub const FERMAT_P: u32 = 7_600;
    /// One multiplication of an affine conversion.
    pub const AFFINE: u32 = 7_500;
    /// `r` from the affine `x`, and `z + r·d` mod n: two Montgomery
    /// products.
    pub const FOLD_R: u32 = 11_300;
    /// The nonce into the Montgomery form mod n.
    pub const INVERSE_START: u32 = 5_700;
    /// One Montgomery product of the nonce's inversion mod n.
    pub const FERMAT_N: u32 = 5_700;
    /// `s` (one Montgomery product), its low-s normalisation and the
    /// encoding.
    pub const FINISH_S: u32 = 7_100;
    /// A derived public key's encoding.
    pub const PUBLIC_OUT: u32 = 850;
    /// A third of the peer point's curve check.
    pub const ECDH_CHECK: u32 = 8_400;
    /// The shared secret's identity check and encoding.
    pub const ECDH_OUT: u32 = 900;
    /// The dearest unit.
    pub const MAX_UNIT: u32 = max_of(&[
        NONCE_BLOCK,
        SETUP,
        FP_MUL,
        FP_ADD,
        MISC,
        FERMAT_P,
        AFFINE,
        FOLD_R,
        INVERSE_START,
        FERMAT_N,
        FINISH_S,
        PUBLIC_OUT,
        ECDH_CHECK,
        ECDH_OUT,
    ]);

    const fn max_of(units: &[u32]) -> u32 {
        let mut m = 0;
        let mut i = 0;
        while i < units.len() {
            if units[i] > m {
                m = units[i];
            }
            i += 1;
        }
        m
    }
    /// What `sign_bits` counts in: the dearest unit, so a call given
    /// `sign_bits` of `N` runs at least `N` of the largest units (about
    /// `N` field multiplications) and never fewer than one unit.
    pub const COLUMN: u32 = MAX_UNIT;
}

/// A paced ECDSA P-256 signature, as [`crate::crypto::p256::SignJob`]: the
/// nonce (one SHA-256 compression a unit), the ladder (one field operation
/// a unit), the inversions (one multiplication a unit) and the scalar
/// arithmetic, run by [`advance`](Self::advance) while a [`Meter`] allows.
/// The private key and the digest are given again to every call rather
/// than kept.
pub struct SignJob {
    phase: u8,
    nonce: Rfc6979,
    m: Machine,
    inv: Fermat,
    /// The key; `r` once folded.
    d: U256,
    /// The digest mod n; `z + r·d` once folded.
    z: U256,
}

/// What a [`SignJob::advance`] call came to.
pub enum SignStep {
    /// More units remain: call again with the same key and digest.
    Pending,
    /// The signature `r || s`, big-endian, low-s. The job is wiped.
    Done([u8; 64]),
    /// The private key is not a scalar in `[1, n-1]`. The job is wiped.
    Invalid,
}

const JOB_IDLE: u8 = 0;
const JOB_NONCE: u8 = 1;
const JOB_SETUP: u8 = 2;
const JOB_LADDER: u8 = 3;
const JOB_INV_P: u8 = 4;
/// `z⁻²`.
const JOB_AFFINE_Z: u8 = 5;
/// `x = X·z⁻²`.
const JOB_AFFINE_X: u8 = 6;
const JOB_FOLD: u8 = 7;
const JOB_INVERSE_START: u8 = 8;
const JOB_INVERSE: u8 = 9;
const JOB_FINISH: u8 = 10;

impl SignJob {
    /// No signature in hand.
    pub const fn empty() -> Self {
        Self {
            phase: JOB_IDLE,
            nonce: Rfc6979::new(),
            m: Machine::empty(),
            inv: Fermat::empty(),
            d: ZERO,
            z: ZERO,
        }
    }

    /// A signature from its first unit.
    pub const fn start() -> Self {
        let mut j = Self::empty();
        j.phase = JOB_NONCE;
        j
    }

    /// Whether a signature is in hand.
    pub fn is_active(&self) -> bool {
        self.phase != JOB_IDLE
    }

    /// The unit [`advance`](Self::advance) runs next.
    pub fn next_unit(&self) -> Option<Unit> {
        Some(match self.phase {
            JOB_IDLE => return None,
            JOB_NONCE => Unit::NonceBlock,
            JOB_SETUP => Unit::Setup,
            JOB_LADDER => self.m.next_unit(),
            JOB_INV_P => Unit::FermatP,
            JOB_AFFINE_Z | JOB_AFFINE_X => Unit::Affine,
            JOB_FOLD => Unit::Fold,
            JOB_INVERSE_START => Unit::InverseStart,
            JOB_INVERSE => Unit::FermatN,
            _ => Unit::FinishS,
        })
    }

    /// Run units of the signature of `digest` under `private_key` while
    /// `meter` allows.
    pub fn advance(
        &mut self,
        private_key: &[u8; 32],
        digest: &[u8],
        meter: &mut Meter,
    ) -> SignStep {
        while let Some(unit) = self.next_unit() {
            if !meter.take(unit.cost()) {
                break;
            }
            match self.phase {
                JOB_NONCE => {
                    let h1 = Rfc6979::h1(digest);
                    if let Some(mut candidate) = self.nonce.step(private_key, &h1) {
                        let k = u256_from_be(&candidate);
                        zeroize(&mut candidate);
                        if !u256_is_zero(&k) && u256_gte(&k, &load_n()) == 0 {
                            self.m.k = k;
                            self.nonce.zeroise();
                            self.phase = JOB_SETUP;
                        } else {
                            self.nonce.reject();
                        }
                    }
                }
                JOB_SETUP => {
                    let Some(d) = decode_private_scalar(private_key) else {
                        self.zeroise();
                        return SignStep::Invalid;
                    };
                    self.d = d;
                    self.z = digest_scalar(digest);
                    let k = self.m.k;
                    self.m.start(&k, &load_gx(), &load_gy());
                    self.phase = JOB_LADDER;
                }
                JOB_LADDER => {
                    if self.m.step_unit() {
                        self.inv = Fermat::mod_p(&self.m.regs[2]);
                        self.phase = JOB_INV_P;
                    }
                }
                JOB_INV_P => {
                    if self.inv.unit() {
                        self.phase = JOB_AFFINE_Z;
                    }
                }
                JOB_AFFINE_Z => {
                    let zi2 = fp_sqr(&self.inv.result);
                    self.m.set(A_ZI2, &zi2);
                    self.phase = JOB_AFFINE_X;
                }
                JOB_AFFINE_X => {
                    let x = fp_mul(&self.m.reg(X0), &self.m.reg(A_ZI2));
                    self.m.set(A_X, &x);
                    self.phase = JOB_FOLD;
                }
                JOB_FOLD => {
                    let r = mod_n_reduce(&self.m.reg(A_X));
                    let mut rd = fn_mul(&r, &self.d);
                    self.z = fn_add(&self.z, &rd);
                    zeroize_u256(&mut rd);
                    self.d = r;
                    self.phase = JOB_INVERSE_START;
                }
                JOB_INVERSE_START => {
                    self.inv = Fermat::mod_n(&mont_n(&self.m.k, &load_r2_mod_n()));
                    self.phase = JOB_INVERSE;
                }
                JOB_INVERSE => {
                    if self.inv.unit() {
                        self.phase = JOB_FINISH;
                    }
                }
                _ => {
                    // `k⁻¹·R` against `z + r·d`: the product leaves the
                    // Montgomery form.
                    let s = low_s(&mont_n(&self.inv.result, &self.z));
                    let sig = encode_signature(&self.d, &s);
                    self.zeroise();
                    return SignStep::Done(sig);
                }
            }
        }
        SignStep::Pending
    }

    /// Wipe the nonce generator, the key copy, the nonce, the ladder and the
    /// inversion, and stand idle.
    pub fn zeroise(&mut self) {
        self.nonce.zeroise();
        self.m.zeroise();
        self.inv.zeroise();
        zeroize_u256(&mut self.d);
        // `z + r·d` once folded: with `r` and the digest, the key.
        zeroize_u256(&mut self.z);
        self.phase = JOB_IDLE;
    }
}

/// A paced ECDH agreement: the peer point's curve check, the ladder `k·P`
/// (one field operation a unit), the inversion of its `z` and its affine
/// `x`, run by [`advance`](Self::advance) while a [`Meter`] allows. The
/// private scalar is kept in the job until it ends or is wiped.
pub struct EcdhJob {
    phase: u8,
    m: Machine,
    inv: Fermat,
}

/// What an [`EcdhJob::advance`] call came to.
pub enum EcdhStep {
    /// More units remain.
    Pending,
    /// The shared secret, the agreed point's `x`, big-endian. The job is
    /// wiped.
    Done([u8; 32]),
    /// The private key is not a scalar in `[1, n-1]`, the peer point is
    /// not a P-256 point, or the agreement is the identity. The job is
    /// wiped.
    Invalid,
}

const ECDH_IDLE: u8 = 0;
const ECDH_REFUSED: u8 = 1;
/// `y²`, then `x²`.
const ECDH_CHECK_Y: u8 = 2;
const ECDH_CHECK_X: u8 = 3;
/// `x³ - 3x + b == y²`, then the ladder's set-up.
const ECDH_CHECK: u8 = 4;
const ECDH_LADDER: u8 = 5;
const ECDH_INV_P: u8 = 6;
const ECDH_AFFINE_Z: u8 = 7;
const ECDH_AFFINE_X: u8 = 8;
const ECDH_OUT: u8 = 9;

impl EcdhJob {
    /// No agreement in hand.
    pub const fn empty() -> Self {
        Self {
            phase: ECDH_IDLE,
            m: Machine::empty(),
            inv: Fermat::empty(),
        }
    }

    /// An agreement of `private_key` with the encoded `peer` point (as
    /// [`ecdh_shared_secret`] takes it). The encoding and the scalar's
    /// range are checked here, the curve equation by the first units; a
    /// refused input answers [`EcdhStep::Invalid`] at the first
    /// [`advance`](Self::advance).
    pub fn start(private_key: &[u8; 32], peer: &[u8]) -> Self {
        let mut j = Self::empty();
        j.phase = ECDH_REFUSED;
        let Some((x, y)) = decode_public_coordinates(peer) else {
            return j;
        };
        let Some(mut k) = decode_private_scalar(private_key) else {
            return j;
        };
        j.m.k = k;
        zeroize_u256(&mut k);
        j.m.regs[X1 as usize] = x;
        j.m.regs[Y1 as usize] = y;
        j.phase = ECDH_CHECK_Y;
        j
    }

    /// [`start`](Self::start), written into this job (wiping any agreement
    /// it held).
    pub fn begin(&mut self, private_key: &[u8; 32], peer: &[u8]) {
        self.zeroise();
        *self = Self::start(private_key, peer);
    }

    /// Whether an agreement is in hand.
    pub fn is_active(&self) -> bool {
        self.phase != ECDH_IDLE
    }

    /// The unit [`advance`](Self::advance) runs next: `None` when idle or
    /// refused, which takes no unit.
    pub fn next_unit(&self) -> Option<Unit> {
        Some(match self.phase {
            ECDH_IDLE | ECDH_REFUSED => return None,
            ECDH_CHECK_Y | ECDH_CHECK_X | ECDH_CHECK => Unit::EcdhCheck,
            ECDH_LADDER => self.m.next_unit(),
            ECDH_INV_P => Unit::FermatP,
            ECDH_AFFINE_Z | ECDH_AFFINE_X => Unit::Affine,
            _ => Unit::EcdhOut,
        })
    }

    /// Run units of the agreement while `meter` allows.
    pub fn advance(&mut self, meter: &mut Meter) -> EcdhStep {
        if self.phase == ECDH_REFUSED {
            self.zeroise();
            return EcdhStep::Invalid;
        }
        while let Some(unit) = self.next_unit() {
            if !meter.take(unit.cost()) {
                break;
            }
            match self.phase {
                ECDH_CHECK_Y => {
                    let y_sq = fp_sqr(&self.m.reg(Y1));
                    self.m.set(T0, &y_sq);
                    self.phase = ECDH_CHECK_X;
                }
                ECDH_CHECK_X => {
                    let x_sq = fp_sqr(&self.m.reg(X1));
                    self.m.set(T1, &x_sq);
                    self.phase = ECDH_CHECK;
                }
                ECDH_CHECK => {
                    let (x, y) = (self.m.reg(X1), self.m.reg(Y1));
                    if !on_curve_with(&x, &self.m.reg(T0), &self.m.reg(T1)) {
                        self.zeroise();
                        return EcdhStep::Invalid;
                    }
                    let k = self.m.k;
                    self.m.start(&k, &x, &y);
                    self.phase = ECDH_LADDER;
                }
                ECDH_LADDER => {
                    if self.m.step_unit() {
                        self.inv = Fermat::mod_p(&self.m.regs[2]);
                        self.phase = ECDH_INV_P;
                    }
                }
                ECDH_INV_P => {
                    if self.inv.unit() {
                        self.phase = ECDH_AFFINE_Z;
                    }
                }
                ECDH_AFFINE_Z => {
                    let zi2 = fp_sqr(&self.inv.result);
                    self.m.set(A_ZI2, &zi2);
                    self.phase = ECDH_AFFINE_X;
                }
                ECDH_AFFINE_X => {
                    let x = fp_mul(&self.m.reg(X0), &self.m.reg(A_ZI2));
                    self.m.set(A_X, &x);
                    self.phase = ECDH_OUT;
                }
                _ => {
                    let identity = u256_is_zero(&self.m.regs[2]);
                    let x = u256_to_be(&self.m.reg(A_X));
                    self.zeroise();
                    if identity {
                        return EcdhStep::Invalid;
                    }
                    return EcdhStep::Done(x);
                }
            }
        }
        EcdhStep::Pending
    }

    /// Wipe the scalar, the ladder and the inversion, and stand idle.
    pub fn zeroise(&mut self) {
        self.m.zeroise();
        self.inv.zeroise();
        self.phase = ECDH_IDLE;
    }
}

/// A paced ECDSA P-256 verification for this build, as
/// [`crate::crypto::p256::EcdsaVerifyJob`] is for the Armv8-M one, reaching
/// the verdict [`ecdsa_verify`] reaches by the same steps: the public
/// point's curve check, `w = s⁻¹ mod n` (one multiplication a unit),
/// `u1 = z·w` and `u2 = r·w`, the ladders `u1·G` and `u2·Q` (one field
/// operation a unit), their sum by the ladder's own addition, its affine
/// `x` (one multiplication a unit) and the comparison with `r`. Every unit
/// is one of [`Unit`]'s kinds at its figure in [`cost`], so a
/// [`Meter`] sized for an RP2040 call holds each.
///
/// Every input is public; the ladders are the constant-time ones all the
/// same, so the schedule is fixed.
pub struct VerifyJob {
    phase: u8,
    m: Machine,
    inv: Fermat,
    /// `u1·G` while `u2·Q` is walked.
    p1: [U256; 3],
    z: U256,
    r: U256,
    s: U256,
    u2: U256,
}

/// What a [`VerifyJob::advance`] call came to.
pub enum VerifyStep {
    /// More units remain.
    Pending,
    /// Whether the signature verifies. The job stands idle.
    Done(bool),
}

const VER_IDLE: u8 = 0;
/// `y²`, then `x²`, of the public point.
const VER_CHECK_Y: u8 = 1;
const VER_CHECK_X: u8 = 2;
/// The curve equation.
const VER_CHECK: u8 = 3;
/// `s` into the Montgomery form mod n.
const VER_INV_START: u8 = 4;
const VER_INV: u8 = 5;
/// `w` out of the Montgomery form.
const VER_W: u8 = 6;
/// `u2 = r·w`, then `u1 = z·w`.
const VER_U2: u8 = 7;
const VER_U1: u8 = 8;
/// The ladder `u1·G`, from its set-up.
const VER_LADDER1_START: u8 = 9;
const VER_LADDER1: u8 = 10;
/// The ladder `u2·Q`, from its set-up.
const VER_LADDER2_START: u8 = 11;
const VER_LADDER2: u8 = 12;
/// `R0 = u1·G`, `R1 = u2·Q`.
const VER_SUM_START: u8 = 13;
/// `R1 = R0 + R1`, the ladder's addition one operation a unit.
const VER_SUM: u8 = 14;
const VER_INV_P: u8 = 15;
const VER_AFFINE_Z: u8 = 16;
const VER_AFFINE_X: u8 = 17;
/// `x mod n` against `r`.
const VER_OUT: u8 = 18;

/// The ladder operations that are its addition, `R1 = R0 + R1`.
const SUM_FIRST_OP: u8 = 1;
const SUM_END_OP: u8 = LADDER_OPS as u8 - 1;

impl VerifyJob {
    pub const fn empty() -> Self {
        Self {
            phase: VER_IDLE,
            m: Machine::empty(),
            inv: Fermat::empty(),
            p1: [ZERO; 3],
            z: ZERO,
            r: ZERO,
            s: ZERO,
            u2: ZERO,
        }
    }

    /// Whether a verification is under way.
    pub fn is_active(&self) -> bool {
        self.phase != VER_IDLE
    }

    /// Begin verifying `sig` (raw `r || s`) over `hash` under `pub_key`
    /// (as [`ecdsa_verify`] takes them): the encodings and the ranges of
    /// `r` and `s` are checked here, everything else is a unit
    /// [`advance`](Self::advance) runs, the curve check first. Written in
    /// place. False for an input refused here; the job then stands idle.
    pub fn begin(&mut self, pub_key: &[u8], hash: &[u8], sig: &[u8]) -> bool {
        self.zeroise();
        if sig.len() < 64 {
            return false;
        }
        let Some((qx, qy)) = decode_public_coordinates(pub_key) else {
            return false;
        };
        let r = u256_from_be(&sig[..32]);
        let s = u256_from_be(&sig[32..64]);
        let n = load_n();
        if u256_is_zero(&r) || u256_is_zero(&s) || u256_gte(&r, &n) != 0 || u256_gte(&s, &n) != 0 {
            return false;
        }
        self.z = digest_scalar(hash);
        self.r = r;
        self.s = s;
        self.m.regs[X1 as usize] = qx;
        self.m.regs[Y1 as usize] = qy;
        self.phase = VER_CHECK_Y;
        true
    }

    /// The unit [`advance`](Self::advance) runs next: `None` when idle.
    pub fn next_unit(&self) -> Option<Unit> {
        Some(match self.phase {
            VER_IDLE => return None,
            VER_CHECK_Y | VER_CHECK_X | VER_CHECK => Unit::EcdhCheck,
            VER_INV_START => Unit::InverseStart,
            VER_INV | VER_W => Unit::FermatN,
            VER_U2 | VER_U1 | VER_OUT => Unit::Fold,
            VER_LADDER1_START | VER_LADDER2_START => Unit::Setup,
            VER_LADDER1 | VER_LADDER2 => self.m.next_unit(),
            VER_SUM_START => Unit::Misc,
            VER_SUM => match Machine::op(self.m.pc)[0] {
                OP_MUL => Unit::FpMul,
                OP_ADD | OP_SUB => Unit::FpAdd,
                _ => Unit::Misc,
            },
            VER_INV_P => Unit::FermatP,
            _ => Unit::Affine,
        })
    }

    /// Run units of the verification while `meter` allows.
    pub fn advance(&mut self, meter: &mut Meter) -> VerifyStep {
        while let Some(unit) = self.next_unit() {
            if !meter.take(unit.cost()) {
                break;
            }
            match self.phase {
                VER_CHECK_Y => {
                    let y_sq = fp_sqr(&self.m.reg(Y1));
                    self.m.set(T0, &y_sq);
                    self.phase = VER_CHECK_X;
                }
                VER_CHECK_X => {
                    let x_sq = fp_sqr(&self.m.reg(X1));
                    self.m.set(T1, &x_sq);
                    self.phase = VER_CHECK;
                }
                VER_CHECK => {
                    let x = self.m.reg(X1);
                    if !on_curve_with(&x, &self.m.reg(T0), &self.m.reg(T1)) {
                        return self.finish(false);
                    }
                    self.phase = VER_INV_START;
                }
                VER_INV_START => {
                    self.inv = Fermat::mod_n(&mont_n(&self.s, &load_r2_mod_n()));
                    self.phase = VER_INV;
                }
                VER_INV => {
                    if self.inv.unit() {
                        self.phase = VER_W;
                    }
                }
                VER_W => {
                    // `w` itself, out of the Montgomery form, kept in `s`.
                    self.s = mont_n(&self.inv.result, &ONE);
                    self.phase = VER_U2;
                }
                VER_U2 => {
                    self.u2 = fn_mul(&self.r, &self.s);
                    self.phase = VER_U1;
                }
                VER_U1 => {
                    self.z = fn_mul(&self.z, &self.s);
                    self.phase = VER_LADDER1_START;
                }
                VER_LADDER1_START => {
                    // `Q` waits in `p1` while `u1·G` is walked.
                    self.p1[0] = self.m.reg(X1);
                    self.p1[1] = self.m.reg(Y1);
                    let u1 = self.z;
                    self.m.start(&u1, &load_gx(), &load_gy());
                    self.phase = VER_LADDER1;
                }
                VER_LADDER1 => {
                    if self.m.step_unit() {
                        self.phase = VER_LADDER2_START;
                    }
                }
                VER_LADDER2_START => {
                    let (qx, qy) = (self.p1[0], self.p1[1]);
                    self.p1 = [self.m.reg(X0), self.m.reg(Y0), self.m.reg(Z0)];
                    let u2 = self.u2;
                    self.m.start(&u2, &qx, &qy);
                    self.phase = VER_LADDER2;
                }
                VER_LADDER2 => {
                    if self.m.step_unit() {
                        self.phase = VER_SUM_START;
                    }
                }
                VER_SUM_START => {
                    let mut i = 0u8;
                    while i < 3 {
                        let v = self.m.reg(X0 + i);
                        self.m.set(X1 + i, &v);
                        self.m.set(X0 + i, &self.p1[usize::from(i)]);
                        i += 1;
                    }
                    self.m.pc = SUM_FIRST_OP;
                    self.phase = VER_SUM;
                }
                VER_SUM => {
                    self.m.exec(Machine::op(self.m.pc));
                    self.m.pc += 1;
                    if self.m.pc >= SUM_END_OP {
                        if u256_is_zero(&self.m.reg(Z1)) {
                            return self.finish(false);
                        }
                        self.inv = Fermat::mod_p(&self.m.reg(Z1));
                        self.phase = VER_INV_P;
                    }
                }
                VER_INV_P => {
                    if self.inv.unit() {
                        self.phase = VER_AFFINE_Z;
                    }
                }
                VER_AFFINE_Z => {
                    let zi2 = fp_sqr(&self.inv.result);
                    self.m.set(A_ZI2, &zi2);
                    self.phase = VER_AFFINE_X;
                }
                VER_AFFINE_X => {
                    let x = fp_mul(&self.m.reg(X1), &self.m.reg(A_ZI2));
                    self.m.set(A_X, &x);
                    self.phase = VER_OUT;
                }
                _ => {
                    let ok = mod_n_reduce(&self.m.reg(A_X)) == self.r;
                    return self.finish(ok);
                }
            }
        }
        VerifyStep::Pending
    }

    fn finish(&mut self, ok: bool) -> VerifyStep {
        self.zeroise();
        VerifyStep::Done(ok)
    }

    /// Stand idle, the state wiped.
    pub fn zeroise(&mut self) {
        self.m.zeroise();
        self.inv.zeroise();
        let mut i = 0;
        while i < 3 {
            zeroize_u256(&mut self.p1[i]);
            i += 1;
        }
        zeroize_u256(&mut self.z);
        zeroize_u256(&mut self.r);
        zeroize_u256(&mut self.s);
        zeroize_u256(&mut self.u2);
        self.phase = VER_IDLE;
    }
}

/// ECDSA sign over a message hash, in one call. The nonce is derived
/// deterministically from the private key and the hash (RFC 6979).
/// Returns the 64-byte signature
/// `r || s` in big-endian form, normalised to low-s, or `None` for a
/// private scalar outside [1, n-1].
pub fn ecdsa_sign(private_key: &[u8; 32], hash: &[u8]) -> Option<[u8; 64]> {
    let mut state = ecdsa_sign_init(private_key, hash, 0)?;
    state.scalar_mul.step();
    Some(ecdsa_sign_finalise(state))
}

/// ECDSA verify: check (r, s) over message hash with public key
/// sig: 64 bytes (r || s), pub_key: 65 bytes (0x04 || X || Y)
pub fn ecdsa_verify(pub_key: &[u8], hash: &[u8], sig: &[u8]) -> bool {
    if sig.len() < 64 {
        return false;
    }
    // The public point is decoded and fully validated before it can
    // reach a scalar multiplication.
    let (qx, qy) = match decode_public_point(pub_key) {
        Some(q) => q,
        None => return false,
    };

    let r = u256_from_be(&sig[..32]);
    let s = u256_from_be(&sig[32..64]);

    // Check r, s in [1, n-1]
    let n = load_n();
    if u256_is_zero(&r) || u256_is_zero(&s) {
        return false;
    }
    if u256_gte(&r, &n) != 0 {
        return false;
    }
    if u256_gte(&s, &n) != 0 {
        return false;
    }

    let z = digest_scalar(hash);
    let s_inv = fn_inv(&s);
    let u1 = fn_mul(&z, &s_inv);
    let u2 = fn_mul(&r, &s_inv);

    // u1 * G + u2 * Q
    let p1 = scalar_mul_ct(&u1, &load_gx(), &load_gy());
    let mut sum = scalar_mul_ct(&u2, &qx, &qy);
    let mut i = 0;
    while i < 3 {
        sum.regs[3 + i] = sum.regs[i];
        sum.regs[i] = p1.regs[i];
        i += 1;
    }
    sum.add();
    // The sum is in R1.
    if u256_is_zero(&sum.regs[5]) {
        return false;
    }
    let (rx, _) = affine(&sum.regs[3], &sum.regs[4], &sum.regs[5]);
    mod_n_reduce(&rx) == r
}
