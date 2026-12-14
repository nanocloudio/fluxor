// Ed25519 (RFC 8032, plain — not Ed25519ph/ctx) sign / verify, and
// X25519 (RFC 7748) key agreement over the same field.
// Pure Rust, no_std, no heap
//
// It takes the SHA-512 core from `sha384` and the 256-bit limb helpers and
// volatile zeroisation from `p256`.
//
// Curve: twisted Edwards -x² + y² = 1 + d·x²y² over p = 2^255 - 19,
// d = -121665/121666. Field arithmetic uses 5 × 51-bit limbs (u64 limbs,
// u128 products) — the standard radix-51 schedule. Group arithmetic uses
// extended coordinates (X, Y, Z, T with x = X/Z, y = Y/Z, T = XY/Z) and
// the unified add-2008-hwcd-3 / dbl-2008-hwcd formulas. Because a = -1
// is a square mod p (p ≡ 1 mod 4) and d is a non-square, the unified
// addition law is COMPLETE (Bernstein–Birkner–Joye–Lange–Peters): it is
// correct for every input pair including identity and low-order points,
// with no identity short-circuit branches at all.
//
// Scalar multiplication of an arbitrary point is fixed-window w=4 with
// a constant-time 16-entry table lookup — the same shape as
// `scalar_mul_ct` in p256.rs; of the base point it is the four-tooth comb
// `X25519_COMB`, one doubling and one mixed addition per column.
// The underlying point formulas here have NO data-dependent branches at
// all (completeness, above), where p256 reaches the same property by
// computing every exceptional case and selecting under a mask. The field
// layer is branchless too — `fe_carry`, `fe_add`, `fe_sub`, `fe_mul`
// and `fe_tobytes` are straight-line masked carry chains with fixed
// trip counts. `sc_reduce_wide`'s +L repair is a masked select, not a
// branch. Residual non-constant-time surface:
//
//   - `ed25519_verify` is VARIABLE-TIME by design: it handles only
//     public inputs (public key, message, signature), and
//     `ge_scalar_mul_vartime` indexes its table directly for them.
//
// Signing is deterministic per RFC 8032 §5.1.6: nonce
// r = SHA-512(prefix ‖ msg) mod L — no runtime randomness. Verification
// is strict: rejects s ≥ L, rejects non-canonical point encodings
// (y ≥ p), rejects points not on the curve, and rejects small-order
// (8-torsion) public keys and R values ([8]·P = identity), which closes
// the trivial-forgery corner (A = identity accepts every message).
// Intermediate secrets (seed hash, clamped scalar, prefix, nonce) are
// zeroised via the volatile-write helpers before returning.

/// Field element mod p = 2^255 - 19, radix 2^51: value = Σ limb[i]·2^(51·i).
/// Invariant maintained between operations: every limb < 2^52 (each op
/// ends with a carry pass; `fe_mul` inputs tolerate limbs < 2^54).
use crate::crypto::p256::{
    ct_eq_u64, ct_select_u256, u256_add, u256_gte, u256_mul_wide, u256_sub, zeroize, zeroize_u256,
    U256, ZERO,
};
use crate::crypto::sha384::{sha512, Sha512};

pub type Fe = [u64; 5];

pub const FE_ZERO: Fe = [0, 0, 0, 0, 0];
pub const FE_ONE: Fe = [1, 0, 0, 0, 0];
pub const MASK51: u64 = (1u64 << 51) - 1;

/// Load 2·d = -121665/121666 · 2 mod p (curve constant for add-2008-hwcd-3).
#[inline(never)]
pub fn ed_load_d2() -> Fe {
    [
        0x00069B94_26B2F159,
        0x00035050_762ADD7A,
        0x0003CF44_C0038052,
        0x0006738C_C7407977,
        0x0002406D_9DC56DFF,
    ]
}

/// Load d = -121665/121666 mod p (for point decompression).
#[inline(never)]
pub fn ed_load_d() -> Fe {
    [
        0x00034DCA_135978A3,
        0x0001A828_3B156EBD,
        0x0005E7A2_6001C029,
        0x000739C6_63A03CBB,
        0x00052036_CEE2B6FF,
    ]
}

/// Load sqrt(-1) = 2^((p-1)/4) mod p.
#[inline(never)]
pub fn ed_load_sqrtm1() -> Fe {
    [
        0x00061B27_4A0EA0B0,
        0x0000D5A5_FC8F189D,
        0x0007EF5E_9CBD0C60,
        0x00078595_A6804C9E,
        0x0002B832_4804FC1D,
    ]
}

/// Load base point Bx (the even root paired with By = 4/5).
#[inline(never)]
pub fn ed_load_bx() -> Fe {
    [
        0x00062D60_8F25D51A,
        0x000412A4_B4F6592A,
        0x00075B71_71A4B31D,
        0x0001FF60_527118FE,
        0x00021693_6D3CD6E5,
    ]
}

/// Load base point By = 4/5 mod p.
#[inline(never)]
pub fn ed_load_by() -> Fe {
    [
        0x00066666_66666658,
        0x0004CCCC_CCCCCCCC,
        0x00019999_99999999,
        0x00033333_33333333,
        0x00066666_66666666,
    ]
}

/// Load the group order L = 2^252 + 27742317777372353535851937790883648493
/// as a `U256` (p256.rs limb layout: little-endian u64 limbs).
#[inline(never)]
pub fn ed_load_l() -> U256 {
    [
        0x5812631A_5CF5D3ED,
        0x14DEF9DE_A2F79CD6,
        0x00000000_00000000,
        0x10000000_00000000,
    ]
}

/// Load p = 2^255 - 19 as a `U256` (canonical-encoding check in decode).
#[inline(never)]
pub fn ed_load_p() -> U256 {
    [
        0xFFFFFFFF_FFFFFFED,
        0xFFFFFFFF_FFFFFFFF,
        0xFFFFFFFF_FFFFFFFF,
        0x7FFFFFFF_FFFFFFFF,
    ]
}

/// Load (p - 5) / 8 = 2^252 - 3 as exponent limbs for the decompression
/// square-root candidate x = u·v³·(u·v⁷)^((p-5)/8).
#[inline(never)]
pub fn ed_load_p58() -> U256 {
    [
        0xFFFFFFFF_FFFFFFFD,
        0xFFFFFFFF_FFFFFFFF,
        0xFFFFFFFF_FFFFFFFF,
        0x0FFFFFFF_FFFFFFFF,
    ]
}

// ============================================================================
// Field arithmetic mod 2^255 - 19 (radix 2^51)
// ============================================================================

/// One carry pass: bring every limb below 2^51 (+ a few wrap bits in limb 0,
/// cleared by the second pass). Two passes fully normalise any input with
/// limbs < 2^63.
pub fn fe_carry(h: &mut Fe) {
    let mut pass = 0;
    while pass < 2 {
        let mut c = h[0] >> 51;
        h[0] &= MASK51;
        h[1] += c;
        c = h[1] >> 51;
        h[1] &= MASK51;
        h[2] += c;
        c = h[2] >> 51;
        h[2] &= MASK51;
        h[3] += c;
        c = h[3] >> 51;
        h[3] &= MASK51;
        h[4] += c;
        c = h[4] >> 51;
        h[4] &= MASK51;
        h[0] += c * 19;
        pass += 1;
    }
}

// On 32-bit ARM the u128 limb arithmetic below is long, and inlined into
// every point operation it costs ~30 KB of flash an RP2040 kernel does not
// have; called, it costs a branch per field operation.
#[cfg_attr(target_arch = "arm", inline(never))]
pub fn fe_add(a: &Fe, b: &Fe) -> Fe {
    let mut r = [
        a[0] + b[0],
        a[1] + b[1],
        a[2] + b[2],
        a[3] + b[3],
        a[4] + b[4],
    ];
    fe_carry(&mut r);
    r
}

/// a - b mod p. Adds 2p per limb before subtracting so limbs never
/// underflow (inputs keep limbs < 2^52 ≤ the 2p limb values).
#[cfg_attr(target_arch = "arm", inline(never))]
pub fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    // 2p in radix 2^51: limb0 = 2^52 - 38, limbs 1-4 = 2^52 - 2.
    let mut r = [
        a[0] + 0xFFFFFFFFFFFDA - b[0],
        a[1] + 0xFFFFFFFFFFFFE - b[1],
        a[2] + 0xFFFFFFFFFFFFE - b[2],
        a[3] + 0xFFFFFFFFFFFFE - b[3],
        a[4] + 0xFFFFFFFFFFFFE - b[4],
    ];
    fe_carry(&mut r);
    r
}

pub fn fe_neg(a: &Fe) -> Fe {
    fe_sub(&FE_ZERO, a)
}

/// Schoolbook radix-51 multiplication with the 19·wraparound folded into
/// the column sums (2^255 ≡ 19 mod p). u128 accumulators: worst-case
/// column < 5 · 19 · 2^54 · 2^54 < 2^116.
#[cfg_attr(target_arch = "arm", inline(never))]
pub fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    let a0 = a[0] as u128;
    let a1 = a[1] as u128;
    let a2 = a[2] as u128;
    let a3 = a[3] as u128;
    let a4 = a[4] as u128;
    let b0 = b[0] as u128;
    let b1 = b[1] as u128;
    let b2 = b[2] as u128;
    let b3 = b[3] as u128;
    let b4 = b[4] as u128;
    // 19·b_j fits a u64 (b_j < 2^54), so each wrapped product is one
    // 64×64 multiply rather than a product scaled in u128.
    let b1_19 = (b[1] * 19) as u128;
    let b2_19 = (b[2] * 19) as u128;
    let b3_19 = (b[3] * 19) as u128;
    let b4_19 = (b[4] * 19) as u128;

    let t0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
    let t1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
    let t2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19;
    let t3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19;
    let t4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;
    fe_carry_wide(t0, t1, t2, t3, t4)
}

/// Carry five u128 column sums (each < 2^116) down to radix-51 limbs:
/// limbs 0 and 2-4 below 2^51, limb 1 below 2^51 + 2^13.
#[inline(always)]
pub fn fe_carry_wide(t0: u128, mut t1: u128, mut t2: u128, mut t3: u128, mut t4: u128) -> Fe {
    // Carry chain in u128, then fold the top carry back through ·19.
    t1 += t0 >> 51;
    let r0 = (t0 as u64) & MASK51;
    t2 += t1 >> 51;
    let r1 = (t1 as u64) & MASK51;
    t3 += t2 >> 51;
    let r2 = (t2 as u64) & MASK51;
    t4 += t3 >> 51;
    let r3 = (t3 as u64) & MASK51;
    let carry = (t4 >> 51) as u64;
    let r4 = (t4 as u64) & MASK51;
    let mut r = [r0 + carry * 19, r1, r2, r3, r4];
    let c = r[0] >> 51;
    r[0] &= MASK51;
    r[1] += c;
    r
}

/// `a²`: the symmetric products are formed once and doubled, 15
/// multiplies against `fe_mul`'s 25.
#[cfg_attr(target_arch = "arm", inline(never))]
pub fn fe_sq(a: &Fe) -> Fe {
    let a0 = a[0] as u128;
    let a1 = a[1] as u128;
    let a2 = a[2] as u128;
    let a3 = a[3] as u128;
    let a4 = a[4] as u128;
    let d0 = (a[0] * 2) as u128;
    let d1 = (a[1] * 2) as u128;
    let a3_19 = (a[3] * 19) as u128;
    let a4_19 = (a[4] * 19) as u128;
    let d3_19 = (a[3] * 38) as u128;

    let t0 = a0 * a0 + d1 * a4_19 + (a[2] * 2) as u128 * a3_19;
    let t1 = d0 * a1 + (a[2] * 2) as u128 * a4_19 + a3 * a3_19;
    let t2 = d0 * a2 + a1 * a1 + d3_19 * a4;
    let t3 = d0 * a3 + d1 * a2 + a4 * a4_19;
    let t4 = d0 * a4 + d1 * a3 + a2 * a2;
    fe_carry_wide(t0, t1, t2, t3, t4)
}

/// `a·c` for a small constant `c < 2^20`.
#[cfg_attr(target_arch = "arm", inline(never))]
pub fn fe_mul_small(a: &Fe, c: u64) -> Fe {
    let c = c as u128;
    fe_carry_wide(
        a[0] as u128 * c,
        a[1] as u128 * c,
        a[2] as u128 * c,
        a[3] as u128 * c,
        a[4] as u128 * c,
    )
}

/// `a + b` without a carry pass, for the ladder: its operands are
/// `fe_mul`/`fe_sq` outputs (limbs < 2^52), so the sum stays below 2^53
/// and feeds a multiply, which accepts limbs up to 2^54.
#[inline(always)]
pub fn fe_add_lazy(a: &Fe, b: &Fe) -> Fe {
    [
        a[0] + b[0],
        a[1] + b[1],
        a[2] + b[2],
        a[3] + b[3],
        a[4] + b[4],
    ]
}

/// `a - b + 2p` without a carry pass, on the same terms as `fe_add_lazy`
/// (b's limbs < 2^52 do not exceed 2p's, so nothing underflows).
#[inline(always)]
pub fn fe_sub_lazy(a: &Fe, b: &Fe) -> Fe {
    [
        a[0] + 0xFFFFFFFFFFFDA - b[0],
        a[1] + 0xFFFFFFFFFFFFE - b[1],
        a[2] + 0xFFFFFFFFFFFFE - b[2],
        a[3] + 0xFFFFFFFFFFFFE - b[3],
        a[4] + 0xFFFFFFFFFFFFE - b[4],
    ]
}

/// a^e mod p for a PUBLIC exponent `e` (U256 limbs, little-endian).
/// Simple right-to-left square-and-multiply — the branch is on constant
/// exponent bits, never on secret data (same pattern as p256 `fp_inv`).
pub fn fe_pow(a: &Fe, e: &U256) -> Fe {
    let mut result = FE_ONE;
    let mut base = *a;
    let mut i = 0;
    while i < 4 {
        let mut j = 0;
        while j < 64 {
            if (e[i] >> j) & 1 == 1 {
                result = fe_mul(&result, &base);
            }
            base = fe_sq(&base);
            j += 1;
        }
        i += 1;
    }
    result
}

/// Modular inversion via Fermat: a^(p-2) mod p.
pub fn fe_invert(a: &Fe) -> Fe {
    // a^(2^255 - 21) by the standard chain: 254 squarings, 11 multiplies.
    let z2 = fe_sq(a);
    let z8 = fe_sq_n(&z2, 2);
    let z9 = fe_mul(&z8, a);
    let z11 = fe_mul(&z9, &z2);
    let z22 = fe_sq(&z11);
    let z_5_0 = fe_mul(&z22, &z9);
    let z_10_0 = fe_mul(&fe_sq_n(&z_5_0, 5), &z_5_0);
    let z_20_0 = fe_mul(&fe_sq_n(&z_10_0, 10), &z_10_0);
    let z_40_0 = fe_mul(&fe_sq_n(&z_20_0, 20), &z_20_0);
    let z_50_0 = fe_mul(&fe_sq_n(&z_40_0, 10), &z_10_0);
    let z_100_0 = fe_mul(&fe_sq_n(&z_50_0, 50), &z_50_0);
    let z_200_0 = fe_mul(&fe_sq_n(&z_100_0, 100), &z_100_0);
    let z_250_0 = fe_mul(&fe_sq_n(&z_200_0, 50), &z_50_0);
    fe_mul(&fe_sq_n(&z_250_0, 5), &z11)
}

/// `a^((p-5)/8) = a^(2^252 - 3)`, the exponent of the square root in point
/// decompression (p ≡ 5 mod 8), by the same chain as `fe_invert` up to
/// `a^(2^250 - 1)`: 252 squarings and 11 multiplies. The exponent is
/// public.
pub fn fe_pow_p58(a: &Fe) -> Fe {
    let z2 = fe_sq(a);
    let z8 = fe_sq_n(&z2, 2);
    let z9 = fe_mul(&z8, a);
    let z11 = fe_mul(&z9, &z2);
    let z22 = fe_sq(&z11);
    let z_5_0 = fe_mul(&z22, &z9);
    let z_10_0 = fe_mul(&fe_sq_n(&z_5_0, 5), &z_5_0);
    let z_20_0 = fe_mul(&fe_sq_n(&z_10_0, 10), &z_10_0);
    let z_40_0 = fe_mul(&fe_sq_n(&z_20_0, 20), &z_20_0);
    let z_50_0 = fe_mul(&fe_sq_n(&z_40_0, 10), &z_10_0);
    let z_100_0 = fe_mul(&fe_sq_n(&z_50_0, 50), &z_50_0);
    let z_200_0 = fe_mul(&fe_sq_n(&z_100_0, 100), &z_100_0);
    let z_250_0 = fe_mul(&fe_sq_n(&z_200_0, 50), &z_50_0);
    fe_mul(&fe_sq_n(&z_250_0, 2), a)
}

/// `a^(2^n)`.
pub fn fe_sq_n(a: &Fe, n: u32) -> Fe {
    let mut r = *a;
    let mut i = 0;
    while i < n {
        r = fe_sq(&r);
        i += 1;
    }
    r
}

/// Canonical little-endian encoding (fully reduced below p, bit 255 clear).
pub fn fe_tobytes(h: &Fe) -> [u8; 32] {
    let mut t = *h;
    fe_carry(&mut t); // limbs strictly < 2^51 after two passes

    // q = 1 iff t >= p (ripple the +19 carry through all limbs).
    let mut q = (t[0] + 19) >> 51;
    q = (t[1] + q) >> 51;
    q = (t[2] + q) >> 51;
    q = (t[3] + q) >> 51;
    q = (t[4] + q) >> 51;

    // t += 19·q, then mask to 255 bits: subtracts q·p in one move.
    t[0] += 19 * q;
    let mut c = t[0] >> 51;
    t[0] &= MASK51;
    t[1] += c;
    c = t[1] >> 51;
    t[1] &= MASK51;
    t[2] += c;
    c = t[2] >> 51;
    t[2] &= MASK51;
    t[3] += c;
    c = t[3] >> 51;
    t[3] &= MASK51;
    t[4] += c;
    t[4] &= MASK51; // drops the 2^255 bit

    let w0 = t[0] | (t[1] << 51);
    let w1 = (t[1] >> 13) | (t[2] << 38);
    let w2 = (t[2] >> 26) | (t[3] << 25);
    let w3 = (t[3] >> 39) | (t[4] << 12);

    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&w0.to_le_bytes());
    out[8..16].copy_from_slice(&w1.to_le_bytes());
    out[16..24].copy_from_slice(&w2.to_le_bytes());
    out[24..32].copy_from_slice(&w3.to_le_bytes());
    out
}

/// Decode 32 little-endian bytes into limbs. Bit 255 (the sign bit in
/// point encodings) is ignored, per RFC 8032 §5.1.3.
pub fn fe_frombytes(s: &[u8; 32]) -> Fe {
    let mut w = [0u64; 4];
    let mut i = 0;
    while i < 4 {
        w[i] = u64::from_le_bytes([
            s[i * 8],
            s[i * 8 + 1],
            s[i * 8 + 2],
            s[i * 8 + 3],
            s[i * 8 + 4],
            s[i * 8 + 5],
            s[i * 8 + 6],
            s[i * 8 + 7],
        ]);
        i += 1;
    }
    [
        w[0] & MASK51,
        ((w[0] >> 51) | (w[1] << 13)) & MASK51,
        ((w[1] >> 38) | (w[2] << 26)) & MASK51,
        ((w[2] >> 25) | (w[3] << 39)) & MASK51,
        (w[3] >> 12) & MASK51,
    ]
}

pub fn fe_iszero(a: &Fe) -> bool {
    let b = fe_tobytes(a);
    let mut acc = 0u8;
    let mut i = 0;
    while i < 32 {
        acc |= b[i];
        i += 1;
    }
    acc == 0
}

pub fn fe_eq(a: &Fe, b: &Fe) -> bool {
    fe_iszero(&fe_sub(a, b))
}

/// Parity of the canonical representative — the RFC 8032 "sign" bit.
pub fn fe_isnegative(a: &Fe) -> bool {
    fe_tobytes(a)[0] & 1 == 1
}

/// Constant-time select: `b` where mask is all-ones, `a` where all-zeros.
/// Mask comes from `ct_eq_u64` (p256.rs).
#[inline(always)]
pub fn fe_select(a: &Fe, b: &Fe, mask: u64) -> Fe {
    let mut r = [0u64; 5];
    let mut i = 0;
    while i < 5 {
        r[i] = (a[i] & !mask) | (b[i] & mask);
        i += 1;
    }
    r
}

// ============================================================================
// Group arithmetic (extended coordinates X, Y, Z, T; x = X/Z, y = Y/Z,
// T = XY/Z). Unified complete formulas — no identity special cases.
// ============================================================================

pub struct GeP3 {
    pub x: Fe,
    pub y: Fe,
    pub z: Fe,
    pub t: Fe,
}

impl GeP3 {
    pub const fn identity() -> Self {
        Self {
            x: FE_ZERO,
            y: FE_ONE,
            z: FE_ONE,
            t: FE_ZERO,
        }
    }

    pub fn copy(&self) -> Self {
        Self {
            x: self.x,
            y: self.y,
            z: self.z,
            t: self.t,
        }
    }
}

/// Unified point addition, add-2008-hwcd-3 (a = -1, uses 2d). COMPLETE:
/// valid for every input pair, including identity and low-order points —
/// no data-dependent branches.
pub fn ge_add(p: &GeP3, q: &GeP3) -> GeP3 {
    let a = fe_mul(&fe_sub(&p.y, &p.x), &fe_sub(&q.y, &q.x));
    let b = fe_mul(&fe_add(&p.y, &p.x), &fe_add(&q.y, &q.x));
    let d2 = ed_load_d2();
    let c = fe_mul(&fe_mul(&p.t, &d2), &q.t);
    let zz = fe_mul(&p.z, &q.z);
    let d = fe_add(&zz, &zz);
    let e = fe_sub(&b, &a);
    let f = fe_sub(&d, &c);
    let g = fe_add(&d, &c);
    let h = fe_add(&b, &a);
    GeP3 {
        x: fe_mul(&e, &f),
        y: fe_mul(&g, &h),
        z: fe_mul(&f, &g),
        t: fe_mul(&e, &h),
    }
}

/// Point doubling, dbl-2008-hwcd specialised to a = -1. Branch-free.
pub fn ge_double(p: &GeP3) -> GeP3 {
    let a = fe_sq(&p.x);
    let b = fe_sq(&p.y);
    let zz = fe_sq(&p.z);
    let c = fe_add(&zz, &zz);
    // D = a·A = -A  (a = -1)
    let e = {
        let xy = fe_add(&p.x, &p.y);
        let xy2 = fe_sq(&xy);
        fe_sub(&fe_sub(&xy2, &a), &b)
    };
    let g = fe_sub(&b, &a); // G = D + B = B - A
    let f = fe_sub(&g, &c); // F = G - C
    let h = fe_neg(&fe_add(&a, &b)); // H = D - B = -(A + B)
    GeP3 {
        x: fe_mul(&e, &f),
        y: fe_mul(&g, &h),
        z: fe_mul(&f, &g),
        t: fe_mul(&e, &h),
    }
}

/// Constant-time 16-entry table lookup (same defence as p256's
/// `ct_lookup_table_16`): scans every entry, selecting via arithmetic
/// mask — no secret-indexed memory access.
pub fn ge_ct_lookup(table: &[GeP3; 16], idx: usize) -> GeP3 {
    let mut out = GeP3 {
        x: FE_ZERO,
        y: FE_ZERO,
        z: FE_ZERO,
        t: FE_ZERO,
    };
    let mut i = 0u64;
    while i < 16 {
        let mask = ct_eq_u64(i, idx as u64);
        let entry = &table[i as usize];
        out.x = fe_select(&out.x, &entry.x, mask);
        out.y = fe_select(&out.y, &entry.y, mask);
        out.z = fe_select(&out.z, &entry.z, mask);
        out.t = fe_select(&out.t, &entry.t, mask);
        i += 1;
    }
    out
}

/// Scalar multiplication `k · P`, fixed-window w=4 with constant-time
/// table lookup. `k` is a 256-bit little-endian scalar. Because the
/// point formulas are complete (no identity short-circuits) AND the
/// lookup is constant-time, the secret-scalar path here has no
/// data-dependent branch or memory access — a strictly stronger
/// property than p256's `scalar_mul_ct` (whose disclosure documents a
/// zero-nibble leak through identity short-circuits).
pub fn ge_scalar_mul_ct(k: &[u8; 32], p: &GeP3) -> GeP3 {
    // table[i] = i · P, i ∈ 0..16
    let mut table: [GeP3; 16] = [
        GeP3::identity(),
        p.copy(),
        GeP3::identity(),
        GeP3::identity(),
        GeP3::identity(),
        GeP3::identity(),
        GeP3::identity(),
        GeP3::identity(),
        GeP3::identity(),
        GeP3::identity(),
        GeP3::identity(),
        GeP3::identity(),
        GeP3::identity(),
        GeP3::identity(),
        GeP3::identity(),
        GeP3::identity(),
    ];
    let mut i = 2;
    while i < 16 {
        table[i] = if i & 1 == 0 {
            ge_double(&table[i / 2])
        } else {
            ge_add(&table[i - 1], p)
        };
        i += 1;
    }

    // Walk the 64 nibbles MSB → LSB.
    let mut acc = GeP3::identity();
    let mut w: i32 = 63;
    while w >= 0 {
        acc = ge_double(&ge_double(&ge_double(&ge_double(&acc))));
        let byte = k[(w as usize) / 2];
        let nibble = ((byte >> ((w as u32 & 1) * 4)) & 0xF) as usize;
        let pt = ge_ct_lookup(&table, nibble);
        acc = ge_add(&acc, &pt);
        w -= 1;
    }
    acc
}

/// Scalar multiplication of the base point B (By = 4/5, even Bx) by the
/// four-tooth comb `X25519_COMB`: one doubling and one mixed addition per
/// column, 64 columns, the lookup scanning every entry. Constant-time in
/// `k` (a 256-bit little-endian scalar) on the same terms as
/// `ge_scalar_mul_ct`.
pub fn ge_scalar_mul_base(k: &[u8; 32]) -> GeP3 {
    let mut acc = GeP3::identity();
    let mut i: i32 = 63;
    while i >= 0 {
        let (ypx, ymx, xy2d) = x25519_comb_lookup(x25519_comb_index(k, i as usize));
        acc = ge_madd(&ge_double(&acc), &ypx, &ymx, &xy2d);
        i -= 1;
    }
    acc
}

/// `k · P` for PUBLIC `k` and `P`: the fixed window of `ge_scalar_mul_ct`
/// with the table indexed directly and no addition for a zero nibble.
/// VARIABLE-TIME; for verification only.
pub fn ge_scalar_mul_vartime(k: &[u8; 32], p: &GeP3) -> GeP3 {
    let mut table: [GeP3; 16] = [
        GeP3::identity(),
        p.copy(),
        GeP3::identity(),
        GeP3::identity(),
        GeP3::identity(),
        GeP3::identity(),
        GeP3::identity(),
        GeP3::identity(),
        GeP3::identity(),
        GeP3::identity(),
        GeP3::identity(),
        GeP3::identity(),
        GeP3::identity(),
        GeP3::identity(),
        GeP3::identity(),
        GeP3::identity(),
    ];
    let mut i = 2;
    while i < 16 {
        table[i] = if i & 1 == 0 {
            ge_double(&table[i / 2])
        } else {
            ge_add(&table[i - 1], p)
        };
        i += 1;
    }
    let mut acc = GeP3::identity();
    let mut w: i32 = 63;
    while w >= 0 {
        acc = ge_double(&ge_double(&ge_double(&ge_double(&acc))));
        let byte = k[(w as usize) / 2];
        let nibble = ((byte >> ((w as u32 & 1) * 4)) & 0xF) as usize;
        if nibble != 0 {
            acc = ge_add(&acc, &table[nibble]);
        }
        w -= 1;
    }
    acc
}

/// Whether two projective points are equal: `X1·Z2 = X2·Z1` and
/// `Y1·Z2 = Y2·Z1`, every `Z` nonzero under the complete addition law.
pub fn ge_eq_projective(p: &GeP3, q: &GeP3) -> bool {
    fe_eq(&fe_mul(&p.x, &q.z), &fe_mul(&q.x, &p.z))
        && fe_eq(&fe_mul(&p.y, &q.z), &fe_mul(&q.y, &p.z))
}

/// Compress to the RFC 8032 wire form: 255-bit little-endian y with the
/// parity of x in bit 255.
pub fn ge_tobytes(p: &GeP3) -> [u8; 32] {
    let zinv = fe_invert(&p.z);
    let x = fe_mul(&p.x, &zinv);
    let y = fe_mul(&p.y, &zinv);
    let mut s = fe_tobytes(&y);
    s[31] |= (fe_tobytes(&x)[0] & 1) << 7;
    s
}

/// Strict RFC 8032 §5.1.3 point decompression. Variable-time (used only
/// on public inputs). Returns `None` when:
///   - the y coordinate is non-canonical (≥ p),
///   - x² = (y²-1)/(dy²+1) has no square root (not on the curve),
///   - x = 0 with the sign bit set (the RFC's excluded encoding).
pub fn ge_frombytes_vartime(s: &[u8; 32]) -> Option<GeP3> {
    // Canonical-y check: the 255-bit value must be < p.
    let mut y_limbs: U256 = [0; 4];
    let mut i = 0;
    while i < 4 {
        y_limbs[i] = u64::from_le_bytes([
            s[i * 8],
            s[i * 8 + 1],
            s[i * 8 + 2],
            s[i * 8 + 3],
            s[i * 8 + 4],
            s[i * 8 + 5],
            s[i * 8 + 6],
            s[i * 8 + 7],
        ]);
        i += 1;
    }
    y_limbs[3] &= 0x7FFFFFFFFFFFFFFF; // strip the sign bit
    let p_limbs = ed_load_p();
    if u256_gte(&y_limbs, &p_limbs) != 0 {
        return None;
    }
    let sign = (s[31] >> 7) & 1;

    let y = fe_frombytes(s);
    let yy = fe_sq(&y);
    let u = fe_sub(&yy, &FE_ONE); // y² - 1
    let d = ed_load_d();
    let v = fe_add(&fe_mul(&d, &yy), &FE_ONE); // d·y² + 1

    // Candidate root x = u·v³·(u·v⁷)^((p-5)/8)  (p ≡ 5 mod 8).
    let v3 = fe_mul(&fe_sq(&v), &v);
    let v7 = fe_mul(&fe_sq(&v3), &v);
    let pow = fe_pow_p58(&fe_mul(&u, &v7));
    let mut x = fe_mul(&fe_mul(&u, &v3), &pow);

    let vxx = fe_mul(&v, &fe_sq(&x));
    if !fe_eq(&vxx, &u) {
        if fe_eq(&vxx, &fe_neg(&u)) {
            let sqrtm1 = ed_load_sqrtm1();
            x = fe_mul(&x, &sqrtm1);
        } else {
            return None; // not a square — point not on the curve
        }
    }

    if fe_iszero(&x) {
        if sign == 1 {
            return None; // x = 0 with sign bit set is invalid
        }
    } else if fe_isnegative(&x) != (sign == 1) {
        x = fe_neg(&x);
    }

    let t = fe_mul(&x, &y);
    Some(GeP3 { x, y, z: FE_ONE, t })
}

pub fn ge_is_identity(p: &GeP3) -> bool {
    fe_iszero(&p.x) && fe_eq(&p.y, &p.z)
}

/// True when the point's order divides 8 (identity or torsion): [8]·P is
/// identity. Used to reject degenerate public keys / R values.
pub fn ge_is_small_order(p: &GeP3) -> bool {
    ge_is_identity(&ge_double(&ge_double(&ge_double(p))))
}

// ============================================================================
// Scalar arithmetic mod L = 2^252 + 27742317777372353535851937790883648493
// ============================================================================

pub fn sc_from_bytes_le(s: &[u8; 32]) -> U256 {
    let mut r: U256 = [0; 4];
    let mut i = 0;
    while i < 4 {
        r[i] = u64::from_le_bytes([
            s[i * 8],
            s[i * 8 + 1],
            s[i * 8 + 2],
            s[i * 8 + 3],
            s[i * 8 + 4],
            s[i * 8 + 5],
            s[i * 8 + 6],
            s[i * 8 + 7],
        ]);
        i += 1;
    }
    r
}

pub fn sc_to_bytes_le(a: &U256) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 4 {
        out[i * 8..i * 8 + 8].copy_from_slice(&a[i].to_le_bytes());
        i += 1;
    }
    out
}

/// Reduce a 512-bit value (8 little-endian u64 limbs) mod L.
///
/// Horner over the limbs, folding once per step with 2^252 ≡ -c0 (mod L)
/// where c0 = L - 2^252 (~125 bits): for a 320-bit intermediate
/// v = hi·2^252 + lo, v ≡ lo - hi·c0, with hi < 2^68 so hi·c0 < 2^193;
/// a single conditional +L repairs the borrow and the result stays < L.
pub fn sc_reduce_wide(t: &[u64; 8]) -> U256 {
    let mut acc: U256 = ZERO;
    sc_reduce_limbs(&mut acc, t, 8, 0);
    acc
}

/// The Horner steps of [`sc_reduce_wide`] over limbs `from - 1` down to
/// `to` of `t`, into `acc` (the steps above already in it).
fn sc_reduce_limbs(acc: &mut U256, t: &[u64; 8], from: i32, to: i32) {
    let l = ed_load_l();
    let c0 = [l[0], l[1]]; // L - 2^252, two limbs (~125 bits)

    let mut i: i32 = from - 1;
    while i >= to && i >= 0 && i < 8 {
        // v = acc·2^64 + t[i], five limbs (< L·2^64 < 2^317).
        let v = [t[i as usize], acc[0], acc[1], acc[2], acc[3]];
        // hi = v >> 252 (< 2^65), lo = v mod 2^252.
        let h0 = (v[3] >> 60) | (v[4] << 4);
        let h1 = v[4] >> 60;
        let lo: U256 = [v[0], v[1], v[2], v[3] & 0x0FFFFFFFFFFFFFFF];

        // prod = hi · c0 (≤ 2^193, four limbs). Column accumulation in u128.
        let mut prod: U256 = [0; 4];
        let mut carry: u128 = (h0 as u128) * (c0[0] as u128);
        prod[0] = carry as u64;
        carry >>= 64;
        carry += (h0 as u128) * (c0[1] as u128) + (h1 as u128) * (c0[0] as u128);
        prod[1] = carry as u64;
        carry >>= 64;
        carry += (h1 as u128) * (c0[1] as u128);
        prod[2] = carry as u64;
        prod[3] = (carry >> 64) as u64;

        // acc = lo - hi·c0 (mod L); one +L repairs any borrow. The
        // repair is computed unconditionally and selected under a mask
        // built from the borrow, so the branch does not exist: this
        // routine runs over the signing nonce.
        let (d, borrow) = u256_sub(&lo, &prod);
        let repaired = u256_add(&d, &l).0;
        *acc = ct_select_u256(&d, &repaired, borrow.wrapping_neg());
        i -= 1;
    }
}

/// (a·b + c) mod L. `a` may be a full 256-bit clamped scalar (not reduced
/// mod L); `b` and `c` must already be < L.
pub fn sc_mul_add(a: &U256, b: &U256, c: &U256) -> U256 {
    let wide = u256_mul_wide(a, b);
    sc_add(&sc_reduce_wide(&wide), c)
}

/// (r + c) mod L for `r, c < L`.
fn sc_add(r: &U256, c: &U256) -> U256 {
    let (sum, _) = u256_add(r, c); // r, c < L so sum < 2L < 2^253: no carry
    let l = ed_load_l();
    // The reduction is computed unconditionally and selected under a
    // mask: `sum` carries the signing nonce.
    let (d, _) = u256_sub(&sum, &l);
    ct_select_u256(&sum, &d, u256_gte(&sum, &l).wrapping_neg())
}

/// SHA-512 output reduced mod L (RFC 8032 nonce / challenge derivation).
pub fn sc_from_hash(h: &[u8; 64]) -> U256 {
    let mut wide = [0u64; 8];
    let mut i = 0;
    while i < 8 {
        wide[i] = u64::from_le_bytes([
            h[i * 8],
            h[i * 8 + 1],
            h[i * 8 + 2],
            h[i * 8 + 3],
            h[i * 8 + 4],
            h[i * 8 + 5],
            h[i * 8 + 6],
            h[i * 8 + 7],
        ]);
        i += 1;
    }
    sc_reduce_wide(&wide)
}

// ============================================================================
// Public API (RFC 8032 §5.1)
// ============================================================================

/// Expand a 32-byte seed into the clamped secret scalar and the 32-byte
/// prefix (RFC 8032 §5.1.5 steps 1-2). Caller must zeroise both.
pub fn ed_expand_seed(seed: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mut h = sha512(seed);
    let mut a = [0u8; 32];
    let mut prefix = [0u8; 32];
    a.copy_from_slice(&h[0..32]);
    prefix.copy_from_slice(&h[32..64]);
    a[0] &= 248;
    a[31] &= 127;
    a[31] |= 64;
    zeroize(&mut h);
    (a, prefix)
}

/// Derive the 32-byte Ed25519 public key from a 32-byte seed
/// (RFC 8032 §5.1.5).
pub fn ed25519_public_key(seed: &[u8; 32]) -> [u8; 32] {
    let (mut a, mut prefix) = ed_expand_seed(seed);
    let point = ge_scalar_mul_base(&a);
    let out = ge_tobytes(&point);
    zeroize(&mut a);
    zeroize(&mut prefix);
    out
}

/// Sign `message` with the 32-byte seed (RFC 8032 §5.1.6). Deterministic:
/// the nonce is r = SHA-512(prefix ‖ message) mod L — no runtime
/// randomness. Returns the 64-byte signature `R ‖ S` (S little-endian,
/// reduced mod L). Secret intermediates are zeroised before returning.
pub fn ed25519_sign(seed: &[u8; 32], message: &[u8]) -> [u8; 64] {
    let a_enc = ed25519_public_key(seed);
    ed25519_sign_with_public_key(seed, &a_enc, message)
}

/// `ed25519_sign` for a caller that already holds the seed's public key
/// (RFC 8032 §5.1.5), which the challenge hash needs: the derivation
/// `[a]B` is skipped, so a signature costs one base-point multiplication.
/// A `public_key` that is not the seed's yields a signature that does not
/// verify under either.
pub fn ed25519_sign_with_public_key(
    seed: &[u8; 32],
    public_key: &[u8; 32],
    message: &[u8],
) -> [u8; 64] {
    let (mut a, mut prefix) = ed_expand_seed(seed);
    let a_enc = *public_key;

    // r = SHA-512(prefix ‖ M) mod L; R = [r]B.
    let mut hr = Sha512::new();
    hr.update(&prefix);
    hr.update(message);
    let mut r_hash = hr.finalize();
    let mut r = sc_from_hash(&r_hash);
    zeroize(&mut r_hash);
    let mut r_bytes = sc_to_bytes_le(&r);
    let r_point = ge_scalar_mul_base(&r_bytes);
    let r_enc = ge_tobytes(&r_point);

    // k = SHA-512(R ‖ A ‖ M) mod L; S = (r + k·a) mod L.
    let mut hk = Sha512::new();
    hk.update(&r_enc);
    hk.update(&a_enc);
    hk.update(message);
    let k = sc_from_hash(&hk.finalize());
    let mut a_sc = sc_from_bytes_le(&a);
    let s = sc_mul_add(&k, &a_sc, &r);

    zeroize(&mut a);
    zeroize(&mut prefix);
    zeroize(&mut r_bytes);
    zeroize_u256(&mut r);
    zeroize_u256(&mut a_sc);

    let mut sig = [0u8; 64];
    sig[0..32].copy_from_slice(&r_enc);
    sig[32..64].copy_from_slice(&sc_to_bytes_le(&s));
    sig
}

/// Verify a 64-byte signature `R ‖ S` over `message` (RFC 8032 §5.1.7,
/// unbatched equation [S]B = R + [k]A). VARIABLE-TIME: all inputs are
/// public. Strict checks, all of which return `false`:
///   - S ≥ L (malleability rejection),
///   - non-canonical or off-curve encodings of A or R,
///   - small-order (order dividing 8) A or R — rejects the identity /
///     torsion public keys for which every (R = A, S = 0)-style forgery
///     would verify. Honest signatures always have prime-order R.
pub fn ed25519_verify(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    // S canonical: strictly below the group order.
    let mut s_bytes = [0u8; 32];
    s_bytes.copy_from_slice(&signature[32..64]);
    let s = sc_from_bytes_le(&s_bytes);
    let l = ed_load_l();
    if u256_gte(&s, &l) != 0 {
        return false;
    }

    let a_point = match ge_frombytes_vartime(public_key) {
        Some(p) => p,
        None => return false,
    };
    let mut r_enc = [0u8; 32];
    r_enc.copy_from_slice(&signature[0..32]);
    let r_point = match ge_frombytes_vartime(&r_enc) {
        Some(p) => p,
        None => return false,
    };
    if ge_is_small_order(&a_point) || ge_is_small_order(&r_point) {
        return false;
    }

    // k = SHA-512(R ‖ A ‖ M) mod L over the wire encodings as received.
    let mut hk = Sha512::new();
    hk.update(&r_enc);
    hk.update(public_key);
    hk.update(message);
    let k = sc_from_hash(&hk.finalize());
    let k_bytes = sc_to_bytes_le(&k);

    // [S]B == R + [k]A, compared as projective points: no inversion.
    let lhs = ge_scalar_mul_base(&s_bytes);
    let ka = ge_scalar_mul_vartime(&k_bytes, &a_point);
    let rhs = ge_add(&r_point, &ka);
    ge_eq_projective(&lhs, &rhs)
}

// ============================================================================
// X25519 key agreement (RFC 7748)
// ============================================================================
//
// Curve25519 in Montgomery form v² = u³ + 486662·u² + u over the same
// p = 2^255 - 19 and the same radix-51 `fe_*` layer above. It lives in
// this file rather than a file of its own because it reuses that layer
// verbatim; splitting it would add a mount to every consumer's include
// set for no gain.
//
// This is the constant-time key agreement for this tree. Every
// operation below is branchless with a fixed trip count:
//
//   - the ladder runs exactly 255 iterations regardless of the scalar;
//   - the conditional swap is `fe_select` on a mask built from a scalar
//     bit, never an `if`;
//   - the field layer is the branchless one documented in this file's
//     header — no value-dependent reduction loops;
//   - the Montgomery ladder on Curve25519 has no exceptional cases, so
//     there are no identity short-circuits to leak which case was hit;
//   - inversion is `fe_invert`, whose square-and-multiply schedule is
//     driven by the PUBLIC exponent p-2.
//
// The one value-dependent decision is the all-zero output check in
// `x25519_shared_secret`, which acts on the RESULT of the exchange
// after the secret scalar has been consumed and is a rejection
// condition the caller must observe.

/// Scalar clamping, RFC 7748 §5: clear the three low bits (cofactor),
/// clear bit 255 and set bit 254 (fixed ladder length, and it keeps the
/// scalar above the low-order subgroup).
pub fn x25519_clamp(k: &mut [u8; 32]) {
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
}

/// The Montgomery ladder of RFC 7748 §5 over the radix-51 field, held
/// across steps.
///
/// `k` is kept already clamped. `u` is the affine u-coordinate; per §5
/// its bit 255 is ignored on decode, which `fe_frombytes` already does.
/// The ladder is constant-time in `k` and `u`: 255 fixed iterations,
/// masked swaps, no data-dependent branch or load address. How many of
/// those iterations one `step` covers is the caller's `bits_per_step`,
/// the same budget the P-256 ladder is driven at, so a key agreement
/// fits a tick on any core rather than costing one call of whatever the
/// core takes.
/// The Ed25519 base point's four-tooth comb, for X25519 key generation:
/// entry `idx` is the affine point `sum of 2^(64t)·B over the set bits t of
/// idx`, as `(y+x, y-x, 2d·x·y)` radix-51 limbs. Entry 0 is the identity
/// `(1, 1, 0)`, which the complete addition takes like any other.
static X25519_COMB: [[u64; 15]; 16] = [
    [
        0x0000000000001,
        0x0000000000000,
        0x0000000000000,
        0x0000000000000,
        0x0000000000000,
        0x0000000000001,
        0x0000000000000,
        0x0000000000000,
        0x0000000000000,
        0x0000000000000,
        0x0000000000000,
        0x0000000000000,
        0x0000000000000,
        0x0000000000000,
        0x0000000000000,
    ],
    [
        0x493c6f58c3b85,
        0x0df7181c325f7,
        0x0f50b0b3e4cb7,
        0x5329385a44c32,
        0x07cf9d3a33d4b,
        0x03905d740913e,
        0x0ba2817d673a2,
        0x23e2827f4e67c,
        0x133d2e0c21a34,
        0x44fd2f9298f81,
        0x11205877aaa68,
        0x479955893d579,
        0x50d66309b67a0,
        0x2d42d0dbee5ee,
        0x6f117b689f0c6,
    ],
    [
        0x265e777d1f515,
        0x0f1f54c1e39a5,
        0x2f01b95522646,
        0x4fdd8db9dde6d,
        0x654878cba97cc,
        0x38ec78df6b0fe,
        0x13caebea36a22,
        0x5ebc6e54e5f6a,
        0x32804903d0eb8,
        0x2102fdba2b20d,
        0x6e405055ce6a1,
        0x5024a35a532d3,
        0x1f69054daf29d,
        0x15d1d0d7a8bd5,
        0x0ad725db29ecb,
    ],
    [
        0x5c585601e59e8,
        0x56cc901cc000a,
        0x11791321e4cd0,
        0x7959f0a55687f,
        0x26ead8e64813c,
        0x5b8b69c8462a4,
        0x0acfa639af96e,
        0x04d0bd8b761bf,
        0x797e68cb97644,
        0x0975b5970fc12,
        0x72303da5ba743,
        0x02a5e374dcc79,
        0x1cd9f6812fe76,
        0x2f5199bc86855,
        0x534670479df6c,
    ],
    [
        0x304bfacad8ea2,
        0x502917d108b07,
        0x043176ca6dd0f,
        0x5d5158f2c1d84,
        0x2b5449e58eb3b,
        0x27562eb3dbe47,
        0x291d7b4170be7,
        0x5d1ca67dfa8e1,
        0x2a88061f298a2,
        0x1304e9e71627d,
        0x014d26adc9cfe,
        0x7f1691ba16f13,
        0x5e71828f06eac,
        0x349ed07f0fffc,
        0x4468de2d7c2dd,
    ],
    [
        0x0278de3bc6748,
        0x41a1641dee423,
        0x1eec6639c7ff5,
        0x6a6faa8df28e3,
        0x26a13664d0543,
        0x22d3b13a339ee,
        0x20d9b12a5252a,
        0x3d3c3c6154895,
        0x2176ff51d6a56,
        0x49d76bba79427,
        0x242338d56e61d,
        0x0d86a2533429f,
        0x6b6c6146474e5,
        0x6e1123eabb6d3,
        0x4e1fafe3a8fce,
    ],
    [
        0x7053d236a044c,
        0x62771b0fc62bc,
        0x486a0a0f376f2,
        0x5d228ccb06969,
        0x4e559a0f0fc5b,
        0x0e8769c12701c,
        0x14073876bffc0,
        0x00bac6e577370,
        0x18660b4a2a586,
        0x727021d35f875,
        0x1040727df241e,
        0x5565201a6d4ae,
        0x29a6b7b7d17be,
        0x00eff376dae30,
        0x64fcb73007bbc,
    ],
    [
        0x758cc6fd390ca,
        0x6a2e3531f871d,
        0x10b597fbde195,
        0x377c4285bc7e2,
        0x6f34c66d6fd08,
        0x3cbb43898dc04,
        0x64860f6e4f27e,
        0x0d260741e47fe,
        0x7b6ebdec04b67,
        0x0b598b8e8b849,
        0x7c18a0cc2f689,
        0x0f6a539c54239,
        0x02d6502044518,
        0x364054de02360,
        0x412128b0b1ac6,
    ],
    [
        0x5cc9dc80c1ac0,
        0x683671486d4cd,
        0x76f5f1a5e8173,
        0x6d5d3f5f9df4a,
        0x7da0b8f68d7e7,
        0x02014385675a6,
        0x6155fb53d1def,
        0x37ea32e89927c,
        0x059a668f5a82e,
        0x46115aba1d4dc,
        0x71953c3b5da76,
        0x6642233d37a81,
        0x2c9658076b1bd,
        0x5a581e63010ff,
        0x5a5f887e83674,
    ],
    [
        0x560180ca2c1f4,
        0x3798d1be80151,
        0x0bd3a66057ac3,
        0x2e06bf33d23dc,
        0x45a02890607f1,
        0x366d1fd41f184,
        0x22039fc23dfde,
        0x5429d362da528,
        0x0dd259cf0af00,
        0x4013f03d6ad35,
        0x282dc6ee065cc,
        0x7a4495cc8d7a0,
        0x2f3a1d0dae653,
        0x727a9a74d6c7f,
        0x482255c1d9f06,
    ],
    [
        0x3eacf71cef800,
        0x099515fd76780,
        0x0a711de40d9d5,
        0x2311c1ff51435,
        0x4e8593b0bc655,
        0x6114aa3e5638c,
        0x525389e41a25b,
        0x62c4e8ee8a92a,
        0x4a22b58694ebd,
        0x6bb91a497b9b7,
        0x1e646c5e7d206,
        0x1b24c7888a549,
        0x6ad4a7ac4fbe7,
        0x1cda855b67476,
        0x20cf7d79b0ebe,
    ],
    [
        0x28f4e8ae75c48,
        0x22880016c197a,
        0x2f085c0f3780a,
        0x4431b9ddce44c,
        0x7c1188539f570,
        0x4939df0fe7dca,
        0x1f9752a39cfb6,
        0x5f87477d43ae4,
        0x34e84c5f30e1a,
        0x0235623788994,
        0x6effae15a4c03,
        0x2878ef1c0a41e,
        0x267799cbd1c2a,
        0x241bcfa8501fe,
        0x38d20188d1061,
    ],
    [
        0x011ad0e6315df,
        0x0bc55d652047d,
        0x57561b02d9434,
        0x6f75bdd07acd3,
        0x043eedd45e1f4,
        0x147f2c7073217,
        0x33e75fa419ed8,
        0x107e00b1946e4,
        0x39f12c7edfeb8,
        0x173c4fa94f450,
        0x1ea60928df9c4,
        0x0c66e6ac5a7ae,
        0x2554ac96df9e0,
        0x2396cd828a651,
        0x1e2a7024993cc,
    ],
    [
        0x20fbcd45c811f,
        0x7b25d81006c03,
        0x74901fc92def1,
        0x593506573158b,
        0x5fcb43ee06225,
        0x509b93509fba4,
        0x6c0ac636ea620,
        0x100721c3636cd,
        0x3b9cbef665d29,
        0x044649f411b2e,
        0x524ad9598215f,
        0x4d986cc518181,
        0x05b73a86dfe40,
        0x2c799c717aab8,
        0x0c8a1bfa5cc0e,
    ],
    [
        0x703b5681d104c,
        0x3224c7968b1bc,
        0x395b18cf4bde9,
        0x3655738860b8e,
        0x6b857c7efcc3e,
        0x256b48b2801c0,
        0x5878801f88f3a,
        0x4cee905fa7efa,
        0x56553a8d58ea3,
        0x09de2bf5dd418,
        0x10ff3eff0687f,
        0x69e3c6f74477e,
        0x5980d357aeba8,
        0x165724f30930e,
        0x5b466e2ac3b24,
    ],
    [
        0x6eb6747fbb842,
        0x6ac102351626f,
        0x7e32269e77d71,
        0x7e12d15d3b7b8,
        0x09952a563bc8f,
        0x0cb4bdc7ef83c,
        0x74bf27844d455,
        0x1938e965ad71b,
        0x797ea75f58d83,
        0x409b4adce5c6c,
        0x53db9834350c4,
        0x0b4bea0b6889a,
        0x527fcbe24a64c,
        0x6b27d917d512c,
        0x69b968a704657,
    ],
];

/// Column `i` of the comb: bits `i`, `64+i`, `128+i` and `192+i` of the
/// little-endian scalar.
#[inline(always)]
pub fn x25519_comb_index(k: &[u8; 32], i: usize) -> u64 {
    let bit = |b: usize| u64::from((k[b >> 3] >> (b & 7)) & 1);
    bit(i) | (bit(64 + i) << 1) | (bit(128 + i) << 2) | (bit(192 + i) << 3)
}

/// `X25519_COMB[idx]` without branching on `idx` or using it as an
/// address: every entry is read and the match selected under a mask.
pub fn x25519_comb_lookup(idx: u64) -> (Fe, Fe, Fe) {
    let mut ypx = FE_ZERO;
    let mut ymx = FE_ZERO;
    let mut xy2d = FE_ZERO;
    let mut i = 0;
    while i < 16 {
        let mask = ct_eq_u64(i as u64, idx);
        let e = &X25519_COMB[i];
        ypx = fe_select(&ypx, &[e[0], e[1], e[2], e[3], e[4]], mask);
        ymx = fe_select(&ymx, &[e[5], e[6], e[7], e[8], e[9]], mask);
        xy2d = fe_select(&xy2d, &[e[10], e[11], e[12], e[13], e[14]], mask);
        i += 1;
    }
    (ypx, ymx, xy2d)
}

/// `p + q` for an affine `q` given as `(y+x, y-x, 2d·x·y)`: `ge_add` with
/// `q.z = 1`, complete like it.
pub fn ge_madd(p: &GeP3, ypx: &Fe, ymx: &Fe, xy2d: &Fe) -> GeP3 {
    let a = fe_mul(&fe_sub(&p.y, &p.x), ymx);
    let b = fe_mul(&fe_add(&p.y, &p.x), ypx);
    let c = fe_mul(&p.t, xy2d);
    let d = fe_add(&p.z, &p.z);
    let e = fe_sub(&b, &a);
    let f = fe_sub(&d, &c);
    let g = fe_add(&d, &c);
    let h = fe_add(&b, &a);
    GeP3 {
        x: fe_mul(&e, &f),
        y: fe_mul(&g, &h),
        z: fe_mul(&f, &g),
        t: fe_mul(&e, &h),
    }
}

pub struct X25519State {
    pub k: [u8; 32],
    pub x1: Fe,
    pub x2: Fe,
    pub z2: Fe,
    pub x3: Fe,
    pub z3: Fe,
    pub swap: u64,
    /// Next ladder bit, 254 down to 0, or comb column, 63 down to 0; -1 =
    /// done.
    pub t: i16,
    pub bits_per_step: u8,
    pub initialised: u8,
    /// 1 for `[scalar]·9` by the Edwards comb (`new_base`): `x2, z2, x3, z3`
    /// hold the accumulator's `X, Y, Z, T` and `x1` is unused.
    pub comb: u8,
}

impl X25519State {
    pub const fn empty() -> Self {
        Self {
            k: [0; 32],
            x1: FE_ZERO,
            x2: FE_ZERO,
            z2: FE_ZERO,
            x3: FE_ZERO,
            z3: FE_ZERO,
            swap: 0,
            t: -1,
            bits_per_step: 0,
            initialised: 0,
            comb: 0,
        }
    }

    /// `[scalar]·U` for the wire-encoded `u`. `bits_per_step == 0` runs
    /// the whole ladder in one `step`.
    pub fn new(scalar: &[u8; 32], u_in: &[u8; 32], bits_per_step: u8) -> Self {
        let mut k = *scalar;
        x25519_clamp(&mut k);
        let u = fe_frombytes(u_in);
        Self {
            k,
            x1: u,
            x2: FE_ONE,
            z2: FE_ZERO,
            x3: u,
            z3: FE_ONE,
            swap: 0,
            t: 254,
            bits_per_step,
            initialised: 1,
            comb: 0,
        }
    }

    /// `[scalar]·9`: the public key of `scalar`. The clamped scalar times the
    /// Ed25519 base point by the comb (`X25519_COMB`), one doubling and one
    /// mixed addition per column, 64 columns; `result` maps the Edwards
    /// point to the Montgomery `u = (Z+Y)/(Z-Y)`. `bits_per_step` counts
    /// columns.
    pub fn new_base(scalar: &[u8; 32], bits_per_step: u8) -> Self {
        let mut k = *scalar;
        x25519_clamp(&mut k);
        let id = GeP3::identity();
        Self {
            k,
            x1: FE_ZERO,
            x2: id.x,
            z2: id.y,
            x3: id.z,
            z3: id.t,
            swap: 0,
            t: 63,
            bits_per_step,
            initialised: 1,
            comb: 1,
        }
    }

    pub fn is_initialised(&self) -> bool {
        self.initialised != 0
    }

    pub fn complete(&self) -> bool {
        self.initialised != 0 && self.t < 0
    }

    /// Advance by up to `bits_per_step` ladder bits. True once complete.
    pub fn step(&mut self) -> bool {
        if self.initialised == 0 {
            return false;
        }
        let mut remaining: i16 = if self.bits_per_step == 0 {
            i16::MAX
        } else {
            self.bits_per_step as i16
        };
        if self.comb != 0 {
            let mut acc = GeP3 {
                x: self.x2,
                y: self.z2,
                z: self.x3,
                t: self.z3,
            };
            while remaining > 0 && self.t >= 0 {
                let (ypx, ymx, xy2d) =
                    x25519_comb_lookup(x25519_comb_index(&self.k, self.t as usize));
                acc = ge_madd(&ge_double(&acc), &ypx, &ymx, &xy2d);
                self.t -= 1;
                remaining -= 1;
            }
            self.x2 = acc.x;
            self.z2 = acc.y;
            self.x3 = acc.z;
            self.z3 = acc.t;
            return self.complete();
        }
        while remaining > 0 && self.t >= 0 {
            let t = self.t as usize;
            let bit = ((self.k[t >> 3] >> (t & 7)) & 1) as u64;
            // mask is all-ones exactly when the accumulated swap state
            // differs from the previous iteration's.
            let mask = (self.swap ^ bit).wrapping_neg();
            let nx2 = fe_select(&self.x2, &self.x3, mask);
            let nx3 = fe_select(&self.x3, &self.x2, mask);
            let nz2 = fe_select(&self.z2, &self.z3, mask);
            let nz3 = fe_select(&self.z3, &self.z2, mask);
            self.x2 = nx2;
            self.x3 = nx3;
            self.z2 = nz2;
            self.z3 = nz3;
            self.swap = bit;

            // Every lazy sum and difference below takes multiply outputs
            // and feeds a multiply; see `fe_add_lazy`.
            let a = fe_add_lazy(&self.x2, &self.z2);
            let aa = fe_sq(&a);
            let b = fe_sub_lazy(&self.x2, &self.z2);
            let bb = fe_sq(&b);
            let e = fe_sub_lazy(&aa, &bb);
            let c = fe_add_lazy(&self.x3, &self.z3);
            let d = fe_sub_lazy(&self.x3, &self.z3);
            let da = fe_mul(&d, &a);
            let cb = fe_mul(&c, &b);
            self.x3 = fe_sq(&fe_add_lazy(&da, &cb));
            self.z3 = fe_mul(&self.x1, &fe_sq(&fe_sub_lazy(&da, &cb)));
            self.x2 = fe_mul(&aa, &bb);
            self.z2 = fe_mul(&e, &fe_add_lazy(&aa, &fe_mul_small(&e, 121665)));

            self.t -= 1;
            remaining -= 1;
        }
        self.complete()
    }

    /// The u-coordinate of the result, encoded. Meaningful once `complete()`.
    pub fn result(&self) -> [u8; 32] {
        if self.comb != 0 {
            // u = (1 + y) / (1 - y) = (Z + Y) / (Z - Y).
            let num = fe_add(&self.x3, &self.z2);
            let den = fe_sub(&self.x3, &self.z2);
            return fe_tobytes(&fe_mul(&num, &fe_invert(&den)));
        }
        let mask = self.swap.wrapping_neg();
        let fx2 = fe_select(&self.x2, &self.x3, mask);
        let fz2 = fe_select(&self.z2, &self.z3, mask);
        fe_tobytes(&fe_mul(&fx2, &fe_invert(&fz2)))
    }

    /// The result as a shared secret, with the RFC 7748 §6.1 check: `None`
    /// for the all-zero value, which is what a small-order peer point
    /// yields and carries none of our scalar.
    pub fn shared_secret(&self) -> Option<[u8; 32]> {
        let mut out = self.result();
        let mut acc = 0u8;
        let mut i = 0;
        while i < 32 {
            acc |= out[i];
            i += 1;
        }
        if acc == 0 {
            zeroize(&mut out);
            return None;
        }
        Some(out)
    }

    /// Scrub the scalar and the ladder registers.
    pub fn zeroise(&mut self) {
        zeroize(&mut self.k);
        let mut i = 0;
        while i < 5 {
            // SAFETY: volatile writes to the five limbs of each register.
            unsafe {
                core::ptr::write_volatile(&mut self.x1[i], 0);
                core::ptr::write_volatile(&mut self.x2[i], 0);
                core::ptr::write_volatile(&mut self.z2[i], 0);
                core::ptr::write_volatile(&mut self.x3[i], 0);
                core::ptr::write_volatile(&mut self.z3[i], 0);
            }
            i += 1;
        }
        self.initialised = 0;
        self.t = -1;
    }
}

/// RFC 7748 §5 `X25519(k, u)` over wire encodings, with no output
/// check. This is the raw primitive: it clamps `k`, ignores bit 255 of
/// `u`, and returns the encoded u-coordinate whatever it is, so it
/// matches the §5.2 vectors (which include non-canonical `u`) and the
/// iterated test. Key agreement must use `x25519_shared_secret`, which
/// adds the check RFC 7748 §6.1 requires.
pub fn x25519(scalar: &[u8; 32], u_in: &[u8; 32]) -> [u8; 32] {
    let mut st = X25519State::new(scalar, u_in, 0);
    st.step();
    let out = st.result();
    st.zeroise();
    out
}

/// X25519 public key: `X25519(scalar, 9)`, RFC 7748 §6.1.
pub fn x25519_public_key(scalar: &[u8; 32]) -> [u8; 32] {
    let mut st = X25519State::new_base(scalar, 0);
    st.step();
    let out = st.result();
    st.zeroise();
    out
}

/// X25519 shared secret with the RFC 7748 §6.1 check.
///
/// Returns `None` when the result is the all-zero value. That happens
/// exactly when the peer's `u` lies in a small-order subgroup — the
/// eight points of order 1, 2, 4 and 8, including the non-canonical
/// encodings of them — in which case the output carries none of our
/// scalar and the exchange is not contributory. Rejecting is the
/// required behaviour for a key agreement whose result is fed to a KDF.
///
/// The check is a fold over the whole output, so it does not reveal
/// which byte differed; it does reveal that the output was zero, which
/// is the answer the caller asked for.
pub fn x25519_shared_secret(scalar: &[u8; 32], peer_u: &[u8; 32]) -> Option<[u8; 32]> {
    let mut st = X25519State::new(scalar, peer_u, 0);
    st.step();
    let out = st.shared_secret();
    st.zeroise();
    out
}

// ============================================================================
// Paced signing and public-key derivation
// ============================================================================
//
// A key vault on a microcontroller answers each call inside its caller's
// step (`crate::crypto::pace`), so a signature runs as units, each with a
// pinned instruction cost, spent through a `Meter`. The units are halves
// of SHA-512 compressions and the fingerprint's SHA-256 blocks, the stages
// of a comb column (a doubling and a mixed addition sliced to at most two
// field multiplications, so that one stage fits a Cortex-M0+ call), the
// squarings and multiplications of the inversion of `Z`, the encoding, and
// the scalar arithmetic. Which unit runs next
// depends on the message length and the stage reached alone, never on the
// seed or the nonce: the schedule is public.

/// What each unit of a paced Ed25519 computation ([`Ed25519SignJob`],
/// [`Ed25519PublicJob`], [`Ed25519VerifyJob`]) costs, in instructions of
/// the module build (`opt-level=2`, one codegen unit, ROPI): an upper bound
/// on what the unit executes, measured under QEMU `-icount` and held within
/// 10% below each figure. Cortex-M33 (thumbv8m.main) figures, and Cortex-M0
/// (thumbv6m) figures where the core lacks the M33's long multiply; cores
/// that do the work whole spend an unbounded meter and never read them.
pub mod ed25519_cost {
    #[cfg(not(all(target_arch = "arm", not(target_has_atomic = "ptr"))))]
    mod figures {
        /// A SHA-512 block's first unit: the block assembled from the
        /// stream (seed; prefix and message; `R`, `A` and message) and the
        /// compression's first [`super::super::HASH_SPLIT_ROUND`] rounds.
        pub const HASH_BLOCK: u32 = 7_650;
        /// Its second: the remaining rounds and the state's update.
        pub const HASH_ROUNDS: u32 = 7_850;
        /// The seed's block's second unit, the scalar and prefix taken from
        /// its digest.
        pub const EXPAND: u32 = 9_050;
        /// A doubling's `X²` and `Y²`.
        pub const DOUBLE_SQUARES: u32 = 1_050;
        /// A doubling's `Z²` and `(X+Y)²`, and its linear combinations.
        pub const DOUBLE_LINEAR: u32 = 1_750;
        /// Two of a doubling's or an addition's four output products.
        pub const PRODUCTS: u32 = 1_450;
        /// The masked comb lookup and the mixed addition's `A`.
        pub const ADD_LOOKUP: u32 = 5_000;
        /// The mixed addition's `B`.
        pub const ADD_MIX: u32 = 900;
        /// The mixed addition's `C`, `D` and linear combinations.
        pub const ADD_LINEAR: u32 = 1_250;
        /// Up to [`super::super::INV_SQUARES_PER_UNIT`] squarings of an
        /// inversion's or a square root's chain.
        pub const INV_SQUARES: u32 = 2_350;
        /// One multiplication of the chain.
        pub const INV_MUL: u32 = 950;
        /// The affine `x` and its sign.
        pub const ENCODE_X: u32 = 850;
        /// The affine `y` and the point's encoding.
        pub const ENCODE: u32 = 2_100;
        /// A 512-bit hash reduced mod L.
        pub const REDUCE: u32 = 2_900;
        /// The wide product `k·a` and its reduction mod L's first half.
        pub const FINISH_PRODUCT: u32 = 1_850;
        /// The reduction's second half, `S = k·a + r` mod L and the
        /// signature's assembly.
        pub const FINISH: u32 = 4_300;
        /// Up to [`super::super::PRINT_BYTES_PER_UNIT`] of a hash block's
        /// message bytes into the pass's SHA-256 fingerprint.
        pub const PRINT: u32 = 6_950;
        /// The fingerprint's padding.
        pub const PRINT_PAD: u32 = 3_500;
        /// The fingerprint's length block and digest (and the comparison of
        /// the two passes').
        pub const PRINT_CLOSE: u32 = 3_450;
        /// A verification's 512-bit hash reduced mod L.
        pub const VERIFY_REDUCE: u32 = 2_050;
        /// A verified point's decode, first unit: the canonical-`y` check,
        /// `y²`, `u = y² - 1` and `v = d·y² + 1`.
        pub const DECODE_START: u32 = 1_600;
        /// `v²` and `v³`; then `v⁴` and `u·v³`.
        pub const DECODE_POWERS: u32 = 1_220;
        /// The root's input `u·v⁷ = u·v³·v⁴`.
        pub const DECODE_BASE: u32 = 800;
        /// The candidate root `x` and `x²`.
        pub const DECODE_ROOT: u32 = 1_200;
        /// `v·x²` checked against `±u`.
        pub const DECODE_VXX: u32 = 1_400;
        /// `x·√-1`, kept when `v·x²` came to `-u`.
        pub const DECODE_SQRTM1: u32 = 850;
        /// The root's sign and the point's `T`.
        pub const DECODE_POINT: u32 = 1_350;
        /// The small-order test's verdict, and the table's `B`.
        pub const DECODE_CHECK: u32 = 1_250;
        /// A complete addition's `A` or `B`.
        pub const ADD_FULL_AB: u32 = 1_060;
        /// Its `C = T1·2d·T2`.
        pub const ADD_FULL_C: u32 = 1_470;
        /// Its `Z1·Z2`, `D` and linear combinations.
        pub const ADD_FULL_D: u32 = 1_320;
        /// A quarter of the verification's projective comparison: one
        /// product (and, every second, a comparison).
        pub const COMPARE: u32 = 2_800;
    }
    #[cfg(all(target_arch = "arm", not(target_has_atomic = "ptr")))]
    mod figures {
        pub const HASH_BLOCK: u32 = 10_300;
        pub const HASH_ROUNDS: u32 = 10_950;
        pub const EXPAND: u32 = 12_250;
        pub const DOUBLE_SQUARES: u32 = 8_200;
        pub const DOUBLE_LINEAR: u32 = 10_100;
        pub const PRODUCTS: u32 = 12_800;
        pub const ADD_LOOKUP: u32 = 11_700;
        pub const ADD_MIX: u32 = 7_000;
        pub const ADD_LINEAR: u32 = 7_950;
        pub const INV_SQUARES: u32 = 12_300;
        pub const INV_MUL: u32 = 6_900;
        pub const ENCODE_X: u32 = 6_950;
        pub const ENCODE: u32 = 8_300;
        pub const REDUCE: u32 = 11_600;
        pub const FINISH_PRODUCT: u32 = 10_700;
        pub const FINISH: u32 = 9_250;
        pub const PRINT: u32 = 7_500;
        pub const PRINT_PAD: u32 = 7_400;
        pub const PRINT_CLOSE: u32 = 7_300;
        pub const VERIFY_REDUCE: u32 = 10_600;
        pub const DECODE_START: u32 = 11_500;
        pub const DECODE_POWERS: u32 = 10_650;
        pub const DECODE_BASE: u32 = 6_650;
        pub const DECODE_ROOT: u32 = 10_500;
        pub const DECODE_VXX: u32 = 8_100;
        pub const DECODE_SQRTM1: u32 = 6_700;
        pub const DECODE_POINT: u32 = 8_150;
        pub const DECODE_CHECK: u32 = 7_350;
        pub const ADD_FULL_AB: u32 = 7_250;
        pub const ADD_FULL_C: u32 = 12_750;
        pub const ADD_FULL_D: u32 = 7_900;
        pub const COMPARE: u32 = 9_250;
    }
    pub use figures::*;

    /// The dearest unit of a signature or a public key: no budget below it
    /// can run one.
    pub const MAX_UNIT: u32 = max_of(&[
        HASH_BLOCK,
        HASH_ROUNDS,
        EXPAND,
        DOUBLE_SQUARES,
        DOUBLE_LINEAR,
        PRODUCTS,
        ADD_LOOKUP,
        ADD_MIX,
        ADD_LINEAR,
        INV_SQUARES,
        INV_MUL,
        ENCODE_X,
        ENCODE,
        REDUCE,
        FINISH_PRODUCT,
        FINISH,
        PRINT,
        PRINT_PAD,
        PRINT_CLOSE,
    ]);

    /// The dearest unit of a verification ([`super::Ed25519VerifyJob`]).
    pub const VERIFY_MAX_UNIT: u32 = max_of(&[
        HASH_BLOCK,
        HASH_ROUNDS,
        VERIFY_REDUCE,
        DECODE_START,
        DECODE_POWERS,
        DECODE_BASE,
        INV_SQUARES,
        INV_MUL,
        DECODE_ROOT,
        DECODE_VXX,
        DECODE_SQRTM1,
        DECODE_POINT,
        DECODE_CHECK,
        DOUBLE_SQUARES,
        DOUBLE_LINEAR,
        PRODUCTS,
        ADD_FULL_AB,
        ADD_FULL_C,
        ADD_FULL_D,
        COMPARE,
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
}

/// Squarings of an inversion's or a square root's chain one unit runs at
/// most.
#[cfg(not(all(target_arch = "arm", not(target_has_atomic = "ptr"))))]
pub const INV_SQUARES_PER_UNIT: u8 = 5;
#[cfg(all(target_arch = "arm", not(target_has_atomic = "ptr")))]
pub const INV_SQUARES_PER_UNIT: u8 = 3;

/// Message bytes of a hash block one fingerprint unit takes at most: a
/// SHA-256 compression's worth on Armv6-M, the whole block elsewhere.
#[cfg(not(all(target_arch = "arm", not(target_has_atomic = "ptr"))))]
pub const PRINT_BYTES_PER_UNIT: usize = 128;
#[cfg(all(target_arch = "arm", not(target_has_atomic = "ptr")))]
pub const PRINT_BYTES_PER_UNIT: usize = 64;

/// The SHA-512 round a block's second unit starts from.
pub const HASH_SPLIT_ROUND: usize = 40;

/// SHA-512 blocks of a stream of `len` bytes, padding included.
pub const fn sha512_blocks(len: usize) -> usize {
    (len + 17).div_ceil(128)
}

/// The words a SHA-512 block holds between its two units, kept in a point
/// stage's temporaries (idle while a hash runs): the message schedule's
/// last sixteen words, then the working variables.
fn hash_lanes(regs: &mut [Fe; 5]) -> Option<(&mut [u64; 16], &mut [u64; 8])> {
    let (w, rest) = regs.as_flattened_mut().split_first_chunk_mut::<16>()?;
    Some((w, rest.first_chunk_mut::<8>()?))
}

/// A SHA-512 block's first unit: block `index` of the stream `head ‖ msg ‖
/// padding` assembled into `regs` with `state`, and the compression's
/// rounds up to [`HASH_SPLIT_ROUND`]; the message bytes the block holds
/// copied into `seen`. How many it held.
fn sha512_block_start(
    regs: &mut [Fe; 5],
    state: &[u64; 8],
    index: usize,
    head: &[u8],
    msg: &[u8],
    seen: &mut [u8; 128],
) -> usize {
    let hl = head.len();
    let len = hl + msg.len();
    let start = index * 128;
    let end = start + 128;
    let mut block = [0u8; 128];
    let mut n_seen = 0;
    // The head's bytes in this block.
    if start < hl {
        let to = if end < hl { end } else { hl };
        block[..to - start].copy_from_slice(&head[start..to]);
    }
    // The message's.
    if end > hl && start < len {
        let from = if start > hl { start } else { hl };
        let to = if end < len { end } else { len };
        block[from - start..to - start].copy_from_slice(&msg[from - hl..to - hl]);
        seen[..to - from].copy_from_slice(&msg[from - hl..to - hl]);
        n_seen = to - from;
    }
    if len >= start && len < end {
        block[len - start] = 0x80;
    }
    if index + 1 >= sha512_blocks(len) {
        block[112..].copy_from_slice(&((len as u128) << 3).to_be_bytes());
    }
    if let Some((w, v)) = hash_lanes(regs) {
        let mut i = 0;
        while i < 16 {
            let mut word = [0u8; 8];
            word.copy_from_slice(&block[i * 8..i * 8 + 8]);
            w[i] = u64::from_be_bytes(word);
            i += 1;
        }
        *v = *state;
        crate::crypto::sha384::rounds512(v, w, 0, HASH_SPLIT_ROUND);
    }
    zeroize(&mut block);
    n_seen
}

/// A SHA-512 block's second unit: the remaining rounds of the compression
/// `regs` holds, folded into `state`; `regs` wiped.
fn sha512_block_finish(regs: &mut [Fe; 5], state: &mut [u64; 8]) {
    if let Some((w, v)) = hash_lanes(regs) {
        crate::crypto::sha384::rounds512(v, w, HASH_SPLIT_ROUND, 80);
        let mut i = 0;
        while i < 8 {
            state[i] = state[i].wrapping_add(v[i]);
            i += 1;
        }
    }
    for f in regs.iter_mut() {
        zeroize_fe(f);
    }
}

/// SHA-512's initial state.
fn sha512_iv() -> [u64; 8] {
    crate::crypto::sha384::Sha512::new().state
}

/// The digest a SHA-512 state holds once its last block is in.
fn sha512_digest(state: &[u64; 8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    let mut i = 0;
    while i < 8 {
        out[i * 8..i * 8 + 8].copy_from_slice(&state[i].to_be_bytes());
        i += 1;
    }
    out
}

/// The clamped scalar `a` and the prefix of a seed's digest.
fn expand_digest(regs: &mut [Fe; 5], a: &mut [u8; 32], prefix: &mut [u8; 32]) {
    let mut h = sha512_iv();
    sha512_block_finish(regs, &mut h);
    let mut d = sha512_digest(&h);
    a.copy_from_slice(&d[..32]);
    prefix.copy_from_slice(&d[32..]);
    a[0] &= 248;
    a[31] &= 127;
    a[31] |= 64;
    zeroize(&mut d);
    zeroize_words(&mut h);
}

fn zeroize_fe(f: &mut Fe) {
    let mut i = 0;
    while i < 5 {
        // SAFETY: a volatile write to a limb of a live field element.
        unsafe { core::ptr::write_volatile(&mut f[i], 0) };
        i += 1;
    }
}

fn zeroize_words(w: &mut [u64; 8]) {
    let mut i = 0;
    while i < 8 {
        // SAFETY: a volatile write to a word of a live array.
        unsafe { core::ptr::write_volatile(&mut w[i], 0) };
        i += 1;
    }
}

/// The inversion chain of `fe_invert` as steps: `(squarings, multiplier,
/// register saved)`. Registers: 0 none, 1-4 `regs[1..=4]`, 5 the input
/// (`Z`). A step squares `regs[0]` its count of times, multiplies it by its
/// multiplier (none: kept) and copies the result into its register.
const fn inv_step(step: u8) -> (u8, u8, u8) {
    match step {
        0 => (1, 0, 1),   // z^2
        1 => (2, 5, 2),   // z^9
        2 => (0, 1, 3),   // z^11
        3 => (1, 2, 1),   // z^(2^5 - 1)
        4 => (5, 1, 4),   // z^(2^10 - 1)
        5 => (10, 4, 1),  // z^(2^20 - 1)
        6 => (20, 1, 0),  // z^(2^40 - 1)
        7 => (10, 4, 2),  // z^(2^50 - 1)
        8 => (50, 2, 1),  // z^(2^100 - 1)
        9 => (100, 1, 0), // z^(2^200 - 1)
        10 => (50, 2, 0), // z^(2^250 - 1)
        _ => (5, 3, 0),   // z^(2^255 - 21)
    }
}

const INV_STEPS: u8 = 12;

/// The first stage of a doubling of `p` (dbl-2008-hwcd, a = -1, as
/// `ge_double`): `X²` and `Y²` into `t[0..2]`.
fn dbl_squares(p: &[Fe; 4], t: &mut [Fe; 5]) {
    t[0] = fe_sq(&p[0]);
    t[1] = fe_sq(&p[1]);
}

/// Its second: `Z²`, `(X+Y)²` and the linear combinations, `E, F, G, H`
/// into `t`.
fn dbl_linear(p: &[Fe; 4], t: &mut [Fe; 5]) {
    let (a, b) = (t[0], t[1]);
    let zz = fe_sq(&p[2]);
    let c = fe_add(&zz, &zz);
    let xy2 = fe_sq(&fe_add(&p[0], &p[1]));
    t[0] = fe_sub(&fe_sub(&xy2, &a), &b);
    t[2] = fe_sub(&b, &a);
    t[1] = fe_sub(&t[2], &c);
    t[3] = fe_neg(&fe_add(&a, &b));
}

/// A doubling's or an addition's first two output products, its `E, F,
/// G, H` in `t`: `X3 = E·F`, `Y3 = G·H`.
fn products_xy(p: &mut [Fe; 4], t: &[Fe; 5]) {
    p[0] = fe_mul(&t[0], &t[1]);
    p[1] = fe_mul(&t[2], &t[3]);
}

/// The last two: `Z3 = F·G`, `T3 = E·H`.
fn products_zt(p: &mut [Fe; 4], t: &[Fe; 5]) {
    p[2] = fe_mul(&t[1], &t[2]);
    p[3] = fe_mul(&t[0], &t[3]);
}

const WALK_DOUBLE_SQUARES: u8 = 0;
const WALK_DOUBLE_LINEAR: u8 = 1;
const WALK_DOUBLE_XY: u8 = 2;
const WALK_DOUBLE_ZT: u8 = 3;
const WALK_ADD_LOOKUP: u8 = 4;
const WALK_ADD_MIX: u8 = 5;
const WALK_ADD_LINEAR: u8 = 6;
const WALK_ADD_XY: u8 = 7;
const WALK_ADD_ZT: u8 = 8;
const WALK_INV_SQUARES: u8 = 9;
const WALK_INV_MUL: u8 = 10;
const WALK_ENCODE_X: u8 = 11;
const WALK_ENCODE: u8 = 12;

/// `[k]B` by the comb of `ge_scalar_mul_base`, encoded as `ge_tobytes`
/// does, as units: per column a doubling in four stages and a mixed
/// addition in five, then the inversion of `Z` step by step, then the
/// encoding in two. The scalar is given to every unit.
struct BaseMulWalk {
    /// The accumulator's `X, Y, Z, T`.
    acc: [Fe; 4],
    /// A stage's temporaries (`E, F, G, H` and the lookup's entries), then
    /// the inversion's running value (`regs[0]`) and registers; a hash
    /// block's words between its units ([`hash_lanes`]).
    regs: [Fe; 5],
    /// The column being walked, 63 down to 0.
    col: u8,
    stage: u8,
    inv_step: u8,
    /// Squarings left in the current inversion step.
    inv_left: u8,
}

impl BaseMulWalk {
    const fn new() -> Self {
        Self {
            acc: [FE_ZERO, FE_ONE, FE_ONE, FE_ZERO],
            regs: [FE_ZERO; 5],
            col: 63,
            stage: WALK_DOUBLE_SQUARES,
            inv_step: 0,
            inv_left: 0,
        }
    }

    fn next_cost(&self) -> u32 {
        use ed25519_cost as c;
        match self.stage {
            WALK_DOUBLE_SQUARES => c::DOUBLE_SQUARES,
            WALK_DOUBLE_LINEAR => c::DOUBLE_LINEAR,
            WALK_DOUBLE_XY | WALK_DOUBLE_ZT | WALK_ADD_XY | WALK_ADD_ZT => c::PRODUCTS,
            WALK_ADD_LOOKUP => c::ADD_LOOKUP,
            WALK_ADD_MIX => c::ADD_MIX,
            WALK_ADD_LINEAR => c::ADD_LINEAR,
            WALK_INV_SQUARES => c::INV_SQUARES,
            WALK_INV_MUL => c::INV_MUL,
            WALK_ENCODE_X => c::ENCODE_X,
            _ => c::ENCODE,
        }
    }

    /// Enter inversion step `step`: its squarings, or straight to its
    /// multiplication.
    fn enter_inv_step(&mut self, step: u8) {
        self.inv_step = step;
        self.inv_left = inv_step(step).0;
        self.stage = if self.inv_left > 0 {
            WALK_INV_SQUARES
        } else {
            WALK_INV_MUL
        };
    }

    /// Run one unit. The encoded point once the last has run.
    fn unit(&mut self, k: &[u8; 32]) -> Option<[u8; 32]> {
        match self.stage {
            WALK_DOUBLE_SQUARES => {
                dbl_squares(&self.acc, &mut self.regs);
                self.stage = WALK_DOUBLE_LINEAR;
            }
            WALK_DOUBLE_LINEAR => {
                dbl_linear(&self.acc, &mut self.regs);
                self.stage = WALK_DOUBLE_XY;
            }
            WALK_DOUBLE_XY => {
                products_xy(&mut self.acc, &self.regs);
                self.stage = WALK_DOUBLE_ZT;
            }
            WALK_DOUBLE_ZT => {
                products_zt(&mut self.acc, &self.regs);
                self.stage = WALK_ADD_LOOKUP;
            }
            WALK_ADD_LOOKUP => {
                // `ge_madd` with the column's comb entry: `A` now, the
                // entry's `y+x` and `2d·x·y` kept for `B` and `C`.
                let (ypx, ymx, xy2d) = x25519_comb_lookup(x25519_comb_index(k, self.col as usize));
                self.regs[0] = fe_mul(&fe_sub(&self.acc[1], &self.acc[0]), &ymx);
                self.regs[2] = ypx;
                self.regs[4] = xy2d;
                self.stage = WALK_ADD_MIX;
            }
            WALK_ADD_MIX => {
                self.regs[3] = fe_mul(&fe_add(&self.acc[1], &self.acc[0]), &self.regs[2]);
                self.stage = WALK_ADD_LINEAR;
            }
            WALK_ADD_LINEAR => {
                let c = fe_mul(&self.acc[3], &self.regs[4]);
                let d = fe_add(&self.acc[2], &self.acc[2]);
                let (a, b) = (self.regs[0], self.regs[3]);
                self.regs[0] = fe_sub(&b, &a);
                self.regs[1] = fe_sub(&d, &c);
                self.regs[2] = fe_add(&d, &c);
                self.regs[3] = fe_add(&b, &a);
                self.stage = WALK_ADD_XY;
            }
            WALK_ADD_XY => {
                products_xy(&mut self.acc, &self.regs);
                self.stage = WALK_ADD_ZT;
            }
            WALK_ADD_ZT => {
                products_zt(&mut self.acc, &self.regs);
                if self.col == 0 {
                    self.regs[0] = self.acc[2];
                    self.enter_inv_step(0);
                } else {
                    self.col -= 1;
                    self.stage = WALK_DOUBLE_SQUARES;
                }
            }
            WALK_INV_SQUARES => {
                let mut n = if self.inv_left < INV_SQUARES_PER_UNIT {
                    self.inv_left
                } else {
                    INV_SQUARES_PER_UNIT
                };
                self.inv_left -= n;
                while n > 0 {
                    self.regs[0] = fe_sq(&self.regs[0]);
                    n -= 1;
                }
                if self.inv_left == 0 {
                    self.stage = WALK_INV_MUL;
                }
            }
            WALK_INV_MUL => {
                let (_, by, save) = inv_step(self.inv_step);
                if by != 0 {
                    let m = if by == 5 {
                        self.acc[2]
                    } else {
                        self.regs[by as usize]
                    };
                    self.regs[0] = fe_mul(&self.regs[0], &m);
                }
                if save != 0 {
                    self.regs[save as usize] = self.regs[0];
                }
                if self.inv_step + 1 < INV_STEPS {
                    self.enter_inv_step(self.inv_step + 1);
                } else {
                    self.stage = WALK_ENCODE_X;
                }
            }
            WALK_ENCODE_X => {
                // `ge_tobytes` with `1/Z` in hand: `x`'s sign into
                // `regs[1]`.
                let x = fe_mul(&self.acc[0], &self.regs[0]);
                self.regs[1] = [u64::from(fe_tobytes(&x)[0] & 1), 0, 0, 0, 0];
                self.stage = WALK_ENCODE;
            }
            _ => {
                let y = fe_mul(&self.acc[1], &self.regs[0]);
                let mut s = fe_tobytes(&y);
                s[31] |= ((self.regs[1][0] & 1) as u8) << 7;
                return Some(s);
            }
        }
        None
    }

    fn zeroise(&mut self) {
        for f in self.acc.iter_mut() {
            zeroize_fe(f);
        }
        for f in self.regs.iter_mut() {
            zeroize_fe(f);
        }
        *self = Self::new();
    }
}

/// What an [`Ed25519SignJob::advance`] call came to.
pub enum Ed25519Step {
    /// More units remain: call again with the same seed and message.
    Pending,
    /// The signature `R ‖ S`, as [`ed25519_sign`] gives it. The job is
    /// wiped.
    Done([u8; 64]),
    /// The message was not the same throughout: its length changed between
    /// calls, or the bytes the challenge hash read were not those the nonce
    /// hash read. Two challenges under one nonce would give the key away,
    /// so nothing is released. The job is wiped.
    Invalid,
}

const ED_IDLE: u8 = 0;
const ED_EXPAND: u8 = 1;
const ED_EXPAND_ROUNDS: u8 = 2;
const ED_PUBLIC: u8 = 3;
const ED_R_HASH: u8 = 4;
const ED_R_ROUNDS: u8 = 5;
const ED_R_PRINT: u8 = 6;
const ED_R_PAD: u8 = 7;
const ED_R_CLOSE: u8 = 8;
const ED_R_REDUCE: u8 = 9;
const ED_R_WALK: u8 = 10;
const ED_K_HASH: u8 = 11;
const ED_K_ROUNDS: u8 = 12;
const ED_K_PRINT: u8 = 13;
const ED_K_PAD: u8 = 14;
const ED_K_CLOSE: u8 = 15;
const ED_K_REDUCE: u8 = 16;
const ED_PRODUCT: u8 = 17;
const ED_FINISH: u8 = 18;

/// A paced Ed25519 signature (RFC 8032 §5.1.6), byte for byte
/// [`ed25519_sign`]: the seed's expansion, the public key `[a]B` (unless
/// given), the nonce hash over the prefix and the message, `[r]B`, the
/// challenge hash over `R ‖ A ‖ M` and `S`, as units of [`ed25519_cost`]
/// run by [`advance`](Self::advance) while a [`Meter`] allows. Each SHA-512
/// block is two units.
///
/// The seed and the message are given again to every call rather than
/// kept; the job keeps only what it has computed (the expanded scalar and
/// prefix, the nonce, the walk), and [`zeroise`](Self::zeroise) wipes all
/// of it. The message is read twice, by the nonce hash and by the
/// challenge hash, so each pass also fingerprints (SHA-256) the message
/// bytes its blocks held, in units of their own after each block, then
/// closes the fingerprint in two; the signature is released only when the
/// length stayed the same on every call and both fingerprints match
/// ([`Ed25519Step::Invalid`] otherwise). A seed that changes between calls
/// yields a signature that verifies under no key.
///
/// [`Meter`]: crate::crypto::pace::Meter
pub struct Ed25519SignJob {
    phase: u8,
    /// Whether `ra[32..]` held the public key from the start.
    public_given: bool,
    /// The SHA-512 block reached in the current hash.
    block: u32,
    /// The hash state, then the wide product `k·a`.
    hash: [u64; 8],
    /// The clamped secret scalar and the nonce prefix.
    a: [u8; 32],
    prefix: [u8; 32],
    /// The nonce `r` mod L, little-endian, then `k` beside it (then the
    /// reduction of `k·a` under way).
    r: [u8; 32],
    k: [u8; 32],
    /// `R ‖ A`, the head of the challenge hash.
    ra: [u8; 64],
    walk: BaseMulWalk,
    /// The message's length, fixed by the first call.
    len: usize,
    /// The message bytes the last hash block held, for the fingerprint,
    /// and how many of them it has taken.
    seen: [u8; 128],
    seen_len: u8,
    seen_at: u8,
    /// The fingerprint of the pass in hand, and the nonce pass's.
    print: crate::crypto::sha256::Sha256,
    r_print: [u8; 32],
}

impl Ed25519SignJob {
    /// No signature in hand.
    pub const fn empty() -> Self {
        Self {
            phase: ED_IDLE,
            public_given: false,
            block: 0,
            hash: [0; 8],
            a: [0; 32],
            prefix: [0; 32],
            r: [0; 32],
            k: [0; 32],
            ra: [0; 64],
            walk: BaseMulWalk::new(),
            len: 0,
            seen: [0; 128],
            seen_len: 0,
            seen_at: 0,
            print: crate::crypto::sha256::Sha256::new(),
            r_print: [0; 32],
        }
    }

    /// A signature from its first unit.
    pub const fn start() -> Self {
        let mut j = Self::empty();
        j.phase = ED_EXPAND;
        j
    }

    /// A signature by a caller that holds the seed's public key, as
    /// [`ed25519_sign_with_public_key`]: the derivation `[a]B` is skipped.
    pub const fn start_with_public_key(public_key: &[u8; 32]) -> Self {
        let mut j = Self::start();
        j.public_given = true;
        let mut i = 0;
        while i < 32 {
            j.ra[32 + i] = public_key[i];
            i += 1;
        }
        j
    }

    /// Whether a signature is in hand.
    pub fn is_active(&self) -> bool {
        self.phase != ED_IDLE
    }

    /// The figure of the unit that runs next, from [`ed25519_cost`].
    pub fn next_unit_cost(&self) -> u32 {
        use ed25519_cost as c;
        match self.phase {
            ED_EXPAND | ED_R_HASH | ED_K_HASH => c::HASH_BLOCK,
            ED_EXPAND_ROUNDS => c::EXPAND,
            ED_R_ROUNDS | ED_K_ROUNDS => c::HASH_ROUNDS,
            ED_PUBLIC | ED_R_WALK => self.walk.next_cost(),
            ED_R_REDUCE | ED_K_REDUCE => c::REDUCE,
            ED_R_PRINT | ED_K_PRINT => c::PRINT,
            ED_R_PAD | ED_K_PAD => c::PRINT_PAD,
            ED_R_CLOSE | ED_K_CLOSE => c::PRINT_CLOSE,
            ED_PRODUCT => c::FINISH_PRODUCT,
            _ => c::FINISH,
        }
    }

    /// Up to [`PRINT_BYTES_PER_UNIT`] more of the last block's message
    /// bytes into the fingerprint: whether all of them are in.
    fn print_bytes(&mut self) -> bool {
        let at = self.seen_at as usize;
        let len = self.seen_len as usize;
        let end = if at + PRINT_BYTES_PER_UNIT < len {
            at + PRINT_BYTES_PER_UNIT
        } else {
            len
        };
        if let Some(bytes) = self.seen.get(at..end) {
            self.print.update(bytes);
        }
        self.seen_at = end as u8;
        if end < len {
            return false;
        }
        zeroize(&mut self.seen);
        true
    }

    /// The fingerprint's padding: the marker and zeros up to its length
    /// field, at most one SHA-256 block.
    fn print_pad(&mut self) {
        let b = self.print.buf_len;
        let n = if b < 56 { 56 - b } else { 120 - b };
        let mut pad = [0u8; 64];
        pad[0] = 0x80;
        if let Some(p) = pad.get(..n) {
            self.print.update(p);
        }
    }

    /// The fingerprint's length field, which completes its last block, and
    /// its digest: SHA-256 over the `len` message bytes.
    fn print_close(&mut self) -> [u8; 32] {
        self.print
            .update(&(self.len as u64).wrapping_mul(8).to_be_bytes());
        let mut out = [0u8; 32];
        let mut i = 0;
        while i < 8 {
            out[i * 4..i * 4 + 4].copy_from_slice(&self.print.state[i].to_be_bytes());
            i += 1;
        }
        out
    }

    /// Run units of the signature of `msg` under `seed` while `meter`
    /// allows.
    pub fn advance(
        &mut self,
        seed: &[u8; 32],
        msg: &[u8],
        meter: &mut crate::crypto::pace::Meter,
    ) -> Ed25519Step {
        if self.phase != ED_IDLE && self.phase != ED_EXPAND && msg.len() != self.len {
            self.zeroise();
            return Ed25519Step::Invalid;
        }
        while self.phase != ED_IDLE && meter.take(self.next_unit_cost()) {
            match self.phase {
                ED_EXPAND => {
                    sha512_block_start(
                        &mut self.walk.regs,
                        &sha512_iv(),
                        0,
                        seed,
                        &[],
                        &mut self.seen,
                    );
                    self.len = msg.len();
                    self.print = crate::crypto::sha256::Sha256::new();
                    self.phase = ED_EXPAND_ROUNDS;
                }
                ED_EXPAND_ROUNDS => {
                    expand_digest(&mut self.walk.regs, &mut self.a, &mut self.prefix);
                    self.walk = BaseMulWalk::new();
                    self.hash = sha512_iv();
                    self.block = 0;
                    self.phase = if self.public_given {
                        ED_R_HASH
                    } else {
                        ED_PUBLIC
                    };
                }
                ED_PUBLIC => {
                    if let Some(pk) = self.walk.unit(&self.a) {
                        self.ra[32..].copy_from_slice(&pk);
                        self.walk.zeroise();
                        self.phase = ED_R_HASH;
                    }
                }
                ED_R_HASH => {
                    let n = sha512_block_start(
                        &mut self.walk.regs,
                        &self.hash,
                        self.block as usize,
                        &self.prefix,
                        msg,
                        &mut self.seen,
                    );
                    self.seen_len = n as u8;
                    self.seen_at = 0;
                    self.phase = ED_R_ROUNDS;
                }
                ED_R_ROUNDS => {
                    sha512_block_finish(&mut self.walk.regs, &mut self.hash);
                    self.block += 1;
                    self.phase = ED_R_PRINT;
                }
                ED_R_PRINT => {
                    if self.print_bytes() {
                        self.phase = if self.block as usize >= sha512_blocks(32 + self.len) {
                            ED_R_PAD
                        } else {
                            ED_R_HASH
                        };
                    }
                }
                ED_R_PAD => {
                    self.print_pad();
                    self.phase = ED_R_CLOSE;
                }
                ED_R_CLOSE => {
                    self.r_print = self.print_close();
                    self.print = crate::crypto::sha256::Sha256::new();
                    self.phase = ED_R_REDUCE;
                }
                ED_R_REDUCE => {
                    let mut d = sha512_digest(&self.hash);
                    let mut r = sc_from_hash(&d);
                    self.r = sc_to_bytes_le(&r);
                    zeroize(&mut d);
                    zeroize_u256(&mut r);
                    zeroize_words(&mut self.hash);
                    self.walk = BaseMulWalk::new();
                    self.phase = ED_R_WALK;
                }
                ED_R_WALK => {
                    if let Some(r_enc) = self.walk.unit(&self.r) {
                        self.ra[..32].copy_from_slice(&r_enc);
                        self.walk.zeroise();
                        self.hash = sha512_iv();
                        self.block = 0;
                        self.phase = ED_K_HASH;
                    }
                }
                ED_K_HASH => {
                    let n = sha512_block_start(
                        &mut self.walk.regs,
                        &self.hash,
                        self.block as usize,
                        &self.ra,
                        msg,
                        &mut self.seen,
                    );
                    self.seen_len = n as u8;
                    self.seen_at = 0;
                    self.phase = ED_K_ROUNDS;
                }
                ED_K_ROUNDS => {
                    sha512_block_finish(&mut self.walk.regs, &mut self.hash);
                    self.block += 1;
                    self.phase = ED_K_PRINT;
                }
                ED_K_PRINT => {
                    if self.print_bytes() {
                        self.phase = if self.block as usize >= sha512_blocks(64 + self.len) {
                            ED_K_PAD
                        } else {
                            ED_K_HASH
                        };
                    }
                }
                ED_K_PAD => {
                    self.print_pad();
                    self.phase = ED_K_CLOSE;
                }
                ED_K_CLOSE => {
                    let k_print = self.print_close();
                    // Compared whole, without an early exit.
                    let mut diff = 0u8;
                    let mut i = 0;
                    while i < 32 {
                        diff |= k_print[i] ^ self.r_print[i];
                        i += 1;
                    }
                    if diff != 0 {
                        self.zeroise();
                        return Ed25519Step::Invalid;
                    }
                    self.phase = ED_K_REDUCE;
                }
                ED_K_REDUCE => {
                    let d = sha512_digest(&self.hash);
                    self.k = sc_to_bytes_le(&sc_from_hash(&d));
                    self.phase = ED_PRODUCT;
                }
                ED_PRODUCT => {
                    // k·a into `hash`, its reduction's upper limbs into `k`.
                    let k = sc_from_bytes_le(&self.k);
                    let mut a = sc_from_bytes_le(&self.a);
                    self.hash = u256_mul_wide(&k, &a);
                    let mut ka = ZERO;
                    sc_reduce_limbs(&mut ka, &self.hash, 8, 4);
                    self.k = sc_to_bytes_le(&ka);
                    zeroize_u256(&mut a);
                    zeroize_u256(&mut ka);
                    self.phase = ED_FINISH;
                }
                _ => {
                    let mut ka = sc_from_bytes_le(&self.k);
                    sc_reduce_limbs(&mut ka, &self.hash, 4, 0);
                    let mut r = sc_from_bytes_le(&self.r);
                    let s = sc_add(&ka, &r);
                    zeroize_u256(&mut ka);
                    zeroize_u256(&mut r);
                    let mut sig = [0u8; 64];
                    sig[..32].copy_from_slice(&self.ra[..32]);
                    sig[32..].copy_from_slice(&sc_to_bytes_le(&s));
                    self.zeroise();
                    return Ed25519Step::Done(sig);
                }
            }
        }
        Ed25519Step::Pending
    }

    /// Wipe the expanded seed, the nonce, the hash and the walk, and stand
    /// idle.
    pub fn zeroise(&mut self) {
        zeroize(&mut self.a);
        zeroize(&mut self.prefix);
        zeroize(&mut self.r);
        zeroize(&mut self.k);
        zeroize_words(&mut self.hash);
        zeroize(&mut self.seen);
        self.print.wipe();
        self.walk.zeroise();
        *self = Self::empty();
    }
}

/// A paced Ed25519 public key (RFC 8032 §5.1.5), byte for byte
/// [`ed25519_public_key`]: the seed's expansion and `[a]B` as units of
/// [`ed25519_cost`]. The seed is given again to every call; the job keeps
/// the clamped scalar and the walk, which [`zeroise`](Self::zeroise)
/// wipes.
pub struct Ed25519PublicJob {
    phase: u8,
    a: [u8; 32],
    walk: BaseMulWalk,
}

impl Ed25519PublicJob {
    /// No derivation in hand.
    pub const fn empty() -> Self {
        Self {
            phase: ED_IDLE,
            a: [0; 32],
            walk: BaseMulWalk::new(),
        }
    }

    /// A derivation from its first unit.
    pub const fn start() -> Self {
        let mut j = Self::empty();
        j.phase = ED_EXPAND;
        j
    }

    /// Whether a derivation is in hand.
    pub fn is_active(&self) -> bool {
        self.phase != ED_IDLE
    }

    /// The figure of the unit that runs next, from [`ed25519_cost`].
    pub fn next_unit_cost(&self) -> u32 {
        match self.phase {
            ED_EXPAND => ed25519_cost::HASH_BLOCK,
            ED_EXPAND_ROUNDS => ed25519_cost::EXPAND,
            _ => self.walk.next_cost(),
        }
    }

    /// Run units of the derivation of `seed`'s public key while `meter`
    /// allows: the key once the last has run, and the job wiped.
    pub fn advance(
        &mut self,
        seed: &[u8; 32],
        meter: &mut crate::crypto::pace::Meter,
    ) -> Option<[u8; 32]> {
        while self.phase != ED_IDLE && meter.take(self.next_unit_cost()) {
            match self.phase {
                ED_EXPAND => {
                    let mut unused = [0u8; 128];
                    sha512_block_start(
                        &mut self.walk.regs,
                        &sha512_iv(),
                        0,
                        seed,
                        &[],
                        &mut unused,
                    );
                    self.phase = ED_EXPAND_ROUNDS;
                }
                ED_EXPAND_ROUNDS => {
                    let mut prefix = [0u8; 32];
                    expand_digest(&mut self.walk.regs, &mut self.a, &mut prefix);
                    zeroize(&mut prefix);
                    self.walk = BaseMulWalk::new();
                    self.phase = ED_PUBLIC;
                }
                _ => {
                    if let Some(pk) = self.walk.unit(&self.a) {
                        self.zeroise();
                        return Some(pk);
                    }
                }
            }
        }
        None
    }

    /// Wipe the scalar and the walk, and stand idle.
    pub fn zeroise(&mut self) {
        zeroize(&mut self.a);
        self.walk.zeroise();
        *self = Self::empty();
    }
}

// ============================================================================
// Paced verification
// ============================================================================

/// The square-root exponent `(p - 5)/8 = 2^252 - 3` of a point decode as
/// steps of the shape [`inv_step`] gives `fe_invert`: the same chain up to
/// `z^(2^250 - 1)`, then two squarings and a multiplication by the input.
const fn p58_step(step: u8) -> (u8, u8, u8) {
    if step < 11 {
        inv_step(step)
    } else {
        (2, 5, 0)
    }
}

const ROOT_STEPS: u8 = 12;

const EV_IDLE: u8 = 0;
const EV_HASH: u8 = 1;
const EV_HASH_ROUNDS: u8 = 2;
const EV_REDUCE: u8 = 3;
const EV_DECODE_START: u8 = 4;
const EV_DECODE_POWERS: u8 = 5;
const EV_DECODE_BASE: u8 = 6;
const EV_ROOT_SQUARES: u8 = 7;
const EV_ROOT_MUL: u8 = 8;
const EV_DECODE_ROOT: u8 = 9;
const EV_DECODE_VXX: u8 = 10;
const EV_DECODE_SQRTM1: u8 = 11;
const EV_DECODE_POINT: u8 = 12;
const EV_ORDER: u8 = 13;
const EV_DECODE_CHECK: u8 = 14;
const EV_TABLE: u8 = 15;
const EV_WALK: u8 = 16;
const EV_COMPARE: u8 = 17;

/// A point stage's position: a doubling's four units, then (in the walk,
/// and for the table's one addition) a complete addition's six.
const ST_DOUBLE_SQUARES: u8 = 0;
const ST_DOUBLE_LINEAR: u8 = 1;
const ST_DOUBLE_XY: u8 = 2;
const ST_DOUBLE_ZT: u8 = 3;
const ST_ADD_A: u8 = 4;
const ST_ADD_B: u8 = 5;
const ST_ADD_C: u8 = 6;
const ST_ADD_D: u8 = 7;
const ST_ADD_XY: u8 = 8;
const ST_ADD_ZT: u8 = 9;

/// Doubling stage `stage` of `p`, its temporaries in `t`.
fn dbl_stage(stage: u8, p: &mut [Fe; 4], t: &mut [Fe; 5]) {
    match stage {
        ST_DOUBLE_SQUARES => dbl_squares(p, t),
        ST_DOUBLE_LINEAR => dbl_linear(p, t),
        ST_DOUBLE_XY => products_xy(p, t),
        _ => products_zt(p, t),
    }
}

/// Stage `stage` of the complete addition `p + q` (add-2008-hwcd-3, as
/// `ge_add`) into `p`, its temporaries in `t`: `A`, `B`, `C = T1·2d·T2`,
/// then `Z1·Z2`, `D` and `E, F, G, H`, then the output products.
fn add_stage(stage: u8, p: &mut [Fe; 4], q: &[Fe; 4], t: &mut [Fe; 5]) {
    match stage {
        ST_ADD_A => t[0] = fe_mul(&fe_sub(&p[1], &p[0]), &fe_sub(&q[1], &q[0])),
        ST_ADD_B => t[1] = fe_mul(&fe_add(&p[1], &p[0]), &fe_add(&q[1], &q[0])),
        ST_ADD_C => t[2] = fe_mul(&fe_mul(&p[3], &ed_load_d2()), &q[3]),
        ST_ADD_D => {
            let zz = fe_mul(&p[2], &q[2]);
            let d = fe_add(&zz, &zz);
            let (a, b, c) = (t[0], t[1], t[2]);
            t[0] = fe_sub(&b, &a);
            t[1] = fe_sub(&d, &c);
            t[2] = fe_add(&d, &c);
            t[3] = fe_add(&b, &a);
        }
        ST_ADD_XY => products_xy(p, t),
        _ => products_zt(p, t),
    }
}

/// What an [`Ed25519VerifyJob::advance`] call came to.
pub enum Ed25519VerifyStep {
    /// More units remain: call again with the same message.
    Pending,
    /// Whether the signature verifies. The job stands idle.
    Done(bool),
}

/// A paced Ed25519 verification (RFC 8032 §5.1.7), reaching the verdict
/// [`ed25519_verify`] reaches by the same checks: `S < L`; canonical
/// (`y < p`), on-curve encodings of `A` and `R`; neither of small order;
/// `k = SHA-512(R ‖ A ‖ M) mod L` over the encodings as received; and the
/// cofactorless equation `[S]B = R + [k]A`, here `[S]B + [k](-A)` compared
/// with `R` as projective points.
///
/// Every step is a unit of [`ed25519_cost`] that
/// [`advance`](Self::advance) runs while a [`Meter`] allows: the hash two
/// units a SHA-512 block, its reduction, each point's decode (its set-up in
/// four units, the square root's chain in squaring and multiplication
/// units, the root's checks in four, three doublings for the small-order
/// test), the table `{B, -A, B - A}` with one complete addition, then per
/// scalar bit pair a doubling in four units and an addition in six, each of
/// at most two field products, and the comparison in four. A bit pair of
/// zeros still spends its addition's units, so the schedule is fixed by the
/// message's length and the budget alone.
///
/// The message is given again to every call rather than kept: a caller
/// must give the same bytes each time. Every input is public, so the job
/// is variable-time and wipes nothing.
///
/// [`Meter`]: crate::crypto::pace::Meter
pub struct Ed25519VerifyJob {
    phase: u8,
    /// The point stage's unit ([`ST_DOUBLE_SQUARES`] onwards).
    stage: u8,
    /// Decoding `R` (1) or `A` (0).
    decoding_r: u8,
    /// The decode's powers reached, the small-order test's doublings done,
    /// the root chain's step, then whether the comparison's first half
    /// held.
    count: u8,
    /// Squarings left in the root chain's step, then whether the root is
    /// to be taken times `√-1`, then the comparison's quarter.
    left: u8,
    /// Next scalar bit of the walk, 255 down to 0.
    bit: i16,
    /// The SHA-512 block reached, and the message's length, fixed by the
    /// first call.
    block: u32,
    len: usize,
    hash: [u64; 8],
    /// `R ‖ A`, the head of the hash.
    ra: [u8; 64],
    s: [u8; 32],
    k: [u8; 32],
    /// A decode's `y`, `u`, `v` and `u·v³`, and its root's input.
    y: Fe,
    u: Fe,
    v: Fe,
    uv3: Fe,
    root_in: Fe,
    /// A hash block's words between its units ([`hash_lanes`]), the
    /// decode's powers, the root chain's running value and registers, then
    /// a stage's temporaries.
    regs: [Fe; 5],
    /// The point under the small-order test, then the walk's accumulator.
    acc: [Fe; 4],
    /// `B`, `-A`, `B - A`.
    table: [[Fe; 4]; 3],
    r: [Fe; 4],
}

impl Ed25519VerifyJob {
    /// No verification in hand.
    pub const fn empty() -> Self {
        Self {
            phase: EV_IDLE,
            stage: 0,
            decoding_r: 0,
            count: 0,
            left: 0,
            bit: -1,
            block: 0,
            len: 0,
            hash: [0; 8],
            ra: [0; 64],
            s: [0; 32],
            k: [0; 32],
            y: FE_ZERO,
            u: FE_ZERO,
            v: FE_ZERO,
            uv3: FE_ZERO,
            root_in: FE_ZERO,
            regs: [FE_ZERO; 5],
            acc: [FE_ZERO; 4],
            table: [[FE_ZERO; 4]; 3],
            r: [FE_ZERO; 4],
        }
    }

    /// Begin verifying `signature` (`R ‖ S`) under `public_key`, written
    /// into this job in place. `S` is checked here; everything else is a
    /// unit. False for an `S` that is not below the group order; the job
    /// then stands idle.
    pub fn begin(&mut self, public_key: &[u8; 32], signature: &[u8; 64]) -> bool {
        *self = Self::empty();
        let mut s = [0u8; 32];
        s.copy_from_slice(&signature[32..64]);
        if u256_gte(&sc_from_bytes_le(&s), &ed_load_l()) != 0 {
            return false;
        }
        self.s = s;
        self.ra[..32].copy_from_slice(&signature[..32]);
        self.ra[32..].copy_from_slice(public_key);
        self.hash = sha512_iv();
        self.len = usize::MAX;
        self.phase = EV_HASH;
        true
    }

    /// Whether a verification is in hand.
    pub fn is_active(&self) -> bool {
        self.phase != EV_IDLE
    }

    fn stage_cost(&self) -> u32 {
        use ed25519_cost as c;
        match self.stage {
            ST_DOUBLE_SQUARES => c::DOUBLE_SQUARES,
            ST_DOUBLE_LINEAR => c::DOUBLE_LINEAR,
            ST_ADD_A | ST_ADD_B => c::ADD_FULL_AB,
            ST_ADD_C => c::ADD_FULL_C,
            ST_ADD_D => c::ADD_FULL_D,
            _ => c::PRODUCTS,
        }
    }

    /// The figure of the unit that runs next, from [`ed25519_cost`]; 0 when
    /// idle.
    pub fn next_unit_cost(&self) -> u32 {
        use ed25519_cost as c;
        match self.phase {
            EV_HASH => c::HASH_BLOCK,
            EV_HASH_ROUNDS => c::HASH_ROUNDS,
            EV_REDUCE => c::VERIFY_REDUCE,
            EV_DECODE_START => c::DECODE_START,
            EV_DECODE_POWERS => c::DECODE_POWERS,
            EV_DECODE_BASE => c::DECODE_BASE,
            EV_ROOT_SQUARES => c::INV_SQUARES,
            EV_ROOT_MUL => c::INV_MUL,
            EV_DECODE_ROOT => c::DECODE_ROOT,
            EV_DECODE_VXX => c::DECODE_VXX,
            EV_DECODE_SQRTM1 => c::DECODE_SQRTM1,
            EV_DECODE_POINT => c::DECODE_POINT,
            EV_DECODE_CHECK => c::DECODE_CHECK,
            EV_ORDER | EV_TABLE | EV_WALK => self.stage_cost(),
            EV_COMPARE => c::COMPARE,
            _ => 0,
        }
    }

    fn root_enter(&mut self, step: u8) {
        self.count = step;
        self.left = p58_step(step).0;
        self.phase = if self.left > 0 {
            EV_ROOT_SQUARES
        } else {
            EV_ROOT_MUL
        };
    }

    fn done(&mut self, verdict: bool) -> Ed25519VerifyStep {
        *self = Self::empty();
        Ed25519VerifyStep::Done(verdict)
    }

    /// Run units of the verification of `msg` while `meter` allows. A
    /// message whose length changed since the first call is refused.
    pub fn advance(
        &mut self,
        msg: &[u8],
        meter: &mut crate::crypto::pace::Meter,
    ) -> Ed25519VerifyStep {
        if self.phase == EV_IDLE {
            return Ed25519VerifyStep::Pending;
        }
        if self.len == usize::MAX {
            self.len = msg.len();
        } else if msg.len() != self.len {
            return self.done(false);
        }
        while self.phase != EV_IDLE && meter.take(self.next_unit_cost()) {
            match self.phase {
                EV_HASH => {
                    let mut seen = [0u8; 128];
                    sha512_block_start(
                        &mut self.regs,
                        &self.hash,
                        self.block as usize,
                        &self.ra,
                        msg,
                        &mut seen,
                    );
                    self.phase = EV_HASH_ROUNDS;
                }
                EV_HASH_ROUNDS => {
                    sha512_block_finish(&mut self.regs, &mut self.hash);
                    self.block += 1;
                    self.phase = if self.block as usize >= sha512_blocks(64 + self.len) {
                        EV_REDUCE
                    } else {
                        EV_HASH
                    };
                }
                EV_REDUCE => {
                    self.k = sc_to_bytes_le(&sc_from_hash(&sha512_digest(&self.hash)));
                    self.decoding_r = 0;
                    self.phase = EV_DECODE_START;
                }
                EV_DECODE_START => {
                    let mut enc = [0u8; 32];
                    let from = if self.decoding_r != 0 { 0 } else { 32 };
                    enc.copy_from_slice(&self.ra[from..from + 32]);
                    let mut y_limbs = sc_from_bytes_le(&enc);
                    y_limbs[3] &= 0x7FFF_FFFF_FFFF_FFFF;
                    if u256_gte(&y_limbs, &ed_load_p()) != 0 {
                        return self.done(false);
                    }
                    self.y = fe_frombytes(&enc);
                    let yy = fe_sq(&self.y);
                    self.u = fe_sub(&yy, &FE_ONE);
                    self.v = fe_add(&fe_mul(&ed_load_d(), &yy), &FE_ONE);
                    self.count = 0;
                    self.phase = EV_DECODE_POWERS;
                }
                EV_DECODE_POWERS => {
                    if self.count == 0 {
                        // v² into regs[2], v³ into regs[1].
                        self.regs[2] = fe_sq(&self.v);
                        self.regs[1] = fe_mul(&self.regs[2], &self.v);
                        self.count = 1;
                    } else {
                        // v⁴ into regs[2], and u·v³.
                        self.regs[2] = fe_sq(&self.regs[2]);
                        self.uv3 = fe_mul(&self.u, &self.regs[1]);
                        self.phase = EV_DECODE_BASE;
                    }
                }
                EV_DECODE_BASE => {
                    // u·v⁷ = u·v³·v⁴.
                    self.root_in = fe_mul(&self.uv3, &self.regs[2]);
                    self.regs[0] = self.root_in;
                    self.root_enter(0);
                }
                EV_ROOT_SQUARES => {
                    let mut n = if self.left < INV_SQUARES_PER_UNIT {
                        self.left
                    } else {
                        INV_SQUARES_PER_UNIT
                    };
                    self.left -= n;
                    while n > 0 {
                        self.regs[0] = fe_sq(&self.regs[0]);
                        n -= 1;
                    }
                    if self.left == 0 {
                        self.phase = EV_ROOT_MUL;
                    }
                }
                EV_ROOT_MUL => {
                    let (_, by, save) = p58_step(self.count);
                    if by != 0 {
                        let m = if by == 5 {
                            self.root_in
                        } else {
                            self.regs[by as usize]
                        };
                        self.regs[0] = fe_mul(&self.regs[0], &m);
                    }
                    if save != 0 {
                        self.regs[save as usize] = self.regs[0];
                    }
                    if self.count + 1 < ROOT_STEPS {
                        self.root_enter(self.count + 1);
                    } else {
                        self.phase = EV_DECODE_ROOT;
                    }
                }
                EV_DECODE_ROOT => {
                    // x = u·v³·(u·v⁷)^((p-5)/8), and x².
                    let x = fe_mul(&self.uv3, &self.regs[0]);
                    self.regs[0] = x;
                    self.regs[1] = fe_sq(&x);
                    self.phase = EV_DECODE_VXX;
                }
                EV_DECODE_VXX => {
                    // v·x² against ±u.
                    let vxx = fe_mul(&self.v, &self.regs[1]);
                    self.left = if fe_eq(&vxx, &self.u) {
                        0
                    } else if fe_eq(&vxx, &fe_neg(&self.u)) {
                        1
                    } else {
                        return self.done(false);
                    };
                    self.phase = EV_DECODE_SQRTM1;
                }
                EV_DECODE_SQRTM1 => {
                    let xs = fe_mul(&self.regs[0], &ed_load_sqrtm1());
                    if self.left != 0 {
                        self.regs[0] = xs;
                    }
                    self.phase = EV_DECODE_POINT;
                }
                EV_DECODE_POINT => {
                    let from = if self.decoding_r != 0 { 0 } else { 32 };
                    let sign = (self.ra[from + 31] >> 7) & 1;
                    let mut x = self.regs[0];
                    if fe_iszero(&x) {
                        if sign == 1 {
                            return self.done(false);
                        }
                    } else if fe_isnegative(&x) != (sign == 1) {
                        x = fe_neg(&x);
                    }
                    let t = fe_mul(&x, &self.y);
                    self.acc = [x, self.y, FE_ONE, t];
                    if self.decoding_r != 0 {
                        self.r = self.acc;
                    } else {
                        // -A, the table's second entry.
                        self.table[1] = [fe_neg(&x), self.y, FE_ONE, fe_neg(&t)];
                    }
                    self.count = 0;
                    self.stage = ST_DOUBLE_SQUARES;
                    self.phase = EV_ORDER;
                }
                EV_ORDER => {
                    // [8]P, a doubling at a time, for the small-order test.
                    dbl_stage(self.stage, &mut self.acc, &mut self.regs);
                    if self.stage < ST_DOUBLE_ZT {
                        self.stage += 1;
                    } else {
                        self.stage = ST_DOUBLE_SQUARES;
                        self.count += 1;
                        if self.count == 3 {
                            self.phase = EV_DECODE_CHECK;
                        }
                    }
                }
                EV_DECODE_CHECK => {
                    // [8]P is the identity exactly when P is of small order.
                    if fe_iszero(&self.acc[0]) && fe_eq(&self.acc[1], &self.acc[2]) {
                        return self.done(false);
                    }
                    if self.decoding_r != 0 {
                        self.acc = [FE_ZERO, FE_ONE, FE_ONE, FE_ZERO];
                        self.bit = 255;
                        self.stage = ST_DOUBLE_SQUARES;
                        self.phase = EV_WALK;
                    } else {
                        let bx = ed_load_bx();
                        let by = ed_load_by();
                        self.table[0] = [bx, by, FE_ONE, fe_mul(&bx, &by)];
                        // B - A into the third entry, from B.
                        self.table[2] = self.table[0];
                        self.stage = ST_ADD_A;
                        self.phase = EV_TABLE;
                    }
                }
                EV_TABLE => {
                    let [_, neg_a, b_minus_a] = &mut self.table;
                    add_stage(self.stage, b_minus_a, neg_a, &mut self.regs);
                    if self.stage < ST_ADD_ZT {
                        self.stage += 1;
                    } else {
                        self.decoding_r = 1;
                        self.phase = EV_DECODE_START;
                    }
                }
                EV_WALK => {
                    if self.stage <= ST_DOUBLE_ZT {
                        dbl_stage(self.stage, &mut self.acc, &mut self.regs);
                        self.stage += 1;
                    } else {
                        let i = self.bit as usize;
                        let sb = (self.s[i / 8] >> (i % 8)) & 1;
                        let kb = (self.k[i / 8] >> (i % 8)) & 1;
                        // (1,0) adds B, (0,1) -A, (1,1) B - A; (0,0)
                        // nothing, its units spent all the same.
                        let entry = (sb | (kb << 1)) as usize;
                        if entry != 0 {
                            add_stage(
                                self.stage,
                                &mut self.acc,
                                &self.table[entry - 1],
                                &mut self.regs,
                            );
                        }
                        if self.stage < ST_ADD_ZT {
                            self.stage += 1;
                        } else {
                            self.stage = ST_DOUBLE_SQUARES;
                            self.bit -= 1;
                            if self.bit < 0 {
                                self.left = 0;
                                self.phase = EV_COMPARE;
                            }
                        }
                    }
                }
                _ => {
                    // X1·Z2 = X2·Z1 and Y1·Z2 = Y2·Z1, a product a unit:
                    // every Z is nonzero under the complete law, so no
                    // inversion. The verdict waits for the last quarter, so
                    // that a signature failing early ends with the rest.
                    let (p, r) = (&self.acc, &self.r);
                    match self.left {
                        0 => self.regs[0] = fe_mul(&p[0], &r[2]),
                        1 => self.count = fe_eq(&self.regs[0], &fe_mul(&r[0], &p[2])) as u8,
                        2 => self.regs[0] = fe_mul(&p[1], &r[2]),
                        _ => {
                            let ok = fe_eq(&self.regs[0], &fe_mul(&r[1], &p[2]));
                            return self.done(ok && self.count != 0);
                        }
                    }
                    self.left += 1;
                }
            }
        }
        Ed25519VerifyStep::Pending
    }

    /// Stand idle.
    pub fn zeroise(&mut self) {
        *self = Self::empty();
    }
}
