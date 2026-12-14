// P-256 (secp256r1) ECDH and ECDSA
// Pure Rust, no_std, no heap
// Field arithmetic over p = 2^256 - 2^224 + 2^192 + 2^96 - 1
//
// # Timing
//
// Every layer that touches secret material is constant-time in its
// operands. Stated per layer, because a blanket claim asserts more
// than a reader can check against the code:
//
//   1. Field and scalar arithmetic — constant-time. `fp_add`, `fp_sub`,
//      `mod_n_reduce` and `fn_add` compute the correction
//      unconditionally and select it with `ct_select_u256` on a
//      carry/borrow mask. `fp_mul` is a Montgomery multiplication
//      (`mont_mul`) with fixed trip counts and one masked final
//      subtraction, and `fn_reduce_wide` folds a fixed sixteen passes.
//      A field multiply therefore costs the same whatever it
//      multiplies. Field elements in the point layer are held in the
//      Montgomery form; they enter it in `from_affine` and
//      `is_on_curve` and leave it in `to_affine_with`.
//   2. Point arithmetic — constant-time. `double` has no exceptional
//      case to branch on, and `add_jacobian`/`add_affine` compute the
//      generic add, the doubling and the identity outcomes and choose
//      between them with masked selects, at the cost of one extra
//      doubling per addition.
//   3. Inversion — constant-time. `fp_inv` and `fn_inv` are
//      square-and-multiply over the public exponents p-2 and n-2, so
//      the schedule is public, and each multiply is fixed-cost per (1)
//      (`fn_inv` multiplies in the Montgomery form, `mont_mul`). `fn_inv` is applied to
//      the ECDSA nonce `k`.
//
// Three scalar-multiplication shapes, all constant-time in the scalar:
//
//   - `scalar_mul_ct` (one-shot `k·P`, used by ECDH): fixed-window
//     w=4 with a branchless table lookup, four doublings and one
//     addition per window regardless of the nibble. Same shape as
//     BoringSSL / ring / OpenSSL.
//   - `scalar_mul_base` (`k·G`, used by key generation and ECDSA): a
//     four-tooth comb over the 16-entry `G_COMB` table, one doubling
//     and one mixed addition per column, 64 columns, branchless lookup.
//   - `ScalarMulState` (resumable, used when the kernel needs to yield
//     mid-multiplication): the comb columns for `k·G`, and for `k·P` the
//     same fixed-window walk as `scalar_mul_ct`, its table built one
//     entry at a time. The `step()` API spends `bits_per_step` scalar
//     bits of budget at a time so a concurrent handshake doesn't have
//     to wait for the whole scalar multiplication to finish; how the
//     work is divided across ticks is a scheduling choice and does not
//     depend on the scalar. Its priced units (`step_unit`) take the
//     doubling an addition selects when both operands are the same point
//     from `G_COMB_DOUBLE` for the comb, and as a unit of its own for the
//     window walk.
//
// Named exceptions, none of them in the arithmetic stack:
//
//   - `rfc6979_nonce` retries when a candidate falls outside [1, n-1],
//     so its duration reveals how many candidates were rejected. That
//     is the RFC 6979 construction itself, and the retry probability is
//     about 2^-32 per attempt.
//   - `decode_private_scalar` and `decode_public_point` branch on
//     whether an input is admissible. That decision is reported to the
//     caller regardless.
//   - The low-s normalisation in `ecdsa_sign` branches on `s`, which is
//     half of the signature it is about to publish.
//   - ECDSA *verification* is deliberately variable-time; it handles
//     only public inputs (peer public key, message, signature), and
//     `EcdsaVerifyJob` walks `u1·G + u2·Q` jointly with direct table
//     indexing and no addition for a zero nibble.
//
// Not claimed: that the emitted machine code is constant-time. These
// are source-level properties — no `black_box`-style barriers are
// placed against an optimiser reintroducing a branch, and nothing in
// the tree measures cycle counts.
//
// `ed25519.rs` in this directory is the other constant-time signature
// primitive, and carries X25519 for key agreement: complete unified
// formulas, branchless field arithmetic, branchless table lookup, no
// identity special cases.
//
// ECDSA signing uses RFC 6979 deterministic nonces and normalises
// signatures to low-s form. Intermediate secrets are zeroised via
// volatile writes before returning from each primitive.
//
// Every curve constant is a plain scalar (`FP_*`, the `load_*` values,
// the base-point comb `G_COMB` and its doublings `G_COMB_DOUBLE`), which
// position-independent code reads relative to the PC.

pub use crate::crypto::zeroize::zeroize;

/// Load P-256 prime.
#[inline(never)]
pub fn load_p() -> U256 {
    [
        0xFFFFFFFF_FFFFFFFF,
        0x00000000_FFFFFFFF,
        0x00000000_00000000,
        0xFFFFFFFF_00000001,
    ]
}

/// Load P-256 order n.
#[inline(never)]
pub fn load_n() -> U256 {
    [
        0xF3B9CAC2_FC632551,
        0xBCE6FAAD_A7179E84,
        0xFFFFFFFF_FFFFFFFF,
        0xFFFFFFFF_00000000,
    ]
}

/// Load N/2 for low-s normalisation.
#[inline(never)]
pub fn load_n_half() -> U256 {
    [
        0x79DCE561_7E3192A8,
        0xDE737556_D38BCF42,
        0xFFFFFFFF_FFFFFFFF,
        0x7FFFFFFF_80000000,
    ]
}

// ============================================================================
// 256-bit unsigned integer arithmetic
// ============================================================================

pub type U256 = [u64; 4];

pub const ZERO: U256 = [0, 0, 0, 0];
pub const ONE: U256 = [1, 0, 0, 0];

// The point layer holds field elements in the Montgomery form, `x·R mod p`
// with `R = 2^256` (`fp_mul`). These are the constants it needs there, and
// the two that convert in and out of it.
/// `R mod p`: one, in the Montgomery form.
pub const FP_ONE_MONT: U256 = [
    0x0000000000000001,
    0xffffffff00000000,
    0xffffffffffffffff,
    0x00000000fffffffe,
];
/// `R² mod p`: `fp_to_mont` multiplies by it.
pub const FP_R2: U256 = [
    0x0000000000000003,
    0xfffffffbffffffff,
    0xfffffffffffffffe,
    0x00000004fffffffd,
];
/// The prime p.
pub const FP_P: U256 = [
    0xffffffffffffffff,
    0x00000000ffffffff,
    0x0000000000000000,
    0xffffffff00000001,
];
/// The curve constant b, in the Montgomery form.
pub const FP_B_MONT: U256 = [
    0xd89cdf6229c4bddf,
    0xacf005cd78843090,
    0xe5a220abf7212ed6,
    0xdc30061d04874834,
];

/// a + b, returns (result, carry)
#[inline]
pub fn u256_add(a: &U256, b: &U256) -> (U256, u64) {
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
pub fn u256_sub(a: &U256, b: &U256) -> (U256, u64) {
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

/// Compare: returns 1 if a >= b, 0 otherwise. Branchless — the borrow
/// chain runs over all four limbs regardless of where the values
/// differ, and the result is arithmetic, not a branch. Callers that
/// then branch on the returned value reintroduce the dependency.
pub fn u256_gte(a: &U256, b: &U256) -> u64 {
    // Compute a - b with borrow tracking across all 4 limbs.
    // If no borrow out, a >= b.
    let mut borrow: u64 = 0;
    let mut i = 0;
    while i < 4 {
        let (diff, b1) = a[i].overflowing_sub(b[i]);
        let (_, b2) = diff.overflowing_sub(borrow);
        borrow = (b1 as u64) | (b2 as u64);
        i += 1;
    }
    // borrow is 1 if a < b, 0 if a >= b
    1 - borrow
}

pub fn u256_is_zero(a: &U256) -> bool {
    a[0] | a[1] | a[2] | a[3] == 0
}

pub fn u256_is_one(a: &U256) -> bool {
    a[0] == 1 && a[1] | a[2] | a[3] == 0
}

/// `a >> 1`, with `top` shifted into bit 255.
pub fn u256_shr1(a: &U256, top: u64) -> U256 {
    [
        (a[0] >> 1) | (a[1] << 63),
        (a[1] >> 1) | (a[2] << 63),
        (a[2] >> 1) | (a[3] << 63),
        (a[3] >> 1) | (top << 63),
    ]
}

/// `a^-1 mod m` by the binary extended Euclidean algorithm, for odd `m`
/// and `a` in `[1, m)` coprime to it; 0 for `a == 0`.
///
/// VARIABLE TIME in `a`: the trip counts follow its bits. It exists for
/// the values a verifier is handed — a signature's `s`, the projective
/// coordinates of public points — where there is nothing to hide, and it
/// is about a hundredth of the Fermat chain on a core without a wide
/// multiplier. It must never see a private scalar or a coordinate derived
/// from one: those go through `fp_inv` / `fn_inv`, whose schedule is fixed.
pub fn u256_inv_vartime(a: &U256, m: &U256) -> U256 {
    if u256_is_zero(a) {
        return ZERO;
    }
    let mut u = *a;
    let mut v = *m;
    let mut x1 = ONE;
    let mut x2 = ZERO;
    // x / 2 mod m: halve, adding m first when x is odd.
    let half = |x: &U256| -> U256 {
        if x[0] & 1 == 0 {
            u256_shr1(x, 0)
        } else {
            let (sum, carry) = u256_add(x, m);
            u256_shr1(&sum, carry)
        }
    };
    // x - y mod m.
    let sub_mod = |x: &U256, y: &U256| -> U256 {
        let (d, borrow) = u256_sub(x, y);
        if borrow != 0 {
            u256_add(&d, m).0
        } else {
            d
        }
    };
    while !u256_is_one(&u) && !u256_is_one(&v) {
        while u[0] & 1 == 0 {
            u = u256_shr1(&u, 0);
            x1 = half(&x1);
        }
        while v[0] & 1 == 0 {
            v = u256_shr1(&v, 0);
            x2 = half(&x2);
        }
        if u256_gte(&u, &v) != 0 {
            u = u256_sub(&u, &v).0;
            x1 = sub_mod(&x1, &x2);
        } else {
            v = u256_sub(&v, &u).0;
            x2 = sub_mod(&x2, &x1);
        }
    }
    if u256_is_one(&u) {
        x1
    } else {
        x2
    }
}

// ============================================================================
// Modular arithmetic mod p (P-256 prime).
//
// Every routine in this section is constant-time in its operands.
// `fp_add` and `fp_sub` compute both the corrected and the
// uncorrected value and choose between them with `ct_select_u256` on a
// mask built from the carry or borrow; `fp_mul` is a Montgomery
// multiplication whose final reduction is one masked subtraction rather
// than a loop until the value is in range. Trip counts and memory addresses here are independent of
// the operands, which are secret on every ECDH agreement and ECDSA
// signature.
// ============================================================================

/// Modular addition: (a + b) mod p. The correction is always computed
/// and selected under a mask.
pub fn fp_add(a: &U256, b: &U256) -> U256 {
    let p = FP_P;
    let (sum, carry) = u256_add(a, b);
    let (corrected, _) = u256_sub(&sum, &p);
    // Subtract p when the 256-bit sum overflowed or is already >= p.
    // Both `carry` and `u256_gte` are 0/1 and neither is branched on.
    let need = carry | u256_gte(&sum, &p);
    ct_select_u256(&sum, &corrected, need.wrapping_neg())
}

/// Modular subtraction: (a - b) mod p. The correction is always
/// computed and selected under a mask.
pub fn fp_sub(a: &U256, b: &U256) -> U256 {
    let p = FP_P;
    let (diff, borrow) = u256_sub(a, b);
    let (corrected, _) = u256_add(&diff, &p);
    ct_select_u256(&diff, &corrected, borrow.wrapping_neg())
}

/// 256×256 → 512 bit multiplication
pub fn u256_mul_wide(a: &U256, b: &U256) -> [u64; 8] {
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

// On 32-bit ARM each u128 product is a run of 32-bit multiplies; inlined
// into every point operation the field multiply makes a ladder bit's code
// (a double and an add) outgrow the RP2350's 16 KB XIP cache, and every step
// then refetches it from flash. Called, the multiply is one copy the cache
// keeps. `mont_mul` still inlines into it, so the constant prime folds.

/// Montgomery product mod p: `a·b·R⁻¹ mod p`. With both operands held as
/// `x·R mod p` this is their product, in the same form. P-256's prime is
/// `-1 mod 2^64`, so the reduction factor is 1. Constant-time per
/// `mont_mul`.
#[cfg_attr(target_arch = "arm", inline(never))]
#[cfg_attr(not(target_arch = "arm"), inline(always))]
pub fn fp_mul(a: &U256, b: &U256) -> U256 {
    mont_mul(a, b, &FP_P, 1)
}

/// Montgomery square mod p.
#[cfg_attr(target_arch = "arm", inline(never))]
#[cfg_attr(not(target_arch = "arm"), inline(always))]
pub fn fp_sqr(a: &U256) -> U256 {
    mont_mul(a, a, &FP_P, 1)
}

/// Into the Montgomery form: `a·R mod p`, for `a < p`.
pub fn fp_to_mont(a: &U256) -> U256 {
    fp_mul(a, &FP_R2)
}

/// Out of the Montgomery form: `a·R⁻¹ mod p`.
pub fn fp_from_mont(a: &U256) -> U256 {
    fp_mul(a, &ONE)
}

/// Modular inversion using Fermat's little theorem: a^(p-2) mod p, in the
/// Montgomery form (the result is `a⁻¹·R` for an input `a·R`).
///
/// The exponent is the public constant p-2, so the square-and-multiply
/// schedule is fixed and reveals nothing, and each multiply is fixed-cost.
pub fn fp_inv(a: &U256) -> U256 {
    let mut result = FP_ONE_MONT;
    let mut base = *a;

    // Simple right-to-left binary method on p-2
    let p_minus_2: U256 = [
        0xFFFFFFFF_FFFFFFFD,
        0x00000000_FFFFFFFF,
        0x00000000_00000000,
        0xFFFFFFFF_00000001,
    ];

    let mut i = 0;
    while i < 4 {
        let mut j = 0;
        while j < 64 {
            if (p_minus_2[i] >> j) & 1 == 1 {
                result = fp_mul(&result, &base);
            }
            base = fp_sqr(&base);
            j += 1;
        }
        i += 1;
    }
    result
}

/// `fp_inv` for a public coordinate; see `u256_inv_vartime`. Leaves and
/// re-enters the Montgomery form around the binary inverse.
pub fn fp_inv_vartime(a: &U256) -> U256 {
    fp_to_mont(&u256_inv_vartime(&fp_from_mont(a), &FP_P))
}

// ============================================================================
// Modular arithmetic mod n (curve order).
//
// Constant-time in its operands, on the same terms as the mod-p
// section: masked corrections instead of conditional ones, and a
// fixed-trip-count fold in `fn_reduce_wide`. This layer carries the
// ECDSA nonce and the private scalar, so that property is load-bearing
// rather than hygiene.
// ============================================================================

/// Reduce mod n, for `a < 2n`. Since `n > 2^255`, any 256-bit input
/// satisfies that, so one masked conditional subtraction is exact.
pub fn mod_n_reduce(a: &U256) -> U256 {
    let n = load_n();
    let (r, borrow) = u256_sub(a, &n);
    ct_select_u256(&r, a, borrow.wrapping_neg())
}

pub fn fn_add(a: &U256, b: &U256) -> U256 {
    let n = load_n();
    let (sum, carry) = u256_add(a, b);
    let (corrected, _) = u256_sub(&sum, &n);
    let need = carry | u256_gte(&sum, &n);
    ct_select_u256(&sum, &corrected, need.wrapping_neg())
}

pub fn fn_mul(a: &U256, b: &U256) -> U256 {
    let t = u256_mul_wide(a, b);
    // Use general Barrett reduction for mod n
    // For simplicity, use repeated subtraction from wide result
    fn_reduce_wide(&t)
}

/// Reduce a 512-bit value mod n.
///
/// Constant-time: the fold runs a fixed 16 passes whatever the value.
/// A pass whose high half is already zero multiplies by zero and adds
/// the low half back unchanged, so running the full count is
/// idempotent once the value has converged — the cost is fixed rather
/// than data-dependent. `fn_mul` and `fn_inv` both reduce here and
/// `fn_inv` is applied to the ECDSA nonce `k`, so a value-dependent
/// trip count would have made the signing path's duration a function
/// of the nonce, which is the input to hidden-number-problem key
/// recovery.
pub fn fn_reduce_wide(t: &[u64; 8]) -> U256 {
    // Reduce 512-bit value t mod n using iterative: t_hi * R + t_lo
    // R = 2^256 - n (small, ~128 bits)
    let r_mod: U256 = [
        0x0C46353D_039CDAAF,
        0x43190552_58E8617B,
        0x00000000_00000000,
        0x00000000_FFFFFFFF,
    ];

    let mut acc = [0u64; 8];
    // SAFETY: pointer arithmetic over fixed-size P-256 field elements
    // (32 bytes / 8 u32 limbs); offsets bounded by loop invariant.
    unsafe {
        core::ptr::copy_nonoverlapping(t.as_ptr(), acc.as_mut_ptr(), 8);
    }

    // Each iteration: acc = acc_lo + acc_hi * R.
    //
    // R = 2^256 - n is just under 2^224, so one pass takes a value of
    // bit length B to about B - 31. Sixteen passes therefore carry any
    // 512-bit input down below 2^256 with margin, and passes beyond
    // convergence are no-ops (acc_hi = 0 ⇒ the product is 0 and acc_lo
    // is copied back). The loop is unconditional so the trip count
    // does not depend on the value.
    let mut iters = 0;
    while iters < 16 {
        let lo: U256 = [acc[0], acc[1], acc[2], acc[3]];
        let hi: U256 = [acc[4], acc[5], acc[6], acc[7]];
        let prod = u256_mul_wide(&hi, &r_mod);

        let mut carry = 0u128;
        let mut i = 0;
        while i < 4 {
            let s = prod[i] as u128 + lo[i] as u128 + carry;
            acc[i] = s as u64;
            carry = s >> 64;
            i += 1;
        }
        while i < 8 {
            let s = prod[i] as u128 + carry;
            acc[i] = s as u64;
            carry = s >> 64;
            i += 1;
        }
        iters += 1;
    }

    mod_n_reduce(&[acc[0], acc[1], acc[2], acc[3]])
}

/// Montgomery product `a·b·2^-256 mod m` (CIOS), for an odd modulus
/// `m`, `a, b < m`, and `m0inv = -m^-1 mod 2^64`.
///
/// Constant-time: fixed trip counts, and the final reduction from
/// `[0, 2m)` is a masked subtraction. Inlined so that a constant modulus
/// (`fp_mul`'s P-256 prime) folds into the reduction.
#[inline(always)]
pub fn mont_mul(a: &U256, b: &U256, m: &U256, m0inv: u64) -> U256 {
    let mut t = [0u64; 6];
    let mut i = 0;
    while i < 4 {
        // t += a[i]·b
        let mut c = 0u64;
        let mut j = 0;
        while j < 4 {
            let s = (t[j] as u128) + (a[i] as u128) * (b[j] as u128) + (c as u128);
            t[j] = s as u64;
            c = (s >> 64) as u64;
            j += 1;
        }
        let s = (t[4] as u128) + (c as u128);
        t[4] = s as u64;
        t[5] = (s >> 64) as u64;
        // t = (t + q·m) / 2^64, with q chosen so the low limb cancels.
        let q = t[0].wrapping_mul(m0inv);
        let s = (t[0] as u128) + (q as u128) * (m[0] as u128);
        let mut c = (s >> 64) as u64;
        let mut j = 1;
        while j < 4 {
            let s = (t[j] as u128) + (q as u128) * (m[j] as u128) + (c as u128);
            t[j - 1] = s as u64;
            c = (s >> 64) as u64;
            j += 1;
        }
        let s = (t[4] as u128) + (c as u128);
        t[3] = s as u64;
        t[4] = t[5] + ((s >> 64) as u64);
        i += 1;
    }
    let r: U256 = [t[0], t[1], t[2], t[3]];
    let (d, borrow) = u256_sub(&r, m);
    // r < m exactly when the subtraction borrowed and nothing sits above 2^256.
    let keep = borrow & !((t[4] | t[4].wrapping_neg()) >> 63) & 1;
    ct_select_u256(&d, &r, keep.wrapping_neg())
}

/// `-n⁻¹ mod 2⁶⁴`, the Montgomery constant of arithmetic mod n.
const N0INV: u64 = 0xCCD1C8AA_EE00BC4F;

/// Modular inverse mod n using Fermat's little theorem, `a^(n-2)`, in one
/// call: [`ScalarInverseState`] run to completion.
pub fn fn_inv(a: &U256) -> U256 {
    let mut st = ScalarInverseState::new(a);
    st.step(0);
    let inv = st.result();
    st.zeroise();
    inv
}

/// `a⁻¹ mod n` by Fermat's little theorem, `a^(n-2)`, a bounded number of
/// exponent bits per [`step`](Self::step), so an inversion can be spread
/// across calls.
///
/// The exponent n-2 is public, so the schedule is fixed, and each bit is
/// a fixed-cost Montgomery multiplication or two. The value enters the
/// Montgomery form through one `fn_reduce_wide` (`a·R mod n`) and leaves
/// through a multiplication by one.
pub struct ScalarInverseState {
    result: U256,
    base: U256,
    /// Next exponent bit, 0 up to [`INV_DONE`].
    bit: u16,
}

impl ScalarInverseState {
    /// No inversion: complete, with nothing in it.
    pub const fn empty() -> Self {
        Self {
            result: ZERO,
            base: ZERO,
            bit: INV_DONE,
        }
    }

    /// Start inverting `a`.
    pub fn new(a: &U256) -> Self {
        let n = load_n();
        // R mod n = 2^256 - n, which is also 1 in the Montgomery form.
        let (r_mod_n, _) = u256_sub(&ZERO, &n);
        Self {
            result: r_mod_n,
            base: fn_reduce_wide(&u256_mul_wide(a, &r_mod_n)),
            bit: 0,
        }
    }

    pub fn complete(&self) -> bool {
        self.bit >= INV_DONE
    }

    /// Fold up to `bits` more exponent bits (0: every one left). True once
    /// the inversion is complete.
    pub fn step(&mut self, bits: u16) -> bool {
        let n = load_n();
        let n_minus_2: U256 = [n[0] - 2, n[1], n[2], n[3]];
        let mut left = if bits == 0 { INV_DONE } else { bits };
        while left > 0 && self.bit < INV_DONE {
            let j = self.bit as usize;
            if (n_minus_2[j >> 6] >> (j & 63)) & 1 == 1 {
                self.result = mont_mul(&self.result, &self.base, &n, N0INV);
            }
            self.base = mont_mul(&self.base, &self.base, &n, N0INV);
            self.bit += 1;
            left -= 1;
        }
        if self.complete() {
            zeroize_u256(&mut self.base);
        }
        self.complete()
    }

    /// The inverse, once [`complete`](Self::complete).
    pub fn result(&self) -> U256 {
        mont_mul(&self.result, &ONE, &load_n(), N0INV)
    }

    /// Wipe the value and the inverse.
    pub fn zeroise(&mut self) {
        zeroize_u256(&mut self.result);
        zeroize_u256(&mut self.base);
        self.bit = INV_DONE;
    }
}

/// `fn_inv` for a signature's `s`; see `u256_inv_vartime`.
pub fn fn_inv_vartime(a: &U256) -> U256 {
    u256_inv_vartime(a, &load_n())
}

// ============================================================================
// Branchless helpers. Each of these is individually free of
// data-dependent branches and data-dependent memory addressing. They
// do not make their callers constant-time; the surrounding field,
// point and scalar-multiplication layers are not.
// ============================================================================

/// Zeroise a U256 via volatile writes.
#[inline(never)]
pub fn zeroize_u256(v: &mut U256) {
    let mut i = 0;
    while i < 4 {
        // SAFETY: pointer arithmetic over fixed-size P-256 field elements
        // (32 bytes / 8 u32 limbs); offsets bounded by loop invariant.
        unsafe {
            core::ptr::write_volatile(v.as_mut_ptr().add(i), 0);
        }
        i += 1;
    }
}

// ============================================================================
// Point operations (Jacobian coordinates: X, Y, Z where x = X/Z^2, y = Y/Z^3)
// ============================================================================

#[derive(Clone, Copy)]
pub struct JacobianPoint {
    pub x: U256,
    pub y: U256,
    pub z: U256,
}

impl JacobianPoint {
    pub const fn identity() -> Self {
        Self {
            x: ZERO,
            y: ONE,
            z: ZERO,
        }
    }

    pub fn is_identity(&self) -> bool {
        u256_is_zero(&self.z)
    }

    /// The point `(x, y)` given in ordinary form (a decoded coordinate
    /// pair), lifted into the Montgomery form with `Z = 1`.
    pub fn from_affine(x: &U256, y: &U256) -> Self {
        Self::from_affine_mont(&fp_to_mont(x), &fp_to_mont(y))
    }

    /// The point `(x, y)` given already in the Montgomery form.
    pub fn from_affine_mont(x: &U256, y: &U256) -> Self {
        Self {
            x: *x,
            y: *y,
            z: FP_ONE_MONT,
        }
    }

    pub fn to_affine(&self) -> (U256, U256) {
        if self.is_identity() {
            return (ZERO, ZERO);
        }
        self.to_affine_with(&fp_inv(&self.z))
    }

    /// Affine coordinates of a PUBLIC point; see `u256_inv_vartime`.
    pub fn to_affine_vartime(&self) -> (U256, U256) {
        if self.is_identity() {
            return (ZERO, ZERO);
        }
        self.to_affine_with(&fp_inv_vartime(&self.z))
    }

    /// Affine coordinates, in ordinary form, given `z^-1` in the
    /// Montgomery form, however it was computed.
    pub fn to_affine_with(&self, z_inv: &U256) -> (U256, U256) {
        let z_inv = *z_inv;
        let z_inv2 = fp_sqr(&z_inv);
        let z_inv3 = fp_mul(&z_inv2, &z_inv);
        let x = fp_mul(&self.x, &z_inv2);
        let y = fp_mul(&self.y, &z_inv3);
        (fp_from_mont(&x), fp_from_mont(&y))
    }

    /// Point doubling in Jacobian coordinates.
    ///
    /// No explicit `is_identity` short-circuit: the dbl-2001-b
    /// formulas naturally produce `z3 = 2yz = 0` when the input is
    /// identity (`z = 0`), so the output is semantically identity
    /// regardless of what x3/y3 carry. This routine therefore has no
    /// data-dependent branch of its own. It is still not
    /// constant-time: every `fp_*` call it makes is value-dependent —
    /// see the timing-exposure note at the top of this file.
    pub fn double(&self) -> Self {
        // Using "dbl-2001-b" formulas (faster for a = -3)
        let s = fp_mul(&self.y, &self.y);
        let mut m = fp_mul(&self.x, &self.x);
        m = fp_add(&fp_add(&m, &m), &m); // 3 * x^2
                                         // For P-256, a = -3, so add a*z^4
        let z2 = fp_sqr(&self.z);
        let z4 = fp_sqr(&z2);
        // -3 * z^4 = p - 3*z^4
        let three_z4 = fp_add(&fp_add(&z4, &z4), &z4);
        m = fp_sub(&m, &three_z4);

        let xy2 = fp_mul(&self.x, &s);
        let t = fp_add(&xy2, &xy2); // 2 * x * y^2
        let t2 = fp_add(&t, &t); // 4 * x * y^2

        let x3 = fp_sub(&fp_sqr(&m), &fp_add(&t2, &t2)); // m^2 - 8*x*y^2

        let y2_4 = fp_add(&s, &s); // 2*y^2
        let y4_8 = fp_sqr(&y2_4); // 4*y^4
        let y4_8_2 = fp_add(&y4_8, &y4_8); // 8*y^4

        let y3 = fp_sub(&fp_mul(&m, &fp_sub(&t2, &x3)), &y4_8_2);

        let z3 = fp_mul(&fp_add(&self.y, &self.y), &self.z);

        JacobianPoint {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Point addition (mixed: Q is affine with Z=1, in Montgomery
    /// form).
    ///
    /// Exception-free by evaluation rather than by formula: the generic
    /// add and the doubling are both computed unconditionally, and the
    /// four outcomes — P is identity, `h == 0 && r == 0` (doubling),
    /// `h == 0 && r != 0` (inverse points, result is identity), and the
    /// generic case — are chosen between with masked selects. No input
    /// value selects a control-flow edge or a load address, so the
    /// duration of the call does not reveal which case the inputs fell
    /// into.
    ///
    /// The cost of that is one extra doubling per addition. In
    /// `scalar_mul_ct` an addition is one of five point operations per
    /// window, so the overhead is bounded by about a fifth.
    pub fn add_affine(&self, qx: &U256, qy: &U256) -> Self {
        self.add_affine_with(qx, qy, &self.double())
    }

    /// [`add_affine`](Self::add_affine) given `dbl`, this point's doubling
    /// (`self.double()`, computed by the caller), which the case `P == Q`
    /// selects: a paced walk runs the doubling and the rest as two units.
    pub fn add_affine_with(&self, qx: &U256, qy: &U256, dbl: &JacobianPoint) -> Self {
        let z1z1 = fp_sqr(&self.z);
        let u2 = fp_mul(qx, &z1z1);
        let s2 = fp_mul(qy, &fp_mul(&self.z, &z1z1));

        let h = fp_sub(&u2, &self.x);
        let r = fp_sub(&s2, &self.y);

        let hh = fp_sqr(&h);
        let hhh = fp_mul(&h, &hh);
        let v = fp_mul(&self.x, &hh);

        let x3 = fp_sub(&fp_sub(&fp_sqr(&r), &hhh), &fp_add(&v, &v));
        let y3 = fp_sub(&fp_mul(&r, &fp_sub(&v, &x3)), &fp_mul(&self.y, &hhh));
        let z3 = fp_mul(&self.z, &h);
        let generic = JacobianPoint {
            x: x3,
            y: y3,
            z: z3,
        };

        let h_zero = ct_is_zero_u256(&h);
        let r_zero = ct_is_zero_u256(&r);
        let self_id = ct_is_zero_u256(&self.z);

        // h == 0, r != 0 → P and Q are inverses → identity.
        let out = ct_select_point(&generic, &JacobianPoint::identity(), h_zero);
        // h == 0, r == 0 → P == Q → doubling.
        let out = ct_select_point(&out, dbl, h_zero & r_zero);
        // P is the identity → the result is Q, whatever the above said.
        ct_select_point(&out, &JacobianPoint::from_affine_mont(qx, qy), self_id)
    }

    /// Full Jacobian-Jacobian point addition (both points in Jacobian
    /// coords). The accumulator in `scalar_mul_ct` adds the (Jacobian)
    /// table-lookup output each window, so we need a Jacobian-Jacobian
    /// add — `add_affine` only handles the case where the right-hand
    /// side is in affine form.
    ///
    /// Exception-free on the same terms as `add_affine`, with a second
    /// identity test on the right-hand operand. That operand matters:
    /// in `scalar_mul_ct` it is the table entry selected by a secret
    /// scalar nibble and `table[0]` is the identity, so a short-circuit
    /// on it would make the position of every zero nibble of the scalar
    /// visible in the timing profile. All five outcomes are computed
    /// and selected under masks.
    pub fn add_jacobian(&self, other: &JacobianPoint) -> Self {
        self.add_jacobian_with(other, &self.double())
    }

    /// [`add_jacobian`](Self::add_jacobian) given `dbl`, this point's
    /// doubling (`self.double()`, computed by the caller), which the case
    /// `P == Q` selects: a paced walk runs the doubling and the rest as two
    /// units.
    pub fn add_jacobian_with(&self, other: &JacobianPoint, dbl: &JacobianPoint) -> Self {
        let z1z1 = fp_sqr(&self.z);
        let z2z2 = fp_sqr(&other.z);
        let u1 = fp_mul(&self.x, &z2z2);
        let u2 = fp_mul(&other.x, &z1z1);
        let s1 = fp_mul(&self.y, &fp_mul(&other.z, &z2z2));
        let s2 = fp_mul(&other.y, &fp_mul(&self.z, &z1z1));

        let h = fp_sub(&u2, &u1);
        let r = fp_sub(&s2, &s1);

        let hh = fp_sqr(&h);
        let hhh = fp_mul(&h, &hh);
        let v = fp_mul(&u1, &hh);

        let x3 = fp_sub(&fp_sub(&fp_sqr(&r), &hhh), &fp_add(&v, &v));
        let y3 = fp_sub(&fp_mul(&r, &fp_sub(&v, &x3)), &fp_mul(&s1, &hhh));
        let z3 = fp_mul(&fp_mul(&self.z, &other.z), &h);
        let generic = JacobianPoint {
            x: x3,
            y: y3,
            z: z3,
        };

        let h_zero = ct_is_zero_u256(&h);
        let r_zero = ct_is_zero_u256(&r);
        let self_id = ct_is_zero_u256(&self.z);
        let other_id = ct_is_zero_u256(&other.z);

        // h == 0, r != 0 → inverse points → identity.
        let out = ct_select_point(&generic, &JacobianPoint::identity(), h_zero);
        // h == 0, r == 0 → the same point → doubling.
        let out = ct_select_point(&out, dbl, h_zero & r_zero);
        // Either operand being the identity overrides all of the above.
        // `other_id` is applied last so that identity + identity
        // yields the identity rather than a copy of `other`'s
        // coordinates.
        let out = ct_select_point(&out, other, self_id);
        ct_select_point(&out, self, other_id)
    }
}

/// Constant-time u64 equality: returns `0xFFFF_FFFF_FFFF_FFFF` if
/// `a == b`, else 0. No data-dependent branch.
#[inline(always)]
pub fn ct_eq_u64(a: u64, b: u64) -> u64 {
    // (a ^ b) == 0  iff  a == b. Reduce the XOR fold into a single
    // bit via "OR all bytes, fold, fold, fold" with arithmetic.
    let x = a ^ b;
    // OR the bytes into the LSB; the trick `(x | -x) >> 63` is 1
    // if x != 0, 0 if x == 0. Invert + sign-extend.
    let bit = !((x | x.wrapping_neg()) >> 63) & 1;
    bit.wrapping_neg()
}

/// Constant-time select on a U256: returns `b` if mask is all-ones,
/// `a` if mask is all-zeros. Mask comes from `ct_eq_u64`.
#[inline(always)]
pub fn ct_select_u256(a: &U256, b: &U256, mask: u64) -> U256 {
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
pub fn ct_is_zero_u256(a: &U256) -> u64 {
    ct_eq_u64(a[0] | a[1] | a[2] | a[3], 0)
}

/// Constant-time select on a whole Jacobian point.
#[inline(always)]
pub fn ct_select_point(a: &JacobianPoint, b: &JacobianPoint, mask: u64) -> JacobianPoint {
    JacobianPoint {
        x: ct_select_u256(&a.x, &b.x, mask),
        y: ct_select_u256(&a.y, &b.y, mask),
        z: ct_select_u256(&a.z, &b.z, mask),
    }
}

/// Constant-time table lookup: returns `table[idx]` without
/// branching on `idx`. Scans every entry of the table, selecting
/// the matching one via arithmetic mask. Cost: O(table_len) field
/// ops, but each op is data-independent. This is the standard
/// defence against cache-timing leaks in windowed scalar mult
/// (BoringSSL, ring, OpenSSL all do this).
pub fn ct_lookup_table_16(table: &[JacobianPoint; 16], idx: usize) -> JacobianPoint {
    let mut out_x = ZERO;
    let mut out_y = ZERO;
    let mut out_z = ZERO;
    let mut i = 0u64;
    while i < 16 {
        let mask = ct_eq_u64(i, idx as u64);
        let entry = &table[i as usize];
        out_x = ct_select_u256(&out_x, &entry.x, mask);
        out_y = ct_select_u256(&out_y, &entry.y, mask);
        out_z = ct_select_u256(&out_z, &entry.z, mask);
        i += 1;
    }
    JacobianPoint {
        x: out_x,
        y: out_y,
        z: out_z,
    }
}

/// Scalar multiplication via fixed-window w=4 with constant-time
/// table lookup. Same shape as BoringSSL / ring / OpenSSL's
/// `p256_scalar_mul`. Chosen over a per-bit Montgomery ladder for the
/// one-shot path:
///
/// - Montgomery ladder: 256 doublings + 256 conditional swaps +
///   256 additions ≈ 768 field ops on the critical path.
/// - Fixed-window w=4: 16-entry precompute (16 doublings + 14
///   additions, amortised once) + 64 windows × (4 doublings + 1
///   add) ≈ 256 doublings + 64 additions on the critical path.
///
/// Net: about 25-40 % fewer additions on the inner loop.
///
/// # Timing
///
/// Constant-time in the scalar, at every layer beneath this function:
///
///   - [`ct_lookup_table_16`] scans all 16 entries and selects
///     arithmetically, so the secret nibble never becomes a load
///     address;
///   - the per-window schedule is fixed at four doublings and one
///     addition, and [`JacobianPoint::double`] and
///     [`JacobianPoint::add_jacobian`] have no exceptional-case
///     branches, so a zero nibble — including every leading-zero
///     nibble, where `acc` is still the identity — costs exactly what
///     a non-zero one costs;
///   - the `fp_*` and `fn_*` layers have fixed trip counts with masked
///     corrections.
///
/// That property is load-bearing rather than hygiene: for ECDSA the
/// multiplied scalar is the per-signature nonce `k`, partial knowledge
/// of which across a set of signatures is the input to
/// hidden-number-problem lattice recovery of the long-term key, and
/// for ECDH it is the private key itself, measured again on every
/// handshake.
///
/// What is still not covered: the compiler and the microarchitecture.
/// This docstring states what the source does, not what a given
/// optimiser emits, and nothing in the tree measures cycle counts.
pub fn scalar_mul_ct(k: &U256, px: &U256, py: &U256) -> JacobianPoint {
    // ── Precompute table[i] = i · P  for i ∈ 0..16 ─────────
    //
    // table[0] = identity (used when the window value is 0).
    // table[1] = P (the input affine point lifted to Jacobian).
    // table[2k]   = double(table[k])
    // table[2k+1] = table[2k] + P
    let p_jac = JacobianPoint::from_affine(px, py);
    let id = JacobianPoint::identity();
    let p_clone = JacobianPoint {
        x: p_jac.x,
        y: p_jac.y,
        z: p_jac.z,
    };
    let mut table: [JacobianPoint; 16] = [
        id,
        p_clone,
        JacobianPoint::identity(),
        JacobianPoint::identity(),
        JacobianPoint::identity(),
        JacobianPoint::identity(),
        JacobianPoint::identity(),
        JacobianPoint::identity(),
        JacobianPoint::identity(),
        JacobianPoint::identity(),
        JacobianPoint::identity(),
        JacobianPoint::identity(),
        JacobianPoint::identity(),
        JacobianPoint::identity(),
        JacobianPoint::identity(),
        JacobianPoint::identity(),
    ];
    let mut i = 2;
    while i < 16 {
        if i & 1 == 0 {
            table[i] = table[i / 2].double();
        } else {
            table[i] = table[i - 1].add_jacobian(&p_jac);
        }
        i += 1;
    }

    // ── Walk the scalar in 4-bit windows, MSB → LSB ────────
    let mut acc = JacobianPoint::identity();
    let mut window_idx: i32 = 63; // 64 nibbles of 4 bits each
    while window_idx >= 0 {
        // Quadruple the accumulator (4 doublings = shift-left-4).
        // `double` has no identity short-circuit, so the number of
        // doublings per window is fixed at four regardless of the
        // scalar.
        acc = acc.double().double().double().double();
        // Extract this nibble arithmetically — the nibble value never
        // becomes a branch condition or a load address here.
        let bit_pos = (window_idx as u32) * 4;
        let limb_idx = (bit_pos / 64) as usize;
        let limb_off = bit_pos % 64;
        let w = ((k[limb_idx] >> limb_off) & 0xF) as usize;
        // Constant-time lookup + add.
        let pt = ct_lookup_table_16(&table, w);
        acc = acc.add_jacobian(&pt);
        window_idx -= 1;
    }
    acc
}

/// The four-tooth comb for `k·G`: entry `idx` is the affine point
/// `sum of 2^(64t)·G over the set bits t of idx`, as x limbs then y
/// limbs, little-endian, in the Montgomery form. Entry 0 would be the
/// identity; the comb never adds it.
static G_COMB: [[u64; 8]; 16] = [
    [0, 0, 0, 0, 0, 0, 0, 0],
    [
        0x79e730d418a9143c,
        0x75ba95fc5fedb601,
        0x79fb732b77622510,
        0x18905f76a53755c6,
        0xddf25357ce95560a,
        0x8b4ab8e4ba19e45c,
        0xd2e88688dd21f325,
        0x8571ff1825885d85,
    ],
    [
        0x4f922fc516a0d2bb,
        0x0d5cc16c1a623499,
        0x9241cf3a57c62c8b,
        0x2f5e6961fd1b667f,
        0x5c15c70bf5a01797,
        0x3d20b44d60956192,
        0x04911b37071fdb52,
        0xf648f9168d6f0f7b,
    ],
    [
        0x9e566847e137bbbc,
        0xe434469e8a6a0bec,
        0xb1c4276179d73463,
        0x5abe0285133d0015,
        0x92aa837cc04c7dab,
        0x573d9f4c43260c07,
        0x0c93156278e6cc37,
        0x94bb725b6b6f7383,
    ],
    [
        0x62a8c244bfe20925,
        0x91c19ac38fdce867,
        0x5a96a5d5dd387063,
        0x61d587d421d324f6,
        0xe87673a2a37173ea,
        0x2384800853778b65,
        0x10f8441e05bab43e,
        0xfa11fe124621efbe,
    ],
    [
        0x1c891f2b2cb19ffd,
        0x01ba8d5bb1923c23,
        0xb6d03d678ac5ca8e,
        0x586eb04c1f13bedc,
        0x0c35c6e527e8ed09,
        0x1e81a33c1819ede2,
        0x278fd6c056c652fa,
        0x19d5ac0870864f11,
    ],
    [
        0x62577734d2b533d5,
        0x673b8af6a1bdddc0,
        0x577e7c9aa79ec293,
        0xbb6de651c3b266b1,
        0xe7e9303ab65259b3,
        0xd6a0afd3d03a7480,
        0xc5ac83d19b3cfc27,
        0x60b4619a5d18b99b,
    ],
    [
        0xbd6a38e11ae5aa1c,
        0xb8b7652b49e73658,
        0x0b130014ee5f87ed,
        0x9d0f27b2aeebffcd,
        0xca9246317a730a55,
        0x9c955b2fddbbc83a,
        0x07c1dfe0ac019a71,
        0x244a566d356ec48d,
    ],
    [
        0x56f8410ef4f8b16a,
        0x97241afec47b266a,
        0x0a406b8e6d9c87c1,
        0x803f3e02cd42ab1b,
        0x7f0309a804dbec69,
        0xa83b85f73bbad05f,
        0xc6097273ad8e197f,
        0xc097440e5067adc1,
    ],
    [
        0x846a56f2c379ab34,
        0xa8ee068b841df8d1,
        0x20314459176c68ef,
        0xf1af32d5915f1f30,
        0x99c375315d75bd50,
        0x837cffbaf72f67bc,
        0x0613a41848d7723f,
        0x23d0f130e2d41c8b,
    ],
    [
        0xed93e225d5be5a2b,
        0x6fe799835934f3c6,
        0x4314092622626ffc,
        0x50bbb4d97990216a,
        0x378191c6e57ec63e,
        0x65422c40181dcdb2,
        0x41a8099b0236e0f6,
        0x2b10011801fe49c3,
    ],
    [
        0xfc68b5c59b391593,
        0xc385f5a2598270fc,
        0x7144f3aad19adcbb,
        0xdd55899983fbae0c,
        0x93b88b8e74b82ff4,
        0xd2e03c4071e734c9,
        0x9a7a9eaf43c0322a,
        0xe6e4c551149d6041,
    ],
    [
        0x5fe14bfe80ec21fe,
        0xf6ce116ac255be82,
        0x98bc5a072f4a5d67,
        0xfad27148db7e63af,
        0x90c0b6ac29ab05b3,
        0x37a9a83c4e251ae6,
        0x0a7dc875c2aade7d,
        0x77387de39f0e1a84,
    ],
    [
        0x1e9ecc49a56c0dd7,
        0xa5cffcd846086c74,
        0x8f7a1408f505aece,
        0xb37b85c0bef0c47e,
        0x3596b6e4cc0e6a8f,
        0xfd6d4bbf6b388f23,
        0xaba453fac39cef4e,
        0x9c135ac8f9f628d5,
    ],
    [
        0x0a1c729495c8f8be,
        0x2961c4803bf362bf,
        0x9e418403df63d4ac,
        0xc109f9cb91ece900,
        0xc2d095d058945705,
        0xb9083d96ddeb85c0,
        0x84692b8d7a40449b,
        0x9bc3344f2eee1ee1,
    ],
    [
        0x0d5ae35642913074,
        0x55491b2748a542b1,
        0x469ca665b310732a,
        0x29591d525f1a4cc1,
        0xe76f5b6bb84f983f,
        0xbe7eef419f5f84e1,
        0x1200d49680baa189,
        0x6376551f18ef332c,
    ],
];

/// `2·G_COMB[idx]`, laid out as [`G_COMB`]: the doubling a comb column's
/// mixed addition selects when the accumulator equals the entry it adds.
/// Entry 0 is unused.
static G_COMB_DOUBLE: [[u64; 8]; 16] = [
    [
        0x0000000000000000,
        0x0000000000000000,
        0x0000000000000000,
        0x0000000000000000,
        0x0000000000000000,
        0x0000000000000000,
        0x0000000000000000,
        0x0000000000000000,
    ],
    [
        0x850046d410ddd64d,
        0xaa6ae3c1a433827d,
        0x732205038d1490d9,
        0xf6bb32e43dcf3a3b,
        0x2f3648d361bee1a5,
        0x152cd7cbeb236ff8,
        0x19a8fb0e92042dbe,
        0x78c577510a5b8a3b,
    ],
    [
        0x027cc8b8fac61d9a,
        0x7d25e062e3c6fe8a,
        0xe08805bfe5bff503,
        0x13271e6c6ff632f7,
        0x55dca6c0232f76a5,
        0x8957c32d701ef426,
        0xee728bcba10a5178,
        0x5ea60411b62c5173,
    ],
    [
        0x911c5e23b9836770,
        0x86d3230401287a37,
        0xb2b84cc4b6920771,
        0x437731fe4117bf86,
        0x69dd3e61c2e54cc9,
        0x1969a2469e42c352,
        0x12bcbaf2d111fd20,
        0xb6ac8b1a2ec10062,
    ],
    [
        0x23f949feb8a24a20,
        0x17ebfed1f52ca53f,
        0x9b691bbebcfb4853,
        0x5617ff6b6278a05d,
        0x241b34c5e3c99ebd,
        0xfc64242e1784156a,
        0x4206482f695d67df,
        0xb967ce0eee27c011,
    ],
    [
        0xa4c9e4957e3f0e89,
        0x8ce069d7b95f1f76,
        0x9873c9ad41cc7ac2,
        0xa097a5db5facc730,
        0xaa5f7372042c59c0,
        0x00619db075f60cac,
        0x9dc94c530c88e1ed,
        0x6c6669fc7d57917f,
    ],
    [
        0x6069eec5a959782c,
        0x10976d94d1607956,
        0xe861ef0c59a1e2c9,
        0x5519706c367958c0,
        0xf545828ea5903c59,
        0x37061d465533be76,
        0x718b1b2e0dac4709,
        0x493a68229f4157d9,
    ],
    [
        0x7f6bcd01d6e58305,
        0xc5700c7785f26533,
        0xf6adbbc3a5b6c15b,
        0x1fca350f29f0176d,
        0x8926e4ca92d7e617,
        0xd7e24c9fbfe21880,
        0x23fcdfc7df784900,
        0xc1931f58dd2374ec,
    ],
    [
        0x3f747fa0b311898c,
        0xe2a272e4cd0eac65,
        0x4bba5851f914d0bc,
        0x7a1a9660c4a43ee3,
        0xe5a367cea1c8cde9,
        0x9d958ba97271abe3,
        0xf3ff7eb63d1615cd,
        0xa2280dcef5ae20b0,
    ],
    [
        0x7433720e3a384ead,
        0x043ffa33a0ec23a3,
        0xd922fa46a554adb4,
        0x6434006ea27e7da1,
        0xbecba4b90810e618,
        0xadd3a9e18cca90f1,
        0x3ee554129a892af9,
        0x7926f9b082228a6b,
    ],
    [
        0xc592a68e214d1215,
        0x4778a5218b589cae,
        0xc517a0109c253631,
        0x952044b6389ecc87,
        0xb2f92d63ce97edb2,
        0x5b2730ab402760f7,
        0x11f1dc4cb161e925,
        0xf5a61c50fa8b787a,
    ],
    [
        0xa8db6a618eabbfec,
        0x25ac8da13467183d,
        0x5c76b42c7003ac21,
        0x6596f85ed2628071,
        0x7140b65f33303da9,
        0xbd42cf75aef7e2d8,
        0x45eacb58a78d4f62,
        0xf25aaf0d7b750eda,
    ],
    [
        0x69e72123c7ee3bd9,
        0xdbd1be426482bab3,
        0xf129b54d4783f369,
        0x5a677c310066ebb6,
        0xe3f711d714b4a771,
        0x232889aef98088db,
        0x21ecd32e480d647f,
        0x7d760d54de87c952,
    ],
    [
        0xf87ffe84e8783e8a,
        0x3f5f4be514faff89,
        0x69e808ae060a5fe6,
        0xe61a8ad664715298,
        0x433b5a6a1f9777ab,
        0xc3afb92c4c121d2f,
        0xd6fcb28bb9402538,
        0x5f2e356506fad683,
    ],
    [
        0x4f38848634a1f546,
        0x68039dc3b57f5154,
        0xb5fa9f54041bf6de,
        0x7bc045db17f9f907,
        0xfbb8c6d1e6a89ca8,
        0xf41620c558fab689,
        0x9850e19dea7b4cd6,
        0xba85384f8f96bd43,
    ],
    [
        0x81e59a30f93b4ea6,
        0x947afe3944fa0dab,
        0x7f0288d631b89ed1,
        0x07f04ea1f4d505f3,
        0xc229df541d167776,
        0xdcefdfd57d686126,
        0x0c413e912f5530d0,
        0xc5528834a1f1eab3,
    ],
];

/// `i·G` for `i` in `0..16`, as x limbs then y limbs, little-endian, in
/// the Montgomery form: the fixed-base half of the verification walk,
/// which indexes it directly (public inputs). Entry 0 is unused.
static G_WINDOW: [[u64; 8]; 16] = [
    [
        0x0000000000000000,
        0x0000000000000000,
        0x0000000000000000,
        0x0000000000000000,
        0x0000000000000000,
        0x0000000000000000,
        0x0000000000000000,
        0x0000000000000000,
    ],
    [
        0x79e730d418a9143c,
        0x75ba95fc5fedb601,
        0x79fb732b77622510,
        0x18905f76a53755c6,
        0xddf25357ce95560a,
        0x8b4ab8e4ba19e45c,
        0xd2e88688dd21f325,
        0x8571ff1825885d85,
    ],
    [
        0x850046d410ddd64d,
        0xaa6ae3c1a433827d,
        0x732205038d1490d9,
        0xf6bb32e43dcf3a3b,
        0x2f3648d361bee1a5,
        0x152cd7cbeb236ff8,
        0x19a8fb0e92042dbe,
        0x78c577510a5b8a3b,
    ],
    [
        0xffac3f904eebc127,
        0xb027f84a087d81fb,
        0x66ad77dd87cbbc98,
        0x26936a3fb6ff747e,
        0xb04c5c1fc983a7eb,
        0x583e47ad0861fe1a,
        0x788208311a2ee98e,
        0xd5f06a29e587cc07,
    ],
    [
        0x74b0b50d46918dcc,
        0x4650a6edc623c173,
        0x0cdaacace8100af2,
        0x577362f541b0176b,
        0x2d96f24ce4cbaba6,
        0x17628471fad6f447,
        0x6b6c36dee5ddd22e,
        0x84b14c394c5ab863,
    ],
    [
        0xbe1b8aaec45c61f5,
        0x90ec649a94b9537d,
        0x941cb5aad076c20c,
        0xc9079605890523c8,
        0xeb309b4ae7ba4f10,
        0x73c568efe5eb882b,
        0x3540a9877e7a1f68,
        0x73a076bb2dd1e916,
    ],
    [
        0x403947373e77664a,
        0x55ae744f346cee3e,
        0xd50a961a5b17a3ad,
        0x13074b5954213673,
        0x93d36220d377e44b,
        0x299c2b53adff14b5,
        0xf424d44cef639f11,
        0xa4c9916d4a07f75f,
    ],
    [
        0x0746354ea0173b4f,
        0x2bd20213d23c00f7,
        0xf43eaab50c23bb08,
        0x13ba5119c3123e03,
        0x2847d0303f5b9d4d,
        0x6742f2f25da67bdd,
        0xef933bdc77c94195,
        0xeaedd9156e240867,
    ],
    [
        0x27f14cd19499a78f,
        0x462ab5c56f9b3455,
        0x8f90f02af02cfc6b,
        0xb763891eb265230d,
        0xf59da3a9532d4977,
        0x21e3327dcf9eba15,
        0x123c7b84be60bbf0,
        0x56ec12f27706df76,
    ],
    [
        0x75c96e8f264e20e8,
        0xabe6bfed59a7a841,
        0x2cc09c0444c8eb00,
        0xe05b3080f0c4e16b,
        0x1eb7777aa45f3314,
        0x56af7bedce5d45e3,
        0x2b6e019a88b12f1a,
        0x086659cdfd835f9b,
    ],
    [
        0x2c18dbd19dc21ec8,
        0x98f9868a0fcf8139,
        0x737d2cd648250b49,
        0xcc61c94724b3428f,
        0x0c2b407880dd9e76,
        0xc43a8991383fbe08,
        0x5f7d2d65779be5d2,
        0x78719a54eb3b4ab5,
    ],
    [
        0xea7d260a6245e404,
        0x9de407956e7fdfe0,
        0x1ff3a4158dac1ab5,
        0x3e7090f1649c9073,
        0x1a7685612b944e88,
        0x250f939ee57f61c8,
        0x0c0daa891ead643d,
        0x68930023e125b88e,
    ],
    [
        0x04b71aa7d2697768,
        0xabdedef5ca345a33,
        0x2409d29dee37385e,
        0x4ee1df77cb83e156,
        0x0cac12d91cbb5b43,
        0x170ed2f6ca895637,
        0x28228cfa8ade6d66,
        0x7ff57c9553238aca,
    ],
    [
        0xccc425634b2ed709,
        0x0e356769856fd30d,
        0xbcbcd43f559e9811,
        0x738477ac5395b759,
        0x35752b90c00ee17f,
        0x68748390742ed2e3,
        0x7cd06422bd1f5bc1,
        0xfbc08769c9e7b797,
    ],
    [
        0xa242a35bb0cf664a,
        0x126e48f77f9707e3,
        0x1717bf54c6832660,
        0xfaae7332fd12c72e,
        0x27b52db7995d586b,
        0xbe29569e832237c2,
        0xe8e4193e2a65e7db,
        0x152706dc2eaa1bbb,
    ],
    [
        0x72bcd8b7bc60055b,
        0x03cc23ee56e27e4b,
        0xee337424e4819370,
        0xe2aa0e430ad3da09,
        0x40b8524f6383c45d,
        0xd766355442a41b25,
        0x64efa6de778a4797,
        0x2042170a7079adf4,
    ],
];

/// Column `i` of the comb: bits `i`, `64+i`, `128+i` and `192+i` of `k`.
#[inline(always)]
pub fn comb_index(k: &U256, i: u32) -> u64 {
    ((k[0] >> i) & 1)
        | (((k[1] >> i) & 1) << 1)
        | (((k[2] >> i) & 1) << 2)
        | (((k[3] >> i) & 1) << 3)
}

/// `G_COMB[idx]` without branching on `idx` or using it as an address:
/// every entry is read and the match is selected under a mask.
pub fn ct_lookup_comb(idx: u64) -> (U256, U256) {
    let mut x = ZERO;
    let mut y = ZERO;
    let mut i = 0;
    while i < 16 {
        let mask = ct_eq_u64(i as u64, idx);
        let e = &G_COMB[i];
        x = ct_select_u256(&x, &[e[0], e[1], e[2], e[3]], mask);
        y = ct_select_u256(&y, &[e[4], e[5], e[6], e[7]], mask);
        i += 1;
    }
    (x, y)
}

/// `G_COMB_DOUBLE[idx]`, read as [`ct_lookup_comb`] reads `G_COMB`.
pub fn ct_lookup_comb_double(idx: u64) -> (U256, U256) {
    let mut x = ZERO;
    let mut y = ZERO;
    let mut i = 0;
    while i < 16 {
        let mask = ct_eq_u64(i as u64, idx);
        let e = &G_COMB_DOUBLE[i];
        x = ct_select_u256(&x, &[e[0], e[1], e[2], e[3]], mask);
        y = ct_select_u256(&y, &[e[4], e[5], e[6], e[7]], mask);
        i += 1;
    }
    (x, y)
}

/// One comb column: `2·acc + G_COMB[idx]`, with `idx` from column `i` of
/// `k`. A zero column computes the addition anyway and keeps the
/// doubling under a mask, so every column costs the same.
pub fn comb_column(acc: &JacobianPoint, k: &U256, i: u32) -> JacobianPoint {
    let d = acc.double();
    let idx = comb_index(k, i);
    let (qx, qy) = ct_lookup_comb(idx);
    let sum = d.add_affine(&qx, &qy);
    ct_select_point(&sum, &d, ct_eq_u64(idx, 0))
}

/// Scalar multiplication: k * G, by the fixed-base comb — 64 doublings
/// and 64 mixed additions, against `scalar_mul_ct`'s 256 doublings and
/// 64 full additions. Constant-time in `k` on the same terms as
/// `scalar_mul_ct`: a fixed column schedule, a scanning lookup, and
/// point arithmetic without exceptional-case branches.
pub fn scalar_mul_base(k: &U256) -> JacobianPoint {
    let mut acc = JacobianPoint::identity();
    let mut i: i32 = 63;
    while i >= 0 {
        acc = comb_column(&acc, k, i as u32);
        i -= 1;
    }
    acc
}

/// Scalar multiplication: k * P (arbitrary point).
pub fn scalar_mul(k: &U256, px: &U256, py: &U256) -> JacobianPoint {
    scalar_mul_ct(k, px, py)
}

// ============================================================================
// Resumable scalar multiplication
// ============================================================================
//
// `k·P` and `k·G` split into pieces a caller can yield between, so that a
// concurrent handshake does not wait for a whole multiplication.
//
// `CombMulState` is `k·G`: the 64 comb columns of `G_COMB`, one doubling
// and one mixed addition each, then the Fermat inversion of the result's
// `z`. `ScalarMulState` adds `k·P` for an arbitrary `P`: the fixed-window
// walk of `scalar_mul_ct`, whose sixteen-entry table `i·P` is built first,
// one entry per piece, then the 64 nibbles of `k` are walked from the top,
// four doublings and one addition per nibble with a scanning table lookup.
// Both are constant-time in the scalar on the terms documented on
// `scalar_mul_ct` and `scalar_mul_base`: the table depends on `P` alone,
// every nibble costs the same whatever its value, and the lookup reads
// every entry.
//
// `bits_per_step` is a budget in scalar bits: a nibble of the window walk
// spends four, a comb column one, a table entry one. A step runs until the
// budget is spent or the walk is done, so a budget below four still
// advances one nibble a step. How the work divides across steps is the
// caller's choice and never depends on the scalar.

/// `k·G` by the comb, stepped: the accumulator, the scalar, the column
/// cursor and the stepped inversion behind the walk.
pub struct CombMulState {
    /// The accumulator.
    pub r0: JacobianPoint,
    pub k: U256,
    /// Next comb column (or, under `ScalarMulState`, nibble), 63 down to
    /// 0; -1 = done.
    pub bit_index: i16,
    pub bits_per_step: u8,
    /// Set to 1 once `new_base` (or `ScalarMulState::new`) has populated
    /// the state. 0 means the struct is in its kernel-zeroed initial state
    /// and must be (re)initialised before stepping.
    pub initialised: u8,
    /// The affine conversion, stepped after the walk. The result's `z`
    /// depends on the scalar, so its inverse is the fixed-schedule Fermat
    /// chain — 256 squarings and a multiplication per set bit of `p - 2` —
    /// which is longer than the walk's own steps on a core without a
    /// wide multiplier. It is therefore advanced `FERMAT_BITS_PER_LADDER_BIT`
    /// bits per budget bit of the step, and `complete()` holds
    /// until it is done. A caller that will convert a PUBLIC result its
    /// own way opts out with `skip_affine`.
    pub inv_result: U256,
    pub inv_base: U256,
    /// Next bit of `p - 2` to fold in; `INV_DONE` once all are.
    pub inv_bit: u16,
    pub want_affine: u8,
    /// Under [`step_unit`](Self::step_unit): where the column (or nibble)
    /// at `bit_index` stands. For the comb: doubled and waiting for its
    /// addition (1), or not yet (0). For an odd window table entry: its
    /// left operand's doubling done (1) or not (0). For the window walk:
    /// the doublings done (0 to 3), waiting for the doubling the addition
    /// selects from (4), or for the addition (5).
    pub half: u8,
}

/// Fermat bits per budget bit of a step: a comb column is a doubling and
/// a mixed addition, about thirty field multiplications; a Fermat bit is
/// at most two, so four of them per budget bit keep an inversion step
/// well under a walk step and the whole inversion inside sixty-four.
pub const FERMAT_BITS_PER_LADDER_BIT: u16 = 4;
pub const INV_DONE: u16 = 256;

/// Bits of the inversion of `z` one [`CombMulState::step_unit`] folds.
pub const FERMAT_UNIT_BITS: u16 = 4;

/// The kinds of unit of a paced P-256 computation ([`SignJob`],
/// [`PublicKeyState::advance`], [`EcdhJob`]), each priced in [`cost`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unit {
    /// One SHA-256 compression of the RFC 6979 nonce.
    NonceBlock,
    /// The scalar's decode, the hash's reduction and the walk's set-up.
    Setup,
    /// A doubling: a comb column's, an even window table entry's, one of a
    /// window nibble's four, or the doubling a window or verification
    /// addition selects from when both its operands are the same point.
    Double,
    /// A comb column's masked lookups (the entry and its doubling) and
    /// mixed addition.
    Add,
    /// A window table entry's Jacobian addition, given its doubling.
    TableAdd,
    /// A window nibble's masked table lookup and Jacobian addition, given
    /// its doubling.
    WindowAdd,
    /// [`FERMAT_UNIT_BITS`] bits of the inversion of `z` mod p.
    FermatP,
    /// `r` from the walk's affine `x`, and `z + r·d` mod n.
    Fold,
    /// The nonce into the Montgomery form mod n.
    InverseStart,
    /// One bit of the nonce's inversion mod n.
    FermatN,
    /// `s`, its low-s normalisation and the encoding.
    FinishS,
    /// A derived public key's affine coordinates and encoding.
    PublicOut,
    /// The peer point's curve check and the walk's set-up.
    EcdhCheck,
    /// The shared secret's affine `x` and encoding.
    EcdhOut,
    /// A verified signature's public point: its curve check and the
    /// table's first entry.
    VerifyCheck,
    /// `u2 = r·w`, or then `u1 = z·w`, mod n from the inverse `w` of `s`.
    VerifyScalars,
    /// The verification's affine `x`, reduced mod n against `r`.
    VerifyOut,
}

impl Unit {
    /// The unit's figure in [`cost`].
    pub const fn cost(self) -> u32 {
        match self {
            Unit::NonceBlock => cost::NONCE_BLOCK,
            Unit::Setup => cost::SETUP,
            Unit::Double => cost::DOUBLE,
            Unit::Add => cost::ADD,
            Unit::TableAdd => cost::TABLE_ADD,
            Unit::WindowAdd => cost::WINDOW_ADD,
            Unit::FermatP => cost::FERMAT_P,
            Unit::Fold => cost::FOLD_R,
            Unit::InverseStart => cost::INVERSE_START,
            Unit::FermatN => cost::FERMAT_N,
            Unit::FinishS => cost::FINISH_S,
            Unit::PublicOut => cost::PUBLIC_OUT,
            Unit::EcdhCheck => cost::ECDH_CHECK,
            Unit::EcdhOut => cost::ECDH_OUT,
            Unit::VerifyCheck => cost::VERIFY_CHECK,
            Unit::VerifyScalars => cost::VERIFY_SCALARS,
            Unit::VerifyOut => cost::VERIFY_OUT,
        }
    }
}

/// What each [`Unit`] costs, in Cortex-M33 instructions of the module build
/// (thumbv8m.main-none-eabi, `opt-level=2`, one codegen unit, ROPI): an
/// upper bound on the instructions the unit executes, as measured under
/// QEMU `-icount`, with each figure at most 10% above it. A [`crate::crypto::pace::Meter`]
/// spends them.
pub mod cost {
    /// One SHA-256 compression of the RFC 6979 nonce.
    pub const NONCE_BLOCK: u32 = 4_700;
    /// The scalar's decode, the hash's reduction and the walk's set-up.
    pub const SETUP: u32 = 1_100;
    /// A doubling.
    pub const DOUBLE: u32 = 9_700;
    /// A comb column's masked lookups (the entry and its doubling) and
    /// mixed addition.
    pub const ADD: u32 = 15_200;
    /// A window table entry's Jacobian addition, given its doubling.
    pub const TABLE_ADD: u32 = 15_500;
    /// A window nibble's masked table lookup and Jacobian addition, given
    /// its doubling.
    pub const WINDOW_ADD: u32 = 17_500;
    /// [`super::FERMAT_UNIT_BITS`] bits of the inversion of `z` mod p.
    pub const FERMAT_P: u32 = 7_300;
    /// `r` from the walk's affine `x`, and `z + r·d` mod n.
    pub const FOLD_R: u32 = 20_500;
    /// The nonce into the Montgomery form mod n.
    pub const INVERSE_START: u32 = 15_200;
    /// One bit of the nonce's inversion mod n.
    pub const FERMAT_N: u32 = 2_300;
    /// `s`, its low-s normalisation and the encoding.
    pub const FINISH_S: u32 = 17_400;
    /// A derived public key's affine coordinates and encoding.
    pub const PUBLIC_OUT: u32 = 5_700;
    /// The peer point's curve check and the walk's set-up.
    pub const ECDH_CHECK: u32 = 9_450;
    /// The shared secret's affine `x` and encoding.
    pub const ECDH_OUT: u32 = 8_550;
    /// A verified signature's public point: its curve check and the
    /// table's first entry.
    pub const VERIFY_CHECK: u32 = 6_850;
    /// `u2 = r·w`, or then `u1 = z·w`, mod n.
    pub const VERIFY_SCALARS: u32 = 15_900;
    /// The verification's affine `x`, reduced mod n against `r`.
    pub const VERIFY_OUT: u32 = 5_800;
    /// The dearest unit: no budget below it can run a paced computation.
    pub const MAX_UNIT: u32 = max_of(&[
        NONCE_BLOCK,
        SETUP,
        DOUBLE,
        ADD,
        TABLE_ADD,
        WINDOW_ADD,
        FERMAT_P,
        FOLD_R,
        INVERSE_START,
        FERMAT_N,
        FINISH_S,
        PUBLIC_OUT,
        ECDH_CHECK,
        ECDH_OUT,
        VERIFY_CHECK,
        VERIFY_SCALARS,
        VERIFY_OUT,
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
    /// What `sign_bits` counts in: one comb column, both its halves.
    pub const COLUMN: u32 = DOUBLE + ADD;
}

impl CombMulState {
    pub const fn empty() -> Self {
        Self {
            r0: JacobianPoint {
                x: ZERO,
                y: ZERO,
                z: ZERO,
            },
            k: ZERO,
            bit_index: -1,
            bits_per_step: 0,
            initialised: 0,
            inv_result: ONE,
            inv_base: ZERO,
            inv_bit: 0,
            want_affine: 0,
            half: 0,
        }
    }

    /// Initialise for `k * G`. `bits_per_step == 0` runs the whole walk in
    /// one `step()`.
    pub fn new_base(k: &U256, bits_per_step: u8) -> Self {
        let mut s = Self::empty();
        s.r0 = JacobianPoint::identity();
        s.k = *k;
        s.bit_index = 63;
        s.bits_per_step = bits_per_step;
        s.initialised = 1;
        s.want_affine = 1;
        s.inv_result = FP_ONE_MONT;
        s
    }

    /// The result will be converted to affine by the caller, from public
    /// values; the stepped inversion is skipped and `complete()` is the
    /// walk alone.
    pub fn skip_affine(&mut self) {
        self.want_affine = 0;
    }

    pub fn complete(&self) -> bool {
        self.initialised != 0
            && self.bit_index < 0
            && (self.want_affine == 0 || self.inv_bit >= INV_DONE)
    }

    /// True once initialised; false when the struct is in its kernel-zeroed
    /// empty form.
    pub fn is_initialised(&self) -> bool {
        self.initialised != 0
    }

    /// The budget of one step: every bit when `bits_per_step == 0`.
    fn budget(&self) -> i16 {
        if self.bits_per_step == 0 {
            i16::MAX
        } else {
            self.bits_per_step as i16
        }
    }

    /// After the walk's last piece: the inversion starts from the
    /// result's `z` on the next call, so a step is never a walk piece and
    /// Fermat bits both — except in run-to-completion mode, whose one call
    /// is the whole computation.
    fn walk_done(&mut self) {
        self.inv_base = self.r0.z;
        self.inv_result = FP_ONE_MONT;
        self.inv_bit = 0;
        if self.bits_per_step == 0 {
            self.step_inverse();
        }
    }

    /// Advance by up to `bits_per_step` comb columns. Returns true when
    /// the multiplication is complete.
    pub fn step(&mut self) -> bool {
        if self.initialised == 0 {
            return false;
        }
        if self.bit_index < 0 {
            self.step_inverse();
            return self.complete();
        }
        let mut remaining = self.budget();
        while remaining > 0 && self.bit_index >= 0 {
            self.r0 = comb_column(&self.r0, &self.k, self.bit_index as u32);
            self.bit_index -= 1;
            remaining -= 1;
        }
        if self.bit_index < 0 {
            self.walk_done();
        }
        self.complete()
    }

    /// Fold the next bits of `p - 2` into the inverse of the result's `z`.
    pub fn step_inverse(&mut self) {
        let bits: u16 = if self.bits_per_step == 0 {
            INV_DONE
        } else {
            (self.bits_per_step as u16).saturating_mul(FERMAT_BITS_PER_LADDER_BIT)
        };
        self.fold_inverse(bits);
    }

    /// One priced unit of the multiplication ([`cost`]): the doubling of
    /// the column at `bit_index`, its masked addition, or
    /// [`FERMAT_UNIT_BITS`] bits of the inversion of `z`. Every unit of a
    /// kind costs the same whatever the scalar, so a caller that spends a
    /// budget unit by unit splits the work at points that depend on the
    /// budget alone. True once the multiplication is complete.
    pub fn step_unit(&mut self) -> bool {
        if self.initialised == 0 {
            return false;
        }
        if self.bit_index >= 0 {
            if self.half == 0 {
                self.r0 = self.r0.double();
                self.half = 1;
            } else {
                let idx = comb_index(&self.k, self.bit_index as u32);
                let (qx, qy) = ct_lookup_comb(idx);
                let (dx, dy) = ct_lookup_comb_double(idx);
                let dbl = JacobianPoint::from_affine_mont(&dx, &dy);
                let sum = self.r0.add_affine_with(&qx, &qy, &dbl);
                self.r0 = ct_select_point(&sum, &self.r0, ct_eq_u64(idx, 0));
                self.half = 0;
                self.bit_index -= 1;
                if self.bit_index < 0 {
                    self.inv_base = self.r0.z;
                    self.inv_result = FP_ONE_MONT;
                    self.inv_bit = 0;
                }
            }
            return self.complete();
        }
        self.fold_inverse(FERMAT_UNIT_BITS);
        self.complete()
    }

    /// The unit [`step_unit`](Self::step_unit) runs next.
    pub fn next_unit(&self) -> Unit {
        if self.bit_index >= 0 {
            if self.half == 0 {
                Unit::Double
            } else {
                Unit::Add
            }
        } else {
            Unit::FermatP
        }
    }

    /// The instruction cost of the unit [`step_unit`](Self::step_unit) runs
    /// next.
    pub fn next_unit_cost(&self) -> u32 {
        self.next_unit().cost()
    }

    /// Fold up to `bits` more bits of `p - 2` into the inverse of `z`.
    fn fold_inverse(&mut self, bits: u16) {
        if self.want_affine == 0 || self.inv_bit >= INV_DONE {
            return;
        }
        let mut remaining = bits;
        let p_minus_2: U256 = [
            0xFFFFFFFF_FFFFFFFD,
            0x00000000_FFFFFFFF,
            0x00000000_00000000,
            0xFFFFFFFF_00000001,
        ];
        while remaining > 0 && self.inv_bit < INV_DONE {
            let j = self.inv_bit as usize;
            if (p_minus_2[j >> 6] >> (j & 63)) & 1 == 1 {
                self.inv_result = fp_mul(&self.inv_result, &self.inv_base);
            }
            self.inv_base = fp_sqr(&self.inv_base);
            self.inv_bit += 1;
            remaining -= 1;
        }
    }

    /// The affine result, once `complete()`: `(0, 0)` for the identity.
    /// Meaningful only for a state that did not `skip_affine`.
    pub fn affine(&self) -> (U256, U256) {
        if self.r0.is_identity() {
            return (ZERO, ZERO);
        }
        self.r0.to_affine_with(&self.inv_result)
    }

    /// Extract the result. Caller must ensure `complete()` is true.
    pub fn result(&self) -> JacobianPoint {
        self.r0
    }

    /// Zeroise the secret scalar via volatile writes. Call once the result
    /// has been extracted to limit how long the private key sits in RAM.
    pub fn zeroise_scalar(&mut self) {
        zeroize_u256(&mut self.k);
        zeroize_u256(&mut self.inv_base);
        zeroize_u256(&mut self.inv_result);
    }
}

/// `k·P` by the fixed window, or `k·G` by the comb, stepped.
pub struct ScalarMulState {
    pub core: CombMulState,
    /// `i·P` for the window walk; entries at and past `table_len` are not
    /// built yet. Unused by the comb.
    pub table: [JacobianPoint; 16],
    pub table_len: u8,
    /// 1 for `k·G`: `core` walks the comb columns and `table` is unused.
    pub comb: u8,
}

impl ScalarMulState {
    pub const fn empty() -> Self {
        Self {
            core: CombMulState::empty(),
            table: [JacobianPoint::identity(); 16],
            table_len: 0,
            comb: 0,
        }
    }

    /// Initialise for `k * P` with arbitrary affine P. `bits_per_step == 0`
    /// means "process the entire scalar in a single `step()` call", matching
    /// one-shot `scalar_mul_ct` behaviour.
    pub fn new(k: &U256, px: &U256, py: &U256, bits_per_step: u8) -> Self {
        let mut s = Self::empty();
        s.core = CombMulState::new_base(k, bits_per_step);
        s.table[1] = JacobianPoint::from_affine(px, py);
        s.table_len = 2;
        s
    }

    /// Stand empty, as [`empty`](Self::empty), written in place: the
    /// state is too large to build beside itself on a module's stack.
    pub fn reset(&mut self) {
        self.core = CombMulState::empty();
        let mut i = 0;
        while i < 16 {
            self.table[i] = JacobianPoint::identity();
            i += 1;
        }
        self.table_len = 0;
        self.comb = 0;
    }

    /// [`new`](Self::new), written in place.
    pub fn init_point(&mut self, k: &U256, px: &U256, py: &U256, bits_per_step: u8) {
        self.reset();
        self.core = CombMulState::new_base(k, bits_per_step);
        self.table[1] = JacobianPoint::from_affine(px, py);
        self.table_len = 2;
    }

    /// Initialise for `k * G`.
    pub fn new_base(k: &U256, bits_per_step: u8) -> Self {
        let mut s = Self::empty();
        s.core = CombMulState::new_base(k, bits_per_step);
        s.comb = 1;
        s
    }

    /// See `CombMulState::skip_affine`.
    pub fn skip_affine(&mut self) {
        self.core.skip_affine();
    }

    pub fn complete(&self) -> bool {
        self.core.complete()
    }

    pub fn is_initialised(&self) -> bool {
        self.core.is_initialised()
    }

    /// Build the next table entry: `2·(i/2)·P` for even `i`, `(i-1)·P + P`
    /// for odd. Reads only `P` and earlier entries, never the scalar.
    fn build_table_entry(&mut self) {
        let i = self.table_len as usize;
        self.table[i] = if i & 1 == 0 {
            self.table[i / 2].double()
        } else {
            self.table[i - 1].add_jacobian(&self.table[1])
        };
        self.table_len += 1;
    }

    /// One nibble of the window walk: `16·acc + table[nibble]`, the lookup
    /// scanning every entry.
    fn window_step(&mut self) {
        let acc = self.core.r0.double().double().double().double();
        let bit_pos = (self.core.bit_index as u32) * 4;
        let w = ((self.core.k[(bit_pos / 64) as usize] >> (bit_pos % 64)) & 0xF) as usize;
        let pt = ct_lookup_table_16(&self.table, w);
        self.core.r0 = acc.add_jacobian(&pt);
        self.core.bit_index -= 1;
    }

    /// One priced unit of the multiplication ([`cost`]): an even table
    /// entry's doubling; an odd entry's doubling of its left operand (into
    /// the entry's own place) or its addition; one of a nibble's four
    /// doublings, the doubling its addition selects from, or its masked
    /// lookup and addition; or [`FERMAT_UNIT_BITS`] bits of the inversion
    /// of `z`. The comb's units for `k·G`. Every unit of a kind costs the same whatever the scalar.
    /// True once the multiplication is complete.
    pub fn step_unit(&mut self) -> bool {
        if self.comb != 0 {
            return self.core.step_unit();
        }
        if self.core.initialised == 0 {
            return false;
        }
        if self.table_len < 16 {
            let i = (self.table_len & 15) as usize;
            if i & 1 == 0 {
                self.build_table_entry();
            } else if self.core.half == 0 {
                self.table[i] = self.table[(i - 1) & 15].double();
                self.core.half = 1;
            } else {
                self.table[i] =
                    self.table[(i - 1) & 15].add_jacobian_with(&self.table[1], &self.table[i]);
                self.table_len += 1;
                self.core.half = 0;
            }
            return self.complete();
        }
        if self.core.bit_index >= 0 {
            if self.core.half < 4 {
                self.core.r0 = self.core.r0.double();
                self.core.half += 1;
            } else if self.core.half == 4 {
                // The doubling waits in the place of `0·P`, the identity,
                // which the addition restores before its lookup.
                self.table[0] = self.core.r0.double();
                self.core.half = 5;
            } else {
                let dbl = self.table[0];
                self.table[0] = JacobianPoint::identity();
                let bit_pos = (self.core.bit_index as u32) * 4;
                let limb = self.core.k[((bit_pos >> 6) & 3) as usize];
                let w = ((limb >> (bit_pos & 63)) & 0xF) as usize;
                let pt = ct_lookup_table_16(&self.table, w);
                self.core.r0 = self.core.r0.add_jacobian_with(&pt, &dbl);
                self.core.half = 0;
                self.core.bit_index -= 1;
                if self.core.bit_index < 0 {
                    self.core.inv_base = self.core.r0.z;
                    self.core.inv_result = FP_ONE_MONT;
                    self.core.inv_bit = 0;
                }
            }
            return self.complete();
        }
        self.core.fold_inverse(FERMAT_UNIT_BITS);
        self.complete()
    }

    /// The unit [`step_unit`](Self::step_unit) runs next.
    pub fn next_unit(&self) -> Unit {
        if self.comb != 0 {
            self.core.next_unit()
        } else if self.table_len < 16 {
            if self.table_len & 1 == 0 || self.core.half == 0 {
                Unit::Double
            } else {
                Unit::TableAdd
            }
        } else if self.core.bit_index >= 0 {
            if self.core.half < 5 {
                Unit::Double
            } else {
                Unit::WindowAdd
            }
        } else {
            Unit::FermatP
        }
    }

    /// Advance by up to `bits_per_step` budget bits. Returns true when
    /// the multiplication is complete.
    pub fn step(&mut self) -> bool {
        if self.comb != 0 {
            return self.core.step();
        }
        if self.core.initialised == 0 {
            return false;
        }
        if self.core.bit_index < 0 {
            self.core.step_inverse();
            return self.core.complete();
        }
        let mut remaining = self.core.budget();
        while remaining > 0 && self.table_len < 16 {
            self.build_table_entry();
            remaining -= 1;
        }
        while remaining > 0 && self.core.bit_index >= 0 {
            self.window_step();
            remaining -= 4;
        }
        if self.core.bit_index < 0 {
            self.core.walk_done();
        }
        self.core.complete()
    }

    /// See `CombMulState::affine`.
    pub fn affine(&self) -> (U256, U256) {
        self.core.affine()
    }

    /// Extract the result. Caller must ensure `complete()` is true.
    pub fn result(&self) -> JacobianPoint {
        self.core.r0
    }

    /// See `CombMulState::zeroise_scalar`.
    pub fn zeroise_scalar(&mut self) {
        self.core.zeroise_scalar();
    }
}

/// Resumable variant of `ecdh_shared_secret`. The caller drives the returned
/// state with `step()` and finalises with `ecdh_shared_secret_finalise`.
///
/// Admits exactly the same inputs as the one-shot form: the peer point
/// goes through `decode_public_point` and the private scalar through
/// `decode_private_scalar` before any walk state exists. Splitting
/// the multiplication across scheduler ticks changes when the work
/// happens, never which inputs are acceptable.
pub fn ecdh_shared_secret_init(
    my_private: &[u8; 32],
    peer_pub: &[u8],
    bits_per_step: u8,
) -> Option<ScalarMulState> {
    let (px, py) = decode_public_point(peer_pub)?;
    let k = decode_private_scalar(my_private)?;
    Some(ScalarMulState::new(&k, &px, &py, bits_per_step))
}

/// Extract the shared-secret X coordinate from a completed `ScalarMulState`.
/// Returns None if the result is the point at infinity (invalid).
pub fn ecdh_shared_secret_finalise(state: &ScalarMulState) -> Option<[u8; 32]> {
    let result = state.result();
    if result.is_identity() {
        return None;
    }
    let (x, _) = state.affine();
    Some(u256_to_be(&x))
}

/// A paced ECDH agreement, byte-identical to [`ecdh_shared_secret`]: the
/// peer point's curve check, the fixed-window walk `k·P` as units of
/// [`cost`] (table entries, doublings, masked lookups and additions), the
/// stepped inversion of its `z` and its affine `x`, run by
/// [`advance`](Self::advance) while a [`crate::crypto::pace::Meter`]
/// allows. The private scalar is kept in the job until it ends or is
/// wiped.
pub struct EcdhJob {
    phase: u8,
    /// Before the check, `st.core.k` holds the scalar and `st.table[1]`
    /// the peer's coordinates in ordinary form.
    st: ScalarMulState,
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
const ECDH_CHECK: u8 = 2;
const ECDH_WALK: u8 = 3;
const ECDH_OUT: u8 = 4;

impl EcdhJob {
    /// No agreement in hand.
    pub const fn empty() -> Self {
        Self {
            phase: ECDH_IDLE,
            st: ScalarMulState::empty(),
        }
    }

    /// An agreement of `private_key` with the encoded `peer` point (as
    /// [`ecdh_shared_secret`] takes it). The encoding and the scalar's
    /// range are checked here, the curve equation by the first unit; a
    /// refused input answers [`EcdhStep::Invalid`] at the first
    /// [`advance`](Self::advance).
    pub fn start(private_key: &[u8; 32], peer: &[u8]) -> Self {
        let mut j = Self::empty();
        j.begin(private_key, peer);
        j
    }

    /// [`start`](Self::start), written into this job in place (wiping any
    /// agreement it held): the job is too large to build beside itself on
    /// a module's stack.
    pub fn begin(&mut self, private_key: &[u8; 32], peer: &[u8]) {
        self.zeroise();
        self.phase = ECDH_REFUSED;
        let Some((x, y)) = decode_public_coordinates(peer) else {
            return;
        };
        let Some(mut k) = decode_private_scalar(private_key) else {
            return;
        };
        self.st.core.k = k;
        zeroize_u256(&mut k);
        self.st.table[1].x = x;
        self.st.table[1].y = y;
        self.phase = ECDH_CHECK;
    }

    /// Whether an agreement is in hand.
    pub fn is_active(&self) -> bool {
        self.phase != ECDH_IDLE
    }

    /// The unit [`advance`](Self::advance) runs next: `None` when idle or
    /// refused, which takes no unit.
    pub fn next_unit(&self) -> Option<Unit> {
        match self.phase {
            ECDH_CHECK => Some(Unit::EcdhCheck),
            ECDH_WALK => Some(self.st.next_unit()),
            ECDH_OUT => Some(Unit::EcdhOut),
            _ => None,
        }
    }

    /// Run units of the agreement while `meter` allows.
    pub fn advance(&mut self, meter: &mut crate::crypto::pace::Meter) -> EcdhStep {
        if self.phase == ECDH_REFUSED {
            self.zeroise();
            return EcdhStep::Invalid;
        }
        while let Some(unit) = self.next_unit() {
            if !meter.take(unit.cost()) {
                break;
            }
            match self.phase {
                ECDH_CHECK => {
                    let (x, y) = (self.st.table[1].x, self.st.table[1].y);
                    if !is_on_curve(&x, &y) {
                        self.zeroise();
                        return EcdhStep::Invalid;
                    }
                    let mut k = self.st.core.k;
                    self.st.init_point(&k, &x, &y, 1);
                    zeroize_u256(&mut k);
                    self.phase = ECDH_WALK;
                }
                ECDH_WALK => {
                    if self.st.step_unit() {
                        self.phase = ECDH_OUT;
                    }
                }
                _ => {
                    let out = ecdh_shared_secret_finalise(&self.st);
                    self.zeroise();
                    return match out {
                        Some(x) => EcdhStep::Done(x),
                        None => EcdhStep::Invalid,
                    };
                }
            }
        }
        EcdhStep::Pending
    }

    /// Wipe the scalar, the walk and the inversion, and stand idle.
    pub fn zeroise(&mut self) {
        self.st.zeroise_scalar();
        let mut i = 0;
        while i < 16 {
            zeroize_u256(&mut self.st.table[i].x);
            zeroize_u256(&mut self.st.table[i].y);
            zeroize_u256(&mut self.st.table[i].z);
            i += 1;
        }
        zeroize_u256(&mut self.st.core.r0.x);
        zeroize_u256(&mut self.st.core.r0.y);
        zeroize_u256(&mut self.st.core.r0.z);
        self.st.reset();
        self.phase = ECDH_IDLE;
    }
}

// ============================================================================
// Resumable ECDSA signing
// ============================================================================
//
// Splits the `k * G` scalar mul across ticks so concurrent
// handshakes can interleave through the heavy walk without one
// signer locking the scheduler.

pub struct EcdsaSignState {
    /// Resumable `k * G` by the comb, driven by the same `step()` API
    /// ECDH uses.
    pub scalar_mul: CombMulState,
    /// Private signer key (cleared by `ecdsa_sign_finalise` after
    /// the signature is computed).
    pub d: U256,
    /// RFC 6979 deterministic nonce. Kept until finalise so the
    /// modular-inverse + multiply can produce `s`.
    pub k: U256,
    /// Message hash reduced into `[0, n-1]`.
    pub z: U256,
    /// Set once `_init` has populated the fields; lets callers
    /// distinguish a zero-initialised state from a real one.
    pub initialised: u8,
}

impl EcdsaSignState {
    /// Empty state. Use `ecdsa_sign_init` to populate.
    pub const fn empty() -> Self {
        Self {
            scalar_mul: CombMulState::empty(),
            d: ZERO,
            k: ZERO,
            z: ZERO,
            initialised: 0,
        }
    }

    pub fn is_initialised(&self) -> bool {
        self.initialised != 0
    }

    /// Zeroise the secret scalar + private key. Call after the
    /// signature has been extracted so the keying material isn't
    /// sitting in RAM longer than necessary. Mirrors
    /// `CombMulState::zeroise_scalar`.
    pub fn zeroise_secrets(&mut self) {
        zeroize_u256(&mut self.k);
        zeroize_u256(&mut self.d);
        self.scalar_mul.zeroise_scalar();
    }
}

/// Initialise resumable ECDSA signing. `bits_per_step` is forwarded
/// to the inner `CombMulState` — 0 means "run to completion in one
/// step" (matches non-incremental `ecdsa_sign`); a small value (e.g.
/// 32) splits the walk so each step fits a typical scheduler tick.
///
/// Returns None for a private scalar outside [1, n-1], matching the
/// one-shot `ecdsa_sign`.
pub fn ecdsa_sign_init(
    private_key: &[u8; 32],
    hash: &[u8],
    bits_per_step: u8,
) -> Option<EcdsaSignState> {
    let d = decode_private_scalar(private_key)?;
    let k = rfc6979_nonce(private_key, hash);
    // Truncate / pad hash to 32 bytes, then reduce mod n. Matches
    // the prologue of `ecdsa_sign`.
    let z = if hash.len() >= 32 {
        u256_from_be(&hash[..32])
    } else {
        let mut buf = [0u8; 32];
        // SAFETY: copy `hash.len()` bytes into the tail of a 32-byte
        // stack buffer; `hash.len() < 32` per the branch guard.
        unsafe {
            core::ptr::copy_nonoverlapping(
                hash.as_ptr(),
                buf.as_mut_ptr().add(32 - hash.len()),
                hash.len(),
            );
        }
        u256_from_be(&buf)
    };
    let z = mod_n_reduce(&z);
    Some(EcdsaSignState {
        scalar_mul: CombMulState::new_base(&k, bits_per_step),
        d,
        k,
        z,
        initialised: 1,
    })
}

/// A paced ECDSA P-256 signature: the RFC 6979 nonce, the walk, the
/// inversions and the scalar arithmetic as units of [`cost`], run by
/// [`advance`](Self::advance) while a [`Meter`] allows. The private key and
/// the digest are given again to every call rather than kept; the job keeps
/// only what it has computed, and [`zeroise`](Self::zeroise) wipes all of
/// it.
///
/// [`Meter`]: crate::crypto::pace::Meter
pub struct SignJob {
    phase: u8,
    nonce: crate::crypto::rfc6979::Rfc6979,
    st: EcdsaSignState,
    /// After the fold, `st.d` holds `r` and `st.z` holds `z + r·d` mod n:
    /// neither the key nor the bare hash is needed again.
    inv: ScalarInverseState,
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
const JOB_WALK: u8 = 3;
const JOB_FOLD: u8 = 4;
const JOB_INVERSE_START: u8 = 5;
const JOB_INVERSE: u8 = 6;
const JOB_FINISH: u8 = 7;

impl SignJob {
    /// No signature in hand.
    pub const fn empty() -> Self {
        Self {
            phase: JOB_IDLE,
            nonce: crate::crypto::rfc6979::Rfc6979::new(),
            st: EcdsaSignState::empty(),
            inv: ScalarInverseState::empty(),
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
            JOB_WALK => self.st.scalar_mul.next_unit(),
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
        meter: &mut crate::crypto::pace::Meter,
    ) -> SignStep {
        while let Some(unit) = self.next_unit() {
            if !meter.take(unit.cost()) {
                break;
            }
            match self.phase {
                JOB_NONCE => {
                    let h1 = crate::crypto::rfc6979::Rfc6979::h1(digest);
                    if let Some(mut candidate) = self.nonce.step(private_key, &h1) {
                        let k = u256_from_be(&candidate);
                        zeroize(&mut candidate);
                        if !u256_is_zero(&k) && u256_gte(&k, &load_n()) == 0 {
                            self.st.k = k;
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
                    let mut z = [0u8; 32];
                    let n = digest.len().min(32);
                    z[32 - n..].copy_from_slice(&digest[..n]);
                    self.st.d = d;
                    self.st.z = mod_n_reduce(&u256_from_be(&z));
                    self.st.scalar_mul = CombMulState::new_base(&self.st.k, 1);
                    self.st.initialised = 1;
                    self.phase = JOB_WALK;
                }
                JOB_WALK => {
                    if self.st.scalar_mul.step_unit() {
                        self.phase = JOB_FOLD;
                    }
                }
                JOB_FOLD => {
                    let (rx, _) = self.st.scalar_mul.affine();
                    let r = mod_n_reduce(&rx);
                    let rd = fn_mul(&r, &self.st.d);
                    self.st.z = fn_add(&self.st.z, &rd);
                    self.st.d = r;
                    self.phase = JOB_INVERSE_START;
                }
                JOB_INVERSE_START => {
                    self.inv = self.st.nonce_inverse();
                    self.phase = JOB_INVERSE;
                }
                JOB_INVERSE => {
                    if self.inv.step(1) {
                        self.phase = JOB_FINISH;
                    }
                }
                _ => {
                    let mut k_inv = self.inv.result();
                    let mut s = fn_mul(&k_inv, &self.st.z);
                    zeroize_u256(&mut k_inv);
                    let n_half = load_n_half();
                    let (ns, _) = u256_sub(&load_n(), &s);
                    s = ct_select_u256(&s, &ns, u256_gte(&s, &n_half).wrapping_neg());
                    let mut sig = [0u8; 64];
                    sig[..32].copy_from_slice(&u256_to_be(&self.st.d));
                    sig[32..].copy_from_slice(&u256_to_be(&s));
                    self.zeroise();
                    return SignStep::Done(sig);
                }
            }
        }
        SignStep::Pending
    }

    /// Wipe the nonce generator, the key copy, the nonce, the walk and the
    /// inversion, and stand idle.
    pub fn zeroise(&mut self) {
        self.nonce.zeroise();
        self.st.zeroise_secrets();
        // `z + r·d` once folded: with `r` and the digest, the key.
        zeroize_u256(&mut self.st.z);
        self.st = EcdsaSignState::empty();
        self.inv.zeroise();
        self.phase = JOB_IDLE;
    }
}

/// Finalise resumable ECDSA signing. Callers must drive
/// `state.scalar_mul` until `complete()` returns true before calling
/// this. Returns the 64-byte signature `r || s` in big-endian, with
/// `s` normalised to low-s. Zeroises the in-state private key + nonce
/// before returning.
pub fn ecdsa_sign_finalise(state: EcdsaSignState) -> [u8; 64] {
    let mut k_inv = fn_inv(&state.k);
    let sig = ecdsa_sign_finalise_with(state, &k_inv);
    zeroize_u256(&mut k_inv);
    sig
}

impl EcdsaSignState {
    /// The inversion of the nonce a signature needs, to be stepped beside
    /// (after) the walk and handed to [`ecdsa_sign_finalise_with`]: the
    /// one part of [`ecdsa_sign_finalise`] that costs as much as a walk
    /// step.
    pub fn nonce_inverse(&self) -> ScalarInverseState {
        ScalarInverseState::new(&self.k)
    }
}

/// [`ecdsa_sign_finalise`] with the nonce's inverse already computed
/// (`state.nonce_inverse()` stepped to completion, its `result()`).
pub fn ecdsa_sign_finalise_with(mut state: EcdsaSignState, k_inv: &U256) -> [u8; 64] {
    // r = (k * G).x mod n. `scalar_mul` already produced the point.
    let (rx, _) = state.scalar_mul.affine();
    let r = mod_n_reduce(&rx);

    // s = k^-1 * (z + r * d) mod n
    let rd = fn_mul(&r, &state.d);
    let z_rd = fn_add(&state.z, &rd);
    let mut s = fn_mul(k_inv, &z_rd);

    // Low-s normalisation per RFC 6979 §2.4 / SEC 1 §4.1.4.
    let n_half = load_n_half();
    if u256_gte(&s, &n_half) != 0 {
        let n = load_n();
        let (ns, _) = u256_sub(&n, &s);
        s = ns;
    }

    state.zeroise_secrets();

    let mut sig = [0u8; 64];
    let rb = u256_to_be(&r);
    let sb = u256_to_be(&s);
    // SAFETY: `sig` is 64 bytes; the two 32-byte writes are bounded.
    unsafe {
        core::ptr::copy_nonoverlapping(rb.as_ptr(), sig.as_mut_ptr(), 32);
        core::ptr::copy_nonoverlapping(sb.as_ptr(), sig.as_mut_ptr().add(32), 32);
    }
    sig
}

// ============================================================================
// Serialization
// ============================================================================

pub fn u256_from_be(bytes: &[u8]) -> U256 {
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

pub fn u256_to_be(a: &U256) -> [u8; 32] {
    let mut out = [0u8; 32];
    let b3 = a[3].to_be_bytes();
    let b2 = a[2].to_be_bytes();
    let b1 = a[1].to_be_bytes();
    let b0 = a[0].to_be_bytes();
    // SAFETY: pointer arithmetic over fixed-size P-256 field elements
    // (32 bytes / 8 u32 limbs); offsets bounded by loop invariant.
    unsafe {
        core::ptr::copy_nonoverlapping(b3.as_ptr(), out.as_mut_ptr(), 8);
        core::ptr::copy_nonoverlapping(b2.as_ptr(), out.as_mut_ptr().add(8), 8);
        core::ptr::copy_nonoverlapping(b1.as_ptr(), out.as_mut_ptr().add(16), 8);
        core::ptr::copy_nonoverlapping(b0.as_ptr(), out.as_mut_ptr().add(24), 8);
    }
    out
}

// ============================================================================
// Public API
// ============================================================================

/// Generate ECDH key pair. Returns (private_key, public_key_uncompressed_65bytes)
pub fn ecdh_keygen(random_bytes: &[u8; 32]) -> ([u8; 32], [u8; 65]) {
    let mut k = u256_from_be(random_bytes);
    // Ensure k is in [1, n-1]
    k = mod_n_reduce(&k);
    if u256_is_zero(&k) {
        k = ONE;
    }

    let point = scalar_mul_base(&k);
    let (x, y) = point.to_affine();

    let priv_key = u256_to_be(&k);
    let mut pub_key = [0u8; 65];
    pub_key[0] = 0x04; // Uncompressed point
    let xb = u256_to_be(&x);
    let yb = u256_to_be(&y);
    // SAFETY: pointer arithmetic over fixed-size P-256 field elements
    // (32 bytes / 8 u32 limbs); offsets bounded by loop invariant.
    unsafe {
        core::ptr::copy_nonoverlapping(xb.as_ptr(), pub_key.as_mut_ptr().add(1), 32);
        core::ptr::copy_nonoverlapping(yb.as_ptr(), pub_key.as_mut_ptr().add(33), 32);
    }

    (priv_key, pub_key)
}

/// Resumable variant of `ecdh_keygen` for background ECDH-pool refill.
///
/// Reduces `random_bytes` into a valid scalar `k ∈ [1, n-1]` (identical
/// clamping to `ecdh_keygen`), returns the private-key bytes immediately,
/// plus a `ScalarMulState` that computes the public point `k·G`
/// incrementally — `bits_per_step` budget bits per `step()` call
/// (`bits_per_step == 0` runs to completion in one call). Drive `step()`
/// until it returns true, then call `ecdh_keygen_finalise`. The resulting
/// keypair is byte-identical to `ecdh_keygen(random_bytes)` because both
/// reduce `k` the same way and `k·G` is independent of the multiplication
/// algorithm.
pub fn ecdh_keygen_init(random_bytes: &[u8; 32], bits_per_step: u8) -> ([u8; 32], ScalarMulState) {
    let mut k = u256_from_be(random_bytes);
    k = mod_n_reduce(&k);
    if u256_is_zero(&k) {
        k = ONE;
    }
    let priv_key = u256_to_be(&k);
    let state = ScalarMulState::new_base(&k, bits_per_step);
    (priv_key, state)
}

/// Finalise an `ecdh_keygen_init` walk into the 65-byte uncompressed
/// public key (`0x04 || X || Y`). The caller must ensure `state.step()`
/// has returned true. Returns `None` only if the result is the point at
/// infinity — which `ecdh_keygen_init`'s non-zero `k` clamp already
/// precludes, so a `None` here signals a logic error, not normal input.
pub fn ecdh_keygen_finalise(state: &ScalarMulState) -> Option<[u8; 65]> {
    let point = state.result();
    if point.is_identity() {
        return None;
    }
    let (x, y) = state.affine();
    let mut pub_key = [0u8; 65];
    pub_key[0] = 0x04;
    let xb = u256_to_be(&x);
    let yb = u256_to_be(&y);
    // SAFETY: fixed-size P-256 field elements (32 bytes), offsets bounded.
    unsafe {
        core::ptr::copy_nonoverlapping(xb.as_ptr(), pub_key.as_mut_ptr().add(1), 32);
        core::ptr::copy_nonoverlapping(yb.as_ptr(), pub_key.as_mut_ptr().add(33), 32);
    }
    Some(pub_key)
}

/// Public-key validation: is the affine point (x, y) on the P-256
/// curve y² ≡ x³ - 3x + b (mod p)?
///
/// Without this gate, an attacker can submit a point on a different
/// curve (different b) whose order has small factors and use the
/// resulting ECDH agreements to recover bits of our private scalar
/// over multiple sessions — the classic "invalid curve attack"
/// (Antipa-Brown-Menezes 2003). For TLS 1.3 with ephemeral ECDHE
/// the impact is smaller (one private per session) but the static
/// `key_vault`-signed identity key is reusable, and a follow-on
/// CertificateVerify with a leaked component is catastrophic.
pub fn is_on_curve(x: &U256, y: &U256) -> bool {
    // Evaluated in the Montgomery form, where `fp_mul` works.
    let x = &fp_to_mont(x);
    let y = &fp_to_mont(y);
    // y² mod p
    let y_sq = fp_sqr(y);
    // x³ mod p
    let x_sq = fp_sqr(x);
    let x_cubed = fp_mul(&x_sq, x);
    // -3x mod p: compute via two fp_sub (faster than negating a const)
    let two_x = fp_add(x, x);
    let three_x = fp_add(&two_x, x);
    // x³ - 3x + b mod p
    let rhs = fp_add(&fp_sub(&x_cubed, &three_x), &FP_B_MONT);
    // Equality folded over all four limbs before the branch, so the
    // comparison itself reveals nothing about where the values differ.
    // The inputs here are a candidate public point — public — so this
    // is hygiene rather than a required property.
    let mut diff = 0u64;
    let mut i = 0;
    while i < 4 {
        diff |= y_sq[i] ^ rhs[i];
        i += 1;
    }
    diff == 0
}

/// The single decode-and-validate gate for every P-256 public point
/// that arrives from outside this module — TLS key shares, peer
/// CertificateVerify keys, certificate SubjectPublicKeyInfo, and both
/// ECDH entry points.
///
/// Accepts the SEC 1 uncompressed encoding `0x04 || X || Y` (65 bytes)
/// and the bare `X || Y` form (64 bytes). Everything else is refused:
/// compressed prefixes (`0x02`/`0x03`) are not supported, and any
/// other prefix or length is malformed.
///
/// A point survives only if all four hold:
///   - X and Y are canonical, i.e. each is numerically less than `p`
///     (a non-reduced coordinate has two encodings, so accepting one
///     lets an attacker vary the wire bytes without varying the point);
///   - the point is not the affine identity `(0, 0)`;
///   - the point satisfies y² ≡ x³ - 3x + b (mod p), which pins it to
///     P-256 rather than some other curve with the same field and a
///     smooth order (the invalid-curve attack);
///   - it is therefore in the prime-order group, since P-256 has
///     cofactor 1 and every on-curve non-identity point generates it.
pub fn decode_public_point(encoded: &[u8]) -> Option<(U256, U256)> {
    let (x, y) = decode_public_coordinates(encoded)?;
    if !is_on_curve(&x, &y) {
        return None;
    }
    Some((x, y))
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

    // RFC 8446 §4.2.8.2 / SP 800-56A §5.6.2.3.4.
    let p = load_p();
    if u256_gte(&x, &p) != 0 || u256_gte(&y, &p) != 0 {
        return None;
    }
    if x == ZERO && y == ZERO {
        return None;
    }
    Some((x, y))
}

/// True when `encoded` is a P-256 public point this module will use.
/// Callers holding an encoded key before they need the coordinates —
/// certificate SubjectPublicKeyInfo parsing, TLS key-share admission —
/// gate on this so a bad point is refused at the boundary it entered
/// through rather than deep inside a scalar multiplication.
pub fn public_point_is_valid(encoded: &[u8]) -> bool {
    decode_public_point(encoded).is_some()
}

/// [`public_point_is_valid`] in units a meter spends: the encoding at
/// [`start`](Self::start), then the curve equation, one unit on this core.
pub struct PointCheck {
    x: U256,
    y: U256,
}

impl PointCheck {
    /// No check in hand: every byte zero, so a holder that resets to it
    /// keeps nothing of the last point it checked.
    pub const fn empty() -> Self {
        Self { x: ZERO, y: ZERO }
    }

    /// The check of `encoded`; `None` when its encoding is refused.
    pub fn start(encoded: &[u8]) -> Option<Self> {
        let (x, y) = decode_public_coordinates(encoded)?;
        Some(Self { x, y })
    }

    /// The units [`step`](Self::step) takes.
    pub const STEPS: u32 = 1;

    /// One unit; whether the point is on the curve once the last has run.
    pub fn step(&mut self) -> Option<bool> {
        Some(is_on_curve(&self.x, &self.y))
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

/// Decode a private scalar `d` supplied at the standalone API
/// boundary. `d` must lie in `[1, n-1]`: `d == 0` yields the identity
/// for every input, and `d >= n` is a non-canonical encoding of
/// `d mod n`. Internal key generation already clamps, but a caller may
/// have obtained the scalar anywhere, so every entry point re-checks.
pub fn decode_private_scalar(private_key: &[u8; 32]) -> Option<U256> {
    let d = u256_from_be(private_key);
    if u256_is_zero(&d) {
        return None;
    }
    if u256_gte(&d, &load_n()) != 0 {
        return None;
    }
    Some(d)
}

/// The public key of a private scalar, `d·G` by the comb, a bounded
/// number of columns per [`step`](Self::step) and its affine inversion
/// after them: [`public_key_from_scalar`] spread across calls. The comb's
/// state alone, without [`ScalarMulState`]'s window table: a key holder
/// keeps one beside its keys.
pub struct PublicKeyState {
    mul: CombMulState,
}

impl PublicKeyState {
    pub const fn empty() -> Self {
        Self {
            mul: CombMulState::empty(),
        }
    }

    pub fn is_initialised(&self) -> bool {
        self.mul.is_initialised()
    }

    pub fn complete(&self) -> bool {
        self.mul.complete()
    }

    /// Advance by one step's budget; true once the key is computed.
    pub fn step(&mut self) -> bool {
        self.mul.step()
    }

    /// Run units of the derivation ([`cost`]) while `meter` allows: the
    /// encoded key once the last unit, its affine conversion and encoding
    /// included, has run. The state's `bits_per_step` plays no part.
    pub fn advance(&mut self, meter: &mut crate::crypto::pace::Meter) -> Option<[u8; 65]> {
        while let Some(unit) = self.next_unit() {
            if !meter.take(unit.cost()) {
                return None;
            }
            if unit == Unit::PublicOut {
                return Some(self.public_key());
            }
            self.mul.step_unit();
        }
        None
    }

    /// The unit [`advance`](Self::advance) runs next.
    pub fn next_unit(&self) -> Option<Unit> {
        if !self.mul.is_initialised() {
            None
        } else if self.mul.complete() {
            Some(Unit::PublicOut)
        } else {
            Some(self.mul.next_unit())
        }
    }

    /// The uncompressed key (0x04 || X || Y), once complete.
    pub fn public_key(&self) -> [u8; 65] {
        let (x, y) = self.mul.affine();
        let mut pk = [0u8; 65];
        pk[0] = 0x04;
        pk[1..33].copy_from_slice(&u256_to_be(&x));
        pk[33..65].copy_from_slice(&u256_to_be(&y));
        pk
    }

    /// Wipe the private scalar and the walk.
    pub fn zeroise(&mut self) {
        self.mul.zeroise_scalar();
        self.mul = CombMulState::empty();
    }
}

/// Start [`PublicKeyState`] for `private_key`, `bits_per_step` comb
/// columns per step (0: one step), or `None` when the scalar is outside
/// `[1, n-1]`.
pub fn public_key_init(private_key: &[u8; 32], bits_per_step: u8) -> Option<PublicKeyState> {
    let mut d = decode_private_scalar(private_key)?;
    let st = PublicKeyState {
        mul: CombMulState::new_base(&d, bits_per_step),
    };
    zeroize_u256(&mut d);
    Some(st)
}

/// The uncompressed public key (0x04 || X || Y) of a 32-byte big-endian
/// private scalar, or `None` when the scalar is outside `[1, n-1]`.
pub fn public_key_from_scalar(private_key: &[u8; 32]) -> Option<[u8; 65]> {
    let d = decode_private_scalar(private_key)?;
    let (x, y) = scalar_mul_base(&d).to_affine();
    let mut pk = [0u8; 65];
    pk[0] = 0x04;
    pk[1..33].copy_from_slice(&u256_to_be(&x));
    pk[33..65].copy_from_slice(&u256_to_be(&y));
    Some(pk)
}

/// ECDH shared secret: scalar_mult(my_private, peer_public).x
/// peer_pub should be 65 bytes (0x04 || X || Y) or 64 bytes (X || Y)
///
/// Returns None on:
///   - a private scalar outside [1, n-1]
///   - malformed encoding (wrong length, non-uncompressed prefix)
///   - noncanonical coordinates, the identity, or a point not on the
///     curve (invalid-curve attack defence)
///   - scalar multiplication producing the point at infinity
///     (small-subgroup attack defence — peer submitted a point of
///     low order whose multiples cycle through the subgroup)
pub fn ecdh_shared_secret(my_private: &[u8; 32], peer_pub: &[u8]) -> Option<[u8; 32]> {
    let (px, py) = decode_public_point(peer_pub)?;
    let mut k = decode_private_scalar(my_private)?;
    let result = scalar_mul(&k, &px, &py);
    zeroize_u256(&mut k);

    if result.is_identity() {
        return None;
    }
    let (x, _) = result.to_affine();
    Some(u256_to_be(&x))
}

/// RFC 6979 deterministic ECDSA nonce (Section 3.2). k is derived via
/// HMAC-DRBG over (private_key, message_hash), eliminating any dependency
/// on runtime randomness for signing and making signatures reproducible.
pub fn rfc6979_nonce(private_key: &[u8; 32], hash: &[u8]) -> U256 {
    let h1 = crate::crypto::rfc6979::Rfc6979::h1(hash);
    let mut gen = crate::crypto::rfc6979::Rfc6979::new();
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

/// ECDSA sign over a message hash. The nonce is derived deterministically
/// from the private key and the hash (RFC 6979). Returns the 64-byte
/// signature `r || s` in big-endian form, normalised to low-s.
///
/// Returns None when `private_key` is not a valid scalar in [1, n-1];
/// signing with `d == 0` produces a signature that verifies under the
/// identity, and `d >= n` silently signs under `d mod n`.
pub fn ecdsa_sign(private_key: &[u8; 32], hash: &[u8]) -> Option<[u8; 64]> {
    let d = decode_private_scalar(private_key)?;
    let mut k = rfc6979_nonce(private_key, hash);

    // r = (k * G).x mod n
    let point = scalar_mul_base(&k);
    let (rx, _) = point.to_affine();
    let r = mod_n_reduce(&rx);

    // z = hash (truncated to order bit length if needed)
    let z = if hash.len() >= 32 {
        u256_from_be(&hash[..32])
    } else {
        let mut buf = [0u8; 32];
        // SAFETY: pointer arithmetic over fixed-size P-256 field elements
        // (32 bytes / 8 u32 limbs); offsets bounded by loop invariant.
        unsafe {
            core::ptr::copy_nonoverlapping(
                hash.as_ptr(),
                buf.as_mut_ptr().add(32 - hash.len()),
                hash.len(),
            );
        }
        u256_from_be(&buf)
    };
    let z = mod_n_reduce(&z);

    // s = k^-1 * (z + r * d) mod n
    let k_inv = fn_inv(&k);
    let rd = fn_mul(&r, &d);
    let z_rd = fn_add(&z, &rd);
    let mut s = fn_mul(&k_inv, &z_rd);

    // Low-s normalisation: if s > n/2 replace with n - s.
    let n_half = load_n_half();
    if u256_gte(&s, &n_half) != 0 {
        let n = load_n();
        let (ns, _) = u256_sub(&n, &s);
        s = ns;
    }

    zeroize_u256(&mut k);

    let mut sig = [0u8; 64];
    let rb = u256_to_be(&r);
    let sb = u256_to_be(&s);
    // SAFETY: pointer arithmetic over fixed-size P-256 field elements
    // (32 bytes / 8 u32 limbs); offsets bounded by loop invariant.
    unsafe {
        core::ptr::copy_nonoverlapping(rb.as_ptr(), sig.as_mut_ptr(), 32);
        core::ptr::copy_nonoverlapping(sb.as_ptr(), sig.as_mut_ptr().add(32), 32);
    }
    Some(sig)
}

/// ECDSA verify: check (r, s) over message hash with public key.
/// `sig`: 64 bytes (r || s); `pub_key`: 65 bytes (0x04 || X || Y). The
/// public point is admitted exactly as in ECDH — an off-curve Q would put
/// the walk in a group that is not P-256 — and `r`, `s` must lie in
/// `[1, n-1]`. Variable-time over its public inputs; see `EcdsaVerifyJob`.
pub fn ecdsa_verify(pub_key: &[u8], hash: &[u8], sig: &[u8]) -> bool {
    let Some(mut job) = ecdsa_verify_init(pub_key, hash, sig, 0) else {
        return false;
    };
    while !job.step() {}
    ecdsa_verify_finalise(&job)
}

/// ECDSA verification as a job: `u1·G + u2·Q` as one interleaved
/// fixed-window walk, `bits_per_step` scalar bits per `step` (four a
/// nibble, one a table entry), so a target whose step budget cannot hold
/// a whole verification spreads it across ticks.
///
/// Every input is public — the peer's key, the message digest, the
/// signature — so the walk is VARIABLE-TIME: the table of `i·Q` is
/// indexed directly, and a zero nibble adds nothing. Each of the 64
/// nibbles costs four doublings and at most two additions, one from the
/// `Q` table and one mixed addition from `G_WINDOW`.
pub struct EcdsaVerifyJob {
    pub acc: JacobianPoint,
    /// `i·Q`; entries at and past `table_len` are not built yet.
    pub table: [JacobianPoint; 16],
    pub table_len: u8,
    pub u1: U256,
    pub u2: U256,
    pub r: U256,
    /// Next nibble, 63 down to 0; -1 once walked.
    pub window: i16,
    pub bits_per_step: u8,
    pub initialised: u8,
    /// Under [`advance`](Self::advance): where the metered verification
    /// stands (`VERIFY_*`); in the table, whether an odd entry's doubling
    /// of its left operand is done (1) or not (0); in the walk, which of a
    /// nibble's eight units is next (four doublings, the doubling the `Q`
    /// addition selects from, the `Q` addition, the doubling the `G`
    /// addition selects from, the `G` addition).
    phase: u8,
    half: u8,
    /// The inversion of `s` mod n.
    inv: ScalarInverseState,
    /// The walk's result and the stepped inversion of its `z` mod p.
    fin: CombMulState,
}

/// What an [`EcdsaVerifyJob::advance`] call came to.
pub enum VerifyStep {
    /// More units remain.
    Pending,
    /// Whether the signature verifies. The job stands idle.
    Done(bool),
}

const VERIFY_IDLE: u8 = 0;
const VERIFY_CHECK: u8 = 1;
const VERIFY_INV_START: u8 = 2;
const VERIFY_INV: u8 = 3;
const VERIFY_SCALARS: u8 = 4;
const VERIFY_TABLE: u8 = 5;
const VERIFY_WALK: u8 = 6;
const VERIFY_FERMAT: u8 = 7;
const VERIFY_OUT: u8 = 8;

impl EcdsaVerifyJob {
    pub const fn empty() -> Self {
        Self {
            acc: JacobianPoint::identity(),
            table: [JacobianPoint::identity(); 16],
            table_len: 0,
            u1: ZERO,
            u2: ZERO,
            r: ZERO,
            window: -1,
            bits_per_step: 0,
            initialised: 0,
            phase: VERIFY_IDLE,
            half: 0,
            inv: ScalarInverseState::empty(),
            fin: CombMulState::empty(),
        }
    }

    pub fn is_initialised(&self) -> bool {
        self.initialised != 0
    }

    /// Begin verifying `sig` (raw `r || s`) over `hash` under `pub_key`,
    /// metered: the input's encoding and the range of `r` and `s` are
    /// checked here, everything else is a unit of [`cost`] that
    /// [`advance`](Self::advance) runs, the curve check of the point
    /// first. Admits exactly what [`ecdsa_verify_init`] admits. Written in
    /// place: the job is too large to build beside itself on a module's
    /// stack. False for an input refused here; the job then stands idle.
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
        let mut buf = [0u8; 32];
        let take = hash.len().min(32);
        buf[32 - take..].copy_from_slice(&hash[..take]);
        // Before the scalars: `u1` holds `z` and `u2` holds `s`.
        self.u1 = mod_n_reduce(&u256_from_be(&buf));
        self.u2 = s;
        self.r = r;
        self.table[1].x = qx;
        self.table[1].y = qy;
        self.phase = VERIFY_CHECK;
        true
    }

    /// The unit [`advance`](Self::advance) runs next: `None` when idle.
    pub fn next_unit(&self) -> Option<Unit> {
        Some(match self.phase {
            VERIFY_CHECK => Unit::VerifyCheck,
            VERIFY_INV_START => Unit::InverseStart,
            VERIFY_INV => Unit::FermatN,
            VERIFY_SCALARS => Unit::VerifyScalars,
            VERIFY_TABLE => {
                if self.table_len & 1 == 0 || self.half == 0 {
                    Unit::Double
                } else {
                    Unit::TableAdd
                }
            }
            VERIFY_WALK => match self.half {
                0..=4 | 6 => Unit::Double,
                5 => Unit::TableAdd,
                _ => Unit::Add,
            },
            VERIFY_FERMAT => Unit::FermatP,
            VERIFY_OUT => Unit::VerifyOut,
            _ => return None,
        })
    }

    /// Run units of the verification while `meter` allows. Every unit of a
    /// kind is priced the same whatever the inputs; a zero nibble's
    /// addition is skipped but its unit is still spent, so the schedule
    /// is fixed.
    pub fn advance(&mut self, meter: &mut crate::crypto::pace::Meter) -> VerifyStep {
        while let Some(unit) = self.next_unit() {
            if !meter.take(unit.cost()) {
                break;
            }
            match self.phase {
                VERIFY_CHECK => {
                    let (x, y) = (self.table[1].x, self.table[1].y);
                    if !is_on_curve(&x, &y) {
                        self.zeroise();
                        return VerifyStep::Done(false);
                    }
                    self.table[1] = JacobianPoint::from_affine(&x, &y);
                    self.table_len = 2;
                    self.phase = VERIFY_INV_START;
                }
                VERIFY_INV_START => {
                    self.inv = ScalarInverseState::new(&self.u2);
                    self.phase = VERIFY_INV;
                }
                VERIFY_INV => {
                    if self.inv.step(1) {
                        self.phase = VERIFY_SCALARS;
                    }
                }
                VERIFY_SCALARS => {
                    let w = self.inv.result();
                    if self.half == 0 {
                        self.u2 = fn_mul(&self.r, &w);
                        self.half = 1;
                    } else {
                        self.u1 = fn_mul(&self.u1, &w);
                        self.half = 0;
                        self.window = 63;
                        self.phase = VERIFY_TABLE;
                    }
                }
                VERIFY_TABLE => {
                    let i = (self.table_len & 15) as usize;
                    if i & 1 == 0 {
                        self.table[i] = self.table[i / 2].double();
                    } else if self.half == 0 {
                        // The left operand's doubling, in the entry's place
                        // until the addition reads it.
                        self.table[i] = self.table[(i - 1) & 15].double();
                        self.half = 1;
                        continue;
                    } else {
                        self.table[i] = self.table[(i - 1) & 15]
                            .add_jacobian_with(&self.table[1], &self.table[i]);
                        self.half = 0;
                    }
                    self.table_len += 1;
                    if self.table_len >= 16 {
                        self.half = 0;
                        self.phase = VERIFY_WALK;
                    }
                }
                VERIFY_WALK => {
                    let bit_pos = (self.window as u32) * 4;
                    let limb = (bit_pos / 64) as usize;
                    let off = bit_pos % 64;
                    let w2 = ((self.u2[limb] >> off) & 0xF) as usize;
                    let w1 = ((self.u1[limb] >> off) & 0xF) as usize;
                    // The doublings the additions select from wait in
                    // `fin.r0`, which the walk does not use until its end.
                    match self.half {
                        0..=3 => self.acc = self.acc.double(),
                        4 => {
                            if w2 != 0 {
                                self.fin.r0 = self.acc.double();
                            }
                        }
                        5 => {
                            if w2 != 0 {
                                self.acc = self
                                    .acc
                                    .add_jacobian_with(&self.table[w2 & 15], &self.fin.r0);
                            }
                        }
                        6 => {
                            if w1 != 0 {
                                self.fin.r0 = self.acc.double();
                            }
                        }
                        _ => {
                            if w1 != 0 {
                                let e = &G_WINDOW[w1];
                                self.acc = self.acc.add_affine_with(
                                    &[e[0], e[1], e[2], e[3]],
                                    &[e[4], e[5], e[6], e[7]],
                                    &self.fin.r0,
                                );
                            }
                        }
                    }
                    if self.half < 7 {
                        self.half += 1;
                    } else {
                        self.half = 0;
                        self.window -= 1;
                        if self.window < 0 {
                            if self.acc.is_identity() {
                                self.zeroise();
                                return VerifyStep::Done(false);
                            }
                            self.fin.r0 = self.acc;
                            self.fin.inv_base = self.acc.z;
                            self.fin.inv_result = FP_ONE_MONT;
                            self.fin.inv_bit = 0;
                            self.fin.want_affine = 1;
                            self.fin.bit_index = -1;
                            self.fin.initialised = 1;
                            self.phase = VERIFY_FERMAT;
                        }
                    }
                }
                VERIFY_FERMAT => {
                    self.fin.fold_inverse(FERMAT_UNIT_BITS);
                    if self.fin.inv_bit >= INV_DONE {
                        self.phase = VERIFY_OUT;
                    }
                }
                _ => {
                    let (rx, _) = self.fin.affine();
                    let ok = mod_n_reduce(&rx) == self.r;
                    self.zeroise();
                    return VerifyStep::Done(ok);
                }
            }
        }
        VerifyStep::Pending
    }

    /// Stand idle. Every input of a verification is public, so nothing
    /// needs wiping; the walk and the table are left to be overwritten.
    pub fn zeroise(&mut self) {
        self.phase = VERIFY_IDLE;
        self.half = 0;
        self.initialised = 0;
        self.window = -1;
        self.table_len = 0;
        self.acc = JacobianPoint::identity();
        self.inv = ScalarInverseState::empty();
        self.fin.initialised = 0;
        self.fin.want_affine = 0;
        self.fin.inv_bit = INV_DONE;
    }

    /// Advance by up to `bits_per_step` budget bits. True once the walk is
    /// complete.
    pub fn step(&mut self) -> bool {
        if self.initialised == 0 {
            return false;
        }
        let mut remaining: i16 = if self.bits_per_step == 0 {
            i16::MAX
        } else {
            self.bits_per_step as i16
        };
        while remaining > 0 && self.table_len < 16 {
            let i = self.table_len as usize;
            self.table[i] = if i & 1 == 0 {
                self.table[i / 2].double()
            } else {
                self.table[i - 1].add_jacobian(&self.table[1])
            };
            self.table_len += 1;
            remaining -= 1;
        }
        while remaining > 0 && self.window >= 0 {
            let bit_pos = (self.window as u32) * 4;
            let limb = (bit_pos / 64) as usize;
            let off = bit_pos % 64;
            let w1 = ((self.u1[limb] >> off) & 0xF) as usize;
            let w2 = ((self.u2[limb] >> off) & 0xF) as usize;
            let mut acc = self.acc.double().double().double().double();
            if w2 != 0 {
                acc = acc.add_jacobian(&self.table[w2]);
            }
            if w1 != 0 {
                let e = &G_WINDOW[w1];
                acc = acc.add_affine(&[e[0], e[1], e[2], e[3]], &[e[4], e[5], e[6], e[7]]);
            }
            self.acc = acc;
            self.window -= 1;
            remaining -= 4;
        }
        self.complete()
    }

    pub fn complete(&self) -> bool {
        self.initialised != 0 && self.window < 0
    }
}

/// Begin verifying `sig` (raw `r || s`) over `hash` under `pub_key`, with
/// exactly the admission `ecdsa_verify` applies: the point must be on the
/// curve and `r`, `s` in `[1, n-1]`. `bits_per_step == 0` runs the whole
/// walk in one `step`.
pub fn ecdsa_verify_init(
    pub_key: &[u8],
    hash: &[u8],
    sig: &[u8],
    bits_per_step: u8,
) -> Option<EcdsaVerifyJob> {
    if sig.len() < 64 {
        return None;
    }
    let (qx, qy) = decode_public_point(pub_key)?;
    let r = u256_from_be(&sig[..32]);
    let s = u256_from_be(&sig[32..64]);
    let n = load_n();
    if u256_is_zero(&r) || u256_is_zero(&s) || u256_gte(&r, &n) != 0 || u256_gte(&s, &n) != 0 {
        return None;
    }
    let z = if hash.len() >= 32 {
        u256_from_be(&hash[..32])
    } else {
        let mut buf = [0u8; 32];
        buf[32 - hash.len()..].copy_from_slice(hash);
        u256_from_be(&buf)
    };
    let z = mod_n_reduce(&z);
    let s_inv = fn_inv_vartime(&s);
    let u1 = fn_mul(&z, &s_inv);
    let u2 = fn_mul(&r, &s_inv);
    let mut job = EcdsaVerifyJob::empty();
    job.table[1] = JacobianPoint::from_affine(&qx, &qy);
    job.table_len = 2;
    job.u1 = u1;
    job.u2 = u2;
    job.r = r;
    job.window = 63;
    job.bits_per_step = bits_per_step;
    job.initialised = 1;
    Some(job)
}

/// Finish a complete job: whether the signature verifies.
pub fn ecdsa_verify_finalise(job: &EcdsaVerifyJob) -> bool {
    if !job.complete() {
        return false;
    }
    let sum = job.acc;
    if sum.is_identity() {
        return false;
    }
    let (rx, _) = sum.to_affine_vartime();
    mod_n_reduce(&rx) == job.r
}

/// Parse a canonical DER-encoded ECDSA signature into raw `r || s`.
///
/// `Ecdsa-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }` has exactly
/// one DER encoding for a given pair, and this parser accepts only
/// that one:
///
///   - the SEQUENCE spans the whole input, so no bytes trail it;
///   - each length uses the short form (an ECDSA integer is at most 33
///     bytes, so the long form is never minimal here);
///   - each INTEGER is non-empty, positive, and minimally encoded —
///     one leading `0x00` only when needed to clear the sign bit.
///
/// Signature malleability by re-encoding matters wherever a signature
/// is compared, cached, or logged as an identifier, and a lenient
/// parser hands an attacker a family of distinct byte strings for one
/// signature.
pub fn parse_der_signature(der: &[u8]) -> Option<[u8; 64]> {
    if der.len() < 8 {
        return None;
    }
    if der[0] != 0x30 {
        return None;
    }
    let seq_len = der[1] as usize;
    if seq_len >= 0x80 {
        return None;
    } // long form is never minimal here
    if 2 + seq_len != der.len() {
        return None;
    } // trailing bytes

    let mut pos = 2;

    let r_bytes = parse_der_positive_int(der, &mut pos)?;
    let s_bytes = parse_der_positive_int(der, &mut pos)?;
    if pos != der.len() {
        return None;
    } // extra SEQUENCE members

    // Convert to fixed 32-byte big-endian
    let mut sig = [0u8; 64];
    copy_be_padded(r_bytes, &mut sig[..32]);
    copy_be_padded(s_bytes, &mut sig[32..64]);
    Some(sig)
}

/// Read one minimally encoded, positive DER INTEGER, advancing `pos`.
pub fn parse_der_positive_int<'a>(der: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    if *pos + 2 > der.len() || der[*pos] != 0x02 {
        return None;
    }
    let len = der[*pos + 1] as usize;
    if len == 0 || len >= 0x80 {
        return None;
    }
    let start = *pos + 2;
    if start + len > der.len() {
        return None;
    }
    let body = &der[start..start + len];
    // Negative values are not valid for r or s.
    if body[0] & 0x80 != 0 {
        return None;
    }
    // A leading zero is permitted only to clear the next byte's sign bit.
    if len > 1 && body[0] == 0 && body[1] & 0x80 == 0 {
        return None;
    }
    // r and s are at most 32 bytes, plus one optional sign byte.
    if len > 33 {
        return None;
    }
    *pos = start + len;
    Some(body)
}

/// Copy big-endian integer into fixed-size buffer, handling leading zeros
pub fn copy_be_padded(src: &[u8], dst: &mut [u8]) {
    // Skip leading zero bytes (DER encoding may prepend 0x00 for positive)
    let mut start = 0;
    while start < src.len() && src[start] == 0 && src.len() - start > dst.len() {
        start += 1;
    }
    let effective = &src[start..];
    if effective.len() > dst.len() {
        return;
    }
    let offset = dst.len() - effective.len();
    // Zero-fill prefix
    let mut i = 0;
    while i < offset {
        dst[i] = 0;
        i += 1;
    }
    // SAFETY: pointer arithmetic over fixed-size P-256 field elements
    // (32 bytes / 8 u32 limbs); offsets bounded by loop invariant.
    unsafe {
        core::ptr::copy_nonoverlapping(
            effective.as_ptr(),
            dst.as_mut_ptr().add(offset),
            effective.len(),
        );
    }
}

/// Encode raw (r,s) signature into DER format
pub fn encode_der_signature(sig: &[u8; 64]) -> ([u8; 72], usize) {
    let mut out = [0u8; 72];
    let mut pos = 0;

    out[pos] = 0x30;
    pos += 1; // SEQUENCE
    let len_pos = pos;
    pos += 1; // length placeholder

    // Encode r
    out[pos] = 0x02;
    pos += 1; // INTEGER
    let r_start = skip_leading_zeros(&sig[..32]);
    let r_data = &sig[r_start..32];
    let needs_pad_r = !r_data.is_empty() && r_data[0] >= 0x80;
    let r_enc_len = r_data.len() + if needs_pad_r { 1 } else { 0 };
    out[pos] = r_enc_len as u8;
    pos += 1;
    if needs_pad_r {
        out[pos] = 0;
        pos += 1;
    }
    // SAFETY: pointer arithmetic over fixed-size P-256 field elements
    // (32 bytes / 8 u32 limbs); offsets bounded by loop invariant.
    unsafe {
        core::ptr::copy_nonoverlapping(r_data.as_ptr(), out.as_mut_ptr().add(pos), r_data.len());
    }
    pos += r_data.len();

    // Encode s
    out[pos] = 0x02;
    pos += 1;
    let s_start = skip_leading_zeros(&sig[32..64]);
    let s_data = &sig[32 + s_start..64];
    let needs_pad_s = !s_data.is_empty() && s_data[0] >= 0x80;
    let s_enc_len = s_data.len() + if needs_pad_s { 1 } else { 0 };
    out[pos] = s_enc_len as u8;
    pos += 1;
    if needs_pad_s {
        out[pos] = 0;
        pos += 1;
    }
    // SAFETY: pointer arithmetic over fixed-size P-256 field elements
    // (32 bytes / 8 u32 limbs); offsets bounded by loop invariant.
    unsafe {
        core::ptr::copy_nonoverlapping(s_data.as_ptr(), out.as_mut_ptr().add(pos), s_data.len());
    }
    pos += s_data.len();

    out[len_pos] = (pos - 2) as u8;
    (out, pos)
}

pub fn skip_leading_zeros(data: &[u8]) -> usize {
    let mut i = 0;
    while i < data.len() - 1 && data[i] == 0 {
        i += 1;
    }
    i
}
