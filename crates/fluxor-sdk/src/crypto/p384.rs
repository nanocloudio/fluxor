// P-384 (secp384r1) ECDH and ECDSA
// Pure Rust, no_std, no heap
//
// The field and the scalar field are both handled by one Montgomery
// multiplication over six 64-bit limbs (CIOS), each with its own modulus,
// `-m^-1 mod 2^64` and `R^2 mod m` for `R = 2^384`. Coordinates mod p
// are kept in Montgomery form for the length of a point operation and
// converted at the byte boundaries; scalars mod n are held in plain form
// and enter Montgomery form only inside a multiplication. Either way, no
// reduction here is specific to the shape of either prime.
//
// # Timing
//
// The same layering as `p256.rs`, and the same claims: field and scalar
// arithmetic run fixed trip counts with masked corrections; point
// addition and doubling compute the generic case, the doubling and the
// identity outcomes and select between them under masks; `k · G` is a
// four-tooth comb over `G384_COMB` and `k · P` a fixed window with a
// scanning table lookup, both with a fixed schedule; the Fermat
// inversions run the public exponents `p - 2` and `n - 2`. The named
// exceptions are the same too: the RFC 6979 retry, the admission checks
// that report their decision, the low-s branch on a published value, and
// ECDSA verification, which handles only public inputs and walks
// `u1 · G + u2 · Q` jointly with direct table indexing and a variable-time
// inversion.
//
// This file is mounted beside `p256.rs` in one scope, so every
// curve-specific identifier carries `384` or `p384`. `der_int_into` is
// the one free function named without it; `p256.rs` defines no such
// name.

use crate::crypto::hmac::{hmac, HashAlg};
use crate::crypto::p256::ct_eq_u64;
use crate::crypto::zeroize::zeroize;

pub type U384 = [u64; 6];

pub const U384_ZERO: U384 = [0; 6];
pub const U384_ONE: U384 = [1, 0, 0, 0, 0, 0];

// Scalar tables of integers are PIC-safe: nothing here is an address.
pub const P384: U384 = [
    0x00000000ffffffff,
    0xffffffff00000000,
    0xfffffffffffffffe,
    0xffffffffffffffff,
    0xffffffffffffffff,
    0xffffffffffffffff,
];
pub const N384: U384 = [
    0xecec196accc52973,
    0x581a0db248b0a77a,
    0xc7634d81f4372ddf,
    0xffffffffffffffff,
    0xffffffffffffffff,
    0xffffffffffffffff,
];
pub const B384: U384 = [
    0x2a85c8edd3ec2aef,
    0xc656398d8a2ed19d,
    0x0314088f5013875a,
    0x181d9c6efe814112,
    0x988e056be3f82d19,
    0xb3312fa7e23ee7e4,
];
pub const GX384: U384 = [
    0x3a545e3872760ab7,
    0x5502f25dbf55296c,
    0x59f741e082542a38,
    0x6e1d3b628ba79b98,
    0x8eb1c71ef320ad74,
    0xaa87ca22be8b0537,
];
pub const GY384: U384 = [
    0x7a431d7c90ea0e5f,
    0x0a60b1ce1d7e819d,
    0xe9da3113b5f0b8c0,
    0xf8f41dbd289a147c,
    0x5d9e98bf9292dc29,
    0x3617de4a96262c6f,
];
pub const N384_HALF: U384 = [
    0x76760cb5666294b9,
    0xac0d06d9245853bd,
    0xe3b1a6c0fa1b96ef,
    0xffffffffffffffff,
    0xffffffffffffffff,
    0x7fffffffffffffff,
];
/// `R^2 mod p` and `R^2 mod n`, `R = 2^384`.
pub const P384_R2: U384 = [
    0xfffffffe00000001,
    0x0000000200000000,
    0xfffffffe00000000,
    0x0000000200000000,
    0x0000000000000001,
    0x0000000000000000,
];
pub const N384_R2: U384 = [
    0x2d319b2419b409a9,
    0xff3d81e5df1aa419,
    0xbc3e483afcb82947,
    0xd40d49174aab1cc5,
    0x3fb05b7a28266895,
    0x0c84ee012b39bf21,
];
/// `-p^-1 mod 2^64` and `-n^-1 mod 2^64`.
pub const P384_N0: u64 = 0x0000000100000001;
pub const N384_N0: u64 = 0x6ed46089e88fdc45;

// ============================================================================
// 384-bit integers
// ============================================================================

#[inline]
pub fn u384_add(a: &U384, b: &U384) -> (U384, u64) {
    let mut r = [0u64; 6];
    let mut carry = 0u64;
    let mut i = 0;
    while i < 6 {
        let sum = (a[i] as u128) + (b[i] as u128) + (carry as u128);
        r[i] = sum as u64;
        carry = (sum >> 64) as u64;
        i += 1;
    }
    (r, carry)
}

/// `a - b`, with the borrow out: 1 exactly when `a < b`.
#[inline]
pub fn u384_sub(a: &U384, b: &U384) -> (U384, u64) {
    let mut r = [0u64; 6];
    let mut borrow = 0u64;
    let mut i = 0;
    while i < 6 {
        let diff = (a[i] as u128)
            .wrapping_sub(b[i] as u128)
            .wrapping_sub(borrow as u128);
        r[i] = diff as u64;
        borrow = ((diff >> 64) & 1) as u64;
        i += 1;
    }
    (r, borrow)
}

/// 1 when `a >= b`, 0 otherwise, from the whole borrow chain.
pub fn u384_gte(a: &U384, b: &U384) -> u64 {
    let (_, borrow) = u384_sub(a, b);
    1 - borrow
}

pub fn u384_is_zero(a: &U384) -> bool {
    a[0] | a[1] | a[2] | a[3] | a[4] | a[5] == 0
}

pub fn u384_is_one(a: &U384) -> bool {
    a[0] == 1 && a[1] | a[2] | a[3] | a[4] | a[5] == 0
}

pub fn u384_shr1(a: &U384, top: u64) -> U384 {
    [
        (a[0] >> 1) | (a[1] << 63),
        (a[1] >> 1) | (a[2] << 63),
        (a[2] >> 1) | (a[3] << 63),
        (a[3] >> 1) | (a[4] << 63),
        (a[4] >> 1) | (a[5] << 63),
        (a[5] >> 1) | (top << 63),
    ]
}

/// Select `b` where `mask` is all-ones, `a` where it is zero.
#[inline(always)]
pub fn ct_select_u384(a: &U384, b: &U384, mask: u64) -> U384 {
    let mut r = [0u64; 6];
    let mut i = 0;
    while i < 6 {
        r[i] = (a[i] & !mask) | (b[i] & mask);
        i += 1;
    }
    r
}

/// All-ones when `a` is zero.
#[inline(always)]
pub fn ct_is_zero_u384(a: &U384) -> u64 {
    let x = a[0] | a[1] | a[2] | a[3] | a[4] | a[5];
    let bit = !((x | x.wrapping_neg()) >> 63) & 1;
    bit.wrapping_neg()
}

pub fn zeroize_u384(v: &mut U384) {
    let mut i = 0;
    while i < 6 {
        // SAFETY: a volatile store into an owned array slot.
        unsafe { core::ptr::write_volatile(&mut v[i], 0) };
        i += 1;
    }
}

pub fn u384_from_be(bytes: &[u8]) -> U384 {
    let mut r = [0u64; 6];
    let mut i = 0;
    while i < 6 && i * 8 + 8 <= bytes.len() {
        let off = bytes.len() - 8 - i * 8;
        r[i] = u64::from_be_bytes([
            bytes[off],
            bytes[off + 1],
            bytes[off + 2],
            bytes[off + 3],
            bytes[off + 4],
            bytes[off + 5],
            bytes[off + 6],
            bytes[off + 7],
        ]);
        i += 1;
    }
    r
}

pub fn u384_to_be(a: &U384) -> [u8; 48] {
    let mut out = [0u8; 48];
    let mut i = 0;
    while i < 6 {
        let b = a[5 - i].to_be_bytes();
        out[i * 8..i * 8 + 8].copy_from_slice(&b);
        i += 1;
    }
    out
}

/// `a^-1 mod m` by the binary extended Euclidean algorithm, for odd `m`
/// and `a` in `[1, m)` coprime to it; 0 for `a == 0`. VARIABLE TIME in
/// `a`: for a verifier's public values only, as in `p256.rs`.
pub fn u384_inv_vartime(a: &U384, m: &U384) -> U384 {
    if u384_is_zero(a) {
        return U384_ZERO;
    }
    let mut u = *a;
    let mut v = *m;
    let mut x1 = U384_ONE;
    let mut x2 = U384_ZERO;
    let half = |x: &U384| -> U384 {
        if x[0] & 1 == 0 {
            u384_shr1(x, 0)
        } else {
            let (sum, carry) = u384_add(x, m);
            u384_shr1(&sum, carry)
        }
    };
    let sub_mod = |x: &U384, y: &U384| -> U384 {
        let (d, borrow) = u384_sub(x, y);
        if borrow != 0 {
            u384_add(&d, m).0
        } else {
            d
        }
    };
    while !u384_is_one(&u) && !u384_is_one(&v) {
        while u[0] & 1 == 0 {
            u = u384_shr1(&u, 0);
            x1 = half(&x1);
        }
        while v[0] & 1 == 0 {
            v = u384_shr1(&v, 0);
            x2 = half(&x2);
        }
        if u384_gte(&u, &v) != 0 {
            u = u384_sub(&u, &v).0;
            x1 = sub_mod(&x1, &x2);
        } else {
            v = u384_sub(&v, &u).0;
            x2 = sub_mod(&x2, &x1);
        }
    }
    if u384_is_one(&u) {
        x1
    } else {
        x2
    }
}

// ============================================================================
// Montgomery arithmetic, shared by both fields.
//
// `mont_mul384(a, b, m, n0) = a·b·R^-1 mod m` by CIOS: six outer rounds,
// each a multiply-accumulate row and a reduction row, then one masked
// subtraction of `m`. Fixed trip counts, no data-dependent addressing.
// ============================================================================

pub fn mont_mul384(a: &U384, b: &U384, m: &U384, n0: u64) -> U384 {
    let mut t = [0u64; 8];
    let mut i = 0;
    while i < 6 {
        // t += a * b[i]
        let mut carry: u128 = 0;
        let mut j = 0;
        while j < 6 {
            let s = (t[j] as u128) + (a[j] as u128) * (b[i] as u128) + carry;
            t[j] = s as u64;
            carry = s >> 64;
            j += 1;
        }
        let s = (t[6] as u128) + carry;
        t[6] = s as u64;
        t[7] = (s >> 64) as u64;
        // t = (t + u * m) / 2^64
        let u = t[0].wrapping_mul(n0);
        let s = (t[0] as u128) + (u as u128) * (m[0] as u128);
        let mut carry: u128 = s >> 64;
        let mut j = 1;
        while j < 6 {
            let s = (t[j] as u128) + (u as u128) * (m[j] as u128) + carry;
            t[j - 1] = s as u64;
            carry = s >> 64;
            j += 1;
        }
        let s = (t[6] as u128) + carry;
        t[5] = s as u64;
        t[6] = t[7].wrapping_add((s >> 64) as u64);
        t[7] = 0;
        i += 1;
    }
    let r: U384 = [t[0], t[1], t[2], t[3], t[4], t[5]];
    // r < 2m: subtract m under a mask when r >= m or the word above is set.
    let (sub, borrow) = u384_sub(&r, m);
    let keep_sub = ((borrow ^ 1) | t[6]).wrapping_neg();
    ct_select_u384(&r, &sub, keep_sub)
}

// ── Field mod p, in Montgomery form ──

pub fn fp384_mul(a: &U384, b: &U384) -> U384 {
    mont_mul384(a, b, &P384, P384_N0)
}

pub fn fp384_sqr(a: &U384) -> U384 {
    mont_mul384(a, a, &P384, P384_N0)
}

pub fn fp384_to_mont(a: &U384) -> U384 {
    mont_mul384(a, &P384_R2, &P384, P384_N0)
}

pub fn fp384_from_mont(a: &U384) -> U384 {
    mont_mul384(a, &U384_ONE, &P384, P384_N0)
}

pub fn fp384_add(a: &U384, b: &U384) -> U384 {
    let (sum, carry) = u384_add(a, b);
    let (corrected, borrow) = u384_sub(&sum, &P384);
    let need = (carry | (borrow ^ 1)).wrapping_neg();
    ct_select_u384(&sum, &corrected, need)
}

pub fn fp384_sub(a: &U384, b: &U384) -> U384 {
    let (diff, borrow) = u384_sub(a, b);
    let (corrected, _) = u384_add(&diff, &P384);
    ct_select_u384(&diff, &corrected, borrow.wrapping_neg())
}

/// Montgomery form of 1, i.e. `R mod p`.
pub fn fp384_one() -> U384 {
    fp384_to_mont(&U384_ONE)
}

/// `a^(p-2)` in Montgomery form: the constant-time inverse.
pub fn fp384_inv(a: &U384) -> U384 {
    let (mut result, mut base) = (fp384_one(), *a);
    let (p_minus_2, _) = u384_sub(&P384, &[2, 0, 0, 0, 0, 0]);
    let mut i = 0;
    while i < 6 {
        let mut j = 0;
        while j < 64 {
            if (p_minus_2[i] >> j) & 1 == 1 {
                result = fp384_mul(&result, &base);
            }
            base = fp384_sqr(&base);
            j += 1;
        }
        i += 1;
    }
    result
}

/// The inverse of a PUBLIC element, Montgomery form in and out.
pub fn fp384_inv_vartime(a: &U384) -> U384 {
    let plain = fp384_from_mont(a);
    fp384_to_mont(&u384_inv_vartime(&plain, &P384))
}

// ── Scalar field mod n, in Montgomery form ──

pub fn fn384_mul(a: &U384, b: &U384) -> U384 {
    mont_mul384(a, b, &N384, N384_N0)
}

pub fn fn384_to_mont(a: &U384) -> U384 {
    mont_mul384(a, &N384_R2, &N384, N384_N0)
}

pub fn fn384_from_mont(a: &U384) -> U384 {
    mont_mul384(a, &U384_ONE, &N384, N384_N0)
}

/// Reduce mod n, for `a < 2n`.
pub fn fn384_reduce(a: &U384) -> U384 {
    let (r, borrow) = u384_sub(a, &N384);
    ct_select_u384(&r, a, borrow.wrapping_neg())
}

/// `a + b mod n`, plain form.
pub fn fn384_add(a: &U384, b: &U384) -> U384 {
    let (sum, carry) = u384_add(a, b);
    let (corrected, borrow) = u384_sub(&sum, &N384);
    let need = (carry | (borrow ^ 1)).wrapping_neg();
    ct_select_u384(&sum, &corrected, need)
}

/// `a^(n-2) mod n`, plain form in and out: the constant-time inverse of
/// a secret scalar.
pub fn fn384_inv(a: &U384) -> U384 {
    let am = fn384_to_mont(a);
    let mut result = fn384_to_mont(&U384_ONE);
    let mut base = am;
    let (n_minus_2, _) = u384_sub(&N384, &[2, 0, 0, 0, 0, 0]);
    let mut i = 0;
    while i < 6 {
        let mut j = 0;
        while j < 64 {
            if (n_minus_2[i] >> j) & 1 == 1 {
                result = fn384_mul(&result, &base);
            }
            base = fn384_mul(&base, &base);
            j += 1;
        }
        i += 1;
    }
    fn384_from_mont(&result)
}

/// `a·b mod n` for plain-form operands.
pub fn fn384_mul_plain(a: &U384, b: &U384) -> U384 {
    fn384_from_mont(&fn384_mul(&fn384_to_mont(a), &fn384_to_mont(b)))
}

// ============================================================================
// Points, Jacobian coordinates, all field elements in Montgomery form.
// ============================================================================

#[derive(Clone, Copy)]
pub struct Jacobian384 {
    pub x: U384,
    pub y: U384,
    pub z: U384,
}

pub fn ct_select_point384(a: &Jacobian384, b: &Jacobian384, mask: u64) -> Jacobian384 {
    Jacobian384 {
        x: ct_select_u384(&a.x, &b.x, mask),
        y: ct_select_u384(&a.y, &b.y, mask),
        z: ct_select_u384(&a.z, &b.z, mask),
    }
}

impl Jacobian384 {
    /// The identity: `z = 0`. Its `y` is 1 in plain form; the addition
    /// formulas do read it, but the outcome they select when `z = 0`
    /// never depends on the value.
    pub const fn identity() -> Self {
        Self {
            x: U384_ZERO,
            y: U384_ONE,
            z: U384_ZERO,
        }
    }

    pub fn is_identity(&self) -> bool {
        u384_is_zero(&self.z)
    }

    /// From affine coordinates already in Montgomery form.
    pub fn from_affine_mont(x: &U384, y: &U384) -> Self {
        Self {
            x: *x,
            y: *y,
            z: fp384_one(),
        }
    }

    /// Affine coordinates given `z^-1`, all in Montgomery form.
    pub fn to_affine_with(&self, z_inv: &U384) -> (U384, U384) {
        let z_inv2 = fp384_sqr(z_inv);
        let z_inv3 = fp384_mul(&z_inv2, z_inv);
        (fp384_mul(&self.x, &z_inv2), fp384_mul(&self.y, &z_inv3))
    }

    /// Affine coordinates of a PUBLIC point.
    pub fn to_affine_vartime(&self) -> (U384, U384) {
        if self.is_identity() {
            return (U384_ZERO, U384_ZERO);
        }
        self.to_affine_with(&fp384_inv_vartime(&self.z))
    }

    /// dbl-2001-b for `a = -3`; the identity (`z = 0`) yields `z3 = 0`.
    pub fn double(&self) -> Self {
        let s = fp384_sqr(&self.y);
        let mut m = fp384_sqr(&self.x);
        m = fp384_add(&fp384_add(&m, &m), &m);
        let z2 = fp384_sqr(&self.z);
        let z4 = fp384_sqr(&z2);
        let three_z4 = fp384_add(&fp384_add(&z4, &z4), &z4);
        m = fp384_sub(&m, &three_z4);

        let xy2 = fp384_mul(&self.x, &s);
        let t = fp384_add(&xy2, &xy2);
        let t2 = fp384_add(&t, &t);

        let x3 = fp384_sub(&fp384_sqr(&m), &fp384_add(&t2, &t2));

        let y2_4 = fp384_add(&s, &s);
        let y4_8 = fp384_sqr(&y2_4);
        let y4_8_2 = fp384_add(&y4_8, &y4_8);

        let y3 = fp384_sub(&fp384_mul(&m, &fp384_sub(&t2, &x3)), &y4_8_2);
        let z3 = fp384_mul(&fp384_add(&self.y, &self.y), &self.z);
        Jacobian384 {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    pub fn add_affine(&self, qx: &U384, qy: &U384) -> Self {
        let z1z1 = fp384_sqr(&self.z);
        let u2 = fp384_mul(qx, &z1z1);
        let s2 = fp384_mul(qy, &fp384_mul(&self.z, &z1z1));
        let h = fp384_sub(&u2, &self.x);
        let r = fp384_sub(&s2, &self.y);
        let hh = fp384_sqr(&h);
        let hhh = fp384_mul(&h, &hh);
        let v = fp384_mul(&self.x, &hh);
        let x3 = fp384_sub(&fp384_sub(&fp384_sqr(&r), &hhh), &fp384_add(&v, &v));
        let y3 = fp384_sub(
            &fp384_mul(&r, &fp384_sub(&v, &x3)),
            &fp384_mul(&self.y, &hhh),
        );
        let z3 = fp384_mul(&self.z, &h);
        let generic = Jacobian384 {
            x: x3,
            y: y3,
            z: z3,
        };
        let h_zero = ct_is_zero_u384(&h);
        let r_zero = ct_is_zero_u384(&r);
        let self_id = ct_is_zero_u384(&self.z);
        let out = ct_select_point384(&generic, &Jacobian384::identity(), h_zero);
        let out = ct_select_point384(&out, &self.double(), h_zero & r_zero);
        ct_select_point384(&out, &Jacobian384::from_affine_mont(qx, qy), self_id)
    }

    pub fn add_jacobian(&self, other: &Jacobian384) -> Self {
        let z1z1 = fp384_sqr(&self.z);
        let z2z2 = fp384_sqr(&other.z);
        let u1 = fp384_mul(&self.x, &z2z2);
        let u2 = fp384_mul(&other.x, &z1z1);
        let s1 = fp384_mul(&self.y, &fp384_mul(&other.z, &z2z2));
        let s2 = fp384_mul(&other.y, &fp384_mul(&self.z, &z1z1));
        let h = fp384_sub(&u2, &u1);
        let r = fp384_sub(&s2, &s1);
        let hh = fp384_sqr(&h);
        let hhh = fp384_mul(&h, &hh);
        let v = fp384_mul(&u1, &hh);
        let x3 = fp384_sub(&fp384_sub(&fp384_sqr(&r), &hhh), &fp384_add(&v, &v));
        let y3 = fp384_sub(&fp384_mul(&r, &fp384_sub(&v, &x3)), &fp384_mul(&s1, &hhh));
        let z3 = fp384_mul(&fp384_mul(&self.z, &other.z), &h);
        let generic = Jacobian384 {
            x: x3,
            y: y3,
            z: z3,
        };
        let h_zero = ct_is_zero_u384(&h);
        let r_zero = ct_is_zero_u384(&r);
        let self_id = ct_is_zero_u384(&self.z);
        let other_id = ct_is_zero_u384(&other.z);
        let out = ct_select_point384(&generic, &Jacobian384::identity(), h_zero);
        let out = ct_select_point384(&out, &self.double(), h_zero & r_zero);
        let out = ct_select_point384(&out, other, self_id);
        ct_select_point384(&out, self, other_id)
    }
}

/// Whether plain-form `(x, y)` satisfies `y² = x³ - 3x + b`.
pub fn p384_is_on_curve(x: &U384, y: &U384) -> bool {
    let xm = fp384_to_mont(x);
    let ym = fp384_to_mont(y);
    let lhs = fp384_sqr(&ym);
    let x2 = fp384_sqr(&xm);
    let x3 = fp384_mul(&x2, &xm);
    let three_x = fp384_add(&fp384_add(&xm, &xm), &xm);
    let rhs = fp384_add(&fp384_sub(&x3, &three_x), &fp384_to_mont(&B384));
    lhs == rhs
}

/// Decode an uncompressed point (`04 || x || y`, 97 bytes, or the bare
/// 96) into plain-form coordinates, admitting only a point on the curve
/// with coordinates below `p`.
pub fn p384_decode_public_point(encoded: &[u8]) -> Option<(U384, U384)> {
    let offset = if encoded.len() == 97 {
        if encoded[0] != 0x04 {
            return None;
        }
        1
    } else if encoded.len() == 96 {
        0
    } else {
        return None;
    };
    let x = u384_from_be(&encoded[offset..offset + 48]);
    let y = u384_from_be(&encoded[offset + 48..offset + 96]);
    if u384_gte(&x, &P384) != 0 || u384_gte(&y, &P384) != 0 {
        return None;
    }
    if u384_is_zero(&x) && u384_is_zero(&y) {
        return None;
    }
    if !p384_is_on_curve(&x, &y) {
        return None;
    }
    Some((x, y))
}

/// Whether `encoded` is a point this module would use.
pub fn p384_public_point_is_valid(encoded: &[u8]) -> bool {
    p384_decode_public_point(encoded).is_some()
}

/// A scalar in `[1, n-1]`.
pub fn p384_decode_private_scalar(private_key: &[u8; 48]) -> Option<U384> {
    let d = u384_from_be(private_key);
    if u384_is_zero(&d) || u384_gte(&d, &N384) != 0 {
        return None;
    }
    Some(d)
}

// ============================================================================
// Fixed-base tables for G, in the Montgomery form: x limbs then y limbs,
// little-endian. Scalar tables of integers are PIC-safe.
// ============================================================================

/// The four-tooth comb for `k · G`: entry `idx` is the affine point `sum
/// of 2^(96t) · G over the set bits t of idx`. Entry 0 would be the
/// identity; the comb never adds it.
static G384_COMB: [[u64; 12]; 16] = [
    [
        0x0000000000000000,
        0x0000000000000000,
        0x0000000000000000,
        0x0000000000000000,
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
        0x3dd0756649c0b528,
        0x20e378e2a0d6ce38,
        0x879c3afc541b4d6e,
        0x6454868459a30eff,
        0x812ff723614ede2b,
        0x4d3aadc2299e1513,
        0x23043dad4b03a4fe,
        0xa1bfa8bf7bb4a9ac,
        0x8bade7562e83b050,
        0xc6c3521968f4ffd9,
        0xdd8002263969a840,
        0x2b78abc25a15c5e9,
    ],
    [
        0x24480c57f26feef9,
        0xc31a26943a0e1240,
        0x735002c3273e2bc7,
        0x8c42e9c53ef1ed4c,
        0x028babf67f4948e8,
        0x6a502f438a978632,
        0xf5f13a46b74536fe,
        0x1d218babd8a9f0eb,
        0x30f36bcc37232768,
        0xc5317b31576e8c18,
        0xef1d57a69bbcb766,
        0x917c4930b3e3d4dc,
    ],
    [
        0x11426e2ee349ddd0,
        0x9f117ef99b2fc250,
        0xff36b480ec0174a6,
        0x4f4bde7618458466,
        0x2f2edb6d05806049,
        0x8adc75d119dfca92,
        0xa619d097b7d5a7ce,
        0x874275e5a34411e9,
        0x5403e0470da4b4ef,
        0x2ebaafd977901d8f,
        0x5e63ebcea747170f,
        0x12a369447f9d8036,
    ],
    [
        0x378205de2f9fbe67,
        0xc4afcb837f728e44,
        0xdbcec06c682e00f1,
        0xf2a145c3114d5423,
        0xa01d98747a52463e,
        0xfc0935b17d717b0a,
        0x9653bc4fd4d01f95,
        0x9aa83ea89560ad34,
        0xf77943dcaf8e3f3f,
        0x70774a10e86fe16e,
        0x6b62e6f1bf9ffdcf,
        0x8a72f39e588745c9,
    ],
    [
        0x73ade4da2341c342,
        0xdd326e54ea704422,
        0x336c7d983741cef3,
        0x1eafa00d59e61549,
        0xcd3ed892bd9a3efd,
        0x03faf26cc5c6c7e4,
        0x087e2fcf3045f8ac,
        0x14a65532174f1e73,
        0x2cf84f28fe0af9a7,
        0xddfd7a842cdc935b,
        0x4c0f117b6929c895,
        0x356572d64c8bcfcc,
    ],
    [
        0xfab086073f3b236f,
        0x19e9d41d81e221da,
        0xf3f6571e3927b428,
        0x4348a9337550f1f6,
        0x7167b996a85e62f0,
        0x62d437597f5452bf,
        0xd85feb9ef2955926,
        0x440a561f6df78353,
        0x389668ec9ca36b59,
        0x052bf1a1a22da016,
        0xbdfbff72f6093254,
        0x94e50f28e22209f3,
    ],
    [
        0x90b2e5b33062e8af,
        0xa8572375e8a3d369,
        0x3fe1b00b201db7b1,
        0xe926def0ee651aa2,
        0x6542c9beb9b10ad7,
        0x098e309ba2fcbe74,
        0x779deeb3fff1d63f,
        0x23d0e80a20bfd374,
        0x8452bb3b8768f797,
        0xcf75bb4d1f952856,
        0x8fe6b40029ea3faa,
        0x12bd3e4081373a53,
    ],
    [
        0x070d34e116973cf4,
        0x20aee08b7e4f34f7,
        0x269af9b95eb8ad29,
        0xdde0a036a6a45dda,
        0xa18b528e63df41e0,
        0x03cc71b2a260df2a,
        0x24a6770aa06b1dd7,
        0x5bfa9c119d2675d3,
        0x73c1e2a196844432,
        0x3660558d131a6cf0,
        0xb0289c832ee79454,
        0xa6aefb01c6d8ddcd,
    ],
    [
        0xba1464b401ab5245,
        0x9b8d0b6dc48d93ff,
        0x939867dc93ad272c,
        0xbebe085eae9fdc77,
        0x73ae5103894ea8bd,
        0x740fc89a39ac22e1,
        0x5e28b0a328e23b23,
        0x2352722ee13104d0,
        0xf4667a18b0a2640d,
        0xac74a72e49bb37c3,
        0x79f734f0e81e183a,
        0xbffe5b6c3fd9c0eb,
    ],
    [
        0x03cf292200623f3b,
        0x095c71115f29ebff,
        0x42d7224780aa6823,
        0x044c7ba17458c0b0,
        0xca62f7ef0959ec20,
        0x40ae2ab7f8ca929f,
        0xb8c5377aa927b102,
        0x398a86a0dc031771,
        0x04908f9dc216a406,
        0xb423a73a918d3300,
        0x634b0ff1e0b94739,
        0xe29de7252d69f697,
    ],
    [
        0x744d14008435af04,
        0x5f255b1dfec192da,
        0x1f17dc12336dc542,
        0x5c90c2a7636a68a8,
        0x960c9eb77704ca1e,
        0x9de8cf1e6fb3d65a,
        0xc60fee0d511d3d06,
        0x466e2313f9eb52c7,
        0x743c0f5f206b0914,
        0x42f55bac2191aa4d,
        0xcefc7c8fffebdbc2,
        0xd4fa6081e6e8ed1c,
    ],
    [
        0x867db63998683186,
        0xfb5cf424ddcc4ea9,
        0xcc9a7ffed4f0e7bd,
        0x7c57f71c7a779f7e,
        0x90774079d6b25ef2,
        0x90eae903b4081680,
        0xdf2aae5e0ee1fceb,
        0x3ff1da24e86c1a1f,
        0x80f587d6ca193edf,
        0xa5695523dc9b9d6a,
        0x7b84090085920303,
        0x1efa4dfcba6dbdef,
    ],
    [
        0xfbd838f9e0540015,
        0x2c323946c39077dc,
        0x8b1fb9e6ad619124,
        0x9612440c0ca62ea8,
        0x9ad9b52c2dbe00ff,
        0xf52abaa1ae197643,
        0xd0e898942cac32ad,
        0xdfb79e4262a98f91,
        0x65452ecf276f55cb,
        0xdb1ac0d27ad23e12,
        0xf68c5f6ade4986f0,
        0x389ac37b82ce327d,
    ],
    [
        0xcd96866db8a9e8c9,
        0xa11963b85bb8091e,
        0xc7f90d53045b3cd2,
        0x755a72b580f36504,
        0x46f8b39921d3751c,
        0x4bffdc9153c193de,
        0xcd15c049b89554e7,
        0x353c6754f7a26be6,
        0x79602370bd41d970,
        0xde16470b12b176c0,
        0x56ba117540c8809d,
        0xe2db35c3e435fb1e,
    ],
    [
        0xd71e4aab6328e33f,
        0x5486782baf8136d1,
        0x07a4995f86d57231,
        0xf1f0a5bd1651a968,
        0xa5dc5b2476803b6d,
        0x5c587cbc42dda935,
        0x2b6cdb32bae8b4c0,
        0x66d1598bb1331138,
        0x4a23b2d25d7e9614,
        0x93e402a674a8c05d,
        0x45ac94e6da7ce82e,
        0xeb9f8281e463d465,
    ],
];

/// `i · G` for `i` in `0..16`: the fixed-base half of the verification
/// walk, which indexes it directly (public inputs). Entry 0 is unused.
static G384_WINDOW: [[u64; 12]; 16] = [
    [
        0x0000000000000000,
        0x0000000000000000,
        0x0000000000000000,
        0x0000000000000000,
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
        0x3dd0756649c0b528,
        0x20e378e2a0d6ce38,
        0x879c3afc541b4d6e,
        0x6454868459a30eff,
        0x812ff723614ede2b,
        0x4d3aadc2299e1513,
        0x23043dad4b03a4fe,
        0xa1bfa8bf7bb4a9ac,
        0x8bade7562e83b050,
        0xc6c3521968f4ffd9,
        0xdd8002263969a840,
        0x2b78abc25a15c5e9,
    ],
    [
        0xc8229e55783dde91,
        0x8e6c8f2e022b53f0,
        0x3504e6f0ff9d48a1,
        0xda821495f0687f50,
        0x9c90a4fd2de4b506,
        0xdb93b776427460c3,
        0x42ea84633140bfda,
        0xe8e8e4a8c2aaccd8,
        0x15e4f18bdc588258,
        0x09f1fe415172bad9,
        0x070d430900b0e684,
        0xe34947f7123df0c2,
    ],
    [
        0x05e4dbe6c1dc4073,
        0xc54ea9fff04f779c,
        0x6b2034e9a170ccf0,
        0x3a48d732d51c6c3e,
        0xe36f7e2d263aa470,
        0xd283fe68e7c1c3ac,
        0x7e284821c04ee157,
        0x92d789a77ae0e36d,
        0x132663c04ef67446,
        0x68012d5ad2e1d0b4,
        0xf6db68b15102b339,
        0x465465fc983292af,
    ],
    [
        0x0aae8477ebb68f2c,
        0x30594ccbee0421e3,
        0x2e4f153b0aecac46,
        0x078358d4736400ad,
        0xfb40f647d685d979,
        0xcfeee6dd34179228,
        0x54f3e8e79b3a03b2,
        0xe74bb7f17bfec97e,
        0x8e3e61a34c542ad1,
        0x147162d30418c693,
        0xe607b9e33820017d,
        0x50946875303df319,
    ],
    [
        0xbb595eba68f1f0df,
        0xc185c0cbcc873466,
        0x7f1eb1b5293c703b,
        0x60db2cf5aacc05e6,
        0xc676b987e2e8e4c6,
        0xe1bb26b11d178ffb,
        0x2b694ba07073fa21,
        0x22c16e2e72f34566,
        0x80b61b3101c35b99,
        0x4b237faf982c0411,
        0xe6c5944024de236d,
        0x4db1c9d6e209e4a3,
    ],
    [
        0x7eb5c9317d56dad8,
        0xcb2454b339d3413a,
        0xec52930f580d57f2,
        0x2a33f6661bdf6015,
        0x4f0f6a962b02d33b,
        0xc482e189f0430c40,
        0x3f62b16ea7b08203,
        0x739ac69d5b3d4dce,
        0x8bd4bffcb79e33b0,
        0x93c9e5f61b546f05,
        0x586d8ededf21559a,
        0xc9962152af2a9eba,
    ],
    [
        0xdf13b9d17d69222b,
        0x4ce6415f874774b1,
        0x731edcf8211faa95,
        0x5f4215d1659753ed,
        0xf893db589db2df55,
        0x932c9f811c89025b,
        0x0996b2207706a61e,
        0x135349d5a8641c79,
        0x65aad76f50130844,
        0x0ff37c0401fff780,
        0xf57f238e693b0706,
        0xd90a16b6af6c9b3e,
    ],
    [
        0x23f60a05dd9bcbba,
        0x9e336de5ae9b587a,
        0x1c5c2e7193d7e30f,
        0x1d9aebd64f3ddb37,
        0x1c7b5fe116b66423,
        0x5db4f184349cd9b1,
        0x0d2cfe83e6655a44,
        0x836dbb36b7e55e87,
        0x701754bf7d8686e4,
        0xe9923263a42dbba2,
        0x7008d943c48ecf0e,
        0x3c0c6dd70d27ef61,
    ],
    [
        0x2f5d200e2353b92f,
        0xe35d87293fd7e4f9,
        0x26094833a96d745d,
        0xdc351dc13cbfff3f,
        0x26d464c6dad54d6a,
        0x5cab1d1d53636c6a,
        0xf2813072b18ec0b0,
        0x3777e270d742aa2f,
        0x27f061c7033ca7c2,
        0xa6ecaccc68ead0d8,
        0x7d9429f4ee69a754,
        0xe770633431e8f5c6,
    ],
    [
        0x845539d3c8d99c02,
        0x2a15a9a6e58d6787,
        0xe9f6368eab225fa3,
        0x54a612d7eb32cabe,
        0xc2f646025c4845ec,
        0xa91a5280db1c212e,
        0xbb971f78e67b5fce,
        0x03a530eb13b9e85c,
        0x592ac0ba794eabfd,
        0x81961b8ccfd7fd1d,
        0x3e03370a47a9b8aa,
        0x6eb995bec80174e8,
    ],
    [
        0xc7708b19b68b8c7d,
        0x4532077c44377aba,
        0x0dcc67706cdad64f,
        0x01b8bf56147b6602,
        0xf8d89885f0561d79,
        0x9c19e9fc7ba9c437,
        0x764eb146bdc4ba25,
        0x604fe46bac144b83,
        0x3ce813298a77e780,
        0x2e070f36fe9e682e,
        0x41821d0c3a53287a,
        0x9aa62f9f3533f918,
    ],
    [
        0x3db8477270313de0,
        0xd4258cc55d970420,
        0x03aced26c8edfee1,
        0xf67eb42235d77d83,
        0x523c40dbcf9ab45c,
        0x627b415f9c35b26d,
        0xfacc45e48be55ed8,
        0x80d60af627aa651a,
        0x8c79848fd0e102ac,
        0x40c64a4e66bed5af,
        0x0329eab1f7942f0e,
        0x0c6e430ef9c4af3d,
    ],
    [
        0x9b7aeb7e75ccbdfb,
        0xb25e28c5f6749a95,
        0x8a7a8e4633b7d4ae,
        0xdb5203a8d9c1bd56,
        0xd2657265ed22df97,
        0xb51c56e18cf23c94,
        0xf4d394596c3d812d,
        0xd8e88f1a87cae0c2,
        0x789a2a48cf4d0fe3,
        0xb7feac2dfec38d60,
        0x81fdbd1c3b490ec3,
        0x4617adb7cc6979e1,
    ],
    [
        0x5865e5018f75244c,
        0xd02225fb01ec909f,
        0xca6b1af8b1f85c2a,
        0x44ce05ff88957166,
        0x8058994c5710c0c9,
        0x46d227c432f6b1ba,
        0xbe4b4a9003cb68e5,
        0x540b8b82730a99d1,
        0x1ecc8585e11dbbbf,
        0x72445345d9c3b691,
        0x647d24db13690a74,
        0x4429839ddefbadf5,
    ],
    [
        0x446ad8884709f4a9,
        0x2b7210e2ec3dabd8,
        0x83ccf19550e07b34,
        0x59500917789b3075,
        0x0fc01fd4eb085993,
        0xfb62d26f4903026b,
        0x2309cc9d6fe989bb,
        0x61609cbd144bd586,
        0x4b23d3a0de06610c,
        0xdddc2866d898f470,
        0x8733fc41400c5797,
        0x5a68c6fed0bc2716,
    ],
];

/// `G384_COMB[idx]` without branching on `idx` or using it as an address:
/// every entry is read and the match is selected under a mask.
pub fn ct_lookup_comb384(idx: u64) -> (U384, U384) {
    let mut x = U384_ZERO;
    let mut y = U384_ZERO;
    let mut i = 0;
    while i < 16 {
        let mask = ct_eq_u64(i as u64, idx);
        let e = &G384_COMB[i];
        x = ct_select_u384(&x, &[e[0], e[1], e[2], e[3], e[4], e[5]], mask);
        y = ct_select_u384(&y, &[e[6], e[7], e[8], e[9], e[10], e[11]], mask);
        i += 1;
    }
    (x, y)
}

/// Column `i` of the comb: bits `i`, `96+i`, `192+i` and `288+i` of `k`.
#[inline(always)]
pub fn comb384_index(k: &U384, i: u32) -> u64 {
    let bit = |b: u32| (k[(b >> 6) as usize] >> (b & 63)) & 1;
    bit(i) | (bit(96 + i) << 1) | (bit(192 + i) << 2) | (bit(288 + i) << 3)
}

/// One comb column: `2·acc + G384_COMB[idx]`, with `idx` from column `i`
/// of `k`. A zero column computes the addition anyway and keeps the
/// doubling under a mask, so every column costs the same.
pub fn comb384_column(acc: &Jacobian384, k: &U384, i: u32) -> Jacobian384 {
    let d = acc.double();
    let idx = comb384_index(k, i);
    let (qx, qy) = ct_lookup_comb384(idx);
    let sum = d.add_affine(&qx, &qy);
    ct_select_point384(&sum, &d, ct_eq_u64(idx, 0))
}

/// `table[idx]` without branching on `idx` or using it as an address.
pub fn ct_lookup_table384_16(table: &[Jacobian384; 16], idx: usize) -> Jacobian384 {
    let mut out = Jacobian384 {
        x: U384_ZERO,
        y: U384_ZERO,
        z: U384_ZERO,
    };
    let mut i = 0u64;
    while i < 16 {
        let mask = ct_eq_u64(i, idx as u64);
        let entry = &table[i as usize];
        out.x = ct_select_u384(&out.x, &entry.x, mask);
        out.y = ct_select_u384(&out.y, &entry.y, mask);
        out.z = ct_select_u384(&out.z, &entry.z, mask);
        i += 1;
    }
    out
}

// ============================================================================
// Resumable scalar multiplication: `k · G` by the comb and `k · P` by the
// fixed window, `bits_per_step` budget bits per call, then the Fermat
// inversion of the result's `z` behind it so the affine conversion of a
// secret result is stepped too.
//
// The comb is `G384_COMB`, four teeth 96 bits apart: one doubling and one
// mixed addition per column, 96 columns. The window walk is the one
// `p256.rs` documents on `scalar_mul_ct`: a sixteen-entry table `i · P`,
// built one entry per piece, then 96 nibbles of four doublings and one
// addition each with a scanning lookup. Constant-time in the scalar on the
// same terms. Budget: a nibble spends four bits, a column or a table entry
// one.
// ============================================================================

/// `k · G` by the comb, stepped.
pub struct CombMulState384 {
    pub r0: Jacobian384,
    pub k: U384,
    /// Next comb column (or, under `ScalarMulState384`, nibble), 95 down
    /// to 0; -1 = done.
    pub bit_index: i16,
    pub bits_per_step: u8,
    pub initialised: u8,
    pub inv_result: U384,
    pub inv_base: U384,
    pub inv_bit: u16,
    pub want_affine: u8,
}

pub const FERMAT384_BITS_PER_LADDER_BIT: u16 = 4;
pub const INV384_DONE: u16 = 384;

impl CombMulState384 {
    pub const fn empty() -> Self {
        Self {
            r0: Jacobian384::identity(),
            k: U384_ZERO,
            bit_index: -1,
            bits_per_step: 0,
            initialised: 0,
            inv_result: U384_ZERO,
            inv_base: U384_ZERO,
            inv_bit: 0,
            want_affine: 0,
        }
    }

    /// `k · G`. `bits_per_step == 0` runs the whole walk in one `step`.
    pub fn new_base(k: &U384, bits_per_step: u8) -> Self {
        Self {
            r0: Jacobian384::identity(),
            k: *k,
            bit_index: 95,
            bits_per_step,
            initialised: 1,
            inv_result: U384_ZERO,
            inv_base: U384_ZERO,
            inv_bit: 0,
            want_affine: 1,
        }
    }

    /// The caller converts the (public) result its own way.
    pub fn skip_affine(&mut self) {
        self.want_affine = 0;
    }

    pub fn is_initialised(&self) -> bool {
        self.initialised != 0
    }

    pub fn complete(&self) -> bool {
        self.initialised != 0
            && self.bit_index < 0
            && (self.want_affine == 0 || self.inv_bit >= INV384_DONE)
    }

    fn budget(&self) -> i16 {
        if self.bits_per_step == 0 {
            i16::MAX
        } else {
            self.bits_per_step as i16
        }
    }

    /// After the walk's last piece: the inversion starts from the result's
    /// `z`, in this call only in run-to-completion mode.
    fn walk_done(&mut self) {
        self.inv_base = self.r0.z;
        self.inv_result = fp384_one();
        self.inv_bit = 0;
        if self.bits_per_step == 0 {
            self.step_inverse();
        }
    }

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
            self.r0 = comb384_column(&self.r0, &self.k, self.bit_index as u32);
            self.bit_index -= 1;
            remaining -= 1;
        }
        if self.bit_index < 0 {
            self.walk_done();
        }
        self.complete()
    }

    pub fn step_inverse(&mut self) {
        if self.want_affine == 0 || self.inv_bit >= INV384_DONE {
            return;
        }
        let mut remaining: u16 = if self.bits_per_step == 0 {
            INV384_DONE
        } else {
            (self.bits_per_step as u16).saturating_mul(FERMAT384_BITS_PER_LADDER_BIT)
        };
        let (p_minus_2, _) = u384_sub(&P384, &[2, 0, 0, 0, 0, 0]);
        while remaining > 0 && self.inv_bit < INV384_DONE {
            let j = self.inv_bit as usize;
            if (p_minus_2[j >> 6] >> (j & 63)) & 1 == 1 {
                self.inv_result = fp384_mul(&self.inv_result, &self.inv_base);
            }
            self.inv_base = fp384_sqr(&self.inv_base);
            self.inv_bit += 1;
            remaining -= 1;
        }
    }

    /// The affine result in plain form, once `complete()`; `(0, 0)` for
    /// the identity.
    pub fn affine(&self) -> (U384, U384) {
        if self.r0.is_identity() {
            return (U384_ZERO, U384_ZERO);
        }
        let (x, y) = self.r0.to_affine_with(&self.inv_result);
        (fp384_from_mont(&x), fp384_from_mont(&y))
    }

    pub fn result(&self) -> Jacobian384 {
        self.r0
    }

    pub fn zeroise_scalar(&mut self) {
        zeroize_u384(&mut self.k);
        zeroize_u384(&mut self.inv_base);
        zeroize_u384(&mut self.inv_result);
    }
}

/// `k · P` by the fixed window, or `k · G` by the comb, stepped.
pub struct ScalarMulState384 {
    pub core: CombMulState384,
    /// `i · P` for the window walk; entries at and past `table_len` are
    /// not built yet. Unused by the comb.
    pub table: [Jacobian384; 16],
    pub table_len: u8,
    /// 1 for `k · G`: `core` walks the comb columns and `table` is unused.
    pub comb: u8,
}

impl ScalarMulState384 {
    pub const fn empty() -> Self {
        Self {
            core: CombMulState384::empty(),
            table: [Jacobian384::identity(); 16],
            table_len: 0,
            comb: 0,
        }
    }

    /// `k · P` for plain-form affine `P`. `bits_per_step == 0` runs the
    /// whole walk in one `step`.
    pub fn new(k: &U384, px: &U384, py: &U384, bits_per_step: u8) -> Self {
        let mut s = Self::empty();
        s.core = CombMulState384::new_base(k, bits_per_step);
        s.table[1] = Jacobian384::from_affine_mont(&fp384_to_mont(px), &fp384_to_mont(py));
        s.table_len = 2;
        s
    }

    pub fn new_base(k: &U384, bits_per_step: u8) -> Self {
        let mut s = Self::empty();
        s.core = CombMulState384::new_base(k, bits_per_step);
        s.comb = 1;
        s
    }

    /// The caller converts the (public) result its own way.
    pub fn skip_affine(&mut self) {
        self.core.skip_affine();
    }

    pub fn is_initialised(&self) -> bool {
        self.core.is_initialised()
    }

    pub fn complete(&self) -> bool {
        self.core.complete()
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
        let pt = ct_lookup_table384_16(&self.table, w);
        self.core.r0 = acc.add_jacobian(&pt);
        self.core.bit_index -= 1;
    }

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

    /// See `CombMulState384::affine`.
    pub fn affine(&self) -> (U384, U384) {
        self.core.affine()
    }

    pub fn result(&self) -> Jacobian384 {
        self.core.r0
    }

    pub fn zeroise_scalar(&mut self) {
        self.core.zeroise_scalar();
    }
}

// ============================================================================
// ECDH
// ============================================================================

/// Begin a key pair from 48 random bytes: the scalar (reduced into
/// `[1, n-1]`) and the comb walk for its public point.
pub fn ecdh384_keygen_init(
    random_bytes: &[u8; 48],
    bits_per_step: u8,
) -> ([u8; 48], ScalarMulState384) {
    let mut d = fn384_reduce(&u384_from_be(random_bytes));
    if u384_is_zero(&d) {
        d = U384_ONE;
    }
    (
        u384_to_be(&d),
        ScalarMulState384::new_base(&d, bits_per_step),
    )
}

/// The public key, `04 || x || y`, once the walk is complete.
pub fn ecdh384_keygen_finalise(state: &ScalarMulState384) -> Option<[u8; 97]> {
    if state.result().is_identity() {
        return None;
    }
    let (x, y) = state.affine();
    let mut out = [0u8; 97];
    out[0] = 0x04;
    out[1..49].copy_from_slice(&u384_to_be(&x));
    out[49..97].copy_from_slice(&u384_to_be(&y));
    Some(out)
}

/// Begin the agreement `d · Q` for the peer's encoded point `Q`, which
/// must be on the curve.
pub fn ecdh384_shared_secret_init(
    my_private: &[u8; 48],
    peer_pub: &[u8],
    bits_per_step: u8,
) -> Option<ScalarMulState384> {
    let d = p384_decode_private_scalar(my_private)?;
    let (qx, qy) = p384_decode_public_point(peer_pub)?;
    Some(ScalarMulState384::new(&d, &qx, &qy, bits_per_step))
}

/// The shared x-coordinate, once the walk is complete.
pub fn ecdh384_shared_secret_finalise(state: &ScalarMulState384) -> Option<[u8; 48]> {
    if state.result().is_identity() {
        return None;
    }
    let (x, _) = state.affine();
    Some(u384_to_be(&x))
}

/// One-shot key pair.
pub fn ecdh384_keygen(random_bytes: &[u8; 48]) -> ([u8; 48], [u8; 97]) {
    let (d, mut st) = ecdh384_keygen_init(random_bytes, 0);
    st.step();
    let pk = ecdh384_keygen_finalise(&st).unwrap_or([0u8; 97]);
    st.zeroise_scalar();
    (d, pk)
}

/// One-shot agreement.
pub fn ecdh384_shared_secret(my_private: &[u8; 48], peer_pub: &[u8]) -> Option<[u8; 48]> {
    let mut st = ecdh384_shared_secret_init(my_private, peer_pub, 0)?;
    st.step();
    let out = ecdh384_shared_secret_finalise(&st);
    st.zeroise_scalar();
    out
}

// ============================================================================
// ECDSA
// ============================================================================

/// The message hash as a scalar: the leftmost 384 bits, reduced mod n.
pub fn p384_hash_to_scalar(hash: &[u8]) -> U384 {
    let z = if hash.len() >= 48 {
        u384_from_be(&hash[..48])
    } else {
        let mut buf = [0u8; 48];
        buf[48 - hash.len()..].copy_from_slice(hash);
        u384_from_be(&buf)
    };
    fn384_reduce(&z)
}

/// RFC 6979 nonce with HMAC-SHA384, for a 48-byte private key and a
/// hash whose leftmost 384 bits are taken.
pub fn p384_rfc6979_nonce(private_key: &[u8; 48], hash: &[u8]) -> U384 {
    let h1 = u384_to_be(&p384_hash_to_scalar(hash));
    let mut v = [0x01u8; 48];
    let mut k = [0x00u8; 48];
    let mut msg = [0u8; 48 + 1 + 48 + 48];
    msg[..48].copy_from_slice(&v);
    msg[48] = 0x00;
    msg[49..97].copy_from_slice(private_key);
    msg[97..145].copy_from_slice(&h1);
    let mut tmp = [0u8; 48];
    hmac(HashAlg::Sha384, &k, &msg, &mut tmp);
    k = tmp;
    hmac(HashAlg::Sha384, &k, &v, &mut tmp);
    v = tmp;
    msg[..48].copy_from_slice(&v);
    msg[48] = 0x01;
    hmac(HashAlg::Sha384, &k, &msg, &mut tmp);
    k = tmp;
    hmac(HashAlg::Sha384, &k, &v, &mut tmp);
    v = tmp;
    loop {
        hmac(HashAlg::Sha384, &k, &v, &mut tmp);
        v = tmp;
        let candidate = u384_from_be(&v);
        if !u384_is_zero(&candidate) && u384_gte(&candidate, &N384) == 0 {
            zeroize(&mut k);
            return candidate;
        }
        let mut again = [0u8; 49];
        again[..48].copy_from_slice(&v);
        hmac(HashAlg::Sha384, &k, &again, &mut tmp);
        k = tmp;
        hmac(HashAlg::Sha384, &k, &v, &mut tmp);
        v = tmp;
    }
}

pub struct Ecdsa384SignState {
    pub scalar_mul: CombMulState384,
    pub d: U384,
    pub k: U384,
    pub z: U384,
    pub initialised: u8,
}

impl Ecdsa384SignState {
    pub const fn empty() -> Self {
        Self {
            scalar_mul: CombMulState384::empty(),
            d: U384_ZERO,
            k: U384_ZERO,
            z: U384_ZERO,
            initialised: 0,
        }
    }

    pub fn is_initialised(&self) -> bool {
        self.initialised != 0
    }

    pub fn zeroise_secrets(&mut self) {
        zeroize_u384(&mut self.k);
        zeroize_u384(&mut self.d);
        self.scalar_mul.zeroise_scalar();
    }
}

/// Begin a signature: the nonce and the comb walk for `k · G`.
pub fn ecdsa384_sign_init(
    private_key: &[u8; 48],
    hash: &[u8],
    bits_per_step: u8,
) -> Option<Ecdsa384SignState> {
    let d = p384_decode_private_scalar(private_key)?;
    let k = p384_rfc6979_nonce(private_key, hash);
    let z = p384_hash_to_scalar(hash);
    Some(Ecdsa384SignState {
        scalar_mul: CombMulState384::new_base(&k, bits_per_step),
        d,
        k,
        z,
        initialised: 1,
    })
}

/// `r || s` (96 bytes, low-s) once the walk is complete. Secrets are
/// scrubbed before returning.
pub fn ecdsa384_sign_finalise(mut state: Ecdsa384SignState) -> [u8; 96] {
    let (rx, _) = state.scalar_mul.affine();
    let r = fn384_reduce(&rx);
    let k_inv = fn384_inv(&state.k);
    let rd = fn384_mul_plain(&r, &state.d);
    let z_rd = fn384_add(&state.z, &rd);
    let mut s = fn384_mul_plain(&k_inv, &z_rd);
    if u384_gte(&s, &N384_HALF) != 0 {
        s = u384_sub(&N384, &s).0;
    }
    state.zeroise_secrets();
    let mut sig = [0u8; 96];
    sig[..48].copy_from_slice(&u384_to_be(&r));
    sig[48..].copy_from_slice(&u384_to_be(&s));
    sig
}

/// One-shot deterministic signature.
pub fn ecdsa384_sign(private_key: &[u8; 48], hash: &[u8]) -> Option<[u8; 96]> {
    let mut st = ecdsa384_sign_init(private_key, hash, 0)?;
    st.scalar_mul.step();
    Some(ecdsa384_sign_finalise(st))
}

/// A verification in flight: `u1 · G + u2 · Q` as one interleaved
/// fixed-window walk, `bits_per_step` scalar bits per `step` (four a
/// nibble, one a table entry). Every input is public, so the walk is
/// VARIABLE-TIME: the table of `i · Q` is indexed directly and a zero
/// nibble adds nothing. Each of the 96 nibbles costs four doublings and at
/// most two additions, one from the `Q` table and one mixed addition from
/// `G384_WINDOW`. The walk's accumulator is registers 0, 1, 2 of the
/// metered verification's register file.
pub struct Ecdsa384VerifyJob {
    /// `i · Q`; entries at and past `table_len` are not built yet.
    pub table: [Jacobian384; 16],
    pub table_len: u8,
    pub u1: U384,
    pub u2: U384,
    pub r: U384,
    /// Next nibble, 95 down to 0; -1 once walked.
    pub window: i16,
    pub bits_per_step: u8,
    pub initialised: u8,
    /// Under [`advance`](Self::advance): where the metered verification
    /// stands (`V384_*`), which of a nibble's six programs is next (four
    /// doublings, the `Q` addition, the `G` addition), the next operation
    /// of the program under way, the next bit of an inversion, and the
    /// register file the programs run on.
    phase: u8,
    half: u8,
    pc: u8,
    fermat_bit: u16,
    /// The point an addition takes: a table entry, or from `P384_OTHER_G`
    /// on a `G384_WINDOW` entry.
    other: u8,
    regs: [U384; P384_NREG],
}

impl Ecdsa384VerifyJob {
    pub const fn empty() -> Self {
        let id = Jacobian384::identity();
        let mut regs = [U384_ZERO; P384_NREG];
        regs[1] = id.y;
        Self {
            table: [Jacobian384::identity(); 16],
            table_len: 0,
            u1: U384_ZERO,
            u2: U384_ZERO,
            r: U384_ZERO,
            window: -1,
            bits_per_step: 0,
            initialised: 0,
            phase: V384_IDLE,
            half: 0,
            pc: 0,
            fermat_bit: 0,
            other: 0,
            regs,
        }
    }

    pub fn is_initialised(&self) -> bool {
        self.initialised != 0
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
            let mut acc = self.acc_point().double().double().double().double();
            if w2 != 0 {
                acc = acc.add_jacobian(&self.table[w2]);
            }
            if w1 != 0 {
                let e = &G384_WINDOW[w1];
                acc = acc.add_affine(
                    &[e[0], e[1], e[2], e[3], e[4], e[5]],
                    &[e[6], e[7], e[8], e[9], e[10], e[11]],
                );
            }
            self.load_acc(&acc);
            self.window -= 1;
            remaining -= 4;
        }
        self.complete()
    }

    pub fn complete(&self) -> bool {
        self.initialised != 0 && self.window < 0
    }
}

/// Begin verifying `sig` (raw `r || s`) over `hash` under `pub_key`.
pub fn ecdsa384_verify_init(
    pub_key: &[u8],
    hash: &[u8],
    sig: &[u8],
    bits_per_step: u8,
) -> Option<Ecdsa384VerifyJob> {
    if sig.len() < 96 {
        return None;
    }
    let (qx, qy) = p384_decode_public_point(pub_key)?;
    let r = u384_from_be(&sig[..48]);
    let s = u384_from_be(&sig[48..96]);
    if u384_is_zero(&r) || u384_is_zero(&s) || u384_gte(&r, &N384) != 0 || u384_gte(&s, &N384) != 0
    {
        return None;
    }
    let z = p384_hash_to_scalar(hash);
    let s_inv = u384_inv_vartime(&s, &N384);
    let u1 = fn384_mul_plain(&z, &s_inv);
    let u2 = fn384_mul_plain(&r, &s_inv);
    let mut job = Ecdsa384VerifyJob::empty();
    job.table[1] = Jacobian384::from_affine_mont(&fp384_to_mont(&qx), &fp384_to_mont(&qy));
    job.table_len = 2;
    job.u1 = u1;
    job.u2 = u2;
    job.r = r;
    job.window = 95;
    job.bits_per_step = bits_per_step;
    job.initialised = 1;
    Some(job)
}

/// Whether the completed job's signature verifies.
pub fn ecdsa384_verify_finalise(job: &Ecdsa384VerifyJob) -> bool {
    if !job.complete() {
        return false;
    }
    let sum = job.acc_point();
    if sum.is_identity() {
        return false;
    }
    let (rx, _) = sum.to_affine_vartime();
    fn384_reduce(&fp384_from_mont(&rx)) == job.r
}

/// One-shot verification of a raw `r || s` signature.
pub fn ecdsa384_verify(pub_key: &[u8], hash: &[u8], sig: &[u8]) -> bool {
    let Some(mut job) = ecdsa384_verify_init(pub_key, hash, sig, 0) else {
        return false;
    };
    while !job.step() {}
    ecdsa384_verify_finalise(&job)
}

// ============================================================================
// Paced verification: the same arithmetic as `ecdsa384_verify`, cut into
// units of a fixed price for a `crate::crypto::pace::Meter`.
//
// Every point operation and every scalar product is a program of field
// operations (`[kind, dst, a, b]`) over a register file; a unit runs the
// next `p384_cost::CHUNK_MULS` Montgomery multiplications of a program and
// the additions between them. The inversions of `s` mod n and of the
// walk's `z` mod p are Fermat's, `p384_cost::FERMAT_BITS` exponent bits a
// unit, in place of the whole-computation verifier's binary Euclid; both
// yield the one inverse, so the verdicts agree. Every program, exponent
// and walk length is a public constant, and a zero nibble's addition is
// still charged its units, so the schedule depends on the budget alone.
// ============================================================================

/// What one unit of a paced P-384 verification costs, in instructions of
/// the module build (opt-level 2, one codegen unit, ROPI) on the RP2350's
/// Cortex-M33 or, on Armv6-M, the RP2040's Cortex-M0+: an upper bound on
/// what the unit executes as measured under QEMU `-icount`, within 10% of
/// it.
pub mod p384_cost {
    #[cfg(not(all(target_arch = "arm", not(target_has_atomic = "ptr"))))]
    mod figures {
        /// Montgomery multiplications a program unit runs at most.
        pub const CHUNK_MULS: u8 = 4;
        /// A program unit: `CHUNK_MULS` multiplications, the additions
        /// between them, and a point's selection or store.
        pub const CHUNK: u32 = 14_500;
        /// Exponent bits a Fermat unit runs, a squaring and at most one
        /// product each.
        pub const FERMAT_BITS: u16 = 3;
        /// `FERMAT_BITS` bits of an inversion, mod n or mod p.
        pub const FERMAT: u32 = 14_200;
        /// A unit of a signature's nonce: one SHA-384 compression of its
        /// HMAC-DRBG and the block it is built from.
        pub const SIGN_HASH: u32 = 15_400;
        /// A program unit of a signature: `CHUNK_MULS` multiplications and
        /// the additions between them, with a column's comb index and
        /// scanning entry read, or its outcome chosen under masks.
        pub const SIGN_CHUNK: u32 = 13_600;
    }
    /// On Armv6-M a Fermat bit (a squaring and a product) and a
    /// verification's single-multiplication unit are each dearer than a
    /// call's budget at the RP2040's step deadline, so these figures bound
    /// the units but no RP2040 caller can meet them: the RP2040 verifies
    /// and signs P-384 nowhere.
    #[cfg(all(target_arch = "arm", not(target_has_atomic = "ptr")))]
    mod figures {
        pub const CHUNK_MULS: u8 = 1;
        pub const CHUNK: u32 = 42_600;
        pub const FERMAT_BITS: u16 = 1;
        pub const FERMAT: u32 = 42_300;
        pub const SIGN_HASH: u32 = 21_800;
        pub const SIGN_CHUNK: u32 = 25_800;
    }
    pub use figures::*;

    /// The dearest unit of a verification.
    pub const VERIFY_MAX_UNIT: u32 = if CHUNK > FERMAT { CHUNK } else { FERMAT };
    /// The dearest unit of a signature (`Ecdsa384SignJob`).
    pub const SIGN_MAX_UNIT: u32 = {
        let m = if SIGN_CHUNK > FERMAT {
            SIGN_CHUNK
        } else {
            FERMAT
        };
        if SIGN_HASH > m {
            SIGN_HASH
        } else {
            m
        }
    };
}

/// A field operation: `[kind, dst, a, b]`. Operands below `P384_NREG` are
/// registers; the rest name the constants `P384_K_*` and the job's own
/// fields `P384_F_*`.
type P384Op = [u8; 4];

const OP_MULP: u8 = 0;
const OP_MULN: u8 = 1;
const OP_ADDP: u8 = 2;
const OP_SUBP: u8 = 3;
const OP_MOV: u8 = 4;

const P384_NREG: usize = 15;
/// `R² mod p`, `R² mod n`, 1, `b`, and `R` mod p and mod n (1 in either
/// Montgomery form).
const P384_K_R2P: u8 = 32;
const P384_K_R2N: u8 = 33;
const P384_K_ONE: u8 = 34;
const P384_K_B: u8 = 35;
const P384_K_R1P: u8 = 36;
const P384_K_R1N: u8 = 37;
/// The point an addition takes (`other`: a table entry, or a `G`
/// window entry, affine, whose `z` reads as `R mod p`), and the scalar
/// fields `u1`, `u2` and `r`.
const P384_F_X: u8 = 40;
const P384_F_Y: u8 = 41;
const P384_F_Z: u8 = 42;
const P384_F_U1: u8 = 43;
const P384_F_U2: u8 = 44;
const P384_F_R: u8 = 45;

/// `R mod m` for a modulus above `2^383`: `2^384 - m`.
const fn p384_r_mod(m: &U384) -> U384 {
    let mut r = [0u64; 6];
    let mut carry = 1u64;
    let mut i = 0;
    while i < 6 {
        let (v, c) = (!m[i]).overflowing_add(carry);
        r[i] = v;
        carry = c as u64;
        i += 1;
    }
    r
}

const P384_R1P: U384 = p384_r_mod(&P384);
const P384_R1N: U384 = p384_r_mod(&N384);

/// Where an inversion keeps `a·R` and the product, from `R`.
const P384_FB: usize = 8;
const P384_FR: usize = 9;

const fn mulp(d: u8, a: u8, b: u8) -> P384Op {
    [OP_MULP, d, a, b]
}
const fn muln(d: u8, a: u8, b: u8) -> P384Op {
    [OP_MULN, d, a, b]
}
const fn addp(d: u8, a: u8, b: u8) -> P384Op {
    [OP_ADDP, d, a, b]
}
const fn subp(d: u8, a: u8, b: u8) -> P384Op {
    [OP_SUBP, d, a, b]
}
const fn mov(d: u8, a: u8) -> P384Op {
    [OP_MOV, d, a, 0]
}

/// `Jacobian384::double` of registers 0, 1, 2 with temporaries from `t`:
/// the result's `x`, `y`, `z` in `t + 3`, `t + 2`, `t + 4`.
const fn dbl_ops(t: u8) -> [P384Op; 23] {
    let (a, b, c, d, e) = (t, t + 1, t + 2, t + 3, t + 4);
    [
        mulp(a, 1, 1),
        mulp(b, 0, 0),
        addp(c, b, b),
        addp(b, c, b),
        mulp(c, 2, 2),
        mulp(c, c, c),
        addp(d, c, c),
        addp(c, d, c),
        subp(b, b, c),
        mulp(c, 0, a),
        addp(c, c, c),
        addp(c, c, c),
        mulp(d, b, b),
        addp(e, c, c),
        subp(d, d, e),
        addp(a, a, a),
        mulp(a, a, a),
        addp(a, a, a),
        subp(c, c, d),
        mulp(c, b, c),
        subp(c, c, a),
        addp(e, 1, 1),
        mulp(e, e, 2),
    ]
}

/// Temporaries of the doubling an addition computes for `P + P`; the
/// doubled point lands in 13, 12, 14.
const P384_DBL_T: u8 = 10;

const fn dbl_in_place() -> [P384Op; 26] {
    let d = dbl_ops(3);
    let mut p = [[0u8; 4]; 26];
    let mut i = 0;
    while i < 23 {
        p[i] = d[i];
        i += 1;
    }
    p[23] = mov(0, 6);
    p[24] = mov(1, 5);
    p[25] = mov(2, 7);
    p
}

/// `Jacobian384::add_jacobian` of registers 0..3 and `other`: the generic
/// sum in 7, 5, 9 with `h` in 6 and `r` in 3, then the doubling of the
/// first point.
const fn addj_ops() -> [P384Op; 46] {
    let (x2, y2, z2) = (P384_F_X, P384_F_Y, P384_F_Z);
    let head: [P384Op; 23] = [
        mulp(3, 2, 2),
        mulp(4, z2, z2),
        mulp(5, 0, 4),
        mulp(6, x2, 3),
        mulp(4, z2, 4),
        mulp(4, 1, 4),
        mulp(3, 2, 3),
        mulp(3, y2, 3),
        subp(6, 6, 5),
        subp(3, 3, 4),
        mulp(7, 6, 6),
        mulp(8, 6, 7),
        mulp(5, 5, 7),
        mulp(7, 3, 3),
        subp(7, 7, 8),
        addp(9, 5, 5),
        subp(7, 7, 9),
        subp(5, 5, 7),
        mulp(5, 3, 5),
        mulp(8, 4, 8),
        subp(5, 5, 8),
        mulp(9, 2, z2),
        mulp(9, 9, 6),
    ];
    let d = dbl_ops(P384_DBL_T);
    let mut p = [[0u8; 4]; 46];
    let mut i = 0;
    while i < 23 {
        p[i] = head[i];
        i += 1;
    }
    while i < 46 {
        p[i] = d[i - 23];
        i += 1;
    }
    p
}

/// `Jacobian384::add_affine` of registers 0..3 and the affine `other`:
/// the generic sum in 7, 5, 8 with `h` in 4 and `r` in 3, then the
/// doubling of the first point.
const fn adda_ops() -> [P384Op; 41] {
    let (qx, qy) = (P384_F_X, P384_F_Y);
    let head: [P384Op; 18] = [
        mulp(3, 2, 2),
        mulp(4, qx, 3),
        mulp(3, 2, 3),
        mulp(3, qy, 3),
        subp(4, 4, 0),
        subp(3, 3, 1),
        mulp(5, 4, 4),
        mulp(6, 4, 5),
        mulp(5, 0, 5),
        mulp(7, 3, 3),
        subp(7, 7, 6),
        addp(8, 5, 5),
        subp(7, 7, 8),
        subp(5, 5, 7),
        mulp(5, 3, 5),
        mulp(6, 1, 6),
        subp(5, 5, 6),
        mulp(8, 2, 4),
    ];
    let d = dbl_ops(P384_DBL_T);
    let mut p = [[0u8; 4]; 41];
    let mut i = 0;
    while i < 18 {
        p[i] = head[i];
        i += 1;
    }
    while i < 41 {
        p[i] = d[i - 18];
        i += 1;
    }
    p
}

static P384_DBL: [P384Op; 26] = dbl_in_place();
static P384_ADDJ: [P384Op; 46] = addj_ops();
static P384_ADDA: [P384Op; 41] = adda_ops();

/// The curve check of the plain `other` (table entry 1): the left side
/// in 3, the right in 4, the point's Montgomery `x`, `y` in 0, 1; and the
/// start of the inversion of plain `s` (`u2`) mod n.
static P384_CHECK: [P384Op; 12] = [
    mulp(0, P384_F_X, P384_K_R2P),
    mulp(1, P384_F_Y, P384_K_R2P),
    mulp(3, 1, 1),
    mulp(4, 0, 0),
    mulp(4, 4, 0),
    addp(5, 0, 0),
    addp(5, 5, 0),
    subp(4, 4, 5),
    mulp(5, P384_K_B, P384_K_R2P),
    addp(4, 4, 5),
    muln(P384_FB as u8, P384_F_U2, P384_K_R2N),
    mov(P384_FR as u8, P384_K_R1N),
];

/// `u2 = r·w` into 3 and `u1 = z·w` into 4, plain, from `w = s⁻¹·R` mod
/// n and `z` in `u1`.
static P384_SCALARS: [P384Op; 6] = [
    muln(3, P384_F_R, P384_K_R2N),
    muln(3, 3, P384_FR as u8),
    muln(3, 3, P384_K_ONE),
    muln(4, P384_F_U1, P384_K_R2N),
    muln(4, 4, P384_FR as u8),
    muln(4, 4, P384_K_ONE),
];

/// The walk's affine `x`, plain, into 3, from `z⁻¹` and `X` in 0.
static P384_OUT: [P384Op; 3] = [
    mulp(3, P384_FR as u8, P384_FR as u8),
    mulp(3, 0, 3),
    mulp(3, 3, P384_K_ONE),
];

const PROG_CHECK: u8 = 0;
const PROG_SCALARS: u8 = 1;
const PROG_DBL: u8 = 2;
const PROG_ADDJ: u8 = 3;
const PROG_ADDA: u8 = 4;
const PROG_OUT: u8 = 5;

fn p384_op(prog: u8, pc: u8) -> Option<P384Op> {
    let i = pc as usize;
    match prog {
        PROG_CHECK => P384_CHECK.get(i).copied(),
        PROG_SCALARS => P384_SCALARS.get(i).copied(),
        PROG_DBL => P384_DBL.get(i).copied(),
        PROG_ADDJ => P384_ADDJ.get(i).copied(),
        PROG_ADDA => P384_ADDA.get(i).copied(),
        _ => P384_OUT.get(i).copied(),
    }
}

/// What an [`Ecdsa384VerifyJob::advance`] call came to.
pub enum Verify384Step {
    /// More units remain.
    Pending,
    /// Whether the signature verifies. The job stands idle.
    Done(bool),
}

const V384_IDLE: u8 = 0;
const V384_CHECK: u8 = 1;
const V384_FERMAT_N: u8 = 2;
const V384_SCALARS: u8 = 3;
const V384_TABLE: u8 = 4;
const V384_WALK: u8 = 5;
const V384_FERMAT_P: u8 = 6;
const V384_OUT: u8 = 7;

impl Ecdsa384VerifyJob {
    /// Begin verifying `sig` (raw `r || s`) over `hash` under `pub_key`,
    /// metered: the encodings and the ranges of the coordinates, `r` and
    /// `s` are checked here, everything else is a unit that
    /// [`advance`](Self::advance) runs, the curve check of the point
    /// first. Admits exactly what [`ecdsa384_verify_init`] admits. Written
    /// in place: the job is too large to build beside itself on a module's
    /// stack. False for an input refused here; the job then stands idle.
    pub fn begin(&mut self, pub_key: &[u8], hash: &[u8], sig: &[u8]) -> bool {
        self.zeroise();
        if sig.len() < 96 {
            return false;
        }
        let Some((qx, qy)) = p384_decode_public_coordinates(pub_key) else {
            return false;
        };
        let r = u384_from_be(&sig[..48]);
        let s = u384_from_be(&sig[48..96]);
        if u384_is_zero(&r)
            || u384_is_zero(&s)
            || u384_gte(&r, &N384) != 0
            || u384_gte(&s, &N384) != 0
        {
            return false;
        }
        // Until the scalars: `u1` holds `z`, `u2` holds `s`, and table
        // entry 1 the plain point.
        self.u1 = p384_hash_to_scalar(hash);
        self.u2 = s;
        self.r = r;
        self.table[1] = Jacobian384 {
            x: qx,
            y: qy,
            z: U384_ZERO,
        };
        self.other = 1;
        self.phase = V384_CHECK;
        true
    }

    /// Whether a metered verification is under way.
    pub fn is_active(&self) -> bool {
        self.phase != V384_IDLE
    }

    /// The figure of the unit [`advance`](Self::advance) runs next: 0 when
    /// idle.
    pub fn next_unit_cost(&self) -> u32 {
        match self.phase {
            V384_IDLE => 0,
            V384_FERMAT_N | V384_FERMAT_P => p384_cost::FERMAT,
            _ => p384_cost::CHUNK,
        }
    }

    /// Run units of the verification while `meter` allows. Every unit of a
    /// kind is priced the same whatever the inputs; a zero nibble's
    /// addition is stepped over but its units are still spent, so the
    /// schedule is fixed.
    pub fn advance(&mut self, meter: &mut crate::crypto::pace::Meter) -> Verify384Step {
        while self.phase != V384_IDLE {
            if !meter.take(self.next_unit_cost()) {
                break;
            }
            if let Some(verdict) = self.unit() {
                self.zeroise();
                return Verify384Step::Done(verdict);
            }
        }
        Verify384Step::Pending
    }

    /// One unit; the verdict once there is one.
    fn unit(&mut self) -> Option<bool> {
        match self.phase {
            V384_CHECK => {
                if self.chunk(PROG_CHECK, true) {
                    if self.regs[3] != self.regs[4] {
                        return Some(false);
                    }
                    self.table[1] = Jacobian384 {
                        x: self.regs[0],
                        y: self.regs[1],
                        z: P384_R1P,
                    };
                    self.table_len = 2;
                    self.fermat_bit = 0;
                    self.phase = V384_FERMAT_N;
                }
            }
            V384_FERMAT_N => {
                if self.fermat(&N384, true) {
                    self.phase = V384_SCALARS;
                }
            }
            V384_SCALARS => {
                if self.chunk(PROG_SCALARS, true) {
                    self.u2 = self.regs[3];
                    self.u1 = self.regs[4];
                    self.window = 95;
                    self.phase = V384_TABLE;
                }
            }
            V384_TABLE => {
                let i = self.table_len as usize;
                let odd = i & 1 == 1;
                if self.pc == 0 {
                    let from = if odd { i - 1 } else { i / 2 };
                    if let Some(p) = self.table.get(from).copied() {
                        self.load_acc(&p);
                    }
                    self.other = 1;
                }
                let done = if odd {
                    self.chunk(PROG_ADDJ, true) && {
                        self.select_jacobian();
                        true
                    }
                } else {
                    self.chunk(PROG_DBL, true)
                };
                if done {
                    let p = self.acc_point();
                    if let Some(slot) = self.table.get_mut(i) {
                        *slot = p;
                    }
                    self.table_len += 1;
                    if self.table_len >= 16 {
                        self.load_acc(&Jacobian384::identity());
                        self.half = 0;
                        self.phase = V384_WALK;
                    }
                }
            }
            V384_WALK => return self.walk_unit(),
            V384_FERMAT_P => {
                if self.fermat(&P384, false) {
                    self.phase = V384_OUT;
                }
            }
            _ => {
                if self.chunk(PROG_OUT, true) {
                    return Some(fn384_reduce(&self.regs[3]) == self.r);
                }
            }
        }
        None
    }

    /// A unit of the walk: of a nibble's four doublings, its addition of
    /// `u2`'s nibble times `Q`, then of `u1`'s times `G`.
    fn walk_unit(&mut self) -> Option<bool> {
        let bit_pos = (self.window as u32) * 4;
        let (limb, off) = ((bit_pos / 64) as usize, bit_pos % 64);
        let nibble = |k: &U384| (k.get(limb).copied().unwrap_or(0) >> off) as u8 & 0xF;
        let done = match self.half {
            0..=3 => self.chunk(PROG_DBL, true),
            4 => {
                let w2 = nibble(&self.u2);
                self.other = w2;
                self.chunk(PROG_ADDJ, w2 != 0) && {
                    if w2 != 0 {
                        self.select_jacobian();
                    }
                    true
                }
            }
            _ => {
                let w1 = nibble(&self.u1);
                self.other = P384_OTHER_G + w1;
                self.chunk(PROG_ADDA, w1 != 0) && {
                    if w1 != 0 {
                        self.select_affine();
                    }
                    true
                }
            }
        };
        if !done {
            return None;
        }
        if self.half < 5 {
            self.half += 1;
            return None;
        }
        self.half = 0;
        self.window -= 1;
        if self.window >= 0 {
            return None;
        }
        if u384_is_zero(&self.regs[2]) {
            return Some(false);
        }
        self.regs[P384_FB] = self.regs[2];
        self.regs[P384_FR] = P384_R1P;
        self.fermat_bit = 0;
        self.phase = V384_FERMAT_P;
        None
    }

    /// The next unit of program `prog`, its operations run when `live`
    /// and only stepped over otherwise; true once the program has ended.
    fn chunk(&mut self, prog: u8, live: bool) -> bool {
        let mut muls = 0u8;
        loop {
            let Some(op) = p384_op(prog, self.pc) else {
                self.pc = 0;
                return true;
            };
            if op[0] <= OP_MULN {
                if muls >= p384_cost::CHUNK_MULS {
                    return false;
                }
                muls += 1;
            }
            if live {
                self.exec(op);
            }
            self.pc += 1;
        }
    }

    /// Coordinate `c` (0 `x`, 1 `y`, 2 `z`) of the point an addition
    /// takes.
    fn other_coord(&self, c: u8) -> U384 {
        let i = self.other as usize;
        if self.other < P384_OTHER_G {
            let p = self
                .table
                .get(i)
                .copied()
                .unwrap_or(Jacobian384::identity());
            return match c {
                0 => p.x,
                1 => p.y,
                _ => p.z,
            };
        }
        let Some(e) = G384_WINDOW.get(i - P384_OTHER_G as usize) else {
            return U384_ZERO;
        };
        match c {
            0 => [e[0], e[1], e[2], e[3], e[4], e[5]],
            1 => [e[6], e[7], e[8], e[9], e[10], e[11]],
            _ => P384_R1P,
        }
    }

    fn operand(&self, i: u8) -> U384 {
        match i {
            P384_K_R2P => P384_R2,
            P384_K_R2N => N384_R2,
            P384_K_ONE => U384_ONE,
            P384_K_B => B384,
            P384_K_R1P => P384_R1P,
            P384_K_R1N => P384_R1N,
            P384_F_X => self.other_coord(0),
            P384_F_Y => self.other_coord(1),
            P384_F_Z => self.other_coord(2),
            P384_F_U1 => self.u1,
            P384_F_U2 => self.u2,
            P384_F_R => self.r,
            _ => self.regs.get(i as usize).copied().unwrap_or(U384_ZERO),
        }
    }

    fn exec(&mut self, op: P384Op) {
        let a = self.operand(op[2]);
        let b = self.operand(op[3]);
        let v = match op[0] {
            OP_MULP => fp384_mul(&a, &b),
            OP_MULN => fn384_mul(&a, &b),
            OP_ADDP => fp384_add(&a, &b),
            OP_SUBP => fp384_sub(&a, &b),
            _ => a,
        };
        if let Some(slot) = self.regs.get_mut(op[1] as usize) {
            *slot = v;
        }
    }

    /// `FERMAT_BITS` bits of `a^(m-2)`, mod n when `mod_n` and mod p
    /// otherwise, Montgomery form throughout; true once all 384 have run.
    fn fermat(&mut self, m: &U384, mod_n: bool) -> bool {
        let (e, _) = u384_sub(m, &[2, 0, 0, 0, 0, 0]);
        let mut left = p384_cost::FERMAT_BITS;
        while left > 0 && self.fermat_bit < INV384_DONE {
            let j = self.fermat_bit as usize;
            let (r, b) = (self.regs[P384_FR], self.regs[P384_FB]);
            if (e.get(j >> 6).copied().unwrap_or(0) >> (j & 63)) & 1 == 1 {
                self.regs[P384_FR] = if mod_n {
                    fn384_mul(&r, &b)
                } else {
                    fp384_mul(&r, &b)
                };
            }
            self.regs[P384_FB] = if mod_n {
                fn384_mul(&b, &b)
            } else {
                fp384_sqr(&b)
            };
            self.fermat_bit += 1;
            left -= 1;
        }
        self.fermat_bit >= INV384_DONE
    }

    fn load_acc(&mut self, p: &Jacobian384) {
        self.regs[0] = p.x;
        self.regs[1] = p.y;
        self.regs[2] = p.z;
    }

    fn acc_point(&self) -> Jacobian384 {
        self.reg_point(0, 1, 2)
    }

    fn reg_point(&self, x: usize, y: usize, z: usize) -> Jacobian384 {
        let reg = |i: usize| self.regs.get(i).copied().unwrap_or(U384_ZERO);
        Jacobian384 {
            x: reg(x),
            y: reg(y),
            z: reg(z),
        }
    }

    fn doubled(&self) -> Jacobian384 {
        let d = P384_DBL_T as usize;
        self.reg_point(d + 3, d + 2, d + 4)
    }

    /// `add_jacobian`'s outcome into 0, 1, 2, its cases taken in its
    /// order of precedence.
    fn select_jacobian(&mut self) {
        let out = if u384_is_zero(&self.other_coord(2)) {
            self.acc_point()
        } else if u384_is_zero(&self.regs[2]) {
            Jacobian384 {
                x: self.other_coord(0),
                y: self.other_coord(1),
                z: self.other_coord(2),
            }
        } else if u384_is_zero(&self.regs[6]) {
            if u384_is_zero(&self.regs[3]) {
                self.doubled()
            } else {
                Jacobian384::identity()
            }
        } else {
            self.reg_point(7, 5, 9)
        };
        self.load_acc(&out);
    }

    /// `add_affine`'s outcome into 0, 1, 2, its cases taken in its order
    /// of precedence.
    fn select_affine(&mut self) {
        let out = if u384_is_zero(&self.regs[2]) {
            Jacobian384::from_affine_mont(&self.other_coord(0), &self.other_coord(1))
        } else if u384_is_zero(&self.regs[4]) {
            if u384_is_zero(&self.regs[3]) {
                self.doubled()
            } else {
                Jacobian384::identity()
            }
        } else {
            self.reg_point(7, 5, 8)
        };
        self.load_acc(&out);
    }

    /// Stand idle. Every input of a verification is public, so nothing
    /// needs wiping; the registers and the table are left to be
    /// overwritten.
    pub fn zeroise(&mut self) {
        self.phase = V384_IDLE;
        self.half = 0;
        self.pc = 0;
        self.fermat_bit = 0;
        self.other = 0;
        self.initialised = 0;
        self.window = -1;
        self.table_len = 0;
        self.load_acc(&Jacobian384::identity());
    }
}

// ============================================================================
// The metered signature: `Ecdsa384SignJob` computes what `ecdsa384_sign`
// computes, in units a step's meter prices. The RFC 6979 nonce runs one
// SHA-384 compression a unit; the comb walk runs each column's doubling
// and mixed addition as programs of the verification's register machine,
// at most `CHUNK_MULS` multiplications a unit, every operation live and
// every outcome of the addition computed and chosen under masks
// (`comb384_column`'s terms); then the Fermat inversions of `z` mod p and
// of `k` mod n, `FERMAT_BITS` bits a unit, and `s` as a program. Every
// value is the canonical residue the whole signer computes, so the
// signature is byte for byte `ecdsa384_sign`'s.
// ============================================================================

/// What an [`Ecdsa384SignJob::advance`] call came to.
pub enum Sign384Step {
    /// More units remain.
    Pending,
    /// The signature, `r || s`, low-s. The job stands idle and wiped.
    Done([u8; 96]),
}

const S384_IDLE: u8 = 0;
const S384_NONCE: u8 = 1;
const S384_WALK: u8 = 2;
const S384_FERMAT_P: u8 = 3;
const S384_OUT: u8 = 4;
const S384_FERMAT_N: u8 = 5;
const S384_S: u8 = 6;

/// The HMACs of the nonce, RFC 6979 3.2 steps d. to h.: `K` and `V` under
/// separator 0x00, again under 0x01, the candidate's `V`, and the retry's
/// `K` and `V`.
const D384_K0: u8 = 0;
const D384_V0: u8 = 1;
const D384_K1: u8 = 2;
const D384_V1: u8 = 3;
const D384_CAND: u8 = 4;
const D384_RETRY_K: u8 = 5;
const D384_RETRY_V: u8 = 6;

/// The scalar fields of the signature's programs: `d`, `z`, `r` and `k`.
const S384_F_D: u8 = P384_F_U1;
const S384_F_Z: u8 = P384_F_U2;
const S384_F_K: u8 = 46;

/// `a + b mod n`, plain form: the signature's one addition mod n.
const OP_ADDN: u8 = 5;

const fn addn(d: u8, a: u8, b: u8) -> P384Op {
    [OP_ADDN, d, a, b]
}

/// The walk's affine `x`, plain, into 3, from `z⁻¹` and `X` in 0; then
/// the start of the inversion of `k` mod n.
static S384_OUT_OPS: [P384Op; 5] = [
    mulp(3, P384_FR as u8, P384_FR as u8),
    mulp(3, 0, 3),
    mulp(3, 3, P384_K_ONE),
    muln(P384_FB as u8, S384_F_K, P384_K_R2N),
    mov(P384_FR as u8, P384_K_R1N),
];

/// `s = k⁻¹·(z + r·d)` mod n, plain, into 3, from `k⁻¹·R` in `P384_FR`.
static S384_S_OPS: [P384Op; 8] = [
    muln(3, P384_F_R, P384_K_R2N),
    muln(4, S384_F_D, P384_K_R2N),
    muln(3, 3, 4),
    muln(3, 3, P384_K_ONE),
    addn(3, S384_F_Z, 3),
    muln(3, 3, P384_K_R2N),
    muln(3, P384_FR as u8, 3),
    muln(3, 3, P384_K_ONE),
];

const S384_PROG_DBL: u8 = 0;
const S384_PROG_ADDA: u8 = 1;
const S384_PROG_OUT: u8 = 2;
const S384_PROG_S: u8 = 3;

fn s384_op(prog: u8, pc: u8) -> Option<P384Op> {
    let i = pc as usize;
    match prog {
        S384_PROG_DBL => P384_DBL.get(i).copied(),
        S384_PROG_ADDA => P384_ADDA.get(i).copied(),
        S384_PROG_OUT => S384_OUT_OPS.get(i).copied(),
        _ => S384_S_OPS.get(i).copied(),
    }
}

/// A P-384 signature in flight under a meter: [`begin`](Self::begin), then
/// [`advance`](Self::advance) until it answers `Done`. Constant-time in the
/// key and the nonce on `ecdsa384_sign`'s terms: the walk's schedule, its
/// operations and its table reads are the same for every scalar. The one
/// exception is RFC 6979's retry, three more HMACs when a candidate is out
/// of range (a chance near 2^-190), and it reveals nothing of the nonce
/// used. Wiped when it ends and by [`zeroise`](Self::zeroise).
pub struct Ecdsa384SignJob {
    phase: u8,
    /// The nonce: the HMAC under way (`D384_*`), the next of its units,
    /// the hash in progress and the inner digest; the generator's `K` and
    /// `V`. The private key's bytes and `h1` are `d`'s and `z`'s.
    drbg: u8,
    hstep: u8,
    hash: crate::crypto::sha384::Sha384,
    inner: [u8; 48],
    key: [u8; 48],
    v: [u8; 48],
    d: U384,
    z: U384,
    k: U384,
    r: U384,
    /// The column under way, 95 down to 0, its comb index and entry, which
    /// of its two programs is next, and the next operation.
    column: i16,
    idx: u64,
    qx: U384,
    qy: U384,
    half: u8,
    pc: u8,
    fermat_bit: u16,
    regs: [U384; P384_NREG],
}

impl Ecdsa384SignJob {
    pub const fn empty() -> Self {
        let mut regs = [U384_ZERO; P384_NREG];
        regs[1] = U384_ONE;
        Self {
            phase: S384_IDLE,
            drbg: D384_K0,
            hstep: 0,
            hash: crate::crypto::sha384::Sha384::new(),
            inner: [0; 48],
            key: [0; 48],
            v: [1; 48],
            d: U384_ZERO,
            z: U384_ZERO,
            k: U384_ZERO,
            r: U384_ZERO,
            column: -1,
            idx: 0,
            qx: U384_ZERO,
            qy: U384_ZERO,
            half: 0,
            pc: 0,
            fermat_bit: 0,
            regs,
        }
    }

    /// Begin signing `hash` under `private_key`, as `ecdsa384_sign` would;
    /// written in place, the job being too large to build beside itself on
    /// a module's stack. False for a key out of range; the job then stands
    /// idle.
    pub fn begin(&mut self, private_key: &[u8; 48], hash: &[u8]) -> bool {
        self.zeroise();
        let Some(d) = p384_decode_private_scalar(private_key) else {
            return false;
        };
        self.d = d;
        self.z = p384_hash_to_scalar(hash);
        self.phase = S384_NONCE;
        true
    }

    /// Whether a signature is under way.
    pub fn is_active(&self) -> bool {
        self.phase != S384_IDLE
    }

    /// The figure of the unit [`advance`](Self::advance) runs next: 0 when
    /// idle.
    pub fn next_unit_cost(&self) -> u32 {
        match self.phase {
            S384_IDLE => 0,
            S384_NONCE => p384_cost::SIGN_HASH,
            S384_FERMAT_P | S384_FERMAT_N => p384_cost::FERMAT,
            _ => p384_cost::SIGN_CHUNK,
        }
    }

    /// Run units of the signature while `meter` allows.
    pub fn advance(&mut self, meter: &mut crate::crypto::pace::Meter) -> Sign384Step {
        while self.phase != S384_IDLE {
            if !meter.take(self.next_unit_cost()) {
                break;
            }
            if let Some(sig) = self.unit() {
                self.zeroise();
                return Sign384Step::Done(sig);
            }
        }
        Sign384Step::Pending
    }

    /// One unit; the signature once there is one.
    fn unit(&mut self) -> Option<[u8; 96]> {
        match self.phase {
            S384_NONCE => self.nonce_unit(),
            S384_WALK => self.walk_unit(),
            S384_FERMAT_P => {
                if self.fermat(&P384, false) {
                    self.phase = S384_OUT;
                }
            }
            S384_OUT => {
                if self.chunk(S384_PROG_OUT) {
                    self.r = fn384_reduce(&self.regs[3]);
                    self.fermat_bit = 0;
                    self.phase = S384_FERMAT_N;
                }
            }
            S384_FERMAT_N => {
                if self.fermat(&N384, true) {
                    self.phase = S384_S;
                }
            }
            _ => {
                if self.chunk(S384_PROG_S) {
                    let mut s = self.regs[3];
                    if u384_gte(&s, &N384_HALF) != 0 {
                        s = u384_sub(&N384, &s).0;
                    }
                    let mut sig = [0u8; 96];
                    sig[..48].copy_from_slice(&u384_to_be(&self.r));
                    sig[48..].copy_from_slice(&u384_to_be(&s));
                    return Some(sig);
                }
            }
        }
        None
    }

    /// The HMAC message under way: `V`, then for `K` the separator, the
    /// key and `h1` (or, on the retry, the separator alone).
    fn message(&self, out: &mut [u8; 145]) -> usize {
        out[..48].copy_from_slice(&self.v);
        match self.drbg {
            D384_K0 | D384_K1 => {
                out[48] = u8::from(self.drbg == D384_K1);
                out[49..97].copy_from_slice(&u384_to_be(&self.d));
                out[97..145].copy_from_slice(&u384_to_be(&self.z));
                145
            }
            D384_RETRY_K => {
                out[48] = 0;
                49
            }
            _ => 48,
        }
    }

    /// `K`, padded to a block, XORed with `pad`, into the hash.
    fn absorb_key(&mut self, pad: u8) {
        let mut block = [pad; 128];
        let mut i = 0;
        while i < 48 {
            block[i] ^= self.key[i];
            i += 1;
        }
        self.hash = crate::crypto::sha384::Sha384::new();
        self.hash.update(&block);
        zeroize(&mut block);
    }

    /// One compression of the HMAC under way: the inner key block, the
    /// message's first block when it spans two, the rest and the padding,
    /// the outer key block, the inner digest and the padding.
    fn nonce_unit(&mut self) {
        match self.hstep {
            0 => {
                self.absorb_key(0x36);
                self.hstep = 1;
            }
            1 | 2 => {
                let mut msg = [0u8; 145];
                let len = self.message(&mut msg);
                if self.hstep == 1 && len > 111 {
                    self.hash.update(&msg[..128]);
                    self.hstep = 2;
                } else {
                    let from = if len > 111 { 128 } else { 0 };
                    if let Some(rest) = msg.get(from..len) {
                        self.hash.update(rest);
                    }
                    let hash = core::mem::take(&mut self.hash);
                    self.inner = hash.finalize();
                    self.hstep = 3;
                }
                zeroize(&mut msg);
            }
            3 => {
                self.absorb_key(0x5c);
                self.hstep = 4;
            }
            _ => {
                self.hash.update(&self.inner);
                let hash = core::mem::take(&mut self.hash);
                let mut out = hash.finalize();
                self.hstep = 0;
                match self.drbg {
                    D384_K0 | D384_K1 | D384_RETRY_K => self.key = out,
                    _ => self.v = out,
                }
                zeroize(&mut out);
                self.drbg = match self.drbg {
                    D384_K0 => D384_V0,
                    D384_V0 => D384_K1,
                    D384_K1 => D384_V1,
                    D384_RETRY_K => D384_RETRY_V,
                    D384_CAND => {
                        let candidate = u384_from_be(&self.v);
                        if !u384_is_zero(&candidate) && u384_gte(&candidate, &N384) == 0 {
                            self.k = candidate;
                            self.start_walk();
                            return;
                        }
                        D384_RETRY_K
                    }
                    _ => D384_CAND,
                };
            }
        }
    }

    /// The nonce is drawn: wipe the generator and start the comb walk from
    /// the identity.
    fn start_walk(&mut self) {
        zeroize(&mut self.key);
        zeroize(&mut self.v);
        zeroize(&mut self.inner);
        self.wipe_hash();
        self.load_acc(&Jacobian384::identity());
        self.column = 95;
        self.half = 0;
        self.pc = 0;
        self.phase = S384_WALK;
    }

    /// A unit of a column: of its doubling, then of its mixed addition of
    /// the comb entry, whose index and entry are read (scanning, under
    /// masks) as the addition starts.
    fn walk_unit(&mut self) {
        if self.half == 0 {
            if self.chunk(S384_PROG_DBL) {
                self.half = 1;
            }
            return;
        }
        if self.pc == 0 {
            self.idx = comb384_index(&self.k, self.column as u32);
            let (qx, qy) = ct_lookup_comb384(self.idx);
            self.qx = qx;
            self.qy = qy;
        }
        if !self.chunk(S384_PROG_ADDA) {
            return;
        }
        self.select_column();
        self.half = 0;
        self.column -= 1;
        if self.column < 0 {
            self.regs[P384_FB] = self.regs[2];
            self.regs[P384_FR] = P384_R1P;
            self.fermat_bit = 0;
            self.phase = S384_FERMAT_P;
        }
    }

    /// `comb384_column`'s outcome into 0, 1, 2: `add_affine`'s generic
    /// sum, the identity, the doubling and the entry itself in its order
    /// of precedence, then the doubled point alone for a zero index, every
    /// one chosen under a mask.
    fn select_column(&mut self) {
        let h_zero = ct_is_zero_u384(&self.regs[4]);
        let r_zero = ct_is_zero_u384(&self.regs[3]);
        let self_id = ct_is_zero_u384(&self.regs[2]);
        let none = ct_eq_u64(self.idx, 0);
        let d = self.reg_point(0, 1, 2);
        let t = P384_DBL_T as usize;
        let doubled = self.reg_point(t + 3, t + 2, t + 4);
        let entry = Jacobian384 {
            x: self.qx,
            y: self.qy,
            z: P384_R1P,
        };
        let out = ct_select_point384(&self.reg_point(7, 5, 8), &Jacobian384::identity(), h_zero);
        let out = ct_select_point384(&out, &doubled, h_zero & r_zero);
        let out = ct_select_point384(&out, &entry, self_id);
        let out = ct_select_point384(&out, &d, none);
        self.load_acc(&out);
    }

    /// The next unit of program `prog`, every operation live; true once
    /// the program has ended.
    fn chunk(&mut self, prog: u8) -> bool {
        let mut muls = 0u8;
        loop {
            let Some(op) = s384_op(prog, self.pc) else {
                self.pc = 0;
                return true;
            };
            if op[0] <= OP_MULN {
                if muls >= p384_cost::CHUNK_MULS {
                    return false;
                }
                muls += 1;
            }
            self.exec(op);
            self.pc += 1;
        }
    }

    fn operand(&self, i: u8) -> U384 {
        match i {
            P384_K_R2P => P384_R2,
            P384_K_R2N => N384_R2,
            P384_K_ONE => U384_ONE,
            P384_K_B => B384,
            P384_K_R1P => P384_R1P,
            P384_K_R1N => P384_R1N,
            P384_F_X => self.qx,
            P384_F_Y => self.qy,
            P384_F_Z => P384_R1P,
            S384_F_D => self.d,
            S384_F_Z => self.z,
            P384_F_R => self.r,
            S384_F_K => self.k,
            _ => self.regs.get(i as usize).copied().unwrap_or(U384_ZERO),
        }
    }

    fn exec(&mut self, op: P384Op) {
        let a = self.operand(op[2]);
        let b = self.operand(op[3]);
        let v = match op[0] {
            OP_MULP => fp384_mul(&a, &b),
            OP_MULN => fn384_mul(&a, &b),
            OP_ADDP => fp384_add(&a, &b),
            OP_SUBP => fp384_sub(&a, &b),
            OP_ADDN => fn384_add(&a, &b),
            _ => a,
        };
        if let Some(slot) = self.regs.get_mut(op[1] as usize) {
            *slot = v;
        }
    }

    /// `FERMAT_BITS` bits of `a^(m-2)` over the public exponent, mod n
    /// when `mod_n` and mod p otherwise; true once all 384 have run.
    fn fermat(&mut self, m: &U384, mod_n: bool) -> bool {
        let (e, _) = u384_sub(m, &[2, 0, 0, 0, 0, 0]);
        let mut left = p384_cost::FERMAT_BITS;
        while left > 0 && self.fermat_bit < INV384_DONE {
            let j = self.fermat_bit as usize;
            let (r, b) = (self.regs[P384_FR], self.regs[P384_FB]);
            if (e.get(j >> 6).copied().unwrap_or(0) >> (j & 63)) & 1 == 1 {
                self.regs[P384_FR] = if mod_n {
                    fn384_mul(&r, &b)
                } else {
                    fp384_mul(&r, &b)
                };
            }
            self.regs[P384_FB] = if mod_n {
                fn384_mul(&b, &b)
            } else {
                fp384_sqr(&b)
            };
            self.fermat_bit += 1;
            left -= 1;
        }
        self.fermat_bit >= INV384_DONE
    }

    fn load_acc(&mut self, p: &Jacobian384) {
        self.regs[0] = p.x;
        self.regs[1] = p.y;
        self.regs[2] = p.z;
    }

    fn reg_point(&self, x: usize, y: usize, z: usize) -> Jacobian384 {
        let reg = |i: usize| self.regs.get(i).copied().unwrap_or(U384_ZERO);
        Jacobian384 {
            x: reg(x),
            y: reg(y),
            z: reg(z),
        }
    }

    fn wipe_hash(&mut self) {
        let mut i = 0;
        while i < 8 {
            // SAFETY: `i < 8` indexes inside the state; volatile keeps the
            // stores.
            unsafe { core::ptr::write_volatile(self.hash.state.as_mut_ptr().add(i), 0) };
            i += 1;
        }
        zeroize(&mut self.hash.buf);
        self.hash = crate::crypto::sha384::Sha384::new();
    }

    /// Wipe every secret and stand idle.
    pub fn zeroise(&mut self) {
        zeroize(&mut self.key);
        zeroize(&mut self.v);
        zeroize(&mut self.inner);
        self.wipe_hash();
        zeroize_u384(&mut self.d);
        zeroize_u384(&mut self.z);
        zeroize_u384(&mut self.k);
        zeroize_u384(&mut self.r);
        zeroize_u384(&mut self.qx);
        zeroize_u384(&mut self.qy);
        // SAFETY: a field of `self`; volatile keeps the store.
        unsafe { core::ptr::write_volatile(&mut self.idx, 0) };
        let mut i = 0;
        while i < P384_NREG {
            zeroize_u384(&mut self.regs[i]);
            i += 1;
        }
        self.v = [1; 48];
        self.load_acc(&Jacobian384::identity());
        self.phase = S384_IDLE;
        self.drbg = D384_K0;
        self.hstep = 0;
        self.column = -1;
        self.half = 0;
        self.pc = 0;
        self.fermat_bit = 0;
    }
}

/// `other` from here on names `G384_WINDOW[other - P384_OTHER_G]`.
const P384_OTHER_G: u8 = 16;

/// An uncompressed point's plain coordinates, admitted as
/// [`p384_decode_public_point`] admits them save the curve check.
fn p384_decode_public_coordinates(encoded: &[u8]) -> Option<(U384, U384)> {
    let offset = if encoded.len() == 97 {
        if encoded[0] != 0x04 {
            return None;
        }
        1
    } else if encoded.len() == 96 {
        0
    } else {
        return None;
    };
    let x = u384_from_be(&encoded[offset..offset + 48]);
    let y = u384_from_be(&encoded[offset + 48..offset + 96]);
    if u384_gte(&x, &P384) != 0 || u384_gte(&y, &P384) != 0 {
        return None;
    }
    if u384_is_zero(&x) && u384_is_zero(&y) {
        return None;
    }
    Some((x, y))
}

// ============================================================================
// DER signatures: `SEQUENCE { r INTEGER, s INTEGER }`, one encoding each.
// ============================================================================

/// The 96-byte raw signature of a canonical DER one.
pub fn parse_der_signature384(der: &[u8]) -> Option<[u8; 96]> {
    if der.len() < 8 || der[0] != 0x30 {
        return None;
    }
    let seq_len = der[1] as usize;
    if seq_len >= 0x80 || 2 + seq_len != der.len() {
        return None;
    }
    let mut pos = 2;
    let r_bytes = der_positive_int384(der, &mut pos)?;
    let s_bytes = der_positive_int384(der, &mut pos)?;
    if pos != der.len() {
        return None;
    }
    let mut sig = [0u8; 96];
    der_int_into(r_bytes, &mut sig[..48])?;
    der_int_into(s_bytes, &mut sig[48..])?;
    Some(sig)
}

pub fn der_positive_int384<'a>(der: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    if *pos + 2 > der.len() || der[*pos] != 0x02 {
        return None;
    }
    let len = der[*pos + 1] as usize;
    if len == 0 || len >= 0x80 || len > 49 {
        return None;
    }
    let start = *pos + 2;
    if start + len > der.len() {
        return None;
    }
    let body = &der[start..start + len];
    if body[0] & 0x80 != 0 || (len > 1 && body[0] == 0 && body[1] & 0x80 == 0) {
        return None;
    }
    *pos = start + len;
    Some(body)
}

/// Right-align a minimal positive INTEGER into `dst`.
pub fn der_int_into(src: &[u8], dst: &mut [u8]) -> Option<()> {
    let src = if src.len() == dst.len() + 1 && src[0] == 0 {
        &src[1..]
    } else {
        src
    };
    if src.len() > dst.len() {
        return None;
    }
    let off = dst.len() - src.len();
    let mut i = 0;
    while i < off {
        dst[i] = 0;
        i += 1;
    }
    dst[off..].copy_from_slice(src);
    Some(())
}

/// The DER encoding of a raw `r || s` signature and its length.
pub fn encode_der_signature384(sig: &[u8; 96]) -> ([u8; 104], usize) {
    let mut out = [0u8; 104];
    let mut pos = 2;
    let mut half = 0;
    while half < 2 {
        let part = &sig[half * 48..half * 48 + 48];
        let mut start = 0;
        while start < 47 && part[start] == 0 {
            start += 1;
        }
        let body = &part[start..];
        let pad = body[0] >= 0x80;
        out[pos] = 0x02;
        out[pos + 1] = (body.len() + pad as usize) as u8;
        pos += 2;
        if pad {
            out[pos] = 0;
            pos += 1;
        }
        out[pos..pos + body.len()].copy_from_slice(body);
        pos += body.len();
        half += 1;
    }
    out[0] = 0x30;
    out[1] = (pos - 2) as u8;
    (out, pos)
}
