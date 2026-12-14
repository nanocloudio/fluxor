// ML-DSA (FIPS 204) — the module-lattice digital signature algorithm,
// all three parameter sets. Pure Rust, no_std, no heap.
//
// It takes Keccak and the SHAKE rates from `sha3`.
//
// ML-DSA is a Fiat-Shamir-with-aborts signature over the ring
// Z_q[X]/(X^256 + 1) with q = 8380417. Signing samples a masking vector,
// commits to its high bits, derives a sparse challenge from that
// commitment, and answers with z = y + c·s1 — rejecting and resampling
// whenever z or the commitment's low bits would leak the secret. The
// rejection loop is why a signature costs a variable number of
// iterations (a handful on average) and why `sign` reports failure
// rather than looping forever.
//
// WHAT THIS FILE COMMITS TO
//
// Deterministic signing. FIPS 204 §3.4 admits both a hedged variant
// (32 bytes of fresh randomness folded into ρ'') and a deterministic one
// (those 32 bytes all zero). This file implements the deterministic
// variant only, for the same reason ed25519.rs and p256.rs are
// deterministic here: PIC minting has no runtime entropy source it can
// depend on, and a signature that silently degrades when the entropy
// pool is empty is worse than one that never needed it. The cost is the
// usual one — a deterministic signature is a fault-injection target,
// which is a physical-access threat the vault's custody answers, not the
// primitive.
//
// Keys by seed. KeyGen is a deterministic function of a 32-byte seed ξ,
// so a holder of ξ holds the key. Every entry point here can start from
// ξ, which is what lets a key custodian store 32 bytes per slot instead
// of an ML-DSA-87 private key's 4896.
//
// NO CONSTANT TABLES. PIC aarch64 modules cannot use ADRP-based literal
// pool loads (see p256.rs), so the 256-entry NTT twiddle table every
// reference implementation ships as `const [i32; 256]` would miscompile
// in .rodata. It is instead derived at runtime into the caller's
// workspace: ζ = 1753 is a primitive 512th root of unity mod q, the
// table is ζ^brv8(i), and building it costs 256 multiplications against
// a signature that costs millions. sha3.rs derives Keccak's constants
// the same way and for the same reason.
//
// NO HEAP, AND NO LARGE STACK FRAMES. A single ML-DSA-87 signing
// operation needs ~48 KB of polynomial scratch and an isolated module's
// stack is 64 KB, so the scratch is not a local: the caller owns a
// [`SignWorkspace`] / [`VerifyWorkspace`] and decides where it lives —
// a static in a kernel, a field of a module's state, a local in a host
// test. The workspaces are generic over the matrix dimensions, so a
// deployment that only ever uses ML-DSA-44 reserves ML-DSA-44's scratch
// and not ML-DSA-87's.
//
// CONSTANT TIME. Verification handles only public inputs and is
// variable-time by design, as in ed25519.rs. Signing is NOT constant
// time: FIPS 204's rejection loop is a data-dependent branch on secret
// intermediates by construction — the standard's own security argument
// is that a rejection reveals nothing beyond the iteration count, which
// is why every conforming implementation has the same shape. What is
// avoided is anything the standard does not force: no secret-dependent
// table indices and no secret-dependent memory addressing.

/// Polynomial degree.
use crate::crypto::sha3::{Keccak, PacedSponge, SHAKE128_RATE, SHAKE256_RATE, SHAKE_PAD};

pub const N: usize = 256;

/// The ML-DSA modulus, 2^23 - 2^13 + 1.
pub const Q: i32 = 8_380_417;

/// Dropped bits in Power2Round.
pub const D: u32 = 13;

/// A polynomial in Z_q[X]/(X^256 + 1). Coefficients are held CANONICALLY
/// in [0, Q) everywhere in this file; the signed "mod ±" reading of a
/// coefficient is produced on demand by [`mod_pm_q`]. Keeping one
/// representation is what makes the encode/decode and norm paths
/// checkable by inspection.
pub type Poly = [i32; N];

pub const ZERO_POLY: Poly = [0; N];

/// Which parameter set. FIPS 204 Table 1.
///
/// Named by the standard, not by any wire. A surface that carries a set
/// as a number — a key-vault suite id, a certificate algorithm id — maps
/// that number to this enum in the surface that owns the registry, so
/// the primitive holds no opinion about identifiers it does not define.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MlDsaSet {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

/// The parameters of one set, passed BY VALUE. A `&'static Params` would
/// put the struct in .rodata and take its address, which is the PIC
/// literal-pool problem this file avoids everywhere else; a small `Copy`
/// struct built from immediates by a `match` has no such address.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Params {
    /// Rows of A / length of the t and s2 vectors.
    pub k: usize,
    /// Columns of A / length of the s1 and z vectors.
    pub l: usize,
    /// Secret coefficient bound.
    pub eta: i32,
    /// Hamming weight of the challenge.
    pub tau: usize,
    /// tau * eta.
    pub beta: i32,
    /// Mask coefficient bound.
    pub gamma1: i32,
    /// Low-order rounding range.
    pub gamma2: i32,
    /// Maximum number of hint bits.
    pub omega: usize,
    /// Challenge-hash length in bytes (lambda / 4).
    pub ctilde_len: usize,
    /// Encoded public key length.
    pub pk_len: usize,
    /// Encoded private key length.
    pub sk_len: usize,
    /// Encoded signature length.
    pub sig_len: usize,
}

impl MlDsaSet {
    /// The parameter set's constants.
    pub const fn params(self) -> Params {
        match self {
            MlDsaSet::MlDsa44 => Params {
                k: 4,
                l: 4,
                eta: 2,
                tau: 39,
                beta: 78,
                gamma1: 1 << 17,
                gamma2: (Q - 1) / 88,
                omega: 80,
                ctilde_len: 32,
                pk_len: 1312,
                sk_len: 2560,
                sig_len: 2420,
            },
            MlDsaSet::MlDsa65 => Params {
                k: 6,
                l: 5,
                eta: 4,
                tau: 49,
                beta: 196,
                gamma1: 1 << 19,
                gamma2: (Q - 1) / 32,
                omega: 55,
                ctilde_len: 48,
                pk_len: 1952,
                sk_len: 4032,
                sig_len: 3309,
            },
            MlDsaSet::MlDsa87 => Params {
                k: 8,
                l: 7,
                eta: 2,
                tau: 60,
                beta: 120,
                gamma1: 1 << 19,
                gamma2: (Q - 1) / 32,
                omega: 75,
                ctilde_len: 64,
                pk_len: 2592,
                sk_len: 4896,
                sig_len: 4627,
            },
        }
    }
}

/// Seed length: FIPS 204 KeyGen takes 32 bytes and derives everything
/// else from them.
pub const SEED_LEN: usize = 32;

/// Widest parameter set's matrix dimensions, for callers that want one
/// workspace able to serve every set.
pub const K_MAX: usize = 8;
pub const L_MAX: usize = 7;

/// Longest encoded public key (ML-DSA-87).
pub const PK_MAX: usize = 2592;
/// Longest encoded private key (ML-DSA-87).
pub const SK_MAX: usize = 4896;
/// Longest signature (ML-DSA-87).
pub const SIG_MAX: usize = 4627;

// ===========================================================================
// Modular arithmetic
// ===========================================================================

/// q^-1 mod 2^32, by Newton iteration at compile time rather than as a
/// quoted magic number. A 32-bit constant, which every target this file
/// reaches can materialise as immediates — see [`mulq`].
pub const QINV: u32 = {
    let q = Q as u32;
    let mut inv: u32 = 1;
    let mut i = 0;
    // Each step doubles the number of correct bits: 1, 2, 4, 8, 16, 32.
    while i < 5 {
        inv = inv.wrapping_mul(2u32.wrapping_sub(q.wrapping_mul(inv)));
        i += 1;
    }
    inv
};

/// 2^64 mod q, the factor that undoes one Montgomery reduction.
pub const R2: i64 = ((1u128 << 64) % (Q as u128)) as i64;

/// Montgomery reduction: `a * 2^-32 mod q`, in (-q, q), for `|a| < 2^31 q`.
///
/// Multiplies and one shift, with no division at all. That is not a
/// performance nicety: a 64-bit `%` compiles to a `__aeabi_ldivmod` call
/// on 32-bit targets, and a position-independent module cannot relocate a
/// call into the compiler runtime — the link fails outright. The obvious
/// alternative, a 64-bit Barrett constant, fails the other way: PIC
/// aarch64 cannot load a `u64` from a literal pool. A reduction whose only
/// constants are 32 bits wide is the shape that satisfies both.
#[inline(always)]
pub fn montgomery_reduce(a: i64) -> i32 {
    // The low 32 bits of `a * q^-1`, which is the multiple of q that
    // clears a's low half.
    let t = (a as u32).wrapping_mul(QINV) as i32;
    ((a - i64::from(t) * i64::from(Q)) >> 32) as i32
}

/// Multiply two canonical coefficients, canonically.
///
/// Two Montgomery reductions rather than one: the first leaves the product
/// scaled by 2^-32, and the second multiplies that by 2^64 and reduces
/// again, which cancels the factor exactly. The reference implementations
/// avoid the second by keeping every coefficient in the Montgomery form
/// throughout — faster, and a second representation to keep straight in
/// every packing, sampling and norm path. Here one representation is
/// carried everywhere and the correction is paid per multiply, which is
/// what makes the encode and norm code checkable against the standard
/// line for line.
#[inline(always)]
pub fn mulq(a: i32, b: i32) -> i32 {
    let scaled = montgomery_reduce(i64::from(a) * i64::from(b));
    caddq(montgomery_reduce(i64::from(scaled) * R2))
}

/// Add Q to a negative value: maps (-Q, Q) onto [0, Q). The sign is read
/// as an arithmetic-shift mask, so no branch depends on the value.
#[inline(always)]
pub fn caddq(a: i32) -> i32 {
    a + (Q & (a >> 31))
}

/// Reduce any i32 into [0, Q).
///
/// The quotient is an approximation by rounding `a / 2^23`, which leaves a
/// remainder in (-Q, Q); one conditional add makes it canonical. No
/// division and no branch touches `a`.
#[inline(always)]
pub fn modq(a: i32) -> i32 {
    let t = (a + (1 << 22)) >> 23;
    caddq(a - t * Q)
}

/// a + b, canonically, for canonical inputs.
#[inline(always)]
pub fn addq(a: i32, b: i32) -> i32 {
    caddq(a + b - Q)
}

/// a - b, canonically, for canonical inputs.
#[inline(always)]
pub fn subq(a: i32, b: i32) -> i32 {
    caddq(a - b)
}

/// The signed representative of a canonical coefficient: the unique
/// r' in (-Q/2, Q/2] congruent to `a`.
#[inline(always)]
pub fn mod_pm_q(a: i32) -> i32 {
    a - (Q & ((Q / 2 - a) >> 31))
}

/// |a| without a branch on its sign.
#[inline(always)]
pub fn abs_ct(a: i32) -> i32 {
    let m = a >> 31;
    (a ^ m) - m
}

/// The fixed-point reciprocal of one of the three moduli the rounding
/// functions split by: 2^d and the two values of 2·gamma2. Scaled by 2^48,
/// rounded up, so that for `x` below 2^24 the product `x·recip >> 48` is
/// exactly `x / alpha`. Any other `alpha` has no reciprocal here and
/// splits nothing.
#[inline(always)]
fn recip48(alpha: i32) -> u64 {
    const fn recip(alpha: i64) -> u64 {
        ((1u64 << 48) / (alpha as u64)) + 1
    }
    const POW2_D: u64 = recip(1 << D);
    const LOW_GAMMA2: u64 = recip(2 * ((Q as i64 - 1) / 88));
    const HIGH_GAMMA2: u64 = recip(2 * ((Q as i64 - 1) / 32));
    if alpha == 1 << D {
        POW2_D
    } else if alpha == 2 * ((Q - 1) / 88) {
        LOW_GAMMA2
    } else if alpha == 2 * ((Q - 1) / 32) {
        HIGH_GAMMA2
    } else {
        0
    }
}

/// Split `r` in [0, Q) as r = r1·alpha + r0 with r0 in (-alpha/2, alpha/2],
/// for even `alpha` one of the rounding moduli. The quotient is a
/// reciprocal multiply, so neither a division nor a branch depends on `r`.
#[inline(always)]
fn split(r: i32, alpha: i32) -> (i32, i32) {
    let x = (r + alpha / 2 - 1) as u64;
    let r1 = ((x * recip48(alpha)) >> 48) as i32;
    (r1, r - r1 * alpha)
}

/// `r mod± alpha` for even `alpha` and `r` in [0, Q): the unique r' in
/// (-alpha/2, alpha/2] congruent to r modulo alpha.
#[inline(always)]
pub fn mod_pm(r: i32, alpha: i32) -> i32 {
    split(r, alpha).1
}

/// base^exp mod Q.
pub fn powq(base: i32, mut exp: u32) -> i32 {
    let mut acc = 1i32;
    let mut b = base;
    while exp > 0 {
        if exp & 1 == 1 {
            acc = mulq(acc, b);
        }
        b = mulq(b, b);
        exp >>= 1;
    }
    acc
}

/// Number of bits needed to represent `v` (bitlen in FIPS 204 §2.3).
pub const fn bitlen(v: u32) -> usize {
    (u32::BITS - v.leading_zeros()) as usize
}

// ===========================================================================
// Number-theoretic transform
// ===========================================================================

/// The twiddle table, built at runtime: `zetas[i] = 1753^brv8(i) mod Q`,
/// where brv8 is the 8-bit bit reversal. Lives in the caller's
/// workspace; see the file header on why it is not a const array.
pub fn build_zetas(zetas: &mut [i32; N]) {
    // Powers of the primitive 512th root in order, then permuted by
    // bit-reversal — 256 multiplications rather than 256 exponentiations.
    let mut powers = [0i32; N];
    let mut acc = 1i32;
    for slot in powers.iter_mut() {
        *slot = acc;
        acc = mulq(acc, 1753);
    }
    for (i, slot) in zetas.iter_mut().enumerate() {
        *slot = powers[(i as u8).reverse_bits() as usize];
    }
}

/// Forward NTT, in place (FIPS 204 Algorithm 41).
pub fn ntt(p: &mut Poly, zetas: &[i32; N]) {
    let mut layer = 0;
    while layer < 8 {
        ntt_layer(p, zetas, layer);
        layer += 1;
    }
}

/// Layer `layer` (0-7) of the forward NTT: butterflies `128 >> layer`
/// apart, twiddles `zetas[2^layer..2^(layer+1)]`.
#[inline(always)]
pub fn ntt_layer(p: &mut Poly, zetas: &[i32; N], layer: u32) {
    let len = 128usize >> (layer & 7);
    let mut k = 1usize << (layer & 7);
    let mut start = 0usize;
    while start < N {
        let z = zetas[k];
        k += 1;
        for j in start..start + len {
            let t = mulq(z, p[j + len]);
            p[j + len] = subq(p[j], t);
            p[j] = addq(p[j], t);
        }
        start += 2 * len;
    }
}

/// Butterflies `from..to` of the 128 of forward NTT layer `layer`, in the
/// layer's order: a layer run in spans is the layer.
pub fn ntt_span(p: &mut Poly, zetas: &[i32; N], layer: u32, from: usize, to: usize) {
    if from == 0 && to == N / 2 {
        ntt_layer(p, zetas, layer);
        return;
    }
    let layer = layer & 7;
    let len = 128usize >> layer;
    let mut t = from;
    while t < to {
        let block = t >> (7 - layer);
        let off = t & (len - 1);
        let z = zetas[(1usize << layer) + block];
        let n = if len - off < to - t {
            len - off
        } else {
            to - t
        };
        let start = block * 2 * len;
        let (lo, hi) = p[start..start + 2 * len].split_at_mut(len);
        for (a, b) in lo[off..off + n].iter_mut().zip(hi[off..off + n].iter_mut()) {
            let t = mulq(z, *b);
            *b = subq(*a, t);
            *a = addq(*a, t);
        }
        t += n;
    }
}

/// Inverse NTT with the 256^-1 scaling, in place (Algorithm 42).
pub fn inv_ntt(p: &mut Poly, zetas: &[i32; N]) {
    let mut layer = 0;
    while layer < 8 {
        inv_ntt_layer(p, zetas, layer);
        layer += 1;
    }
    inv_ntt_scale(p);
}

/// Layer `layer` (0-7) of the inverse NTT: butterflies `1 << layer` apart,
/// twiddles `-zetas[256 >> layer..]` downwards.
#[inline(always)]
pub fn inv_ntt_layer(p: &mut Poly, zetas: &[i32; N], layer: u32) {
    let len = 1usize << (layer & 7);
    let mut k = N >> (layer & 7);
    let mut start = 0usize;
    while start < N {
        k -= 1;
        let z = Q - zetas[k];
        for j in start..start + len {
            let t = p[j];
            p[j] = addq(t, p[j + len]);
            p[j + len] = subq(t, p[j + len]);
            p[j + len] = mulq(z, p[j + len]);
        }
        start += 2 * len;
    }
}

/// Butterflies `from..to` of the 128 of inverse NTT layer `layer`.
pub fn inv_ntt_span(p: &mut Poly, zetas: &[i32; N], layer: u32, from: usize, to: usize) {
    if from == 0 && to == N / 2 {
        inv_ntt_layer(p, zetas, layer);
        return;
    }
    let layer = layer & 7;
    let len = 1usize << layer;
    let mut t = from;
    while t < to {
        let block = t >> layer;
        let off = t & (len - 1);
        let z = Q - zetas[(N >> layer) - 1 - block];
        let n = if len - off < to - t {
            len - off
        } else {
            to - t
        };
        let start = block * 2 * len;
        let (lo, hi) = p[start..start + 2 * len].split_at_mut(len);
        for (a, b) in lo[off..off + n].iter_mut().zip(hi[off..off + n].iter_mut()) {
            let t = *a;
            *a = addq(t, *b);
            *b = mulq(z, subq(t, *b));
        }
        t += n;
    }
}

/// The inverse NTT's closing 256^-1 scaling.
pub fn inv_ntt_scale(p: &mut Poly) {
    for c in p.iter_mut() {
        *c = mulq(*c, INV_256);
    }
}

/// 256^-1 mod Q, computed (by Fermat, at compile time) rather than quoted.
pub const INV_256: i32 = {
    let q = Q as u64;
    let mut e = q - 2;
    let mut b = 256u64;
    let mut acc = 1u64;
    while e > 0 {
        if e & 1 == 1 {
            acc = acc * b % q;
        }
        b = b * b % q;
        e >>= 1;
    }
    acc as i32
};

/// Pointwise product in the NTT form: `out += a * b`.
pub fn pointwise_acc(out: &mut Poly, a: &Poly, b: &Poly) {
    for i in 0..N {
        out[i] = addq(out[i], mulq(a[i], b[i]));
    }
}

/// Pointwise product in the NTT form: `out = a * b`.
pub fn pointwise(out: &mut Poly, a: &Poly, b: &Poly) {
    for i in 0..N {
        out[i] = mulq(a[i], b[i]);
    }
}

// ===========================================================================
// Rounding (FIPS 204 §7.4)
// ===========================================================================

/// Power2Round: split `r` into r1·2^d + r0 with r0 in (-2^(d-1), 2^(d-1)].
/// Returns (r1, r0 as a canonical coefficient).
pub fn power2round(r: i32) -> (i32, i32) {
    let (r1, r0) = split(r, 1 << D);
    (r1, caddq(r0))
}

/// Decompose: r = r1·2γ2 + r0 with r0 in (-γ2, γ2], correcting the one
/// boundary case where the split would produce r1 = (q-1)/(2γ2). The
/// boundary is detected as an all-ones mask and applied by masking, so
/// no branch depends on `r`.
pub fn decompose(r: i32, gamma2: i32) -> (i32, i32) {
    let alpha = 2 * gamma2;
    let (r1, r0) = split(r, alpha);
    let top = split(Q - 1, alpha).0;
    let at_top = ((r1 ^ top) - 1) >> 31;
    (r1 & !at_top, r0 + at_top)
}

/// The high half of [`decompose`].
pub fn high_bits(r: i32, gamma2: i32) -> i32 {
    decompose(r, gamma2).0
}

/// MakeHint: does adding `z` move `r` into a different high-bits bucket?
pub fn make_hint(z: i32, r: i32, gamma2: i32) -> bool {
    high_bits(r, gamma2) != high_bits(addq(r, z), gamma2)
}

/// UseHint: recover the signer's high bits from the verifier's
/// approximation plus one bit.
///
/// `gamma2` is a FIPS 204 parameter-set constant and is always positive, but
/// the compiler cannot see that through the parameter — so it emits the
/// division-by-zero and remainder-overflow panic paths. In a PIC module those
/// are undefined symbols at link time rather than a runtime abort, because
/// `core::panicking` is not in the symbol set a module links against.
///
/// The guard below is therefore not defensive programming, it is what makes
/// the function linkable: past it the compiler knows the divisor is positive,
/// so neither panic path is generated. Returning zero for an impossible
/// parameter set is the safe direction — it yields a wrong signature check,
/// which fails closed, rather than a module that will not load at all.
pub fn use_hint(hint: bool, r: i32, gamma2: i32) -> i32 {
    let two_gamma2 = 2 * gamma2;
    if two_gamma2 <= 0 {
        return 0;
    }
    let m = (Q - 1) / two_gamma2;
    if m <= 0 {
        return 0;
    }
    let (r1, r0) = decompose(r, gamma2);
    if !hint {
        r1
    } else if r0 > 0 {
        (r1 + 1) % m
    } else {
        (r1 - 1 + m) % m
    }
}

// ===========================================================================
// Bit packing (FIPS 204 §7.1)
// ===========================================================================

/// SimpleBitPack: 256 coefficients of `bits` bits each, little-endian
/// within the stream. Coefficients are read as canonical values and must
/// already fit in `bits`.
pub fn simple_bit_pack(p: &Poly, bits: usize, out: &mut [u8]) {
    pack_bits(p, bits, out);
}

/// [`simple_bit_pack`] of any run of coefficients whose bits fill whole
/// bytes, into `src.len() * bits / 8` bytes.
pub fn pack_bits(src: &[i32], bits: usize, out: &mut [u8]) {
    let total = src.len() * bits / 8;
    out[..total].fill(0);
    let mut acc: u64 = 0;
    let mut acc_bits = 0usize;
    let mut at = 0usize;
    for &c in src.iter() {
        acc |= (c as u64 & ((1u64 << bits) - 1)) << acc_bits;
        acc_bits += bits;
        while acc_bits >= 8 {
            out[at] = (acc & 0xff) as u8;
            at += 1;
            acc >>= 8;
            acc_bits -= 8;
        }
    }
}

/// Inverse of [`simple_bit_pack`]; the unpacked values are raw, not yet
/// reduced modulo Q.
pub fn simple_bit_unpack(src: &[u8], bits: usize, out: &mut Poly) {
    unpack_bits(src, bits, out);
}

/// [`simple_bit_unpack`] of any run of coefficients whose bits fill whole
/// bytes.
pub fn unpack_bits(src: &[u8], bits: usize, out: &mut [i32]) {
    let mut acc: u64 = 0;
    let mut acc_bits = 0usize;
    let mut at = 0usize;
    for slot in out.iter_mut() {
        while acc_bits < bits {
            acc |= u64::from(src[at]) << acc_bits;
            at += 1;
            acc_bits += 8;
        }
        *slot = (acc & ((1u64 << bits) - 1)) as i32;
        acc >>= bits;
        acc_bits -= bits;
    }
}

/// BitPack: pack `b - w[i]` where `w[i]` is read as a signed
/// representative, so the packed value lies in [0, a + b].
pub fn bit_pack(p: &Poly, a: i32, b: i32, out: &mut [u8]) {
    let bits = bitlen((a + b) as u32);
    let mut shifted = ZERO_POLY;
    for i in 0..N {
        shifted[i] = b - mod_pm_q(p[i]);
    }
    simple_bit_pack(&shifted, bits, out);
}

/// Inverse of [`bit_pack`], producing canonical coefficients.
pub fn bit_unpack(src: &[u8], a: i32, b: i32, out: &mut Poly) {
    let bits = bitlen((a + b) as u32);
    simple_bit_unpack(src, bits, out);
    for slot in out.iter_mut() {
        *slot = modq(b - *slot);
    }
}

/// Bytes one polynomial occupies under [`bit_pack`] with these bounds.
pub const fn packed_len(a: i32, b: i32) -> usize {
    N * bitlen((a + b) as u32) / 8
}

// ===========================================================================
// Sampling (FIPS 204 §7.3)
// ===========================================================================

/// RejNTTPoly: a uniform polynomial in the NTT form, expanded from
/// `rho ‖ column ‖ row`.
pub fn rej_ntt_poly(rho: &[u8; 32], row: u8, column: u8, out: &mut Poly) {
    let mut xof = Keccak::new(SHAKE128_RATE, SHAKE_PAD);
    xof.update(rho);
    xof.update(&[column, row]);
    // Squeezed a full sponge block at a time: the rejection rate is about
    // one in sixteen, so the number of three-byte groups needed is not
    // known in advance, and pulling them one group at a time costs more in
    // call overhead than the sampling itself.
    // The sponge rate is a multiple of three, so a block boundary never
    // splits a group and the stream is consumed without remainder — which
    // is what makes block-at-a-time reads equivalent to the standard's
    // continuous one.
    const _: () = assert!(SHAKE128_RATE.is_multiple_of(3));
    let mut block = [0u8; SHAKE128_RATE];
    let mut fill = SHAKE128_RATE;
    let mut at = 0usize;
    while at < N {
        if fill == SHAKE128_RATE {
            xof.squeeze(&mut block);
            fill = 0;
        }
        // CoeffFromThreeBytes: the top bit of the third byte is dropped,
        // and the remaining 23-bit value is kept only if it is < Q.
        let z = i32::from(block[fill])
            | (i32::from(block[fill + 1]) << 8)
            | (i32::from(block[fill + 2] & 0x7f) << 16);
        fill += 3;
        if z < Q {
            out[at] = z;
            at += 1;
        }
    }
}

/// RejBoundedPoly: a polynomial with coefficients in [-eta, eta],
/// expanded from `rho ‖ nonce`.
pub fn rej_bounded_poly(rho: &[u8; 64], nonce: u16, eta: i32, out: &mut Poly) {
    let mut xof = Keccak::new(SHAKE256_RATE, SHAKE_PAD);
    xof.update(rho);
    xof.update(&nonce.to_le_bytes());
    let mut block = [0u8; SHAKE256_RATE];
    let mut fill = SHAKE256_RATE;
    let mut at = 0usize;
    while at < N {
        if fill == SHAKE256_RATE {
            xof.squeeze(&mut block);
            fill = 0;
        }
        let byte = block[fill];
        fill += 1;
        for half in [byte & 0x0f, byte >> 4] {
            if at == N {
                break;
            }
            // CoeffFromHalfByte, the two admissible eta values.
            let coeff = if eta == 2 {
                if half < 15 {
                    Some(2 - i32::from(half % 5))
                } else {
                    None
                }
            } else if half < 9 {
                Some(4 - i32::from(half))
            } else {
                None
            };
            if let Some(c) = coeff {
                out[at] = modq(c);
                at += 1;
            }
        }
    }
}

/// SampleInBall: a polynomial with exactly `tau` coefficients in {-1, 1}
/// and the rest zero, expanded from the challenge hash.
pub fn sample_in_ball(seed: &[u8], tau: usize, out: &mut Poly) {
    *out = ZERO_POLY;
    let mut xof = Keccak::new(SHAKE256_RATE, SHAKE_PAD);
    xof.update(seed);
    let mut signs = [0u8; 8];
    xof.squeeze(&mut signs);
    let mut byte = [0u8; 1];
    for i in (N - tau)..N {
        let mut j;
        loop {
            xof.squeeze(&mut byte);
            j = byte[0] as usize;
            if j <= i {
                break;
            }
        }
        out[i] = out[j];
        let bit = i + tau - N;
        let sign = (signs[bit / 8] >> (bit % 8)) & 1;
        out[j] = if sign == 1 { Q - 1 } else { 1 };
    }
}

/// ExpandMask: the masking vector y for iteration `kappa`.
pub fn expand_mask(rho: &[u8; 64], kappa: u16, gamma1: i32, out: &mut [Poly]) {
    let bits = 1 + bitlen((gamma1 - 1) as u32);
    let mut buf = [0u8; N * 20 / 8];
    for (r, poly) in out.iter_mut().enumerate() {
        let nonce = kappa.wrapping_add(r as u16);
        let mut xof = Keccak::new(SHAKE256_RATE, SHAKE_PAD);
        xof.update(rho);
        xof.update(&nonce.to_le_bytes());
        let take = N * bits / 8;
        xof.squeeze(&mut buf[..take]);
        bit_unpack(&buf[..take], gamma1 - 1, gamma1, poly);
    }
}

// ===========================================================================
// Workspaces
// ===========================================================================

/// Scratch for a signing operation, generic over the matrix dimensions
/// so a deployment reserves what its parameter set needs. `K`/`L` must
/// be at least the set's `k`/`l`; [`K_MAX`]/[`L_MAX`] serve every set.
pub struct SignWorkspace<const K: usize, const L: usize> {
    pub zetas: [i32; N],
    /// s1 in the NTT form.
    pub s1: [Poly; L],
    /// s2 in the NTT form.
    pub s2: [Poly; K],
    /// t0 in the NTT form.
    pub t0: [Poly; K],
    /// The masking vector, overwritten in place by z.
    pub y: [Poly; L],
    /// The masking vector in the NTT form.
    pub yhat: [Poly; L],
    /// A·y.
    pub w: [Poly; K],
    /// w - c·s2.
    pub wcs2: [Poly; K],
    /// The challenge, then the challenge in the NTT form.
    pub c: Poly,
    pub tmp: Poly,
    pub tmp2: Poly,
    pub hint: [[u8; N / 8]; K],
    pub rho: [u8; 32],
    pub key: [u8; 32],
    pub tr: [u8; 64],
    pub mu: [u8; 64],
    pub rho_pp: [u8; 64],
    pub ctilde: [u8; 64],
    pub packed: [u8; N * 20 / 8],
}

impl<const K: usize, const L: usize> Default for SignWorkspace<K, L> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const K: usize, const L: usize> SignWorkspace<K, L> {
    pub const fn new() -> Self {
        Self {
            zetas: [0; N],
            s1: [ZERO_POLY; L],
            s2: [ZERO_POLY; K],
            t0: [ZERO_POLY; K],
            y: [ZERO_POLY; L],
            yhat: [ZERO_POLY; L],
            w: [ZERO_POLY; K],
            wcs2: [ZERO_POLY; K],
            c: ZERO_POLY,
            tmp: ZERO_POLY,
            tmp2: ZERO_POLY,
            hint: [[0; N / 8]; K],
            rho: [0; 32],
            key: [0; 32],
            tr: [0; 64],
            mu: [0; 64],
            rho_pp: [0; 64],
            ctilde: [0; 64],
            packed: [0; N * 20 / 8],
        }
    }

    /// Overwrite every secret this workspace holds. Callers signing with
    /// a long-lived workspace call this when the operation completes.
    pub fn zeroize(&mut self) {
        let bytes = self as *mut Self as *mut u8;
        let len = core::mem::size_of::<Self>();
        for i in 0..len {
            // SAFETY: `bytes` covers exactly this live, exclusively
            // borrowed struct, and every field is plain data.
            unsafe { core::ptr::write_volatile(bytes.add(i), 0) };
        }
    }
}

/// Scratch for a verification, generic over the number of MATRIX COLUMNS
/// only.
///
/// `K` — the number of rows — does not appear, and that is the whole
/// shape of this type. Verification walks the matrix a row at a time and
/// consumes each row's product immediately: the row's high bits are
/// packed into the challenge hash and never looked at again. So one row
/// of scratch suffices where the signer needs all of them, and an
/// ML-DSA-87 verification fits in about 13 KB rather than 28.
///
/// That is what lets verification happen where it has to happen: a
/// position-independent module has no `.bss` at all — its state arrives
/// as a pointer from the kernel — so a workspace that only fits in a
/// static is a workspace a module cannot have. This one fits on the
/// stack, with room to spare in the 64 KB an isolated module gets.
///
/// Verification touches no secret, so this type has no `zeroize`.
pub struct VerifyWorkspace<const L: usize> {
    pub zetas: [i32; N],
    /// z, transformed in place into the NTT form. Every column is
    /// needed at once — this is the vector the matrix multiplies.
    pub z: [Poly; L],
    /// One row of A·z - c·t1·2^d.
    pub w: Poly,
    /// One row of t1.
    pub t1: Poly,
    /// The challenge, then the challenge in the NTT form.
    pub c: Poly,
    pub tmp: Poly,
    /// The hint bits, one bit per coefficient per row. Fixed at the
    /// widest parameter set because 256 bytes is not worth a dimension.
    pub hint: [[u8; N / 8]; K_MAX],
    pub mu: [u8; 64],
    pub tr: [u8; 64],
    pub ctilde: [u8; 64],
    pub packed: [u8; N * 20 / 8],
}

impl<const L: usize> Default for VerifyWorkspace<L> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const L: usize> VerifyWorkspace<L> {
    pub const fn new() -> Self {
        Self {
            zetas: [0; N],
            z: [ZERO_POLY; L],
            w: ZERO_POLY,
            t1: ZERO_POLY,
            c: ZERO_POLY,
            tmp: ZERO_POLY,
            hint: [[0; N / 8]; K_MAX],
            mu: [0; 64],
            tr: [0; 64],
            ctilde: [0; 64],
            packed: [0; N * 20 / 8],
        }
    }
}

/// Why an ML-DSA entry point refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MlDsaError {
    /// An input or output slice was not the length the parameter set
    /// requires.
    BadLength,
    /// The workspace is dimensioned smaller than the parameter set.
    WorkspaceTooSmall,
    /// A context string longer than the 255 bytes FIPS 204 allows.
    ContextTooLong,
    /// The rejection loop did not converge. FIPS 204 bounds the expected
    /// iteration count in the single digits; this is a corrupted key or
    /// a broken hash, not bad luck.
    NoSignature,
}

/// FIPS 204 caps the context string at 255 bytes, because its length is
/// encoded in one byte of the message prefix.
pub const MAX_CONTEXT: usize = 255;

// ===========================================================================
// Key generation
// ===========================================================================

/// Absorb the FIPS 204 message prefix and the message into `xof`. The
/// prefix is `0x00 ‖ |ctx| ‖ ctx`, which is what separates a plain
/// signature from a pre-hashed one and from a signature under a
/// different context.
pub fn absorb_message(xof: &mut Keccak, ctx: &[u8], msg: &[u8]) {
    xof.update(&[0u8, ctx.len() as u8]);
    xof.update(ctx);
    xof.update(msg);
}

/// Expand the seed into (rho, key, s1-hat, s2-hat, t0-hat) and the
/// encoded public key. Shared by key generation and by signing from a
/// seed, which is why it writes into the signing workspace.
pub fn expand_seed<const K: usize, const L: usize>(
    p: Params,
    xi: &[u8; SEED_LEN],
    ws: &mut SignWorkspace<K, L>,
    pk_out: &mut [u8],
) {
    // (rho, rho', K) <- H(xi ‖ k ‖ l, 128). The dimensions are in the
    // hash input so two parameter sets never derive the same key from
    // the same seed.
    let mut expanded = [0u8; 128];
    let mut xof = Keccak::new(SHAKE256_RATE, SHAKE_PAD);
    xof.update(xi);
    xof.update(&[p.k as u8, p.l as u8]);
    xof.squeeze(&mut expanded);
    ws.rho.copy_from_slice(&expanded[..32]);
    let mut rho_prime = [0u8; 64];
    rho_prime.copy_from_slice(&expanded[32..96]);
    ws.key.copy_from_slice(&expanded[96..128]);

    // s1, s2 <- ExpandS(rho').
    for i in 0..p.l {
        rej_bounded_poly(&rho_prime, i as u16, p.eta, &mut ws.s1[i]);
    }
    for i in 0..p.k {
        rej_bounded_poly(&rho_prime, (p.l + i) as u16, p.eta, &mut ws.s2[i]);
    }

    // t = A·s1 + s2, computed row by row so the matrix is never stored.
    // ws.yhat holds s1-hat while the product is formed; ws.s1 is
    // converted in place afterwards.
    for i in 0..p.l {
        ws.yhat[i] = ws.s1[i];
        ntt(&mut ws.yhat[i], &ws.zetas);
    }
    for r in 0..p.k {
        ws.w[r] = ZERO_POLY;
        for c in 0..p.l {
            rej_ntt_poly(&ws.rho, r as u8, c as u8, &mut ws.tmp);
            pointwise_acc(&mut ws.w[r], &ws.tmp, &ws.yhat[c]);
        }
        inv_ntt(&mut ws.w[r], &ws.zetas);
        for j in 0..N {
            ws.w[r][j] = addq(ws.w[r][j], ws.s2[r][j]);
        }
    }

    // (t1, t0) <- Power2Round(t). t1 goes into the public key; t0 stays
    // private and is kept in the NTT form for signing.
    pk_out[..32].copy_from_slice(&ws.rho);
    for r in 0..p.k {
        for j in 0..N {
            let (t1, t0) = power2round(ws.w[r][j]);
            ws.tmp[j] = t1;
            ws.t0[r][j] = t0;
        }
        let at = 32 + r * (N * 10 / 8);
        simple_bit_pack(&ws.tmp, 10, &mut pk_out[at..at + N * 10 / 8]);
        ntt(&mut ws.t0[r], &ws.zetas);
    }

    // tr = H(pk, 64), the public key's binding into every message hash.
    let mut xof = Keccak::new(SHAKE256_RATE, SHAKE_PAD);
    xof.update(&pk_out[..p.pk_len]);
    xof.squeeze(&mut ws.tr);

    // s1, s2 into the NTT form for signing.
    for i in 0..p.l {
        ws.s1[i] = ws.yhat[i];
    }
    for i in 0..p.k {
        ntt(&mut ws.s2[i], &ws.zetas);
    }
}

/// Generate a key pair from a 32-byte seed, writing the FIPS 204
/// encodings of both halves.
///
/// The seed IS the private key: a custodian that keeps 32 bytes can
/// reproduce `sk_out` exactly. `sk_out` exists for interoperability
/// with implementations that expect the encoded form.
pub fn ml_dsa_keygen<const K: usize, const L: usize>(
    set: MlDsaSet,
    xi: &[u8; SEED_LEN],
    ws: &mut SignWorkspace<K, L>,
    pk_out: &mut [u8],
    sk_out: &mut [u8],
) -> Result<(), MlDsaError> {
    let p = set.params();
    if K < p.k || L < p.l {
        return Err(MlDsaError::WorkspaceTooSmall);
    }
    if pk_out.len() < p.pk_len || sk_out.len() < p.sk_len {
        return Err(MlDsaError::BadLength);
    }
    build_zetas(&mut ws.zetas);
    expand_seed(p, xi, ws, pk_out);

    // skEncode: rho ‖ K ‖ tr ‖ s1 ‖ s2 ‖ t0, the vectors packed with
    // their own bounds. The workspace holds them in the NTT form, so
    // each is transformed back into `tmp` for packing.
    sk_out[..32].copy_from_slice(&ws.rho);
    sk_out[32..64].copy_from_slice(&ws.key);
    sk_out[64..128].copy_from_slice(&ws.tr);
    let eta_len = packed_len(p.eta, p.eta);
    let mut at = 128;
    for i in 0..p.l {
        ws.tmp = ws.s1[i];
        inv_ntt(&mut ws.tmp, &ws.zetas);
        bit_pack(&ws.tmp, p.eta, p.eta, &mut sk_out[at..at + eta_len]);
        at += eta_len;
    }
    for i in 0..p.k {
        ws.tmp = ws.s2[i];
        inv_ntt(&mut ws.tmp, &ws.zetas);
        bit_pack(&ws.tmp, p.eta, p.eta, &mut sk_out[at..at + eta_len]);
        at += eta_len;
    }
    let t0_len = packed_len((1 << (D - 1)) - 1, 1 << (D - 1));
    for i in 0..p.k {
        ws.tmp = ws.t0[i];
        inv_ntt(&mut ws.tmp, &ws.zetas);
        bit_pack(
            &ws.tmp,
            (1 << (D - 1)) - 1,
            1 << (D - 1),
            &mut sk_out[at..at + t0_len],
        );
        at += t0_len;
    }
    Ok(())
}

/// The public key for a seed, without producing the private encoding.
pub fn ml_dsa_public_key<const K: usize, const L: usize>(
    set: MlDsaSet,
    xi: &[u8; SEED_LEN],
    ws: &mut SignWorkspace<K, L>,
    pk_out: &mut [u8],
) -> Result<(), MlDsaError> {
    let p = set.params();
    if K < p.k || L < p.l {
        return Err(MlDsaError::WorkspaceTooSmall);
    }
    if pk_out.len() < p.pk_len {
        return Err(MlDsaError::BadLength);
    }
    build_zetas(&mut ws.zetas);
    expand_seed(p, xi, ws, pk_out);
    Ok(())
}

/// Load an encoded private key into the workspace, in the same shape
/// [`expand_seed`] leaves it.
pub fn load_sk<const K: usize, const L: usize>(p: Params, sk: &[u8], ws: &mut SignWorkspace<K, L>) {
    ws.rho.copy_from_slice(&sk[..32]);
    ws.key.copy_from_slice(&sk[32..64]);
    ws.tr.copy_from_slice(&sk[64..128]);
    let eta_len = packed_len(p.eta, p.eta);
    let mut at = 128;
    for i in 0..p.l {
        bit_unpack(&sk[at..at + eta_len], p.eta, p.eta, &mut ws.s1[i]);
        ntt(&mut ws.s1[i], &ws.zetas);
        at += eta_len;
    }
    for i in 0..p.k {
        bit_unpack(&sk[at..at + eta_len], p.eta, p.eta, &mut ws.s2[i]);
        ntt(&mut ws.s2[i], &ws.zetas);
        at += eta_len;
    }
    let t0_len = packed_len((1 << (D - 1)) - 1, 1 << (D - 1));
    for i in 0..p.k {
        bit_unpack(
            &sk[at..at + t0_len],
            (1 << (D - 1)) - 1,
            1 << (D - 1),
            &mut ws.t0[i],
        );
        ntt(&mut ws.t0[i], &ws.zetas);
        at += t0_len;
    }
}

// ===========================================================================
// Signing
// ===========================================================================

/// The rejection loop, run once the workspace holds rho, key, tr and the
/// secret vectors in the NTT form.
pub fn sign_expanded<const K: usize, const L: usize>(
    p: Params,
    ws: &mut SignWorkspace<K, L>,
    ctx: &[u8],
    msg: &[u8],
    sig_out: &mut [u8],
) -> Result<(), MlDsaError> {
    // mu = H(tr ‖ 0x00 ‖ |ctx| ‖ ctx ‖ M, 64).
    let mut xof = Keccak::new(SHAKE256_RATE, SHAKE_PAD);
    xof.update(&ws.tr);
    absorb_message(&mut xof, ctx, msg);
    xof.squeeze(&mut ws.mu);

    // rho'' = H(K ‖ rnd ‖ mu, 64) with rnd all zero — the deterministic
    // variant of FIPS 204 §3.4.
    let mut xof = Keccak::new(SHAKE256_RATE, SHAKE_PAD);
    xof.update(&ws.key);
    xof.update(&[0u8; 32]);
    xof.update(&ws.mu);
    xof.squeeze(&mut ws.rho_pp);

    let w1_bits = bitlen(((Q - 1) / (2 * p.gamma2) - 1) as u32);
    let w1_len = N * w1_bits / 8;
    let z_len = packed_len(p.gamma1 - 1, p.gamma1);

    // FIPS 204 bounds the expected number of iterations in the single
    // digits; a cap two orders of magnitude above that separates "bad
    // luck" from "this key or hash is broken" without ever rejecting a
    // signature that would have succeeded.
    const MAX_ITERATIONS: u16 = 1000;
    let mut kappa: u16 = 0;

    for _ in 0..MAX_ITERATIONS {
        expand_mask(&ws.rho_pp, kappa, p.gamma1, &mut ws.y[..p.l]);
        kappa = kappa.wrapping_add(p.l as u16);

        for i in 0..p.l {
            ws.yhat[i] = ws.y[i];
            ntt(&mut ws.yhat[i], &ws.zetas);
        }

        // w = A·y, and c~ = H(mu ‖ w1Encode(HighBits(w))).
        let mut xof = Keccak::new(SHAKE256_RATE, SHAKE_PAD);
        xof.update(&ws.mu);
        for r in 0..p.k {
            ws.w[r] = ZERO_POLY;
            for c in 0..p.l {
                rej_ntt_poly(&ws.rho, r as u8, c as u8, &mut ws.tmp);
                pointwise_acc(&mut ws.w[r], &ws.tmp, &ws.yhat[c]);
            }
            inv_ntt(&mut ws.w[r], &ws.zetas);
            for j in 0..N {
                ws.tmp[j] = high_bits(ws.w[r][j], p.gamma2);
            }
            simple_bit_pack(&ws.tmp, w1_bits, &mut ws.packed[..w1_len]);
            xof.update(&ws.packed[..w1_len]);
        }
        xof.squeeze(&mut ws.ctilde[..p.ctilde_len]);

        // c = SampleInBall(c~), then c-hat for the three products.
        let mut ctilde = [0u8; 64];
        ctilde[..p.ctilde_len].copy_from_slice(&ws.ctilde[..p.ctilde_len]);
        sample_in_ball(&ctilde[..p.ctilde_len], p.tau, &mut ws.c);
        ntt(&mut ws.c, &ws.zetas);

        // z = y + c·s1.
        let mut z_ok = true;
        for i in 0..p.l {
            pointwise(&mut ws.tmp, &ws.c, &ws.s1[i]);
            inv_ntt(&mut ws.tmp, &ws.zetas);
            for j in 0..N {
                ws.y[i][j] = addq(ws.y[i][j], ws.tmp[j]);
            }
            if inf_norm(&ws.y[i]) >= p.gamma1 - p.beta {
                z_ok = false;
            }
        }
        if !z_ok {
            continue;
        }

        // r0 = LowBits(w - c·s2).
        let mut r0_ok = true;
        for r in 0..p.k {
            pointwise(&mut ws.tmp, &ws.c, &ws.s2[r]);
            inv_ntt(&mut ws.tmp, &ws.zetas);
            for j in 0..N {
                ws.wcs2[r][j] = subq(ws.w[r][j], ws.tmp[j]);
            }
            for j in 0..N {
                r0_ok &= abs_ct(decompose(ws.wcs2[r][j], p.gamma2).1) < p.gamma2 - p.beta;
            }
        }
        if !r0_ok {
            continue;
        }

        // h = MakeHint(-c·t0, w - c·s2 + c·t0), rejected if c·t0 is too
        // large or the hint does not fit in omega bits.
        let mut hint_ok = true;
        let mut hint_weight = 0usize;
        for r in 0..p.k {
            pointwise(&mut ws.tmp2, &ws.c, &ws.t0[r]);
            inv_ntt(&mut ws.tmp2, &ws.zetas);
            if inf_norm(&ws.tmp2) >= p.gamma2 {
                hint_ok = false;
                break;
            }
            ws.hint[r] = [0u8; N / 8];
            for j in 0..N {
                let ct0 = ws.tmp2[j];
                let rr = addq(ws.wcs2[r][j], ct0);
                let h = u8::from(make_hint(subq(0, ct0), rr, p.gamma2));
                ws.hint[r][j / 8] |= h << (j % 8);
                hint_weight += usize::from(h);
            }
        }
        if !hint_ok || hint_weight > p.omega {
            continue;
        }

        // sigEncode: c~ ‖ z ‖ HintBitPack(h).
        sig_out[..p.ctilde_len].copy_from_slice(&ws.ctilde[..p.ctilde_len]);
        let mut at = p.ctilde_len;
        for i in 0..p.l {
            bit_pack(
                &ws.y[i],
                p.gamma1 - 1,
                p.gamma1,
                &mut sig_out[at..at + z_len],
            );
            at += z_len;
        }
        let hints = &mut sig_out[at..at + p.omega + p.k];
        hints.fill(0);
        let mut index = 0usize;
        for r in 0..p.k {
            for j in 0..N {
                if ws.hint[r][j / 8] & (1 << (j % 8)) != 0 {
                    hints[index] = j as u8;
                    index += 1;
                }
            }
            hints[p.omega + r] = index as u8;
        }
        return Ok(());
    }
    Err(MlDsaError::NoSignature)
}

/// The infinity norm of a polynomial, read through the signed
/// representative of each coefficient.
pub fn inf_norm(p: &Poly) -> i32 {
    inf_norm_of(p)
}

/// [`inf_norm`] of any run of coefficients.
pub fn inf_norm_of(p: &[i32]) -> i32 {
    let mut max = 0i32;
    for &c in p.iter() {
        let v = abs_ct(mod_pm_q(c));
        let d = max - v;
        max -= d & (d >> 31);
    }
    max
}

/// Sign `msg` under `ctx` with the seed the key was generated from.
///
/// This is the entry point a key custodian uses: it never materialises
/// the encoded private key, so the only secret that has to be stored,
/// sealed and handled is the 32-byte seed.
pub fn ml_dsa_sign_seed<const K: usize, const L: usize>(
    set: MlDsaSet,
    xi: &[u8; SEED_LEN],
    ctx: &[u8],
    msg: &[u8],
    ws: &mut SignWorkspace<K, L>,
    sig_out: &mut [u8],
) -> Result<usize, MlDsaError> {
    let p = set.params();
    if K < p.k || L < p.l {
        return Err(MlDsaError::WorkspaceTooSmall);
    }
    if ctx.len() > MAX_CONTEXT {
        return Err(MlDsaError::ContextTooLong);
    }
    if sig_out.len() < p.sig_len {
        return Err(MlDsaError::BadLength);
    }
    build_zetas(&mut ws.zetas);
    let mut pk = [0u8; PK_MAX];
    expand_seed(p, xi, ws, &mut pk);
    sign_expanded(p, ws, ctx, msg, sig_out)?;
    Ok(p.sig_len)
}

/// Sign `msg` under `ctx` with an encoded FIPS 204 private key.
pub fn ml_dsa_sign<const K: usize, const L: usize>(
    set: MlDsaSet,
    sk: &[u8],
    ctx: &[u8],
    msg: &[u8],
    ws: &mut SignWorkspace<K, L>,
    sig_out: &mut [u8],
) -> Result<usize, MlDsaError> {
    let p = set.params();
    if K < p.k || L < p.l {
        return Err(MlDsaError::WorkspaceTooSmall);
    }
    if ctx.len() > MAX_CONTEXT {
        return Err(MlDsaError::ContextTooLong);
    }
    if sk.len() < p.sk_len || sig_out.len() < p.sig_len {
        return Err(MlDsaError::BadLength);
    }
    build_zetas(&mut ws.zetas);
    load_sk(p, sk, ws);
    sign_expanded(p, ws, ctx, msg, sig_out)?;
    Ok(p.sig_len)
}

// ===========================================================================
// Verification
// ===========================================================================

/// Verify `sig` over `msg` under `ctx` against an encoded public key.
///
/// Returns `false` for every failure, including a malformed signature: a
/// verifier that distinguished "wrong" from "malformed" would hand an
/// attacker a decoder oracle, and neither answer admits the signature.
pub fn ml_dsa_verify<const L: usize>(
    set: MlDsaSet,
    pk: &[u8],
    ctx: &[u8],
    msg: &[u8],
    sig: &[u8],
    ws: &mut VerifyWorkspace<L>,
) -> bool {
    let p = set.params();
    if L < p.l {
        return false;
    }
    if pk.len() != p.pk_len || sig.len() != p.sig_len || ctx.len() > MAX_CONTEXT {
        return false;
    }
    build_zetas(&mut ws.zetas);

    // pkDecode. t1 is unpacked a row at a time inside the product loop
    // below, so only rho is read here.
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&pk[..32]);

    // sigDecode: c~, z, and the hint. A hint that does not decode is a
    // refusal, not a zero hint.
    ws.ctilde[..p.ctilde_len].copy_from_slice(&sig[..p.ctilde_len]);
    let z_len = packed_len(p.gamma1 - 1, p.gamma1);
    let mut at = p.ctilde_len;
    for i in 0..p.l {
        bit_unpack(&sig[at..at + z_len], p.gamma1 - 1, p.gamma1, &mut ws.z[i]);
        at += z_len;
    }
    if !hint_bit_unpack(p, &sig[at..at + p.omega + p.k], &mut ws.hint[..p.k]) {
        return false;
    }

    // ||z||inf < gamma1 - beta, checked before z is transformed.
    for i in 0..p.l {
        if inf_norm(&ws.z[i]) >= p.gamma1 - p.beta {
            return false;
        }
    }

    // mu = H(H(pk, 64) ‖ 0x00 ‖ |ctx| ‖ ctx ‖ M, 64).
    let mut xof = Keccak::new(SHAKE256_RATE, SHAKE_PAD);
    xof.update(pk);
    xof.squeeze(&mut ws.tr);
    let mut xof = Keccak::new(SHAKE256_RATE, SHAKE_PAD);
    xof.update(&ws.tr);
    absorb_message(&mut xof, ctx, msg);
    xof.squeeze(&mut ws.mu);

    // c = SampleInBall(c~), c-hat.
    let mut ctilde = [0u8; 64];
    ctilde[..p.ctilde_len].copy_from_slice(&ws.ctilde[..p.ctilde_len]);
    sample_in_ball(&ctilde[..p.ctilde_len], p.tau, &mut ws.c);
    ntt(&mut ws.c, &ws.zetas);

    // z-hat. Every column is needed at once, so this is the one vector
    // that is transformed up front.
    for i in 0..p.l {
        ntt(&mut ws.z[i], &ws.zetas);
    }

    // w'approx = A·z - c·t1·2^d, then w1' = UseHint(h, w'approx).
    //
    // One row at a time: the row of A is expanded, multiplied, subtracted,
    // hinted, packed and absorbed, and then nothing refers to it again.
    // That is what keeps this loop's working set at a single polynomial
    // rather than the whole k-vector.
    let w1_bits = bitlen(((Q - 1) / (2 * p.gamma2) - 1) as u32);
    let w1_len = N * w1_bits / 8;
    let mut xof = Keccak::new(SHAKE256_RATE, SHAKE_PAD);
    xof.update(&ws.mu);
    for r in 0..p.k {
        ws.w = ZERO_POLY;
        for c in 0..p.l {
            rej_ntt_poly(&rho, r as u8, c as u8, &mut ws.tmp);
            pointwise_acc(&mut ws.w, &ws.tmp, &ws.z[c]);
        }
        let at = 32 + r * (N * 10 / 8);
        simple_bit_unpack(&pk[at..at + N * 10 / 8], 10, &mut ws.t1);
        for j in 0..N {
            ws.t1[j] = mulq(ws.t1[j], 1 << D);
        }
        ntt(&mut ws.t1, &ws.zetas);
        pointwise(&mut ws.tmp, &ws.c, &ws.t1);
        for j in 0..N {
            ws.w[j] = subq(ws.w[j], ws.tmp[j]);
        }
        inv_ntt(&mut ws.w, &ws.zetas);
        for j in 0..N {
            let bit = ws.hint[r][j / 8] & (1 << (j % 8)) != 0;
            ws.tmp[j] = use_hint(bit, ws.w[j], p.gamma2);
        }
        simple_bit_pack(&ws.tmp, w1_bits, &mut ws.packed[..w1_len]);
        xof.update(&ws.packed[..w1_len]);
    }
    let mut recomputed = [0u8; 64];
    xof.squeeze(&mut recomputed[..p.ctilde_len]);

    // Equality over the challenge hash, without an early exit.
    let mut diff = 0u8;
    for (a, b) in recomputed[..p.ctilde_len]
        .iter()
        .zip(ws.ctilde[..p.ctilde_len].iter())
    {
        diff |= a ^ b;
    }
    diff == 0
}

/// HintBitUnpack (FIPS 204 Algorithm 21). Returns false for any encoding
/// the standard rejects: indices out of order, a running count that goes
/// backwards or past omega, or a non-zero byte in the unused tail.
pub fn hint_bit_unpack(p: Params, src: &[u8], hint: &mut [[u8; N / 8]]) -> bool {
    for h in hint.iter_mut() {
        *h = [0u8; N / 8];
    }
    let mut index = 0usize;
    for (r, row) in hint.iter_mut().enumerate().take(p.k) {
        let end = src[p.omega + r] as usize;
        if end < index || end > p.omega {
            return false;
        }
        let first = index;
        while index < end {
            if index > first && src[index - 1] >= src[index] {
                return false;
            }
            let bit = src[index] as usize;
            row[bit / 8] |= 1 << (bit % 8);
            index += 1;
        }
    }
    // The unused tail must be zero: a non-zero byte there is a second
    // encoding of the same hint, and two encodings of one signature is two
    // signatures for one message.
    if src[index..p.omega].iter().any(|&b| b != 0) {
        return false;
    }
    true
}

// ===========================================================================
// Paced signing
// ===========================================================================
//
// A key vault on a microcontroller answers each call inside its caller's
// step (`crate::crypto::pace`), so a signature runs as units, each with a
// pinned instruction cost, spent through a `Meter`: Keccak permutations a
// slice of rounds at a time, sponge blocks absorbed and squeezed, the
// samplers a sponge block at a time, NTTs a run of butterflies at a time,
// and the pointwise products, roundings, checks and encodings a span of
// coefficients at a time; the runs and spans are smaller on a Cortex-M0+.
//
// The schedule is public but for what FIPS 204 itself leaks. Every
// iteration of the rejection loop runs the same units whatever it
// concludes (the z, r0 and hint checks all run before the verdict), so a
// signature's call count tells only how many iterations it took: the
// standard's public-by-design leak. ExpandS's rejection sampler reads as
// many SHAKE256 blocks as its stream needs, which depends on the discarded
// nibbles alone and is fixed for a key, as in every conforming key
// generation. The matrix and the challenge are expanded from public seeds.

/// What each unit of a paced ML-DSA signature ([`MlDsaSignJob`]) costs, in
/// instructions of the module build (`opt-level=2`, one codegen unit,
/// ROPI): an upper bound on what the unit executes for every parameter
/// set, measured under QEMU `-icount` and held within 10% below each
/// figure. Cortex-M33 (thumbv8m.main) figures, and Cortex-M0 (thumbv6m)
/// figures for the M0's smaller units ([`super::BUTTERFLIES_PER_UNIT`],
/// [`super::COEFFS_PER_UNIT`], [`super::MUL_COEFFS_PER_UNIT`],
/// [`super::SPLIT_COEFFS_PER_UNIT`], [`super::ETA_BYTES_PER_UNIT`],
/// [`crate::crypto::sha3::ROUNDS_PER_SLICE`]); cores that sign whole spend
/// an unbounded meter and never read them.
pub mod ml_dsa_cost {
    #[cfg(not(all(target_arch = "arm", not(target_has_atomic = "ptr"))))]
    mod figures {
        /// A span of the twiddle table's powers, or of their permutation.
        pub const SETUP: u32 = 7_950;
        /// [`crate::crypto::sha3::ROUNDS_PER_SLICE`] rounds of Keccak-f[1600].
        pub const KECCAK_SLICE: u32 = 14_100;
        /// A sponge reset, a block absorbed or squeezed, a padding.
        pub const SPONGE: u32 = 5_250;
        /// One SHAKE128 block's coefficients of a matrix polynomial.
        pub const SAMPLE_UNIFORM: u32 = 5_450;
        /// [`super::super::ETA_BYTES_PER_UNIT`] bytes' coefficients of a
        /// secret polynomial.
        pub const SAMPLE_ETA: u32 = 10_450;
        /// One SHAKE256 block's positions of the challenge.
        pub const SAMPLE_BALL: u32 = 9_450;
        /// [`super::super::BUTTERFLIES_PER_UNIT`] butterflies of a forward NTT
        /// (with the copy of its input).
        pub const NTT_SLICE: u32 = 15_050;
        /// As many of an inverse NTT.
        pub const INV_NTT_SLICE: u32 = 17_600;
        /// A span of the inverse NTT's 256^-1 scaling.
        pub const INV_NTT_SCALE: u32 = 7_900;
        /// A span of a pointwise product, accumulated or not.
        pub const POLY_MUL: u32 = 9_250;
        /// `t = A·s1 + s2`: a span of a row's `s2` added.
        pub const T_ROW: u32 = 2_350;
        /// A span of a row of `t` rounded into `t1`, packed, and `t0`.
        pub const PK_ROW: u32 = 17_100;
        /// `s1` back from the NTT copy.
        pub const S1_COPY: u32 = 6_650;
        /// A span of one polynomial of the mask unpacked.
        pub const MASK_UNPACK: u32 = 11_100;
        /// A span of a row's high bits, packed.
        pub const W1_ROW: u32 = 10_650;
        /// A span of a row of `z = y + c·s1` and its norm.
        pub const Z_ROW: u32 = 4_900;
        /// A span of a row of `w - c·s2` and its low bits' check.
        pub const R0_ROW: u32 = 14_650;
        /// A span of a row of `c·t0`'s norm and the hint.
        pub const HINT_ROW: u32 = 11_050;
        /// A span of a row of `z` packed into the signature.
        pub const ENC_Z: u32 = 19_450;
        /// A row of the hint packed into the signature.
        pub const ENC_HINT: u32 = 3_250;
        /// [`super::super::WIPE_WORDS`] words of the workspace wiped.
        pub const WIPE: u32 = 3_600;
    }
    #[cfg(all(target_arch = "arm", not(target_has_atomic = "ptr")))]
    mod figures {
        pub const SETUP: u32 = 7_150;
        pub const KECCAK_SLICE: u32 = 12_600;
        pub const SPONGE: u32 = 8_050;
        pub const SAMPLE_UNIFORM: u32 = 8_000;
        pub const SAMPLE_ETA: u32 = 7_700;
        pub const SAMPLE_BALL: u32 = 11_850;
        pub const NTT_SLICE: u32 = 9_700;
        pub const INV_NTT_SLICE: u32 = 9_850;
        pub const INV_NTT_SCALE: u32 = 7_000;
        pub const POLY_MUL: u32 = 7_500;
        pub const T_ROW: u32 = 1_250;
        pub const PK_ROW: u32 = 10_650;
        pub const S1_COPY: u32 = 6_950;
        pub const MASK_UNPACK: u32 = 5_600;
        pub const W1_ROW: u32 = 7_300;
        pub const Z_ROW: u32 = 2_300;
        pub const R0_ROW: u32 = 10_300;
        pub const HINT_ROW: u32 = 7_950;
        pub const ENC_Z: u32 = 9_100;
        pub const ENC_HINT: u32 = 3_800;
        pub const WIPE: u32 = 5_050;
    }
    pub use figures::*;

    /// The dearest unit: no budget below it can run a paced signature.
    pub const MAX_UNIT: u32 = max_of(&[
        SETUP,
        KECCAK_SLICE,
        SPONGE,
        SAMPLE_UNIFORM,
        SAMPLE_ETA,
        SAMPLE_BALL,
        NTT_SLICE,
        INV_NTT_SLICE,
        INV_NTT_SCALE,
        POLY_MUL,
        T_ROW,
        PK_ROW,
        S1_COPY,
        MASK_UNPACK,
        W1_ROW,
        Z_ROW,
        R0_ROW,
        HINT_ROW,
        ENC_Z,
        ENC_HINT,
        WIPE,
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

/// Workspace words one wiping unit zeroes.
pub const WIPE_WORDS: usize = 2048;

/// Butterflies of an NTT one unit runs: two layers on a Cortex-M33, a
/// quarter of a layer on a Cortex-M0+, whose 64-bit products are library
/// calls.
#[cfg(not(all(target_arch = "arm", not(target_has_atomic = "ptr"))))]
pub const BUTTERFLIES_PER_UNIT: usize = 256;
#[cfg(all(target_arch = "arm", not(target_has_atomic = "ptr")))]
pub const BUTTERFLIES_PER_UNIT: usize = 32;

/// Coefficients of a polynomial one row unit (an addition, a rounding into
/// `t1` and `t0`, a norm check, a packing) covers, on the same terms.
#[cfg(not(all(target_arch = "arm", not(target_has_atomic = "ptr"))))]
pub const COEFFS_PER_UNIT: usize = 256;
#[cfg(all(target_arch = "arm", not(target_has_atomic = "ptr")))]
pub const COEFFS_PER_UNIT: usize = 64;

/// Coefficients one unit multiplying each by a residue covers (a span of
/// the twiddle table's powers or its permutation, of the inverse NTT's
/// scaling, of a pointwise product).
#[cfg(not(all(target_arch = "arm", not(target_has_atomic = "ptr"))))]
pub const MUL_COEFFS_PER_UNIT: usize = 256;
#[cfg(all(target_arch = "arm", not(target_has_atomic = "ptr")))]
pub const MUL_COEFFS_PER_UNIT: usize = 32;

/// Coefficients one unit decomposing or unpacking each covers (a span of
/// the mask unpacked, of a row's high bits, of a row's hint).
#[cfg(not(all(target_arch = "arm", not(target_has_atomic = "ptr"))))]
pub const SPLIT_COEFFS_PER_UNIT: usize = 128;
#[cfg(all(target_arch = "arm", not(target_has_atomic = "ptr")))]
pub const SPLIT_COEFFS_PER_UNIT: usize = 32;

/// Bytes of a SHAKE256 block one secret-sampling unit reads: the whole
/// block on a Cortex-M33, half of it on a Cortex-M0+.
#[cfg(not(all(target_arch = "arm", not(target_has_atomic = "ptr"))))]
pub const ETA_BYTES_PER_UNIT: usize = SHAKE256_RATE;
#[cfg(all(target_arch = "arm", not(target_has_atomic = "ptr")))]
pub const ETA_BYTES_PER_UNIT: usize = SHAKE256_RATE / 2;

/// Butterflies of a whole transform: eight layers of 128.
const TRANSFORM_BUTTERFLIES: usize = 8 * N / 2;

/// The rejection loop's iteration cap, as [`sign_expanded`]'s.
const MAX_ITERATIONS: u16 = 1000;

/// What an [`MlDsaSignJob::advance`] or [`MlDsaPublicJob::advance`] call
/// came to.
pub enum MlDsaStep {
    /// More units remain: call again with the same arguments.
    Pending,
    /// The signature (or public key) is in the output, its length this. The
    /// job and the workspace are wiped.
    Done(usize),
    /// No output, for this reason. The job and the workspace are wiped.
    Failed(MlDsaError),
}

// Phases.
const MP_IDLE: u8 = 0;
const MP_SETUP: u8 = 1;
const MP_SEED: u8 = 2;
const MP_SEED_OUT: u8 = 3;
const MP_S_ABSORB: u8 = 4;
const MP_S_SAMPLE: u8 = 5;
const MP_NTT: u8 = 6;
const MP_INV_NTT: u8 = 7;
const MP_INV_NTT_SCALE: u8 = 8;
const MP_A_ABSORB: u8 = 9;
const MP_A_SAMPLE: u8 = 10;
const MP_A_ACC: u8 = 11;
const MP_T_ROW: u8 = 12;
const MP_PK_START: u8 = 13;
const MP_PK_ROW: u8 = 14;
const MP_PK_ABSORB: u8 = 15;
const MP_TR_OUT: u8 = 16;
const MP_S1_COPY: u8 = 17;
const MP_MU_ABSORB: u8 = 18;
const MP_MU_OUT: u8 = 19;
const MP_RHOPP_OUT: u8 = 20;
const MP_MASK_START: u8 = 21;
const MP_MASK_SQUEEZE: u8 = 22;
const MP_MASK_UNPACK: u8 = 23;
const MP_W_START: u8 = 24;
const MP_W1_ROW: u8 = 25;
const MP_W1_ABSORB: u8 = 26;
const MP_CTILDE: u8 = 27;
const MP_BALL_SIGNS: u8 = 28;
const MP_BALL: u8 = 29;
const MP_Z_MUL: u8 = 30;
const MP_Z_ROW: u8 = 31;
const MP_R0_MUL: u8 = 32;
const MP_R0_ROW: u8 = 33;
const MP_H_MUL: u8 = 34;
const MP_H_ROW: u8 = 35;
const MP_ENC_Z: u8 = 36;
const MP_ENC_HINT: u8 = 37;
const MP_WIPE: u8 = 38;

// The polynomial a transform works on.
const PT_S2: u8 = 0;
const PT_T0: u8 = 1;
const PT_YHAT: u8 = 2;
const PT_W: u8 = 3;
const PT_C: u8 = 4;
const PT_TMP: u8 = 5;
const PT_TMP2: u8 = 6;

// Where a transform's input is copied from first.
const PC_NONE: u8 = 0;
const PC_S1: u8 = 1;
const PC_Y: u8 = 2;

// What follows a transform.
const PA_S1_NTT: u8 = 0;
const PA_T_INV: u8 = 1;
const PA_T0_NTT: u8 = 2;
const PA_S2_NTT: u8 = 3;
const PA_MASK_NTT: u8 = 4;
const PA_W_INV: u8 = 5;
const PA_C_NTT: u8 = 6;
const PA_Z_INV: u8 = 7;
const PA_R0_INV: u8 = 8;
const PA_H_INV: u8 = 9;

/// Bytes of one row of `t1` packed.
const T1_ROW_LEN: usize = N * 10 / 8;

/// A paced deterministic ML-DSA signature from a seed, byte for byte
/// [`ml_dsa_sign_seed`]: the key's expansion, `mu` and `rho''`, then the
/// rejection loop, as units of [`ml_dsa_cost`] run by
/// [`advance`](Self::advance) while a [`Meter`] allows.
///
/// The seed, the context, the message, the workspace and the signature
/// buffer are given again to every call; the polynomials live in the
/// workspace, and the job holds only its place and two sponges. The public
/// key is never materialised: `tr` is hashed from its rows as they are
/// rounded. A finished or failed job wipes the workspace in units of its
/// own before it answers, so no call wipes 67 KB at once;
/// [`zeroise`](Self::zeroise) wipes the job alone, for a caller that
/// abandons one and wipes the workspace itself.
///
/// [`Meter`]: crate::crypto::pace::Meter
pub struct MlDsaSignJob {
    set: MlDsaSet,
    phase: u8,
    /// Whether the matrix rows are those of `A·y` (signing) or of `A·s1`.
    signing: bool,
    /// Whether the job stops at the public key, written to its output.
    public: bool,
    /// Row (or vector index) and column.
    r: u8,
    c: u8,
    /// The transform in flight: its polynomial, the layer reached, where
    /// its input is copied from, and what follows it.
    target: u8,
    target_i: u8,
    /// Butterflies of the transform run, of 1024 (eight layers of 128).
    bf: u16,
    copy: u8,
    after: u8,
    /// A sampler's coefficients written.
    at: u16,
    /// Coefficients of a row unit's polynomial done, a span at a time.
    span: u16,
    /// Bytes of a stream absorbed or squeezed, or workspace words wiped.
    off: usize,
    kappa: u16,
    iterations: u16,
    z_ok: bool,
    r0_ok: bool,
    hint_ok: bool,
    weight: u16,
    signs: [u8; 8],
    /// What the job answers once the workspace is wiped: a signature's
    /// length, or an error.
    outcome: Result<usize, MlDsaError>,
    /// The samplers' sponge.
    inner: PacedSponge,
    /// The sponge of `tr`, `mu`, `rho''` and the commitment hash.
    outer: PacedSponge,
}

impl MlDsaSignJob {
    /// No signature in hand.
    pub const fn empty() -> Self {
        Self {
            set: MlDsaSet::MlDsa44,
            phase: MP_IDLE,
            signing: false,
            public: false,
            r: 0,
            c: 0,
            target: 0,
            target_i: 0,
            bf: 0,
            copy: PC_NONE,
            after: 0,
            at: 0,
            span: 0,
            off: 0,
            kappa: 0,
            iterations: 0,
            z_ok: false,
            r0_ok: false,
            hint_ok: false,
            weight: 0,
            signs: [0; 8],
            outcome: Err(MlDsaError::NoSignature),
            inner: PacedSponge::new(SHAKE256_RATE, SHAKE_PAD),
            outer: PacedSponge::new(SHAKE256_RATE, SHAKE_PAD),
        }
    }

    /// A signature under `set` from its first unit.
    pub const fn start(set: MlDsaSet) -> Self {
        let mut j = Self::empty();
        j.set = set;
        j.phase = MP_SETUP;
        j
    }

    /// Whether a signature is in hand.
    pub fn is_active(&self) -> bool {
        self.phase != MP_IDLE
    }

    /// The figure of the unit that runs next, from [`ml_dsa_cost`].
    pub fn next_unit_cost(&self) -> u32 {
        use ml_dsa_cost as c;
        if self.inner.pending() || self.outer.pending() {
            return c::KECCAK_SLICE;
        }
        match self.phase {
            MP_SETUP => c::SETUP,
            MP_S_SAMPLE => c::SAMPLE_ETA,
            MP_NTT => c::NTT_SLICE,
            MP_INV_NTT => c::INV_NTT_SLICE,
            MP_INV_NTT_SCALE => c::INV_NTT_SCALE,
            MP_A_SAMPLE => c::SAMPLE_UNIFORM,
            MP_A_ACC | MP_Z_MUL | MP_R0_MUL | MP_H_MUL => c::POLY_MUL,
            MP_T_ROW => c::T_ROW,
            MP_PK_ROW => c::PK_ROW,
            MP_S1_COPY => c::S1_COPY,
            MP_MASK_UNPACK => c::MASK_UNPACK,
            MP_W1_ROW => c::W1_ROW,
            MP_BALL => c::SAMPLE_BALL,
            MP_Z_ROW => c::Z_ROW,
            MP_R0_ROW => c::R0_ROW,
            MP_H_ROW => c::HINT_ROW,
            MP_ENC_Z => c::ENC_Z,
            MP_ENC_HINT => c::ENC_HINT,
            MP_WIPE => c::WIPE,
            _ => c::SPONGE,
        }
    }

    /// Run units of the signature of `msg` under `ctx` and the key of seed
    /// `xi` while `meter` allows.
    pub fn advance<const K: usize, const L: usize>(
        &mut self,
        xi: &[u8; SEED_LEN],
        ctx: &[u8],
        msg: &[u8],
        ws: &mut SignWorkspace<K, L>,
        sig_out: &mut [u8],
        meter: &mut crate::crypto::pace::Meter,
    ) -> MlDsaStep {
        let p = self.set.params();
        let refused = if K < p.k || L < p.l {
            Some(MlDsaError::WorkspaceTooSmall)
        } else if ctx.len() > MAX_CONTEXT {
            Some(MlDsaError::ContextTooLong)
        } else if sig_out.len() < p.sig_len {
            Some(MlDsaError::BadLength)
        } else {
            None
        };
        if let Some(e) = refused {
            if let Some(step) = self.refuse(e) {
                return step;
            }
        }
        self.run(xi, ctx, msg, ws, sig_out, meter)
    }

    /// A refusal: before the first unit the job is wiped and answers `e`;
    /// mid job the workspace holds the key, so it is wiped in units first.
    fn refuse(&mut self, e: MlDsaError) -> Option<MlDsaStep> {
        if self.phase == MP_SETUP {
            self.zeroise();
            return Some(MlDsaStep::Failed(e));
        }
        if self.phase != MP_IDLE && self.phase != MP_WIPE {
            self.outcome = Err(e);
            self.phase = MP_WIPE;
            self.off = 0;
        }
        None
    }

    /// Run units while `meter` allows; `out` takes the signature or the
    /// public key.
    fn run<const K: usize, const L: usize>(
        &mut self,
        xi: &[u8; SEED_LEN],
        ctx: &[u8],
        msg: &[u8],
        ws: &mut SignWorkspace<K, L>,
        out: &mut [u8],
        meter: &mut crate::crypto::pace::Meter,
    ) -> MlDsaStep {
        let p = self.set.params();
        while self.phase != MP_IDLE && meter.take(self.next_unit_cost()) {
            if self.inner.pending() {
                self.inner.permute_slice();
                continue;
            }
            if self.outer.pending() {
                self.outer.permute_slice();
                continue;
            }
            if self.phase == MP_WIPE {
                if wipe_words(ws, self.off) {
                    let outcome = self.outcome;
                    self.zeroise();
                    return match outcome {
                        Ok(n) => MlDsaStep::Done(n),
                        Err(e) => MlDsaStep::Failed(e),
                    };
                }
                self.off += WIPE_WORDS;
                continue;
            }
            self.unit(p, xi, ctx, msg, ws, out);
        }
        MlDsaStep::Pending
    }

    /// The coefficients the row unit in hand covers, `width` a unit.
    fn span_range(&self, width: usize) -> (usize, usize) {
        let j0 = self.span as usize;
        (j0, j0 + width)
    }

    /// Close a row unit's span of `width` coefficients: true once `len`
    /// are done, the next row unit starting from the first.
    fn span_end(&mut self, width: usize, len: usize) -> bool {
        self.span += width as u16;
        if usize::from(self.span) < len {
            return false;
        }
        self.span = 0;
        true
    }

    /// Start a transform of polynomial `target`/`i`, its input copied from
    /// `copy` first, `after` following it.
    fn transform(&mut self, inverse: bool, target: u8, i: usize, copy: u8, after: u8) {
        self.phase = if inverse { MP_INV_NTT } else { MP_NTT };
        self.target = target;
        self.target_i = i as u8;
        self.bf = 0;
        self.copy = copy;
        self.after = after;
    }

    /// One unit of the phase in hand; no permutation is pending.
    fn unit<const K: usize, const L: usize>(
        &mut self,
        p: Params,
        xi: &[u8; SEED_LEN],
        ctx: &[u8],
        msg: &[u8],
        ws: &mut SignWorkspace<K, L>,
        sig_out: &mut [u8],
    ) {
        let r = self.r as usize;
        match self.phase {
            MP_SETUP => {
                // `build_zetas` a span at a time: the powers of the root in
                // `tmp`, then their bit-reversed order, span by span.
                if MUL_COEFFS_PER_UNIT == N {
                    build_zetas(&mut ws.zetas);
                    self.outer.reset(SHAKE256_RATE, SHAKE_PAD);
                    self.phase = MP_SEED;
                    return;
                }
                let (j0, j1) = self.span_range(MUL_COEFFS_PER_UNIT);
                if j1 <= N {
                    let mut acc = if j0 == 0 {
                        1
                    } else {
                        mulq(ws.tmp[j0 - 1], 1753)
                    };
                    for j in j0..j1 {
                        ws.tmp[j] = acc;
                        acc = mulq(acc, 1753);
                    }
                } else {
                    for i in j0 - N..j1 - N {
                        ws.zetas[i] = ws.tmp[(i as u8).reverse_bits() as usize];
                    }
                }
                if !self.span_end(MUL_COEFFS_PER_UNIT, 2 * N) {
                    return;
                }
                self.outer.reset(SHAKE256_RATE, SHAKE_PAD);
                self.phase = MP_SEED;
            }
            MP_SEED => {
                // (rho, rho', K) <- H(xi ‖ k ‖ l, 128), as `expand_seed`.
                self.outer.absorb(xi);
                self.outer.absorb(&[p.k as u8, p.l as u8]);
                self.outer.finish();
                self.phase = MP_SEED_OUT;
            }
            MP_SEED_OUT => {
                let mut expanded = [0u8; 128];
                self.outer.squeeze(&mut expanded);
                ws.rho.copy_from_slice(&expanded[..32]);
                // rho' is held where rho'' later goes.
                ws.rho_pp.copy_from_slice(&expanded[32..96]);
                ws.key.copy_from_slice(&expanded[96..]);
                wipe_bytes(&mut expanded);
                self.r = 0;
                self.phase = MP_S_ABSORB;
            }
            MP_S_ABSORB => {
                self.inner.reset(SHAKE256_RATE, SHAKE_PAD);
                self.inner.absorb(&ws.rho_pp);
                self.inner.absorb(&(self.r as u16).to_le_bytes());
                self.inner.finish();
                self.at = 0;
                self.phase = MP_S_SAMPLE;
            }
            MP_S_SAMPLE => {
                let out = if r < p.l {
                    &mut ws.s1[r]
                } else {
                    &mut ws.s2[r - p.l]
                };
                let mut at = self.at as usize;
                let mut left = ETA_BYTES_PER_UNIT;
                while at < N && left > 0 && self.inner.available() > 0 {
                    left -= 1;
                    let byte = self.inner.next_byte();
                    for half in [byte & 0x0f, byte >> 4] {
                        if at == N {
                            break;
                        }
                        // CoeffFromHalfByte, as `rej_bounded_poly`. Every
                        // half byte writes its candidate and only an accepted
                        // one advances, so a unit's bytes cost the same
                        // whatever they reject; a rejected candidate is
                        // overwritten.
                        let (coeff, accepted) = if p.eta == 2 {
                            (2 - i32::from(half % 5), half < 15)
                        } else {
                            (4 - i32::from(half), half < 9)
                        };
                        out[at] = modq(coeff);
                        at += usize::from(accepted);
                    }
                }
                self.at = at as u16;
                if at < N {
                    if self.inner.available() == 0 {
                        self.inner.next_block();
                    }
                } else if r + 1 < p.l + p.k {
                    self.r += 1;
                    self.phase = MP_S_ABSORB;
                } else {
                    self.inner.reset(SHAKE256_RATE, SHAKE_PAD);
                    self.transform(false, PT_YHAT, 0, PC_S1, PA_S1_NTT);
                }
            }
            MP_NTT | MP_INV_NTT => {
                let inverse = self.phase == MP_INV_NTT;
                let i = self.target_i as usize;
                if self.bf == 0 {
                    match self.copy {
                        PC_S1 => ws.yhat[i] = ws.s1[i],
                        PC_Y => ws.yhat[i] = ws.y[i],
                        _ => {}
                    }
                }
                let (poly, zetas) = transform_target(ws, self.target, i);
                let mut left = BUTTERFLIES_PER_UNIT;
                while left > 0 && usize::from(self.bf) < TRANSFORM_BUTTERFLIES {
                    let bf = usize::from(self.bf);
                    let layer = (bf >> 7) as u32;
                    let from = bf & 127;
                    let to = if from + left < 128 { from + left } else { 128 };
                    if inverse {
                        inv_ntt_span(poly, zetas, layer, from, to);
                    } else {
                        ntt_span(poly, zetas, layer, from, to);
                    }
                    left -= to - from;
                    self.bf += (to - from) as u16;
                }
                if usize::from(self.bf) == TRANSFORM_BUTTERFLIES {
                    if inverse {
                        self.phase = MP_INV_NTT_SCALE;
                    } else {
                        self.transformed(p);
                    }
                }
            }
            MP_INV_NTT_SCALE => {
                let (j0, j1) = self.span_range(MUL_COEFFS_PER_UNIT);
                let (poly, _) = transform_target(ws, self.target, self.target_i as usize);
                for c in poly[j0..j1].iter_mut() {
                    *c = mulq(*c, INV_256);
                }
                if self.span_end(MUL_COEFFS_PER_UNIT, N) {
                    self.transformed(p);
                }
            }
            MP_A_ABSORB => {
                self.inner.reset(SHAKE128_RATE, SHAKE_PAD);
                self.inner.absorb(&ws.rho);
                self.inner.absorb(&[self.c, self.r]);
                self.inner.finish();
                self.at = 0;
                self.phase = MP_A_SAMPLE;
            }
            MP_A_SAMPLE => {
                // RejNTTPoly, a block's three-byte groups (the rate is a
                // multiple of three, as `rej_ntt_poly` relies on). Every
                // group writes and only an accepted one advances, so a block
                // costs the same whatever it rejects.
                let mut at = self.at as usize;
                while at < N && self.inner.available() >= 3 {
                    let b0 = self.inner.next_byte();
                    let b1 = self.inner.next_byte();
                    let b2 = self.inner.next_byte();
                    let z = i32::from(b0) | (i32::from(b1) << 8) | (i32::from(b2 & 0x7f) << 16);
                    ws.tmp[at] = z;
                    at += usize::from(z < Q);
                }
                self.at = at as u16;
                if at < N {
                    self.inner.next_block();
                } else {
                    self.phase = MP_A_ACC;
                }
            }
            MP_A_ACC => {
                let c = self.c as usize;
                let (j0, j1) = self.span_range(MUL_COEFFS_PER_UNIT);
                // The row starts from zero, as `pointwise_acc` onto a zeroed
                // row.
                if c == 0 {
                    ws.w[r][j0..j1].fill(0);
                }
                mul_span(&mut ws.w[r], &ws.tmp, &ws.yhat[c], j0, true);
                if !self.span_end(MUL_COEFFS_PER_UNIT, N) {
                    return;
                }
                if c + 1 < p.l {
                    self.c += 1;
                    self.phase = MP_A_ABSORB;
                } else {
                    let after = if self.signing { PA_W_INV } else { PA_T_INV };
                    self.transform(true, PT_W, r, PC_NONE, after);
                }
            }
            MP_T_ROW => {
                let (j0, j1) = self.span_range(COEFFS_PER_UNIT);
                for (w, s) in ws.w[r][j0..j1].iter_mut().zip(&ws.s2[r][j0..j1]) {
                    *w = addq(*w, *s);
                }
                if !self.span_end(COEFFS_PER_UNIT, N) {
                    return;
                }
                self.c = 0;
                if r + 1 < p.k {
                    self.r += 1;
                    self.phase = MP_A_ABSORB;
                } else {
                    self.phase = MP_PK_START;
                }
            }
            MP_PK_START => {
                // tr = H(rho ‖ t1, 64), hashed row by row.
                self.outer.reset(SHAKE256_RATE, SHAKE_PAD);
                self.outer.absorb(&ws.rho);
                if self.public {
                    sig_out[..32].copy_from_slice(&ws.rho);
                }
                self.r = 0;
                self.phase = MP_PK_ROW;
            }
            MP_PK_ROW => {
                let (j0, j1) = self.span_range(COEFFS_PER_UNIT);
                for j in j0..j1 {
                    let (t1, t0) = power2round(ws.w[r][j]);
                    ws.tmp[j] = t1;
                    ws.t0[r][j] = t0;
                }
                let packed = &mut ws.packed[j0 * 10 / 8..j1 * 10 / 8];
                pack_bits(&ws.tmp[j0..j1], 10, packed);
                if self.public {
                    let at = 32 + r * T1_ROW_LEN;
                    sig_out[at + j0 * 10 / 8..at + j1 * 10 / 8].copy_from_slice(packed);
                }
                if !self.span_end(COEFFS_PER_UNIT, N) {
                    return;
                }
                if self.public {
                    if r + 1 < p.k {
                        self.r += 1;
                    } else {
                        self.outcome = Ok(p.pk_len);
                        self.off = 0;
                        self.phase = MP_WIPE;
                    }
                    return;
                }
                self.off = 0;
                self.phase = MP_PK_ABSORB;
            }
            MP_PK_ABSORB => {
                self.off += self.outer.absorb(&ws.packed[self.off..T1_ROW_LEN]);
                if self.off == T1_ROW_LEN {
                    self.transform(false, PT_T0, r, PC_NONE, PA_T0_NTT);
                }
            }
            MP_TR_OUT => {
                self.outer.squeeze(&mut ws.tr);
                self.phase = MP_S1_COPY;
            }
            MP_S1_COPY => {
                for i in 0..p.l {
                    ws.s1[i] = ws.yhat[i];
                }
                self.r = 0;
                self.transform(false, PT_S2, 0, PC_NONE, PA_S2_NTT);
            }
            MP_MU_ABSORB => {
                // mu = H(tr ‖ 0 ‖ |ctx| ‖ ctx ‖ M, 64), a block at a time.
                let head = [0u8, ctx.len() as u8];
                let parts: [&[u8]; 4] = [&ws.tr, &head, ctx, msg];
                let total = 64 + 2 + ctx.len() + msg.len();
                if self.off > total {
                    // The message or context shrank under the hash.
                    self.outcome = Err(MlDsaError::BadLength);
                    self.off = 0;
                    self.phase = MP_WIPE;
                    return;
                }
                if self.off == total {
                    self.outer.finish();
                    self.phase = MP_MU_OUT;
                } else {
                    self.off = absorb_parts(&mut self.outer, self.off, &parts);
                }
            }
            MP_MU_OUT => {
                self.outer.squeeze(&mut ws.mu);
                // rho'' = H(K ‖ rnd ‖ mu, 64), rnd all zero.
                self.outer.reset(SHAKE256_RATE, SHAKE_PAD);
                self.outer.absorb(&ws.key);
                self.outer.absorb(&[0u8; 32]);
                self.outer.absorb(&ws.mu);
                self.outer.finish();
                self.phase = MP_RHOPP_OUT;
            }
            MP_RHOPP_OUT => {
                self.outer.squeeze(&mut ws.rho_pp);
                self.outer.reset(SHAKE256_RATE, SHAKE_PAD);
                self.kappa = 0;
                self.iterations = 0;
                self.r = 0;
                self.phase = MP_MASK_START;
            }
            MP_MASK_START => {
                if self.iterations == MAX_ITERATIONS {
                    self.outcome = Err(MlDsaError::NoSignature);
                    self.off = 0;
                    self.phase = MP_WIPE;
                    return;
                }
                // ExpandMask's polynomial r, from rho'' ‖ (kappa + r).
                self.inner.reset(SHAKE256_RATE, SHAKE_PAD);
                self.inner.absorb(&ws.rho_pp);
                self.inner
                    .absorb(&self.kappa.wrapping_add(self.r as u16).to_le_bytes());
                self.inner.finish();
                self.off = 0;
                self.phase = MP_MASK_SQUEEZE;
            }
            MP_MASK_SQUEEZE => {
                let take = mask_len(p);
                self.off += self.inner.squeeze(&mut ws.packed[self.off..take]);
                if self.off == take {
                    self.phase = MP_MASK_UNPACK;
                }
            }
            MP_MASK_UNPACK => {
                let bits = 1 + bitlen((p.gamma1 - 1) as u32);
                let (j0, j1) = self.span_range(SPLIT_COEFFS_PER_UNIT);
                let span = &mut ws.y[r][j0..j1];
                unpack_bits(&ws.packed[j0 * bits / 8..j1 * bits / 8], bits, span);
                for c in span.iter_mut() {
                    *c = modq(p.gamma1 - *c);
                }
                if self.span_end(SPLIT_COEFFS_PER_UNIT, N) {
                    self.transform(false, PT_YHAT, r, PC_Y, PA_MASK_NTT);
                }
            }
            MP_W_START => {
                // c~ = H(mu ‖ w1Encode(w1)), its rows absorbed as computed.
                self.outer.reset(SHAKE256_RATE, SHAKE_PAD);
                self.outer.absorb(&ws.mu);
                self.r = 0;
                self.c = 0;
                self.signing = true;
                self.phase = MP_A_ABSORB;
            }
            MP_W1_ROW => {
                let w1_bits = w1_bits(p);
                let (j0, j1) = self.span_range(SPLIT_COEFFS_PER_UNIT);
                for j in j0..j1 {
                    ws.tmp[j] = high_bits(ws.w[r][j], p.gamma2);
                }
                let out = &mut ws.packed[j0 * w1_bits / 8..j1 * w1_bits / 8];
                pack_bits(&ws.tmp[j0..j1], w1_bits, out);
                if !self.span_end(SPLIT_COEFFS_PER_UNIT, N) {
                    return;
                }
                self.off = 0;
                self.phase = MP_W1_ABSORB;
            }
            MP_W1_ABSORB => {
                let len = N * w1_bits(p) / 8;
                if self.off < len {
                    self.off += self.outer.absorb(&ws.packed[self.off..len]);
                }
                // A row ending on a block's end lets its permutation run
                // before the next row's bytes or the padding.
                if self.off == len && !self.outer.pending() {
                    self.c = 0;
                    if r + 1 < p.k {
                        self.r += 1;
                        self.phase = MP_A_ABSORB;
                    } else {
                        self.outer.finish();
                        self.phase = MP_CTILDE;
                    }
                }
            }
            MP_CTILDE => {
                self.outer.squeeze(&mut ws.ctilde[..p.ctilde_len]);
                self.inner.reset(SHAKE256_RATE, SHAKE_PAD);
                self.inner.absorb(&ws.ctilde[..p.ctilde_len]);
                self.inner.finish();
                self.phase = MP_BALL_SIGNS;
            }
            MP_BALL_SIGNS => {
                // SampleInBall: eight bytes of signs, then positions.
                self.inner.squeeze(&mut self.signs);
                ws.c = ZERO_POLY;
                self.at = (N - p.tau) as u16;
                self.z_ok = true;
                self.r0_ok = true;
                self.hint_ok = true;
                self.weight = 0;
                self.phase = MP_BALL;
            }
            MP_BALL => {
                // Every byte of the block is read and every step writes,
                // taken or not, so neither the unit's work nor the bytes it
                // reads tell where the challenge's positions fell.
                let mut i = self.at as usize;
                while self.inner.available() > 0 {
                    let j = self.inner.next_byte() as usize;
                    // All ones when byte j places position i.
                    let take = 0u32.wrapping_sub(u32::from(j <= i && i < N)) as i32;
                    let at = i - usize::from(i == N);
                    let moved = ws.c[j];
                    ws.c[at] = (moved & take) | (ws.c[at] & !take);
                    let bit = at + p.tau - N;
                    let sign = i32::from((self.signs[bit / 8] >> (bit % 8)) & 1);
                    // 1 or Q - 1, from the sign bit.
                    let placed = 1 + ((Q - 2) & sign.wrapping_neg());
                    ws.c[j] = (placed & take) | (ws.c[j] & !take);
                    i += (take & 1) as usize;
                }
                self.at = i as u16;
                if i < N {
                    self.inner.next_block();
                } else {
                    self.inner.reset(SHAKE256_RATE, SHAKE_PAD);
                    self.r = 0;
                    self.transform(false, PT_C, 0, PC_NONE, PA_C_NTT);
                }
            }
            MP_Z_MUL => {
                let (j0, _) = self.span_range(MUL_COEFFS_PER_UNIT);
                mul_span(&mut ws.tmp, &ws.c, &ws.s1[r], j0, false);
                if self.span_end(MUL_COEFFS_PER_UNIT, N) {
                    self.transform(true, PT_TMP, 0, PC_NONE, PA_Z_INV);
                }
            }
            MP_Z_ROW => {
                // z = y + c·s1, in place of y.
                let (j0, j1) = self.span_range(COEFFS_PER_UNIT);
                for (y, t) in ws.y[r][j0..j1].iter_mut().zip(&ws.tmp[j0..j1]) {
                    *y = addq(*y, *t);
                }
                self.z_ok &= inf_norm_of(&ws.y[r][j0..j1]) < p.gamma1 - p.beta;
                if !self.span_end(COEFFS_PER_UNIT, N) {
                    return;
                }
                if r + 1 < p.l {
                    self.r += 1;
                    self.phase = MP_Z_MUL;
                } else {
                    self.r = 0;
                    self.phase = MP_R0_MUL;
                }
            }
            MP_R0_MUL => {
                let (j0, _) = self.span_range(MUL_COEFFS_PER_UNIT);
                mul_span(&mut ws.tmp, &ws.c, &ws.s2[r], j0, false);
                if self.span_end(MUL_COEFFS_PER_UNIT, N) {
                    self.transform(true, PT_TMP, 0, PC_NONE, PA_R0_INV);
                }
            }
            MP_R0_ROW => {
                let mut ok = true;
                let (j0, j1) = self.span_range(COEFFS_PER_UNIT);
                for j in j0..j1 {
                    ws.wcs2[r][j] = subq(ws.w[r][j], ws.tmp[j]);
                }
                for j in j0..j1 {
                    ok &= abs_ct(decompose(ws.wcs2[r][j], p.gamma2).1) < p.gamma2 - p.beta;
                }
                self.r0_ok &= ok;
                if !self.span_end(COEFFS_PER_UNIT, N) {
                    return;
                }
                if r + 1 < p.k {
                    self.r += 1;
                    self.phase = MP_R0_MUL;
                } else {
                    self.r = 0;
                    self.phase = MP_H_MUL;
                }
            }
            MP_H_MUL => {
                let (j0, _) = self.span_range(MUL_COEFFS_PER_UNIT);
                mul_span(&mut ws.tmp2, &ws.c, &ws.t0[r], j0, false);
                if self.span_end(MUL_COEFFS_PER_UNIT, N) {
                    self.transform(true, PT_TMP2, 0, PC_NONE, PA_H_INV);
                }
            }
            MP_H_ROW => {
                // h = MakeHint(-c·t0, w - c·s2 + c·t0); every row runs,
                // whatever an earlier one concluded.
                let (j0, j1) = self.span_range(SPLIT_COEFFS_PER_UNIT);
                self.hint_ok &= inf_norm_of(&ws.tmp2[j0..j1]) < p.gamma2;
                if j0 == 0 {
                    ws.hint[r] = [0u8; N / 8];
                }
                let mut weight = 0u16;
                for j in j0..j1 {
                    let ct0 = ws.tmp2[j];
                    let rr = addq(ws.wcs2[r][j], ct0);
                    let h = u8::from(make_hint(subq(0, ct0), rr, p.gamma2));
                    ws.hint[r][j / 8] |= h << (j % 8);
                    weight += u16::from(h);
                }
                self.weight += weight;
                if !self.span_end(SPLIT_COEFFS_PER_UNIT, N) {
                    return;
                }
                if r + 1 < p.k {
                    self.r += 1;
                    self.phase = MP_H_MUL;
                } else if self.z_ok
                    && self.r0_ok
                    && self.hint_ok
                    && usize::from(self.weight) <= p.omega
                {
                    self.r = 0;
                    self.phase = MP_ENC_Z;
                } else {
                    self.iterations += 1;
                    self.r = 0;
                    self.phase = MP_MASK_START;
                }
            }
            MP_ENC_Z => {
                // sigEncode: c~ ‖ z ‖ HintBitPack(h).
                let (j0, j1) = self.span_range(COEFFS_PER_UNIT);
                if r == 0 && j0 == 0 {
                    sig_out[..p.ctilde_len].copy_from_slice(&ws.ctilde[..p.ctilde_len]);
                }
                // BitPack(z, gamma1 - 1, gamma1), a span at a time.
                let bits = 1 + bitlen((p.gamma1 - 1) as u32);
                let mut shifted = [0i32; COEFFS_PER_UNIT];
                for (k, j) in (j0..j1).enumerate() {
                    shifted[k] = p.gamma1 - mod_pm_q(ws.y[r][j]);
                }
                let at = p.ctilde_len + r * (N * bits / 8);
                let out = &mut sig_out[at + j0 * bits / 8..at + j1 * bits / 8];
                pack_bits(&shifted, bits, out);
                if !self.span_end(COEFFS_PER_UNIT, N) {
                    return;
                }
                if r + 1 < p.l {
                    self.r += 1;
                } else {
                    // The weight, checked, now counts the hints packed.
                    self.r = 0;
                    self.weight = 0;
                    self.phase = MP_ENC_HINT;
                }
            }
            MP_ENC_HINT => {
                // HintBitPack, a row a unit.
                let z_len = packed_len(p.gamma1 - 1, p.gamma1);
                let at = p.ctilde_len + p.l * z_len;
                let hints = &mut sig_out[at..at + p.omega + p.k];
                if r == 0 {
                    hints.fill(0);
                }
                // Every position writes, a set hint its index and a clear one
                // the slot's own byte back, so the work is the same whatever
                // the hint; `index` stays at most omega, the weight checked.
                let mut index = usize::from(self.weight);
                for j in 0..N {
                    let h = (ws.hint[r][j / 8] >> (j % 8)) & 1;
                    let take = 0u8.wrapping_sub(h);
                    hints[index] = (j as u8 & take) | (hints[index] & !take);
                    index += usize::from(h);
                }
                hints[p.omega + r] = index as u8;
                self.weight = index as u16;
                if r + 1 < p.k {
                    self.r += 1;
                } else {
                    self.outcome = Ok(p.sig_len);
                    self.off = 0;
                    self.phase = MP_WIPE;
                }
            }
            _ => {}
        }
    }

    /// What follows the transform just finished.
    fn transformed(&mut self, p: Params) {
        let i = self.target_i as usize;
        match self.after {
            PA_S1_NTT => {
                if i + 1 < p.l {
                    self.transform(false, PT_YHAT, i + 1, PC_S1, PA_S1_NTT);
                } else {
                    self.r = 0;
                    self.c = 0;
                    self.signing = false;
                    self.phase = MP_A_ABSORB;
                }
            }
            PA_T_INV => self.phase = MP_T_ROW,
            PA_T0_NTT => {
                if i + 1 < p.k {
                    self.r += 1;
                    self.phase = MP_PK_ROW;
                } else {
                    self.outer.finish();
                    self.phase = MP_TR_OUT;
                }
            }
            PA_S2_NTT => {
                if i + 1 < p.k {
                    self.transform(false, PT_S2, i + 1, PC_NONE, PA_S2_NTT);
                } else {
                    self.outer.reset(SHAKE256_RATE, SHAKE_PAD);
                    self.off = 0;
                    self.phase = MP_MU_ABSORB;
                }
            }
            PA_MASK_NTT => {
                if i + 1 < p.l {
                    self.r += 1;
                    self.phase = MP_MASK_START;
                } else {
                    self.inner.reset(SHAKE256_RATE, SHAKE_PAD);
                    self.kappa = self.kappa.wrapping_add(p.l as u16);
                    self.phase = MP_W_START;
                }
            }
            PA_W_INV => self.phase = MP_W1_ROW,
            PA_C_NTT => {
                self.r = 0;
                self.phase = MP_Z_MUL;
            }
            PA_Z_INV => self.phase = MP_Z_ROW,
            PA_R0_INV => self.phase = MP_R0_ROW,
            _ => self.phase = MP_H_ROW,
        }
    }

    /// Wipe the job's sponges and place, and stand idle. The workspace is
    /// the caller's to wipe when it abandons a job unfinished.
    pub fn zeroise(&mut self) {
        self.inner.reset(SHAKE256_RATE, SHAKE_PAD);
        self.outer.reset(SHAKE256_RATE, SHAKE_PAD);
        wipe_bytes(&mut self.signs);
        *self = Self::empty();
    }
}

/// A paced ML-DSA public key from a seed, byte for byte
/// [`ml_dsa_public_key`]: the opening units of [`MlDsaSignJob`] (the key's
/// expansion, `t = A·s1 + s2` and its rounding, figured by the same
/// [`ml_dsa_cost`]), each row of `t1` written to `pk_out` after `rho` as it
/// is packed, then the workspace wiped in units before the answer.
pub struct MlDsaPublicJob {
    job: MlDsaSignJob,
}

impl MlDsaPublicJob {
    /// No public key in hand.
    pub const fn empty() -> Self {
        Self {
            job: MlDsaSignJob::empty(),
        }
    }

    /// A public key under `set` from its first unit.
    pub const fn start(set: MlDsaSet) -> Self {
        let mut job = MlDsaSignJob::start(set);
        job.public = true;
        Self { job }
    }

    /// Whether a public key is in hand.
    pub fn is_active(&self) -> bool {
        self.job.is_active()
    }

    /// The figure of the unit that runs next, from [`ml_dsa_cost`].
    pub fn next_unit_cost(&self) -> u32 {
        self.job.next_unit_cost()
    }

    /// Run units of the public key of seed `xi` while `meter` allows.
    pub fn advance<const K: usize, const L: usize>(
        &mut self,
        xi: &[u8; SEED_LEN],
        ws: &mut SignWorkspace<K, L>,
        pk_out: &mut [u8],
        meter: &mut crate::crypto::pace::Meter,
    ) -> MlDsaStep {
        let p = self.job.set.params();
        let refused = if K < p.k || L < p.l {
            Some(MlDsaError::WorkspaceTooSmall)
        } else if pk_out.len() < p.pk_len {
            Some(MlDsaError::BadLength)
        } else {
            None
        };
        if let Some(e) = refused {
            if let Some(step) = self.job.refuse(e) {
                return step;
            }
        }
        self.job.run(xi, &[], &[], ws, pk_out, meter)
    }

    /// Wipe the job's sponges and place, and stand idle, as
    /// [`MlDsaSignJob::zeroise`].
    pub fn zeroise(&mut self) {
        self.job.zeroise();
    }
}

/// `out = a·b` (or `out += a·b`) pointwise over the
/// [`MUL_COEFFS_PER_UNIT`] coefficients from `j0`: the whole polynomial by
/// `pointwise`/`pointwise_acc` where a span is one.
#[inline(always)]
fn mul_span(out: &mut Poly, a: &Poly, b: &Poly, j0: usize, acc: bool) {
    if MUL_COEFFS_PER_UNIT == N {
        if acc {
            pointwise_acc(out, a, b);
        } else {
            pointwise(out, a, b);
        }
        return;
    }
    let j1 = j0 + MUL_COEFFS_PER_UNIT;
    for ((o, x), y) in out[j0..j1].iter_mut().zip(&a[j0..j1]).zip(&b[j0..j1]) {
        let m = mulq(*x, *y);
        *o = if acc { addq(*o, m) } else { m };
    }
}

/// Bytes of one polynomial of the mask, squeezed.
fn mask_len(p: Params) -> usize {
    N * (1 + bitlen((p.gamma1 - 1) as u32)) / 8
}

/// Bits of a coefficient of `w1`: 6 under the low `gamma2`, 4 under the
/// high one.
fn w1_bits(p: Params) -> usize {
    if p.gamma2 == (Q - 1) / 88 {
        6
    } else {
        4
    }
}

/// The polynomial a transform works on, beside the twiddle table.
fn transform_target<const K: usize, const L: usize>(
    ws: &mut SignWorkspace<K, L>,
    target: u8,
    i: usize,
) -> (&mut Poly, &[i32; N]) {
    let SignWorkspace {
        zetas,
        s2,
        t0,
        yhat,
        w,
        c,
        tmp,
        tmp2,
        ..
    } = ws;
    let poly = match target {
        PT_S2 => &mut s2[i],
        PT_T0 => &mut t0[i],
        PT_YHAT => &mut yhat[i],
        PT_W => &mut w[i],
        PT_C => c,
        PT_TMP => tmp,
        _ => tmp2,
    };
    (poly, zetas)
}

/// Absorb from the concatenation of `parts`, from byte `off`, up to the
/// end of the sponge's block: the offset reached.
fn absorb_parts(sponge: &mut PacedSponge, mut off: usize, parts: &[&[u8]; 4]) -> usize {
    let mut base = 0usize;
    for part in parts {
        let end = base + part.len();
        if off < end && !sponge.pending() {
            off += sponge.absorb(&part[off - base..]);
        }
        base = end;
    }
    off
}

/// Zero `WIPE_WORDS` words of the workspace from word `from`: true once
/// the last word is. One [`ml_dsa_cost::WIPE`] unit: what a holder of an
/// abandoned job's workspace spends to clear it in bounded pieces.
pub fn wipe_words<const K: usize, const L: usize>(
    ws: &mut SignWorkspace<K, L>,
    from: usize,
) -> bool {
    let words = core::mem::size_of::<SignWorkspace<K, L>>() / 4;
    let base = ws as *mut SignWorkspace<K, L> as *mut u32;
    let end = if from + WIPE_WORDS < words {
        from + WIPE_WORDS
    } else {
        words
    };
    let mut i = from;
    while i < end {
        // SAFETY: `base` covers this live, exclusively borrowed workspace,
        // whose fields are all plain data at 4-byte alignment, and `i` is
        // below its size in words.
        unsafe { core::ptr::write_volatile(base.add(i), 0) };
        i += 1;
    }
    end == words
}

fn wipe_bytes(b: &mut [u8]) {
    for byte in b.iter_mut() {
        // SAFETY: a volatile write to a live, exclusively borrowed byte.
        unsafe { core::ptr::write_volatile(byte, 0) };
    }
}
