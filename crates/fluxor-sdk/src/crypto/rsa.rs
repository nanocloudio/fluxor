// RSA — RSASSA-PKCS1-v1_5 and RSASSA-PSS over moduli of 2048 to 4096 bits.
// Pure Rust, no_std, no heap, include!-able like the other `sdk/crypto`
// sources: every identifier is `rsa_`/`Rsa`/`RSA_`-prefixed so the file can
// share a scope with `p256.rs`, `x509.rs` and the hashes. It expects
// `sha256(&[u8]) -> [u8; 32]` and `sha384(&[u8]) -> [u8; 48]` in scope.
//
// # Shape
//
// Every long-running operation here is a job stepped by its caller. A
// modular multiplication is done a ROW at a time (one limb of the
// multiplier through the CIOS Montgomery product), and the modulus
// preparation, the exponentiations and the CRT recombination are all
// expressed in those units, so a caller with a step budget hands the job
// as many units as fit and comes back next step. The private operation
// prices every unit in instructions (`rsa_cost`) and spends them through
// the caller's `pace::Meter`; how much a call may spend is the caller's,
// not this file's.
//
// # Limbs
//
// The limb is the machine's natural word: `u64` where the pointer is 64
// bits, `u32` elsewhere. A 64-bit multiplier does a 2048-bit product in a
// quarter of the row work, and leaving it idle on aarch64 would put the
// private operation's cost in the wrong decade. Widths are fixed at the
// ceiling, `RSA_MODULUS_BITS_MAX`, with an explicit length in limbs, and
// every job owns its buffers, so a holder embeds one job and nothing here
// is static.
//
// # Timing
//
// Stated per layer, as `p256.rs` does.
//
//   1. Limb arithmetic — constant-time. The CIOS row, the masked
//      subtraction that finishes a product, the shift-and-reduce that
//      prepares R² and the doubling-based reduction all run a fixed
//      schedule over the modulus length and select with masks.
//   2. Public exponentiation — variable in the exponent's bits by design:
//      the exponent, the modulus and the signature are all public, as they
//      are in ECDSA verification.
//   3. Private exponentiation — constant-time in the exponent: fixed
//      4-bit windows, every window one table read through a masked scan of
//      all sixteen entries, four squarings and one multiplication per
//      window regardless of the digit. CRT recombination is masked
//      arithmetic. No blinding: the exponent schedule never depends on the
//      message, and the primes are used only through the fixed schedule.
//   4. Encoding checks — constant-time comparison of the whole encoded
//      message for PKCS#1 v1.5 (the decoded block is never parsed, which
//      is what keeps the 2006 e = 3 forgery out) and of the recovered hash
//      for PSS.
//
// Named exceptions:
//
//   - Key decoding branches on admissibility, which is reported.
//   - The PSS unmasking walks fixed lengths but the salt/padding boundary
//     check reports its outcome; the inputs are a public signature.
//
// Not claimed: that the emitted machine code is constant-time. These are
// source-level properties.

use crate::crypto::pace::Meter;
use crate::crypto::sha256::{sha256, Sha256};
use crate::crypto::sha384::sha384;

#[cfg(target_pointer_width = "64")]
pub type RsaLimb = u64;
#[cfg(target_pointer_width = "64")]
pub type RsaWide = u128;
#[cfg(not(target_pointer_width = "64"))]
pub type RsaLimb = u32;
#[cfg(not(target_pointer_width = "64"))]
pub type RsaWide = u64;

pub const RSA_LIMB_BITS: usize = RsaLimb::BITS as usize;

/// The widest modulus admitted, in bits. A deliberate ceiling: it sizes
/// every buffer here and every job's step cost, and no public issuer signs
/// with more.
pub const RSA_MODULUS_BITS_MAX: usize = 4096;
/// The narrowest modulus admitted. Below this the key offers less than the
/// 112-bit level the stack's weakest admitted suite gives.
pub const RSA_MODULUS_BITS_MIN: usize = 2048;
/// The widest public exponent admitted, in bits.
pub const RSA_EXPONENT_BITS_MAX: usize = 32;
/// The widest modulus, in bytes: the length of a signature and of an
/// encoded message at the ceiling.
pub const RSA_BYTES_MAX: usize = RSA_MODULUS_BITS_MAX / 8;

pub const RSA_LIMBS_MAX: usize = RSA_MODULUS_BITS_MAX / RSA_LIMB_BITS;
/// A private-key prime is at most half the modulus.
pub const RSA_HALF_LIMBS_MAX: usize = RSA_LIMBS_MAX / 2;
/// The CIOS accumulator carries two limbs past the modulus length.
pub const RSA_T_LIMBS: usize = RSA_LIMBS_MAX + 2;

/// A digest algorithm a signature is made over.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RsaHash {
    Sha256,
    Sha384,
}

impl RsaHash {
    pub const fn digest_len(self) -> usize {
        match self {
            RsaHash::Sha256 => 32,
            RsaHash::Sha384 => 48,
        }
    }
}

/// What a stepped job answers.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RsaStep {
    /// More units remain; call again.
    Pending,
    /// The result is ready.
    Done,
}

// ── Limb arithmetic ──────────────────────────────────────────────────────

pub fn rsa_zeroize(v: &mut [RsaLimb]) {
    for x in v.iter_mut() {
        // SAFETY: a plain volatile store to an element of a live slice.
        unsafe { core::ptr::write_volatile(x, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

pub fn rsa_zeroize_bytes(v: &mut [u8]) {
    for x in v.iter_mut() {
        // SAFETY: a plain volatile store to an element of a live slice.
        unsafe { core::ptr::write_volatile(x, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// All-ones when `c != 0`, else zero. Branchless.
#[inline(always)]
pub fn rsa_mask(c: RsaLimb) -> RsaLimb {
    ((c | c.wrapping_neg()) >> (RSA_LIMB_BITS - 1)).wrapping_neg()
}

/// `a = b` where `m` is all-ones, unchanged where zero.
#[inline(always)]
pub fn rsa_select(a: &mut [RsaLimb], b: &[RsaLimb], m: RsaLimb, len: usize) {
    let mut i = 0;
    while i < len {
        a[i] = (a[i] & !m) | (b[i] & m);
        i += 1;
    }
}

/// Big-endian bytes to little-endian limbs; answers the limb count.
pub fn rsa_from_be(bytes: &[u8], out: &mut [RsaLimb]) -> usize {
    let bytes_per = RSA_LIMB_BITS / 8;
    let len = bytes.len().div_ceil(bytes_per);
    let mut i = 0;
    while i < out.len() {
        out[i] = 0;
        i += 1;
    }
    let mut k = 0;
    while k < bytes.len() {
        let byte = bytes[bytes.len() - 1 - k];
        out[k / bytes_per] |= (byte as RsaLimb) << (8 * (k % bytes_per));
        k += 1;
    }
    len
}

/// Little-endian limbs to big-endian bytes of exactly `out.len()`.
pub fn rsa_to_be(v: &[RsaLimb], out: &mut [u8]) {
    let bytes_per = RSA_LIMB_BITS / 8;
    let mut k = 0;
    while k < out.len() {
        let limb = k / bytes_per;
        let byte = if limb < v.len() {
            (v[limb] >> (8 * (k % bytes_per))) as u8
        } else {
            0
        };
        out[out.len() - 1 - k] = byte;
        k += 1;
    }
}

/// Bit length of `v[..len]`.
pub fn rsa_bit_len(v: &[RsaLimb], len: usize) -> usize {
    let mut i = len;
    while i > 0 {
        i -= 1;
        if v[i] != 0 {
            return i * RSA_LIMB_BITS + (RSA_LIMB_BITS - v[i].leading_zeros() as usize);
        }
    }
    0
}

/// `a - b` into `out` over `len` limbs; answers the final borrow (0 or 1).
pub fn rsa_sub(out: &mut [RsaLimb], a: &[RsaLimb], b: &[RsaLimb], len: usize) -> RsaLimb {
    let mut borrow: RsaLimb = 0;
    let mut i = 0;
    while i < len {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        out[i] = d2;
        borrow = (b1 as RsaLimb) | (b2 as RsaLimb);
        i += 1;
    }
    borrow
}

/// `a + b` into `out` over `len` limbs; answers the final carry.
pub fn rsa_add(out: &mut [RsaLimb], a: &[RsaLimb], b: &[RsaLimb], len: usize) -> RsaLimb {
    let mut carry: RsaLimb = 0;
    let mut i = 0;
    while i < len {
        let (s1, c1) = a[i].overflowing_add(b[i]);
        let (s2, c2) = s1.overflowing_add(carry);
        out[i] = s2;
        carry = (c1 as RsaLimb) | (c2 as RsaLimb);
        i += 1;
    }
    carry
}

/// Whether `a < b` over `len` limbs, as a mask. Constant-time.
pub fn rsa_lt_mask(a: &[RsaLimb], b: &[RsaLimb], len: usize) -> RsaLimb {
    let mut scratch = [0 as RsaLimb; RSA_LIMBS_MAX];
    let borrow = rsa_sub(&mut scratch[..len], a, b, len);
    rsa_mask(borrow)
}

/// `v = 2v mod n` for `v < n`, `n`'s top bit set. Constant-time.
pub fn rsa_double_mod(v: &mut [RsaLimb], n: &[RsaLimb], len: usize) {
    let mut carry: RsaLimb = 0;
    let mut i = 0;
    while i < len {
        let next = v[i] >> (RSA_LIMB_BITS - 1);
        v[i] = (v[i] << 1) | carry;
        carry = next;
        i += 1;
    }
    // 2v < 2n, and the carry out is the (len*LIMB_BITS)th bit: subtract n
    // where 2v >= n, which is exactly where the carry is set or the
    // subtraction does not borrow.
    let mut d = [0 as RsaLimb; RSA_LIMBS_MAX];
    let borrow = rsa_sub(&mut d[..len], v, n, len);
    let keep = rsa_mask(carry) | !rsa_mask(borrow);
    rsa_select(v, &d[..len], keep, len);
}

/// `-n[0]^{-1} mod 2^LIMB_BITS` for odd `n[0]`, by Newton iteration.
pub fn rsa_n0_inverse(n0: RsaLimb) -> RsaLimb {
    // x = n0^{-1} mod 2^k, doubling the correct bits each round; 6 rounds
    // cover 64 bits from the initial 1 bit.
    let mut x: RsaLimb = 1;
    let mut i = 0;
    while i < 7 {
        x = x.wrapping_mul((2 as RsaLimb).wrapping_sub(n0.wrapping_mul(x)));
        i += 1;
    }
    x.wrapping_neg()
}

/// One CIOS row: fold `a * b_i` and the reduction limb into `t`, then
/// shift `t` down a limb. `t` is `len + 2` limbs.
#[inline(always)]
pub fn rsa_cios_row(
    t: &mut [RsaLimb],
    a: &[RsaLimb],
    bi: RsaLimb,
    n: &[RsaLimb],
    n0: RsaLimb,
    len: usize,
) {
    let mut c: RsaWide = 0;
    let mut j = 0;
    while j < len {
        let s = t[j] as RsaWide + (a[j] as RsaWide) * (bi as RsaWide) + c;
        t[j] = s as RsaLimb;
        c = s >> RSA_LIMB_BITS;
        j += 1;
    }
    let s = t[len] as RsaWide + c;
    t[len] = s as RsaLimb;
    t[len + 1] = (s >> RSA_LIMB_BITS) as RsaLimb;

    let m = t[0].wrapping_mul(n0);
    let s = t[0] as RsaWide + (m as RsaWide) * (n[0] as RsaWide);
    c = s >> RSA_LIMB_BITS;
    let mut j = 1;
    while j < len {
        let s = t[j] as RsaWide + (m as RsaWide) * (n[j] as RsaWide) + c;
        t[j - 1] = s as RsaLimb;
        c = s >> RSA_LIMB_BITS;
        j += 1;
    }
    let s = t[len] as RsaWide + c;
    t[len - 1] = s as RsaLimb;
    c = s >> RSA_LIMB_BITS;
    t[len] = t[len + 1].wrapping_add(c as RsaLimb);
    t[len + 1] = 0;
}

// ── A stepped Montgomery product ──────────────────────────────────────────

/// One Montgomery product `out = a * b * R^{-1} mod n`, a row per unit.
pub struct RsaMul {
    pub t: [RsaLimb; RSA_T_LIMBS],
    pub row: usize,
}

impl RsaMul {
    const fn new() -> Self {
        Self {
            t: [0; RSA_T_LIMBS],
            row: 0,
        }
    }

    pub fn start(&mut self) {
        let mut i = 0;
        while i < RSA_T_LIMBS {
            self.t[i] = 0;
            i += 1;
        }
        self.row = 0;
    }

    /// Run up to `units` rows of `a * b`. Answers the rows consumed and
    /// whether the product is complete; when it is, `out` holds it.
    pub fn step(
        &mut self,
        m: &RsaModulus,
        a: &[RsaLimb],
        b: &[RsaLimb],
        out: &mut [RsaLimb],
        units: usize,
    ) -> (usize, bool) {
        let mont = RsaMont {
            n: &m.n,
            n0: m.n0,
            len: m.len,
        };
        self.step_raw(mont, a, b, out, units)
    }

    /// `step` over a modulus given as its parts, for the modulus's own
    /// preparation.
    pub fn step_raw(
        &mut self,
        m: RsaMont<'_>,
        a: &[RsaLimb],
        b: &[RsaLimb],
        out: &mut [RsaLimb],
        units: usize,
    ) -> (usize, bool) {
        let RsaMont { n, n0, len } = m;
        let mut used = 0;
        while used < units && self.row < len {
            rsa_cios_row(&mut self.t, a, b[self.row], n, n0, len);
            self.row += 1;
            used += 1;
        }
        if self.row < len {
            return (used, false);
        }
        self.finish(n, len, out);
        (used, true)
    }

    /// Run rows of `a * b` mod `m` while `meter` admits them, a
    /// [`rsa_cost::row`] each, then the final subtraction into `out` as a
    /// [`rsa_cost::finish`]. True once `out` holds the product; the caller
    /// then `start`s the next one.
    pub fn advance(
        &mut self,
        m: &RsaModulus,
        a: &[RsaLimb],
        b: &[RsaLimb],
        out: &mut [RsaLimb],
        meter: &mut Meter,
    ) -> bool {
        let len = m.len;
        while self.row < len {
            if !meter.take(rsa_cost::row(len)) {
                return false;
            }
            rsa_cios_row(&mut self.t, a, b[self.row], &m.n, m.n0, len);
            self.row += 1;
        }
        if !meter.take(rsa_cost::finish(len)) {
            return false;
        }
        self.finish(&m.n, len, out);
        true
    }

    /// `out = t mod n` for `t < 2n`: one masked subtraction, the carry limb
    /// included.
    fn finish(&self, n: &[RsaLimb], len: usize, out: &mut [RsaLimb]) {
        let mut d = [0 as RsaLimb; RSA_LIMBS_MAX];
        let borrow = rsa_sub(&mut d[..len], &self.t[..len], &n[..len], len);
        let keep = rsa_mask(self.t[len]) | !rsa_mask(borrow);
        let mut i = 0;
        while i < len {
            out[i] = self.t[i];
            i += 1;
        }
        rsa_select(out, &d[..len], keep, len);
    }
}

/// The parts of a modulus a Montgomery product reads: its limbs, the
/// constant `-n[0]^{-1} mod 2^LIMB_BITS`, and its width in limbs.
#[derive(Clone, Copy)]
pub struct RsaMont<'a> {
    pub n: &'a [RsaLimb],
    pub n0: RsaLimb,
    pub len: usize,
}

// ── A prepared modulus ────────────────────────────────────────────────────

/// A modulus with its Montgomery constants. `r2` is prepared by stepping:
/// for a modulus whose width is a whole number of limbs, R mod n is one
/// subtraction, and R² follows from `s` doublings and `j` Montgomery
/// squarings with `s·2^j = bits`, the split chosen to cost the fewest
/// units (64 doublings and 5 squarings for 2048 bits) rather than
/// thousands of doublings. Any other width takes the doubling path from 1.
pub struct RsaModulus {
    pub n: [RsaLimb; RSA_LIMBS_MAX],
    pub r2: [RsaLimb; RSA_LIMBS_MAX],
    pub tmp: [RsaLimb; RSA_LIMBS_MAX],
    pub mul: RsaMul,
    pub len: usize,
    pub bits: usize,
    pub n0: RsaLimb,
    /// Doublings still owed to `r2`.
    pub dbl_left: usize,
    /// Squarings still owed to `r2`, after the doublings.
    pub sq_left: usize,
}

impl RsaModulus {
    pub const fn empty() -> Self {
        Self {
            n: [0; RSA_LIMBS_MAX],
            r2: [0; RSA_LIMBS_MAX],
            tmp: [0; RSA_LIMBS_MAX],
            mul: RsaMul::new(),
            len: 0,
            bits: 0,
            n0: 0,
            dbl_left: 0,
            sq_left: 0,
        }
    }

    /// Load a big-endian modulus. Refuses an even modulus, one outside
    /// `[min_bits, RSA_MODULUS_BITS_MAX]`, or one whose top byte is zero.
    /// `r2` is left to `prepare_step`.
    pub fn load(&mut self, be: &[u8], min_bits: usize) -> bool {
        if be.is_empty() || be[0] == 0 || be.len() > RSA_BYTES_MAX {
            return false;
        }
        let len = rsa_from_be(be, &mut self.n);
        let bits = rsa_bit_len(&self.n, len);
        if bits < min_bits || bits > RSA_MODULUS_BITS_MAX || self.n[0] & 1 == 0 {
            rsa_zeroize(&mut self.n);
            return false;
        }
        self.len = len;
        self.bits = bits;
        self.n0 = rsa_n0_inverse(self.n[0]);
        let mut i = 0;
        while i < RSA_LIMBS_MAX {
            self.r2[i] = 0;
            i += 1;
        }
        self.mul.start();
        if bits == len * RSA_LIMB_BITS {
            // R = 2^bits and n has its top bit set, so R mod n = R - n, the
            // two's complement of n over `len` limbs. Then double `s` times
            // and square `j` times where s·2^j = bits: each squaring maps
            // 2^e to 2^(2e - bits), so 2^(bits + s) becomes 2^(bits + s·2^j).
            let zero = [0 as RsaLimb; RSA_LIMBS_MAX];
            let mut r = [0 as RsaLimb; RSA_LIMBS_MAX];
            rsa_sub(&mut r[..len], &zero[..len], &self.n[..len], len);
            self.r2[..len].copy_from_slice(&r[..len]);
            // Of the splits `s · 2^j = bits`, the one costing the fewest
            // units: `s` doublings and `j` squarings of `len` rows each.
            let mut j = bits.trailing_zeros() as usize;
            let mut best = j;
            let mut best_cost = (bits >> j) + j * len;
            while j > 0 {
                j -= 1;
                let cost = (bits >> j) + j * len;
                if cost < best_cost {
                    best = j;
                    best_cost = cost;
                }
            }
            self.dbl_left = bits >> best;
            self.sq_left = best;
        } else {
            self.dbl_left = 2 * len * RSA_LIMB_BITS;
            self.sq_left = 0;
            self.r2[0] = 1;
        }
        true
    }

    /// Advance `r2` by up to `units`: a doubling is one unit, a squaring
    /// costs a row per unit. Done when nothing remains.
    pub fn prepare_step(&mut self, units: usize) -> RsaStep {
        let mut left = units;
        while left > 0 && self.dbl_left > 0 {
            rsa_double_mod(&mut self.r2[..self.len], &self.n[..self.len], self.len);
            self.dbl_left -= 1;
            left -= 1;
        }
        while left > 0 && self.sq_left > 0 {
            let len = self.len;
            let mont = RsaMont {
                n: &self.n,
                n0: self.n0,
                len,
            };
            let (used, done) = self
                .mul
                .step_raw(mont, &self.r2, &self.r2, &mut self.tmp, left);
            left -= used;
            if done {
                self.r2[..len].copy_from_slice(&self.tmp[..len]);
                self.mul.start();
                self.sq_left -= 1;
            }
        }
        if self.dbl_left == 0 && self.sq_left == 0 {
            RsaStep::Done
        } else {
            RsaStep::Pending
        }
    }

    /// Take `r2` as prepared for this modulus earlier (`RsaModulusCache`):
    /// nothing is left to prepare.
    pub fn adopt_r2(&mut self, r2: &[RsaLimb; RSA_LIMBS_MAX]) {
        self.r2 = *r2;
        self.dbl_left = 0;
        self.sq_left = 0;
    }

    /// Prepare in one call, for hosts and key loads.
    pub fn prepare(&mut self) {
        while self.prepare_step(usize::MAX) == RsaStep::Pending {}
    }

    pub fn is_ready(&self) -> bool {
        self.len != 0 && self.dbl_left == 0 && self.sq_left == 0
    }

    pub fn bits(&self) -> usize {
        self.bits
    }

    pub fn byte_len(&self) -> usize {
        self.bits.div_ceil(8)
    }

    /// Units `prepare_step` still owes.
    pub fn prepare_units_left(&self) -> usize {
        self.dbl_left + self.sq_left * self.len
    }

    pub fn zeroize(&mut self) {
        rsa_zeroize(&mut self.n);
        rsa_zeroize(&mut self.r2);
        rsa_zeroize(&mut self.tmp);
        rsa_zeroize(&mut self.mul.t);
        self.len = 0;
        self.bits = 0;
        self.n0 = 0;
        self.dbl_left = 0;
        self.sq_left = 0;
    }
}

// ── Prepared moduli, remembered ───────────────────────────────────────────

/// How many prepared moduli a verify job remembers: a chain's intermediate
/// and its anchor.
pub const RSA_MODULUS_CACHE: usize = 2;

/// `R² mod n` and the constants of a modulus seen before, named by the
/// SHA-256 of its big-endian bytes.
pub struct RsaPreparedModulus {
    pub key: [u8; 32],
    pub r2: [RsaLimb; RSA_LIMBS_MAX],
    pub n0: RsaLimb,
    pub len: usize,
    pub bits: usize,
    pub live: u8,
}

impl RsaPreparedModulus {
    pub const fn empty() -> Self {
        Self {
            key: [0; 32],
            r2: [0; RSA_LIMBS_MAX],
            n0: 0,
            len: 0,
            bits: 0,
            live: 0,
        }
    }
}

/// The last `RSA_MODULUS_CACHE` moduli a job prepared, replaced oldest
/// first. The modulus is public; the cache saves its preparation, about a
/// quarter of a verification, whenever a key is seen again.
pub struct RsaModulusCache {
    pub entries: [RsaPreparedModulus; RSA_MODULUS_CACHE],
    pub next: u8,
}

impl RsaModulusCache {
    pub const fn empty() -> Self {
        Self {
            entries: [const { RsaPreparedModulus::empty() }; RSA_MODULUS_CACHE],
            next: 0,
        }
    }

    /// Give `m`, just loaded, its `r2` if the modulus named by `key` is
    /// remembered. True on a hit.
    pub fn adopt_into(&self, key: &[u8; 32], m: &mut RsaModulus) -> bool {
        let mut i = 0;
        while i < RSA_MODULUS_CACHE {
            let e = &self.entries[i];
            if e.live != 0 && e.key == *key && e.len == m.len && e.bits == m.bits && e.n0 == m.n0 {
                m.adopt_r2(&e.r2);
                return true;
            }
            i += 1;
        }
        false
    }

    /// Remember the prepared `m` under `key`.
    pub fn insert(&mut self, key: &[u8; 32], m: &RsaModulus) {
        let i = self.next as usize;
        let e = &mut self.entries[i];
        e.key = *key;
        e.r2 = m.r2;
        e.n0 = m.n0;
        e.len = m.len;
        e.bits = m.bits;
        e.live = 1;
        self.next = ((i + 1) % RSA_MODULUS_CACHE) as u8;
    }
}

// ── Public exponentiation: verification ───────────────────────────────────

pub const RSA_VERIFY_LOAD_BASE: u8 = 0;
pub const RSA_VERIFY_SQUARE: u8 = 1;
pub const RSA_VERIFY_MULTIPLY: u8 = 2;
pub const RSA_VERIFY_OUT: u8 = 3;
pub const RSA_VERIFY_DONE: u8 = 4;

/// `s^e mod n` as a stepped job. The exponent is public and walked from
/// its top set bit: the accumulator starts as the base, so the schedule is
/// one product to enter Montgomery form, one square per remaining bit, one
/// product per set bit, and one to leave Montgomery form. Before them the
/// modulus is named for the cache, a SHA-256 block a unit, and `R²` is
/// adopted or prepared.
pub struct RsaVerifyJob {
    pub modulus: RsaModulus,
    pub e: u32,
    /// The next exponent bit to consume, counting down; `e_bit == 0`
    /// after the bit 0 is done.
    pub e_bit: u32,
    pub phase: u8,
    pub sig: [RsaLimb; RSA_LIMBS_MAX],
    pub base: [RsaLimb; RSA_LIMBS_MAX],
    pub acc: [RsaLimb; RSA_LIMBS_MAX],
    pub tmp: [RsaLimb; RSA_LIMBS_MAX],
    pub one: [RsaLimb; RSA_LIMBS_MAX],
    pub mul: RsaMul,
    pub em: [u8; RSA_BYTES_MAX],
    /// Moduli prepared by earlier jobs on this value; once the modulus is
    /// named `step` adopts a remembered `r2`, and remembers a freshly
    /// prepared one.
    pub cache: RsaModulusCache,
    /// SHA-256 of the modulus being prepared, for `cache` once it is.
    pub modulus_key: [u8; 32],
    /// The naming in progress: the hash and the modulus bytes it has
    /// taken; `naming` is set until the name is taken and the cache asked.
    pub name: Sha256,
    pub name_at: usize,
    pub naming: bool,
}

impl RsaVerifyJob {
    pub const fn new() -> Self {
        Self {
            modulus: RsaModulus::empty(),
            e: 0,
            e_bit: 0,
            phase: RSA_VERIFY_DONE,
            sig: [0; RSA_LIMBS_MAX],
            base: [0; RSA_LIMBS_MAX],
            acc: [0; RSA_LIMBS_MAX],
            tmp: [0; RSA_LIMBS_MAX],
            one: [0; RSA_LIMBS_MAX],
            mul: RsaMul::new(),
            em: [0; RSA_BYTES_MAX],
            cache: RsaModulusCache::empty(),
            modulus_key: [0; 32],
            name: Sha256::new(),
            name_at: 0,
            naming: false,
        }
    }

    /// Begin `sig^e mod n`. `n` and `sig` are big-endian; the signature
    /// must be exactly the modulus length and numerically below the
    /// modulus (RFC 8017 §5.2.2 step 1). Refuses an inadmissible key.
    pub fn start(&mut self, n_be: &[u8], e: u32, sig: &[u8]) -> bool {
        if !self.modulus.load(n_be, RSA_MODULUS_BITS_MIN) {
            return false;
        }
        if e < 3 || e & 1 == 0 || sig.len() != self.modulus.byte_len() {
            self.modulus.zeroize();
            return false;
        }
        self.name = Sha256::new();
        self.name_at = 0;
        self.naming = true;
        rsa_from_be(sig, &mut self.sig);
        let len = self.modulus.len;
        if rsa_lt_mask(&self.sig, &self.modulus.n, len) == 0 {
            self.modulus.zeroize();
            return false;
        }
        self.e = e;
        self.e_bit = 32 - e.leading_zeros();
        let mut i = 0;
        while i < RSA_LIMBS_MAX {
            self.one[i] = 0;
            i += 1;
        }
        self.one[0] = 1;
        self.phase = RSA_VERIFY_LOAD_BASE;
        self.mul.start();
        true
    }

    /// Units the whole job needs, asked right after `start`, for a caller
    /// pacing itself: the modulus's name, what its preparation still owes
    /// plus the rows of every product. Until the modulus is named the
    /// preparation is counted whole, so a modulus the cache holds takes
    /// fewer.
    pub fn units_total(&self) -> usize {
        let len = self.modulus.len;
        let bits = 32 - self.e.leading_zeros() as usize;
        let products = 1 + (bits - 1) + (self.e.count_ones() as usize - 1) + 1;
        let naming = if self.naming {
            (self.modulus.byte_len() - self.name_at) / 64 + 1
        } else {
            0
        };
        naming + self.modulus.prepare_units_left() + products * len
    }

    /// One unit of the modulus's name: a 64-byte block of its big-endian
    /// bytes into the hash, or the rest, the digest, and `r2` adopted when
    /// the cache remembers the modulus.
    fn name_unit(&mut self) {
        let k = self.modulus.byte_len();
        let take = if k - self.name_at >= 64 {
            64
        } else {
            k - self.name_at
        };
        let mut block = [0u8; 64];
        let mut i = 0;
        while i < take {
            // Byte `j` of the big-endian encoding is byte `k - 1 - j` of
            // the little-endian limbs.
            let at = k - 1 - (self.name_at + i);
            let limb = self
                .modulus
                .n
                .get(at / (RSA_LIMB_BITS / 8))
                .copied()
                .unwrap_or(0);
            block[i] = (limb >> (8 * (at % (RSA_LIMB_BITS / 8)))) as u8;
            i += 1;
        }
        if let Some(part) = block.get(..take) {
            self.name.update(part);
        }
        self.name_at += take;
        if take == 64 {
            return;
        }
        self.modulus_key = core::mem::take(&mut self.name).finalize();
        self.naming = false;
        self.cache.adopt_into(&self.modulus_key, &mut self.modulus);
    }

    /// Spend up to `units` (the name's blocks, then doublings while
    /// preparing, rows afterwards).
    pub fn step(&mut self, units: usize) -> RsaStep {
        let mut left = units;
        while left > 0 && self.naming {
            self.name_unit();
            left -= 1;
        }
        if self.naming || (left == 0 && self.phase != RSA_VERIFY_DONE) {
            return RsaStep::Pending;
        }
        if !self.modulus.is_ready() {
            let before = self.modulus.prepare_units_left();
            if self.modulus.prepare_step(left) == RsaStep::Pending {
                return RsaStep::Pending;
            }
            self.cache.insert(&self.modulus_key, &self.modulus);
            left = left.saturating_sub(before);
        }
        while left > 0 {
            let len = self.modulus.len;
            match self.phase {
                RSA_VERIFY_LOAD_BASE => {
                    // base = sig * R² * R^{-1} = sig * R (Montgomery form);
                    // the accumulator starts as the base: the top bit of e
                    // is set.
                    let (used, done) = self.mul.step(
                        &self.modulus,
                        &self.sig,
                        &self.modulus.r2,
                        &mut self.tmp,
                        left,
                    );
                    left -= used;
                    if done {
                        self.base[..len].copy_from_slice(&self.tmp[..len]);
                        self.acc[..len].copy_from_slice(&self.tmp[..len]);
                        self.e_bit -= 1;
                        self.mul.start();
                        self.phase = if self.e_bit == 0 {
                            RSA_VERIFY_OUT
                        } else {
                            RSA_VERIFY_SQUARE
                        };
                    }
                }
                RSA_VERIFY_SQUARE => {
                    let (used, done) =
                        self.mul
                            .step(&self.modulus, &self.acc, &self.acc, &mut self.tmp, left);
                    left -= used;
                    if done {
                        self.acc[..len].copy_from_slice(&self.tmp[..len]);
                        self.mul.start();
                        let bit = (self.e >> (self.e_bit - 1)) & 1;
                        self.phase = if bit == 1 {
                            RSA_VERIFY_MULTIPLY
                        } else {
                            self.e_bit -= 1;
                            if self.e_bit == 0 {
                                RSA_VERIFY_OUT
                            } else {
                                RSA_VERIFY_SQUARE
                            }
                        };
                    }
                }
                RSA_VERIFY_MULTIPLY => {
                    let (used, done) =
                        self.mul
                            .step(&self.modulus, &self.acc, &self.base, &mut self.tmp, left);
                    left -= used;
                    if done {
                        self.acc[..len].copy_from_slice(&self.tmp[..len]);
                        self.mul.start();
                        self.e_bit -= 1;
                        self.phase = if self.e_bit == 0 {
                            RSA_VERIFY_OUT
                        } else {
                            RSA_VERIFY_SQUARE
                        };
                    }
                }
                RSA_VERIFY_OUT => {
                    // Leave Montgomery form: acc * 1 * R^{-1}.
                    let (used, done) =
                        self.mul
                            .step(&self.modulus, &self.acc, &self.one, &mut self.tmp, left);
                    left -= used;
                    if done {
                        let k = self.modulus.byte_len();
                        rsa_to_be(&self.tmp[..len], &mut self.em[..k]);
                        self.phase = RSA_VERIFY_DONE;
                        return RsaStep::Done;
                    }
                }
                _ => return RsaStep::Done,
            }
        }
        if self.phase == RSA_VERIFY_DONE {
            RsaStep::Done
        } else {
            RsaStep::Pending
        }
    }

    pub fn is_done(&self) -> bool {
        self.phase == RSA_VERIFY_DONE
    }

    /// The figure of the unit [`advance`](Self::advance) runs next: a
    /// doubling of the modulus's preparation, or a row of a product (the
    /// preparation's squarings included), the row that ends one priced
    /// with its end ([`rsa_cost::verify_end`]); 0 once done.
    pub fn next_unit_cost(&self) -> u32 {
        let m = &self.modulus;
        let len = m.len;
        if self.naming {
            return if m.byte_len() - self.name_at >= 64 {
                rsa_cost::NAME_BLOCK
            } else {
                rsa_cost::NAME_END
            };
        }
        if !m.is_ready() {
            if m.dbl_left > 0 {
                return rsa_cost::double(len);
            }
            return Self::row_figure(m.mul.row, len);
        }
        if self.phase == RSA_VERIFY_DONE {
            return 0;
        }
        Self::row_figure(self.mul.row, len)
    }

    /// The figure of [`start`](Self::start) at the modulus `n_be`, for a
    /// caller that meters it.
    pub fn start_cost(n_be: &[u8]) -> u32 {
        const LIMB_BYTES: usize = RSA_LIMB_BITS / 8;
        rsa_cost::verify_start(n_be.len().div_ceil(LIMB_BYTES))
    }

    fn row_figure(row: usize, len: usize) -> u32 {
        if row + 1 >= len {
            rsa_cost::verify_row(len).saturating_add(rsa_cost::verify_end(len))
        } else {
            rsa_cost::verify_row(len)
        }
    }

    /// Run at most `units` units (a cap of the graph's, `usize::MAX` for
    /// none) while `meter` admits them, each at
    /// [`next_unit_cost`](Self::next_unit_cost). The units, and so the
    /// encoded message, are [`step`](Self::step)'s.
    pub fn advance(&mut self, meter: &mut Meter, units: usize) -> RsaStep {
        let mut left = units;
        while left > 0 && !self.is_done() {
            if !meter.take(self.next_unit_cost()) {
                return RsaStep::Pending;
            }
            left -= 1;
            if self.step(1) == RsaStep::Done {
                return RsaStep::Done;
            }
        }
        if self.is_done() {
            RsaStep::Done
        } else {
            RsaStep::Pending
        }
    }

    /// The encoded message `sig^e mod n`, big-endian, modulus length.
    /// Meaningful once `step` has answered `Done`.
    pub fn encoded_message(&self) -> &[u8] {
        &self.em[..self.modulus.byte_len()]
    }

    /// The encoded message, for a check that works on it in place
    /// ([`RsaPssCheck`]).
    pub fn encoded_message_mut(&mut self) -> &mut [u8] {
        let n = self.modulus.byte_len();
        &mut self.em[..n]
    }
}

impl Default for RsaVerifyJob {
    fn default() -> Self {
        Self::new()
    }
}

// ── Encodings ─────────────────────────────────────────────────────────────

/// DigestInfo prefix for SHA-256 (RFC 8017 §9.2 note 1).
pub const RSA_DIGEST_INFO_SHA256: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];
/// DigestInfo prefix for SHA-384.
pub const RSA_DIGEST_INFO_SHA384: [u8; 19] = [
    0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05,
    0x00, 0x04, 0x30,
];

pub fn rsa_ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    let mut i = 0;
    while i < a.len() {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

/// Compose EMSA-PKCS1-v1_5 for `digest` into `em` (RFC 8017 §9.2). False
/// when `em` is too short for the encoding.
pub fn rsa_pkcs1_v15_encode(hash: RsaHash, digest: &[u8], em: &mut [u8]) -> bool {
    let hlen = hash.digest_len();
    if digest.len() != hlen {
        return false;
    }
    let tlen = 19 + hlen;
    if em.len() < tlen + 11 {
        return false;
    }
    let k = em.len();
    em[0] = 0x00;
    em[1] = 0x01;
    let ps_end = k - tlen - 1;
    let mut i = 2;
    while i < ps_end {
        em[i] = 0xff;
        i += 1;
    }
    em[ps_end] = 0x00;
    match hash {
        RsaHash::Sha256 => em[ps_end + 1..ps_end + 20].copy_from_slice(&RSA_DIGEST_INFO_SHA256),
        RsaHash::Sha384 => em[ps_end + 1..ps_end + 20].copy_from_slice(&RSA_DIGEST_INFO_SHA384),
    }
    em[ps_end + 20..].copy_from_slice(digest);
    true
}

/// Whether `em` (the recovered `s^e mod n`) is the PKCS#1 v1.5 encoding of
/// `digest`. The expected encoding is composed and compared whole.
pub fn rsa_pkcs1_v15_check(hash: RsaHash, digest: &[u8], em: &[u8]) -> bool {
    let mut expected = [0u8; RSA_BYTES_MAX];
    if em.len() > RSA_BYTES_MAX || !rsa_pkcs1_v15_encode(hash, digest, &mut expected[..em.len()]) {
        return false;
    }
    rsa_ct_eq(&expected[..em.len()], em)
}

/// MGF1 over `seed` into `mask`.
pub fn rsa_mgf1(hash: RsaHash, seed: &[u8], mask: &mut [u8]) {
    let hlen = hash.digest_len();
    let mut buf = [0u8; 48 + 4];
    let n = seed.len().min(48);
    buf[..n].copy_from_slice(&seed[..n]);
    let mut counter: u32 = 0;
    let mut off = 0;
    while off < mask.len() {
        buf[n..n + 4].copy_from_slice(&counter.to_be_bytes());
        let take = (mask.len() - off).min(hlen);
        match hash {
            RsaHash::Sha256 => {
                let d = sha256(&buf[..n + 4]);
                mask[off..off + take].copy_from_slice(&d[..take]);
            }
            RsaHash::Sha384 => {
                let d = sha384(&buf[..n + 4]);
                mask[off..off + take].copy_from_slice(&d[..take]);
            }
        }
        off += take;
        counter += 1;
    }
}

/// H = Hash(0^8 || mHash || salt).
pub fn rsa_pss_hash(hash: RsaHash, mhash: &[u8], salt: &[u8], out: &mut [u8]) {
    let mut m = [0u8; 8 + 48 + 48];
    let hlen = hash.digest_len();
    m[8..8 + hlen].copy_from_slice(&mhash[..hlen]);
    m[8 + hlen..8 + hlen + salt.len()].copy_from_slice(salt);
    let total = 8 + hlen + salt.len();
    match hash {
        RsaHash::Sha256 => out[..32].copy_from_slice(&sha256(&m[..total])),
        RsaHash::Sha384 => out[..48].copy_from_slice(&sha384(&m[..total])),
    }
}

/// EMSA-PSS-VERIFY (RFC 8017 §9.1.2) with salt length = hash length, over
/// an `em` of the modulus length for a modulus of `mod_bits` bits.
pub fn rsa_pss_verify(hash: RsaHash, mhash: &[u8], em: &[u8], mod_bits: usize) -> bool {
    let mut buf = [0u8; RSA_BYTES_MAX];
    let Some(copy) = buf.get_mut(..em.len()) else {
        return false;
    };
    copy.copy_from_slice(em);
    let ok = RsaPssCheck::new()
        .advance(hash, mhash, copy, mod_bits, &mut Meter::unbounded())
        .unwrap_or(false);
    crate::crypto::zeroize::zeroize(&mut buf);
    ok
}

/// [`rsa_pss_verify`] a unit at a time, unmasking `em` in place: each mask
/// block a unit at two of the hash's blocks (`hkdf_cost`), the structure
/// checked before the first, and the padding and salt hash a last unit of
/// three SHA-256 blocks or two SHA-384 ones. Every call is given the same arguments and the same `em`, which
/// the check overwrites.
#[derive(Clone, Copy, Default)]
pub struct RsaPssCheck {
    /// The next mask block to apply.
    next: u16,
}

impl RsaPssCheck {
    pub const fn new() -> Self {
        Self { next: 0 }
    }

    /// Run the check's units while `meter` holds one; the verdict once
    /// the last has run, `None` while some remain.
    pub fn advance(
        &mut self,
        hash: RsaHash,
        mhash: &[u8],
        em: &mut [u8],
        mod_bits: usize,
        meter: &mut Meter,
    ) -> Option<bool> {
        use crate::crypto::hmac::hkdf_cost;
        let hlen = hash.digest_len();
        let slen = hlen;
        if mhash.len() != hlen || em.len() > RSA_BYTES_MAX || mod_bits < 2 {
            return Some(false);
        }
        let em_bits = mod_bits - 1;
        let em_len = em_bits.div_ceil(8);
        // The encoded message is conveyed in a modulus-length integer; when
        // emLen is shorter by a byte the leading byte must be zero.
        if em.len() < em_len || em_len < hlen + slen + 2 {
            return Some(false);
        }
        let lead = em.len() - em_len;
        let block = match hash {
            RsaHash::Sha256 => hkdf_cost::SHA256_BLOCK,
            RsaHash::Sha384 => hkdf_cost::SHA384_BLOCK,
        };
        let db_len = em_len - hlen - 1;
        let unused_bits = 8 * em_len - em_bits;
        while (self.next as usize) * hlen < db_len {
            if !meter.take(2 * block) {
                return None;
            }
            if self.next == 0 {
                let mut bad = 0u8;
                let mut i = 0;
                while i < lead {
                    bad |= em[i];
                    i += 1;
                }
                if bad != 0 || em[lead + em_len - 1] != 0xbc {
                    return Some(false);
                }
                if unused_bits > 0 && em[lead] >> (8 - unused_bits) != 0 {
                    return Some(false);
                }
            }
            let off = self.next as usize * hlen;
            let take = (db_len - off).min(hlen);
            let mut seed = [0u8; 48 + 4];
            seed[..hlen].copy_from_slice(&em[lead + db_len..lead + db_len + hlen]);
            seed[hlen..hlen + 4].copy_from_slice(&(self.next as u32).to_be_bytes());
            let mut mask = [0u8; 48];
            match hash {
                RsaHash::Sha256 => mask[..32].copy_from_slice(&sha256(&seed[..hlen + 4])),
                RsaHash::Sha384 => mask = sha384(&seed[..hlen + 4]),
            }
            let mut i = 0;
            while i < take {
                em[lead + off + i] ^= mask[i];
                i += 1;
            }
            self.next += 1;
        }
        // The salt hash: 72 bytes in two SHA-256 blocks, or 104 in one
        // SHA-384 block, each with its `finalize`.
        let last = match hash {
            RsaHash::Sha256 => 3 * block,
            RsaHash::Sha384 => 2 * block,
        };
        if !meter.take(last) {
            return None;
        }
        let em = &mut em[lead..];
        if unused_bits > 0 {
            em[0] &= 0xffu8 >> unused_bits;
        }
        // DB = PS (zeros) || 0x01 || salt.
        let ps_len = em_len - hlen - slen - 2;
        let mut bad = 0u8;
        let mut i = 0;
        while i < ps_len {
            bad |= em[i];
            i += 1;
        }
        bad |= em[ps_len] ^ 0x01;
        if bad != 0 {
            return Some(false);
        }
        let mut h2 = [0u8; 48];
        rsa_pss_hash(hash, mhash, &em[ps_len + 1..ps_len + 1 + slen], &mut h2);
        Some(rsa_ct_eq(&h2[..hlen], &em[db_len..db_len + hlen]))
    }
}

/// EMSA-PSS-ENCODE (RFC 8017 §9.1.1) with the given salt (its length is
/// the hash length) into `em` of the modulus length.
pub fn rsa_pss_encode(
    hash: RsaHash,
    mhash: &[u8],
    salt: &[u8],
    em: &mut [u8],
    mod_bits: usize,
) -> bool {
    let hlen = hash.digest_len();
    if mhash.len() != hlen || salt.len() != hlen || em.len() > RSA_BYTES_MAX {
        return false;
    }
    let em_bits = mod_bits - 1;
    let em_len = em_bits.div_ceil(8);
    if em.len() < em_len || em_len < 2 * hlen + 2 {
        return false;
    }
    let lead = em.len() - em_len;
    let mut i = 0;
    while i < lead {
        em[i] = 0;
        i += 1;
    }
    let mut h = [0u8; 48];
    rsa_pss_hash(hash, mhash, salt, &mut h);
    let db_len = em_len - hlen - 1;
    let ps_len = em_len - 2 * hlen - 2;
    let mut db = [0u8; RSA_BYTES_MAX];
    i = 0;
    while i < ps_len {
        db[i] = 0;
        i += 1;
    }
    db[ps_len] = 0x01;
    db[ps_len + 1..ps_len + 1 + hlen].copy_from_slice(salt);
    let mut mask = [0u8; RSA_BYTES_MAX];
    rsa_mgf1(hash, &h[..hlen], &mut mask[..db_len]);
    let out = &mut em[lead..];
    i = 0;
    while i < db_len {
        out[i] = db[i] ^ mask[i];
        i += 1;
    }
    let unused_bits = 8 * em_len - em_bits;
    if unused_bits > 0 {
        out[0] &= 0xffu8 >> unused_bits;
    }
    out[db_len..db_len + hlen].copy_from_slice(&h[..hlen]);
    out[em_len - 1] = 0xbc;
    true
}

// ── DER ───────────────────────────────────────────────────────────────────

/// A DER TLV at `at`: `(content_start, content_len)`. Minimal length
/// encodings only.
pub fn rsa_der_tlv(d: &[u8], at: usize, tag: u8) -> Option<(usize, usize)> {
    if at + 2 > d.len() || d[at] != tag {
        return None;
    }
    let first = d[at + 1];
    let (len, hdr) = if first < 0x80 {
        (first as usize, 2)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 2 || at + 2 + n > d.len() {
            return None;
        }
        let mut len = 0usize;
        let mut i = 0;
        while i < n {
            len = (len << 8) | d[at + 2 + i] as usize;
            i += 1;
        }
        // Minimal: the long form is only for lengths the short form
        // cannot carry, and no leading zero octet.
        if len < 0x80 || (n == 2 && len < 0x100) {
            return None;
        }
        (len, 2 + n)
    };
    let start = at + hdr;
    if start + len > d.len() {
        return None;
    }
    Some((start, len))
}

/// A non-negative DER INTEGER's magnitude at `at`: the content without a
/// sign octet. Refuses a negative, an empty, or a non-minimal encoding.
pub fn rsa_der_uint(d: &[u8], at: usize) -> Option<(&[u8], usize)> {
    let (start, len) = rsa_der_tlv(d, at, 0x02)?;
    if len == 0 {
        return None;
    }
    let body = &d[start..start + len];
    if body[0] & 0x80 != 0 {
        return None;
    }
    let mag = if body[0] == 0 {
        // A leading zero is the sign octet and only that: the next byte
        // must need it.
        if len == 1 {
            &body[..1]
        } else if body[1] & 0x80 == 0 {
            return None;
        } else {
            &body[1..]
        }
    } else {
        body
    };
    Some((mag, start + len))
}

/// The `RSAPrivateKey` inside a PKCS#8 `PrivateKeyInfo` (RFC 5208) for an
/// rsaEncryption key, or `der` itself when it is already the PKCS#1 form.
/// A key file may come either way — `openssl genpkey` writes PKCS#8,
/// `openssl rsa -traditional` writes PKCS#1 — and the holder should not
/// have to know which. `None` for anything that is neither.
pub fn rsa_private_key_pkcs1(der: &[u8]) -> Option<&[u8]> {
    let (start, len) = rsa_der_tlv(der, 0, 0x30)?;
    if start + len != der.len() {
        return None;
    }
    // PKCS#1 opens INTEGER 0, INTEGER n (a long integer); PKCS#8 opens
    // INTEGER 0, SEQUENCE (the algorithm). Both begin with the version, so
    // the second member says which this is.
    let (_ver, at) = rsa_der_uint(der, start)?;
    if at < der.len() && der[at] == 0x02 {
        return Some(der);
    }
    let (alg_start, alg_len) = rsa_der_tlv(der, at, 0x30)?;
    // AlgorithmIdentifier: OID rsaEncryption (1.2.840.113549.1.1.1), NULL.
    const RSA_OID: [u8; 11] = [
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01,
    ];
    let alg = &der[alg_start..alg_start + alg_len];
    if alg.len() != RSA_OID.len() + 2
        || alg[..RSA_OID.len()] != RSA_OID
        || alg[RSA_OID.len()..] != [0x05, 0x00]
    {
        return None;
    }
    let (key_start, key_len) = rsa_der_tlv(der, alg_start + alg_len, 0x04)?;
    // Attributes may trail the key; the key itself is what is wanted.
    Some(&der[key_start..key_start + key_len])
}

/// An RSA public key as its DER carries it: modulus and exponent bytes,
/// both minimal big-endian.
pub struct RsaPublicKeyRef<'a> {
    pub n: &'a [u8],
    pub e: u32,
}

/// Parse `RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent
/// INTEGER }` — the contents of an `rsaEncryption` SubjectPublicKeyInfo's
/// BIT STRING. Admits 2048..4096-bit moduli and odd exponents in
/// `[3, 2^32)`.
pub fn rsa_public_key_parse(der: &[u8]) -> Option<RsaPublicKeyRef<'_>> {
    let (start, len) = rsa_der_tlv(der, 0, 0x30)?;
    if start + len != der.len() {
        return None;
    }
    let (n, next) = rsa_der_uint(der, start)?;
    let (e_bytes, end) = rsa_der_uint(der, next)?;
    if end != start + len {
        return None;
    }
    let n_bits = n.len() * 8 - n[0].leading_zeros() as usize;
    if !(RSA_MODULUS_BITS_MIN..=RSA_MODULUS_BITS_MAX).contains(&n_bits) || n[n.len() - 1] & 1 == 0 {
        return None;
    }
    if e_bytes.is_empty() || e_bytes.len() > 4 {
        return None;
    }
    let mut e: u32 = 0;
    let mut i = 0;
    while i < e_bytes.len() {
        e = (e << 8) | e_bytes[i] as u32;
        i += 1;
    }
    if e < 3 || e & 1 == 0 {
        return None;
    }
    Some(RsaPublicKeyRef { n, e })
}

/// The modulus width in bits of a parsed key.
pub fn rsa_public_key_bits(key: &RsaPublicKeyRef<'_>) -> usize {
    key.n.len() * 8 - key.n[0].leading_zeros() as usize
}

// ── One-shot verification ─────────────────────────────────────────────────

/// `s^e mod n` in one call, running the job to completion in place of a
/// caller's step budget. Answers the encoded message length written into
/// `em`, or `None` when the key or signature is inadmissible.
pub fn rsa_public_decrypt(
    job: &mut RsaVerifyJob,
    n: &[u8],
    e: u32,
    sig: &[u8],
    em: &mut [u8],
) -> Option<usize> {
    if !job.start(n, e, sig) {
        return None;
    }
    while job.step(usize::MAX) == RsaStep::Pending {}
    let out = job.encoded_message();
    if em.len() < out.len() {
        return None;
    }
    em[..out.len()].copy_from_slice(out);
    Some(out.len())
}

/// Verify a PKCS#1 v1.5 signature over `digest` in one call.
pub fn rsa_pkcs1_v15_verify(
    job: &mut RsaVerifyJob,
    key: &RsaPublicKeyRef<'_>,
    hash: RsaHash,
    digest: &[u8],
    sig: &[u8],
) -> bool {
    let mut em = [0u8; RSA_BYTES_MAX];
    match rsa_public_decrypt(job, key.n, key.e, sig, &mut em) {
        Some(k) => rsa_pkcs1_v15_check(hash, digest, &em[..k]),
        None => false,
    }
}

/// Verify a PSS signature over `mhash` in one call.
pub fn rsa_pss_verify_sig(
    job: &mut RsaVerifyJob,
    key: &RsaPublicKeyRef<'_>,
    hash: RsaHash,
    mhash: &[u8],
    sig: &[u8],
) -> bool {
    let mut em = [0u8; RSA_BYTES_MAX];
    match rsa_public_decrypt(job, key.n, key.e, sig, &mut em) {
        Some(k) => rsa_pss_verify(hash, mhash, &em[..k], rsa_public_key_bits(key)),
        None => false,
    }
}

// ── Private keys ──────────────────────────────────────────────────────────

/// A private key in CRT form with every modulus prepared. Zeroised on
/// `zeroize` and by `Drop`-less discipline: the holder calls it.
pub struct RsaPrivateKey {
    pub n: RsaModulus,
    pub p: RsaModulus,
    pub q: RsaModulus,
    pub dp: [RsaLimb; RSA_HALF_LIMBS_MAX],
    pub dq: [RsaLimb; RSA_HALF_LIMBS_MAX],
    /// qInv in Montgomery form mod p.
    pub qinv_m: [RsaLimb; RSA_HALF_LIMBS_MAX],
    pub e: u32,
    pub loaded: bool,
}

impl RsaPrivateKey {
    pub const fn empty() -> Self {
        Self {
            n: RsaModulus::empty(),
            p: RsaModulus::empty(),
            q: RsaModulus::empty(),
            dp: [0; RSA_HALF_LIMBS_MAX],
            dq: [0; RSA_HALF_LIMBS_MAX],
            qinv_m: [0; RSA_HALF_LIMBS_MAX],
            e: 0,
            loaded: false,
        }
    }

    pub fn is_loaded(&self) -> bool {
        self.loaded
    }

    pub fn public_exponent(&self) -> u32 {
        self.e
    }

    pub fn zeroize(&mut self) {
        self.n.zeroize();
        self.p.zeroize();
        self.q.zeroize();
        rsa_zeroize(&mut self.dp);
        rsa_zeroize(&mut self.dq);
        rsa_zeroize(&mut self.qinv_m);
        self.e = 0;
        self.loaded = false;
    }

    /// Load `RSAPrivateKey ::= SEQUENCE { version 0, n, e, d, p, q, dP, dQ,
    /// qInv }` (PKCS#1, RFC 8017 A.1.2). The CRT fields are required; `d`
    /// is read past and not kept. Checks `p·q = n`, the widths, and the
    /// exponent; prepares every modulus (three R² computations — a key
    /// load, not a step). The caller zeroises `der` afterwards.
    pub fn load_pkcs1_der(&mut self, der: &[u8]) -> bool {
        self.zeroize();
        let Some((start, len)) = rsa_der_tlv(der, 0, 0x30) else {
            return false;
        };
        if start + len != der.len() {
            return false;
        }
        let Some((ver, at)) = rsa_der_uint(der, start) else {
            return false;
        };
        if ver != [0u8] {
            return false;
        }
        let Some((n, at)) = rsa_der_uint(der, at) else {
            return false;
        };
        let Some((e_bytes, at)) = rsa_der_uint(der, at) else {
            return false;
        };
        let Some((_d, at)) = rsa_der_uint(der, at) else {
            return false;
        };
        let Some((p, at)) = rsa_der_uint(der, at) else {
            return false;
        };
        let Some((q, at)) = rsa_der_uint(der, at) else {
            return false;
        };
        let Some((dp, at)) = rsa_der_uint(der, at) else {
            return false;
        };
        let Some((dq, at)) = rsa_der_uint(der, at) else {
            return false;
        };
        let Some((qinv, at)) = rsa_der_uint(der, at) else {
            return false;
        };
        // Trailing optional otherPrimeInfos are not admitted: two primes.
        if at != start + len {
            return false;
        }
        if e_bytes.is_empty() || e_bytes.len() > 4 {
            return false;
        }
        let mut e: u32 = 0;
        for &b in e_bytes {
            e = (e << 8) | b as u32;
        }
        if e < 3 || e & 1 == 0 {
            return false;
        }
        if !self.n.load(n, RSA_MODULUS_BITS_MIN) {
            return false;
        }
        let half_min = self.n.bits / 2 - 8;
        if !self.p.load(p, half_min) || !self.q.load(q, half_min) {
            self.zeroize();
            return false;
        }
        let hl = RSA_HALF_LIMBS_MAX;
        if self.p.len > hl || self.q.len > hl {
            self.zeroize();
            return false;
        }
        // p·q = n, by schoolbook product.
        let mut prod = [0 as RsaLimb; RSA_LIMBS_MAX + 1];
        rsa_schoolbook_mul(&self.p.n[..self.p.len], &self.q.n[..self.q.len], &mut prod);
        let mut i = 0;
        let mut same = true;
        while i < RSA_LIMBS_MAX {
            let want = if i < self.n.len { self.n.n[i] } else { 0 };
            same &= prod[i] == want;
            i += 1;
        }
        same &= prod[RSA_LIMBS_MAX] == 0;
        if !same {
            self.zeroize();
            return false;
        }
        let mut tmp = [0 as RsaLimb; RSA_LIMBS_MAX];
        if rsa_from_be(dp, &mut tmp) > hl
            || rsa_from_be(dq, &mut tmp) > hl
            || rsa_from_be(qinv, &mut tmp) > hl
        {
            self.zeroize();
            return false;
        }
        rsa_from_be(dp, &mut tmp);
        self.dp.copy_from_slice(&tmp[..hl]);
        rsa_from_be(dq, &mut tmp);
        self.dq.copy_from_slice(&tmp[..hl]);
        // dP < p, dQ < q, qInv < p, or the key is not a CRT key.
        if rsa_lt_mask(&self.dp, &self.p.n, self.p.len) == 0
            || rsa_lt_mask(&self.dq, &self.q.n, self.q.len) == 0
        {
            self.zeroize();
            return false;
        }
        rsa_from_be(qinv, &mut tmp);
        if rsa_lt_mask(&tmp, &self.p.n, self.p.len) == 0 {
            self.zeroize();
            return false;
        }
        self.n.prepare();
        self.p.prepare();
        self.q.prepare();
        // qInv into Montgomery form mod p: qInv * R² * R^{-1}.
        let mut mul = RsaMul::new();
        mul.start();
        let mut out = [0 as RsaLimb; RSA_LIMBS_MAX];
        let (_, done) = mul.step(&self.p, &tmp, &self.p.r2, &mut out, usize::MAX);
        if !done {
            self.zeroize();
            return false;
        }
        self.qinv_m.copy_from_slice(&out[..hl]);
        rsa_zeroize(&mut tmp);
        rsa_zeroize(&mut out);
        self.e = e;
        self.loaded = true;
        true
    }

    /// The public key as `RSAPublicKey` DER into `out`; answers its
    /// length. For `PUBLIC` and for composing an SPKI.
    pub fn public_key_der(&self, out: &mut [u8]) -> Option<usize> {
        if !self.loaded {
            return None;
        }
        let k = self.n.byte_len();
        let mut n_be = [0u8; RSA_BYTES_MAX];
        rsa_to_be(&self.n.n[..self.n.len], &mut n_be[..k]);
        // INTEGER n: a leading zero because the top bit is set.
        let n_len = k + 1;
        let e_bytes = self.e.to_be_bytes();
        let mut e_skip = 0;
        while e_skip < 3 && e_bytes[e_skip] == 0 {
            e_skip += 1;
        }
        let e_body = &e_bytes[e_skip..];
        let e_len = e_body.len() + usize::from(e_body[0] & 0x80 != 0);
        let inner = rsa_der_hdr_len(n_len) + n_len + rsa_der_hdr_len(e_len) + e_len;
        let total = rsa_der_hdr_len(inner) + inner;
        if out.len() < total {
            return None;
        }
        let mut at = rsa_der_put_hdr(out, 0, 0x30, inner);
        at = rsa_der_put_hdr(out, at, 0x02, n_len);
        out[at] = 0;
        out[at + 1..at + 1 + k].copy_from_slice(&n_be[..k]);
        at += n_len;
        at = rsa_der_put_hdr(out, at, 0x02, e_len);
        if e_body[0] & 0x80 != 0 {
            out[at] = 0;
            at += 1;
        }
        out[at..at + e_body.len()].copy_from_slice(e_body);
        at += e_body.len();
        Some(at)
    }
}

pub fn rsa_der_hdr_len(len: usize) -> usize {
    if len < 0x80 {
        2
    } else if len < 0x100 {
        3
    } else {
        4
    }
}

pub fn rsa_der_put_hdr(out: &mut [u8], at: usize, tag: u8, len: usize) -> usize {
    out[at] = tag;
    if len < 0x80 {
        out[at + 1] = len as u8;
        at + 2
    } else if len < 0x100 {
        out[at + 1] = 0x81;
        out[at + 2] = len as u8;
        at + 3
    } else {
        out[at + 1] = 0x82;
        out[at + 2] = (len >> 8) as u8;
        out[at + 3] = len as u8;
        at + 4
    }
}

/// Plain `a * b` into `out` (at least `a.len() + b.len()` limbs).
pub fn rsa_schoolbook_mul(a: &[RsaLimb], b: &[RsaLimb], out: &mut [RsaLimb]) {
    let mut i = 0;
    while i < out.len() {
        out[i] = 0;
        i += 1;
    }
    i = 0;
    while i < a.len() {
        let mut c: RsaWide = 0;
        let mut j = 0;
        while j < b.len() {
            let s = out[i + j] as RsaWide + (a[i] as RsaWide) * (b[j] as RsaWide) + c;
            out[i + j] = s as RsaLimb;
            c = s >> RSA_LIMB_BITS;
            j += 1;
        }
        out[i + b.len()] = c as RsaLimb;
        i += 1;
    }
}

// ── Private exponentiation: signing ───────────────────────────────────────

/// What each unit of a paced private operation costs, in instructions of
/// the module target at opt-level 2 (`thumbv8m.main-none-eabi`, the
/// RP2350's Cortex-M33, unless stated), as a function of the limb count
/// the unit works over. [`RsaSignJob::advance`] spends these through its
/// [`Meter`]; each bounds what the object code executes.
///
/// A signature runs, in order: [`reduce_bit`] × the modulus's bits, mod p
/// (`p.len` limbs); [`SETUP`]; the exponentiation mod p; the same two and
/// the exponentiation mod q (`q.len` limbs); [`SETUP`]; [`reduce_bit`] ×
/// `q.len · RSA_LIMB_BITS` mod p; [`sub_mod`]; one product mod p;
/// [`product_row`] × `p.len` (at `q.len` limbs); [`out`] at `n.len`
/// limbs; [`WIPE`]. An exponentiation over `len` limbs and `bits` bits is
/// 16 + 5·⌈bits/4⌉ + 1 products and 2·⌈bits/4⌉ [`select`]s, two a
/// window; a product is `len` [`row`]s and a [`finish`].
///
/// Every figure is set by the key's limb counts, never by the message or
/// the key's values, so the schedule is too. The dearest units are
/// [`select`], about three rows on the Cortex-M33 and under one on Armv6-M,
/// and [`out`], at the modulus's width.
pub mod rsa_cost {
    #[cfg(not(all(target_arch = "arm", not(target_has_atomic = "ptr"))))]
    mod k {
        pub const ROW_BASE: u32 = 360;
        pub const ROW_PER_LIMB: u32 = 25;
        pub const FINISH_BASE: u32 = 1_050;
        pub const FINISH_PER_LIMB: u32 = 41;
        pub const SELECT_BASE: u32 = 450;
        pub const SELECT_PER_LIMB: u32 = 82;
        pub const REDUCE_BASE: u32 = 530;
        pub const REDUCE_PER_LIMB: u32 = 41;
        pub const SUB_BASE: u32 = 360;
        pub const SUB_PER_LIMB: u32 = 30;
        pub const PRODUCT_BASE: u32 = 250;
        pub const PRODUCT_PER_LIMB: u32 = 13;
        pub const OUT_BASE: u32 = 330;
        pub const OUT_PER_LIMB: u32 = 53;
        pub const SETUP: u32 = 1_100;
        pub const WIPE: u32 = 2_850;
        pub const DOUBLE_BASE: u32 = 400;
        pub const DOUBLE_PER_LIMB: u32 = 44;
        pub const VERIFY_ROW_BASE: u32 = 280;
        pub const VERIFY_ROW_PER_LIMB: u32 = 28;
        pub const VERIFY_END_BASE: u32 = 600;
        pub const VERIFY_END_PER_LIMB: u32 = 70;
        pub const VERIFY_START_BASE: u32 = 2_400;
        pub const VERIFY_START_PER_LIMB: u32 = 106;
        pub const NAME_BLOCK: u32 = 4_100;
        pub const NAME_END: u32 = 4_700;
    }

    /// Armv6-M (the RP2040's Cortex-M0+): no 32×32→64 multiply, so a
    /// limb product is a library call of 16-bit ones and the rows and
    /// the recombination's products dominate.
    #[cfg(all(target_arch = "arm", not(target_has_atomic = "ptr")))]
    mod k {
        pub const ROW_BASE: u32 = 1_140;
        pub const ROW_PER_LIMB: u32 = 130;
        pub const FINISH_BASE: u32 = 1_800;
        pub const FINISH_PER_LIMB: u32 = 54;
        pub const SELECT_BASE: u32 = 900;
        pub const SELECT_PER_LIMB: u32 = 86;
        pub const REDUCE_BASE: u32 = 1_100;
        pub const REDUCE_PER_LIMB: u32 = 59;
        pub const SUB_BASE: u32 = 780;
        pub const SUB_PER_LIMB: u32 = 44;
        pub const PRODUCT_BASE: u32 = 770;
        pub const PRODUCT_PER_LIMB: u32 = 64;
        pub const OUT_BASE: u32 = 790;
        pub const OUT_PER_LIMB: u32 = 75;
        pub const SETUP: u32 = 1_950;
        pub const WIPE: u32 = 3_300;
        pub const DOUBLE_BASE: u32 = 600;
        pub const DOUBLE_PER_LIMB: u32 = 68;
        pub const VERIFY_ROW_BASE: u32 = 600;
        pub const VERIFY_ROW_PER_LIMB: u32 = 138;
        pub const VERIFY_END_BASE: u32 = 500;
        pub const VERIFY_END_PER_LIMB: u32 = 95;
        pub const VERIFY_START_BASE: u32 = 3_200;
        pub const VERIFY_START_PER_LIMB: u32 = 150;
        pub const NAME_BLOCK: u32 = 8_250;
        pub const NAME_END: u32 = 8_500;
    }

    const fn linear(base: u32, per_limb: u32, limbs: usize) -> u32 {
        let n = if limbs > u32::MAX as usize {
            u32::MAX
        } else {
            limbs as u32
        };
        base.saturating_add(per_limb.saturating_mul(n))
    }

    /// One CIOS row of a Montgomery product over `limbs` limbs.
    pub const fn row(limbs: usize) -> u32 {
        linear(k::ROW_BASE, k::ROW_PER_LIMB, limbs)
    }

    /// A product's final masked subtraction, its copy to where it is
    /// kept, and the accumulator's reset.
    pub const fn finish(limbs: usize) -> u32 {
        linear(k::FINISH_BASE, k::FINISH_PER_LIMB, limbs)
    }

    /// One of a window's two selects over `limbs` limbs: the digit and the
    /// masked read of half the table's entries (`RsaWindowExp::select_part`).
    pub const fn select(limbs: usize) -> u32 {
        linear(k::SELECT_BASE, k::SELECT_PER_LIMB, limbs)
    }

    /// One bit of a bit-serial fold mod a prime of `limbs` limbs.
    pub const fn reduce_bit(limbs: usize) -> u32 {
        linear(k::REDUCE_BASE, k::REDUCE_PER_LIMB, limbs)
    }

    /// `m1 − (m2 mod p)` mod p, masked.
    pub const fn sub_mod(limbs: usize) -> u32 {
        linear(k::SUB_BASE, k::SUB_PER_LIMB, limbs)
    }

    /// One limb of h times q (`limbs` = q's) into the recombined value.
    pub const fn product_row(limbs: usize) -> u32 {
        linear(k::PRODUCT_BASE, k::PRODUCT_PER_LIMB, limbs)
    }

    /// m2 + h·q over the modulus's `limbs` and its big-endian encoding.
    pub const fn out(limbs: usize) -> u32 {
        linear(k::OUT_BASE, k::OUT_PER_LIMB, limbs)
    }

    /// One row of a verification's product over `limbs` limbs, run one
    /// unit a call (`RsaVerifyJob::advance`).
    pub const fn verify_row(limbs: usize) -> u32 {
        linear(k::VERIFY_ROW_BASE, k::VERIFY_ROW_PER_LIMB, limbs)
    }

    /// A 64-byte block of a verification modulus's SHA-256 name, read
    /// from its limbs.
    pub const NAME_BLOCK: u32 = k::NAME_BLOCK;

    /// The name's last bytes and digest, and the cache asked for `R²`.
    pub const NAME_END: u32 = k::NAME_END;

    /// One doubling of `R²`'s preparation for a verification modulus.
    pub const fn double(limbs: usize) -> u32 {
        linear(k::DOUBLE_BASE, k::DOUBLE_PER_LIMB, limbs)
    }

    /// The end of a verification's product beside its last row: the
    /// final subtraction, the copy into the accumulator, the reset, and
    /// at most one of the prepared modulus remembered or the result
    /// encoded out.
    pub const fn verify_end(limbs: usize) -> u32 {
        linear(k::VERIFY_END_BASE, k::VERIFY_END_PER_LIMB, limbs)
    }

    /// `RsaVerifyJob::start` at a modulus of `limbs`: the load, the
    /// signature read and its range check.
    pub const fn verify_start(limbs: usize) -> u32 {
        linear(k::VERIFY_START_BASE, k::VERIFY_START_PER_LIMB, limbs)
    }

    /// The figure of a verification modulus's dearest unit: a start, or a
    /// product's last row with its end.
    pub const fn verify_max_unit(limbs: usize) -> u32 {
        let units = [
            verify_row(limbs).saturating_add(verify_end(limbs)),
            verify_start(limbs),
            double(limbs),
            NAME_BLOCK,
            NAME_END,
        ];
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

    /// An exponentiation's set-up, or the recombination's.
    pub const SETUP: u32 = k::SETUP;

    /// Every intermediate zeroised, buffers at their ceiling widths.
    pub const WIPE: u32 = k::WIPE;

    /// The dearest unit of a signature by a key whose primes are at most
    /// `half_limbs` limbs and whose modulus is `limbs`.
    pub const fn max_unit(half_limbs: usize, limbs: usize) -> u32 {
        let units = [
            row(half_limbs),
            finish(half_limbs),
            select(half_limbs),
            reduce_bit(half_limbs),
            sub_mod(half_limbs),
            product_row(half_limbs),
            out(limbs),
            SETUP,
            WIPE,
        ];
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

pub const RSA_WINDOW: usize = 4;
pub const RSA_TABLE: usize = 1 << RSA_WINDOW;

pub const RSA_SIGN_REDUCE_P: u8 = 0;
pub const RSA_SIGN_START_P: u8 = 1;
pub const RSA_SIGN_EXP_P: u8 = 2;
pub const RSA_SIGN_REDUCE_Q: u8 = 3;
pub const RSA_SIGN_START_Q: u8 = 4;
pub const RSA_SIGN_EXP_Q: u8 = 5;
pub const RSA_SIGN_COMBINE: u8 = 6;
pub const RSA_SIGN_FOLD: u8 = 7;
pub const RSA_SIGN_SUB: u8 = 8;
pub const RSA_SIGN_H: u8 = 9;
pub const RSA_SIGN_PRODUCT: u8 = 10;
pub const RSA_SIGN_OUT: u8 = 11;
pub const RSA_SIGN_WIPE: u8 = 12;
pub const RSA_SIGN_DONE: u8 = 13;

/// One half-exponentiation `c^d mod m` by fixed 4-bit windows, stepped.
pub struct RsaWindowExp {
    /// Table of base^0..base^15 in Montgomery form.
    pub table: [[RsaLimb; RSA_HALF_LIMBS_MAX]; RSA_TABLE],
    pub acc: [RsaLimb; RSA_HALF_LIMBS_MAX],
    pub tmp: [RsaLimb; RSA_HALF_LIMBS_MAX],
    pub sel: [RsaLimb; RSA_HALF_LIMBS_MAX],
    pub mul: RsaMul,
    /// Table entries still to compute (entry k = entry k-1 * base).
    pub table_next: usize,
    /// Windows still to process, counting down; the exponent has
    /// `windows` 4-bit digits over the modulus width.
    pub window: usize,
    pub windows: usize,
    /// Squarings done in the current window.
    pub squares: usize,
    pub phase: u8,
    /// Under `RSA_WEXP_SELECT`: the half of the table the next select
    /// reads, 0 or 1 (`select_part`).
    pub select_half: u8,
}

pub const RSA_WEXP_TABLE: u8 = 0;
pub const RSA_WEXP_SQUARE: u8 = 1;
pub const RSA_WEXP_SELECT: u8 = 2;
pub const RSA_WEXP_MULTIPLY: u8 = 3;
pub const RSA_WEXP_OUT: u8 = 4;
pub const RSA_WEXP_DONE: u8 = 5;

impl RsaWindowExp {
    const fn new() -> Self {
        Self {
            table: [[0; RSA_HALF_LIMBS_MAX]; RSA_TABLE],
            acc: [0; RSA_HALF_LIMBS_MAX],
            tmp: [0; RSA_HALF_LIMBS_MAX],
            sel: [0; RSA_HALF_LIMBS_MAX],
            mul: RsaMul::new(),
            table_next: 0,
            window: 0,
            windows: 0,
            squares: 0,
            phase: RSA_WEXP_DONE,
            select_half: 0,
        }
    }

    /// Begin with `base` already reduced mod `m` (plain form).
    pub fn start(&mut self, m: &RsaModulus, base: &[RsaLimb]) {
        let len = m.len;
        // table[0] = R mod m (Montgomery one): computed as 1 * R² * R^{-1}.
        // table[1] = base in Montgomery form. Both are products; the table
        // phase computes entry 0 from `one`, entry 1 from `base`, and the
        // rest by multiplication.
        let mut i = 0;
        while i < RSA_HALF_LIMBS_MAX {
            self.tmp[i] = 0;
            self.sel[i] = if i < len { base[i] } else { 0 };
            i += 1;
        }
        self.tmp[0] = 1;
        self.table_next = 0;
        self.windows = m.bits.div_ceil(RSA_WINDOW);
        self.window = self.windows;
        self.squares = 0;
        self.select_half = 0;
        self.phase = RSA_WEXP_TABLE;
        self.mul.start();
    }

    /// The exponent digit for window `w` (counting from the top).
    pub fn digit(exp: &[RsaLimb], windows: usize, w: usize) -> usize {
        let bit = (windows - 1 - w) * RSA_WINDOW;
        let limb = bit / RSA_LIMB_BITS;
        let off = bit % RSA_LIMB_BITS;
        let mut v = exp[limb] >> off;
        if off + RSA_WINDOW > RSA_LIMB_BITS && limb + 1 < exp.len() {
            v |= exp[limb + 1] << (RSA_LIMB_BITS - off);
        }
        (v as usize) & (RSA_TABLE - 1)
    }

    /// Read table entry `d` into `sel` by a masked scan of every entry, in
    /// two parts: part 0 clears `sel` and scans entries 0 to 7, part 1
    /// scans entries 8 to 15. Each part reads every entry of its half
    /// whatever `d` is.
    pub fn select_part(&mut self, d: usize, len: usize, part: u8) {
        if part == 0 {
            let mut i = 0;
            while i < len {
                self.sel[i] = 0;
                i += 1;
            }
        }
        let mut k = if part == 0 { 0 } else { RSA_TABLE / 2 };
        let end = k + RSA_TABLE / 2;
        while k < end {
            let m = rsa_mask(((k ^ d) == 0) as RsaLimb);
            let mut i = 0;
            while i < len {
                self.sel[i] |= self.table[k][i] & m;
                i += 1;
            }
            k += 1;
        }
    }

    /// Run units while `meter` admits them: rows and finishes of the
    /// table's products, the squarings, the multiplications and the
    /// product that leaves Montgomery form, and two [`rsa_cost::select`]s
    /// per window. True once `out` holds the plain-form result.
    pub fn advance(
        &mut self,
        m: &RsaModulus,
        exp: &[RsaLimb],
        out: &mut [RsaLimb],
        meter: &mut Meter,
    ) -> bool {
        let len = m.len;
        loop {
            match self.phase {
                RSA_WEXP_TABLE => {
                    let k = self.table_next;
                    // entry 0: one * r2; entry 1: base * r2; entry k: entry
                    // k-1 * entry 1.
                    let done = if k == 0 {
                        self.mul
                            .advance(m, &self.tmp[..len], &m.r2[..len], &mut self.acc, meter)
                    } else if k == 1 {
                        self.mul
                            .advance(m, &self.sel[..len], &m.r2[..len], &mut self.acc, meter)
                    } else {
                        self.mul.advance(
                            m,
                            &self.table[k - 1][..len],
                            &self.table[1][..len],
                            &mut self.acc,
                            meter,
                        )
                    };
                    if !done {
                        return false;
                    }
                    self.table[k][..len].copy_from_slice(&self.acc[..len]);
                    self.mul.start();
                    self.table_next += 1;
                    if self.table_next == RSA_TABLE {
                        // acc = table[0] (Montgomery one); the first window
                        // has no squarings to do on a one, but a fixed
                        // schedule squares anyway.
                        self.acc[..len].copy_from_slice(&self.table[0][..len]);
                        self.window = 0;
                        self.squares = 0;
                        self.phase = RSA_WEXP_SQUARE;
                    }
                }
                RSA_WEXP_SQUARE => {
                    if !self.mul.advance(
                        m,
                        &self.acc[..len],
                        &self.acc[..len],
                        &mut self.tmp,
                        meter,
                    ) {
                        return false;
                    }
                    self.acc[..len].copy_from_slice(&self.tmp[..len]);
                    self.mul.start();
                    self.squares += 1;
                    if self.squares == RSA_WINDOW {
                        self.phase = RSA_WEXP_SELECT;
                    }
                }
                RSA_WEXP_SELECT => {
                    if !meter.take(rsa_cost::select(len)) {
                        return false;
                    }
                    let d = Self::digit(exp, self.windows, self.window);
                    self.select_part(d, len, self.select_half);
                    if self.select_half == 0 {
                        self.select_half = 1;
                    } else {
                        self.select_half = 0;
                        self.phase = RSA_WEXP_MULTIPLY;
                    }
                }
                RSA_WEXP_MULTIPLY => {
                    if !self.mul.advance(
                        m,
                        &self.acc[..len],
                        &self.sel[..len],
                        &mut self.tmp,
                        meter,
                    ) {
                        return false;
                    }
                    self.acc[..len].copy_from_slice(&self.tmp[..len]);
                    self.mul.start();
                    self.window += 1;
                    self.squares = 0;
                    if self.window == self.windows {
                        // The product by one that leaves Montgomery form
                        // reads its multiplier from `sel`.
                        let mut i = 0;
                        while i < len {
                            self.sel[i] = 0;
                            i += 1;
                        }
                        self.sel[0] = 1;
                        self.phase = RSA_WEXP_OUT;
                    } else {
                        self.phase = RSA_WEXP_SQUARE;
                    }
                }
                RSA_WEXP_OUT => {
                    if !self.mul.advance(
                        m,
                        &self.acc[..len],
                        &self.sel[..len],
                        &mut self.tmp,
                        meter,
                    ) {
                        return false;
                    }
                    out[..len].copy_from_slice(&self.tmp[..len]);
                    self.mul.start();
                    self.phase = RSA_WEXP_DONE;
                    return true;
                }
                _ => return true,
            }
        }
    }

    pub fn zeroize(&mut self) {
        let mut k = 0;
        while k < RSA_TABLE {
            rsa_zeroize(&mut self.table[k]);
            k += 1;
        }
        rsa_zeroize(&mut self.acc);
        rsa_zeroize(&mut self.tmp);
        rsa_zeroize(&mut self.sel);
        rsa_zeroize(&mut self.mul.t);
    }
}

/// A private operation `em^d mod n` by CRT, stepped. The job holds its
/// own copies of nothing secret beyond the exponentiation state; the key
/// stays with its holder and is borrowed per step.
pub struct RsaSignJob {
    /// The encoded message, then the signature, as limbs of the modulus.
    pub m: [RsaLimb; RSA_LIMBS_MAX],
    /// The message reduced mod p (then the result mod p), and mod q.
    pub m1: [RsaLimb; RSA_HALF_LIMBS_MAX],
    pub m2: [RsaLimb; RSA_HALF_LIMBS_MAX],
    /// Reduction progress: bits of `m` consumed.
    pub reduce_bit: usize,
    pub exp: RsaWindowExp,
    pub mul: RsaMul,
    pub phase: u8,
    pub sig: [u8; RSA_BYTES_MAX],
    pub sig_len: usize,
}

impl RsaSignJob {
    pub const fn new() -> Self {
        Self {
            m: [0; RSA_LIMBS_MAX],
            m1: [0; RSA_HALF_LIMBS_MAX],
            m2: [0; RSA_HALF_LIMBS_MAX],
            reduce_bit: 0,
            exp: RsaWindowExp::new(),
            mul: RsaMul::new(),
            phase: RSA_SIGN_DONE,
            sig: [0; RSA_BYTES_MAX],
            sig_len: 0,
        }
    }

    /// Begin signing the encoded message `em` (modulus length, numerically
    /// below the modulus).
    pub fn start(&mut self, key: &RsaPrivateKey, em: &[u8]) -> bool {
        if !key.loaded || em.len() != key.n.byte_len() {
            return false;
        }
        rsa_from_be(em, &mut self.m);
        if rsa_lt_mask(&self.m, &key.n.n, key.n.len) == 0 {
            rsa_zeroize(&mut self.m);
            return false;
        }
        rsa_zeroize(&mut self.m1);
        rsa_zeroize(&mut self.m2);
        self.reduce_bit = 0;
        self.phase = RSA_SIGN_REDUCE_P;
        self.sig_len = key.n.byte_len();
        true
    }

    pub fn is_done(&self) -> bool {
        self.phase == RSA_SIGN_DONE
    }

    /// Reduce `m` mod `p` into `out` by a constant-time bit-serial fold,
    /// `units` bits at a time.
    pub fn reduce_step(
        m: &[RsaLimb],
        total_bits: usize,
        p: &RsaModulus,
        out: &mut [RsaLimb],
        at: &mut usize,
        units: usize,
    ) -> bool {
        let len = p.len;
        let mut k = 0;
        while k < units && *at < total_bits {
            let bit_index = total_bits - 1 - *at;
            let bit = (m[bit_index / RSA_LIMB_BITS] >> (bit_index % RSA_LIMB_BITS)) & 1;
            // out = 2*out + bit, then reduce once: out < p before, so
            // 2*out + 1 < 2p.
            let mut carry: RsaLimb = bit;
            let mut i = 0;
            while i < len {
                let next = out[i] >> (RSA_LIMB_BITS - 1);
                out[i] = (out[i] << 1) | carry;
                carry = next;
                i += 1;
            }
            let mut d = [0 as RsaLimb; RSA_LIMBS_MAX];
            let borrow = rsa_sub(&mut d[..len], out, &p.n[..len], len);
            let keep = rsa_mask(carry) | !rsa_mask(borrow);
            rsa_select(out, &d[..len], keep, len);
            *at += 1;
            k += 1;
        }
        *at >= total_bits
    }

    /// Spend about `units` Montgomery rows' worth of work: a meter of
    /// `units` [`rsa_cost::row`]s at the key's prime width, unbounded at
    /// `usize::MAX`.
    pub fn step(&mut self, key: &RsaPrivateKey, units: usize) -> RsaStep {
        let mut meter = if units == usize::MAX {
            Meter::unbounded()
        } else {
            let rows = u32::try_from(units).unwrap_or(u32::MAX);
            Meter::instructions(rows.saturating_mul(rsa_cost::row(key.p.len)))
        };
        self.advance(key, &mut meter)
    }

    /// Run units while `meter` admits them. Which units remain, and what
    /// each costs, follows from the key's limb counts alone; see
    /// [`rsa_cost`] for the kinds and the order they run in.
    pub fn advance(&mut self, key: &RsaPrivateKey, meter: &mut Meter) -> RsaStep {
        if !key.loaded {
            return RsaStep::Pending;
        }
        let lp = key.p.len;
        let lq = key.q.len;
        let ln = key.n.len;
        let total_bits = ln * RSA_LIMB_BITS;
        loop {
            match self.phase {
                RSA_SIGN_REDUCE_P => {
                    while self.reduce_bit < total_bits {
                        if !meter.take(rsa_cost::reduce_bit(lp)) {
                            return RsaStep::Pending;
                        }
                        Self::reduce_step(
                            &self.m,
                            total_bits,
                            &key.p,
                            &mut self.m1,
                            &mut self.reduce_bit,
                            1,
                        );
                    }
                    self.phase = RSA_SIGN_START_P;
                }
                RSA_SIGN_START_P => {
                    if !meter.take(rsa_cost::SETUP) {
                        return RsaStep::Pending;
                    }
                    self.exp.start(&key.p, &self.m1);
                    self.phase = RSA_SIGN_EXP_P;
                }
                RSA_SIGN_EXP_P => {
                    if !self.exp.advance(&key.p, &key.dp, &mut self.m1, meter) {
                        return RsaStep::Pending;
                    }
                    self.reduce_bit = 0;
                    self.phase = RSA_SIGN_REDUCE_Q;
                }
                RSA_SIGN_REDUCE_Q => {
                    while self.reduce_bit < total_bits {
                        if !meter.take(rsa_cost::reduce_bit(lq)) {
                            return RsaStep::Pending;
                        }
                        Self::reduce_step(
                            &self.m,
                            total_bits,
                            &key.q,
                            &mut self.m2,
                            &mut self.reduce_bit,
                            1,
                        );
                    }
                    self.phase = RSA_SIGN_START_Q;
                }
                RSA_SIGN_START_Q => {
                    if !meter.take(rsa_cost::SETUP) {
                        return RsaStep::Pending;
                    }
                    self.exp.start(&key.q, &self.m2);
                    self.phase = RSA_SIGN_EXP_Q;
                }
                RSA_SIGN_EXP_Q => {
                    if !self.exp.advance(&key.q, &key.dq, &mut self.m2, meter) {
                        return RsaStep::Pending;
                    }
                    self.phase = RSA_SIGN_COMBINE;
                }
                RSA_SIGN_COMBINE => {
                    // Garner: h = qInv * (m1 - m2) mod p; sig = m2 + h*q.
                    // The exponentiation's buffers are free now and hold
                    // the intermediates: `exp.acc` m2 mod p then h,
                    // `exp.tmp` the difference, `exp.sel` its correction;
                    // `m`, done with, accumulates h*q.
                    if !meter.take(rsa_cost::SETUP) {
                        return RsaStep::Pending;
                    }
                    rsa_zeroize(&mut self.exp.acc);
                    rsa_zeroize(&mut self.m);
                    self.mul.start();
                    self.reduce_bit = 0;
                    self.phase = RSA_SIGN_FOLD;
                }
                RSA_SIGN_FOLD => {
                    // m2 < q folded mod p bit by bit: p and q need not be
                    // the same width.
                    let bits = lq * RSA_LIMB_BITS;
                    while self.reduce_bit < bits {
                        if !meter.take(rsa_cost::reduce_bit(lp)) {
                            return RsaStep::Pending;
                        }
                        Self::reduce_step(
                            &self.m2,
                            bits,
                            &key.p,
                            &mut self.exp.acc,
                            &mut self.reduce_bit,
                            1,
                        );
                    }
                    self.phase = RSA_SIGN_SUB;
                }
                RSA_SIGN_SUB => {
                    if !meter.take(rsa_cost::sub_mod(lp)) {
                        return RsaStep::Pending;
                    }
                    let e = &mut self.exp;
                    let borrow = rsa_sub(&mut e.tmp[..lp], &self.m1[..lp], &e.acc[..lp], lp);
                    // Where it borrowed, add p back.
                    rsa_add(&mut e.sel[..lp], &e.tmp[..lp], &key.p.n[..lp], lp);
                    rsa_select(&mut e.tmp[..lp], &e.sel[..lp], rsa_mask(borrow), lp);
                    self.phase = RSA_SIGN_H;
                }
                RSA_SIGN_H => {
                    // h = diff * qInv (Montgomery form) * R^{-1} = diff*qInv.
                    let e = &mut self.exp;
                    if !self
                        .mul
                        .advance(&key.p, &e.tmp[..lp], &key.qinv_m[..lp], &mut e.acc, meter)
                    {
                        return RsaStep::Pending;
                    }
                    self.reduce_bit = 0;
                    self.phase = RSA_SIGN_PRODUCT;
                }
                RSA_SIGN_PRODUCT => {
                    // m = h * q, a limb of h per unit.
                    while self.reduce_bit < lp {
                        if !meter.take(rsa_cost::product_row(lq)) {
                            return RsaStep::Pending;
                        }
                        let i = self.reduce_bit;
                        let hi = self.exp.acc[i];
                        let mut c: RsaWide = 0;
                        let mut j = 0;
                        while j < lq {
                            let s = self.m[i + j] as RsaWide
                                + (hi as RsaWide) * (key.q.n[j] as RsaWide)
                                + c;
                            self.m[i + j] = s as RsaLimb;
                            c = s >> RSA_LIMB_BITS;
                            j += 1;
                        }
                        self.m[i + lq] = c as RsaLimb;
                        self.reduce_bit += 1;
                    }
                    self.phase = RSA_SIGN_OUT;
                }
                RSA_SIGN_OUT => {
                    // sig = m2 + h*q, below n: no carry out of `ln` limbs.
                    if !meter.take(rsa_cost::out(ln)) {
                        return RsaStep::Pending;
                    }
                    let mut carry: RsaLimb = 0;
                    let mut i = 0;
                    while i < ln {
                        let b = if i < lq { self.m2[i] } else { 0 };
                        let (s1, c1) = self.m[i].overflowing_add(b);
                        let (s2, c2) = s1.overflowing_add(carry);
                        self.m[i] = s2;
                        carry = (c1 as RsaLimb) | (c2 as RsaLimb);
                        i += 1;
                    }
                    rsa_to_be(&self.m[..ln], &mut self.sig[..self.sig_len]);
                    self.phase = RSA_SIGN_WIPE;
                }
                RSA_SIGN_WIPE => {
                    if !meter.take(rsa_cost::WIPE) {
                        return RsaStep::Pending;
                    }
                    rsa_zeroize(&mut self.m);
                    rsa_zeroize(&mut self.m1);
                    rsa_zeroize(&mut self.m2);
                    self.exp.zeroize();
                    rsa_zeroize(&mut self.mul.t);
                    self.phase = RSA_SIGN_DONE;
                    return RsaStep::Done;
                }
                _ => return RsaStep::Done,
            }
        }
    }

    /// The signature, big-endian, modulus length. Meaningful once `step`
    /// has answered `Done`.
    pub fn signature(&self) -> &[u8] {
        &self.sig[..self.sig_len]
    }

    pub fn zeroize(&mut self) {
        rsa_zeroize(&mut self.m);
        rsa_zeroize(&mut self.m1);
        rsa_zeroize(&mut self.m2);
        self.exp.zeroize();
        rsa_zeroize(&mut self.mul.t);
        rsa_zeroize_bytes(&mut self.sig);
        self.sig_len = 0;
        self.phase = RSA_SIGN_DONE;
    }
}

impl Default for RsaSignJob {
    fn default() -> Self {
        Self::new()
    }
}

/// Sign `mhash` with RSASSA-PSS in one call, running the job to
/// completion. `salt` is the caller's random of the hash length.
pub fn rsa_pss_sign(
    job: &mut RsaSignJob,
    key: &RsaPrivateKey,
    hash: RsaHash,
    mhash: &[u8],
    salt: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    let k = key.n.byte_len();
    let mut em = [0u8; RSA_BYTES_MAX];
    if !rsa_pss_encode(hash, mhash, salt, &mut em[..k], key.n.bits()) {
        return None;
    }
    if !job.start(key, &em[..k]) {
        return None;
    }
    while job.step(key, usize::MAX) == RsaStep::Pending {}
    let sig = job.signature();
    if out.len() < sig.len() {
        return None;
    }
    out[..sig.len()].copy_from_slice(sig);
    Some(sig.len())
}
