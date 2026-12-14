// HMAC (RFC 2104) and HKDF (RFC 5869) for TLS 1.3
// Supports both SHA-256 (32-byte hash, 64-byte block) and SHA-384 (48-byte hash, 128-byte block)
// Pure Rust, no_std, no heap

use crate::crypto::sha256::Sha256;
use crate::crypto::sha384::Sha384;
/// Maximum hash output length (SHA-384 = 48 bytes)
use crate::crypto::zeroize::zeroize;

pub const MAX_HASH_LEN: usize = 48;
/// Maximum block length (SHA-512/384 = 128 bytes)
pub const MAX_BLOCK_LEN: usize = 128;

/// Hash algorithm selector
#[derive(Clone, Copy, PartialEq)]
pub enum HashAlg {
    Sha256,
    Sha384,
}

impl HashAlg {
    pub const fn digest_len(self) -> usize {
        match self {
            HashAlg::Sha256 => 32,
            HashAlg::Sha384 => 48,
        }
    }
    pub const fn block_len(self) -> usize {
        match self {
            HashAlg::Sha256 => 64,
            HashAlg::Sha384 => 128,
        }
    }
}

/// Compute hash using selected algorithm
pub fn hash(alg: HashAlg, data: &[u8], out: &mut [u8]) {
    match alg {
        HashAlg::Sha256 => {
            let mut h = Sha256::new();
            h.update(data);
            let digest = h.finalize();
            let n = if out.len() < 32 { out.len() } else { 32 };
            // SAFETY: pointer arithmetic over fixed-size scalars and HMAC state;
            // bounded by loop invariant or the struct's own BLOCK_LEN.
            unsafe {
                core::ptr::copy_nonoverlapping(digest.as_ptr(), out.as_mut_ptr(), n);
            }
        }
        HashAlg::Sha384 => {
            let mut h = Sha384::new();
            h.update(data);
            let digest = h.finalize();
            let n = if out.len() < 48 { out.len() } else { 48 };
            // SAFETY: pointer arithmetic over fixed-size scalars and HMAC state;
            // bounded by loop invariant or the struct's own BLOCK_LEN.
            unsafe {
                core::ptr::copy_nonoverlapping(digest.as_ptr(), out.as_mut_ptr(), n);
            }
        }
    }
}

/// HMAC computation
pub fn hmac(alg: HashAlg, key: &[u8], message: &[u8], out: &mut [u8]) {
    hmac_parts(alg, key, &[message], out);
}

/// HMAC over the concatenation of `parts`, without copying them together.
pub fn hmac_parts(alg: HashAlg, key: &[u8], parts: &[&[u8]], out: &mut [u8]) {
    let block_len = alg.block_len();
    let hash_len = alg.digest_len();

    // Derive block-sized key
    let mut k_pad = [0u8; MAX_BLOCK_LEN];
    if key.len() > block_len {
        hash(alg, key, &mut k_pad[..hash_len]);
    } else {
        // SAFETY: pointer arithmetic over fixed-size scalars and HMAC state;
        // bounded by loop invariant or the struct's own BLOCK_LEN.
        unsafe {
            core::ptr::copy_nonoverlapping(key.as_ptr(), k_pad.as_mut_ptr(), key.len());
        }
    }

    // Inner: H((K ^ ipad) || message)
    let mut ipad = [0x36u8; MAX_BLOCK_LEN];
    let mut i = 0;
    while i < block_len {
        ipad[i] ^= k_pad[i];
        i += 1;
    }

    let mut inner_hash = [0u8; MAX_HASH_LEN];
    match alg {
        HashAlg::Sha256 => {
            let mut h = Sha256::new();
            h.update(&ipad[..block_len]);
            for part in parts {
                h.update(part);
            }
            let d = h.finalize();
            // SAFETY: pointer arithmetic over fixed-size scalars and HMAC state;
            // bounded by loop invariant or the struct's own BLOCK_LEN.
            unsafe {
                core::ptr::copy_nonoverlapping(d.as_ptr(), inner_hash.as_mut_ptr(), 32);
            }
        }
        HashAlg::Sha384 => {
            let mut h = Sha384::new();
            h.update(&ipad[..block_len]);
            for part in parts {
                h.update(part);
            }
            let d = h.finalize();
            // SAFETY: pointer arithmetic over fixed-size scalars and HMAC state;
            // bounded by loop invariant or the struct's own BLOCK_LEN.
            unsafe {
                core::ptr::copy_nonoverlapping(d.as_ptr(), inner_hash.as_mut_ptr(), 48);
            }
        }
    }

    // Outer: H((K ^ opad) || inner_hash)
    let mut opad = [0x5cu8; MAX_BLOCK_LEN];
    i = 0;
    while i < block_len {
        opad[i] ^= k_pad[i];
        i += 1;
    }

    match alg {
        HashAlg::Sha256 => {
            let mut h = Sha256::new();
            h.update(&opad[..block_len]);
            h.update(&inner_hash[..32]);
            let d = h.finalize();
            let n = if out.len() < 32 { out.len() } else { 32 };
            // SAFETY: pointer arithmetic over fixed-size scalars and HMAC state;
            // bounded by loop invariant or the struct's own BLOCK_LEN.
            unsafe {
                core::ptr::copy_nonoverlapping(d.as_ptr(), out.as_mut_ptr(), n);
            }
        }
        HashAlg::Sha384 => {
            let mut h = Sha384::new();
            h.update(&opad[..block_len]);
            h.update(&inner_hash[..48]);
            let d = h.finalize();
            let n = if out.len() < 48 { out.len() } else { 48 };
            // SAFETY: pointer arithmetic over fixed-size scalars and HMAC state;
            // bounded by loop invariant or the struct's own BLOCK_LEN.
            unsafe {
                core::ptr::copy_nonoverlapping(d.as_ptr(), out.as_mut_ptr(), n);
            }
        }
    }

    // Zeroise key material and intermediate state.
    zeroize(&mut k_pad);
    zeroize(&mut ipad[..block_len]);
    zeroize(&mut opad[..block_len]);
    zeroize(&mut inner_hash);
}

/// HKDF-Extract: PRK = HMAC-Hash(salt, IKM)
pub fn hkdf_extract(alg: HashAlg, salt: &[u8], ikm: &[u8], prk: &mut [u8]) {
    let hash_len = alg.digest_len();
    let effective_salt = if salt.is_empty() {
        // If no salt, use hash_len zero bytes
        &[0u8; MAX_HASH_LEN][..hash_len]
    } else {
        salt
    };
    hmac(alg, effective_salt, ikm, &mut prk[..hash_len]);
}

/// HKDF-Expand: OKM = T(1) || T(2) || ... (truncated to length)
pub fn hkdf_expand(alg: HashAlg, prk: &[u8], info: &[u8], okm: &mut [u8]) {
    let hash_len = alg.digest_len();
    let n = okm.len().div_ceil(hash_len);
    let mut t = [0u8; MAX_HASH_LEN];
    let mut t_len = 0usize;
    let mut offset = 0;

    // The counter octet runs 1..=255 (RFC 5869 §2.3); `n` is at most 255
    // for any output a caller of this module asks for.
    let mut i: usize = 1;
    while i <= n {
        // HMAC(PRK, T(i-1) || info || i)
        // Build message: previous T || info || counter byte
        let msg_len = t_len + info.len() + 1;
        // max: hash(48) + HkdfLabel(520) + counter(1) = 569
        let mut msg = [0u8; 576];
        if t_len > 0 {
            // SAFETY: pointer arithmetic over fixed-size scalars and HMAC state;
            // bounded by loop invariant or the struct's own BLOCK_LEN.
            unsafe {
                core::ptr::copy_nonoverlapping(t.as_ptr(), msg.as_mut_ptr(), t_len);
            }
        }
        // SAFETY: pointer arithmetic over fixed-size scalars and HMAC state;
        // bounded by loop invariant or the struct's own BLOCK_LEN.
        unsafe {
            core::ptr::copy_nonoverlapping(info.as_ptr(), msg.as_mut_ptr().add(t_len), info.len());
        }
        msg[t_len + info.len()] = i as u8;

        hmac(alg, prk, &msg[..msg_len], &mut t[..hash_len]);
        t_len = hash_len;

        let copy_len = if okm.len() - offset < hash_len {
            okm.len() - offset
        } else {
            hash_len
        };
        // SAFETY: pointer arithmetic over fixed-size scalars and HMAC state;
        // bounded by loop invariant or the struct's own BLOCK_LEN.
        unsafe {
            core::ptr::copy_nonoverlapping(t.as_ptr(), okm.as_mut_ptr().add(offset), copy_len);
        }
        offset += copy_len;

        i += 1;
    }
}

/// The label prefix TLS 1.3 derivations carry (RFC 8446 §7.1).
pub const LABEL_PREFIX_TLS13: &[u8] = b"tls13 ";
/// The label prefix DTLS 1.3 derivations carry (RFC 9147 §5.9): no
/// trailing space, so the label stays inside one hash block.
pub const LABEL_PREFIX_DTLS13: &[u8] = b"dtls13";

/// HKDF-Expand-Label (RFC 8446 Section 7.1) under the TLS 1.3 prefix.
/// HkdfLabel = uint16 length || opaque label<7..255> || opaque context<0..255>
pub fn hkdf_expand_label(
    alg: HashAlg,
    secret: &[u8],
    label: &[u8], // WITHOUT "tls13 " prefix
    context: &[u8],
    out: &mut [u8],
) {
    hkdf_expand_label_prefixed(alg, LABEL_PREFIX_TLS13, secret, label, context, out);
}

/// HKDF-Expand-Label with the protocol's label prefix given: `tls13 ` for
/// TLS 1.3, `dtls13` for DTLS 1.3. The two prefixes are what keeps the
/// two protocols' keys apart when they derive from one schedule shape.
pub fn hkdf_expand_label_prefixed(
    alg: HashAlg,
    prefix: &[u8],
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) {
    // Build HkdfLabel struct
    let label_with_prefix_len = prefix.len() + label.len();
    let mut info = [0u8; 520]; // max: 2 + 1 + (6+255) + 1 + 255 = 520
    if label_with_prefix_len > 255 || 4 + label_with_prefix_len + context.len() > info.len() {
        // A label this long is a caller error; nothing is derived.
        return;
    }
    let length = out.len() as u16;
    info[0] = (length >> 8) as u8;
    info[1] = length as u8;
    info[2] = label_with_prefix_len as u8;
    // SAFETY: `3 + prefix.len() + label.len() <= info.len()` by the check
    // above; both copies stay inside `info`.
    unsafe {
        core::ptr::copy_nonoverlapping(prefix.as_ptr(), info.as_mut_ptr().add(3), prefix.len());
        core::ptr::copy_nonoverlapping(
            label.as_ptr(),
            info.as_mut_ptr().add(3 + prefix.len()),
            label.len(),
        );
    }
    let ctx_off = 3 + label_with_prefix_len;
    info[ctx_off] = context.len() as u8;
    if !context.is_empty() {
        // SAFETY: `ctx_off + 1 + context.len() <= info.len()` by the check
        // above.
        unsafe {
            core::ptr::copy_nonoverlapping(
                context.as_ptr(),
                info.as_mut_ptr().add(ctx_off + 1),
                context.len(),
            );
        }
    }
    let info_len = ctx_off + 1 + context.len();

    hkdf_expand(alg, secret, &info[..info_len], out);
}

/// Derive-Secret(Secret, Label, Messages) = HKDF-Expand-Label(Secret, Label, Hash(Messages), Hash.length)
pub fn derive_secret(
    alg: HashAlg,
    secret: &[u8],
    label: &[u8],
    transcript_hash: &[u8],
    out: &mut [u8],
) {
    hkdf_expand_label(alg, secret, label, transcript_hash, out);
}

/// `derive_secret` under the protocol's label prefix (see
/// `hkdf_expand_label_prefixed`).
pub fn derive_secret_prefixed(
    alg: HashAlg,
    prefix: &[u8],
    secret: &[u8],
    label: &[u8],
    transcript_hash: &[u8],
    out: &mut [u8],
) {
    hkdf_expand_label_prefixed(alg, prefix, secret, label, transcript_hash, out);
}

/// What the steps of a TLS 1.3 key schedule cost, in instructions of the
/// module build (opt-level 2, one codegen unit, ROPI) on the RP2350's
/// Cortex-M33 or, on Armv6-M, the RP2040's Cortex-M0+: an upper bound on
/// what each executes as measured under QEMU `-icount`, within 10% of it.
/// A caller that paces its work (`crate::crypto::pace`) spends these.
pub mod hkdf_cost {
    #[cfg(not(all(target_arch = "arm", not(target_has_atomic = "ptr"))))]
    mod figures {
        /// One HKDF-Extract, or one HKDF-Expand-Label of one output block,
        /// under SHA-256 with a key of at most 32 bytes and an input of at
        /// most [`super::super::HKDF_OP_MAX_INPUT`] bytes.
        pub const HKDF_OP: u32 = 20_000;
        /// One 64-byte block of a SHA-256 `update`; a `finalize` runs
        /// within two.
        pub const SHA256_BLOCK: u32 = 3_200;
    }
    #[cfg(all(target_arch = "arm", not(target_has_atomic = "ptr")))]
    mod figures {
        pub const HKDF_OP: u32 = 38_500;
        pub const SHA256_BLOCK: u32 = 6_900;
    }
    pub use figures::*;
    /// One 128-byte block of a SHA-384 `update`: the SHA-512 compression,
    /// measured as the two units of an Ed25519 hash block
    /// ([`crate::crypto::ed25519::ed25519_cost::HASH_BLOCK`] and
    /// [`HASH_ROUNDS`](crate::crypto::ed25519::ed25519_cost::HASH_ROUNDS)).
    pub const SHA384_BLOCK: u32 = crate::crypto::ed25519::ed25519_cost::HASH_BLOCK
        + crate::crypto::ed25519::ed25519_cost::HASH_ROUNDS;
}

/// The bytes a [`DigestJob`] hashes a unit.
pub const DIGEST_CHUNK: usize = 256;

/// A digest of a message hashed [`DIGEST_CHUNK`] bytes a unit, each unit
/// spent through a meter at its blocks' figure (`hkdf_cost`), the last with
/// the `finalize`. Every call is given the same message.
pub enum DigestJob {
    Idle,
    Sha256(Sha256, u32),
    Sha384(Sha384, u32),
    /// The digest, its first `digest_len` bytes.
    Done([u8; MAX_HASH_LEN]),
}

impl DigestJob {
    /// Begin a digest under `alg`.
    pub fn begin(&mut self, alg: HashAlg) {
        *self = match alg {
            HashAlg::Sha256 => DigestJob::Sha256(Sha256::new(), 0),
            HashAlg::Sha384 => DigestJob::Sha384(Sha384::new(), 0),
        };
    }

    pub const fn is_idle(&self) -> bool {
        matches!(self, DigestJob::Idle)
    }

    /// Hash `message` while `meter` holds a unit; the digest once all of
    /// it is hashed, `None` while some remains.
    pub fn advance(
        &mut self,
        message: &[u8],
        meter: &mut crate::crypto::pace::Meter,
    ) -> Option<[u8; MAX_HASH_LEN]> {
        self.advance_by(message, meter, DIGEST_CHUNK)
    }

    /// [`advance`](Self::advance) hashing at most `chunk` bytes a unit
    /// (at least one), for a caller whose meter holds less than a
    /// [`DIGEST_CHUNK`] unit: a unit of `n` bytes is charged
    /// `n / block + 1` blocks, and the last `n / block + 2`.
    pub fn advance_by(
        &mut self,
        message: &[u8],
        meter: &mut crate::crypto::pace::Meter,
        chunk: usize,
    ) -> Option<[u8; MAX_HASH_LEN]> {
        let chunk = if chunk == 0 { 1 } else { chunk };
        loop {
            let (at, block, block_cost) = match self {
                DigestJob::Idle => return None,
                DigestJob::Done(d) => return Some(*d),
                DigestJob::Sha256(_, at) => (*at as usize, 64, hkdf_cost::SHA256_BLOCK),
                DigestJob::Sha384(_, at) => (*at as usize, 128, hkdf_cost::SHA384_BLOCK),
            };
            let n = message.len().saturating_sub(at).min(chunk);
            let last = at + n >= message.len();
            let blocks = (n / block) as u32 + if last { 2 } else { 1 };
            if !meter.take(blocks * block_cost) {
                return None;
            }
            let chunk = message.get(at..at + n).unwrap_or(&[]);
            let mut out = [0u8; MAX_HASH_LEN];
            match self {
                DigestJob::Sha256(h, done) => {
                    h.update(chunk);
                    *done = (at + n) as u32;
                    if last {
                        let mut d = [0u8; 32];
                        core::mem::take(h).finalize_into(&mut d);
                        out[..32].copy_from_slice(&d);
                    }
                }
                DigestJob::Sha384(h, done) => {
                    h.update(chunk);
                    *done = (at + n) as u32;
                    if last {
                        let mut d = [0u8; 48];
                        core::mem::take(h).finalize_into(&mut d);
                        out.copy_from_slice(&d);
                    }
                }
                _ => {}
            }
            if last {
                *self = DigestJob::Done(out);
            }
        }
    }
}

/// The longest input (HKDF-Extract's key material, or an HkdfLabel) an
/// operation priced at [`hkdf_cost::HKDF_OP`] takes: a TLS 1.3 label of 12
/// bytes under its 6-byte prefix and a 48-byte context.
pub const HKDF_OP_MAX_INPUT: usize = 2 + 1 + 6 + 12 + 1 + 48;
