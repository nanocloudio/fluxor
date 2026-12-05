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
