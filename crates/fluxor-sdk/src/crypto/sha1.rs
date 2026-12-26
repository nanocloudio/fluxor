// SHA-1 (RFC 3174) — one-shot, portable, no_std, no heap, no unsafe.
//
// SHA-1 is broken for collision resistance and MUST NOT be used for new
// designs; it exists here only because deployed protocols still require it:
// MySQL `mysql_native_password` (SHA-1 challenge-response) and the WebSocket
// upgrade handshake's `Sec-WebSocket-Accept` (RFC 6455). Include!-able like the
// other `sdk/crypto` sources (no inner attributes, no test module).

/// One round, the five working variables in the places `at` names: naming
/// them in turn is what moves them on.
#[inline(always)]
fn round(v: &mut [u32; 5], at: [usize; 5], w: u32, k: u32, f: impl Fn(u32, u32, u32) -> u32) {
    let [a, b, c, d, e] = at;
    v[e] = v[a]
        .rotate_left(5)
        .wrapping_add(f(v[b], v[c], v[d]))
        .wrapping_add(v[e])
        .wrapping_add(k)
        .wrapping_add(w);
    v[b] = v[b].rotate_left(30);
}

/// The rounds of `w`'s words, five at a time, with one constant and one
/// function.
#[inline(always)]
fn rounds(v: &mut [u32; 5], w: &[u32], k: u32, f: impl Fn(u32, u32, u32) -> u32 + Copy) {
    for x in w.chunks_exact(5) {
        round(v, [0, 1, 2, 3, 4], x[0], k, f);
        round(v, [4, 0, 1, 2, 3], x[1], k, f);
        round(v, [3, 4, 0, 1, 2], x[2], k, f);
        round(v, [2, 3, 4, 0, 1], x[3], k, f);
        round(v, [1, 2, 3, 4, 0], x[4], k, f);
    }
}

/// Compress the 64-byte `block` into `h`.
pub fn sha1_block(h: &mut [u32; 5], block: &[u8]) {
    let mut w = [0u32; 80];
    for (word, b) in w.iter_mut().zip(block.chunks_exact(4)).take(16) {
        *word = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
    }
    let mut t = 16;
    while t < 80 {
        w[t] = (w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16]).rotate_left(1);
        t += 1;
    }
    let mut v = *h;
    let (first, last) = w.split_at(40);
    let (q0, q1) = first.split_at(20);
    let (q2, q3) = last.split_at(20);
    rounds(&mut v, q0, 0x5A82_7999, |x, y, z| z ^ (x & (y ^ z)));
    rounds(&mut v, q1, 0x6ED9_EBA1, |x, y, z| x ^ y ^ z);
    rounds(&mut v, q2, 0x8F1B_BCDC, |x, y, z| (x & y) | (z & (x | y)));
    rounds(&mut v, q3, 0xCA62_C1D6, |x, y, z| x ^ y ^ z);
    for (x, y) in h.iter_mut().zip(v) {
        *x = x.wrapping_add(y);
    }
}

/// One-shot SHA-1. Inputs here are small (≤40 bytes), so a two-block scratch
/// suffices for the padded final block.
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h = [
        0x67452301u32,
        0xEFCDAB89,
        0x98BADCFE,
        0x10325476,
        0xC3D2E1F0,
    ];
    let mut i = 0;
    while i + 64 <= data.len() {
        sha1_block(&mut h, &data[i..i + 64]);
        i += 64;
    }
    let rem = &data[i..];
    let bitlen = (data.len() as u64).wrapping_mul(8);
    let mut block = [0u8; 128];
    block[..rem.len()].copy_from_slice(rem);
    block[rem.len()] = 0x80;
    let total = if rem.len() + 1 + 8 <= 64 { 64 } else { 128 };
    block[total - 8..total].copy_from_slice(&bitlen.to_be_bytes());
    sha1_block(&mut h, &block[..64]);
    if total == 128 {
        sha1_block(&mut h, &block[64..128]);
    }
    let mut out = [0u8; 20];
    let mut j = 0;
    while j < 5 {
        out[j * 4..j * 4 + 4].copy_from_slice(&h[j].to_be_bytes());
        j += 1;
    }
    out
}
