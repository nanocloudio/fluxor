//! DEFLATE (RFC 1951) and gzip (RFC 1952) compression, deterministic: the
//! same input gives the same bytes on every host (no timestamp, no name,
//! one strategy). A wasm bundle is written beside itself as `<bundle>.gz`
//! with it, which a page loads where its server compresses nothing.
//!
//! LZ77 over a 32 KiB window (hash chains, one step of lazy matching), each
//! block written as whichever of stored, fixed and dynamic Huffman codes is
//! shortest. Code lengths are limited to 15 bits (7 for the code-length
//! code) by halving the counts until the tree fits.

const WINDOW: usize = 32 * 1024;
const MIN_MATCH: usize = 3;
const MAX_MATCH: usize = 258;
const HASH_BITS: u32 = 15;
const MAX_CHAIN: usize = 128;
/// Symbols a block holds before it is written.
const BLOCK_SYMBOLS: usize = 1 << 16;
/// A stored block holds at most this many bytes.
const STORED_MAX: usize = 65_535;

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
/// The order code-length code lengths are written in.
const CL_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

/// One LZ77 symbol: a literal byte, or a match of `len` bytes `dist` back.
#[derive(Clone, Copy)]
enum Sym {
    Lit(u8),
    Match { len: u16, dist: u16 },
}

/// `data` as a gzip member: a 10-byte header (no time, no name, OS
/// unknown), the DEFLATE stream, then CRC-32 and the length mod 2^32.
pub fn gzip(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255];
    out.extend_from_slice(&deflate(data));
    out.extend_from_slice(&fluxor_contracts::checksum::crc32(data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

/// `data` as a raw DEFLATE stream.
pub fn deflate(data: &[u8]) -> Vec<u8> {
    let mut w = BitWriter::default();
    let mut block: Vec<Sym> = Vec::with_capacity(BLOCK_SYMBOLS);
    let mut block_start = 0usize;
    let mut head = vec![u32::MAX; 1 << HASH_BITS];
    let mut prev = vec![u32::MAX; WINDOW];
    let mut i = 0usize;
    let mut pending: Option<(usize, usize)> = None; // (len, dist) found at i - 1

    let insert = |head: &mut [u32], prev: &mut [u32], at: usize| {
        if at + MIN_MATCH <= data.len() {
            let h = hash(&data[at..at + MIN_MATCH]);
            prev[at % WINDOW] = head[h];
            head[h] = at as u32;
        }
    };

    while i < data.len() {
        let found = longest_match(data, i, &head, &prev);
        insert(&mut head, &mut prev, i);
        match pending.take() {
            // Lazy matching: a longer match at the next byte wins, and the
            // byte before it goes out as a literal.
            Some((plen, pdist)) if found.is_none_or(|(len, _)| len <= plen) => {
                block.push(Sym::Match {
                    len: plen as u16,
                    dist: pdist as u16,
                });
                // The match began at i - 1; i is inserted; the rest follow.
                let end = i - 1 + plen;
                for at in i + 1..end {
                    insert(&mut head, &mut prev, at);
                }
                i = end;
            }
            Some(_) => {
                block.push(Sym::Lit(data[i - 1]));
                pending = found;
                i += 1;
            }
            None => {
                if found.is_some() && i + 1 < data.len() {
                    pending = found;
                } else if let Some((len, dist)) = found {
                    block.push(Sym::Match {
                        len: len as u16,
                        dist: dist as u16,
                    });
                    for at in i + 1..i + len {
                        insert(&mut head, &mut prev, at);
                    }
                    i += len;
                    continue;
                } else {
                    block.push(Sym::Lit(data[i]));
                }
                i += 1;
            }
        }
        if block.len() >= BLOCK_SYMBOLS && pending.is_none() {
            write_block(&mut w, &block, &data[block_start..i], false);
            block.clear();
            block_start = i;
        }
    }
    if let Some((len, dist)) = pending {
        block.push(Sym::Match {
            len: len as u16,
            dist: dist as u16,
        });
    }
    write_block(&mut w, &block, &data[block_start..], true);
    w.finish()
}

fn hash(b: &[u8]) -> usize {
    let v = u32::from(b[0]) << 16 | u32::from(b[1]) << 8 | u32::from(b[2]);
    (v.wrapping_mul(0x9E37_79B1) >> (32 - HASH_BITS)) as usize
}

/// The longest match for `data[at..]` in the window, `(len, dist)`.
fn longest_match(data: &[u8], at: usize, head: &[u32], prev: &[u32]) -> Option<(usize, usize)> {
    if at + MIN_MATCH > data.len() {
        return None;
    }
    let max = (data.len() - at).min(MAX_MATCH);
    let mut cand = head[hash(&data[at..at + MIN_MATCH])];
    let mut best: Option<(usize, usize)> = None;
    for _ in 0..MAX_CHAIN {
        if cand == u32::MAX {
            break;
        }
        let c = cand as usize;
        if c >= at || at - c > WINDOW {
            break;
        }
        let best_len = best.map_or(MIN_MATCH - 1, |(l, _)| l);
        if data[c + best_len] == data[at + best_len] {
            let len = data[c..c + max]
                .iter()
                .zip(&data[at..at + max])
                .take_while(|(a, b)| a == b)
                .count();
            if len > best_len {
                best = Some((len, at - c));
                if len == max {
                    break;
                }
            }
        }
        let next = prev[c % WINDOW];
        if next == u32::MAX || next as usize >= c {
            break;
        }
        cand = next;
    }
    best
}

fn len_code(len: u16) -> usize {
    LEN_BASE.iter().rposition(|&b| b <= len).unwrap_or(0)
}

fn dist_code(dist: u16) -> usize {
    DIST_BASE.iter().rposition(|&b| b <= dist).unwrap_or(0)
}

/// Write one block of `syms` (which encode `raw`) as the shortest of its
/// three forms.
fn write_block(w: &mut BitWriter, syms: &[Sym], raw: &[u8], last: bool) {
    let mut lit_freq = [0u32; 286];
    let mut dist_freq = [0u32; 30];
    for s in syms {
        match *s {
            Sym::Lit(b) => lit_freq[usize::from(b)] += 1,
            Sym::Match { len, dist } => {
                lit_freq[257 + len_code(len)] += 1;
                dist_freq[dist_code(dist)] += 1;
            }
        }
    }
    lit_freq[256] = 1;

    let fixed_lit = fixed_lit_lengths();
    let fixed_dist = [5u8; 30];
    let dyn_lit = code_lengths(&lit_freq, 15, 2);
    let dyn_dist = code_lengths(&dist_freq, 15, 2);
    let header = DynamicHeader::new(&dyn_lit, &dyn_dist);

    let body = |lit: &[u8], dist: &[u8]| -> u64 {
        let mut bits = u64::from(lit[256]);
        for s in syms {
            bits += match *s {
                Sym::Lit(b) => u64::from(lit[usize::from(b)]),
                Sym::Match { len, dist: d } => {
                    let lc = len_code(len);
                    let dc = dist_code(d);
                    u64::from(lit[257 + lc])
                        + u64::from(LEN_EXTRA[lc])
                        + u64::from(dist[dc])
                        + u64::from(DIST_EXTRA[dc])
                }
            };
        }
        bits
    };
    let fixed_bits = 3 + body(&fixed_lit, &fixed_dist);
    let dynamic_bits = 3 + header.bits() + body(&dyn_lit, &dyn_dist);
    let stored_bits = {
        let blocks = raw.len().div_ceil(STORED_MAX).max(1) as u64;
        // Worst case pad to a byte, then LEN/NLEN and the bytes.
        blocks * (3 + 7 + 32) + 8 * raw.len() as u64
    };

    if stored_bits <= fixed_bits.min(dynamic_bits) {
        let mut chunks = raw.chunks(STORED_MAX).peekable();
        if raw.is_empty() {
            w.bits(u32::from(last), 1);
            w.bits(0, 2);
            w.align();
            w.bytes(&[0, 0, 0xff, 0xff]);
            return;
        }
        while let Some(chunk) = chunks.next() {
            let final_chunk = last && chunks.peek().is_none();
            w.bits(u32::from(final_chunk), 1);
            w.bits(0, 2);
            w.align();
            let n = chunk.len() as u16;
            w.bytes(&n.to_le_bytes());
            w.bytes(&(!n).to_le_bytes());
            w.bytes(chunk);
        }
        return;
    }
    w.bits(u32::from(last), 1);
    let (lit, dist) = if fixed_bits <= dynamic_bits {
        w.bits(1, 2);
        (fixed_lit.to_vec(), fixed_dist.to_vec())
    } else {
        w.bits(2, 2);
        header.write(w);
        (dyn_lit, dyn_dist)
    };
    let lit_codes = canonical_codes(&lit);
    let dist_codes = canonical_codes(&dist);
    for s in syms {
        match *s {
            Sym::Lit(b) => w.code(lit_codes[usize::from(b)], lit[usize::from(b)]),
            Sym::Match { len, dist: d } => {
                let lc = len_code(len);
                w.code(lit_codes[257 + lc], lit[257 + lc]);
                w.bits(u32::from(len - LEN_BASE[lc]), LEN_EXTRA[lc]);
                let dc = dist_code(d);
                w.code(dist_codes[dc], dist[dc]);
                w.bits(u32::from(d - DIST_BASE[dc]), DIST_EXTRA[dc]);
            }
        }
    }
    w.code(lit_codes[256], lit[256]);
}

fn fixed_lit_lengths() -> [u8; 288] {
    let mut l = [0u8; 288];
    l[..144].fill(8);
    l[144..256].fill(9);
    l[256..280].fill(7);
    l[280..].fill(8);
    l
}

/// Huffman code lengths for `freq`, none past `limit` bits. At least
/// `min_used` symbols get a code (a decoder needs a complete tree), the
/// first ones taking a count of 1 when fewer are used.
fn code_lengths(freq: &[u32], limit: u8, min_used: usize) -> Vec<u8> {
    let mut f: Vec<u64> = freq.iter().map(|&x| u64::from(x)).collect();
    let mut used = f.iter().filter(|&&x| x > 0).count();
    for x in f.iter_mut() {
        if used >= min_used {
            break;
        }
        if *x == 0 {
            *x = 1;
            used += 1;
        }
    }
    loop {
        let lengths = huffman_lengths(&f);
        if lengths.iter().all(|&l| l <= limit) {
            return lengths;
        }
        for x in f.iter_mut().filter(|x| **x > 0) {
            *x = (*x).div_ceil(2);
        }
    }
}

/// Unlimited Huffman code lengths: ties broken by symbol, so the result is
/// the same on every host.
fn huffman_lengths(f: &[u64]) -> Vec<u8> {
    use std::cmp::Reverse;
    use std::collections::BinaryHeap;
    // Nodes: leaves first, then internal; parent links give depth.
    let mut parent: Vec<usize> = Vec::new();
    let mut heap = BinaryHeap::new();
    let mut leaf_of = vec![usize::MAX; f.len()];
    for (sym, &w) in f.iter().enumerate() {
        if w > 0 {
            leaf_of[sym] = parent.len();
            heap.push(Reverse((w, parent.len())));
            parent.push(usize::MAX);
        }
    }
    while heap.len() > 1 {
        let Reverse((wa, a)) = heap.pop().unwrap_or(Reverse((0, 0)));
        let Reverse((wb, b)) = heap.pop().unwrap_or(Reverse((0, 0)));
        let n = parent.len();
        parent.push(usize::MAX);
        parent[a] = n;
        parent[b] = n;
        heap.push(Reverse((wa + wb, n)));
    }
    leaf_of
        .iter()
        .map(|&node| {
            if node == usize::MAX {
                return 0;
            }
            let mut depth = 0u8;
            let mut at = node;
            while parent[at] != usize::MAX {
                at = parent[at];
                depth = depth.saturating_add(1);
            }
            depth
        })
        .collect()
}

/// Canonical codes (RFC 1951 §3.2.2) for `lengths`, MSB-first.
fn canonical_codes(lengths: &[u8]) -> Vec<u16> {
    let mut count = [0u16; 16];
    for &l in lengths {
        if l > 0 {
            count[usize::from(l)] += 1;
        }
    }
    let mut next = [0u16; 16];
    let mut code = 0u16;
    for bits in 1..16 {
        code = (code + count[bits - 1]) << 1;
        next[bits] = code;
    }
    lengths
        .iter()
        .map(|&l| {
            if l == 0 {
                return 0;
            }
            let c = next[usize::from(l)];
            next[usize::from(l)] += 1;
            c
        })
        .collect()
}

/// A dynamic block's header: the trimmed code lengths, run-length coded
/// with the code-length code.
struct DynamicHeader {
    hlit: usize,
    hdist: usize,
    hclen: usize,
    /// `(symbol, extra value)` of the run-length coded lengths.
    runs: Vec<(u8, u8)>,
    cl_lengths: Vec<u8>,
}

impl DynamicHeader {
    fn new(lit: &[u8], dist: &[u8]) -> Self {
        let hlit = (257..=286).rev().find(|&n| lit[n - 1] != 0).unwrap_or(257);
        let hdist = (1..=30).rev().find(|&n| dist[n - 1] != 0).unwrap_or(1);
        let mut all: Vec<u8> = lit[..hlit].to_vec();
        all.extend_from_slice(&dist[..hdist]);
        let runs = rle(&all);
        let mut cl_freq = [0u32; 19];
        for &(s, _) in &runs {
            cl_freq[usize::from(s)] += 1;
        }
        let cl_lengths = code_lengths(&cl_freq, 7, 2);
        let hclen = (4..=19)
            .rev()
            .find(|&n| cl_lengths[CL_ORDER[n - 1]] != 0)
            .unwrap_or(4);
        DynamicHeader {
            hlit,
            hdist,
            hclen,
            runs,
            cl_lengths,
        }
    }

    fn bits(&self) -> u64 {
        let mut bits = 5 + 5 + 4 + 3 * self.hclen as u64;
        for &(s, _) in &self.runs {
            bits += u64::from(self.cl_lengths[usize::from(s)]) + u64::from(rle_extra(s));
        }
        bits
    }

    fn write(&self, w: &mut BitWriter) {
        w.bits((self.hlit - 257) as u32, 5);
        w.bits((self.hdist - 1) as u32, 5);
        w.bits((self.hclen - 4) as u32, 4);
        for &sym in &CL_ORDER[..self.hclen] {
            w.bits(u32::from(self.cl_lengths[sym]), 3);
        }
        let codes = canonical_codes(&self.cl_lengths);
        for &(s, extra) in &self.runs {
            w.code(codes[usize::from(s)], self.cl_lengths[usize::from(s)]);
            w.bits(u32::from(extra), rle_extra(s));
        }
    }
}

fn rle_extra(sym: u8) -> u8 {
    match sym {
        16 => 2,
        17 => 3,
        18 => 7,
        _ => 0,
    }
}

/// Code lengths as code-length symbols: 16 repeats the previous length
/// 3–6 times, 17 and 18 run zeros of 3–10 and 11–138.
fn rle(lengths: &[u8]) -> Vec<(u8, u8)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < lengths.len() {
        let l = lengths[i];
        let run = lengths[i..].iter().take_while(|&&x| x == l).count();
        if l == 0 && run >= 3 {
            let n = run.min(138);
            if n >= 11 {
                out.push((18, (n - 11) as u8));
            } else {
                out.push((17, (n - 3) as u8));
            }
            i += n;
        } else if l != 0 && run >= 4 {
            out.push((l, 0));
            let n = (run - 1).min(6);
            out.push((16, (n - 3) as u8));
            i += 1 + n;
        } else {
            out.push((l, 0));
            i += 1;
        }
    }
    out
}

/// Bits LSB-first into bytes, as DEFLATE packs them.
#[derive(Default)]
struct BitWriter {
    out: Vec<u8>,
    acc: u64,
    n: u8,
}

impl BitWriter {
    fn bits(&mut self, v: u32, count: u8) {
        if count == 0 {
            return;
        }
        self.acc |= u64::from(v & ((1u32 << count) - 1)) << self.n;
        self.n += count;
        while self.n >= 8 {
            self.out.push(self.acc as u8);
            self.acc >>= 8;
            self.n -= 8;
        }
    }

    /// A Huffman code, which DEFLATE writes from its most significant bit.
    fn code(&mut self, code: u16, len: u8) {
        let rev = code.reverse_bits() >> (16 - u32::from(len.max(1)));
        self.bits(u32::from(rev), len);
    }

    fn align(&mut self) {
        if self.n > 0 {
            self.out.push(self.acc as u8);
            self.acc = 0;
            self.n = 0;
        }
    }

    fn bytes(&mut self, b: &[u8]) {
        self.out.extend_from_slice(b);
    }

    fn finish(mut self) -> Vec<u8> {
        self.align();
        self.out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fluxor_sdk::archive::gzip::Gzip;

    fn gunzip(z: &[u8]) -> Vec<u8> {
        let mut g = Gzip::new();
        let mut out = Vec::new();
        let mut buf = vec![0u8; 1 << 16];
        let mut input = z;
        loop {
            let p = g.decode(input, &mut buf).expect("a gzip stream");
            out.extend_from_slice(&buf[..p.produced]);
            input = &input[p.consumed..];
            if p.consumed == 0 && p.produced == 0 {
                break;
            }
        }
        g.finish().expect("a whole stream");
        out
    }

    /// A pseudo-random byte stream (xorshift), with a seed.
    fn noise(n: usize, mut x: u32) -> Vec<u8> {
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x as u8
            })
            .collect()
    }

    #[test]
    fn every_kind_of_input_round_trips_through_gzip() {
        let text: Vec<u8> = b"the quick brown fox jumps over the lazy dog; "
            .iter()
            .copied()
            .cycle()
            .take(300_000)
            .collect();
        let mut mixed = noise(70_000, 7);
        mixed.extend_from_slice(&text[..90_000]);
        mixed.extend(std::iter::repeat_n(0u8, 100_000));
        mixed.extend_from_slice(&noise(5, 9));
        let cases: Vec<Vec<u8>> = vec![
            Vec::new(),
            vec![42],
            b"ab".to_vec(),
            b"aaaa".to_vec(),
            vec![0; 1_000_000],
            noise(200_000, 1),
            text.clone(),
            mixed,
            (0..=255u8).cycle().take(70_000).collect(),
        ];
        for (i, data) in cases.iter().enumerate() {
            let z = gzip(data);
            assert_eq!(gunzip(&z), *data, "case {i} ({} bytes)", data.len());
        }
        // Compressible input shrinks; noise costs no more than stored blocks.
        assert!(gzip(&text).len() < text.len() / 50);
        let n = noise(200_000, 3);
        assert!(gzip(&n).len() <= n.len() + n.len() / 65_535 * 5 + 64);
    }

    #[test]
    fn the_same_input_gives_the_same_bytes() {
        let data = noise(50_000, 5);
        assert_eq!(gzip(&data), gzip(&data));
        // No time, no name, OS unknown.
        assert_eq!(&gzip(b"x")[..10], &[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255]);
    }

    #[test]
    fn code_lengths_fit_their_limit_and_make_a_complete_code() {
        // Fibonacci counts make the deepest unlimited tree.
        let mut f = vec![0u32; 286];
        let (mut a, mut b) = (1u32, 1u32);
        for x in f.iter_mut().take(30) {
            *x = a;
            (a, b) = (b, a.saturating_add(b));
        }
        let l = code_lengths(&f, 15, 2);
        assert!(l.iter().all(|&x| x <= 15));
        let kraft: f64 = l
            .iter()
            .filter(|&&x| x > 0)
            .map(|&x| 0.5f64.powi(i32::from(x)))
            .sum();
        assert!((kraft - 1.0).abs() < 1e-12, "complete code: {kraft}");
        // One symbol used still gets a two-code tree.
        let mut one = vec![0u32; 30];
        one[4] = 9;
        assert_eq!(
            code_lengths(&one, 15, 2).iter().filter(|&&x| x > 0).count(),
            2
        );
    }
}
