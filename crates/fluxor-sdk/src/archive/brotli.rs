//! Brotli (RFC 7932), decoded in one call: a whole stream in, its bytes out
//! into the caller's buffer, which is also the window back references read.
//!
//! The decoder allocates nothing. Its state, the prefix codes of one
//! meta-block and its context maps, is about 780 KiB: the caller holds it,
//! built in place with [`Brotli::init`]. The static dictionary (RFC 7932
//! Appendix A, 122,784 bytes) is linked only into the modules that call
//! [`Brotli::decompress`].
//!
//! Every malformed stream is an error, never a guess: a reserved window
//! size (the large-window escape included), a reserved or padding bit that
//! is set, a length written in more nibbles or bytes than it needs, a prefix
//! code that is incomplete or over-subscribed, a context map run past the
//! map, an insert or copy past its meta-block, a distance from the ring
//! buffer that is not positive, a dictionary reference to no word or
//! transform, the stream ending early, or bytes after its end. Output past
//! `out` is never written: a stream longer than `out` is refused before a
//! byte of its meta-block is.

/// Why a stream is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The input ends inside the stream.
    Truncated,
    /// A window size that is reserved (the large-window escape among them).
    Window,
    /// A reserved bit is set.
    Reserved,
    /// Padding to a byte boundary is not zero.
    Padding,
    /// A length in more nibbles or bytes than it needs, or an insert, copy
    /// or dictionary word past the end of its meta-block.
    Length,
    /// A prefix code that is incomplete, over-subscribed or names a symbol
    /// twice or past its alphabet.
    Code,
    /// A context map run past the map.
    ContextMap,
    /// A distance from the ring buffer that is not positive.
    Distance,
    /// A dictionary reference with no word or transform.
    Dictionary,
    /// The output does not fit `out`.
    Room,
    /// Bytes follow the stream's end.
    Trailing,
}

const DICTIONARY_LEN: usize = 122_784;
static DICTIONARY: [u8; DICTIONARY_LEN] = *include_bytes!("brotli_dictionary.bin");

/// Bits of a dictionary word index, by word length (RFC 7932 §8).
static SIZE_BITS: [u8; 25] = [
    0, 0, 0, 0, 10, 10, 11, 11, 10, 10, 10, 10, 10, 9, 9, 8, 7, 7, 8, 7, 7, 6, 6, 5, 5,
];

/// The block length codes (RFC 7932 §6): base, then extra bits.
static BLOCK_BASE: [u16; 26] = [
    1, 5, 9, 13, 17, 25, 33, 41, 49, 65, 81, 97, 113, 145, 177, 209, 241, 305, 369, 497, 753, 1265,
    2289, 4337, 8433, 16625,
];
static BLOCK_EXTRA: [u8; 26] = [
    2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 7, 8, 9, 10, 11, 12, 13, 24,
];

/// The insert length codes (RFC 7932 §5).
static INSERT_BASE: [u16; 24] = [
    0, 1, 2, 3, 4, 5, 6, 8, 10, 14, 18, 26, 34, 50, 66, 98, 130, 194, 322, 578, 1090, 2114, 6210,
    22594,
];
static INSERT_EXTRA: [u8; 24] = [
    0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 12, 14, 24,
];

/// The copy length codes (RFC 7932 §5).
static COPY_BASE: [u16; 24] = [
    2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 14, 18, 22, 30, 38, 54, 70, 102, 134, 198, 326, 582, 1094, 2118,
];
static COPY_EXTRA: [u8; 24] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 24,
];

/// Each 64-symbol cell of the insert-and-copy alphabet: the first insert
/// and copy length codes it covers.
static CELL_INSERT: [u8; 11] = [0, 0, 0, 0, 8, 8, 0, 16, 8, 16, 16];
static CELL_COPY: [u8; 11] = [0, 8, 0, 8, 0, 8, 16, 0, 16, 8, 16];

/// The order code length code lengths are written in (RFC 7932 §3.5).
static CODE_LENGTH_ORDER: [u8; 18] = [1, 2, 3, 4, 0, 5, 17, 6, 16, 7, 8, 9, 10, 11, 12, 13, 14, 15];
/// The fixed code a code length code length is written in, by the next
/// four bits: its length, then its value.
static CODE_LENGTH_BITS: [u8; 16] = [2, 2, 2, 3, 2, 2, 2, 4, 2, 2, 2, 3, 2, 2, 2, 4];
static CODE_LENGTH_VALUE: [u8; 16] = [0, 4, 3, 2, 0, 4, 3, 1, 0, 4, 3, 2, 0, 4, 3, 5];

/// Literal context lookup (RFC 7932 §7.1): the UTF8 mode's tables for p1
/// and p2, then the Signed mode's.
static CONTEXT: [u8; 1024] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 4, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    8, 12, 16, 12, 12, 20, 12, 16, 24, 28, 12, 12, 32, 12, 36, 12, 44, 44, 44, 44, 44, 44, 44, 44,
    44, 44, 32, 32, 24, 40, 28, 12, 12, 48, 52, 52, 52, 48, 52, 52, 52, 48, 52, 52, 52, 52, 52, 48,
    52, 52, 52, 52, 52, 48, 52, 52, 52, 52, 52, 24, 12, 28, 12, 12, 12, 56, 60, 60, 60, 56, 60, 60,
    60, 56, 60, 60, 60, 60, 60, 56, 60, 60, 60, 60, 60, 56, 60, 60, 60, 60, 60, 24, 12, 28, 12, 0,
    0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1,
    0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1,
    2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3,
    2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1,
    1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1,
    1, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 1, 1, 1, 1, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    0, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
    16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
    16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24,
    24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24,
    24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24,
    24, 24, 24, 24, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32,
    32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32,
    32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 40, 40, 40, 40,
    40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40,
    40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 48, 48, 48, 48,
    48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 56, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
    4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
    4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5,
    5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5,
    6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 7,
];

/// The transforms' prefixes and suffixes (RFC 7932 Appendix B), each a
/// length byte and its bytes.
static AFFIXES: [u8; 217] = [
    1, 32, 2, 44, 32, 8, 32, 111, 102, 32, 116, 104, 101, 32, 4, 32, 111, 102, 32, 2, 115, 32, 1,
    46, 5, 32, 97, 110, 100, 32, 4, 32, 105, 110, 32, 1, 34, 4, 32, 116, 111, 32, 2, 34, 62, 1, 10,
    2, 46, 32, 1, 93, 5, 32, 102, 111, 114, 32, 3, 32, 97, 32, 6, 32, 116, 104, 97, 116, 32, 1, 39,
    6, 32, 119, 105, 116, 104, 32, 6, 32, 102, 114, 111, 109, 32, 4, 32, 98, 121, 32, 1, 40, 6, 46,
    32, 84, 104, 101, 32, 4, 32, 111, 110, 32, 4, 32, 97, 115, 32, 4, 32, 105, 115, 32, 4, 105,
    110, 103, 32, 2, 10, 9, 1, 58, 3, 101, 100, 32, 2, 61, 34, 4, 32, 97, 116, 32, 3, 108, 121, 32,
    1, 44, 2, 61, 39, 5, 46, 99, 111, 109, 47, 7, 46, 32, 84, 104, 105, 115, 32, 5, 32, 110, 111,
    116, 32, 3, 101, 114, 32, 3, 97, 108, 32, 4, 102, 117, 108, 32, 4, 105, 118, 101, 32, 5, 108,
    101, 115, 115, 32, 4, 101, 115, 116, 32, 4, 105, 122, 101, 32, 2, 194, 160, 4, 111, 117, 115,
    32, 5, 32, 116, 104, 101, 32, 2, 101, 32, 0,
];

/// Where each affix starts in `AFFIXES`.
static AFFIX_AT: [u8; 50] = [
    0, 2, 5, 14, 19, 22, 24, 30, 35, 37, 42, 45, 47, 50, 52, 58, 62, 69, 71, 78, 85, 90, 92, 99,
    104, 109, 114, 119, 122, 124, 128, 131, 136, 140, 142, 145, 151, 159, 165, 169, 173, 178, 183,
    189, 194, 199, 202, 207, 213, 216,
];

/// The 121 transforms: prefix, type, suffix.
static TRANSFORMS: [u8; 363] = [
    49, 0, 49, 49, 0, 0, 0, 0, 0, 49, 12, 49, 49, 10, 0, 49, 0, 47, 0, 0, 49, 4, 0, 0, 49, 0, 3,
    49, 10, 49, 49, 0, 6, 49, 13, 49, 49, 1, 49, 1, 0, 0, 49, 0, 1, 0, 10, 0, 49, 0, 7, 49, 0, 9,
    48, 0, 0, 49, 0, 8, 49, 0, 5, 49, 0, 10, 49, 0, 11, 49, 3, 49, 49, 0, 13, 49, 0, 14, 49, 14,
    49, 49, 2, 49, 49, 0, 15, 49, 0, 16, 0, 10, 49, 49, 0, 12, 5, 0, 49, 0, 0, 1, 49, 15, 49, 49,
    0, 18, 49, 0, 17, 49, 0, 19, 49, 0, 20, 49, 16, 49, 49, 17, 49, 47, 0, 49, 49, 4, 49, 49, 0,
    22, 49, 11, 49, 49, 0, 23, 49, 0, 24, 49, 0, 25, 49, 7, 49, 49, 1, 26, 49, 0, 27, 49, 0, 28, 0,
    0, 12, 49, 0, 29, 49, 20, 49, 49, 18, 49, 49, 6, 49, 49, 0, 21, 49, 10, 1, 49, 8, 49, 49, 0,
    31, 49, 0, 32, 47, 0, 3, 49, 5, 49, 49, 9, 49, 0, 10, 1, 49, 10, 8, 5, 0, 21, 49, 11, 0, 49,
    10, 10, 49, 0, 30, 0, 0, 5, 35, 0, 49, 47, 0, 2, 49, 10, 17, 49, 0, 36, 49, 0, 33, 5, 0, 0, 49,
    10, 21, 49, 10, 5, 49, 0, 37, 0, 0, 30, 49, 0, 38, 0, 11, 0, 49, 0, 39, 0, 11, 49, 49, 0, 34,
    49, 11, 8, 49, 10, 12, 0, 0, 21, 49, 0, 40, 0, 10, 12, 49, 0, 41, 49, 0, 42, 49, 11, 17, 49, 0,
    43, 0, 10, 5, 49, 11, 10, 0, 0, 34, 49, 10, 33, 49, 0, 44, 49, 11, 5, 45, 0, 49, 0, 0, 33, 49,
    10, 30, 49, 11, 30, 49, 0, 46, 49, 11, 1, 49, 10, 34, 0, 10, 33, 0, 11, 30, 0, 11, 1, 49, 11,
    33, 49, 11, 21, 49, 11, 12, 0, 11, 5, 49, 11, 34, 0, 11, 12, 0, 10, 30, 0, 11, 34, 0, 10, 34,
];

const LITERALS: usize = 256;
const COMMANDS: usize = 704;
/// The largest distance alphabet: 16 + NDIRECT (120) + 48 << NPOSTFIX (3).
const DISTANCES: usize = 520;
const MAX_TREES: usize = 256;
/// Block type codes: NBLTYPES + 2 symbols.
const BLOCK_TYPES: usize = 258;
const BLOCK_COUNTS: usize = 26;
/// Context map codes: NTREES + RLEMAX symbols.
const MAP_SYMBOLS: usize = 272;

/// One canonical prefix code's codes of each length, 1 to 15. `count[0]`
/// is 1 for a code of one symbol, which takes no bits.
type Counts = [u16; 16];

/// The input, read a bit at a time from the least significant end.
struct Bits<'a> {
    data: &'a [u8],
    /// The next bit.
    at: usize,
}

impl Bits<'_> {
    fn bits(&mut self, n: u32) -> Result<u32, Error> {
        if self.at + n as usize > self.data.len() * 8 {
            return Err(Error::Truncated);
        }
        let mut v = 0u32;
        let mut got = 0;
        while got < n {
            let byte = u32::from(self.data[self.at >> 3]);
            let off = (self.at & 7) as u32;
            let take = (8 - off).min(n - got);
            v |= ((byte >> off) & ((1 << take) - 1)) << got;
            got += take;
            self.at += take as usize;
        }
        Ok(v)
    }

    /// The next four bits without taking them, zero past the end.
    fn peek4(&self) -> usize {
        let mut v = 0;
        for i in 0..4 {
            let at = self.at + i;
            if let Some(&b) = self.data.get(at >> 3) {
                v |= usize::from((b >> (at & 7)) & 1) << i;
            }
        }
        v
    }

    /// Skip to a byte boundary over padding that must be zero.
    fn align(&mut self) -> Result<(), Error> {
        let rest = (8 - (self.at & 7)) & 7;
        if self.bits(rest as u32)? != 0 {
            return Err(Error::Padding);
        }
        Ok(())
    }

    /// The variable-length count of RFC 7932 §9.2, 0 to 255.
    fn var_u8(&mut self) -> Result<u32, Error> {
        if self.bits(1)? == 0 {
            return Ok(0);
        }
        let n = self.bits(3)?;
        if n == 0 {
            return Ok(1);
        }
        Ok((1 << n) + self.bits(n)?)
    }

    /// A symbol of the prefix code `count`, `syms`.
    fn symbol(&mut self, count: &Counts, syms: &[u16]) -> Result<usize, Error> {
        if count[0] == 1 {
            return syms.first().map(|&s| usize::from(s)).ok_or(Error::Code);
        }
        let (mut code, mut first, mut index) = (0usize, 0usize, 0usize);
        for &c in &count[1..] {
            code |= self.bits(1)? as usize;
            let c = usize::from(c);
            if code - first < c {
                return syms
                    .get(index + code - first)
                    .map(|&s| usize::from(s))
                    .ok_or(Error::Code);
            }
            index += c;
            first = (first + c) << 1;
            code <<= 1;
        }
        Err(Error::Code)
    }
}

/// Build a canonical code from its lengths (0 for an unused symbol): the
/// codes of each length, and the symbols in code order.
fn build(lengths: &[u8], count: &mut Counts, syms: &mut [u16]) {
    *count = [0; 16];
    for &l in lengths {
        count[usize::from(l)] += 1;
    }
    count[0] = 0;
    let mut next = [0u16; 16];
    for len in 1..15 {
        next[len + 1] = next[len] + count[len];
    }
    for (s, &l) in lengths.iter().enumerate() {
        if l != 0 {
            let slot = &mut next[usize::from(l)];
            syms[usize::from(*slot)] = s as u16;
            *slot += 1;
        }
    }
}

/// Read a prefix code over `alphabet` symbols (RFC 7932 §3.4, §3.5) into
/// `count`, `syms`; `lengths` is scratch of at least `alphabet` bytes.
fn read_code(
    b: &mut Bits<'_>,
    alphabet: usize,
    lengths: &mut [u8],
    count: &mut Counts,
    syms: &mut [u16],
) -> Result<(), Error> {
    let hskip = b.bits(2)?;
    if hskip == 1 {
        return read_simple(b, alphabet, count, syms);
    }
    // The code length code: lengths in a fixed order, ending once the code
    // is full; one length alone is a code of one symbol.
    let mut cl = [0u8; 18];
    let mut space = 32i32;
    let mut used = 0;
    let mut only = 0;
    for &idx in &CODE_LENGTH_ORDER[hskip as usize..] {
        let p = b.peek4();
        b.bits(u32::from(CODE_LENGTH_BITS[p]))?;
        let v = CODE_LENGTH_VALUE[p];
        cl[usize::from(idx)] = v;
        if v != 0 {
            space -= 32 >> v;
            used += 1;
            only = idx;
            if space <= 0 {
                break;
            }
        }
    }
    if !(used == 1 || space == 0) {
        return Err(Error::Code);
    }
    let mut cl_count = [0u16; 16];
    let mut cl_syms = [0u16; 18];
    if used == 1 {
        cl_count[0] = 1;
        cl_syms[0] = u16::from(only);
    } else {
        build(&cl, &mut cl_count, &mut cl_syms);
    }

    let lengths = lengths.get_mut(..alphabet).ok_or(Error::Code)?;
    lengths.fill(0);
    let mut space = 32768i32;
    let mut symbol = 0;
    let mut prev = 8u8;
    let mut repeat = 0usize;
    let mut repeat_len = 0u8;
    while symbol < alphabet && space > 0 {
        let code = b.symbol(&cl_count, &cl_syms)? as u8;
        if code < 16 {
            repeat = 0;
            lengths[symbol] = code;
            if code != 0 {
                prev = code;
                space -= 32768 >> code;
            }
            symbol += 1;
            continue;
        }
        let (extra, len) = if code == 16 { (2, prev) } else { (3, 0) };
        if repeat_len != len {
            repeat = 0;
            repeat_len = len;
        }
        let old = repeat;
        if repeat > 0 {
            repeat = (repeat - 2) << extra;
        }
        repeat += b.bits(extra)? as usize + 3;
        let delta = repeat - old;
        if symbol + delta > alphabet {
            return Err(Error::Code);
        }
        lengths[symbol..symbol + delta].fill(len);
        symbol += delta;
        if len != 0 {
            space -= delta as i32 * (32768 >> len);
        }
    }
    if space != 0 {
        return Err(Error::Code);
    }
    build(lengths, count, syms);
    Ok(())
}

/// A simple prefix code: one to four symbols with fixed lengths.
fn read_simple(
    b: &mut Bits<'_>,
    alphabet: usize,
    count: &mut Counts,
    syms: &mut [u16],
) -> Result<(), Error> {
    let n = b.bits(2)? as usize + 1;
    let width = 32 - (alphabet as u32 - 1).leading_zeros();
    let mut s = [0u16; 4];
    for i in 0..n {
        let v = b.bits(width)? as usize;
        if v >= alphabet || s[..i].iter().any(|&x| usize::from(x) == v) {
            return Err(Error::Code);
        }
        s[i] = v as u16;
    }
    *count = [0; 16];
    if n == 1 {
        count[0] = 1;
        syms[0] = s[0];
        return Ok(());
    }
    let mut lens: [u8; 4] = match n {
        2 => [1, 1, 0, 0],
        3 => [1, 2, 2, 0],
        _ if b.bits(1)? == 1 => [1, 2, 3, 3],
        _ => [2, 2, 2, 2],
    };
    // Code order: by length, then by symbol.
    for i in 1..n {
        let mut j = i;
        while j > 0 && (lens[j - 1], s[j - 1]) > (lens[j], s[j]) {
            lens.swap(j - 1, j);
            s.swap(j - 1, j);
            j -= 1;
        }
    }
    for &l in &lens[..n] {
        count[usize::from(l)] += 1;
    }
    syms[..n].copy_from_slice(&s[..n]);
    Ok(())
}

/// One category's block switching: its type and count codes and where it
/// stands.
#[derive(Clone, Copy)]
struct Blocks {
    types: u32,
    cur: u32,
    prev: u32,
    left: u32,
}

/// The decoder's tables: one meta-block's prefix codes and context maps.
/// All zero is a valid state.
pub struct Brotli {
    lit: [u16; MAX_TREES * LITERALS],
    lit_count: [Counts; MAX_TREES],
    cmd: [u16; MAX_TREES * COMMANDS],
    cmd_count: [Counts; MAX_TREES],
    dist: [u16; MAX_TREES * DISTANCES],
    dist_count: [Counts; MAX_TREES],
    lit_map: [u8; 64 * MAX_TREES],
    dist_map: [u8; 4 * MAX_TREES],
    modes: [u8; MAX_TREES],
    type_syms: [[u16; BLOCK_TYPES]; 3],
    type_count: [Counts; 3],
    len_syms: [[u16; BLOCK_COUNTS]; 3],
    len_count: [Counts; 3],
    map_syms: [u16; MAP_SYMBOLS],
    map_count: Counts,
    lengths: [u8; COMMANDS],
}

impl Default for Brotli {
    fn default() -> Self {
        Self::new()
    }
}

impl Brotli {
    /// A decoder. It is large (about 780 KiB): a module builds it in place
    /// with [`Brotli::init`] instead.
    pub const fn new() -> Brotli {
        Brotli {
            lit: [0; MAX_TREES * LITERALS],
            lit_count: [[0; 16]; MAX_TREES],
            cmd: [0; MAX_TREES * COMMANDS],
            cmd_count: [[0; 16]; MAX_TREES],
            dist: [0; MAX_TREES * DISTANCES],
            dist_count: [[0; 16]; MAX_TREES],
            lit_map: [0; 64 * MAX_TREES],
            dist_map: [0; 4 * MAX_TREES],
            modes: [0; MAX_TREES],
            type_syms: [[0; BLOCK_TYPES]; 3],
            type_count: [[0; 16]; 3],
            len_syms: [[0; BLOCK_COUNTS]; 3],
            len_count: [[0; 16]; 3],
            map_syms: [0; MAP_SYMBOLS],
            map_count: [0; 16],
            lengths: [0; COMMANDS],
        }
    }

    /// Build a decoder in place at `at`, in memory the caller allocated.
    ///
    /// # Safety
    /// `at` is valid for writes of a `Brotli` and aligned for one.
    pub unsafe fn init(at: *mut Brotli) {
        // SAFETY: the caller's contract; every field is integers, for which
        // all zero bytes are a valid value.
        unsafe { at.write_bytes(0, 1) };
    }

    /// Decode the whole stream `input` into `out`; the bytes written.
    pub fn decompress(&mut self, input: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        let mut b = Bits { data: input, at: 0 };
        let wbits = if b.bits(1)? == 0 {
            16
        } else {
            match b.bits(3)? {
                0 => match b.bits(3)? {
                    0 => 17,
                    1 => return Err(Error::Window),
                    m => 8 + m,
                },
                n => 17 + n,
            }
        };
        let window = (1usize << wbits) - 16;
        let mut pos = 0usize;
        // The last four distances, the last at `ring[3]`.
        let mut ring = [16usize, 15, 11, 4];
        loop {
            let last = b.bits(1)? == 1;
            if last && b.bits(1)? == 1 {
                break;
            }
            let nibbles = b.bits(2)?;
            if nibbles == 3 {
                // Metadata: skipped.
                if b.bits(1)? != 0 {
                    return Err(Error::Reserved);
                }
                let bytes = b.bits(2)?;
                let mut skip = 0usize;
                for i in 0..bytes {
                    let v = b.bits(8)? as usize;
                    if i + 1 == bytes && bytes > 1 && v == 0 {
                        return Err(Error::Length);
                    }
                    skip |= v << (8 * i);
                }
                if bytes > 0 {
                    skip += 1;
                }
                b.align()?;
                let end = (b.at >> 3) + skip;
                if end > input.len() {
                    return Err(Error::Truncated);
                }
                b.at = end * 8;
                if last {
                    break;
                }
                continue;
            }
            let nibbles = nibbles + 4;
            let mut mlen = 0usize;
            for i in 0..nibbles {
                let v = b.bits(4)? as usize;
                if i + 1 == nibbles && nibbles > 4 && v == 0 {
                    return Err(Error::Length);
                }
                mlen |= v << (4 * i);
            }
            mlen += 1;
            let end = pos + mlen;
            if end > out.len() {
                return Err(Error::Room);
            }
            if !last && b.bits(1)? == 1 {
                b.align()?;
                let from = b.at >> 3;
                let src = input.get(from..from + mlen).ok_or(Error::Truncated)?;
                out[pos..end].copy_from_slice(src);
                b.at += mlen * 8;
                pos = end;
                continue;
            }
            self.meta_block(&mut b, out, pos, end, window, &mut ring)?;
            pos = end;
            if last {
                break;
            }
        }
        b.align()?;
        if b.at != input.len() * 8 {
            return Err(Error::Trailing);
        }
        Ok(pos)
    }

    /// The header of one category's block switching.
    fn read_blocks(&mut self, b: &mut Bits<'_>, c: usize) -> Result<Blocks, Error> {
        let types = b.var_u8()? + 1;
        let mut blocks = Blocks {
            types,
            cur: 0,
            prev: 1,
            left: u32::MAX,
        };
        if types >= 2 {
            read_code(
                b,
                types as usize + 2,
                &mut self.lengths,
                &mut self.type_count[c],
                &mut self.type_syms[c],
            )?;
            read_code(
                b,
                BLOCK_COUNTS,
                &mut self.lengths,
                &mut self.len_count[c],
                &mut self.len_syms[c],
            )?;
            blocks.left = self.block_len(b, c)?;
        }
        Ok(blocks)
    }

    fn block_len(&self, b: &mut Bits<'_>, c: usize) -> Result<u32, Error> {
        let s = b.symbol(&self.len_count[c], &self.len_syms[c])?;
        Ok(u32::from(BLOCK_BASE[s]) + b.bits(u32::from(BLOCK_EXTRA[s]))?)
    }

    /// Take one from category `c`'s block, switching blocks when it is used
    /// up; the block type.
    fn next(&self, b: &mut Bits<'_>, c: usize, k: &mut Blocks) -> Result<usize, Error> {
        if k.left == 0 {
            let s = b.symbol(&self.type_count[c], &self.type_syms[c])? as u32;
            let mut t = match s {
                0 => k.prev,
                1 => k.cur + 1,
                s => s - 2,
            };
            if t >= k.types {
                t -= k.types;
            }
            k.prev = k.cur;
            k.cur = t;
            k.left = self.block_len(b, c)?;
        }
        k.left -= 1;
        Ok(k.cur as usize)
    }

    /// A context map of `size` entries over `trees` trees (RFC 7932 §7.3).
    fn read_map(
        &mut self,
        b: &mut Bits<'_>,
        trees: usize,
        literal: bool,
        size: usize,
    ) -> Result<(), Error> {
        let map = if literal {
            &mut self.lit_map[..size]
        } else {
            &mut self.dist_map[..size]
        };
        if trees == 1 {
            map.fill(0);
            return Ok(());
        }
        let rle = if b.bits(1)? == 1 {
            b.bits(4)? as usize + 1
        } else {
            0
        };
        read_code(
            b,
            trees + rle,
            &mut self.lengths,
            &mut self.map_count,
            &mut self.map_syms,
        )?;
        let mut i = 0;
        while i < size {
            let s = b.symbol(&self.map_count, &self.map_syms)?;
            if s == 0 {
                map[i] = 0;
                i += 1;
            } else if s <= rle {
                let run = (1usize << s) + b.bits(s as u32)? as usize;
                if i + run > size {
                    return Err(Error::ContextMap);
                }
                map[i..i + run].fill(0);
                i += run;
            } else {
                map[i] = (s - rle) as u8;
                i += 1;
            }
        }
        if b.bits(1)? == 1 {
            // Inverse move-to-front.
            let mut mtf = [0u8; 256];
            for (i, m) in mtf.iter_mut().enumerate() {
                *m = i as u8;
            }
            for v in map.iter_mut() {
                let idx = usize::from(*v);
                let value = mtf[idx];
                *v = value;
                let mut j = idx;
                while j > 0 {
                    mtf[j] = mtf[j - 1];
                    j -= 1;
                }
                mtf[0] = value;
            }
        }
        Ok(())
    }

    /// One compressed meta-block, writing `out[pos..end]`.
    fn meta_block(
        &mut self,
        b: &mut Bits<'_>,
        out: &mut [u8],
        mut pos: usize,
        end: usize,
        window: usize,
        ring: &mut [usize; 4],
    ) -> Result<(), Error> {
        let mut lit = self.read_blocks(b, 0)?;
        let mut cmd = self.read_blocks(b, 1)?;
        let mut dst = self.read_blocks(b, 2)?;
        let postfix = b.bits(2)?;
        let direct = (b.bits(4)? << postfix) as usize;
        let distances = 16 + direct + (48 << postfix);
        for m in self.modes[..lit.types as usize].iter_mut() {
            *m = b.bits(2)? as u8;
        }
        let lit_trees = b.var_u8()? as usize + 1;
        self.read_map(b, lit_trees, true, 64 * lit.types as usize)?;
        let dist_trees = b.var_u8()? as usize + 1;
        self.read_map(b, dist_trees, false, 4 * dst.types as usize)?;
        for t in 0..lit_trees {
            let syms = &mut self.lit[t * LITERALS..(t + 1) * LITERALS];
            read_code(b, LITERALS, &mut self.lengths, &mut self.lit_count[t], syms)?;
        }
        for t in 0..cmd.types as usize {
            let syms = &mut self.cmd[t * COMMANDS..(t + 1) * COMMANDS];
            read_code(b, COMMANDS, &mut self.lengths, &mut self.cmd_count[t], syms)?;
        }
        for t in 0..dist_trees {
            let syms = &mut self.dist[t * DISTANCES..(t + 1) * DISTANCES];
            read_code(
                b,
                distances,
                &mut self.lengths,
                &mut self.dist_count[t],
                syms,
            )?;
        }

        while pos < end {
            let t = self.next(b, 1, &mut cmd)?;
            let sym = b.symbol(&self.cmd_count[t], &self.cmd[t * COMMANDS..])?;
            let cell = sym >> 6;
            let ic = usize::from(CELL_INSERT[cell]) + ((sym >> 3) & 7);
            let cc = usize::from(CELL_COPY[cell]) + (sym & 7);
            let insert =
                usize::from(INSERT_BASE[ic]) + b.bits(u32::from(INSERT_EXTRA[ic]))? as usize;
            let copy = usize::from(COPY_BASE[cc]) + b.bits(u32::from(COPY_EXTRA[cc]))? as usize;
            if insert > end - pos {
                return Err(Error::Length);
            }
            for _ in 0..insert {
                let t = self.next(b, 0, &mut lit)?;
                let p1 = if pos > 0 {
                    usize::from(out[pos - 1])
                } else {
                    0
                };
                let p2 = if pos > 1 {
                    usize::from(out[pos - 2])
                } else {
                    0
                };
                let ctx = match self.modes[t] {
                    0 => p1 & 0x3F,
                    1 => p1 >> 2,
                    2 => usize::from(CONTEXT[p1] | CONTEXT[256 + p2]),
                    _ => usize::from(CONTEXT[512 + p1] | CONTEXT[768 + p2]),
                };
                let tree = usize::from(self.lit_map[t * 64 + ctx]);
                let syms = &self.lit[tree * LITERALS..(tree + 1) * LITERALS];
                out[pos] = b.symbol(&self.lit_count[tree], syms)? as u8;
                pos += 1;
            }
            if pos == end {
                break;
            }
            let code = if cell < 2 {
                0
            } else {
                let t = self.next(b, 2, &mut dst)?;
                let ctx = if copy > 4 { 3 } else { copy - 2 };
                let tree = usize::from(self.dist_map[t * 4 + ctx]);
                let syms = &self.dist[tree * DISTANCES..(tree + 1) * DISTANCES];
                b.symbol(&self.dist_count[tree], syms)?
            };
            let distance = if code < 16 {
                let (base, delta): (usize, isize) = match code {
                    0 => (ring[3], 0),
                    1 => (ring[2], 0),
                    2 => (ring[1], 0),
                    3 => (ring[0], 0),
                    4..=9 => {
                        let k = ((code - 4) >> 1) as isize + 1;
                        (ring[3], if code & 1 == 0 { -k } else { k })
                    }
                    _ => {
                        let k = ((code - 10) >> 1) as isize + 1;
                        (ring[2], if code & 1 == 0 { -k } else { k })
                    }
                };
                let d = base as isize + delta;
                if d <= 0 {
                    return Err(Error::Distance);
                }
                d as usize
            } else if code < 16 + direct {
                code - 15
            } else {
                let c = code - direct - 16;
                let nbits = 1 + (c >> (postfix + 1)) as u32;
                let offset = ((2 + ((c >> postfix) & 1)) << nbits) - 4;
                let lcode = c & ((1 << postfix) - 1);
                ((offset + b.bits(nbits)? as usize) << postfix) + lcode + direct + 1
            };
            let reach = window.min(pos);
            if distance > reach {
                pos += word(&mut out[pos..end], copy, distance - reach - 1)?;
                continue;
            }
            if copy > end - pos {
                return Err(Error::Length);
            }
            for i in pos..pos + copy {
                out[i] = out[i - distance];
            }
            pos += copy;
            if code != 0 {
                *ring = [ring[1], ring[2], ring[3], distance];
            }
        }
        Ok(())
    }
}

/// A transformed dictionary word (RFC 7932 §8): word `id`'s index and
/// transform for words of `len` bytes, written at the start of `out`; the
/// bytes written.
fn word(out: &mut [u8], len: usize, id: usize) -> Result<usize, Error> {
    let bits = *SIZE_BITS.get(len).ok_or(Error::Dictionary)?;
    if bits == 0 {
        return Err(Error::Dictionary);
    }
    let transform = id >> bits;
    if transform >= TRANSFORMS.len() / 3 {
        return Err(Error::Dictionary);
    }
    let mut offset = 0;
    for (l, &b) in SIZE_BITS.iter().enumerate().take(len).skip(4) {
        offset += l << b;
    }
    let at = offset + (id & ((1 << bits) - 1)) * len;
    let word = &DICTIONARY[at..at + len];
    let (prefix, kind, suffix) = (
        TRANSFORMS[transform * 3],
        TRANSFORMS[transform * 3 + 1],
        TRANSFORMS[transform * 3 + 2],
    );
    let mut n = 0;
    let put = |out: &mut [u8], bytes: &[u8], n: &mut usize| -> Result<(), Error> {
        let dst = out.get_mut(*n..*n + bytes.len()).ok_or(Error::Length)?;
        dst.copy_from_slice(bytes);
        *n += bytes.len();
        Ok(())
    };
    put(out, affix(prefix), &mut n)?;
    let skip = if kind >= 12 {
        usize::from(kind - 11)
    } else {
        0
    }
    .min(len);
    let cut = if kind <= 9 { usize::from(kind) } else { 0 };
    let body = &word[skip..];
    let body = &body[..body.len().saturating_sub(cut)];
    let start = n;
    put(out, body, &mut n)?;
    let w = &mut out[start..n];
    if kind == 10 && !w.is_empty() {
        upper(w);
    } else if kind == 11 {
        let mut i = 0;
        while i < w.len() {
            i += upper(&mut w[i..]);
        }
    }
    put(out, affix(suffix), &mut n)?;
    Ok(n)
}

/// An affix's bytes: a length byte, then the bytes.
fn affix(id: u8) -> &'static [u8] {
    let at = usize::from(AFFIX_AT[usize::from(id)]);
    let len = usize::from(AFFIXES[at]);
    &AFFIXES[at + 1..at + 1 + len]
}

/// Uppercase the UTF-8 character `p` starts with, as RFC 7932 §8 does; its
/// bytes.
fn upper(p: &mut [u8]) -> usize {
    if p.len() == 1 || p[0] < 0xC0 {
        if p[0].is_ascii_lowercase() {
            p[0] ^= 32;
        }
        return 1;
    }
    if p.len() == 2 || p[0] < 0xE0 {
        p[1] ^= 32;
        return 2;
    }
    p[2] ^= 5;
    3
}
