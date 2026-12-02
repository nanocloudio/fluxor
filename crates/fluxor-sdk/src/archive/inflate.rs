//! Streaming DEFLATE (RFC 1951): stored, fixed and dynamic blocks.
//!
//! The decoder is resumable at any input byte and any output byte: each call
//! of [`Inflate::inflate`] takes what input it can and writes what output it
//! can, and its state carries everything else — the 32 KiB window the back
//! references read, the bit buffer, the block's tables and a match still
//! being copied. It allocates nothing; the caller holds it (about 37 KiB).
//!
//! Every malformed stream is an error, never a guess: block type 3, a stored
//! length whose complement does not match, an over-subscribed code set, an
//! incomplete one (allowed only where RFC 1951 allows it: a single code of
//! length 1, or no distance codes at all), a length or distance symbol that
//! does not exist, a back reference past the output so far.
//!
//! The bit buffer is filled greedily from the input, so after the final
//! block it may hold bytes that follow the stream (a gzip trailer): they are
//! handed back by [`Inflate::spare`].

/// The window a back reference may reach into.
pub const WINDOW: usize = 32 * 1024;
const MASK: usize = WINDOW - 1;

/// Why a stream is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Block type 3.
    BlockType,
    /// A stored block's length and its complement disagree.
    StoredLength,
    /// A code set that is over-subscribed, incomplete where it may not be,
    /// or a header count out of range.
    CodeLengths,
    /// A code no table holds, or a length or distance symbol that does not
    /// exist.
    Symbol,
    /// A back reference past the output so far.
    Distance,
}

/// What one call did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Progress {
    /// Input bytes taken (into the bit buffer or the output).
    pub consumed: usize,
    /// Output bytes written.
    pub produced: usize,
    /// The final block has ended and every byte of it is written.
    pub done: bool,
}

const FAST_BITS: u32 = 9;
const FAST: usize = 1 << FAST_BITS;
const MAX_BITS: usize = 15;

/// One canonical Huffman code: counts and symbols in canonical order (the
/// slow path), and a table of the codes of at most [`FAST_BITS`] bits,
/// indexed by the next input bits (`symbol << 4 | length`, 0 for none).
struct Huff {
    count: [u16; MAX_BITS + 1],
    symbol: [u16; 288],
    fast: [u16; FAST],
    /// Codes in the set; 0 for an empty set (a block of literals alone has
    /// no distance codes).
    codes: u16,
}

impl Huff {
    const EMPTY: Huff = Huff {
        count: [0; MAX_BITS + 1],
        symbol: [0; 288],
        fast: [0; FAST],
        codes: 0,
    };

    /// Build from code lengths (0 = unused). An over-subscribed set is an
    /// error; an incomplete one only for a single code of length 1 or none.
    fn build(&mut self, lengths: &[u8]) -> Result<(), Error> {
        self.count = [0; MAX_BITS + 1];
        self.fast = [0; FAST];
        self.codes = 0;
        for &l in lengths {
            self.count[usize::from(l)] += 1;
        }
        self.count[0] = 0;
        let mut left: i32 = 1;
        for len in 1..=MAX_BITS {
            left <<= 1;
            left -= i32::from(self.count[len]);
            if left < 0 {
                return Err(Error::CodeLengths);
            }
        }
        let codes: u16 = self.count.iter().sum();
        if left > 0 && codes > 1 {
            return Err(Error::CodeLengths);
        }
        if codes == 1 && self.count[1] != 1 {
            return Err(Error::CodeLengths);
        }
        self.codes = codes;
        let mut offs = [0u16; MAX_BITS + 2];
        for len in 1..=MAX_BITS {
            offs[len + 1] = offs[len] + self.count[len];
        }
        let mut next = [0u32; MAX_BITS + 2];
        let mut code = 0u32;
        for (slot, pair) in next[1..=MAX_BITS].iter_mut().zip(self.count.windows(2)) {
            code = (code + u32::from(pair[0])) << 1;
            *slot = code;
        }
        for (sym, &l) in lengths.iter().enumerate() {
            if l == 0 {
                continue;
            }
            let l = usize::from(l);
            self.symbol[usize::from(offs[l])] = sym as u16;
            offs[l] += 1;
            let c = next[l];
            next[l] += 1;
            if l as u32 <= FAST_BITS {
                let rev = c.reverse_bits() >> (32 - l as u32);
                let entry = ((sym as u16) << 4) | l as u16;
                let mut i = rev as usize;
                while i < FAST {
                    self.fast[i] = entry;
                    i += 1 << l;
                }
            }
        }
        Ok(())
    }

    /// The symbol the low `nbits` of `bits` begin with, and its length.
    /// `Ok(None)`: not enough bits to tell.
    fn peek(&self, bits: u64, nbits: u32) -> Result<Option<(u16, u32)>, Error> {
        let e = self.fast[(bits as usize) & (FAST - 1)];
        if e != 0 {
            let len = u32::from(e & 15);
            return Ok((len <= nbits).then_some((e >> 4, len)));
        }
        // The canonical walk, one bit at a time, without consuming.
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..=MAX_BITS as u32 {
            if len > nbits {
                return Ok(None);
            }
            code |= ((bits >> (len - 1)) & 1) as i32;
            let count = i32::from(self.count[len as usize]);
            if code - count < first {
                return Ok(Some((self.symbol[(index + code - first) as usize], len)));
            }
            index += count;
            first += count;
            first <<= 1;
            code <<= 1;
        }
        Err(Error::Symbol)
    }
}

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
const CL_ORDER: [u8; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum St {
    Header,
    StoredLen,
    Stored,
    Counts,
    CodeLens,
    Lens,
    Codes,
    Done,
}

/// The decoder.
pub struct Inflate {
    window: [u8; WINDOW],
    wpos: usize,
    /// Bytes written so far, capped at the window (what a distance may reach).
    reach: usize,
    bits: u64,
    nbits: u32,
    st: St,
    last: bool,
    stored_left: u16,
    copy_len: u16,
    copy_dist: u16,
    hlit: u16,
    hdist: u16,
    hclen: u16,
    filled: u16,
    lens: [u8; 320],
    lit: Huff,
    dist: Huff,
    cl: Huff,
}

impl Default for Inflate {
    fn default() -> Self {
        Self::new()
    }
}

impl Inflate {
    /// A decoder at the start of a stream.
    pub const fn new() -> Inflate {
        Inflate {
            window: [0; WINDOW],
            wpos: 0,
            reach: 0,
            bits: 0,
            nbits: 0,
            st: St::Header,
            last: false,
            stored_left: 0,
            copy_len: 0,
            copy_dist: 0,
            hlit: 0,
            hdist: 0,
            hclen: 0,
            filled: 0,
            lens: [0; 320],
            lit: Huff::EMPTY,
            dist: Huff::EMPTY,
            cl: Huff::EMPTY,
        }
    }

    /// Build a decoder in place at `at`, in memory the caller allocated: `new`
    /// returns the whole state by value, more than a module's stack holds.
    ///
    /// # Safety
    /// `at` is valid for writes of an `Inflate` and aligned for one.
    pub unsafe fn init(at: *mut Inflate) {
        use core::ptr::addr_of_mut;
        // SAFETY: the caller's contract; each field is written once, through
        // a raw place, so no reference to uninitialised memory is made.
        unsafe {
            addr_of_mut!((*at).window).write_bytes(0, 1);
            addr_of_mut!((*at).lens).write_bytes(0, 1);
            addr_of_mut!((*at).hlit).write(0);
            addr_of_mut!((*at).hdist).write(0);
            addr_of_mut!((*at).hclen).write(0);
            addr_of_mut!((*at).filled).write(0);
            addr_of_mut!((*at).lit).write(Huff::EMPTY);
            addr_of_mut!((*at).dist).write(Huff::EMPTY);
            addr_of_mut!((*at).cl).write(Huff::EMPTY);
            addr_of_mut!((*at).wpos).write(0);
            addr_of_mut!((*at).reach).write(0);
            addr_of_mut!((*at).bits).write(0);
            addr_of_mut!((*at).nbits).write(0);
            addr_of_mut!((*at).st).write(St::Header);
            addr_of_mut!((*at).last).write(false);
            addr_of_mut!((*at).stored_left).write(0);
            addr_of_mut!((*at).copy_len).write(0);
            addr_of_mut!((*at).copy_dist).write(0);
        }
    }

    /// Start a new stream; the window is forgotten.
    pub fn reset(&mut self) {
        self.wpos = 0;
        self.reach = 0;
        self.bits = 0;
        self.nbits = 0;
        self.st = St::Header;
        self.last = false;
        self.stored_left = 0;
        self.copy_len = 0;
        self.copy_dist = 0;
    }

    /// Whether the final block has ended and every byte of it is written.
    pub fn done(&self) -> bool {
        self.st == St::Done && self.copy_len == 0
    }

    /// After the stream: the next whole byte the bit buffer took past its
    /// end, in input order.
    pub fn spare(&mut self) -> Option<u8> {
        if self.st != St::Done || self.nbits < 8 {
            return None;
        }
        let b = self.bits as u8;
        self.bits >>= 8;
        self.nbits -= 8;
        Some(b)
    }

    fn fill(&mut self, input: &[u8], ip: &mut usize) {
        while self.nbits <= 56 && *ip < input.len() {
            self.bits |= u64::from(input[*ip]) << self.nbits;
            self.nbits += 8;
            *ip += 1;
        }
    }

    fn take(&mut self, n: u32) -> u32 {
        let v = (self.bits & ((1u64 << n) - 1)) as u32;
        self.bits >>= n;
        self.nbits -= n;
        v
    }

    fn put(&mut self, out: &mut [u8], op: &mut usize, b: u8) {
        out[*op] = b;
        *op += 1;
        self.window[self.wpos] = b;
        self.wpos = (self.wpos + 1) & MASK;
        if self.reach < WINDOW {
            self.reach += 1;
        }
    }

    fn fixed(&mut self) {
        let mut l = [0u8; 288];
        for (i, v) in l.iter_mut().enumerate() {
            *v = match i {
                0..=143 => 8,
                144..=255 => 9,
                256..=279 => 7,
                _ => 8,
            };
        }
        // The fixed sets are complete by construction: 288 literal/length
        // codes, and 32 distance codes of which 30 and 31 never occur.
        let _ = self.lit.build(&l);
        let _ = self.dist.build(&[5u8; 32]);
    }

    /// Decode from `input` into `out`. Call again with the rest of the input
    /// (from `consumed`) and fresh output room until [`Progress::done`].
    pub fn inflate(&mut self, input: &[u8], out: &mut [u8]) -> Result<Progress, Error> {
        let mut ip = 0usize;
        let mut op = 0usize;
        'run: loop {
            while self.copy_len > 0 {
                if op == out.len() {
                    break 'run;
                }
                let b = self.window[(self.wpos + WINDOW - usize::from(self.copy_dist)) & MASK];
                self.put(out, &mut op, b);
                self.copy_len -= 1;
            }
            if self.st == St::Done {
                break;
            }
            self.fill(input, &mut ip);
            match self.st {
                St::Done => break,
                St::Header => {
                    if self.nbits < 3 {
                        break;
                    }
                    self.last = self.take(1) == 1;
                    match self.take(2) {
                        0 => {
                            let r = self.nbits % 8;
                            self.take(r);
                            self.st = St::StoredLen;
                        }
                        1 => {
                            self.fixed();
                            self.st = St::Codes;
                        }
                        2 => self.st = St::Counts,
                        _ => return Err(Error::BlockType),
                    }
                }
                St::StoredLen => {
                    if self.nbits < 32 {
                        break;
                    }
                    let len = self.take(16) as u16;
                    let nlen = self.take(16) as u16;
                    if len != !nlen {
                        return Err(Error::StoredLength);
                    }
                    self.stored_left = len;
                    self.st = St::Stored;
                }
                St::Stored => {
                    while self.stored_left > 0 && op < out.len() && self.nbits >= 8 {
                        let b = self.take(8) as u8;
                        self.put(out, &mut op, b);
                        self.stored_left -= 1;
                    }
                    if self.nbits == 0 {
                        while self.stored_left > 0 && op < out.len() && ip < input.len() {
                            let b = input[ip];
                            ip += 1;
                            self.put(out, &mut op, b);
                            self.stored_left -= 1;
                        }
                    }
                    if self.stored_left > 0 {
                        if op == out.len() || (self.nbits == 0 && ip == input.len()) {
                            break;
                        }
                        continue;
                    }
                    self.st = self.end_of_block();
                }
                St::Counts => {
                    if self.nbits < 14 {
                        break;
                    }
                    self.hlit = self.take(5) as u16 + 257;
                    self.hdist = self.take(5) as u16 + 1;
                    self.hclen = self.take(4) as u16 + 4;
                    if self.hlit > 286 || self.hdist > 30 {
                        return Err(Error::CodeLengths);
                    }
                    self.filled = 0;
                    self.lens[..19].fill(0);
                    self.st = St::CodeLens;
                }
                St::CodeLens => {
                    while self.filled < self.hclen {
                        self.fill(input, &mut ip);
                        if self.nbits < 3 {
                            break;
                        }
                        let v = self.take(3) as u8;
                        self.lens[usize::from(CL_ORDER[usize::from(self.filled)])] = v;
                        self.filled += 1;
                    }
                    if self.filled < self.hclen {
                        break;
                    }
                    let mut cl = [0u8; 19];
                    cl.copy_from_slice(&self.lens[..19]);
                    self.cl.build(&cl)?;
                    if self.cl.codes == 0 {
                        return Err(Error::CodeLengths);
                    }
                    self.filled = 0;
                    self.st = St::Lens;
                }
                St::Lens => {
                    let total = self.hlit + self.hdist;
                    while self.filled < total {
                        self.fill(input, &mut ip);
                        let Some((sym, len)) = self.cl.peek(self.bits, self.nbits)? else {
                            break 'run;
                        };
                        let (extra, base) = match sym {
                            16 => (2, 3),
                            17 => (3, 3),
                            18 => (7, 11),
                            _ => (0, 1),
                        };
                        if self.nbits < len + extra {
                            break 'run;
                        }
                        self.take(len);
                        let rep = base + self.take(extra) as u16;
                        let value = match sym {
                            0..=15 => sym as u8,
                            16 => {
                                if self.filled == 0 {
                                    return Err(Error::CodeLengths);
                                }
                                self.lens[usize::from(self.filled) - 1]
                            }
                            _ => 0,
                        };
                        if self.filled + rep > total {
                            return Err(Error::CodeLengths);
                        }
                        for _ in 0..rep {
                            self.lens[usize::from(self.filled)] = value;
                            self.filled += 1;
                        }
                    }
                    let hlit = usize::from(self.hlit);
                    if self.lens[256] == 0 {
                        return Err(Error::CodeLengths);
                    }
                    let mut l = [0u8; 288];
                    l[..hlit].copy_from_slice(&self.lens[..hlit]);
                    self.lit.build(&l[..hlit])?;
                    let mut d = [0u8; 30];
                    let hdist = usize::from(self.hdist);
                    d[..hdist].copy_from_slice(&self.lens[hlit..hlit + hdist]);
                    self.dist.build(&d[..hdist])?;
                    self.st = St::Codes;
                }
                St::Codes => {
                    while op < out.len() {
                        if self.nbits < 48 {
                            self.fill(input, &mut ip);
                        }
                        let Some((sym, len)) = self.lit.peek(self.bits, self.nbits)? else {
                            break 'run;
                        };
                        if sym < 256 {
                            self.take(len);
                            self.put(out, &mut op, sym as u8);
                            continue;
                        }
                        if sym == 256 {
                            self.take(len);
                            self.st = self.end_of_block();
                            continue 'run;
                        }
                        let li = usize::from(sym - 257);
                        if li >= LEN_BASE.len() {
                            return Err(Error::Symbol);
                        }
                        let le = u32::from(LEN_EXTRA[li]);
                        let used = len + le;
                        if self.nbits < used {
                            break 'run;
                        }
                        if self.dist.codes == 0 {
                            return Err(Error::Symbol);
                        }
                        let rest = self.bits >> used;
                        let Some((dsym, dlen)) = self.dist.peek(rest, self.nbits - used)? else {
                            break 'run;
                        };
                        let di = usize::from(dsym);
                        if di >= DIST_BASE.len() {
                            return Err(Error::Symbol);
                        }
                        let de = u32::from(DIST_EXTRA[di]);
                        if self.nbits < used + dlen + de {
                            break 'run;
                        }
                        self.take(len);
                        let length = LEN_BASE[li] + self.take(le) as u16;
                        self.take(dlen);
                        let distance = DIST_BASE[di] as usize + self.take(de) as usize;
                        if distance > self.reach {
                            return Err(Error::Distance);
                        }
                        self.copy_len = length;
                        self.copy_dist = distance as u16;
                        continue 'run;
                    }
                    break;
                }
            }
        }
        Ok(Progress {
            consumed: ip,
            produced: op,
            done: self.done(),
        })
    }

    fn end_of_block(&mut self) -> St {
        if self.last {
            // The stream ends on a byte: what follows is whole bytes.
            let r = self.nbits % 8;
            self.take(r);
            St::Done
        } else {
            St::Header
        }
    }
}
