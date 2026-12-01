//! Streaming gzip (RFC 1952) over [`super::inflate`].
//!
//! Members follow one another (a multi-member stream decodes as their
//! concatenation); each member's header (FEXTRA, FNAME, FCOMMENT and FHCRC,
//! its CRC checked) is read and skipped, its body inflated, and its trailer's
//! CRC-32 and ISIZE checked against what was written. Zero bytes after the
//! last member are padding, as gzip(1) reads them; any other byte that does
//! not begin a member is an error. [`Gzip::finish`] tells a whole stream
//! from one cut short.

use super::inflate::{self, Inflate};

/// Why a stream is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Not a gzip member: the magic or the method (8, deflate) is wrong.
    Magic,
    /// A reserved flag bit is set.
    Flags,
    /// The header's CRC-16 (FHCRC) does not match.
    HeaderCrc,
    /// The body is not a DEFLATE stream.
    Inflate(inflate::Error),
    /// The trailer's CRC-32 does not match the bytes written.
    Crc,
    /// The trailer's ISIZE does not match the bytes written.
    Size,
    /// Bytes after a member that are neither a member nor zero padding.
    Trailing,
    /// The input ended inside a member, or held none.
    Truncated,
}

/// What one call did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Progress {
    /// Input bytes taken.
    pub consumed: usize,
    /// Output bytes written.
    pub produced: usize,
}

const FHCRC: u8 = 1 << 1;
const FEXTRA: u8 = 1 << 2;
const FNAME: u8 = 1 << 3;
const FCOMMENT: u8 = 1 << 4;
const FRESERVED: u8 = 0xE0;

#[derive(Clone, Copy, PartialEq, Eq)]
enum St {
    /// The fixed ten bytes; `at` of them read.
    Fixed,
    ExtraLen,
    Extra,
    Name,
    Comment,
    HeaderCrc,
    Body,
    Trailer,
    /// After a member: another member or padding.
    Between,
    /// Zero padding, to the end.
    Padding,
}

const fn crc_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}

const CRC_TABLE: [u32; 256] = crc_table();

/// CRC-32 (IEEE, reflected) of `data`, continuing `crc` (0 to start).
pub fn crc32(crc: u32, data: &[u8]) -> u32 {
    let mut c = !crc;
    for &b in data {
        c = CRC_TABLE[((c ^ u32::from(b)) & 0xFF) as usize] ^ (c >> 8);
    }
    !c
}

/// The decoder.
pub struct Gzip {
    inflate: Inflate,
    st: St,
    at: u16,
    flags: u8,
    extra_left: u16,
    head: [u8; 10],
    hcrc: u32,
    crc: u32,
    size: u32,
    trailer: [u8; 8],
    members: u32,
}

impl Default for Gzip {
    fn default() -> Self {
        Self::new()
    }
}

impl Gzip {
    /// A decoder at the start of a stream.
    pub const fn new() -> Gzip {
        Gzip {
            inflate: Inflate::new(),
            st: St::Fixed,
            at: 0,
            flags: 0,
            extra_left: 0,
            head: [0; 10],
            hcrc: 0,
            crc: 0,
            size: 0,
            trailer: [0; 8],
            members: 0,
        }
    }

    /// Start a new stream.
    pub fn reset(&mut self) {
        self.inflate.reset();
        self.st = St::Fixed;
        self.at = 0;
        self.members = 0;
        self.hcrc = 0;
    }

    /// Whether `b` begins a gzip stream (its first two bytes).
    pub fn sniff(b: &[u8]) -> bool {
        b.len() >= 2 && b[0] == 0x1F && b[1] == 0x8B
    }

    /// Members decoded whole so far.
    pub fn members(&self) -> u32 {
        self.members
    }

    /// The input has ended: `Ok` when it ended between members (after at
    /// least one), `Truncated` otherwise.
    pub fn finish(&self) -> Result<(), Error> {
        match self.st {
            St::Between | St::Padding if self.members > 0 => Ok(()),
            _ => Err(Error::Truncated),
        }
    }

    fn header_byte(&mut self, b: u8) {
        self.hcrc = crc32(self.hcrc, &[b]);
    }

    /// Decode from `input` into `out`; call again with the rest of the input
    /// and fresh room. A call that takes nothing and writes nothing wants
    /// more input (or, with input left, more room).
    pub fn decode(&mut self, input: &[u8], out: &mut [u8]) -> Result<Progress, Error> {
        let mut ip = 0usize;
        let mut op = 0usize;
        loop {
            if self.st == St::Body {
                let p = self
                    .inflate
                    .inflate(&input[ip..], &mut out[op..])
                    .map_err(Error::Inflate)?;
                self.crc = crc32(self.crc, &out[op..op + p.produced]);
                self.size = self.size.wrapping_add(p.produced as u32);
                ip += p.consumed;
                op += p.produced;
                if p.done {
                    self.st = St::Trailer;
                    self.at = 0;
                    continue;
                }
                break;
            }
            if self.st == St::Trailer {
                while self.at < 8 {
                    let b = match self.inflate.spare() {
                        Some(b) => b,
                        None if ip < input.len() => {
                            ip += 1;
                            input[ip - 1]
                        }
                        None => break,
                    };
                    self.trailer[usize::from(self.at)] = b;
                    self.at += 1;
                }
                if self.at < 8 {
                    break;
                }
                let crc = u32::from_le_bytes([
                    self.trailer[0],
                    self.trailer[1],
                    self.trailer[2],
                    self.trailer[3],
                ]);
                let size = u32::from_le_bytes([
                    self.trailer[4],
                    self.trailer[5],
                    self.trailer[6],
                    self.trailer[7],
                ]);
                if crc != self.crc {
                    return Err(Error::Crc);
                }
                if size != self.size {
                    return Err(Error::Size);
                }
                self.members += 1;
                self.st = St::Between;
                self.at = 0;
                // Bytes the inflater took past the member come back first.
                let mut held = [0u8; 8];
                let mut n = 0;
                while let Some(b) = self.inflate.spare() {
                    held[n] = b;
                    n += 1;
                }
                for &b in &held[..n] {
                    self.byte(b)?;
                }
                continue;
            }
            if ip == input.len() {
                break;
            }
            let b = input[ip];
            ip += 1;
            self.byte(b)?;
        }
        Ok(Progress {
            consumed: ip,
            produced: op,
        })
    }

    /// One byte of a member's header, or between members.
    fn byte(&mut self, b: u8) -> Result<(), Error> {
        match self.st {
            St::Between => {
                if b == 0 {
                    self.st = St::Padding;
                    return Ok(());
                }
                self.st = St::Fixed;
                self.at = 0;
                self.byte(b)
            }
            St::Padding => {
                if b == 0 {
                    Ok(())
                } else {
                    Err(Error::Trailing)
                }
            }
            St::Fixed => {
                if self.at == 0 {
                    self.hcrc = 0;
                }
                self.header_byte(b);
                self.head[usize::from(self.at)] = b;
                self.at += 1;
                let ok = match self.at {
                    1 => b == 0x1F,
                    2 => b == 0x8B,
                    3 => b == 8,
                    _ => true,
                };
                if !ok {
                    return Err(if self.members > 0 {
                        Error::Trailing
                    } else {
                        Error::Magic
                    });
                }
                if self.at == 10 {
                    self.flags = self.head[3];
                    if self.flags & FRESERVED != 0 {
                        return Err(Error::Flags);
                    }
                    self.at = 0;
                    self.next_field(St::Fixed);
                }
                Ok(())
            }
            St::ExtraLen => {
                self.header_byte(b);
                if self.at == 0 {
                    self.extra_left = u16::from(b);
                    self.at = 1;
                } else {
                    self.extra_left |= u16::from(b) << 8;
                    self.at = 0;
                    if self.extra_left == 0 {
                        self.next_field(St::Extra);
                    } else {
                        self.st = St::Extra;
                    }
                }
                Ok(())
            }
            St::Extra => {
                self.header_byte(b);
                self.extra_left -= 1;
                if self.extra_left == 0 {
                    self.next_field(St::Extra);
                }
                Ok(())
            }
            St::Name | St::Comment => {
                self.header_byte(b);
                if b == 0 {
                    let was = self.st;
                    self.next_field(was);
                }
                Ok(())
            }
            St::HeaderCrc => {
                self.trailer[usize::from(self.at)] = b;
                self.at += 1;
                if self.at == 2 {
                    let want = u16::from_le_bytes([self.trailer[0], self.trailer[1]]);
                    if want != (self.hcrc & 0xFFFF) as u16 {
                        return Err(Error::HeaderCrc);
                    }
                    self.at = 0;
                    self.next_field(St::HeaderCrc);
                }
                Ok(())
            }
            St::Body | St::Trailer => Ok(()),
        }
    }

    /// The header field after `done`, by the flags; the body once none is
    /// left.
    fn next_field(&mut self, done: St) {
        let order = [
            (St::Fixed, 0),
            (St::ExtraLen, FEXTRA),
            (St::Name, FNAME),
            (St::Comment, FCOMMENT),
            (St::HeaderCrc, FHCRC),
        ];
        let from = match done {
            St::Fixed => 1,
            St::ExtraLen | St::Extra => 2,
            St::Name => 3,
            St::Comment => 4,
            _ => 5,
        };
        for &(st, flag) in &order[from..] {
            if self.flags & flag != 0 {
                self.st = st;
                self.at = 0;
                return;
            }
        }
        self.st = St::Body;
        self.inflate.reset();
        self.crc = 0;
        self.size = 0;
    }
}
