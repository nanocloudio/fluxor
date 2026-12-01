//! Streaming tar (ustar, pax, GNU) over a byte stream.
//!
//! [`Reader::feed`] takes the next bytes of the archive and answers how many
//! it took and one [`Event`]: an entry's header is ready ([`Event::Entry`]:
//! its fields in [`Reader::entry`], its names in [`Reader::path`] and
//! [`Reader::link`]), a chunk of the entry's data (a slice of the caller's
//! input, never copied), the end of the archive, or a request for more
//! input. Metadata entries are consumed on the way and never surface: GNU
//! `L`/`K` long names, pax `x` records (the path, link path, size, numeric
//! user and group ids and time apply to the next entry; every other key is skipped,
//! streamed, and counted in [`Reader::skipped_keys`]) and pax `g` records
//! that set none of those keys.
//!
//! Names are held in two buffers of `P` bytes each; a longer one is an
//! error, as is a malformed header (its checksum, unsigned or signed sum,
//! decides), a number that is not one, a pax record that does not add up,
//! and a GNU sparse file. The archive ends at two zero blocks, or at the
//! end of the input on a header boundary ([`Reader::finish`]).

/// One block.
pub const BLOCK: usize = 512;

/// Why an archive is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A header whose checksum does not match.
    Checksum,
    /// A numeric field that is not a number this reader takes.
    Number,
    /// A name longer than the reader's buffer.
    NameTooLong,
    /// A pax record that is malformed.
    Pax,
    /// An entry this reader does not unpack (GNU sparse, a pax global
    /// record setting an entry's fields, a multi-volume entry).
    Unsupported,
    /// A zero block followed by a header.
    Zero,
    /// The input ended inside an entry or its header.
    Truncated,
}

/// What an entry is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    File,
    Hardlink,
    Symlink,
    Char,
    Block,
    Dir,
    Fifo,
}

/// An entry's fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub kind: Kind,
    /// Permission bits, with the set-user-ID, set-group-ID and sticky bits
    /// (`0o7777`).
    pub mode: u32,
    /// The archive's numeric user id of the entry.
    pub user_id: u64,
    /// The archive's numeric group id of the entry.
    pub group_id: u64,
    /// Seconds since the Unix epoch.
    pub mtime: i64,
    /// Data bytes that follow (0 for all but files, normally).
    pub size: u64,
}

/// What [`Reader::feed`] answers.
#[derive(Debug, PartialEq, Eq)]
pub enum Event<'a> {
    /// Every byte given was taken; nothing else is ready.
    Need,
    /// The next entry's header.
    Entry,
    /// A chunk of the current entry's data.
    Data(&'a [u8]),
    /// The archive's end (two zero blocks).
    End,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum St {
    Header,
    Data,
    /// A long name's data, into the name (`false`) or link (`true`) buffer.
    Long(bool),
    Pax,
    Skip,
    End,
}

/// Which pax record field is being read.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Px {
    Len,
    Key,
    Value,
}

/// Which kept key a pax value fills.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Pk {
    None,
    Path,
    Link,
    Size,
    User,
    Group,
    Mtime,
}

/// The reader, with name buffers of `P` bytes.
pub struct Reader<const P: usize> {
    block: [u8; BLOCK],
    filled: usize,
    st: St,
    /// Data bytes of the current entry (or metadata) left, then its padding.
    left: u64,
    pad: u64,
    zeros: u8,
    entry: Entry,
    name: [u8; P],
    name_len: usize,
    link: [u8; P],
    link_len: usize,
    /// Overrides for the next entry from `L`/`K`/pax.
    over_name: bool,
    over_link: bool,
    over_size: Option<u64>,
    over_user: Option<u64>,
    over_group: Option<u64>,
    over_mtime: Option<i64>,
    // The pax record being read.
    global: bool,
    px: Px,
    rec_len: u64,
    rec_at: u64,
    key: [u8; 16],
    key_len: usize,
    key_long: bool,
    pk: Pk,
    num: [u8; 24],
    num_len: usize,
    skipped: u32,
    /// A long name's terminating NUL was read.
    long_end: bool,
}

impl<const P: usize> Default for Reader<P> {
    fn default() -> Self {
        Self::new()
    }
}

fn octal_or_binary(f: &[u8]) -> Result<u64, Error> {
    if let Some(&first) = f.first() {
        if first & 0x80 != 0 {
            if first == 0xFF {
                return Err(Error::Number);
            }
            let mut v: u64 = u64::from(first & 0x7F);
            for &b in &f[1..] {
                if v >> 56 != 0 {
                    return Err(Error::Number);
                }
                v = (v << 8) | u64::from(b);
            }
            return Ok(v);
        }
    }
    let mut v: u64 = 0;
    let mut seen = false;
    let mut ended = false;
    for &b in f {
        match b {
            b'0'..=b'7' if !ended => {
                if v >> 61 != 0 {
                    return Err(Error::Number);
                }
                v = (v << 3) | u64::from(b - b'0');
                seen = true;
            }
            b' ' | 0 => {
                if seen {
                    ended = true;
                }
            }
            _ => return Err(Error::Number),
        }
    }
    Ok(v)
}

fn cstr(f: &[u8]) -> &[u8] {
    match f.iter().position(|&b| b == 0) {
        Some(n) => &f[..n],
        None => f,
    }
}

/// Whether `block` is a tar header: its checksum matches.
pub fn is_header(block: &[u8]) -> bool {
    block.len() >= BLOCK && checksum_ok(&block[..BLOCK])
}

fn checksum_ok(b: &[u8]) -> bool {
    let Ok(want) = octal_or_binary(&b[148..156]) else {
        return false;
    };
    let mut unsigned: u64 = 0;
    let mut signed: i64 = 0;
    for (i, &x) in b.iter().enumerate() {
        let x = if (148..156).contains(&i) { b' ' } else { x };
        unsigned += u64::from(x);
        signed += i64::from(x as i8);
    }
    want == unsigned || want as i64 == signed
}

impl<const P: usize> Reader<P> {
    /// A reader at the start of an archive.
    pub const fn new() -> Self {
        Reader {
            block: [0; BLOCK],
            filled: 0,
            st: St::Header,
            left: 0,
            pad: 0,
            zeros: 0,
            entry: Entry {
                kind: Kind::File,
                mode: 0,
                user_id: 0,
                group_id: 0,
                mtime: 0,
                size: 0,
            },
            name: [0; P],
            name_len: 0,
            link: [0; P],
            link_len: 0,
            over_name: false,
            over_link: false,
            over_size: None,
            over_user: None,
            over_group: None,
            over_mtime: None,
            global: false,
            px: Px::Len,
            rec_len: 0,
            rec_at: 0,
            key: [0; 16],
            key_len: 0,
            key_long: false,
            pk: Pk::None,
            num: [0; 24],
            num_len: 0,
            skipped: 0,
            long_end: false,
        }
    }

    /// Start a new archive.
    pub fn reset(&mut self) {
        self.filled = 0;
        self.st = St::Header;
        self.left = 0;
        self.pad = 0;
        self.zeros = 0;
        self.name_len = 0;
        self.link_len = 0;
        self.clear_overrides();
        self.skipped = 0;
    }

    fn clear_overrides(&mut self) {
        self.over_name = false;
        self.over_link = false;
        self.over_size = None;
        self.over_user = None;
        self.over_group = None;
        self.over_mtime = None;
    }

    /// The current entry's fields (after [`Event::Entry`]).
    pub fn entry(&self) -> &Entry {
        &self.entry
    }

    /// The current entry's name, as the archive holds it.
    pub fn path(&self) -> &[u8] {
        &self.name[..self.name_len]
    }

    /// The current entry's link target (symlink or hard link).
    pub fn link(&self) -> &[u8] {
        &self.link[..self.link_len]
    }

    /// pax keys skipped (xattrs, times, names of owners, …) so far.
    pub fn skipped_keys(&self) -> u32 {
        self.skipped
    }

    /// The input has ended: `Ok` at the archive's end or on a header
    /// boundary outside any entry.
    pub fn finish(&self) -> Result<(), Error> {
        match self.st {
            St::End => Ok(()),
            St::Header if self.filled == 0 && !self.pending() => Ok(()),
            _ => Err(Error::Truncated),
        }
    }

    fn pending(&self) -> bool {
        self.over_name
            || self.over_link
            || self.over_size.is_some()
            || self.over_user.is_some()
            || self.over_group.is_some()
            || self.over_mtime.is_some()
    }

    /// Take the next bytes of the archive. Answers the bytes taken and what
    /// they made ready.
    pub fn feed<'a>(&mut self, input: &'a [u8]) -> Result<(usize, Event<'a>), Error> {
        let mut at = 0usize;
        loop {
            match self.st {
                St::End => return Ok((input.len(), Event::End)),
                St::Data => {
                    if self.left == 0 {
                        self.st = St::Skip;
                        self.left = self.pad;
                        self.pad = 0;
                        continue;
                    }
                    if at == input.len() {
                        return Ok((at, Event::Need));
                    }
                    let n = (input.len() - at).min(self.left.min(usize::MAX as u64) as usize);
                    self.left -= n as u64;
                    return Ok((at + n, Event::Data(&input[at..at + n])));
                }
                St::Skip => {
                    let n = (input.len() - at).min(self.left.min(usize::MAX as u64) as usize);
                    at += n;
                    self.left -= n as u64;
                    if self.left > 0 {
                        return Ok((at, Event::Need));
                    }
                    self.st = St::Header;
                }
                St::Long(into_link) => {
                    let n = (input.len() - at).min(self.left.min(usize::MAX as u64) as usize);
                    for &b in &input[at..at + n] {
                        let (buf, len) = if into_link {
                            (&mut self.link, &mut self.link_len)
                        } else {
                            (&mut self.name, &mut self.name_len)
                        };
                        if b == 0 {
                            // The name ends; what follows is its padding.
                            self.long_end = true;
                        }
                        if self.long_end {
                            continue;
                        }
                        if *len >= P {
                            return Err(Error::NameTooLong);
                        }
                        buf[*len] = b;
                        *len += 1;
                    }
                    at += n;
                    self.left -= n as u64;
                    if self.left > 0 {
                        return Ok((at, Event::Need));
                    }
                    self.st = St::Skip;
                    self.left = self.pad;
                }
                St::Pax => {
                    let n = (input.len() - at).min(self.left.min(usize::MAX as u64) as usize);
                    for i in 0..n {
                        self.pax_byte(input[at + i])?;
                    }
                    at += n;
                    self.left -= n as u64;
                    if self.left > 0 {
                        return Ok((at, Event::Need));
                    }
                    if self.px != Px::Len || self.rec_at != 0 {
                        return Err(Error::Pax);
                    }
                    self.st = St::Skip;
                    self.left = self.pad;
                }
                St::Header => {
                    let n = (input.len() - at).min(BLOCK - self.filled);
                    self.block[self.filled..self.filled + n].copy_from_slice(&input[at..at + n]);
                    self.filled += n;
                    at += n;
                    if self.filled < BLOCK {
                        return Ok((at, Event::Need));
                    }
                    self.filled = 0;
                    if self.block.iter().all(|&b| b == 0) {
                        self.zeros += 1;
                        if self.zeros == 2 {
                            self.st = St::End;
                            return Ok((at, Event::End));
                        }
                        continue;
                    }
                    if self.zeros != 0 {
                        return Err(Error::Zero);
                    }
                    if self.header()? {
                        return Ok((at, Event::Entry));
                    }
                }
            }
        }
    }

    /// Read the header in `block`: `true` for an entry the caller sees,
    /// `false` for metadata consumed here.
    fn header(&mut self) -> Result<bool, Error> {
        if !checksum_ok(&self.block) {
            return Err(Error::Checksum);
        }
        let b = &self.block;
        let size = octal_or_binary(&b[124..136])?;
        let pad = (BLOCK as u64 - size % BLOCK as u64) % BLOCK as u64;
        let flag = b[156];
        match flag {
            b'L' | b'K' => {
                let into_link = flag == b'K';
                if into_link {
                    self.link_len = 0;
                    self.over_link = true;
                } else {
                    self.name_len = 0;
                    self.over_name = true;
                }
                self.long_end = false;
                self.st = St::Long(into_link);
                self.left = size;
                self.pad = pad;
                return Ok(false);
            }
            b'x' | b'g' => {
                self.global = flag == b'g';
                self.px = Px::Len;
                self.rec_len = 0;
                self.rec_at = 0;
                self.st = St::Pax;
                self.left = size;
                self.pad = pad;
                return Ok(false);
            }
            b'S' | b'M' | b'V' => return Err(Error::Unsupported),
            _ => {}
        }
        let kind = match flag {
            b'0' | 0 | b'7' => Kind::File,
            b'1' => Kind::Hardlink,
            b'2' => Kind::Symlink,
            b'3' => Kind::Char,
            b'4' => Kind::Block,
            b'5' => Kind::Dir,
            b'6' => Kind::Fifo,
            _ => return Err(Error::Unsupported),
        };
        let mode = (octal_or_binary(&b[100..108])? & 0o7777) as u32;
        let user = octal_or_binary(&b[108..116])?;
        let group = octal_or_binary(&b[116..124])?;
        let mtime = octal_or_binary(&b[136..148])?;
        let posix = &b[257..263] == b"ustar\0";
        if !self.over_name {
            let name = cstr(&b[0..100]);
            let prefix = if posix { cstr(&b[345..500]) } else { &[][..] };
            let need = name.len()
                + if prefix.is_empty() {
                    0
                } else {
                    prefix.len() + 1
                };
            if need > P {
                return Err(Error::NameTooLong);
            }
            let mut n = 0;
            if !prefix.is_empty() {
                self.name[..prefix.len()].copy_from_slice(prefix);
                n = prefix.len();
                self.name[n] = b'/';
                n += 1;
            }
            self.name[n..n + name.len()].copy_from_slice(name);
            self.name_len = n + name.len();
        }
        if !self.over_link {
            let link = cstr(&b[157..257]);
            if link.len() > P {
                return Err(Error::NameTooLong);
            }
            self.link[..link.len()].copy_from_slice(link);
            self.link_len = link.len();
        }
        let size = self.over_size.unwrap_or(size);
        self.entry = Entry {
            kind,
            mode,
            user_id: self.over_user.unwrap_or(user),
            group_id: self.over_group.unwrap_or(group),
            mtime: self.over_mtime.unwrap_or(mtime as i64),
            size,
        };
        self.clear_overrides();
        self.st = St::Data;
        self.left = size;
        self.pad = (BLOCK as u64 - size % BLOCK as u64) % BLOCK as u64;
        Ok(true)
    }

    /// One byte of a pax record: `LEN KEY=VALUE\n`, `LEN` counting the
    /// whole record.
    fn pax_byte(&mut self, c: u8) -> Result<(), Error> {
        self.rec_at += 1;
        match self.px {
            Px::Len => match c {
                b'0'..=b'9' => {
                    self.rec_len = self
                        .rec_len
                        .checked_mul(10)
                        .and_then(|v| v.checked_add(u64::from(c - b'0')))
                        .ok_or(Error::Pax)?;
                }
                b' ' if self.rec_len > 0 => {
                    self.px = Px::Key;
                    self.key_len = 0;
                    self.key_long = false;
                }
                _ => return Err(Error::Pax),
            },
            Px::Key => {
                if c == b'=' {
                    self.value_starts()?;
                    self.px = Px::Value;
                } else if self.key_len < self.key.len() {
                    self.key[self.key_len] = c;
                    self.key_len += 1;
                } else {
                    self.key_long = true;
                }
            }
            Px::Value => {
                if self.rec_at == self.rec_len {
                    if c != b'\n' {
                        return Err(Error::Pax);
                    }
                    self.value_ends()?;
                    self.px = Px::Len;
                    self.rec_len = 0;
                    self.rec_at = 0;
                    return Ok(());
                }
                match self.pk {
                    Pk::None => {}
                    Pk::Path => {
                        if self.name_len >= P {
                            return Err(Error::NameTooLong);
                        }
                        self.name[self.name_len] = c;
                        self.name_len += 1;
                    }
                    Pk::Link => {
                        if self.link_len >= P {
                            return Err(Error::NameTooLong);
                        }
                        self.link[self.link_len] = c;
                        self.link_len += 1;
                    }
                    _ => {
                        if self.num_len >= self.num.len() {
                            return Err(Error::Pax);
                        }
                        self.num[self.num_len] = c;
                        self.num_len += 1;
                    }
                }
            }
        }
        if self.px != Px::Len && self.rec_at >= self.rec_len {
            return Err(Error::Pax);
        }
        Ok(())
    }

    fn value_starts(&mut self) -> Result<(), Error> {
        let key = &self.key[..self.key_len];
        self.pk = if self.key_long {
            Pk::None
        } else {
            match key {
                b"path" => Pk::Path,
                b"linkpath" => Pk::Link,
                b"size" => Pk::Size,
                // vocabulary-exempt-begin: the pax format's own key names, matched as bytes
                b"uid" => Pk::User,
                b"gid" => Pk::Group,
                // vocabulary-exempt-end
                b"mtime" => Pk::Mtime,
                _ => Pk::None,
            }
        };
        if !self.key_long && key.starts_with(b"GNU.sparse") {
            return Err(Error::Unsupported);
        }
        if self.pk == Pk::None {
            self.skipped += 1;
            return Ok(());
        }
        if self.global {
            return Err(Error::Unsupported);
        }
        match self.pk {
            Pk::Path => {
                self.name_len = 0;
                self.over_name = true;
            }
            Pk::Link => {
                self.link_len = 0;
                self.over_link = true;
            }
            _ => self.num_len = 0,
        }
        Ok(())
    }

    fn value_ends(&mut self) -> Result<(), Error> {
        let digits = &self.num[..self.num_len];
        let parse = |d: &[u8]| -> Result<u64, Error> {
            if d.is_empty() {
                return Err(Error::Pax);
            }
            let mut v: u64 = 0;
            for &c in d {
                if !c.is_ascii_digit() {
                    return Err(Error::Pax);
                }
                v = v
                    .checked_mul(10)
                    .and_then(|v| v.checked_add(u64::from(c - b'0')))
                    .ok_or(Error::Pax)?;
            }
            Ok(v)
        };
        match self.pk {
            Pk::Size => self.over_size = Some(parse(digits)?),
            Pk::User => self.over_user = Some(parse(digits)?),
            Pk::Group => self.over_group = Some(parse(digits)?),
            Pk::Mtime => {
                // Seconds, an optional fraction dropped; before the epoch is 0.
                let whole = match digits.iter().position(|&c| c == b'.') {
                    Some(i) => &digits[..i],
                    None => digits,
                };
                let (neg, whole) = match whole.split_first() {
                    Some((b'-', rest)) => (true, rest),
                    _ => (false, whole),
                };
                let v = parse(whole)?;
                self.over_mtime = Some(if neg {
                    0
                } else {
                    v.min(i64::MAX as u64) as i64
                });
            }
            _ => {}
        }
        self.pk = Pk::None;
        Ok(())
    }
}

/// Whether `b` holds a NUL byte. A plain scan: `<[u8]>::contains` lowers to
/// libcore's `memchr`, which a module does not link.
fn holds_nul(b: &[u8]) -> bool {
    let mut i = 0;
    while i < b.len() {
        if b[i] == 0 {
            return true;
        }
        i += 1;
    }
    false
}

/// Why [`clean_path`] refuses a name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathError {
    /// A `..` component: the name climbs.
    Escape,
    /// The cleaned name does not fit `dst`.
    TooLong,
    /// A NUL byte.
    Nul,
}

/// `src` as a relative name in `dst`: a leading `/` and `./`, empty and `.`
/// components dropped, components joined by one `/`. A `..` component is
/// refused, never resolved. Answers the cleaned length; 0 names the root.
pub fn clean_path(src: &[u8], dst: &mut [u8]) -> Result<usize, PathError> {
    let mut n = 0usize;
    for comp in src.split(|&b| b == b'/') {
        if comp.is_empty() || comp == b"." {
            continue;
        }
        if comp == b".." {
            return Err(PathError::Escape);
        }
        if holds_nul(comp) {
            return Err(PathError::Nul);
        }
        let need = comp.len() + usize::from(n > 0);
        if n + need > dst.len() {
            return Err(PathError::TooLong);
        }
        if n > 0 {
            dst[n] = b'/';
            n += 1;
        }
        dst[n..n + comp.len()].copy_from_slice(comp);
        n += comp.len();
    }
    Ok(n)
}
