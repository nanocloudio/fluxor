//! Provisioned params: the per-board values a graph names by key, the record
//! a board holds them in, and the reference a module's params carry in place
//! of each value.
//!
//! A module param written `${provision:<key>}` is not given a value when the
//! graph is built. The builder packs a **reference** in its place, and the
//! board's kernel resolves it from the **provisioning record** while it
//! merges the module's params, immediately before the module is constructed.
//! Keys are names, never module indexes, so one record serves every graph
//! whose references it answers, whatever their module order.
//!
//! ## The record
//!
//! ```text
//! [magic "FXPV" u32 LE][version u8 = 1][reserved u8 = 0][count u16 LE][body_len u32 LE]
//! count × [key_len u8][key][val_len u16 LE][value]
//! [crc32 of everything before it, u32 LE]
//! ```
//!
//! A key is `[a-z0-9._-]{1,48}` and appears once; a value is UTF-8. The
//! whole record is at most [`MAX_RECORD`] bytes, the flash sector an RP board
//! keeps it in, and may be followed by anything (the sector's erased tail).
//! A record that fails any check, its CRC-32 ([`crate::checksum`]) included,
//! is absent: [`Record::decode`] answers `None`.
//!
//! ## The reference
//!
//! A reference is one basic-section entry of the module's params TLV
//! ([`crate::params_tlv`]) under the reserved tag [`REF_TAG`]:
//!
//! ```text
//! off  size  field
//!   0    1   target     the param's own TLV tag (below REF_TAG)
//!   1    1   kind       KIND_U8 | KIND_U16 | KIND_U32 | KIND_STR | KIND_STR_CHUNKED | KIND_PEM_CERTS
//!   2    1   key_len    1..=MAX_KEY
//!   3    1   label_len  the label's bytes
//!   4    4   min        u32 LE, inclusive
//!   8    4   max        u32 LE, inclusive
//!  12    k   key
//! 12+k   l   label      `<module>.<param>`, named in the kernel's log
//! ```
//!
//! [`resolve`] writes each reference out as its param's entries, the way an
//! env bind is written ([`crate::graph::env_bind`], whose kinds these are):
//! an integer kind's value (decimal, `0x` hex, `true`/`false`) LE in its
//! width; a string as one entry (`KIND_STR`, at most 255 bytes) or 255-byte
//! chunks under the one tag (`KIND_STR_CHUNKED`); an empty string as no
//! entry. `KIND_PEM_CERTS` takes one or more PEM `CERTIFICATE` blocks and
//! writes their DER, concatenated, as one extended entry
//! (`[target][0x00][len u16 BE][der]`) after the basic section's
//! terminator: where the builder puts a certificate bundle it embeds from a
//! file. `min`/`max` bound an integer's value, a string's bytes and the
//! DER's bytes. A value outside them, or one its kind cannot hold, is
//! [`Unresolved::Malformed`]; a key the record lacks, or no record, is
//! [`Unresolved::Missing`]. Either way the module is not constructed.

use crate::checksum::crc32;
use crate::graph::env_bind::{self, KIND_STR, KIND_STR_CHUNKED, KIND_U16, KIND_U32, KIND_U8};
use crate::params_tlv::{self, TLV_END, TLV_MAGIC};

/// `"FXPV"`, little-endian.
pub const MAGIC: u32 = u32::from_le_bytes(*b"FXPV");
/// The record's version. There is one.
pub const VERSION: u8 = 1;
/// Bytes before the body: magic, version, reserved, count, body length.
pub const HEAD_LEN: usize = 12;
/// Bytes of the trailing CRC.
pub const CRC_LEN: usize = 4;
/// The longest record: the 4 KiB flash sector an RP board keeps it in.
pub const MAX_RECORD: usize = 4096;
/// The longest key.
pub const MAX_KEY: usize = 48;
/// The longest value an entry's length can state.
pub const MAX_VALUE: usize = u16::MAX as usize;

/// The params TLV tag of a reference: reserved, below the env bind record's
/// ([`env_bind::BIND_TAG`]) and above every module param's.
pub const REF_TAG: u8 = 0xEC;
/// Bytes of a reference before its key.
pub const REF_HEAD: usize = 12;
/// A reference's value is PEM certificates, written as their DER in one
/// extended entry.
pub const KIND_PEM_CERTS: u8 = 7;

/// The placeholder a graph writes for a provisioned value:
/// `${provision:<key>}`.
pub const PLACEHOLDER_OPEN: &str = "${provision:";

/// The key a `${provision:<key>}` placeholder names, when `s` is exactly
/// one; `None` for any other text (the key is not checked: see
/// [`valid_key`]).
#[must_use]
pub fn placeholder_key(s: &str) -> Option<&str> {
    s.strip_prefix(PLACEHOLDER_OPEN)?.strip_suffix('}')
}

/// Whether `key` is a key: `[a-z0-9._-]{1,48}`.
#[must_use]
pub fn valid_key(key: &[u8]) -> bool {
    !key.is_empty()
        && key.len() <= MAX_KEY
        && key.iter().all(|&b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

// ── The record ──────────────────────────────────────────────────────────

/// Why a record could not be written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordError {
    /// A key outside `[a-z0-9._-]{1,48}`, named twice, or more than a `u16`
    /// of entries.
    BadKey,
    /// A value that is not UTF-8 or is longer than [`MAX_VALUE`].
    BadValue,
    /// The record would exceed [`MAX_RECORD`] or the output buffer.
    TooBig,
}

/// A record that decoded: its entries, checked, in the order written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record<'a> {
    count: u16,
    body: &'a [u8],
}

impl<'a> Record<'a> {
    /// Read the record at the start of `bytes`. `None` when there is none
    /// there: a wrong magic or version, a length past `bytes` or
    /// [`MAX_RECORD`], a CRC that does not match, or an entry that breaks
    /// the format (a bad or repeated key, a value that is not UTF-8, a count
    /// that disagrees with the body).
    #[must_use]
    pub fn decode(bytes: &'a [u8]) -> Option<Record<'a>> {
        let head = bytes.get(..HEAD_LEN)?;
        if u32::from_le_bytes([head[0], head[1], head[2], head[3]]) != MAGIC || head[4] != VERSION {
            return None;
        }
        let count = u16::from_le_bytes([head[6], head[7]]);
        let body_len = u32::from_le_bytes([head[8], head[9], head[10], head[11]]) as usize;
        let total = HEAD_LEN.checked_add(body_len)?.checked_add(CRC_LEN)?;
        if total > MAX_RECORD {
            return None;
        }
        let signed = bytes.get(..HEAD_LEN + body_len)?;
        let crc = bytes.get(HEAD_LEN + body_len..total)?;
        if crc32(signed) != u32::from_le_bytes([crc[0], crc[1], crc[2], crc[3]]) {
            return None;
        }
        let r = Record {
            count,
            body: &signed[HEAD_LEN..],
        };
        // Every entry well formed, the count exact, no key twice.
        let mut walk = r.walk();
        let mut n = 0u16;
        while let Some(e) = walk.next_entry() {
            let (k, v) = e?;
            if !valid_key(k) || core::str::from_utf8(v).is_err() {
                return None;
            }
            if r.entries()
                .take(usize::from(n))
                .any(|(earlier, _)| earlier == k)
            {
                return None;
            }
            n = n.checked_add(1)?;
        }
        if n != count || walk.at != r.body.len() {
            return None;
        }
        Some(r)
    }

    /// How many entries the record holds.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.count as usize
    }

    /// Whether the record holds no entry.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// The value of `key`.
    #[must_use]
    pub fn get(&self, key: &[u8]) -> Option<&'a [u8]> {
        self.entries().find(|(k, _)| *k == key).map(|(_, v)| v)
    }

    /// The entries, `(key, value)`, in the order written.
    pub fn entries(&self) -> impl Iterator<Item = (&'a [u8], &'a [u8])> + 'a {
        let mut walk = self.walk();
        core::iter::from_fn(move || walk.next_entry().and_then(Option::from))
    }

    fn walk(&self) -> Walk<'a> {
        Walk {
            body: self.body,
            at: 0,
        }
    }
}

/// A walk over a record's body.
struct Walk<'a> {
    body: &'a [u8],
    at: usize,
}

impl<'a> Walk<'a> {
    /// The next entry: `None` at the body's end, `Some(None)` at an entry
    /// that runs past it.
    #[allow(
        clippy::option_option,
        reason = "the end of the body and an entry that breaks it are different answers"
    )]
    fn next_entry(&mut self) -> Option<Option<(&'a [u8], &'a [u8])>> {
        if self.at >= self.body.len() {
            return None;
        }
        match self.entry_at(self.at) {
            Some((k, v, next)) => {
                self.at = next;
                Some(Some((k, v)))
            }
            None => {
                self.at = self.body.len();
                Some(None)
            }
        }
    }

    /// The entry at `at`, `(key, value, next)`: `None` when it runs past
    /// the body.
    fn entry_at(&self, at: usize) -> Option<(&'a [u8], &'a [u8], usize)> {
        let body = self.body;
        let klen = usize::from(*body.get(at)?);
        let k = body.get(at + 1..at + 1 + klen)?;
        let vat = at + 1 + klen;
        let vlen = usize::from(u16::from_le_bytes([*body.get(vat)?, *body.get(vat + 1)?]));
        let v = body.get(vat + 2..vat + 2 + vlen)?;
        Some((k, v, vat + 2 + vlen))
    }
}

/// The bytes a record of `entries` takes.
#[must_use]
pub fn encoded_len<'e>(entries: impl IntoIterator<Item = (&'e [u8], &'e [u8])>) -> usize {
    HEAD_LEN
        + entries
            .into_iter()
            .map(|(k, v)| 1 + k.len() + 2 + v.len())
            .sum::<usize>()
        + CRC_LEN
}

/// Write a record of `entries`, in their order, into `out`. The length
/// written.
///
/// # Errors
/// [`RecordError`]: a bad or repeated key, a value that is not UTF-8 or too
/// long, or a record past [`MAX_RECORD`] or `out`.
pub fn encode_into(entries: &[(&[u8], &[u8])], out: &mut [u8]) -> Result<usize, RecordError> {
    let count = u16::try_from(entries.len()).map_err(|_| RecordError::BadKey)?;
    for (i, (k, v)) in entries.iter().enumerate() {
        if !valid_key(k) || entries[..i].iter().any(|(earlier, _)| earlier == k) {
            return Err(RecordError::BadKey);
        }
        if v.len() > MAX_VALUE || core::str::from_utf8(v).is_err() {
            return Err(RecordError::BadValue);
        }
    }
    let total = encoded_len(entries.iter().copied());
    if total > MAX_RECORD || total > out.len() {
        return Err(RecordError::TooBig);
    }
    let body_len = (total - HEAD_LEN - CRC_LEN) as u32;
    out[..4].copy_from_slice(&MAGIC.to_le_bytes());
    out[4] = VERSION;
    out[5] = 0;
    out[6..8].copy_from_slice(&count.to_le_bytes());
    out[8..12].copy_from_slice(&body_len.to_le_bytes());
    let mut at = HEAD_LEN;
    for (k, v) in entries {
        out[at] = k.len() as u8;
        out[at + 1..at + 1 + k.len()].copy_from_slice(k);
        at += 1 + k.len();
        out[at..at + 2].copy_from_slice(&(v.len() as u16).to_le_bytes());
        out[at + 2..at + 2 + v.len()].copy_from_slice(v);
        at += 2 + v.len();
    }
    let crc = crc32(&out[..at]);
    out[at..at + CRC_LEN].copy_from_slice(&crc.to_le_bytes());
    Ok(at + CRC_LEN)
}

/// A record of `entries`, in their order.
///
/// # Errors
/// As [`encode_into`].
#[cfg(feature = "alloc")]
pub fn encode(entries: &[(&[u8], &[u8])]) -> Result<alloc::vec::Vec<u8>, RecordError> {
    let mut out = alloc::vec![0u8; encoded_len(entries.iter().copied()).min(MAX_RECORD + 1)];
    let n = encode_into(entries, &mut out)?;
    out.truncate(n);
    Ok(out)
}

// ── The reference ───────────────────────────────────────────────────────

/// One reference a module's params carry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ref<'a> {
    /// The param's own TLV tag.
    pub target: u8,
    /// How the value is written: one of the `KIND_*`.
    pub kind: u8,
    /// Inclusive bounds: an integer's value, a string's or the DER's bytes.
    pub min: u32,
    pub max: u32,
    pub key: &'a [u8],
    /// `<module>.<param>`.
    pub label: &'a [u8],
}

impl<'a> Ref<'a> {
    /// Read a reference entry's value. `None` for one that breaks the
    /// layout: a target at or past [`REF_TAG`], an unknown kind, a key that
    /// is not one, lengths that disagree with the entry, `min > max`.
    #[must_use]
    pub fn decode(v: &'a [u8]) -> Option<Ref<'a>> {
        let head = v.get(..REF_HEAD)?;
        let (target, kind) = (head[0], head[1]);
        let (klen, llen) = (usize::from(head[2]), usize::from(head[3]));
        let min = u32::from_le_bytes([head[4], head[5], head[6], head[7]]);
        let max = u32::from_le_bytes([head[8], head[9], head[10], head[11]]);
        let known = matches!(
            kind,
            KIND_U8 | KIND_U16 | KIND_U32 | KIND_STR | KIND_STR_CHUNKED | KIND_PEM_CERTS
        );
        if target >= REF_TAG || !known || min > max || v.len() != REF_HEAD + klen + llen {
            return None;
        }
        let key = &v[REF_HEAD..REF_HEAD + klen];
        if !valid_key(key) {
            return None;
        }
        Some(Ref {
            target,
            kind,
            min,
            max,
            key,
            label: &v[REF_HEAD + klen..],
        })
    }

    /// The entry value this reference packs as: the layout above, the label
    /// cut to fit one basic entry. `None` for a key that is not one.
    #[cfg(feature = "alloc")]
    #[must_use]
    pub fn encode(&self) -> Option<alloc::vec::Vec<u8>> {
        if !valid_key(self.key) || self.target >= REF_TAG {
            return None;
        }
        let room = usize::from(u8::MAX) - REF_HEAD - self.key.len();
        let label = &self.label[..self.label.len().min(room)];
        let mut v = alloc::vec::Vec::with_capacity(REF_HEAD + self.key.len() + label.len());
        v.extend_from_slice(&[
            self.target,
            self.kind,
            self.key.len() as u8,
            label.len() as u8,
        ]);
        v.extend_from_slice(&self.min.to_le_bytes());
        v.extend_from_slice(&self.max.to_le_bytes());
        v.extend_from_slice(self.key);
        v.extend_from_slice(label);
        Some(v)
    }
}

/// Whether a module's params carry a reference.
#[must_use]
pub fn has_refs(params: &[u8]) -> bool {
    params_tlv::entries(params).any(|(tag, _)| tag == REF_TAG)
}

/// The references a module's params carry, in order; `None` for an entry
/// under [`REF_TAG`] that is not one.
pub fn refs(params: &[u8]) -> impl Iterator<Item = Option<Ref<'_>>> + '_ {
    params_tlv::entries(params)
        .filter(|&(tag, _)| tag == REF_TAG)
        .map(|(_, v)| Ref::decode(v))
}

/// Why a module's references could not be resolved. The module is not
/// constructed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unresolved<'p> {
    /// The record holds no value for the key, or there is no record.
    Missing { key: &'p [u8], label: &'p [u8] },
    /// The value is not one the param takes: not a number of its width,
    /// outside its bounds, longer than one entry, no PEM certificate.
    Malformed { key: &'p [u8], label: &'p [u8] },
    /// A reference that breaks its layout, or params with no terminator: not
    /// an image the tools built.
    BadReference,
    /// The resolved params do not fit the output.
    TooBig,
}

/// The most bytes [`resolve`] writes for `params` against `record`: what to
/// size its output to.
#[must_use]
pub fn resolved_bound(params: &[u8], record: Option<&Record<'_>>) -> usize {
    let values: usize = refs(params)
        .flatten()
        .map(|r| {
            let n = record.and_then(|rec| rec.get(r.key)).map_or(0, <[u8]>::len);
            // Each 255-byte chunk's two-byte entry head, or the extended
            // entry's four; an integer's width is under its text's.
            n + 2 * (n / usize::from(u8::MAX) + 1) + 4
        })
        .sum();
    params.len() + values
}

/// Write `params` into `out` with every reference replaced by its param's
/// entries, from `record`. The length written.
///
/// Params with no reference are copied as they are.
///
/// # Errors
/// [`Unresolved`]: the first reference that cannot be resolved, a reference
/// or params that break their layout, or an output too small.
pub fn resolve<'p>(
    params: &'p [u8],
    record: Option<&Record<'_>>,
    out: &mut [u8],
) -> Result<usize, Unresolved<'p>> {
    let mut o = Out { buf: out, at: 0 };
    if !has_refs(params) {
        o.put(params)?;
        return Ok(o.at);
    }
    let mut walk = params_tlv::entries(params);
    let start = walk.offset();
    o.put(&params[..start])?;
    let payload_at = o.at;
    for (tag, val) in &mut walk {
        if tag == REF_TAG {
            let r = Ref::decode(val).ok_or(Unresolved::BadReference)?;
            if r.kind != KIND_PEM_CERTS {
                emit(&r, value_of(&r, record)?, &mut o)?;
            }
        } else {
            o.put(&[tag, val.len() as u8])?;
            o.put(val)?;
        }
    }
    let pos = walk.offset();
    if pos + 2 > params.len() || params[pos] != TLV_END {
        return Err(Unresolved::BadReference);
    }
    let end_at = o.at + 2;
    o.put(&params[pos..])?;
    if start == 4 && params.first() == Some(&TLV_MAGIC) {
        let n = u16::try_from(end_at - payload_at).unwrap_or(u16::MAX);
        o.buf[2..4].copy_from_slice(&n.to_le_bytes());
    }
    // Certificates after the terminator, each as one extended entry.
    for r in refs(params) {
        let r = r.ok_or(Unresolved::BadReference)?;
        if r.kind == KIND_PEM_CERTS {
            let pem = value_of(&r, record)?;
            let malformed = Unresolved::Malformed {
                key: r.key,
                label: r.label,
            };
            let head = o.at;
            o.put(&[r.target, 0, 0, 0])?;
            let room = o.buf.get_mut(o.at..).ok_or(Unresolved::TooBig)?;
            let n = pem_certs_to_der(pem, room).ok_or(if room.len() < pem.len() {
                Unresolved::TooBig
            } else {
                malformed
            })?;
            if n < r.min as usize || n > r.max as usize || n > usize::from(u16::MAX) {
                return Err(malformed);
            }
            o.buf[head + 2..head + 4].copy_from_slice(&(n as u16).to_be_bytes());
            o.at += n;
        }
    }
    Ok(o.at)
}

/// The value the record holds for `r`.
fn value_of<'p, 'r>(r: &Ref<'p>, record: Option<&Record<'r>>) -> Result<&'r [u8], Unresolved<'p>> {
    record
        .and_then(|rec| rec.get(r.key))
        .ok_or(Unresolved::Missing {
            key: r.key,
            label: r.label,
        })
}

/// Write one resolved reference as its param's entries.
fn emit<'p>(r: &Ref<'p>, v: &[u8], o: &mut Out<'_>) -> Result<(), Unresolved<'p>> {
    let malformed = Unresolved::Malformed {
        key: r.key,
        label: r.label,
    };
    let within = |n: u64| n >= u64::from(r.min) && n <= u64::from(r.max);
    let width = match r.kind {
        KIND_U8 => 1,
        KIND_U16 => 2,
        KIND_U32 => 4,
        _ => 0,
    };
    if width != 0 {
        let n = env_bind::parse_int(v).ok_or(malformed)?;
        if n >> (8 * width) != 0 || !within(n) {
            return Err(malformed);
        }
        return o.entries(r.target, &n.to_le_bytes()[..width]);
    }
    if (r.kind == KIND_STR && v.len() > usize::from(u8::MAX)) || !within(v.len() as u64) {
        return Err(malformed);
    }
    o.entries(r.target, v)
}

/// A bounded writer.
struct Out<'a> {
    buf: &'a mut [u8],
    at: usize,
}

impl Out<'_> {
    fn put<'p>(&mut self, b: &[u8]) -> Result<(), Unresolved<'p>> {
        let end = self.at.checked_add(b.len()).ok_or(Unresolved::TooBig)?;
        self.buf
            .get_mut(self.at..end)
            .ok_or(Unresolved::TooBig)?
            .copy_from_slice(b);
        self.at = end;
        Ok(())
    }

    /// One params entry, or several 255-byte ones under `tag`; none for an
    /// empty value.
    fn entries<'p>(&mut self, tag: u8, v: &[u8]) -> Result<(), Unresolved<'p>> {
        for chunk in v.chunks(usize::from(u8::MAX)) {
            self.put(&[tag, chunk.len() as u8])?;
            self.put(chunk)?;
        }
        Ok(())
    }
}

// ── PEM ─────────────────────────────────────────────────────────────────

const PEM_BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
const PEM_END: &[u8] = b"-----END CERTIFICATE-----";

/// The DER of every PEM `CERTIFICATE` block in `pem`, concatenated into
/// `out`. The length written; `None` when there is no block, a block is not
/// closed or not base64, or `out` is too small. Text outside the blocks is
/// ignored.
#[must_use]
pub fn pem_certs_to_der(pem: &[u8], out: &mut [u8]) -> Option<usize> {
    let mut at = 0usize;
    let mut rest = pem;
    let mut blocks = 0usize;
    while let Some(b) = find(rest, PEM_BEGIN) {
        let body = &rest[b + PEM_BEGIN.len()..];
        let e = find(body, PEM_END)?;
        at += base64_decode(&body[..e], out.get_mut(at..)?)?;
        rest = &body[e + PEM_END.len()..];
        blocks += 1;
    }
    (blocks > 0).then_some(at)
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// One base64 character's six bits.
fn sextet(c: u8) -> Option<u32> {
    Some(u32::from(match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => return None,
    }))
}

/// Decode standard base64 with padding, whitespace ignored, into `out`.
fn base64_decode(text: &[u8], out: &mut [u8]) -> Option<usize> {
    let mut acc = 0u32;
    let mut bits = 0u32;
    let mut at = 0usize;
    let mut pad = 0usize;
    let mut chars = 0usize;
    for &c in text {
        if c.is_ascii_whitespace() {
            continue;
        }
        chars += 1;
        if c == b'=' {
            pad += 1;
            continue;
        }
        if pad != 0 {
            return None; // data after padding
        }
        acc = (acc << 6) | sextet(c)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            *out.get_mut(at)? = (acc >> bits) as u8;
            at += 1;
        }
    }
    (chars.is_multiple_of(4) && pad <= 2 && at > 0).then_some(at)
}
