//! Provisioned params: the per-node values a graph names by key, the record
//! a node holds them in, and the reference a module's params carry in place
//! of each value.
//!
//! A module param written `${provision:<key>}` (or `{provision: <key>,
//! default: <value>}`) is not given its value when the graph is built. The
//! builder packs a **reference** in its place, and the node's kernel
//! resolves it from the **provisioning record** while it merges the
//! module's params, immediately before the module is constructed. Keys are
//! names, never module indexes, so one record serves every graph whose
//! references it answers, whatever their module order.
//!
//! ## The record
//!
//! ```text
//! [magic "FXPV" u32 LE][version u8 = 1][reserved u8 = 0][count u16 LE][body_len u32 LE]
//! count × [key_len u8][key][val_len u16 LE][value]
//! [crc32 of everything before it, u32 LE]
//! ```
//!
//! A key is `[a-z0-9._-]{1,48}` and appears once. A value is bytes: text for
//! a number, a string, a list of numbers or certificates, the bytes
//! themselves for a blob. A record is as long as its image allows: the
//! image declares the most bytes its keys can take ([`record_bound`]), and
//! a reader hands [`Record::decode`] no more than that. The record may be
//! followed by anything (an erased flash tail). A record that fails any
//! check, its CRC-32 ([`crate::checksum`]) included, is absent:
//! [`Record::decode`] answers `None`.
//!
//! ## The reference
//!
//! A reference is one basic-section entry of the module's params TLV
//! ([`crate::params_tlv`]) under the reserved tag [`REF_TAG`]:
//!
//! ```text
//! off  size  field
//!   0    1   target     the param's own TLV tag (below REF_TAG)
//!   1    1   kind       a KIND_*, with FLAG_DEFAULT when the param has a default
//!   2    1   key_len    1..=MAX_KEY
//!   3    1   label_len  the label's bytes
//!   4    4   min        u32 LE, inclusive
//!   8    4   max        u32 LE, inclusive
//!  12    k   key
//! 12+k   l   label      `<module>.<param>`, named in the kernel's log
//! 12+k+l c   choices    KIND_ENUM only: count × [value u8][name_len u8][name]
//! ```
//!
//! A reference without [`FLAG_DEFAULT`] is **required**: a record without
//! its key refuses the graph. With it, the params also carry the param's
//! default as its own entries, packed as any value of the param is; a record
//! holding the key replaces them, a record without it leaves them.
//!
//! [`resolve`] writes each reference out as its param's entries, the way an
//! env bind is written ([`crate::graph::env_bind`], whose kinds the scalar
//! ones are): an integer kind's value (decimal, `0x` hex, `true`/`false`)
//! LE in its width; a string as one entry (`KIND_STR`, at most 255 bytes) or
//! 255-byte chunks under the one tag (`KIND_STR_CHUNKED`); an empty string
//! as no entry; a list of integers (`KIND_U16_ARRAY`, separated by commas
//! or spaces, at most [`MAX_ARRAY`]) as one entry of u16 LE; a blob
//! (`KIND_BLOB`) as a blob param is packed, its first chunk opened by its
//! u16 LE length. An enum (`KIND_ENUM`) takes one of the names its
//! reference's choices list, exactly, and is written as that choice's value,
//! one byte: a name it does not list, or a number, is a value it cannot take.
//! The choices are the enum's names the graph allows the param, so the
//! kernel needs no enum table of its own. `KIND_PEM_CERTS` takes one or more PEM `CERTIFICATE`
//! blocks and writes their DER, concatenated, as one extended entry
//! (`[target][0x00][len u16 BE][der]`) after the basic section's terminator:
//! where the builder puts a certificate bundle it embeds from a file.
//! `min`/`max` (0 for an enum) bound an integer's value, a string's, blob's or the DER's
//! bytes, a list's elements. A value outside them, or one its kind cannot
//! hold, is [`Unresolved::Malformed`]; a required key the record lacks, or
//! no record, is [`Unresolved::Missing`]. [`check`] reaches the same verdict
//! without writing, so a node leaves a module out of its graph before it
//! constructs any of that module.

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
/// The longest key.
pub const MAX_KEY: usize = 48;
/// The longest value an entry's length can state.
pub const MAX_VALUE: usize = u16::MAX as usize;

/// The params TLV tag of a reference: reserved, below the env bind record's
/// ([`env_bind::BIND_TAG`]) and above every module param's.
pub const REF_TAG: u8 = 0xEC;
/// Bytes of a reference before its key.
pub const REF_HEAD: usize = 12;
/// A reference's value is a list of integers, written as one entry of u16
/// LE.
pub const KIND_U16_ARRAY: u8 = 4;
/// A reference's value is a blob's bytes, written as a blob param is.
pub const KIND_BLOB: u8 = 5;
/// A reference's value is PEM certificates, written as their DER in one
/// extended entry.
pub const KIND_PEM_CERTS: u8 = 7;
/// A reference's value is an enum's name, one of its choices, written as
/// that choice's value in one byte.
pub const KIND_ENUM: u8 = 8;
/// Set in a reference's kind byte: the params carry the param's default.
pub const FLAG_DEFAULT: u8 = 0x80;
/// The most elements a provisioned list holds: one entry's worth of u16.
pub const MAX_ARRAY: usize = u8::MAX as usize / 2;

/// The longest text of an integer a record need hold: a `u32` in decimal or
/// `0x` hex.
const INT_TEXT: usize = 10;
/// The longest text of one list element and its separator: `0xffff,`.
const ARRAY_ITEM_TEXT: usize = 7;
/// Bytes of a blob's first chunk taken by its length.
const BLOB_HEAD: usize = 2;

/// The placeholder a graph writes for a required provisioned value:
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
    /// A value longer than [`MAX_VALUE`].
    BadValue,
    /// The record would exceed the output buffer.
    TooBig,
}

/// A record that decoded: its entries, checked, in the order written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record<'a> {
    count: u16,
    body: &'a [u8],
}

impl<'a> Record<'a> {
    /// Read the record at the start of `bytes`, which holds no more than
    /// the record may take. `None` when there is none there: a wrong magic
    /// or version, a length past `bytes`, a CRC that does not match, or an
    /// entry that breaks the format (a bad or repeated key, a count that
    /// disagrees with the body).
    #[must_use]
    pub fn decode(bytes: &'a [u8]) -> Option<Record<'a>> {
        let head = bytes.get(..HEAD_LEN)?;
        if u32::from_le_bytes([head[0], head[1], head[2], head[3]]) != MAGIC || head[4] != VERSION {
            return None;
        }
        let count = u16::from_le_bytes([head[6], head[7]]);
        let body_len =
            usize::try_from(u32::from_le_bytes([head[8], head[9], head[10], head[11]])).ok()?;
        let signed_len = HEAD_LEN.checked_add(body_len)?;
        let total = signed_len.checked_add(CRC_LEN)?;
        let signed = bytes.get(..signed_len)?;
        let crc = bytes.get(signed_len..total)?;
        if crc32(signed) != u32::from_le_bytes([crc[0], crc[1], crc[2], crc[3]]) {
            return None;
        }
        let r = Record {
            count,
            body: signed.get(HEAD_LEN..)?,
        };
        // Every entry well formed, the count exact, no key twice.
        let mut walk = r.walk();
        let mut n = 0u16;
        while let Some(e) = walk.next_entry() {
            let (k, _) = e?;
            if !valid_key(k) {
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

    /// The bytes the record takes, header and CRC included.
    #[must_use]
    pub const fn encoded_len(&self) -> usize {
        HEAD_LEN + self.body.len() + CRC_LEN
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
/// [`RecordError`]: a bad or repeated key, a value too long for an entry, or
/// a record past `out`.
pub fn encode_into(entries: &[(&[u8], &[u8])], out: &mut [u8]) -> Result<usize, RecordError> {
    let count = u16::try_from(entries.len()).map_err(|_| RecordError::BadKey)?;
    for (i, (k, v)) in entries.iter().enumerate() {
        if !valid_key(k) || entries[..i].iter().any(|(earlier, _)| earlier == k) {
            return Err(RecordError::BadKey);
        }
        if v.len() > MAX_VALUE {
            return Err(RecordError::BadValue);
        }
    }
    let total = encoded_len(entries.iter().copied());
    let body_len = u32::try_from(total - HEAD_LEN - CRC_LEN).map_err(|_| RecordError::TooBig)?;
    if total > out.len() {
        return Err(RecordError::TooBig);
    }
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
    let mut out = alloc::vec![0u8; encoded_len(entries.iter().copied())];
    let n = encode_into(entries, &mut out)?;
    out.truncate(n);
    Ok(out)
}

/// The most bytes a record answering `refs` takes: the header and CRC, and
/// one entry per key at the longest value any reference to it takes
/// ([`Ref::value_bound`]). What an image declares its record may hold; 0
/// for no reference, an image that takes no record.
#[must_use]
pub fn record_bound(refs: &[Ref<'_>]) -> usize {
    if refs.is_empty() {
        return 0;
    }
    let mut total = HEAD_LEN + CRC_LEN;
    for (i, r) in refs.iter().enumerate() {
        if refs[..i].iter().any(|earlier| earlier.key == r.key) {
            continue;
        }
        let value = refs
            .iter()
            .filter(|other| other.key == r.key)
            .map(Ref::value_bound)
            .max()
            .unwrap_or(0);
        total += 1 + r.key.len() + 2 + value;
    }
    total
}

// ── The reference ───────────────────────────────────────────────────────

/// One reference a module's params carry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ref<'a> {
    /// The param's own TLV tag.
    pub target: u8,
    /// How the value is written: one of the `KIND_*`.
    pub kind: u8,
    /// The params carry the param's default; without one the key is
    /// required.
    pub has_default: bool,
    /// Inclusive bounds: an integer's value, a string's, blob's or the
    /// DER's bytes, a list's elements.
    pub min: u32,
    pub max: u32,
    pub key: &'a [u8],
    /// `<module>.<param>`.
    pub label: &'a [u8],
    /// [`KIND_ENUM`]: the names the param takes and their values, `count ×
    /// [value u8][name_len u8][name]`, at least one, no name twice; empty
    /// for every other kind.
    pub choices: &'a [u8],
}

/// The `(value, name)` pairs of a choice table; `None` for a table that
/// breaks its layout: a length past its end, an empty name, a name twice.
fn choice_pairs(table: &[u8]) -> Option<impl Iterator<Item = (u8, &[u8])> + '_> {
    let mut at = 0;
    let mut n = 0usize;
    while at < table.len() {
        let len = usize::from(*table.get(at + 1)?);
        let name = table.get(at + 2..at + 2 + len)?;
        if name.is_empty() {
            return None;
        }
        let dup = Choices { table, at: 0 }
            .take(n)
            .any(|(_, seen)| seen == name);
        if dup {
            return None;
        }
        at += 2 + len;
        n += 1;
    }
    (n > 0).then_some(Choices { table, at: 0 })
}

/// Walks a choice table [`choice_pairs`] checked.
struct Choices<'a> {
    table: &'a [u8],
    at: usize,
}

impl<'a> Iterator for Choices<'a> {
    type Item = (u8, &'a [u8]);
    fn next(&mut self) -> Option<(u8, &'a [u8])> {
        let value = *self.table.get(self.at)?;
        let len = usize::from(*self.table.get(self.at + 1)?);
        let name = self.table.get(self.at + 2..self.at + 2 + len)?;
        self.at += 2 + len;
        Some((value, name))
    }
}

impl<'a> Ref<'a> {
    /// Read a reference entry's value. `None` for one that breaks the
    /// layout: a target at or past [`REF_TAG`], an unknown kind, a default
    /// for certificates (which have none), a key that is not one, lengths
    /// that disagree with the entry, `min > max`.
    #[must_use]
    pub fn decode(v: &'a [u8]) -> Option<Ref<'a>> {
        let head = v.get(..REF_HEAD)?;
        let target = head[0];
        let has_default = head[1] & FLAG_DEFAULT != 0;
        let kind = head[1] & !FLAG_DEFAULT;
        let (klen, llen) = (usize::from(head[2]), usize::from(head[3]));
        let min = u32::from_le_bytes([head[4], head[5], head[6], head[7]]);
        let max = u32::from_le_bytes([head[8], head[9], head[10], head[11]]);
        let known = matches!(
            kind,
            KIND_U8
                | KIND_U16
                | KIND_U32
                | KIND_STR
                | KIND_STR_CHUNKED
                | KIND_U16_ARRAY
                | KIND_BLOB
                | KIND_PEM_CERTS
                | KIND_ENUM
        );
        let named = REF_HEAD + klen + llen;
        let sized = if kind == KIND_ENUM {
            v.len() > named
        } else {
            v.len() == named
        };
        if target >= REF_TAG
            || !known
            || (has_default && kind == KIND_PEM_CERTS)
            || min > max
            || !sized
        {
            return None;
        }
        let key = v.get(REF_HEAD..REF_HEAD + klen)?;
        if !valid_key(key) {
            return None;
        }
        let choices = v.get(named..)?;
        if kind == KIND_ENUM && choice_pairs(choices).is_none() {
            return None;
        }
        Some(Ref {
            target,
            kind,
            has_default,
            min,
            max,
            key,
            label: v.get(REF_HEAD + klen..named)?,
            choices,
        })
    }

    /// The value of the choice named `name`; `None` for a name the
    /// reference does not list, or a reference that is not an enum's.
    #[must_use]
    pub fn choice(&self, name: &[u8]) -> Option<u8> {
        if self.kind != KIND_ENUM {
            return None;
        }
        choice_pairs(self.choices)?.find_map(|(value, n)| (n == name).then_some(value))
    }

    /// The names an enum's reference lists, in order; none for any other
    /// kind.
    pub fn choice_names(&self) -> impl Iterator<Item = &'a [u8]> + 'a {
        let table = if self.kind == KIND_ENUM && choice_pairs(self.choices).is_some() {
            self.choices
        } else {
            &[]
        };
        Choices { table, at: 0 }.map(|(_, name)| name)
    }

    /// The entry value this reference packs as: the layout above, the label
    /// cut to fit one basic entry beside the key and choices. `None` for a
    /// key that is not one, a default for certificates, choices that break
    /// their layout or are given to another kind, or a key and choices past
    /// one entry.
    #[cfg(feature = "alloc")]
    #[must_use]
    pub fn encode(&self) -> Option<alloc::vec::Vec<u8>> {
        let choices_ok = if self.kind == KIND_ENUM {
            choice_pairs(self.choices).is_some()
        } else {
            self.choices.is_empty()
        };
        if !valid_key(self.key)
            || self.target >= REF_TAG
            || self.kind & FLAG_DEFAULT != 0
            || (self.has_default && self.kind == KIND_PEM_CERTS)
            || !choices_ok
        {
            return None;
        }
        let room =
            usize::from(u8::MAX).checked_sub(REF_HEAD + self.key.len() + self.choices.len())?;
        let label = &self.label[..self.label.len().min(room)];
        let kind = if self.has_default {
            self.kind | FLAG_DEFAULT
        } else {
            self.kind
        };
        let mut v = alloc::vec::Vec::with_capacity(
            REF_HEAD + self.key.len() + label.len() + self.choices.len(),
        );
        v.extend_from_slice(&[self.target, kind, self.key.len() as u8, label.len() as u8]);
        v.extend_from_slice(&self.min.to_le_bytes());
        v.extend_from_slice(&self.max.to_le_bytes());
        v.extend_from_slice(self.key);
        v.extend_from_slice(label);
        v.extend_from_slice(self.choices);
        Some(v)
    }

    /// The most bytes a record's value for this reference takes: an
    /// integer's longest text, a string's or blob's `max`, a list's longest
    /// text, the PEM text of `max` bytes of DER (base64, line breaks and one
    /// certificate's armour per 64 bytes of DER at most), an enum's longest
    /// name.
    #[must_use]
    pub fn value_bound(&self) -> usize {
        let max = usize::try_from(self.max).unwrap_or(MAX_VALUE);
        let n = match self.kind {
            KIND_U8 | KIND_U16 | KIND_U32 => INT_TEXT,
            KIND_ENUM => self.choice_names().map(<[u8]>::len).max().unwrap_or(0),
            KIND_STR => max.min(usize::from(u8::MAX)),
            KIND_U16_ARRAY => MAX_ARRAY * ARRAY_ITEM_TEXT,
            KIND_PEM_CERTS => max.saturating_mul(2).saturating_add(64),
            _ => max,
        };
        n.min(MAX_VALUE)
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

/// Why a module's references could not be resolved. A node refuses the
/// graph.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unresolved<'p> {
    /// The record holds no value for a required key, or there is no record.
    Missing { key: &'p [u8], label: &'p [u8] },
    /// The value is not one the param takes: not a number of its width,
    /// outside its bounds, longer than one entry, no PEM certificate, a name
    /// an enum's choices do not list.
    Malformed { key: &'p [u8], label: &'p [u8] },
    /// A reference that breaks its layout, or params with no terminator: not
    /// an image the tools built.
    BadReference,
    /// The resolved params do not fit the output.
    TooBig,
}

/// Whether `record` answers `r`: its value is one the param takes, or the
/// key is absent and the param has a default. What [`resolve`] would say of
/// `r`, without writing anything.
///
/// # Errors
/// [`Unresolved::Missing`] or [`Unresolved::Malformed`], naming the key and
/// the param.
pub fn check<'p>(r: &Ref<'p>, record: Option<&Record<'_>>) -> Result<(), Unresolved<'p>> {
    let Some(v) = record.and_then(|rec| rec.get(r.key)) else {
        return if r.has_default {
            Ok(())
        } else {
            Err(missing(r))
        };
    };
    if r.kind == KIND_PEM_CERTS {
        let n = pem_der(v, None).ok_or(malformed(r))?;
        return der_within(r, n);
    }
    emit(r, v, &mut Out::counter())
}

/// The most bytes [`resolve`] writes for `params` against `record`: what to
/// size its output to.
#[must_use]
pub fn resolved_bound(params: &[u8], record: Option<&Record<'_>>) -> usize {
    let values: usize = refs(params)
        .flatten()
        .map(|r| {
            let n = record.and_then(|rec| rec.get(r.key)).map_or(0, <[u8]>::len);
            // Each chunk's two-byte entry head, a blob's length, or the
            // extended entry's four; an integer's width is under its
            // text's plus four.
            n + 2 * (n / (usize::from(u8::MAX) - BLOB_HEAD) + 1) + BLOB_HEAD + 4
        })
        .sum();
    params.len() + values
}

/// Write `params` into `out` with every reference replaced by its param's
/// entries, from `record`. The length written.
///
/// A reference whose key the record lacks and whose param has a default
/// leaves the default's entries; one whose key the record holds replaces
/// them. Params with no reference are copied as they are.
///
/// # Errors
/// [`Unresolved`]: the first reference that cannot be resolved, a reference
/// or params that break their layout, or an output too small.
pub fn resolve<'p>(
    params: &'p [u8],
    record: Option<&Record<'_>>,
    out: &mut [u8],
) -> Result<usize, Unresolved<'p>> {
    let mut o = Out::new(out);
    if !has_refs(params) {
        o.put(params)?;
        return Ok(o.at);
    }
    let mut walk = params_tlv::entries(params);
    let start = walk.offset();
    o.put(params.get(..start).ok_or(Unresolved::BadReference)?)?;
    let payload_at = o.at;
    for (tag, val) in &mut walk {
        if tag == REF_TAG {
            let r = Ref::decode(val).ok_or(Unresolved::BadReference)?;
            if r.kind == KIND_PEM_CERTS {
                continue;
            }
            match record.and_then(|rec| rec.get(r.key)) {
                Some(v) => emit(&r, v, &mut o)?,
                None if r.has_default => {}
                None => return Err(missing(&r)),
            }
        } else if !replaced(params, tag, record) {
            o.put(&[tag, val.len() as u8])?;
            o.put(val)?;
        }
    }
    let pos = walk.offset();
    if params.get(pos) != Some(&TLV_END) || pos + 2 > params.len() {
        return Err(Unresolved::BadReference);
    }
    let end_at = o.at + 2;
    o.put(params.get(pos..).ok_or(Unresolved::BadReference)?)?;
    if start == 4 && params.first() == Some(&TLV_MAGIC) {
        let n = u16::try_from(end_at - payload_at).unwrap_or(u16::MAX);
        o.write_at(2, &n.to_le_bytes())?;
    }
    // Certificates after the terminator, each as one extended entry.
    for r in refs(params) {
        let r = r.ok_or(Unresolved::BadReference)?;
        if r.kind == KIND_PEM_CERTS {
            let pem = record.and_then(|rec| rec.get(r.key)).ok_or(missing(&r))?;
            let head = o.at;
            o.put(&[r.target, 0, 0, 0])?;
            let room = o.buf.get_mut(o.at..).ok_or(Unresolved::TooBig)?;
            let too_small = room.len() < pem.len();
            let n = pem_der(pem, Some(room)).ok_or(if too_small {
                Unresolved::TooBig
            } else {
                malformed(&r)
            })?;
            der_within(&r, n)?;
            o.write_at(head + 2, &(n as u16).to_be_bytes())?;
            o.at += n;
        }
    }
    Ok(o.at)
}

/// Whether the basic entry under `tag` is a default a record value
/// replaces: a reference to it has a default, and the record holds its key.
fn replaced(params: &[u8], tag: u8, record: Option<&Record<'_>>) -> bool {
    refs(params).flatten().any(|r| {
        r.target == tag && r.has_default && record.and_then(|rec| rec.get(r.key)).is_some()
    })
}

fn missing<'p>(r: &Ref<'p>) -> Unresolved<'p> {
    Unresolved::Missing {
        key: r.key,
        label: r.label,
    }
}

fn malformed<'p>(r: &Ref<'p>) -> Unresolved<'p> {
    Unresolved::Malformed {
        key: r.key,
        label: r.label,
    }
}

/// `n` bytes of DER within the reference's bounds and one extended entry.
fn der_within<'p>(r: &Ref<'p>, n: usize) -> Result<(), Unresolved<'p>> {
    let within = u32::try_from(n).is_ok_and(|n| n >= r.min && n <= r.max);
    if within && n <= MAX_VALUE {
        Ok(())
    } else {
        Err(malformed(r))
    }
}

/// Write one resolved reference as its param's entries (certificates are
/// written after the terminator, by [`resolve`]).
fn emit<'p>(r: &Ref<'p>, v: &[u8], o: &mut Out<'_>) -> Result<(), Unresolved<'p>> {
    if r.kind == KIND_ENUM {
        let value = r.choice(v).ok_or(malformed(r))?;
        return o.entries(r.target, &[value]);
    }
    let within = |n: u64| n >= u64::from(r.min) && n <= u64::from(r.max);
    let width = match r.kind {
        KIND_U8 => 1,
        KIND_U16 => 2,
        KIND_U32 => 4,
        _ => 0,
    };
    if width != 0 {
        let n = env_bind::parse_int(v).ok_or(malformed(r))?;
        if n >> (8 * width) != 0 || !within(n) {
            return Err(malformed(r));
        }
        return o.entries(r.target, n.to_le_bytes().get(..width).unwrap_or(&[]));
    }
    match r.kind {
        KIND_U16_ARRAY => {
            let mut values = [0u8; MAX_ARRAY * 2];
            let mut count = 0usize;
            for item in v
                .split(|&b| b == b',' || b.is_ascii_whitespace())
                .filter(|s| !s.is_empty())
            {
                let n = env_bind::parse_int(item).ok_or(malformed(r))?;
                if n > u64::from(u16::MAX) || !within(n) {
                    return Err(malformed(r));
                }
                let slot = values
                    .get_mut(count * 2..count * 2 + 2)
                    .ok_or(malformed(r))?;
                slot.copy_from_slice(&(n as u16).to_le_bytes());
                count += 1;
            }
            if count == 0 {
                return Ok(());
            }
            o.put(&[r.target, (count * 2) as u8])?;
            o.put(values.get(..count * 2).unwrap_or(&[]))
        }
        KIND_BLOB => {
            if v.len() > MAX_VALUE || !within(v.len() as u64) {
                return Err(malformed(r));
            }
            if v.is_empty() {
                return Ok(());
            }
            // The first chunk opens with the blob's length, as the builder
            // packs a blob.
            let first = v.len().min(usize::from(u8::MAX) - BLOB_HEAD);
            let (head, rest) = v.split_at(first);
            o.put(&[r.target, (first + BLOB_HEAD) as u8])?;
            o.put(&(v.len() as u16).to_le_bytes())?;
            o.put(head)?;
            o.entries(r.target, rest)
        }
        _ => {
            if (r.kind == KIND_STR && v.len() > usize::from(u8::MAX)) || !within(v.len() as u64) {
                return Err(malformed(r));
            }
            o.entries(r.target, v)
        }
    }
}

/// A bounded writer, or a counter that writes nothing ([`check`]).
struct Out<'a> {
    buf: &'a mut [u8],
    at: usize,
    count_only: bool,
}

impl<'a> Out<'a> {
    fn new(buf: &'a mut [u8]) -> Out<'a> {
        Out {
            buf,
            at: 0,
            count_only: false,
        }
    }

    fn counter() -> Out<'a> {
        Out {
            buf: &mut [],
            at: 0,
            count_only: true,
        }
    }

    fn put<'p>(&mut self, b: &[u8]) -> Result<(), Unresolved<'p>> {
        let end = self.at.checked_add(b.len()).ok_or(Unresolved::TooBig)?;
        if !self.count_only {
            self.buf
                .get_mut(self.at..end)
                .ok_or(Unresolved::TooBig)?
                .copy_from_slice(b);
        }
        self.at = end;
        Ok(())
    }

    /// Overwrite bytes already written at `at`.
    fn write_at<'p>(&mut self, at: usize, b: &[u8]) -> Result<(), Unresolved<'p>> {
        let end = at.checked_add(b.len()).ok_or(Unresolved::TooBig)?;
        self.buf
            .get_mut(at..end)
            .ok_or(Unresolved::TooBig)?
            .copy_from_slice(b);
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
    pem_der(pem, Some(out))
}

/// [`pem_certs_to_der`] into `out`, or, with none, the length it would
/// write.
fn pem_der(pem: &[u8], mut out: Option<&mut [u8]>) -> Option<usize> {
    let mut at = 0usize;
    let mut rest = pem;
    let mut blocks = 0usize;
    while let Some(b) = find(rest, PEM_BEGIN) {
        let body = rest.get(b + PEM_BEGIN.len()..)?;
        let e = find(body, PEM_END)?;
        let into = match out.as_deref_mut() {
            Some(o) => Some(o.get_mut(at..)?),
            None => None,
        };
        at += base64_decode(body.get(..e)?, into)?;
        rest = body.get(e + PEM_END.len()..)?;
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

/// Decode standard base64 with padding, whitespace ignored, into `out`, or
/// with none count the bytes it would write.
fn base64_decode(text: &[u8], mut out: Option<&mut [u8]>) -> Option<usize> {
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
            if let Some(o) = out.as_deref_mut() {
                *o.get_mut(at)? = (acc >> bits) as u8;
            }
            at += 1;
        }
    }
    (chars.is_multiple_of(4) && pad <= 2 && at > 0).then_some(at)
}
