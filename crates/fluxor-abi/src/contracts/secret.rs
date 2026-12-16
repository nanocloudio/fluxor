// Contract: secret — named secrets an application keeps and reads back.
//
// Layer: contracts (public, stable).
//
// A secret is an item: a name and up to [`FIELDS_MAX`] fields. A field is
// `secret` or `plain`; a single value is the item's field [`VALUE`]. The
// provider seals items under a key derived from the platform's
// (`SEAL_KEY_DERIVE`) and keeps them on whatever storage its graph has, so a
// consumer names a secret and learns nothing of where it lives.
//
// Names and fields are written `<name>.<field>` by people; here they travel
// apart. A name is `/`-separated segments of `[a-z0-9_-]`, so neither a name
// nor a field holds a dot.
//
// ## Who may read what
//
// The provider serves one application, named by its graph. That application
// owns the items under `<app>/`; any other item it reaches only once the
// item allows it ([`ALLOW`]). The provider of the person's own tool is an
// operator: it reaches every item and changes who each allows. Everything
// else is answered `DENIED`, whether or not the item exists. [`DESCRIBE`]
// says which kind a provider is.
//
// ## Answers
//
// Every op is called with `handle = -1`.
//
//   - `NOT_FOUND`: no such item, or no such field in it;
//   - `DENIED`: this application may not;
//   - `NO_DEVICE`: the platform has no root key, so nothing can be sealed or
//     opened. Nothing is ever kept unsealed instead;
//   - `READ_ONLY`: the storage cannot publish an item durably, so nothing
//     was written;
//   - `IO_FAILED`: storage failed, or the item does not open: it was altered,
//     moved from another name, or sealed under another root;
//   - `RETRY`: the storage is still working. The caller asks again, with the
//     same request, on a later step;
//   - `BUSY`: another request is being served. Asked again the same way;
//   - `SHORT_BUFFER`: `data` cannot hold the answer; nothing was written.
//
// An op that writes has published the item durably on its final answer. Two
// writers of one item both succeed and the later one stands.

/// Read one field of one item.
///
/// ```text
/// arg  (in):  a reference ([`reference`])
/// data (out): the field's bytes
/// ```
///
/// Answers the field's length.
pub use super::super::registry::secret::GET;

/// Create an item, or set fields of one that exists.
///
/// ```text
/// arg  (in): a reference with no field
/// data (in): fields ([`field`]), one after another, filling `data`
/// ```
///
/// Fields named replace those of the same name, value and kind; the others
/// are kept. Answers 0.
pub use super::super::registry::secret::PUT;

/// Remove an item, or one field of it.
///
/// ```text
/// arg (in): a reference; with no field, the whole item
/// ```
///
/// Removing an item's last field removes the item. Answers 0.
pub use super::super::registry::secret::DELETE;

/// The names of this application's own items. One another application allows it
/// is reached by name, and not listed.
///
/// ```text
/// arg  (inout): [cursor:u32][prefix_len:u8][0:u8 ×3][prefix]
/// data (out):   [name_len:u8][name] …
/// ```
///
/// `cursor` starts at 0 and the provider moves it. Answers the bytes
/// written, and 0 once every name has been given. `data` holds at least
/// [`LIST_MIN`] bytes.
pub use super::super::registry::secret::LIST;

/// An item's fields and the applications it allows, never a value.
///
/// ```text
/// arg  (in):  a reference with no field
/// data (out): [fields:u8][apps:u8]
///             [kind:u8][name_len:u8][name] × fields
///             [app_len:u8][app] × apps
/// ```
///
/// Answers the length; `data` of [`FIELDS_ANSWER_MAX`] bytes holds any.
pub use super::super::registry::secret::FIELDS;

/// Let an application read an item, or stop it. An operator's alone.
///
/// ```text
/// arg (in): [allow:u8][app_len:u8][name_len:u8][0:u8][app][name]
/// ```
///
/// Answers 0; `NO_SPACE` when the item already allows [`APPS_MAX`].
pub use super::super::registry::secret::ALLOW;

/// What this provider is.
///
/// ```text
/// arg (out): [root:u8][flags:u8][0:u8 ×2]
/// ```
///
/// `root` is the platform key's provenance
/// (`kernel_abi::seal::provenance`), `NONE` when there is none. Answers 0.
pub use super::super::registry::secret::DESCRIBE;

/// The field a single value is kept in.
pub const VALUE: &[u8] = b"value";

pub const NAME_MAX: usize = 96;
pub const FIELD_MAX: usize = 32;
pub const APP_MAX: usize = 32;
/// Longest value of one field: a token, or a key in PEM.
pub const VALUE_MAX: usize = 4096;
pub const FIELDS_MAX: usize = 16;
pub const APPS_MAX: usize = 8;

/// What a person may be shown of a field without asking for it.
pub mod kind {
    pub const SECRET: u8 = 0;
    pub const PLAIN: u8 = 1;
}

/// [`DESCRIBE`]'s flags.
pub mod flags {
    /// The storage publishes an item durably; without it writes answer
    /// `READ_ONLY`.
    pub const DURABLE: u8 = 1 << 0;
    /// This provider serves the person's own tool: every item is its to
    /// read, and [`super::ALLOW`] its to call.
    pub const OPERATOR: u8 = 1 << 1;
}

pub const DESCRIBE_LEN: usize = 4;

/// Least `data` a [`LIST`] takes: one entry of the longest name.
pub const LIST_MIN: usize = 1 + NAME_MAX;

/// The longest [`FIELDS`] answer.
pub const FIELDS_ANSWER_MAX: usize = 2 + FIELDS_MAX * (2 + FIELD_MAX) + APPS_MAX * (1 + APP_MAX);

const fn word(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-'
}

/// Whether `b` is an item's name: segments of `[a-z0-9_-]` between single
/// slashes.
pub fn name_ok(b: &[u8]) -> bool {
    !b.is_empty()
        && b.len() <= NAME_MAX
        && b.split(|&c| c == b'/')
            .all(|s| !s.is_empty() && s.iter().all(|&c| word(c)))
}

/// Whether `b` is a field's name.
pub fn field_ok(b: &[u8]) -> bool {
    !b.is_empty() && b.len() <= FIELD_MAX && b.iter().all(|&c| word(c))
}

/// Whether `b` is an application's name: one segment of an item's.
pub fn app_ok(b: &[u8]) -> bool {
    !b.is_empty() && b.len() <= APP_MAX && b.iter().all(|&c| word(c))
}

/// `<name>.<field>` as a person writes it, taken apart; the field is
/// [`VALUE`] when none is written. `None` when either part is malformed.
pub fn split(text: &[u8]) -> Option<(&[u8], &[u8])> {
    let (name, field) = match text.iter().position(|&c| c == b'.') {
        Some(at) => (text.get(..at)?, text.get(at + 1..)?),
        None => (text, VALUE),
    };
    (name_ok(name) && field_ok(field)).then_some((name, field))
}

/// `[name_len:u8][field_len:u8][0:u8 ×2][name][field]`.
pub mod reference {
    use super::{field_ok, name_ok, FIELD_MAX, NAME_MAX};

    pub const HEADER: usize = 4;
    pub const ARG_MAX: usize = HEADER + NAME_MAX + FIELD_MAX;

    /// Write a reference; an empty `field` names the item. `None` when a
    /// part is malformed.
    pub fn encode(out: &mut [u8; ARG_MAX], name: &[u8], field: &[u8]) -> Option<usize> {
        if !name_ok(name) || !(field.is_empty() || field_ok(field)) {
            return None;
        }
        let at = HEADER + name.len();
        out[..HEADER].copy_from_slice(&[name.len() as u8, field.len() as u8, 0, 0]);
        out.get_mut(HEADER..at)?.copy_from_slice(name);
        out.get_mut(at..at + field.len())?.copy_from_slice(field);
        Some(at + field.len())
    }

    /// `(name, field)`, when `arg` is exactly one well-formed reference.
    pub fn parse(arg: &[u8]) -> Option<(&[u8], &[u8])> {
        let at = HEADER + usize::from(*arg.first()?);
        let end = at + usize::from(*arg.get(1)?);
        if arg.len() != end {
            return None;
        }
        let (name, field) = (arg.get(HEADER..at)?, arg.get(at..end)?);
        (name_ok(name) && (field.is_empty() || field_ok(field))).then_some((name, field))
    }
}

/// `[kind:u8][name_len:u8][value_len:u16 LE][name][value]`.
pub mod field {
    use super::{field_ok, kind, VALUE_MAX};

    pub const HEADER: usize = 4;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Field<'a> {
        pub kind: u8,
        pub name: &'a [u8],
        pub value: &'a [u8],
    }

    impl Field<'_> {
        pub const fn len(&self) -> usize {
            HEADER + self.name.len() + self.value.len()
        }

        pub const fn is_empty(&self) -> bool {
            false
        }
    }

    /// Write one field at the head of `out`: its length, `None` when it is
    /// malformed or does not fit.
    pub fn encode(out: &mut [u8], f: &Field<'_>) -> Option<usize> {
        if !field_ok(f.name) || f.value.len() > VALUE_MAX || f.kind > kind::PLAIN {
            return None;
        }
        let at = HEADER + f.name.len();
        let o = out.get_mut(..f.len())?;
        o[0] = f.kind;
        o[1] = f.name.len() as u8;
        o[2..4].copy_from_slice(&(f.value.len() as u16).to_le_bytes());
        o[HEADER..at].copy_from_slice(f.name);
        o[at..].copy_from_slice(f.value);
        Some(f.len())
    }

    /// The field at the head of `b` and what follows it.
    pub fn parse(b: &[u8]) -> Option<(Field<'_>, &[u8])> {
        let kind = *b.first()?;
        let at = HEADER + usize::from(*b.get(1)?);
        let end = at + usize::from(crate::wire::le::u16_at(b, 2)?);
        let f = Field {
            kind,
            name: b.get(HEADER..at)?,
            value: b.get(at..end)?,
        };
        if !field_ok(f.name) || f.value.len() > VALUE_MAX || kind > kind::PLAIN {
            return None;
        }
        Some((f, b.get(end..)?))
    }
}

/// [`LIST`]'s `arg`.
pub mod list {
    use super::NAME_MAX;

    pub const PREFIX_LEN: usize = 4;
    pub const HEADER: usize = 8;
    pub const ARG_MAX: usize = HEADER + NAME_MAX;

    pub fn encode(out: &mut [u8; ARG_MAX], cursor: u32, prefix: &[u8]) -> Option<usize> {
        if prefix.len() > NAME_MAX {
            return None;
        }
        out[..4].copy_from_slice(&cursor.to_le_bytes());
        out[4..HEADER].copy_from_slice(&[prefix.len() as u8, 0, 0, 0]);
        out[HEADER..HEADER + prefix.len()].copy_from_slice(prefix);
        Some(HEADER + prefix.len())
    }

    /// `(cursor, prefix)`, when `arg` is exactly one request.
    pub fn parse(arg: &[u8]) -> Option<(u32, &[u8])> {
        let cursor = crate::wire::le::u32_at(arg, 0)?;
        let prefix = arg.get(HEADER..)?;
        (prefix.len() == usize::from(arg[PREFIX_LEN]) && prefix.len() <= NAME_MAX)
            .then_some((cursor, prefix))
    }

    pub fn set_cursor(arg: &mut [u8], cursor: u32) -> bool {
        arg.get_mut(..4)
            .map(|b| b.copy_from_slice(&cursor.to_le_bytes()))
            .is_some()
    }
}

/// [`ALLOW`]'s `arg`.
pub mod allow {
    use super::{app_ok, name_ok, APP_MAX, NAME_MAX};

    pub const HEADER: usize = 4;
    pub const ARG_MAX: usize = HEADER + APP_MAX + NAME_MAX;

    pub fn encode(out: &mut [u8; ARG_MAX], on: bool, app: &[u8], name: &[u8]) -> Option<usize> {
        if !app_ok(app) || !name_ok(name) {
            return None;
        }
        let at = HEADER + app.len();
        out[..HEADER].copy_from_slice(&[u8::from(on), app.len() as u8, name.len() as u8, 0]);
        out.get_mut(HEADER..at)?.copy_from_slice(app);
        out.get_mut(at..at + name.len())?.copy_from_slice(name);
        Some(at + name.len())
    }

    /// `(allow, app, name)`, when `arg` is exactly one well-formed request.
    pub fn parse(arg: &[u8]) -> Option<(bool, &[u8], &[u8])> {
        let on = match *arg.first()? {
            0 => false,
            1 => true,
            _ => return None,
        };
        let at = HEADER + usize::from(*arg.get(1)?);
        let end = at + usize::from(*arg.get(2)?);
        if arg.len() != end {
            return None;
        }
        let (app, name) = (arg.get(HEADER..at)?, arg.get(at..end)?);
        (app_ok(app) && name_ok(name)).then_some((on, app, name))
    }
}

const _: () = assert!(reference::ARG_MAX == 132);
const _: () = assert!(list::ARG_MAX == 104);
const _: () = assert!(allow::ARG_MAX == 132);
