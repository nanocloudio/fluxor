//! A streaming reader of an OCI image manifest: fed one byte at a time, in
//! whatever chunks the bytes arrive in, it answers each entry of the
//! manifest's `layers` array as it completes, and the manifest's
//! `io.fluxor.image.epoch` annotation once read. It holds no part of the
//! manifest: its state is a few dozen bytes, whatever the manifest's length
//! or number of layers.
//!
//! A layer is its `digest` (`sha256:<64 lowercase hex>`), its `size` and its
//! `io.fluxor.image.offset` annotation, the byte offset it is placed at in
//! the image (0 when it has none: a manifest of one layer carries the image
//! whole). Every other field is skipped, whatever it holds.
//!
//! The manifest is untrusted. The reader refuses ([`Step::Bad`]) brackets
//! that do not match, nesting deeper than it tracks, text after the
//! top-level object, a layer without a digest or a size, a digest that is
//! not one, a number that is not a decimal of its width, and a layer that
//! starts before the previous one ends. [`Scan::finish`] tells a manifest
//! read whole from one cut short. What a layer's bytes are is checked
//! against its digest when they arrive; what the image is, by the kernel at
//! commit.
//!
//! The reader is `Copy`: a reader saved just after a layer resumes the
//! manifest from that byte, so a manifest is re-read from where it was left
//! rather than from its start.

/// Deepest nesting tracked. A manifest's fields of interest sit at depth 4.
const MAX_DEPTH: usize = 16;

/// What a container is, by where it sits.
const CTX_OTHER: u8 = 0;
/// The top-level object.
const CTX_TOP: u8 = 1;
/// The top-level `layers` array.
const CTX_LAYERS: u8 = 2;
/// One entry of `layers`.
const CTX_LAYER: u8 = 3;
/// A layer's `annotations`.
const CTX_LAYER_ANN: u8 = 4;
/// The top-level `annotations`.
const CTX_TOP_ANN: u8 = 5;

/// The value being read into a field.
const FIELD_NONE: u8 = 0;
const FIELD_DIGEST: u8 = 1;
const FIELD_LENGTH: u8 = 2;
const FIELD_OFFSET: u8 = 3;
const FIELD_EPOCH: u8 = 4;

/// Longest key compared; a longer one matches no field.
const KEY_MAX: usize = 32;
/// `sha256:` then 64 hex digits.
const DIGEST_TEXT: usize = 7 + 64;

/// One layer of the manifest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layer {
    /// SHA-256 of the layer's bytes.
    pub digest: [u8; 32],
    /// The layer's bytes.
    pub size: u32,
    /// Where the layer is placed in the image.
    pub offset: u32,
}

/// What one byte did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Nothing complete yet.
    More,
    /// The byte closed a layer.
    Layer(Layer),
    /// The manifest is not one this reader admits. Every later byte answers
    /// `Bad` too.
    Bad,
}

/// The reader's state.
#[derive(Clone, Copy)]
pub struct Scan {
    /// Bytes consumed.
    consumed: u32,
    depth: u8,
    /// Per depth: `CTX_*` in the low bits, bit 7 set for an object.
    ctx: [u8; MAX_DEPTH],
    /// The top-level object has closed.
    done: bool,
    bad: bool,
    /// Inside a string.
    in_str: bool,
    /// The string is a key.
    str_is_key: bool,
    /// The previous byte was a backslash.
    esc: bool,
    /// Hex digits of a `\u` escape still to skip.
    hex_left: u8,
    /// Inside a bare value (a number, `true`, `null`, ...).
    in_bare: bool,
    /// The innermost object expects a key next.
    expect_key: bool,
    key: [u8; KEY_MAX],
    key_len: u8,
    /// The key was longer than [`KEY_MAX`] or held an escape.
    key_garbled: bool,
    /// The field the current value goes to.
    field: u8,
    /// Characters of the current value read.
    val_len: u8,
    num: u64,
    /// The layer being read.
    cur: Layer,
    cur_digest: bool,
    cur_size: bool,
    /// Where the previous layer ends.
    prev_end: u64,
    layers: u32,
    epoch: Option<u64>,
}

impl Default for Scan {
    fn default() -> Self {
        Self::new()
    }
}

impl Scan {
    /// A reader at the manifest's first byte.
    pub const fn new() -> Self {
        Scan {
            consumed: 0,
            depth: 0,
            ctx: [0; MAX_DEPTH],
            done: false,
            bad: false,
            in_str: false,
            str_is_key: false,
            esc: false,
            hex_left: 0,
            in_bare: false,
            expect_key: false,
            key: [0; KEY_MAX],
            key_len: 0,
            key_garbled: false,
            field: FIELD_NONE,
            val_len: 0,
            num: 0,
            cur: Layer {
                digest: [0; 32],
                size: 0,
                offset: 0,
            },
            cur_digest: false,
            cur_size: false,
            prev_end: 0,
            layers: 0,
            epoch: None,
        }
    }

    /// Bytes consumed: where in the manifest the next byte is.
    pub const fn consumed(&self) -> u32 {
        self.consumed
    }

    /// Layers answered so far.
    pub const fn layers(&self) -> u32 {
        self.layers
    }

    /// The `io.fluxor.image.epoch` annotation, once read.
    pub const fn epoch(&self) -> Option<u64> {
        self.epoch
    }

    /// Whether the bytes read are a whole manifest this reader admits: the
    /// top-level object closed, nothing refused, and at least one layer.
    pub const fn finish(&self) -> bool {
        self.done && !self.bad && self.layers > 0
    }

    /// Read `bytes` until one completes a layer or is refused: the step and
    /// how many bytes were consumed. `(Step::More, bytes.len())` when every
    /// byte was read with nothing to answer.
    pub fn feed(&mut self, bytes: &[u8]) -> (Step, usize) {
        let mut n = 0usize;
        for &b in bytes {
            n += 1;
            match self.push(b) {
                Step::More => {}
                other => return (other, n),
            }
        }
        (Step::More, n)
    }

    /// Read one byte.
    pub fn push(&mut self, c: u8) -> Step {
        if self.bad {
            return Step::Bad;
        }
        self.consumed = self.consumed.wrapping_add(1);
        let step = if self.in_str {
            self.string_byte(c)
        } else {
            self.structural_byte(c)
        };
        if step == Step::Bad {
            self.bad = true;
        }
        step
    }

    fn top_ctx(&self) -> u8 {
        match (self.depth as usize).checked_sub(1) {
            Some(i) => self.ctx.get(i).map_or(CTX_OTHER, |c| c & 0x7F),
            None => CTX_OTHER,
        }
    }

    fn top_is_object(&self) -> bool {
        match (self.depth as usize).checked_sub(1) {
            Some(i) => self.ctx.get(i).is_some_and(|c| c & 0x80 != 0),
            None => false,
        }
    }

    fn key_is(&self, k: &[u8]) -> bool {
        !self.key_garbled && self.key.get(..self.key_len as usize) == Some(k)
    }

    fn string_byte(&mut self, c: u8) -> Step {
        if self.hex_left > 0 {
            self.hex_left -= 1;
            return Step::More;
        }
        if self.esc {
            self.esc = false;
            if c == b'u' {
                self.hex_left = 4;
            }
            return Step::More;
        }
        if c == b'\\' {
            self.esc = true;
            if self.str_is_key {
                self.key_garbled = true;
                return Step::More;
            }
            // No field this reader reads holds an escape.
            return if self.field == FIELD_NONE {
                Step::More
            } else {
                Step::Bad
            };
        }
        if c == b'"' {
            self.in_str = false;
            if self.str_is_key {
                return Step::More;
            }
            return self.end_value();
        }
        if self.str_is_key {
            match self.key.get_mut(self.key_len as usize) {
                Some(slot) => {
                    *slot = c;
                    self.key_len += 1;
                }
                None => self.key_garbled = true,
            }
            return Step::More;
        }
        self.value_char(c)
    }

    /// One character of a value being read into a field.
    fn value_char(&mut self, c: u8) -> Step {
        let i = self.val_len as usize;
        match self.field {
            FIELD_NONE => return Step::More,
            FIELD_DIGEST => {
                if i < 7 {
                    if b"sha256:".get(i) != Some(&c) {
                        return Step::Bad;
                    }
                } else if i < DIGEST_TEXT {
                    let nib = match c {
                        b'0'..=b'9' => c - b'0',
                        b'a'..=b'f' => c - b'a' + 10,
                        _ => return Step::Bad,
                    };
                    let k = (i - 7) / 2;
                    let Some(byte) = self.cur.digest.get_mut(k) else {
                        return Step::Bad;
                    };
                    if (i - 7).is_multiple_of(2) {
                        *byte = nib << 4;
                    } else {
                        *byte |= nib;
                    }
                } else {
                    return Step::Bad;
                }
            }
            _ => {
                if !c.is_ascii_digit() {
                    return Step::Bad;
                }
                let Some(v) = self
                    .num
                    .checked_mul(10)
                    .and_then(|v| v.checked_add(u64::from(c - b'0')))
                else {
                    return Step::Bad;
                };
                self.num = v;
                if i >= 20 {
                    return Step::Bad;
                }
            }
        }
        self.val_len = self.val_len.saturating_add(1);
        Step::More
    }

    /// The value being read has ended: store it in its field.
    fn end_value(&mut self) -> Step {
        let field = core::mem::replace(&mut self.field, FIELD_NONE);
        let n = self.val_len;
        self.val_len = 0;
        let num = core::mem::replace(&mut self.num, 0);
        match field {
            FIELD_NONE => {}
            FIELD_DIGEST => {
                if n as usize != DIGEST_TEXT {
                    return Step::Bad;
                }
                self.cur_digest = true;
            }
            _ => {
                if n == 0 {
                    return Step::Bad;
                }
                match field {
                    FIELD_LENGTH => match u32::try_from(num) {
                        Ok(v) => {
                            self.cur.size = v;
                            self.cur_size = true;
                        }
                        Err(_) => return Step::Bad,
                    },
                    FIELD_OFFSET => match u32::try_from(num) {
                        Ok(v) => self.cur.offset = v,
                        Err(_) => return Step::Bad,
                    },
                    _ => self.epoch = Some(num),
                }
            }
        }
        Step::More
    }

    /// The field a value at this point goes to, from the key just read and
    /// the container it is in; `quoted` for a string value. A field's value
    /// of the wrong shape is refused.
    fn begin_value(&mut self, quoted: bool) -> Step {
        let ctx = self.top_ctx();
        let field = if !self.top_is_object() {
            FIELD_NONE
        } else if ctx == CTX_LAYER && self.key_is(b"digest") {
            FIELD_DIGEST
        } else if ctx == CTX_LAYER && self.key_is(b"size") {
            FIELD_LENGTH
        } else if ctx == CTX_LAYER_ANN && self.key_is(b"io.fluxor.image.offset") {
            FIELD_OFFSET
        } else if ctx == CTX_TOP_ANN && self.key_is(b"io.fluxor.image.epoch") {
            FIELD_EPOCH
        } else {
            FIELD_NONE
        };
        // A size is a JSON number; every other field is a string.
        let wants_quoted = field != FIELD_LENGTH;
        if field != FIELD_NONE && quoted != wants_quoted {
            return Step::Bad;
        }
        self.field = field;
        self.val_len = 0;
        self.num = 0;
        Step::More
    }

    /// The context a container opened here takes.
    fn child_ctx(&self, object: bool) -> u8 {
        if self.depth == 0 {
            return if object { CTX_TOP } else { CTX_OTHER };
        }
        let in_object = self.top_is_object();
        match self.top_ctx() {
            CTX_TOP if in_object && !object && self.key_is(b"layers") => CTX_LAYERS,
            CTX_TOP if in_object && object && self.key_is(b"annotations") => CTX_TOP_ANN,
            CTX_LAYERS if object => CTX_LAYER,
            CTX_LAYER if in_object && object && self.key_is(b"annotations") => CTX_LAYER_ANN,
            _ => CTX_OTHER,
        }
    }

    fn open(&mut self, object: bool) -> Step {
        if self.done || (self.depth == 0 && !object) {
            return Step::Bad;
        }
        let ctx = self.child_ctx(object);
        let Some(slot) = self.ctx.get_mut(self.depth as usize) else {
            return Step::Bad;
        };
        *slot = ctx | (if object { 0x80 } else { 0 });
        self.depth += 1;
        self.expect_key = object;
        if ctx == CTX_LAYER {
            self.cur = Layer {
                digest: [0; 32],
                size: 0,
                offset: 0,
            };
            self.cur_digest = false;
            self.cur_size = false;
        }
        Step::More
    }

    fn close(&mut self, object: bool) -> Step {
        if self.depth == 0 || self.top_is_object() != object {
            return Step::Bad;
        }
        let ctx = self.top_ctx();
        self.depth -= 1;
        self.expect_key = false;
        if self.depth == 0 {
            self.done = true;
        }
        if ctx != CTX_LAYER {
            return Step::More;
        }
        if !self.cur_digest || !self.cur_size {
            return Step::Bad;
        }
        let start = u64::from(self.cur.offset);
        if start < self.prev_end {
            return Step::Bad;
        }
        self.prev_end = start + u64::from(self.cur.size);
        self.layers = self.layers.saturating_add(1);
        Step::Layer(self.cur)
    }

    fn structural_byte(&mut self, c: u8) -> Step {
        if self.done && !c.is_ascii_whitespace() {
            return Step::Bad;
        }
        let structural =
            matches!(c, b'{' | b'}' | b'[' | b']' | b',' | b':' | b'"') || c.is_ascii_whitespace();
        if !structural {
            if self.done || self.depth == 0 {
                return Step::Bad;
            }
            if !self.in_bare {
                self.in_bare = true;
                if self.begin_value(false) == Step::Bad {
                    return Step::Bad;
                }
            }
            return self.value_char(c);
        }
        if self.in_bare {
            self.in_bare = false;
            if self.end_value() == Step::Bad {
                return Step::Bad;
            }
        }
        match c {
            b'{' => {
                if self.field_pending() {
                    return Step::Bad;
                }
                self.open(true)
            }
            b'[' => {
                if self.field_pending() {
                    return Step::Bad;
                }
                self.open(false)
            }
            b'}' => self.close(true),
            b']' => self.close(false),
            b',' => {
                self.expect_key = self.top_is_object();
                Step::More
            }
            b':' => {
                self.expect_key = false;
                Step::More
            }
            b'"' => {
                if self.done || self.depth == 0 {
                    return Step::Bad;
                }
                self.in_str = true;
                self.str_is_key = self.expect_key && self.top_is_object();
                if self.str_is_key {
                    self.key_len = 0;
                    self.key_garbled = false;
                    Step::More
                } else {
                    self.begin_value(true)
                }
            }
            _ => Step::More,
        }
    }

    /// Whether a container opens where a field's value was due: a field this
    /// reader reads is never a container.
    fn field_pending(&self) -> bool {
        if self.depth == 0 || self.expect_key || !self.top_is_object() {
            return false;
        }
        let ctx = self.top_ctx();
        (ctx == CTX_LAYER && (self.key_is(b"digest") || self.key_is(b"size")))
            || (ctx == CTX_LAYER_ANN && self.key_is(b"io.fluxor.image.offset"))
            || (ctx == CTX_TOP_ANN && self.key_is(b"io.fluxor.image.epoch"))
    }
}
