//! The part of YAML a binding map is written in: block mappings and block
//! lists, flow lists and flow mappings that end on their line, plain and
//! quoted scalars, and `#` comments. Anything else is refused where it
//! stands, so no map means one thing here and another to a full reader.
//!
//! A document becomes nodes in the caller's array: each has its place in the
//! file, its first child and its next sibling, and the text it holds as a
//! range of the file, so nothing is copied. Node 0 is unused, so 0 is "none".

/// What a node is.
pub const SCALAR: u8 = 1;
pub const LIST: u8 = 2;
pub const MAP: u8 = 3;

/// Levels a document can nest, which bounds the reader's own recursion.
const DEPTH: u8 = 16;

// Faults, by position in `YAML_FAULTS`.
pub const TAB: u8 = 0;
pub const DEEPER: u8 = 1;
pub const NO_KEY: u8 = 2;
pub const TWICE: u8 = 3;
pub const NOTHING: u8 = 4;
pub const NOT_ITEM: u8 = 5;
pub const NESTED: u8 = 6;
pub const NO_VALUE: u8 = 7;
pub const NO_SPACE: u8 = 8;
pub const OPEN: u8 = 9;
pub const MORE: u8 = 10;
pub const QUOTE: u8 = 11;
pub const ESCAPE: u8 = 12;
pub const TOO_MANY: u8 = 13;
pub const EMPTY: u8 = 14;
pub const NOT_MAP: u8 = 15;
pub const CHARACTER: u8 = 16;
pub const LONG_LINE: u8 = 17;

fluxor_rt::name_table!(
    pub YAML_FAULTS = [
        b"only spaces lay a map out",
        b"indented deeper than what it stands beside",
        b"expected `key:` or `key: value`",
        b"this key is here twice",
        b"nothing under this key",
        b"expected `- ` and an item",
        b"nested too deep",
        b"expected a value",
        b"expected `: ` after a key",
        b"expected `,` or the end of the list or mapping on this line",
        b"more after the value; a value with spaces in it is quoted",
        b"a quote that does not end on its line",
        b"a quoted value holds no escapes",
        b"the maps have more values than the compiler holds",
        b"an empty file",
        b"a map is a mapping",
        b"a value starts with a letter, a digit or one of `_./-$~`; quote any other",
        b"a line longer than a map's can be",
    ]
);

/// A range of a file's text.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
#[repr(C)]
pub struct Span {
    pub start: u32,
    pub end: u32,
}

impl Span {
    pub fn of<'a>(&self, text: &'a [u8]) -> &'a [u8] {
        text.get(self.start as usize..self.end as usize)
            .unwrap_or(&[])
    }
}

/// A place in a file, counted from 1.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
#[repr(C)]
pub struct At {
    pub line: u32,
    pub column: u32,
}

#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct Node {
    pub kind: u8,
    /// The file it is in: the caller's number.
    pub file: u8,
    /// Its key, when it stands in a mapping, and where that is.
    pub key: Span,
    pub key_at: At,
    /// Where the value starts.
    pub at: At,
    /// A scalar's text.
    pub text: Span,
    pub first: u32,
    pub next: u32,
}

/// What is wrong, and where.
#[derive(Clone, Copy)]
pub struct Fault {
    pub at: At,
    pub what: u8,
}

type Read<T> = Result<T, Fault>;

/// A line that holds something, or what is left of one after a `- `.
#[derive(Clone, Copy)]
struct Line {
    number: u32,
    /// Offset of the line's first byte.
    start: usize,
    /// What it holds: from its first byte that is not a space to its end,
    /// without a comment or the spaces before it.
    from: usize,
    to: usize,
}

impl Line {
    const fn indent(&self) -> usize {
        self.from - self.start
    }

    fn at(&self, offset: usize) -> At {
        At {
            line: self.number,
            column: (offset - self.start) as u32 + 1,
        }
    }
}

/// The nodes a document is read into.
pub struct Nodes<'n> {
    pub rows: &'n mut [Node],
    pub len: usize,
}

impl Nodes<'_> {
    fn push(&mut self, node: Node) -> Read<u32> {
        let at = self.len.max(1);
        match self.rows.get_mut(at) {
            Some(row) => {
                *row = node;
                self.len = at + 1;
                Ok(at as u32)
            }
            None => Err(Fault {
                at: node.at,
                what: TOO_MANY,
            }),
        }
    }

    pub fn get(&self, at: u32) -> Node {
        self.rows.get(at as usize).copied().unwrap_or_default()
    }

    fn set_key(&mut self, node: u32, key: Span, key_at: At) {
        if let Some(n) = self.rows.get_mut(node as usize) {
            n.key = key;
            n.key_at = key_at;
        }
    }

    /// Put `child` after `last` under `parent` (`last` 0: the first).
    fn link(&mut self, parent: u32, last: u32, child: u32) {
        let (row, first) = if last == 0 {
            (parent, true)
        } else {
            (last, false)
        };
        if let Some(n) = self.rows.get_mut(row as usize) {
            if first {
                n.first = child;
            } else {
                n.next = child;
            }
        }
    }
}

struct Reader<'t, 'n, 'm> {
    text: &'t [u8],
    file: u8,
    nodes: &'m mut Nodes<'n>,
    /// Offset after the current line, and its number.
    next: usize,
    number: u32,
    line: Option<Line>,
    depth: u8,
}

/// Read `text`, file number `file`, into `nodes`: the document's node, a
/// mapping.
pub fn parse(text: &[u8], file: u8, nodes: &mut Nodes<'_>) -> Read<u32> {
    let mut r = Reader {
        text,
        file,
        nodes,
        next: 0,
        number: 0,
        line: None,
        depth: 0,
    };
    r.advance()?;
    let Some(line) = r.line else {
        return Err(Fault {
            at: At { line: 1, column: 1 },
            what: EMPTY,
        });
    };
    let root = r.block(line.indent())?;
    if let Some(line) = r.line {
        return fault(line.at(line.from), DEEPER);
    }
    if r.nodes.get(root).kind != MAP {
        return fault(line.at(line.from), NOT_MAP);
    }
    Ok(root)
}

fn fault<T>(at: At, what: u8) -> Read<T> {
    Err(Fault { at, what })
}

/// A byte a plain scalar can start with.
const fn starts_plain(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b'-' | b'$' | b'~') || b >= 0x80
}

impl Reader<'_, '_, '_> {
    fn byte(&self, at: usize) -> u8 {
        self.text.get(at).copied().unwrap_or(0)
    }

    /// Go to the next line that holds something.
    fn advance(&mut self) -> Read<()> {
        self.line = None;
        while self.next < self.text.len() {
            let start = self.next;
            let mut end = start;
            while end < self.text.len() && self.byte(end) != b'\n' {
                end += 1;
            }
            self.next = end + 1;
            self.number += 1;
            if end > start && self.byte(end - 1) == b'\r' {
                end -= 1;
            }
            let mut from = start;
            while from < end && self.byte(from) == b' ' {
                from += 1;
            }
            let mut line = Line {
                number: self.number,
                start,
                from,
                to: end,
            };
            if end - start > u16::MAX as usize {
                return fault(line.at(start), LONG_LINE);
            }
            line.to = self.content_end(&line)?;
            if line.to > line.from {
                self.line = Some(line);
                break;
            }
        }
        Ok(())
    }

    /// Where `line`'s content ends: before its comment, and before the
    /// spaces in front of that.
    fn content_end(&self, line: &Line) -> Read<usize> {
        let mut at = line.from;
        let mut end = line.from;
        // The last byte that was not a space, which says whether a quote
        // opens here.
        let mut before = b' ';
        while at < line.to {
            let b = self.byte(at);
            let spaced = at == line.from || self.byte(at - 1) == b' ';
            if b == b'#' && spaced {
                break;
            }
            if b < b' ' {
                return fault(line.at(at), TAB);
            }
            let opens = matches!(before, b' ' | b'[' | b'{' | b',' | b':' | b'-');
            if (b == b'"' || b == b'\'') && opens && (spaced || before != b'-') {
                let mut close = at + 1;
                while close < line.to && self.byte(close) != b {
                    close += 1;
                }
                if close >= line.to {
                    return fault(line.at(at), QUOTE);
                }
                at = close;
            }
            if b != b' ' {
                before = b;
                end = at + 1;
            }
            at += 1;
        }
        Ok(end)
    }

    /// Whether what `line` holds from `from` is a list's item.
    fn is_item(&self, line: &Line) -> bool {
        self.byte(line.from) == b'-'
            && (line.to == line.from + 1 || self.byte(line.from + 1) == b' ')
    }

    /// The block that starts on the current line, `indent` spaces in.
    fn block(&mut self, indent: usize) -> Read<u32> {
        let Some(line) = self.line else {
            return fault(At::default(), NO_VALUE);
        };
        self.depth += 1;
        if self.depth > DEPTH {
            return fault(line.at(line.from), NESTED);
        }
        let node = if self.is_item(&line) {
            self.list(indent)
        } else if self.key(&line).is_some() {
            self.map(indent)
        } else {
            let node = self.flow(&line, line.from)?;
            self.advance()?;
            Ok(node)
        }?;
        self.depth -= 1;
        Ok(node)
    }

    /// The key `line` starts with, and where its value would: after `: `, or
    /// the line's end.
    fn key(&self, line: &Line) -> Option<(Span, usize)> {
        let mut at = line.from;
        let quote = self.byte(at);
        let key = if quote == b'"' || quote == b'\'' {
            at += 1;
            let start = at;
            while at < line.to && self.byte(at) != quote {
                at += 1;
            }
            let key = Span {
                start: start as u32,
                end: at as u32,
            };
            at += 1;
            key
        } else {
            if !starts_plain(quote) {
                return None;
            }
            let start = at;
            at = self.plain_end(at, line.to);
            Span {
                start: start as u32,
                end: at as u32,
            }
        };
        if key.start == key.end || at >= line.to || self.byte(at) != b':' {
            return None;
        }
        at += 1;
        if at < line.to && self.byte(at) != b' ' {
            return None;
        }
        while at < line.to && self.byte(at) == b' ' {
            at += 1;
        }
        Some((key, at))
    }

    /// Where the plain scalar at `at` ends.
    fn plain_end(&self, mut at: usize, to: usize) -> usize {
        while at < to {
            let b = self.byte(at);
            let colon = b == b':' && (at + 1 == to || self.byte(at + 1) == b' ');
            if matches!(b, b' ' | b',' | b'[' | b']' | b'{' | b'}') || colon {
                break;
            }
            at += 1;
        }
        at
    }

    fn map(&mut self, indent: usize) -> Read<u32> {
        let mut map = 0;
        let mut last = 0;
        while let Some(line) = self.line {
            if line.indent() < indent {
                break;
            }
            let at = line.at(line.from);
            if line.indent() > indent {
                return fault(at, DEEPER);
            }
            let Some((key, value)) = self.key(&line) else {
                // A list beside a mapping's keys is the parent's to refuse.
                return fault(at, NO_KEY);
            };
            if map == 0 {
                map = self.nodes.push(Node {
                    kind: MAP,
                    file: self.file,
                    at,
                    ..Node::default()
                })?;
            }
            self.fresh(map, key, at)?;
            let child = if value < line.to {
                let node = self.flow(&line, value)?;
                self.advance()?;
                node
            } else {
                self.advance()?;
                match self.line {
                    Some(under) if under.indent() > indent => self.block(under.indent())?,
                    Some(under) if under.indent() == indent && self.is_item(&under) => {
                        self.block(indent)?
                    }
                    _ => return fault(at, NOTHING),
                }
            };
            self.nodes.set_key(child, key, at);
            self.nodes.link(map, last, child);
            last = child;
        }
        Ok(map)
    }

    /// Refuse `key` when `map` has it already.
    fn fresh(&self, map: u32, key: Span, at: At) -> Read<()> {
        let mut child = self.nodes.get(map).first;
        while child != 0 {
            let node = self.nodes.get(child);
            if node.key.of(self.text) == key.of(self.text) {
                return fault(at, TWICE);
            }
            child = node.next;
        }
        Ok(())
    }

    fn list(&mut self, indent: usize) -> Read<u32> {
        let mut list = 0;
        let mut last = 0;
        while let Some(mut line) = self.line {
            // A list may stand as far in as the key it is under, whose next
            // key then ends it.
            if line.indent() < indent || line.indent() == indent && !self.is_item(&line) {
                break;
            }
            let at = line.at(line.from);
            if line.indent() > indent {
                return fault(at, DEEPER);
            }
            if list == 0 {
                list = self.nodes.push(Node {
                    kind: LIST,
                    file: self.file,
                    at,
                    ..Node::default()
                })?;
            }
            line.from += 1;
            while line.from < line.to && self.byte(line.from) == b' ' {
                line.from += 1;
            }
            let child = if line.from < line.to {
                // What follows the `- ` is a block of its own, as far in as
                // it stands.
                self.line = Some(line);
                self.block(line.indent())?
            } else {
                self.advance()?;
                match self.line {
                    Some(under) if under.indent() > indent => self.block(under.indent())?,
                    _ => return fault(at, NOT_ITEM),
                }
            };
            self.nodes.link(list, last, child);
            last = child;
        }
        Ok(list)
    }

    /// The value at `from`, which is the rest of `line`.
    fn flow(&mut self, line: &Line, from: usize) -> Read<u32> {
        let mut at = from;
        let node = self.value(line, &mut at)?;
        self.spaces(line, &mut at);
        if at < line.to {
            return fault(line.at(at), MORE);
        }
        Ok(node)
    }

    fn spaces(&self, line: &Line, at: &mut usize) {
        while *at < line.to && self.byte(*at) == b' ' {
            *at += 1;
        }
    }

    fn value(&mut self, line: &Line, at: &mut usize) -> Read<u32> {
        self.spaces(line, at);
        let here = line.at(*at);
        if *at >= line.to {
            return fault(here, NO_VALUE);
        }
        match self.byte(*at) {
            b'[' => self.collection(line, at, LIST, b']'),
            b'{' => self.collection(line, at, MAP, b'}'),
            _ => {
                let text = self.scalar(line, at)?;
                self.nodes.push(Node {
                    kind: SCALAR,
                    file: self.file,
                    at: here,
                    text,
                    ..Node::default()
                })
            }
        }
    }

    fn scalar(&mut self, line: &Line, at: &mut usize) -> Read<Span> {
        let from = *at;
        let quote = self.byte(from);
        if quote == b'"' || quote == b'\'' {
            let mut end = from + 1;
            while end < line.to && self.byte(end) != quote {
                if quote == b'"' && self.byte(end) == b'\\' {
                    return fault(line.at(end), ESCAPE);
                }
                end += 1;
            }
            if end >= line.to {
                return fault(line.at(from), QUOTE);
            }
            *at = end + 1;
            // `''` inside single quotes is an escaped quote.
            if quote == b'\'' && self.byte(*at) == b'\'' {
                return fault(line.at(*at), ESCAPE);
            }
            return Ok(Span {
                start: from as u32 + 1,
                end: end as u32,
            });
        }
        if !starts_plain(quote) {
            return fault(line.at(from), CHARACTER);
        }
        let end = self.plain_end(from, line.to);
        *at = end;
        Ok(Span {
            start: from as u32,
            end: end as u32,
        })
    }

    /// The list or mapping that opens at `at` and ends with `close`.
    fn collection(&mut self, line: &Line, at: &mut usize, kind: u8, close: u8) -> Read<u32> {
        let here = line.at(*at);
        self.depth += 1;
        if self.depth > DEPTH {
            return fault(here, NESTED);
        }
        *at += 1;
        let node = self.nodes.push(Node {
            kind,
            file: self.file,
            at: here,
            ..Node::default()
        })?;
        let mut last = 0;
        self.spaces(line, at);
        if *at < line.to && self.byte(*at) == close {
            *at += 1;
            self.depth -= 1;
            return Ok(node);
        }
        loop {
            self.spaces(line, at);
            let child = if kind == MAP {
                let key_at = line.at(*at);
                if *at >= line.to {
                    return fault(key_at, OPEN);
                }
                let key = self.scalar(line, at)?;
                if self.byte(*at) != b':' || *at + 1 >= line.to || self.byte(*at + 1) != b' ' {
                    return fault(line.at(*at), NO_SPACE);
                }
                *at += 1;
                self.fresh(node, key, key_at)?;
                let child = self.value(line, at)?;
                self.nodes.set_key(child, key, key_at);
                child
            } else {
                self.value(line, at)?
            };
            self.nodes.link(node, last, child);
            last = child;
            self.spaces(line, at);
            let b = self.byte(*at);
            if *at < line.to && (b == close || b == b',') {
                *at += 1;
                if b == close {
                    break;
                }
            } else {
                return fault(line.at(*at), OPEN);
            }
        }
        self.depth -= 1;
        Ok(node)
    }
}
