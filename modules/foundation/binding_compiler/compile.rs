//! From the maps' nodes to an `input::binding` image, or to the records of
//! one profile for a map that is already running.
//!
//! The files are merged first, each after the ones it includes, so the
//! including file's word stands: for a control's bindings in a set, for
//! `seats` and for `start`. Then each control's bindings become rows, a
//! source's nodes before the ones that read them.

use core::ops::Range;

use fluxor_abi::contracts::input::binding::{self as b, *};
use fluxor_abi::contracts::input::control::{self, fnv1a32, kind_from_name};
use fluxor_abi::contracts::input::gamepad;

use super::curve;
use super::names::{self, Path};
use super::yaml::{At, Node, Nodes, Span, LIST, MAP, SCALAR};

/// Files one map is made of, counting the documents' element lists.
pub const MAX_FILES: usize = 32;
/// Rows of the working tables; the image's own size is held to its
/// contract's.
pub const MAX_CONTROLS: usize = 2048;
pub const MAX_SCREEN: usize = 2048;
pub const MAX_ITEMS: usize = 8192;
pub const MAX_BINDINGS: usize = 6144;
pub const MAX_NODES: usize = 6144;
pub const MAX_CURVES: usize = 256;
pub const MAX_LINKS: usize = 64;
pub const MAX_SEAT_ROWS: usize = 64;

/// How far a stick or a trigger is from rest before it counts as pushed,
/// when no dead zone or release point of its map says so: about an eighth.
const REST: u16 = 3932;
/// How far below `at` a press lets go, when a map does not say, in
/// millionths.
const RELEASE_BELOW: u64 = curve::MILLION / 10;
/// Seats a map that says only `first_press` has.
const SEATS_DEFAULT: u8 = 4;

fluxor_rt::name_table!(
    pub KIND_NAMES = [
        b"button",
        b"axis",
        b"level",
        b"stick",
        b"delta",
        b"point",
        b"feedback",
    ]
);

/// A kind as a sentence names it: `a stick`, `an axis`.
fn a_kind(kind: u8) -> &'static [u8] {
    fluxor_rt::name_table!(
        WITH_ARTICLE = [
            b"a button",
            b"an axis",
            b"a level",
            b"a stick",
            b"a delta",
            b"a point",
            b"a feedback",
        ]
    );
    WITH_ARTICLE.get(usize::from(kind))
}

/// A table over rows the caller holds.
pub struct Table<'a, T> {
    pub rows: &'a mut [T],
    pub len: usize,
}

impl<'a, T: Copy> Table<'a, T> {
    pub fn new(rows: &'a mut [T]) -> Table<'a, T> {
        Table { rows, len: 0 }
    }

    fn push(&mut self, row: T) -> Option<usize> {
        let at = self.len;
        *self.rows.get_mut(at)? = row;
        self.len = at + 1;
        Some(at)
    }

    pub fn all(&self) -> &[T] {
        self.rows.get(..self.len).unwrap_or(&[])
    }

    fn get(&self, at: usize) -> Option<&T> {
        self.all().get(at)
    }
}

/// A name a map declares: a control, a set, a profile or a screen element.
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct Decl {
    pub hash: u32,
    pub name: Span,
    pub at: At,
    pub file: u8,
    pub kind: u8,
    pub out: u8,
    pub sources: u8,
}

/// What a file says of one control in one set, of the map or of a profile.
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct Item {
    pub control: u16,
    pub set: u8,
    pub profile: u8,
    pub file: u8,
    /// The value: a binding or a list of them.
    pub node: u32,
}

/// `include_set`: `set` has what the set named by `node` has.
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct Link {
    pub set: u8,
    pub from: u8,
    pub node: u32,
}

/// The tables the compiler works in.
pub struct Tables<'a> {
    pub controls: Table<'a, Decl>,
    pub sets: Table<'a, Decl>,
    pub profiles: Table<'a, Decl>,
    pub screen: Table<'a, Decl>,
    pub items: Table<'a, Item>,
    pub links: Table<'a, Link>,
    pub bindings: Table<'a, b::Binding>,
    pub nodes: Table<'a, b::Node>,
    pub curves: Table<'a, u64>,
    pub seat_rows: Table<'a, [u8; 3]>,
}

/// Errors, one line each: `file:line:column: error: what`.
pub struct Diag<'a> {
    pub buf: &'a mut [u8],
    pub len: usize,
    pub errors: u32,
    /// The current line does not fit, and is left out.
    mute: bool,
}

/// Room a line is started with; a longer one is cut.
const LINE: usize = 640;

impl<'a> Diag<'a> {
    pub fn new(buf: &'a mut [u8], len: usize) -> Diag<'a> {
        Diag {
            buf,
            len,
            errors: 0,
            mute: false,
        }
    }

    pub fn s(&mut self, text: &[u8]) -> &mut Self {
        if !self.mute {
            for b in text {
                if let Some(at) = self.buf.get_mut(self.len) {
                    *at = *b;
                    self.len += 1;
                }
            }
        }
        self
    }

    pub fn n(&mut self, v: u32) -> &mut Self {
        let mut digits = [0u8; 10];
        let mut left = v;
        let mut at = digits.len();
        while let Some(i) = at.checked_sub(1) {
            at = i;
            if let Some(d) = digits.get_mut(i) {
                *d = b'0' + (left % 10) as u8;
            }
            left /= 10;
            if left == 0 {
                break;
            }
        }
        self.s(digits.get(at..).unwrap_or(&[]))
    }

    /// Start an error at `at` of `path`.
    pub fn at(&mut self, path: &[u8], at: At) -> &mut Self {
        self.errors += 1;
        self.mute = self.len + LINE > self.buf.len();
        self.s(path)
            .s(b":")
            .n(at.line)
            .s(b":")
            .n(at.column)
            .s(b": error: ")
    }

    /// Start an error about `path` as a whole.
    pub fn file(&mut self, path: &[u8]) -> &mut Self {
        self.errors += 1;
        self.mute = self.len + LINE > self.buf.len();
        self.s(path).s(b": error: ")
    }

    pub fn end(&mut self) {
        self.s(b"\n");
        self.mute = false;
    }
}

pub struct Compiler<'t, 'w, 'd> {
    pub texts: &'t [&'t [u8]],
    pub paths: &'t [&'t [u8]],
    pub nodes: Nodes<'w>,
    pub t: Tables<'w>,
    pub diag: Diag<'d>,
    /// Files merged, a bit each.
    merged: u32,
    seats: u8,
    seat_count: u8,
    /// The value of `start:`, 0 when no file says.
    start: u32,
    /// The first set the last file listed, `always` aside.
    first_set: Option<u8>,
}

/// A source compiled: its place in the binding, and its kind.
type Source = Option<(u16, u8)>;

impl<'t, 'w, 'd> Compiler<'t, 'w, 'd> {
    pub fn new(
        texts: &'t [&'t [u8]],
        paths: &'t [&'t [u8]],
        nodes: Nodes<'w>,
        t: Tables<'w>,
        diag: Diag<'d>,
    ) -> Self {
        Compiler {
            texts,
            paths,
            nodes,
            t,
            diag,
            merged: 0,
            seats: SEATS_SINGLE,
            seat_count: 1,
            start: 0,
            first_set: None,
        }
    }

    // ── Reading nodes ────────────────────────────────────────────────

    fn text(&self, file: u8, span: Span) -> &'t [u8] {
        span.of(self.texts.get(usize::from(file)).copied().unwrap_or(&[]))
    }

    fn key(&self, node: &Node) -> &'t [u8] {
        self.text(node.file, node.key)
    }

    /// A scalar's text; empty for a list or a mapping.
    fn scalar(&self, node: &Node) -> &'t [u8] {
        self.text(node.file, node.text)
    }

    fn path(&self, file: u8) -> &'t [u8] {
        self.paths.get(usize::from(file)).copied().unwrap_or(&[])
    }

    fn error(&mut self, file: u8, at: At) -> &mut Diag<'d> {
        let path = self.path(file);
        self.diag.at(path, at)
    }

    /// An error at `node`'s value.
    fn bad(&mut self, node: &Node) -> &mut Diag<'d> {
        self.error(node.file, node.at)
    }

    /// An error at `node`'s key.
    fn bad_key(&mut self, node: &Node) -> &mut Diag<'d> {
        self.error(node.file, node.key_at)
    }

    fn full(&mut self, node: &Node) {
        self.bad(node)
            .s(b"the maps have more here than the compiler holds")
            .end();
    }

    /// The children of `node`, which has to be a mapping.
    fn entries(&mut self, node: &Node, what: &[u8]) -> Option<u32> {
        if node.kind == MAP {
            return Some(node.first);
        }
        self.bad(node).s(b"expected a mapping of ").s(what).end();
        None
    }

    /// The child of mapping `node` whose key is `name`: its number, 0 for
    /// none.
    fn child_at(&self, node: &Node, name: &[u8]) -> u32 {
        let mut at = node.first;
        while at != 0 {
            let child = self.nodes.get(at);
            if self.key(&child) == name {
                break;
            }
            at = child.next;
        }
        at
    }

    fn child(&self, node: &Node, name: &[u8]) -> Option<Node> {
        match self.child_at(node, name) {
            0 => None,
            at => Some(self.nodes.get(at)),
        }
    }

    /// The row of `table` named `name`. `Err`, reported, when another name
    /// has its hash.
    fn named(
        diag: &mut Diag<'d>,
        texts: &[&[u8]],
        paths: &[&[u8]],
        table: &Table<'_, Decl>,
        name: &[u8],
        (file, at): (u8, At),
    ) -> Result<Option<usize>, ()> {
        let hash = fnv1a32(name);
        let found = table.all().iter().position(|d| d.hash == hash);
        let known = found.and_then(|i| table.get(i)).map(|d| {
            d.name
                .of(texts.get(usize::from(d.file)).copied().unwrap_or(&[]))
        });
        if hash == 0 || known.is_some_and(|k| k != name) {
            diag.at(paths.get(usize::from(file)).copied().unwrap_or(&[]), at)
                .s(b"`")
                .s(name)
                .s(b"` and `")
                .s(known.unwrap_or(b""))
                .s(b"` have one hash: rename one of them")
                .end();
            return Err(());
        }
        Ok(found)
    }

    // ── Merging the files ────────────────────────────────────────────

    /// Take in `root`, file by file, each after what it includes. An
    /// `include`'s scalars name their files: `first` is the file's number
    /// plus one.
    pub fn merge(&mut self, roots: &[u32], file: u8) {
        let bit = 1u32 << (file & 31);
        if self.merged & bit != 0 {
            return;
        }
        self.merged |= bit;
        let root = self
            .nodes
            .get(roots.get(usize::from(file)).copied().unwrap_or(0));
        let mut at = root.first;
        while at != 0 {
            let entry = self.nodes.get(at);
            let known = matches!(
                self.key(&entry),
                b"include" | b"screen" | b"controls" | b"sets" | b"start" | b"seats" | b"profiles"
            );
            if !known {
                let key = self.key(&entry);
                self.bad_key(&entry)
                    .s(b"no `")
                    .s(key)
                    .s(b"` in a map: `include`, `screen`, `controls`, `sets`, `start`, `seats` and `profiles`")
                    .end();
            }
            at = entry.next;
        }
        if let Some(include) = self.child(&root, b"include") {
            let one = include.kind == SCALAR;
            let mut at = include.first;
            if one {
                if let Some(child) = include.first.checked_sub(1) {
                    self.merge(roots, child as u8);
                }
                at = 0;
            }
            while at != 0 {
                let node = self.nodes.get(at);
                if let Some(child) = node.first.checked_sub(1) {
                    self.merge(roots, child as u8);
                }
                at = node.next;
            }
        }
        if let Some(screen) = self.child(&root, b"screen") {
            self.screen(&screen);
        }
        if let Some(controls) = self.child(&root, b"controls") {
            self.controls(&controls);
        }
        if let Some(sets) = self.child(&root, b"sets") {
            self.sets(&sets);
        }
        match self.child_at(&root, b"start") {
            0 => {}
            start => self.start = start,
        }
        if let Some(seats) = self.child(&root, b"seats") {
            self.seats(&seats);
        }
        if let Some(profiles) = self.child(&root, b"profiles") {
            self.profiles(&profiles);
        }
    }

    fn screen(&mut self, node: &Node) {
        let Some(mut at) = self.entries(node, b"screen elements and their kinds") else {
            return;
        };
        while at != 0 {
            let entry = self.nodes.get(at);
            at = entry.next;
            let name = self.key(&entry);
            let Some(kind) =
                kind_from_name(self.scalar(&entry)).filter(|kind| *kind != control::KIND_FEEDBACK)
            else {
                self.kind_refused(&entry, b"screen element");
                continue;
            };
            if name == b"none" {
                self.bad_key(&entry)
                    .s(b"an element named `none`, which a path writes for no element")
                    .end();
                continue;
            }
            let here = (entry.file, entry.key_at);
            let Ok(found) = Self::named(
                &mut self.diag,
                self.texts,
                self.paths,
                &self.t.screen,
                name,
                here,
            ) else {
                continue;
            };
            match found.and_then(|i| self.t.screen.get(i)).copied() {
                Some(d) if d.kind != kind => {
                    let was = self.path(d.file);
                    self.bad(&entry)
                        .s(b"`")
                        .s(name)
                        .s(b"` is ")
                        .s(a_kind(d.kind))
                        .s(b" in ")
                        .s(was)
                        .end();
                }
                Some(_) => {}
                None => {
                    let row = Decl {
                        hash: fnv1a32(name),
                        name: entry.key,
                        at: entry.key_at,
                        file: entry.file,
                        kind,
                        ..Decl::default()
                    };
                    if self.t.screen.push(row).is_none() {
                        self.full(&entry);
                    }
                }
            }
        }
    }

    fn kind_refused(&mut self, node: &Node, whose: &[u8]) {
        let kind = self.scalar(node);
        self.bad(node)
            .s(b"`")
            .s(kind)
            .s(b"` is no kind of a ")
            .s(whose)
            .s(b": `button`, `axis`, `level`, `stick`, `delta`, `point`");
        if whose == b"control" {
            self.diag.s(b", `feedback`");
        }
        self.diag.end();
    }

    fn controls(&mut self, node: &Node) {
        let Some(mut at) = self.entries(node, b"controls and their kinds") else {
            return;
        };
        while at != 0 {
            let entry = self.nodes.get(at);
            at = entry.next;
            let Some(row) = self.control(&entry) else {
                continue;
            };
            let name = self.key(&entry);
            let here = (entry.file, entry.key_at);
            let Ok(found) = Self::named(
                &mut self.diag,
                self.texts,
                self.paths,
                &self.t.controls,
                name,
                here,
            ) else {
                continue;
            };
            match found.and_then(|i| self.t.controls.get(i)).copied() {
                Some(d) if (d.kind, d.out, d.sources) != (row.kind, row.out, row.sources) => {
                    let was = self.path(d.file);
                    self.bad_key(&entry)
                        .s(b"`")
                        .s(name)
                        .s(b"` is declared otherwise in ")
                        .s(was)
                        .end();
                }
                Some(_) => {}
                None => {
                    if self.t.controls.push(row).is_none() {
                        self.full(&entry);
                    }
                }
            }
        }
    }

    /// The control `entry` declares: `name: kind`, or
    /// `name: { kind, to, sources }`.
    fn control(&mut self, entry: &Node) -> Option<Decl> {
        let mut row = Decl {
            hash: fnv1a32(self.key(entry)),
            name: entry.key,
            at: entry.key_at,
            file: entry.file,
            kind: 0,
            out: OUT_CONTROLS,
            sources: SOURCES_ALL,
        };
        let kind = if entry.kind == SCALAR {
            *entry
        } else {
            let mut at = self.entries(entry, b"`kind`, `to` and `sources`")?;
            while at != 0 {
                let field = self.nodes.get(at);
                at = field.next;
                match self.key(&field) {
                    b"kind" => {}
                    b"to" => {
                        row.out = match self.scalar(&field) {
                            b"controls" => OUT_CONTROLS,
                            b"shell" => OUT_SHELL,
                            b"ui" => OUT_UI,
                            _ => {
                                self.bad(&field)
                                    .s(b"a control goes to `controls`, `shell` or `ui`")
                                    .end();
                                return None;
                            }
                        }
                    }
                    b"sources" => row.sources = self.sources(&field)?,
                    other => {
                        self.bad_key(&field)
                            .s(b"no `")
                            .s(other)
                            .s(b"` on a control: `kind`, `to` and `sources`")
                            .end();
                        return None;
                    }
                }
            }
            match self.child(entry, b"kind") {
                Some(kind) => kind,
                None => {
                    self.bad(entry).s(b"a control without a `kind`").end();
                    return None;
                }
            }
        };
        match kind_from_name(self.scalar(&kind)) {
            Some(k) => row.kind = k,
            None => {
                self.kind_refused(&kind, b"control");
                return None;
            }
        }
        Some(row)
    }

    fn sources(&mut self, node: &Node) -> Option<u8> {
        let mut sources = 0;
        let mut at = if node.kind == LIST { node.first } else { 0 };
        while at != 0 {
            let item = self.nodes.get(at);
            at = item.next;
            sources |= match self.scalar(&item) {
                b"device" => source_bit(control::SOURCE_DEVICE),
                b"screen" => source_bit(control::SOURCE_SCREEN),
                b"remote" => source_bit(control::SOURCE_REMOTE),
                b"agent" => source_bit(control::SOURCE_AGENT),
                _ => {
                    self.bad(&item)
                        .s(b"a source is `device`, `screen`, `remote` or `agent`")
                        .end();
                    return None;
                }
            };
        }
        if sources == 0 {
            self.bad(node)
                .s(b"`sources` is a list of one or more of `device`, `screen`, `remote` and `agent`")
                .end();
            return None;
        }
        Some(sources)
    }

    /// The row of the set `entry` names, added when `new` and it has none.
    fn set(&mut self, entry: &Node, name: Span, at: At, new: bool) -> Option<u8> {
        let text = self.text(entry.file, name);
        let Ok(found) = Self::named(
            &mut self.diag,
            self.texts,
            self.paths,
            &self.t.sets,
            text,
            (entry.file, at),
        ) else {
            return None;
        };
        if let Some(i) = found {
            return Some(i as u8);
        }
        if !new {
            self.error(entry.file, at)
                .s(b"no set `")
                .s(text)
                .s(b"` in the map")
                .end();
            return None;
        }
        if self.t.sets.len >= MAX_SETS {
            self.error(entry.file, at).s(b"a map has at most ");
            self.diag.n(MAX_SETS as u32).s(b" sets").end();
            return None;
        }
        self.t
            .sets
            .push(Decl {
                hash: fnv1a32(text),
                name,
                at,
                file: entry.file,
                ..Decl::default()
            })
            .map(|i| i as u8)
    }

    fn sets(&mut self, node: &Node) {
        let Some(mut at) = self.entries(node, b"sets") else {
            return;
        };
        self.first_set = None;
        while at != 0 {
            let entry = self.nodes.get(at);
            at = entry.next;
            let Some(set) = self.set(&entry, entry.key, entry.key_at, true) else {
                continue;
            };
            if self.first_set.is_none() && self.key(&entry) != b"always" {
                self.first_set = Some(set);
            }
            self.bound(&entry, set, NO_PROFILE);
        }
    }

    /// The controls `entry` binds in `set`, for `profile`.
    fn bound(&mut self, entry: &Node, set: u8, profile: u8) {
        let Some(mut at) = self.entries(entry, b"controls and what they are bound to") else {
            return;
        };
        while at != 0 {
            let node_at = at;
            let bound = self.nodes.get(at);
            at = bound.next;
            let name = self.key(&bound);
            if name == b"include_set" && profile == NO_PROFILE {
                self.link(node_at, set);
                continue;
            }
            let hash = fnv1a32(name);
            let Some(control) = self.t.controls.all().iter().position(|c| c.hash == hash) else {
                self.bad_key(&bound)
                    .s(b"`")
                    .s(name)
                    .s(b"` is not in `controls:`")
                    .end();
                continue;
            };
            let row = Item {
                control: control as u16,
                set,
                profile,
                file: bound.file,
                node: node_at,
            };
            if !self.put(row) {
                self.full(&bound);
                return;
            }
        }
    }

    /// Add `row`, or let it take the place of an included file's.
    fn put(&mut self, row: Item) -> bool {
        let len = self.t.items.len;
        let same = self
            .t
            .items
            .rows
            .iter_mut()
            .take(len)
            .find(|i| (i.control, i.set, i.profile) == (row.control, row.set, row.profile));
        match same {
            Some(item) => {
                *item = row;
                true
            }
            None => self.t.items.push(row).is_some(),
        }
    }

    /// `include_set: <set>`, or a list of them, on `set`. A name may be of a
    /// set this file has not come to yet, so it is looked up when all are in.
    fn link(&mut self, at: u32, set: u8) {
        let node = self.nodes.get(at);
        let mut name = if node.kind == LIST { node.first } else { at };
        while name != 0 {
            let row = Link {
                set,
                from: 0xFF,
                node: name,
            };
            if self.t.links.push(row).is_none() {
                self.full(&node);
                return;
            }
            name = if node.kind == LIST {
                self.nodes.get(name).next
            } else {
                0
            };
        }
    }

    fn profiles(&mut self, node: &Node) {
        let Some(mut at) = self.entries(node, b"profiles") else {
            return;
        };
        while at != 0 {
            let entry = self.nodes.get(at);
            at = entry.next;
            let name = self.key(&entry);
            let Ok(found) = Self::named(
                &mut self.diag,
                self.texts,
                self.paths,
                &self.t.profiles,
                name,
                (entry.file, entry.key_at),
            ) else {
                continue;
            };
            let profile = match found {
                Some(i) => i,
                None => {
                    let row = Decl {
                        hash: fnv1a32(name),
                        name: entry.key,
                        at: entry.key_at,
                        file: entry.file,
                        ..Decl::default()
                    };
                    match self.t.profiles.push(row) {
                        Some(i) => i,
                        None => {
                            self.bad_key(&entry).s(b"a map has at most ");
                            self.diag.n(MAX_PROFILES as u32).s(b" profiles").end();
                            return;
                        }
                    }
                }
            };
            let Some(mut set_at) = self.entries(&entry, b"sets") else {
                continue;
            };
            while set_at != 0 {
                let changes = self.nodes.get(set_at);
                set_at = changes.next;
                if let Some(set) = self.set(&changes, changes.key, changes.key_at, false) {
                    self.bound(&changes, set, profile as u8);
                }
            }
        }
    }

    /// `seats: <mode>`, `seats: { first_press: <count> }` or
    /// `seats: { fixed: { <device>: <seat> } }`.
    fn seats(&mut self, node: &Node) {
        self.t.seat_rows.len = 0;
        if node.kind == SCALAR {
            let (seats, count) = match self.scalar(node) {
                b"single" => (SEATS_SINGLE, 1),
                b"first_press" => (SEATS_FIRST_PRESS, SEATS_DEFAULT),
                b"fixed" => (SEATS_FIXED, 1),
                _ => {
                    self.seats_refused(node);
                    return;
                }
            };
            self.seats = seats;
            self.seat_count = count;
            return;
        }
        let mode = self.nodes.get(node.first);
        if node.kind != MAP || node.first == 0 || mode.next != 0 {
            self.seats_refused(node);
            return;
        }
        match self.key(&mode) {
            b"first_press" => {
                let count = names::decimal(self.scalar(&mode))
                    .filter(|n| (1..=control::MAX_SEATS as u32).contains(n));
                match count {
                    Some(n) => {
                        self.seats = SEATS_FIRST_PRESS;
                        self.seat_count = n as u8;
                    }
                    None => self
                        .bad(&mode)
                        .s(b"`first_press` takes how many seats there are, 1 to 8")
                        .end(),
                }
            }
            b"fixed" => {
                self.seats = SEATS_FIXED;
                self.seat_count = 1;
                let Some(mut at) = self.entries(&mode, b"devices and their seats") else {
                    return;
                };
                while at != 0 {
                    let entry = self.nodes.get(at);
                    at = entry.next;
                    self.fixed_seat(&entry);
                }
            }
            _ => self.seats_refused(node),
        }
    }

    fn seats_refused(&mut self, node: &Node) {
        self.bad(node)
            .s(b"`seats` is `single`, `first_press`, `{ first_press: <seats> }` or `{ fixed: { <device>: <seat> } }`")
            .end();
    }

    fn fixed_seat(&mut self, entry: &Node) {
        let name = self.key(entry);
        let seat = names::decimal(self.scalar(entry)).filter(|n| *n < control::MAX_SEATS as u32);
        // A bank of switches is `switch/<bank>`, as in a path.
        let bank = name.strip_prefix(b"switch/").and_then(names::decimal);
        let device = match bank {
            Some(bank) if bank < 0xFF => Some((INPUT_SWITCHES, Some(bank as u8), false)),
            _ => names::device_name(name),
        };
        let (Some(seat), Some((input, slot, false))) = (seat, device) else {
            self.bad_key(entry)
                .s(b"a fixed seat is a device (`key`, `pad`, `pad0`, `vpad`, `pointer`, `switch/0`, `screen`) and a seat, 0 to 7")
                .end();
            return;
        };
        self.seat_count = self.seat_count.max(seat as u8 + 1);
        let row = [input, slot.unwrap_or(0xFF), seat as u8];
        if self.t.seat_rows.push(row).is_none() {
            self.full(entry);
        }
    }

    // ── After the files ──────────────────────────────────────────────

    /// Give each set what the sets it includes have, and it does not say
    /// itself.
    pub fn include_sets(&mut self) {
        let mut i = 0;
        while i < self.t.links.len {
            if let Some(link) = self.t.links.get(i).copied() {
                let name = self.nodes.get(link.node);
                if let Some(from) = self.set(&name, name.text, name.at, false) {
                    if let Some(row) = self.t.links.rows.get_mut(i) {
                        row.from = from;
                    }
                }
            }
            i += 1;
        }
        // One pass per level of sets that include sets.
        let mut added = true;
        while added {
            added = false;
            for l in 0..self.t.links.len {
                let Some(link) = self.t.links.get(l).copied() else {
                    break;
                };
                let mut i = 0;
                while i < self.t.items.len {
                    let item = self.t.items.get(i).copied().unwrap_or_default();
                    i += 1;
                    if item.set != link.from || link.from == 0xFF {
                        continue;
                    }
                    let row = Item {
                        set: link.set,
                        ..item
                    };
                    let has = self.t.items.all().iter().any(|o| {
                        (o.control, o.set, o.profile) == (row.control, row.set, row.profile)
                    });
                    if has {
                        continue;
                    }
                    if self.t.items.push(row).is_none() {
                        let node = self.nodes.get(row.node);
                        self.full(&node);
                        return;
                    }
                    added = true;
                }
            }
        }
    }

    /// Which sets are on when the binder starts: the ones `start:` names, or
    /// the first the map lists.
    fn flags(&mut self) {
        let mut on = 0u32;
        if self.start == 0 {
            let first = self
                .first_set
                .or_else(|| (0..self.t.sets.len as u8).find(|i| !self.is_always(*i)));
            if let Some(set) = first {
                on |= 1 << set;
            }
        } else {
            let node = self.nodes.get(self.start);
            if node.kind == SCALAR {
                if let Some(set) = self.set(&node, node.text, node.at, false) {
                    on |= 1 << set;
                }
            } else if node.kind == LIST {
                let mut at = node.first;
                while at != 0 {
                    let item = self.nodes.get(at);
                    at = item.next;
                    if let Some(set) = self.set(&item, item.text, item.at, false) {
                        on |= 1 << set;
                    }
                }
            } else {
                self.bad(&node)
                    .s(b"`start` is a set, or a list of them")
                    .end();
            }
        }
        for i in 0..self.t.sets.len {
            let always = self.is_always(i as u8);
            if let Some(set) = self.t.sets.rows.get_mut(i) {
                set.kind = if always {
                    SET_ALWAYS | SET_START
                } else if on & 1 << i != 0 {
                    SET_START
                } else {
                    0
                };
            }
        }
    }

    fn is_always(&self, set: u8) -> bool {
        self.t
            .sets
            .get(usize::from(set))
            .is_some_and(|s| self.text(s.file, s.name) == b"always")
    }

    /// Take in the profile that file `file` holds for the map: its row, or
    /// `None`, reported, when it is not one profile and nothing else.
    pub fn profile_file(&mut self, roots: &[u32], file: u8) -> Option<u8> {
        // The map's own profiles are not this file's to change.
        self.t.profiles.len = 0;
        let len = self.t.items.len;
        let mut kept = 0;
        for i in 0..len {
            let item = self.t.items.get(i).copied().unwrap_or_default();
            if item.profile == NO_PROFILE {
                if let Some(row) = self.t.items.rows.get_mut(kept) {
                    *row = item;
                    kept += 1;
                }
            }
        }
        self.t.items.len = kept;
        let root = self
            .nodes
            .get(roots.get(usize::from(file)).copied().unwrap_or(0));
        let only = self.nodes.get(root.first);
        if self.key(&only) != b"profiles" || only.next != 0 {
            self.bad(&root)
                .s(b"a file for `map` has `profiles:` and nothing else")
                .end();
            return None;
        }
        self.profiles(&only);
        if self.t.profiles.len != 1 {
            self.bad(&only)
                .s(b"a binder holds one loaded profile, so the file has one")
                .end();
            return None;
        }
        Some(0)
    }

    /// Hold the map's screen elements to the ones the documents have: the
    /// files `lists`, one element a line, `<kind> <id>`.
    pub fn elements(&mut self, lists: Range<usize>) {
        for i in 0..self.t.screen.len {
            let Some(row) = self.t.screen.get(i).copied() else {
                break;
            };
            let id = self.text(row.file, row.name);
            let mut found = None;
            for text in self.texts.get(lists.clone()).unwrap_or(&[]) {
                for line in text.split(|c| *c == b'\n') {
                    let line = line.strip_suffix(b"\r").unwrap_or(line);
                    let Some(cut) = line.iter().position(|c| *c == b' ') else {
                        continue;
                    };
                    if line.get(cut + 1..) == Some(id) {
                        found = line.get(..cut);
                    }
                }
            }
            match found {
                None => self
                    .error(row.file, row.at)
                    .s(b"the document has no element `")
                    .s(id)
                    .s(b"`")
                    .end(),
                Some(kind) if kind_from_name(kind) != Some(row.kind) => {
                    let is = match kind_from_name(kind) {
                        Some(kind) => a_kind(kind),
                        None => kind,
                    };
                    self.error(row.file, row.at)
                        .s(b"`")
                        .s(id)
                        .s(b"` is ")
                        .s(is)
                        .s(b" in the document, not ")
                        .s(a_kind(row.kind))
                        .end();
                }
                Some(_) => {}
            }
        }
    }

    // ── Bindings ─────────────────────────────────────────────────────

    /// Every binding of the map; or, with `only`, those of that profile
    /// alone.
    pub fn bindings(&mut self, only: Option<u8>) {
        self.flags();
        for control in 0..self.t.controls.len {
            for set in 0..self.t.sets.len {
                let mut i = 0;
                while i < self.t.items.len {
                    let item = self.t.items.get(i).copied().unwrap_or_default();
                    i += 1;
                    if usize::from(item.control) == control
                        && usize::from(item.set) == set
                        && only.is_none_or(|p| item.profile == p)
                    {
                        self.item(&item);
                    }
                }
            }
        }
    }

    fn item(&mut self, item: &Item) {
        let value = self.nodes.get(item.node);
        let start = self.t.bindings.len;
        let of_profile = item.profile != NO_PROFILE;
        let mut replaces = 0;
        let list = value.kind == LIST;
        let mut at = if list { value.first } else { 0 };
        if list && at == 0 {
            // An empty list takes every binding away.
            replaces = TYPES_ALL;
        }
        let mut node = value;
        loop {
            if list {
                if at == 0 {
                    break;
                }
                node = self.nodes.get(at);
                at = node.next;
            }
            if let Some(types) = self.binding(item, &node, of_profile) {
                replaces |= types;
            }
            if !list {
                break;
            }
        }
        if !of_profile {
            return;
        }
        if self.t.bindings.len == start {
            let row = b::Binding {
                control: item.control,
                set: item.set,
                profile: item.profile,
                first: self.t.nodes.len as u16,
                count: 0,
                types: 0,
                replaces,
            };
            if self.t.bindings.push(row).is_none() {
                self.full(&value);
            }
            return;
        }
        let len = self.t.bindings.len;
        for row in self.t.bindings.rows.iter_mut().take(len).skip(start) {
            row.replaces = replaces;
        }
    }

    /// One binding of `item`: the device types it names, or `None` when it
    /// is refused.
    fn binding(&mut self, item: &Item, node: &Node, of_profile: bool) -> Option<u8> {
        if node.kind == SCALAR {
            if let Some(Path::None(types)) = names::path(self.scalar(node)) {
                if of_profile {
                    return Some(types);
                }
                self.bad(node)
                    .s(b"`none` takes bindings away in a profile, and here there are none to take")
                    .end();
                return None;
            }
        }
        let control = self.t.controls.get(usize::from(item.control)).copied()?;
        let first = self.t.nodes.len;
        let (_, kind) = self.source(node, first, None)?;
        if kind != control.kind {
            let name = self.text(control.file, control.name);
            self.bad(node)
                .s(a_kind(kind))
                .s(b" bound to `")
                .s(name)
                .s(b"`, ")
                .s(a_kind(control.kind))
                .end();
            return None;
        }
        let types = self
            .t
            .nodes
            .all()
            .iter()
            .skip(first)
            .filter(|n| n.op == OP_PATH)
            .fold(0, |t, n| t | type_bit(device_input(n.arg)));
        let row = b::Binding {
            control: item.control,
            set: item.set,
            profile: item.profile,
            first: first as u16,
            count: (self.t.nodes.len - first) as u8,
            types,
            replaces: 0,
        };
        if self.t.bindings.push(row).is_none() {
            self.full(node);
            return None;
        }
        Some(types)
    }

    /// Add a node to the binding that starts at `first`: its place there.
    fn op(&mut self, at: &Node, first: usize, node: b::Node) -> Option<u16> {
        if self.t.nodes.len - first >= MAX_BINDING_NODES {
            self.bad(at).s(b"a binding of more than ");
            self.diag
                .n(MAX_BINDING_NODES as u32)
                .s(b" parts, counting each path, composite and processor")
                .end();
            return None;
        }
        match self.t.nodes.push(node) {
            Some(i) => Some((i - first) as u16),
            None => {
                self.full(at);
                None
            }
        }
    }

    /// The source `node` writes: a device path, one with shaping, or a
    /// composite. `rest` is how far a stick or trigger in it goes before
    /// the binding it is in acts, when that says.
    fn source(&mut self, node: &Node, first: usize, rest: Option<u16>) -> Source {
        if node.kind == SCALAR {
            return self.leaf(node, self.scalar(node), first, rest);
        }
        let entry = self.nodes.get(node.first);
        if node.kind != MAP || node.first == 0 || entry.next != 0 {
            self.bad(node)
                .s(b"expected one device path or one composite")
                .end();
            return None;
        }
        let key = self.key(&entry);
        if fluxor_rt::has_byte(key, b'/') {
            return self.shaped(&entry, key, first, rest);
        }
        match key {
            b"dpad" => {
                let mut row = blank(OP_DPAD);
                let [up, down, left, right] =
                    self.parts(&entry, b"up", b"down", b"left", b"right")?;
                row.a = self.part(&up, first, control::KIND_BUTTON, rest)?;
                row.b = self.part(&down, first, control::KIND_BUTTON, rest)?;
                row.c = self.part(&left, first, control::KIND_BUTTON, rest)?;
                row.d = self.part(&right, first, control::KIND_BUTTON, rest)?;
                Some((self.op(node, first, row)?, control::KIND_STICK))
            }
            b"axis" => {
                self.fields(&entry, |k| matches!(k, b"neg" | b"pos"))?;
                let (neg, pos) = (self.field(&entry, b"neg")?, self.field(&entry, b"pos")?);
                let mut row = blank(OP_AXIS);
                row.a = self.part(&neg, first, control::KIND_BUTTON, rest)?;
                row.b = self.part(&pos, first, control::KIND_BUTTON, rest)?;
                Some((self.op(node, first, row)?, control::KIND_AXIS))
            }
            b"split4" => self.split(node, &entry, first),
            b"threshold" => {
                self.fields(&entry, |k| matches!(k, b"from" | b"at" | b"release"))?;
                let from = self.field(&entry, b"from")?;
                let (at, release) = self.points(&entry)?;
                let mut row = blank(OP_THRESHOLD);
                (row.b, row.c) = (at, release);
                row.a = self.part(&from, first, control::KIND_AXIS, Some(release))?;
                Some((self.op(node, first, row)?, control::KIND_BUTTON))
            }
            b"chord" => {
                if entry.kind != LIST || self.nodes.get(entry.first).next == 0 {
                    self.bad(&entry)
                        .s(b"`chord` is a list of two buttons or more")
                        .end();
                    return None;
                }
                let mut at = entry.first;
                let mut held: Option<u16> = None;
                while at != 0 {
                    let item = self.nodes.get(at);
                    at = item.next;
                    let place = self.part(&item, first, control::KIND_BUTTON, rest)?;
                    held = Some(match held {
                        None => place,
                        Some(before) => {
                            let mut row = blank(OP_CHORD);
                            (row.a, row.b) = (before, place);
                            self.op(node, first, row)?
                        }
                    });
                }
                Some((held?, control::KIND_BUTTON))
            }
            b"toggle" => {
                let mut row = blank(OP_TOGGLE);
                row.a = self.part(&entry, first, control::KIND_BUTTON, rest)?;
                Some((self.op(node, first, row)?, control::KIND_BUTTON))
            }
            other => {
                self.bad_key(&entry)
                    .s(b"no composite `")
                    .s(other)
                    .s(b"`: `dpad`, `axis`, `split4`, `threshold`, `chord` and `toggle`")
                    .end();
                None
            }
        }
    }

    /// The four fields of a `dpad`.
    fn parts(
        &mut self,
        entry: &Node,
        a: &'static [u8],
        b: &'static [u8],
        c: &'static [u8],
        d: &'static [u8],
    ) -> Option<[Node; 4]> {
        self.fields(entry, |k| k == a || k == b || k == c || k == d)?;
        Some([
            self.field(entry, a)?,
            self.field(entry, b)?,
            self.field(entry, c)?,
            self.field(entry, d)?,
        ])
    }

    /// Refuse a field of `entry` that `known` does not name.
    fn fields(&mut self, entry: &Node, known: impl Fn(&[u8]) -> bool) -> Option<()> {
        let mut at = self.entries(entry, b"this composite's fields")?;
        while at != 0 {
            let field = self.nodes.get(at);
            at = field.next;
            let key = self.key(&field);
            if !known(key) {
                let name = self.key(entry);
                self.bad_key(&field)
                    .s(b"no `")
                    .s(key)
                    .s(b"` in `")
                    .s(name)
                    .s(b"`")
                    .end();
                return None;
            }
        }
        Some(())
    }

    fn field(&mut self, entry: &Node, name: &[u8]) -> Option<Node> {
        let field = self.child(entry, name);
        if field.is_none() {
            let of = self.key(entry);
            self.bad(entry)
                .s(b"`")
                .s(of)
                .s(b"` without `")
                .s(name)
                .s(b"`")
                .end();
        }
        field
    }

    /// The source `node` writes, which has to be of `kind`.
    fn part(&mut self, node: &Node, first: usize, kind: u8, rest: Option<u16>) -> Option<u16> {
        let (place, got) = self.source(node, first, rest)?;
        // A level is an axis that does not spring back.
        if got != kind && !(kind == control::KIND_AXIS && got == control::KIND_LEVEL) {
            self.bad(node)
                .s(a_kind(got))
                .s(b" where ")
                .s(a_kind(kind))
                .s(b" goes")
                .end();
            return None;
        }
        Some(place)
    }

    fn split(&mut self, node: &Node, entry: &Node, first: usize) -> Source {
        self.fields(entry, |k| {
            matches!(k, b"from" | b"dir" | b"at" | b"release" | b"sectors")
        })?;
        let from = self.field(entry, b"from")?;
        let dir = self.field(entry, b"dir")?;
        let mut row = blank(OP_SPLIT);
        row.arg = match self.scalar(&dir) {
            b"up" => DIR_UP,
            b"down" => DIR_DOWN,
            b"left" => DIR_LEFT,
            b"right" => DIR_RIGHT,
            _ => {
                self.bad(&dir)
                    .s(b"a direction is `up`, `down`, `left` or `right`")
                    .end();
                return None;
            }
        };
        if let Some(sectors) = self.child(entry, b"sectors") {
            match self.scalar(&sectors) {
                b"4" => row.arg |= SPLIT_FOUR,
                b"8" => {}
                _ => {
                    self.bad(&sectors)
                        .s(b"`sectors` is 4, one direction at a time, or 8, where a diagonal is two")
                        .end();
                    return None;
                }
            }
        }
        let (at, release) = self.points(entry)?;
        (row.b, row.c) = (at, release);
        row.a = self.part(&from, first, control::KIND_STICK, Some(release))?;
        Some((self.op(node, first, row)?, control::KIND_BUTTON))
    }

    /// Where a composite presses and lets go, as shares of a full push.
    fn points(&mut self, entry: &Node) -> Option<(u16, u16)> {
        let at = self.field(entry, b"at")?;
        let press = self.number(&at)?;
        if press.0 || press.1 == 0 || press.1 > curve::MILLION {
            self.bad(&at)
                .s(b"`at` is a share of a full push, above 0 and at most 1")
                .end();
            return None;
        }
        let release = match self.child(entry, b"release") {
            Some(node) => {
                let release = self.number(&node)?;
                if release.0 || share(release.1) >= share(press.1) {
                    self.bad(&node).s(b"`release` has to be below `at`").end();
                    return None;
                }
                release.1
            }
            None => match press.1.checked_sub(RELEASE_BELOW).filter(|r| *r > 0) {
                Some(release) => release,
                None => {
                    self.bad(&at)
                        .s(b"an `at` of 0.1 or less needs a `release` below it")
                        .end();
                    return None;
                }
            },
        };
        Some((share(press.1), share(release)))
    }

    /// A number: whether it is below zero, and its size in millionths.
    fn number(&mut self, node: &Node) -> Option<(bool, u64)> {
        let number = millionths(self.scalar(node));
        if number.is_none() {
            self.bad(node)
                .s(b"expected a number of at most five digits before the point and six after it")
                .end();
        }
        number
    }

    /// `path: { deadzone, curve, invert, swap, scale, toggle }`, which act
    /// in that order whatever order they are written in.
    fn shaped(&mut self, entry: &Node, path: &[u8], first: usize, rest: Option<u16>) -> Source {
        let known = |k: &[u8]| {
            matches!(
                k,
                b"deadzone" | b"curve" | b"invert" | b"swap" | b"scale" | b"toggle"
            )
        };
        let mut at = self.entries(
            entry,
            b"`deadzone`, `curve`, `invert`, `swap`, `scale` and `toggle`",
        )?;
        while at != 0 {
            let field = self.nodes.get(at);
            at = field.next;
            let key = self.key(&field);
            if !known(key) {
                self.bad_key(&field)
                    .s(b"no processor `")
                    .s(key)
                    .s(b"`: `deadzone`, `curve`, `invert`, `swap`, `scale` and `toggle`")
                    .end();
                return None;
            }
        }
        let deadzone = match self.child(entry, b"deadzone") {
            Some(node) => {
                let value = self.number(&node)?;
                if value.0 || value.1 >= curve::MILLION {
                    self.bad(&node)
                        .s(b"`deadzone` is a share of a full push, from 0 to below 1")
                        .end();
                    return None;
                }
                Some((node, share(value.1)))
            }
            None => None,
        };
        let radius = match (deadzone, rest) {
            (Some((_, zone)), Some(rest)) => Some(zone.max(rest)),
            (Some((_, zone)), None) => Some(zone),
            (None, rest) => rest,
        };
        let (mut place, kind) = self.leaf_at(entry, path, first, radius)?;
        if let Some((node, zone)) = deadzone {
            self.shapes(&node, kind, |k| {
                matches!(k, control::KIND_STICK | control::KIND_AXIS)
            })?;
            let mut row = blank(OP_DEADZONE);
            (row.a, row.b) = (place, zone);
            place = self.op(&node, first, row)?;
        }
        if let Some(node) = self.child(entry, b"curve") {
            self.shapes(&node, kind, |k| {
                matches!(
                    k,
                    control::KIND_STICK | control::KIND_AXIS | control::KIND_LEVEL
                )
            })?;
            let value = self.number(&node)?;
            if value.0 || !(curve::EXPONENT_MIN..=curve::EXPONENT_MAX).contains(&value.1) {
                self.bad(&node)
                    .s(b"`curve` is an exponent from 0.25 to 4")
                    .end();
                return None;
            }
            let known = self.t.curves.all().iter().position(|e| *e == value.1);
            let Some(curve) = known.or_else(|| self.t.curves.push(value.1)) else {
                self.full(&node);
                return None;
            };
            let mut row = blank(OP_CURVE);
            (row.a, row.b) = (place, curve as u16);
            place = self.op(&node, first, row)?;
        }
        if let Some(node) = self.child(entry, b"invert") {
            let plane = matches!(kind, control::KIND_STICK | control::KIND_DELTA);
            self.shapes(&node, kind, |k| {
                plane || matches!(k, control::KIND_AXIS | control::KIND_LEVEL)
            })?;
            let mut row = blank(OP_INVERT);
            row.a = place;
            row.arg = match self.scalar(&node) {
                b"true" if plane => AXIS_X | AXIS_Y,
                b"true" => AXIS_X,
                b"x" if plane => AXIS_X,
                b"y" if plane => AXIS_Y,
                _ => {
                    self.bad(&node)
                        .s(b"`invert` is `true`, or `x` or `y` for one axis of two")
                        .end();
                    return None;
                }
            };
            place = self.op(&node, first, row)?;
        }
        if let Some(node) = self.child(entry, b"swap") {
            self.shapes(&node, kind, |k| {
                matches!(k, control::KIND_STICK | control::KIND_DELTA)
            })?;
            self.on(&node)?;
            let mut row = blank(OP_SWAP);
            row.a = place;
            place = self.op(&node, first, row)?;
        }
        if let Some(node) = self.child(entry, b"scale") {
            self.shapes(&node, kind, |k| {
                !matches!(
                    k,
                    control::KIND_BUTTON | control::KIND_POINT | control::KIND_FEEDBACK
                )
            })?;
            let (below, value) = self.number(&node)?;
            let factor = (value * 0x1_0000 + curve::MILLION / 2) / curve::MILLION;
            if factor == 0 || factor > i32::MAX as u64 {
                self.bad(&node)
                    .s(b"`scale` is a factor up to 32767, and not 0")
                    .end();
                return None;
            }
            let factor = if below {
                -(factor as i32)
            } else {
                factor as i32
            } as u32;
            let mut row = blank(OP_SCALE);
            (row.a, row.b, row.c) = (place, factor as u16, (factor >> 16) as u16);
            place = self.op(&node, first, row)?;
        }
        if let Some(node) = self.child(entry, b"toggle") {
            self.shapes(&node, kind, |k| k == control::KIND_BUTTON)?;
            self.on(&node)?;
            let mut row = blank(OP_TOGGLE);
            row.a = place;
            place = self.op(&node, first, row)?;
        }
        Some((place, kind))
    }

    /// Refuse a processor on a kind it does not shape.
    fn shapes(&mut self, node: &Node, kind: u8, fits: impl Fn(u8) -> bool) -> Option<()> {
        if fits(kind) {
            return Some(());
        }
        let name = self.key(node);
        self.bad_key(node)
            .s(b"`")
            .s(name)
            .s(b"` does not shape ")
            .s(a_kind(kind))
            .end();
        None
    }

    fn on(&mut self, node: &Node) -> Option<()> {
        if self.scalar(node) == b"true" {
            return Some(());
        }
        let name = self.key(node);
        self.bad(node).s(b"`").s(name).s(b"` takes `true`").end();
        None
    }

    fn leaf(&mut self, node: &Node, text: &'t [u8], first: usize, rest: Option<u16>) -> Source {
        // A path written as a value stands where the value does.
        let mut entry = *node;
        entry.key_at = node.at;
        self.leaf_at(&entry, text, first, rest)
    }

    /// The device path `text`, written at `entry`'s key.
    fn leaf_at(&mut self, entry: &Node, text: &[u8], first: usize, rest: Option<u16>) -> Source {
        let mut row = blank(OP_PATH);
        let (code, kind) = match names::path(text) {
            Some(Path::Input { device, code }) => {
                let Some(kind) = path_kind(device_input(device), code) else {
                    return self.no_path(entry, text);
                };
                row.arg = device;
                (code, kind)
            }
            Some(Path::Screen(id)) => {
                let hash = fnv1a32(id);
                let Some(i) = self.t.screen.all().iter().position(|s| s.hash == hash) else {
                    self.bad_key(entry)
                        .s(b"`")
                        .s(text)
                        .s(b"` is not declared: add `")
                        .s(id)
                        .s(b"` and its kind to `screen:`")
                        .end();
                    return None;
                };
                row.arg = device(INPUT_SCREEN, None);
                row.d = i as u16;
                let kind = self.t.screen.get(i).map_or(0, |s| s.kind);
                (hash, kind)
            }
            _ => return self.no_path(entry, text),
        };
        (row.a, row.b) = (code as u16, (code >> 16) as u16);
        row.c = match kind {
            control::KIND_STICK | control::KIND_AXIS => rest.unwrap_or(REST),
            _ => 0,
        };
        Some((self.op(entry, first, row)?, kind))
    }

    fn no_path(&mut self, entry: &Node, text: &[u8]) -> Source {
        self.bad_key(entry).s(b"no device path `").s(text).s(b"`");
        if text.starts_with(b"key/") {
            self.diag
                .s(b": a key is named by position, as `KeyboardEvent.code` names it (`key/KeyW`)");
        } else if text.starts_with(b"pad") || text.starts_with(b"vpad") {
            self.diag
                .s(b": a pad has slots 0 to ")
                .n(gamepad::MAX_GAMEPADS as u32 - 1)
                .s(b", and its parts are named by position (`pad/south`) or label (`pad.label/a`)");
        }
        self.diag.end();
        None
    }

    // ── Writing ──────────────────────────────────────────────────────

    /// Write the map into `out`: its length, or `None` with the reason
    /// reported against `path`.
    pub fn image(&mut self, path: &[u8], out: &mut [u8]) -> Option<usize> {
        let mut w = Writer { out, len: 0 };
        let counts = [
            self.t.controls.len,
            self.t.sets.len,
            self.t.profiles.len,
            self.t.bindings.len,
            self.t.nodes.len,
            self.t.screen.len,
            self.t.seat_rows.len,
            self.t.curves.len,
        ];
        w.put(&MAP_MAGIC.to_le_bytes());
        w.put(&[0; 4]);
        w.put(&[self.seats, self.seat_count]);
        for n in counts {
            w.put(&(n as u16).to_le_bytes());
        }
        w.put(&[0; 2]);
        for c in self.t.controls.all() {
            let row = b::Control {
                name: c.hash,
                kind: c.kind,
                out: c.out,
                sources: c.sources,
            };
            w.put(&row.encode());
        }
        for s in self.t.sets.all() {
            let row = b::Set {
                name: s.hash,
                flags: s.kind,
            };
            w.put(&row.encode());
        }
        for p in self.t.profiles.all() {
            w.put(&p.hash.to_le_bytes());
        }
        for row in self.t.bindings.all() {
            w.put(&row.encode());
        }
        for row in self.t.nodes.all() {
            w.put(&row.encode());
        }
        for s in self.t.screen.all() {
            w.put(&s.hash.to_le_bytes());
            w.put(&[s.kind, 0, 0, 0]);
        }
        for [input, contact, seat] in self.t.seat_rows.all() {
            w.put(&[*input, *contact, *seat, 0]);
        }
        for exponent in self.t.curves.all() {
            for point in curve::table(*exponent) {
                w.put(&point.to_le_bytes());
            }
        }
        let len = w.len;
        if len > MAP_MAX {
            self.diag
                .file(path)
                .s(b"the map takes ")
                .n(len as u32)
                .s(b" bytes, and one holds at most ")
                .n(MAP_MAX as u32)
                .end();
            return None;
        }
        if let Some(at) = out.get_mut(OFF_MAP_LENGTH..OFF_MAP_LENGTH + 4) {
            at.copy_from_slice(&(len as u32).to_le_bytes());
        }
        if Map::parse(out.get(..len).unwrap_or(&[])).is_err() {
            self.diag
                .file(path)
                .s(b"the map made of it fails its own contract")
                .end();
            return None;
        }
        Some(len)
    }

    /// Write `profile` as the records a running binder loads.
    pub fn records(&mut self, path: &[u8], profile: u8, out: &mut [u8]) -> Option<usize> {
        let mut w = Writer { out, len: 0 };
        let name = self.t.profiles.get(usize::from(profile))?.hash;
        w.put(&Load::Profile { name }.encode());
        for (curve, exponent) in self.t.curves.all().iter().enumerate() {
            let points = curve::table(*exponent);
            let mut first = 0;
            while first < points.len() {
                let mut run = [0i16; LOAD_CURVE_POINTS];
                for (to, from) in run.iter_mut().zip(points.iter().skip(first)) {
                    *to = *from;
                }
                let record = Load::Curve {
                    curve: curve as u8,
                    first: first as u8,
                    points: run,
                };
                w.put(&record.encode());
                first += LOAD_CURVE_POINTS;
            }
        }
        for row in self.t.bindings.all() {
            let set = self.t.sets.get(usize::from(row.set))?.hash;
            let control = self.t.controls.get(usize::from(row.control))?.hash;
            let record = Load::Binding {
                count: row.count,
                types: row.types,
                replaces: row.replaces,
                set,
                control,
            };
            w.put(&record.encode());
            for place in 0..row.count {
                let mut node = *self
                    .t
                    .nodes
                    .get(usize::from(row.first) + usize::from(place))?;
                if node.op == OP_PATH {
                    // The running map's rows are its own: a screen element
                    // goes by its id.
                    node.d = 0;
                }
                w.put(&Load::Node { place, node }.encode());
            }
        }
        w.put(&Load::End.encode());
        if w.len > w.out.len() {
            self.diag
                .file(path)
                .s(b"the profile is larger than the compiler writes")
                .end();
            return None;
        }
        Some(w.len)
    }
}

struct Writer<'o> {
    out: &'o mut [u8],
    /// Bytes written, counting those past the end of `out`.
    len: usize,
}

impl Writer<'_> {
    fn put(&mut self, bytes: &[u8]) {
        for b in bytes {
            if let Some(at) = self.out.get_mut(self.len) {
                *at = *b;
            }
            self.len += 1;
        }
    }
}

fn blank(op: u8) -> b::Node {
    b::Node {
        op,
        arg: 0,
        a: 0,
        b: 0,
        c: 0,
        d: 0,
        e: 0,
    }
}

/// `n` millionths of a full push, rounded down.
fn share(n: u64) -> u16 {
    (n * control::VALUE_MAX as u64 / curve::MILLION) as u16
}

/// A number with a sign or none, up to five digits and up to six after a
/// point, in millionths.
fn millionths(text: &[u8]) -> Option<(bool, u64)> {
    let below = text.first() == Some(&b'-');
    let digits = if below { text.get(1..)? } else { text };
    let cut = digits.iter().position(|b| *b == b'.');
    let (whole, part) = match cut {
        Some(at) => (digits.get(..at)?, digits.get(at + 1..)?),
        None => (digits, &[][..]),
    };
    if whole.is_empty() || whole.len() > 5 || part.len() > 6 || cut.is_some() && part.is_empty() {
        return None;
    }
    let mut n = 0u64;
    for b in whole.iter().chain(part) {
        if !b.is_ascii_digit() {
            return None;
        }
        n = n * 10 + u64::from(b - b'0');
    }
    for _ in part.len()..6 {
        n *= 10;
    }
    Some((below, n))
}
