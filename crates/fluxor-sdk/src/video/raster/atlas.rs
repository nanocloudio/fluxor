//! The textures a scene's pictures and marks are in, and what has to be
//! copied into them.
//!
//! [`Textures`] is an [`Atlas`] of two layered textures: premultiplied texels,
//! four bytes each, and marks, a byte each. A picture looked up is found
//! where an earlier frame left it, or it is given a place and its rows are
//! written to the stage, a buffer of the caller's: the caller uploads what is
//! staged ([`Textures::staged`]) and copies it ([`Textures::copies`]) before
//! it draws. When the stage is full the lookup fails and the rest waits for
//! the next: what was staged stays, so a frame looked up again and again has
//! everything in the end, a part each time.
//!
//! A place is never given to another picture while the frame being written
//! has used it. Older frames need no such care: a queue copies in the order
//! it is given, after they have drawn. When a texture is full, the rows of it
//! longest unused are emptied; when the table of pictures is, a new one takes
//! the slot of the one longest unused of those where it may be, never of one
//! the frame has used. So pictures that never come again, those of a path that
//! turns, cost the ones drawn every frame nothing. One frame finds slots for
//! nine in ten of the pictures there are slots for.
//!
//! A picture made for the frame, a path's coverage or a gradient, is known by
//! what it is made of or by its bytes ([`Digest`]): the same one is not made,
//! or not sent, again.

use super::layout::CORNERS_AT;
use super::scene::{Atlas, Place};
use super::source::{Origin, Texels};
use crate::crypto::sha256::Sha256;
use fluxor_abi::contracts::glyph_pack::{self as gp, Bitmap};

/// What a copy's `pitch` is a multiple of: what WebGPU asks of one.
pub const PITCH: usize = 256;
/// Slots of the table a picture may be in ([`Shelves::slot`]). All of them are
/// looked at for it, past those that are free: a slot given up hides no other.
const PROBE: usize = 24;
/// Bytes a row of the stage that pictures share has at least.
const SHARED: usize = 1024;
/// Rows of a picture that may share the stage's rows with others.
const LOW: usize = 64;

/// One copy from the stage into a texture.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Copy {
    /// Into the texture of marks, not of texels.
    pub marks: bool,
    /// Where its first row begins in the stage, and the bytes from one row to
    /// the next.
    pub offset: u32,
    pub pitch: u32,
    pub layer: u8,
    pub x: u16,
    pub y: u16,
    pub w: u16,
    pub h: u16,
}

impl Copy {
    /// To build the table a `Textures` borrows.
    pub const EMPTY: Copy = Copy {
        marks: false,
        offset: 0,
        pitch: 0,
        layer: 0,
        x: 0,
        y: 0,
        w: 0,
        h: 0,
    };
}

/// Why a picture was not found in the lookups since [`Textures::begin`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Lack {
    /// None was missing.
    Nothing,
    /// The stage was full: the next lookup gets further.
    Stage,
    /// The textures, or their tables, hold no more with what this frame uses.
    Room,
}

/// What a picture in a texture is known by.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Name {
    /// Where it comes from.
    Of(Origin),
    /// What it is made of ([`Digest`]).
    Made([u32; 4]),
}

/// A picture in a texture.
#[derive(Clone, Copy)]
pub struct Picture {
    name: Name,
    place: Place,
    w: u16,
    h: u16,
    /// Rows of it staged so far.
    rows: u16,
    shelf: u16,
    /// The last frame that used it, the first the one that placed it. From
    /// before its shelf was last emptied, and it is gone.
    used: u32,
}

impl Picture {
    /// To build the table a `Shelves` borrows.
    pub const EMPTY: Picture = Picture {
        name: Name::Of(Origin::Unnamed),
        place: Place {
            x: 0,
            y: 0,
            layer: 0,
            opaque: false,
            clear: false,
        },
        w: 0,
        h: 0,
        rows: 0,
        shelf: 0,
        used: 0,
    };
}

/// A row of pictures across a layer.
#[derive(Clone, Copy)]
pub struct Shelf {
    layer: u8,
    y: u16,
    /// Zero: no shelf.
    h: u16,
    /// Columns taken.
    x: u16,
    /// The frame that last emptied it. None of the pictures it then held had
    /// been used by that frame, and all it holds since have been.
    since: u32,
    /// The last frame that used it, or a picture on it.
    used: u32,
}

impl Shelf {
    /// To build the table a `Shelves` borrows.
    pub const EMPTY: Shelf = Shelf {
        layer: 0,
        y: 0,
        h: 0,
        x: 0,
        since: 0,
        used: 0,
    };

    /// Whether `p`, which was placed on it, still is.
    fn holds(&self, p: &Picture) -> bool {
        p.h != 0 && self.h != 0 && p.used >= self.since
    }
}

/// What there is of a picture.
enum Found {
    /// All of it, at a place.
    Whole(Place),
    /// A place for it, in the table's `usize`th slot, some of its rows
    /// missing.
    Part(usize),
    /// Nowhere to put it.
    Nowhere,
}

/// Where the pictures of one texture are: rows of them, in layers `side`
/// pixels a side.
pub struct Shelves<'m> {
    side: u16,
    layers: u8,
    /// A power of two of them.
    pictures: &'m mut [Picture],
    shelves: &'m mut [Shelf],
    /// The frame being written: counted from one, and never back.
    frame: u32,
}

impl<'m> Shelves<'m> {
    /// The shelves of a texture of `layers` layers, `side` pixels a side,
    /// with room for as many pictures as the largest power of two that
    /// `pictures` holds, and nothing on them. `None` without room for two, or
    /// for a side longer than a place can say (`layout::CORNERS_AT`).
    pub fn new(
        side: u16,
        layers: u8,
        pictures: &'m mut [Picture],
        shelves: &'m mut [Shelf],
    ) -> Option<Self> {
        if u32::from(side) > CORNERS_AT + 1 {
            return None;
        }
        let log = pictures.len().checked_ilog2().filter(|log| *log != 0)?;
        let n = 1usize.checked_shl(log)?;
        let mut out = Shelves {
            side,
            layers,
            pictures: pictures.get_mut(..n)?,
            shelves,
            frame: 1,
        };
        out.clear();
        Some(out)
    }

    /// Forget every picture.
    pub fn clear(&mut self) {
        self.pictures.fill(Picture::EMPTY);
        self.shelves.fill(Shelf::EMPTY);
    }

    /// Go on to the next frame. After the last there is a number for, two
    /// years of them at sixty a second, every picture is forgotten and the
    /// count begins again: a use from before it would look like a later one.
    fn begin(&mut self) {
        self.frame = match self.frame.checked_add(1) {
            Some(next) => next,
            None => {
                self.clear();
                1
            }
        };
    }

    /// The `i`th, of `PROBE`, of the slots a picture of `hash` may have: a run
    /// of them in each half of the table, begun where a half of `hash` says.
    /// In a table of few some come twice.
    fn slot(&self, hash: u32, i: usize) -> usize {
        let half = self.pictures.len() / 2;
        let (base, from) = if i < PROBE / 2 {
            (0, hash & 0xFFFF)
        } else {
            (half, hash >> 16)
        };
        base + ((from as usize + i) & (half - 1))
    }

    /// The slot a picture of `hash` would be given, and the last frame that
    /// used what is there: a free one, as of frame 0, or that of the picture
    /// longest unused. `None` when the frame has used them all.
    fn spare(&self, hash: u32) -> Option<(usize, u32)> {
        let mut spare: Option<(usize, u32)> = None;
        for i in 0..PROBE {
            let at = self.slot(hash, i);
            let p = self.pictures.get(at)?;
            let shelf = self.shelves.get(usize::from(p.shelf));
            let used = shelf.filter(|s| s.holds(p)).map_or(0, |_| p.used);
            if used != self.frame && spare.is_none_or(|(_, of)| used < of) {
                spare = Some((at, used));
            }
        }
        spare
    }

    /// A slot for a new picture of `hash`. Where the frame has used them all,
    /// one of the pictures there goes to another slot it may have, so that a
    /// frame can use nearly every slot of the table.
    fn vacate(&mut self, hash: u32) -> Option<usize> {
        if let Some((at, _)) = self.spare(hash) {
            return Some(at);
        }
        let mut best: Option<(usize, usize, u32)> = None;
        for i in 0..PROBE {
            let from = self.slot(hash, i);
            let Some((to, used)) = self.spare(hash_of(self.pictures.get(from)?.name)) else {
                continue;
            };
            if best.is_none_or(|(_, _, of)| used < of) {
                best = Some((from, to, used));
            }
        }
        let (from, to, _) = best?;
        let moved = core::mem::replace(self.pictures.get_mut(from)?, Picture::EMPTY);
        *self.pictures.get_mut(to)? = moved;
        Some(from)
    }

    /// Look `name` up, and place it if it is not there. The place of a picture
    /// whose slot it takes stays unused until its shelf is emptied. `w` and `h`
    /// are not zero.
    fn find(&mut self, name: Name, w: u16, h: u16) -> Found {
        let hash = hash_of(name);
        for i in 0..PROBE {
            let at = self.slot(hash, i);
            let Some(p) = self.pictures.get_mut(at) else {
                return Found::Nowhere;
            };
            if !same(p.name, name) || (p.w, p.h) != (w, h) {
                continue;
            }
            let shelf = self.shelves.get_mut(usize::from(p.shelf));
            let Some(shelf) = shelf.filter(|s| s.holds(p)) else {
                continue;
            };
            shelf.used = self.frame;
            p.used = self.frame;
            if p.name != name {
                // The input's next frame, over the one before.
                p.name = name;
                p.rows = 0;
                (p.place.opaque, p.place.clear) = (true, true);
            }
            return if p.rows == p.h {
                Found::Whole(p.place)
            } else {
                Found::Part(at)
            };
        }
        let Some(at) = self.vacate(hash) else {
            return Found::Nowhere;
        };
        let Some(shelf) = self.shelf_for(w, h) else {
            return Found::Nowhere;
        };
        let (Some(slot), Some(s)) = (self.pictures.get_mut(at), self.shelves.get_mut(shelf)) else {
            return Found::Nowhere;
        };
        *slot = Picture {
            name,
            place: Place {
                x: s.x,
                y: s.y,
                layer: s.layer,
                opaque: true,
                clear: true,
            },
            w,
            h,
            rows: 0,
            shelf: shelf as u16,
            used: self.frame,
        };
        s.x += w;
        s.used = self.frame;
        Found::Part(at)
    }

    /// A shelf with room for a picture of `w × h`: the lowest that wastes
    /// little, a new one, or one made of the rows longest unused.
    fn shelf_for(&mut self, w: u16, h: u16) -> Option<usize> {
        let side = self.side;
        if w > side || h > side {
            return None;
        }
        let fits = |s: &Shelf| s.h >= h && u32::from(s.h) <= u32::from(h) * 5 / 4 + 4;
        let mut best: Option<(usize, u16)> = None;
        for (i, s) in self.shelves.iter().enumerate() {
            if fits(s) && side - s.x >= w && best.is_none_or(|(_, of)| s.h < of) {
                best = Some((i, s.h));
            }
        }
        if let Some((i, _)) = best {
            return Some(i);
        }
        if let Some(i) = self.open(h) {
            return Some(i);
        }
        // The rows longest unused, of one shelf or of several together.
        let mut oldest: Option<(usize, Run)> = None;
        for (i, s) in self.shelves.iter().enumerate() {
            if let Some(run) = self.run(s, h) {
                if oldest.is_none_or(|(_, of)| run.used < of.used) {
                    oldest = Some((i, run));
                }
            }
        }
        let (i, run) = oldest?;
        self.renew(i, h, run)
    }

    /// The shelves from `s` down that together are `h` rows tall, with the
    /// rows under the last where no shelf is yet. `None` when the frame uses
    /// one of them, or they are too few.
    fn run(&self, s: &Shelf, h: u16) -> Option<Run> {
        if s.h == 0 || s.used == self.frame {
            return None;
        }
        let mut run = Run {
            rows: s.h,
            used: s.used,
        };
        while run.rows < h {
            let y = s.y + run.rows;
            let below = |b: &&Shelf| b.h != 0 && b.layer == s.layer && b.y == y;
            match self.shelves.iter().find(below) {
                Some(b) if b.used == self.frame => return None,
                Some(b) => {
                    run.rows += b.h;
                    run.used = run.used.max(b.used);
                }
                None if self.side - s.y >= h => run.rows = self.side - s.y,
                None => return None,
            }
        }
        Some(run)
    }

    /// Make the rows of `run`, which begin at shelf `i`, a shelf of `h` rows
    /// and one of what they leave.
    fn renew(&mut self, i: usize, h: u16, run: Run) -> Option<usize> {
        let first = *self.shelves.get(i)?;
        let end = first.y + run.rows;
        for s in self.shelves.iter_mut() {
            if s.layer == first.layer && s.y >= first.y && s.y < end {
                // What was on it is gone, whoever takes the slot: this frame
                // has used none of it.
                s.h = 0;
            }
        }
        let tall = tall(h, run.rows);
        *self.shelves.get_mut(i)? = Shelf {
            h: tall,
            x: 0,
            since: self.frame,
            used: self.frame,
            ..first
        };
        let rest = run.rows - tall;
        if rest != 0 {
            match self.shelves.iter_mut().find(|s| s.h == 0) {
                Some(s) => {
                    *s = Shelf {
                        layer: first.layer,
                        y: first.y + tall,
                        h: rest,
                        x: 0,
                        since: self.frame,
                        used: run.used,
                    }
                }
                None => self.shelves.get_mut(i)?.h = run.rows,
            }
        }
        Some(i)
    }

    /// A new shelf at the end of the first layer with `h` rows left.
    fn open(&mut self, h: u16) -> Option<usize> {
        let free = self.shelves.iter().position(|s| s.h == 0)?;
        for layer in 0..self.layers {
            let mut end = 0;
            for s in self.shelves.iter() {
                if s.h != 0 && s.layer == layer {
                    end = end.max(s.y + s.h);
                }
            }
            let left = self.side - end;
            if left < h {
                continue;
            }
            let s = self.shelves.get_mut(free)?;
            *s = Shelf {
                layer,
                y: end,
                h: tall(h, left),
                x: 0,
                since: self.frame,
                used: self.frame,
            };
            return Some(free);
        }
        None
    }
}

/// Rows of a layer, and the last frame that used any of them.
#[derive(Clone, Copy)]
struct Run {
    rows: u16,
    used: u32,
}

/// How tall a shelf for a picture of `h` rows is, of `most`: in fours, so
/// that pictures nearly alike share one.
fn tall(h: u16, most: u16) -> u16 {
    h.saturating_add(3 & h.wrapping_neg()).min(most)
}

/// Whether `a` and `b` name one picture, perhaps as it stood at another time.
fn same(a: Name, b: Name) -> bool {
    match (a, b) {
        (
            Name::Of(Origin::Surface { input: a, .. }),
            Name::Of(Origin::Surface { input: b, .. }),
        ) => a == b,
        _ => a == b,
    }
}

/// What says where in the table `name` may be: of an input, the same whatever
/// it commits.
fn hash_of(name: Name) -> u32 {
    let (a, b) = match name {
        Name::Made(digest) => return digest[0],
        Name::Of(Origin::Unnamed) => (0, 0),
        Name::Of(Origin::Resource(stamp)) => (stamp, 1),
        Name::Of(Origin::Glyph(stamp, glyph)) => (stamp, 2 + u32::from(glyph)),
        Name::Of(Origin::Surface { input, .. }) => (u32::from(input), 3 << 16),
    };
    let x = (a.wrapping_mul(0x9E37_79B1) ^ b).wrapping_mul(0x85EB_CA77);
    x ^ x >> 15
}

/// A run of the stage's rows that pictures share, side by side.
#[derive(Clone, Copy)]
struct Strip {
    at: usize,
    pitch: usize,
    rows: usize,
    /// Bytes of each row taken.
    taken: usize,
}

/// The two textures, and the stage.
pub struct Textures<'m> {
    texels: Shelves<'m>,
    marks: Shelves<'m>,
    stage: &'m mut [u8],
    used: usize,
    strip: Option<Strip>,
    copies: &'m mut [Copy],
    count: usize,
    lack: Lack,
}

impl<'m> Textures<'m> {
    /// Textures with these shelves, staging in `stage` as many pictures at a
    /// time as `copies` holds.
    pub fn new(
        texels: Shelves<'m>,
        marks: Shelves<'m>,
        stage: &'m mut [u8],
        copies: &'m mut [Copy],
    ) -> Self {
        Textures {
            texels,
            marks,
            stage,
            used: 0,
            strip: None,
            copies,
            count: 0,
            lack: Lack::Nothing,
        }
    }

    /// Begin a frame, or the same one again: what was staged has been sent.
    pub fn begin(&mut self) {
        self.texels.begin();
        self.marks.begin();
        self.used = 0;
        self.strip = None;
        self.count = 0;
        self.lack = Lack::Nothing;
    }

    /// Forget every picture: the textures are new, or nothing more fits.
    pub fn clear(&mut self) {
        self.texels.clear();
        self.marks.clear();
        self.begin();
    }

    /// The bytes to upload, from the stage's first.
    pub fn staged(&self) -> &[u8] {
        self.stage.get(..self.used).unwrap_or(&[])
    }

    /// The copies that take them to the textures, in order.
    pub fn copies(&self) -> &[Copy] {
        self.copies.get(..self.count).unwrap_or(&[])
    }

    /// What kept a picture from being found since `begin`.
    pub fn lack(&self) -> Lack {
        self.lack
    }

    /// Note what a lookup lacked. No room is the graver.
    fn short(&mut self, lack: Lack) -> Option<Place> {
        if self.lack != Lack::Room {
            self.lack = lack;
        }
        None
    }

    fn shelves(&mut self, marks: bool) -> &mut Shelves<'m> {
        if marks {
            &mut self.marks
        } else {
            &mut self.texels
        }
    }

    /// Room in the stage for up to `rows` rows of `width` bytes, of elements
    /// of `unit`: where the first begins, the bytes from one to the next, and
    /// how many there are.
    fn room(&mut self, width: usize, unit: usize, rows: usize) -> Option<(usize, usize, usize)> {
        if let Some(s) = self.strip.as_mut() {
            let from = s.taken.next_multiple_of(unit);
            if rows <= s.rows && from + width <= s.pitch {
                s.taken = from + width;
                return Some((s.at + from, s.pitch, rows));
            }
        }
        let own = width.next_multiple_of(PITCH);
        let left = self.stage.len() - self.used;
        // A low picture opens rows the next may share.
        let shared = own.max(SHARED);
        let share = rows <= LOW && shared * rows <= left;
        let pitch = if share { shared } else { own };
        let fit = rows.min(left / pitch.max(1));
        if fit == 0 {
            return None;
        }
        let at = self.used;
        self.used += pitch * fit;
        if share {
            self.strip = Some(Strip {
                at,
                pitch,
                rows,
                taken: width,
            });
        }
        Some((at, pitch, fit))
    }

    /// Note the copy of `copy`, or join it to the last when it goes on where
    /// that one ends, in the same rows of the stage.
    fn copy(&mut self, copy: Copy) -> bool {
        let bytes = if copy.marks { 1 } else { 4 };
        let last = self.count.checked_sub(1);
        if let Some(l) = last.and_then(|i| self.copies.get_mut(i)) {
            let held = u32::from(l.w) * bytes;
            let beside = l.marks == copy.marks
                && (l.layer, l.y, l.pitch) == (copy.layer, copy.y, copy.pitch)
                && l.x + l.w == copy.x
                && l.offset + held == copy.offset
                && held + u32::from(copy.w) * bytes <= l.pitch;
            if beside {
                l.w += copy.w;
                l.h = l.h.max(copy.h);
                return true;
            }
        }
        match self.copies.get_mut(self.count) {
            Some(slot) => {
                *slot = copy;
                self.count += 1;
                true
            }
            None => false,
        }
    }

    /// The place of the picture `name` names, `w × h`. `row(y, out)` writes
    /// all of row `y` of it, for one that is not there.
    fn place(
        &mut self,
        marks: bool,
        name: Name,
        (w, h): (u16, u16),
        mut row: impl FnMut(u16, &mut [u8]),
    ) -> Option<Place> {
        if w == 0 || h == 0 {
            return self.short(Lack::Room);
        }
        let slot = match self.shelves(marks).find(name, w, h) {
            Found::Whole(place) => return Some(place),
            Found::Part(slot) => slot,
            Found::Nowhere => return self.short(Lack::Room),
        };
        let p = *self.shelves(marks).pictures.get(slot)?;
        if self.count == self.copies.len() {
            return self.short(Lack::Stage);
        }
        let unit = if marks { 1 } else { 4 };
        let width = usize::from(w) * unit;
        let missing = usize::from(h - p.rows);
        let Some((at, pitch, rows)) = self.room(width, unit, missing) else {
            return self.short(Lack::Stage);
        };
        let (mut opaque, mut clear) = (p.place.opaque, p.place.clear);
        for i in 0..rows {
            let from = at + i * pitch;
            let out = self.stage.get_mut(from..from + width)?;
            row(p.rows + i as u16, out);
            let (low, high) = alphas(out, unit);
            opaque &= low == 255;
            clear &= high == 0;
        }
        let staged = self.copy(Copy {
            marks,
            offset: at as u32,
            pitch: pitch as u32,
            layer: p.place.layer,
            x: p.place.x,
            y: p.place.y + p.rows,
            w,
            h: rows as u16,
        });
        if !staged {
            return self.short(Lack::Stage);
        }
        let p = self.shelves(marks).pictures.get_mut(slot)?;
        p.rows += rows as u16;
        (p.place.opaque, p.place.clear) = (opaque, clear);
        if p.rows == p.h {
            Some(p.place)
        } else {
            self.short(Lack::Stage)
        }
    }
}

/// The least and the most alpha, or mark, of a row whose elements are `unit`
/// bytes.
fn alphas(row: &[u8], unit: usize) -> (u8, u8) {
    let (mut low, mut high) = (255, 0);
    let mut take = |v: u8| {
        low = low.min(v);
        high = high.max(v);
    };
    if unit == 1 {
        row.iter().for_each(|v| take(*v));
    } else {
        row.chunks_exact(4).for_each(|px| take(px[3]));
    }
    (low, high)
}

/// What a picture known by a [`Digest`] is.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    /// A pixmap's texels, and a glyph's marks, no origin was said for.
    Texels = 1,
    Glyph,
    /// The corners of a shape.
    Corners,
    /// The marks of a block of a large path, or of a mask.
    Marks,
    /// The marks of a small path.
    Path,
    /// The coverage of an arc or a shadow.
    Cover,
    /// A gradient or a pattern.
    Paint,
    /// A picture through a matrix.
    Sampled,
    /// A picture scaled down by the mean.
    Averaged,
    /// A group's pixels.
    Group,
}

/// The digest of what a picture is made of: of everything that makes its
/// bytes what they are, or of the bytes. Two of one digest are one picture.
pub struct Digest(Sha256);

impl Digest {
    /// The digest of a picture of `kind`, `w × h`.
    pub fn new(kind: Kind, (w, h): (u16, u16)) -> Digest {
        let mut hash = Sha256::new();
        let ([a, b], [c, d]) = (w.to_le_bytes(), h.to_le_bytes());
        hash.update(&[kind as u8, a, b, c, d]);
        Digest(hash)
    }

    pub fn bytes(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }

    pub fn numbers<const N: usize>(&mut self, numbers: [i64; N]) {
        for n in numbers {
            self.0.update(&n.to_le_bytes());
        }
    }

    /// The first half of it.
    pub fn name(self) -> [u32; 4] {
        let digest = self.0.finalize();
        let word = |i: usize| {
            let b = |j: usize| digest.get(i * 4 + j).copied().unwrap_or(0);
            u32::from_le_bytes([b(0), b(1), b(2), b(3)])
        };
        [word(0), word(1), word(2), word(3)]
    }
}

impl Atlas for Textures<'_> {
    fn texels(&mut self, t: &Texels<'_>) -> Option<Place> {
        let size = (t.width(), t.height());
        let name = match t.origin() {
            Origin::Unnamed => {
                let mut digest = Digest::new(Kind::Texels, size);
                t.describe(&mut digest);
                Name::Made(digest.name())
            }
            origin => Name::Of(origin),
        };
        self.place(false, name, size, |y, out| t.premultiplied_row(y, out))
    }

    fn glyph(&mut self, origin: Origin, b: &Bitmap<'_>, format: u8) -> Option<Place> {
        let stride = gp::row_bytes(format, b.w);
        let size = (b.w, b.h);
        let name = match origin {
            Origin::Unnamed => {
                let mut digest = Digest::new(Kind::Glyph, size);
                digest.bytes(&[format]);
                digest.bytes(b.data);
                Name::Made(digest.name())
            }
            origin => Name::Of(origin),
        };
        self.place(true, name, size, |y, out| {
            let from = usize::from(y) * stride;
            let row = b.data.get(from..from + stride).unwrap_or(&[]);
            match format {
                gp::FORMAT_A1 => {
                    for (x, out) in out.iter_mut().enumerate() {
                        let byte = row.get(x / 8).map_or(0, |v| *v);
                        *out = if byte << (x % 8) & 0x80 != 0 { 255 } else { 0 };
                    }
                }
                gp::FORMAT_RGBA8 => {
                    for (out, v) in out.iter_mut().zip(row.chunks_exact(4)) {
                        *out = v.get(3).map_or(0, |v| *v);
                    }
                }
                _ => {
                    for (out, v) in out.iter_mut().zip(row) {
                        *out = *v;
                    }
                }
            }
        })
    }

    fn made(
        &mut self,
        marks: bool,
        name: [u32; 4],
        size: (u16, u16),
        row: impl FnMut(u16, &mut [u8]),
    ) -> Option<Place> {
        self.place(marks, Name::Made(name), size, row)
    }
}
