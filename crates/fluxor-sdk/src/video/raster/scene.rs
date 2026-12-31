//! A frame as a GPU is given it: a record for each item, and for each square
//! of the surface the list of the items that reach it (`layout`).
//!
//! A [`Scene`] is the end of the painter that writes them. Which pixels an
//! item covers and what becomes of each is `rules`' to say, on the GPU; what
//! needs more than 32 bits is worked out here, once for the item. What the
//! GPU would do for every pixel to no effect is left out here too: a clip
//! that leaves an item whole, an item where another covers its square, the
//! inside of a border.
//!
//! What the shader has no rule of its own for is worked out here, by the same
//! code a band is drawn with, and goes to the GPU as a picture: a path's or a
//! shadow's coverage and a corner that is no circle as marks, a gradient, a
//! turned picture and a group as texels. A picture is made where the item
//! begins, in tiles, and named by what it is made of ([`Digest`]), so one that
//! moves, or that is drawn again, is found in the textures. A large path, a
//! mask and a group are named by their own bytes, worked out for every frame;
//! the others are not worked out again while they are there.
//!
//! A plain group on its own is no picture: its items are written between two
//! records that say where it begins and ends (`layout`), and the GPU draws them
//! apart and lays them over the rest. One with a mask or a filter, one inside
//! another, a picture's own and one under a clip path are pictures.
//!
//! A scene's pixels are opaque, on black. Those of a picture shown over others
//! begin clear ([`Scene::clear`]): they are premultiplied, as a group's band
//! is, and a hole takes away what is under it.
//!
//! Few items reach most squares of a page, and those are simple ones. The GPU
//! draws such a square by the shader's light form, whose pixels read no list:
//! which it is, is counted here with the items (`layout`, plain squares).
//!
//! Nothing here allocates: the records, the squares and the lists are the
//! caller's. A frame that does not fit them, or whose pictures are not all in
//! the textures yet, is refused ([`Cause`]) and is a `Band`'s to draw.

use super::atlas::{Digest, Kind};
use super::band::GROUP_BPP;
use super::coverage::{Shape, PIXEL};
use super::layout::*;
use super::path::{coverage, Cells};
use super::round::Euclid;
use super::rules::{div255, Ring, CORNER_HORIZONTAL, CORNER_JOINED, CORNER_VERTICAL, SMALL};
use super::source::{Origin, Texels};
use super::target::{
    column_range, row_range, Border, Clip, Cover, GlyphRun, GroupPixels, Masks, Picture, Source,
    Span, Target, NAMED,
};
use fluxor_abi::contracts::glyph_pack::Bitmap;
use fluxor_abi::contracts::video_draw::{PRect, FILTER_NEAREST};

/// Words in a unit of a record.
pub const UNIT: usize = 4;
/// Clip shapes an item's squares are tested against. An item cut by more is
/// cut pixel by pixel wherever it reaches.
const CLIPS_TESTED: usize = 4;
/// Pieces a scaled picture is drawn in at most (`steps`).
const PIECES: i32 = 16;
/// Columns and rows of the tiles a picture is made in.
const TILE: [i32; 2] = [128, 64];
/// Columns and rows of the blocks a large path's marks are made in: one of more
/// than [`NAMED`] either way.
const BLOCK: [i32; 2] = [256, 16];
/// Columns of them that are left out together where they cover nothing, or
/// everything.
const RUN: i32 = 16;
/// Bytes a scene works out a path's marks in: a block of a large one, or all of
/// a small one.
pub const BENCH: usize = (BLOCK[0] * BLOCK[1]) as usize;
const _: () = assert!((NAMED * NAMED) as usize == BENCH);
/// Pixels a picture's box is taken to reach at most, either way.
const FAR: i64 = 1 << 24;
/// Clip paths a record names at most.
const MASKS: usize = 8;
/// The flags of an item a plain square may have.
pub const PLAIN: u32 = ITEM_EDGES
    | ITEM_ROUND
    | ITEM_RING
    | ITEM_MARK
    | ITEM_TEXELS
    | ITEM_STRAIGHT
    | ITEM_LEVEL_X
    | ITEM_LEVEL_Y;
// The light form names a variable for each item and each shape, and has four
// bits for a pixel of the square (`plain.wgsl`).
const _: () = assert!(PLAIN_ITEMS == 8 && PLAIN_SHAPES == 4 && SQUARE == 16);
// What travels with a plain square: a variable for each item and each shape, of
// three numbers and of four. Any device takes 16 variables from one stage to
// the next, and 60 numbers in them, so none refuses the light form for these.
const _: () = assert!(PLAIN_ITEMS + PLAIN_SHAPES <= 16);
const _: () = assert!(3 * PLAIN_ITEMS + 4 * PLAIN_SHAPES <= 60);
// The farthest edge that travels is more than a radius from the pixels at the
// other end of the square, to either side.
const _: () = assert!(PLAIN_RADIUS + SQUARE * PIXEL as u32 <= 1 << 15);

/// Why a scene cannot hold a frame.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Cause {
    /// The records do not fit.
    Records,
    /// The squares' lists do not fit.
    Lists,
    /// A picture is not on the GPU, or not yet.
    Texture,
    /// A border too far away or too wide for 32 bits, corners too large for
    /// the textures, more clip paths together than a record names, more clips
    /// than its flags count, or a group that does not end.
    Shape,
}

/// How a scene whose pixels begin clear gives them ([`Scene::clear`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Clear {
    /// As they are drawn, which is what `Band::row` of a group's band holds.
    Premultiplied,
    /// Each colour divided by the alpha (`rules::unpremultiplied`), which is
    /// what `Band::row_rgba8` gives and a `VideoRaster` stream carries.
    Straight,
}

/// Where a picture's first texel, or a mark's first byte, is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Place {
    pub x: u16,
    pub y: u16,
    pub layer: u8,
    /// Every texel of it is opaque, every mark 255.
    pub opaque: bool,
    /// None of it is anything but clear.
    pub clear: bool,
}

/// The textures a scene draws from. A picture that is not there is asked
/// for by being looked up: `None` now, and a place once it has arrived.
pub trait Atlas {
    /// Where `texels` are, premultiplied.
    fn texels(&mut self, texels: &Texels<'_>) -> Option<Place>;

    /// Where the marks of a glyph are, a byte a pixel: `bitmap`, whose bytes
    /// are in `format` (`glyph_pack::FORMAT_*`).
    fn glyph(&mut self, origin: Origin, bitmap: &Bitmap<'_>, format: u8) -> Option<Place>;

    /// Where the picture of `size` that `name` names is, among the marks or
    /// the texels: `row(y, out)` writes row `y` of it, all of `out`, when it
    /// has to be made.
    fn made(
        &mut self,
        marks: bool,
        name: [u32; 4],
        size: (u16, u16),
        row: impl FnMut(u16, &mut [u8]),
    ) -> Option<Place>;
}

/// A square of the surface while a scene is written: the record of the first
/// item that shows in it, and what is counted of the items from there on that
/// reach it.
#[derive(Clone, Copy)]
pub struct Square {
    first: u32,
    /// How many there are, how many shapes they measure while it is a plain
    /// square (from bit `SHAPES` on), and SQUARE_FULL once it is none.
    count: u32,
}

impl Square {
    /// A square nothing reaches, to build the table a `Scene` borrows.
    pub const EMPTY: Square = Square { first: 0, count: 0 };

    /// More items than this many bits count are more than records can be.
    const SHAPES: u32 = 28;

    fn items(&self) -> u32 {
        self.count & ((1 << Self::SHAPES) - 1)
    }

    /// SQUARE_FULL where it is no plain square.
    fn full(&self) -> u32 {
        self.count & SQUARE_FULL
    }

    /// Count an item that measures `shapes`, or is not plain here.
    fn add(&mut self, shapes: Option<u32>) {
        self.count += 1;
        if self.full() != 0 {
            return;
        }
        let measured = self.count >> Self::SHAPES;
        match shapes {
            Some(n) if self.items() <= PLAIN_ITEMS && measured + n <= PLAIN_SHAPES => {
                self.count += n << Self::SHAPES;
            }
            _ => self.count |= SQUARE_FULL,
        }
    }
}

/// What a finished scene takes of the buffers it was given.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Extent {
    /// Words of records.
    pub records: usize,
    /// Words of lists.
    pub lists: usize,
    /// Squares to draw.
    pub squares: u32,
    /// Those of them that are no plain ones, which the shader's full form
    /// draws. The light one draws the others.
    pub full: u32,
}

/// A frame's records in the making.
pub struct Scene<'m, A> {
    width: u16,
    height: u16,
    /// The squares drawn, as pixels.
    whole: PRect,
    /// Those of them there are to draw on: all, or the box of the open group.
    room: PRect,
    /// The part of `room` items go to (`Target::narrow`), and the pixel what is
    /// drawn there begins at.
    region: PRect,
    from: [i32; 2],
    /// The first of them, and how many, across and down.
    origin: [i32; 2],
    size: [i32; 2],
    records: &'m mut [u32],
    /// Words of `records` written.
    used: usize,
    squares: &'m mut [Square],
    atlas: &'m mut A,
    /// Where a path's marks are worked out.
    bench: &'m mut [u8],
    /// The last clips written: their first word, and how many there are.
    clips: Option<(usize, usize)>,
    masks: Held,
    /// How the pixels are given, when they begin clear; `None`: they are
    /// opaque, on black.
    clear: Option<Clear>,
    /// The group whose items are being written.
    open: Option<Open>,
    refused: Option<Cause>,
}

/// A group begun in place: what its end says of it.
#[derive(Clone, Copy)]
struct Open {
    within: Box4,
    /// What cuts it (`Scene::cuts`).
    clips: u32,
    cuts: u32,
    alpha: u32,
}

impl<'m, A: Atlas> Scene<'m, A> {
    /// Squares a surface of `width × height` pixels has.
    pub const fn squares(width: u16, height: u16) -> usize {
        (width as usize).div_ceil(SQUARE as usize) * (height as usize).div_ceil(SQUARE as usize)
    }

    /// A scene of the squares of a `width × height` surface that `region`
    /// reaches, in `records` and `squares`, worked out in `bench`. `None` when
    /// `region` lies outside the surface, or `squares` or `bench` ([`BENCH`])
    /// is too short.
    pub fn new(
        (width, height): (u16, u16),
        region: PRect,
        records: &'m mut [u32],
        squares: &'m mut [Square],
        bench: &'m mut [u8],
        atlas: &'m mut A,
    ) -> Option<Self> {
        let side = SQUARE as i32;
        let (c0, c1) = column_range(region);
        let (r0, r1) = row_range(region);
        let (w, h) = (i32::from(width), i32::from(height));
        if c0 >= c1 || r0 >= r1 || c1 > w || r1 > h {
            return None;
        }
        let origin = [c0 / side, r0 / side];
        let end = [(c1 + side - 1) / side, (r1 + side - 1) / side];
        let size = [end[0] - origin[0], end[1] - origin[1]];
        let squares = squares.get_mut(..(size[0] * size[1]) as usize)?;
        squares.fill(Square::EMPTY);
        let (x, y) = (origin[0] * side, origin[1] * side);
        let whole = PRect {
            x: x as u16,
            y: y as u16,
            w: ((end[0] * side).min(w) - x) as u16,
            h: ((end[1] * side).min(h) - y) as u16,
        };
        Some(Scene {
            width,
            height,
            whole,
            room: whole,
            region: whole,
            from: [x, y],
            origin,
            size,
            records,
            used: 0,
            squares,
            atlas,
            bench: bench.get_mut(..BENCH)?,
            clips: None,
            masks: Held::NONE,
            clear: None,
            open: None,
            refused: None,
        })
    }

    /// Begin every pixel clear, take holes, and give the pixels as `answers`
    /// says. It is asked for before anything is drawn: a painter asks a target
    /// whether it is premultiplied as it draws.
    #[must_use]
    pub fn clear(self, answers: Clear) -> Self {
        Scene {
            clear: Some(answers),
            ..self
        }
    }

    /// Refuse the frame. The first cause stands.
    fn refuse(&mut self, cause: Cause) {
        self.refused.get_or_insert(cause);
    }

    /// Write the lists: what the scene takes of its buffers, or why it holds
    /// no frame.
    pub fn finish(self, lists: &mut [u32]) -> Result<Extent, Cause> {
        let endless = self.open.map(|_| Cause::Shape);
        if let Some(cause) = self.refused.or(endless) {
            return Err(cause);
        }
        let head = LISTS_HEAD as usize;
        let n = self.squares.len();
        let Some((front, entries)) = lists.split_at_mut_checked(head + n + 1) else {
            return Err(Cause::Lists);
        };
        let Some((words, starts)) = front.split_at_mut_checked(head) else {
            return Err(Cause::Lists);
        };
        let clear = match self.clear {
            None => 0,
            Some(Clear::Premultiplied) => LISTS_CLEAR,
            Some(Clear::Straight) => LISTS_CLEAR | LISTS_STRAIGHT,
        };
        words.copy_from_slice(&[
            u32::from(self.width),
            u32::from(self.height),
            pack(self.origin[0], self.origin[1]),
            self.size[0] as u32 | clear,
        ]);
        let mut at = (head + n + 1) as u32;
        let mut full = 0;
        for (start, square) in starts.iter_mut().zip(self.squares.iter_mut()) {
            *start = at | square.full();
            full += u32::from(square.full() != 0);
            let items = square.items();
            // From here on, where the square's next entry goes.
            square.count = at;
            at = at.saturating_add(items);
        }
        if let Some(end) = starts.last_mut() {
            *end = at;
        }
        if at as usize - (head + n + 1) > entries.len() {
            return Err(Cause::Lists);
        }
        let mut word = 0usize;
        while let Some(record) = self.records.get(word..self.used) {
            let [Some(flags), Some(units)] = [record.first(), record.get(1)] else {
                break;
            };
            if flags & ITEM_CLIPS != 0 {
                word += *units as usize * UNIT;
                continue;
            }
            let unit = (word / UNIT) as u32;
            word += units_of(*flags) * UNIT;
            let Some(item) = Outline::of(self.records, unit) else {
                break;
            };
            each_square(
                &item,
                self.origin,
                self.size,
                [i32::from(self.width), i32::from(self.height)],
                self.squares,
                |square, bits| {
                    if unit < square.first {
                        return;
                    }
                    if let Some(slot) = entries.get_mut(square.count as usize - (head + n + 1)) {
                        *slot = unit | bits;
                    }
                    square.count += 1;
                },
            );
        }
        Ok(Extent {
            records: self.used,
            lists: at as usize,
            squares: n as u32,
            full,
        })
    }

    /// Append a unit; whether there was room.
    fn put(&mut self, unit: [u32; UNIT]) -> bool {
        match self.records.get_mut(self.used..self.used + UNIT) {
            Some(slot) => {
                slot.copy_from_slice(&unit);
                self.used += UNIT;
                true
            }
            None => {
                self.refuse(Cause::Records);
                false
            }
        }
    }

    /// The box of `rows` and `columns` inside the region and `clip`. `None`
    /// when nothing is left of it.
    fn boxed(&self, columns: (i32, i32), rows: (i32, i32), clip: &Clip<'_>) -> Option<Box4> {
        let (c, r) = (column_range(self.region), row_range(self.region));
        let mut b = Box4 {
            x0: columns.0.max(c.0),
            y0: rows.0.max(r.0),
            x1: columns.1.min(c.1),
            y1: rows.1.min(r.1),
        };
        for shape in clip.rect.into_iter().chain(clip.rounded) {
            let (c, r) = (shape.columns(), shape.rows());
            b.x0 = b.x0.max(c.0);
            b.x1 = b.x1.min(c.1);
            b.y0 = b.y0.max(r.0);
            b.y1 = b.y1.min(r.1);
        }
        (b.x0 < b.x1 && b.y0 < b.y1).then_some(b)
    }

    /// Find the masks of the clip paths `paths`, unless they are the ones
    /// found last: whether anything shows through them all.
    fn hold(&mut self, paths: &Masks<'_>) -> bool {
        let known = [paths.stamp as usize, paths.first, paths.end];
        if self.masks.known == Some(known) {
            return !self.masks.blank;
        }
        self.masks = Held::NONE;
        if paths.end - paths.first > MASKS {
            self.refuse(Cause::Shape);
            return false;
        }
        let ((x0, x1), (y0, y1)) = (column_range(paths.region), row_range(paths.region));
        let b = Box4 { x0, y0, x1, y1 };
        for (i, slot) in (paths.first..paths.end).zip(self.masks.cuts.iter_mut()) {
            match marked(self.atlas, &b, |y| paths.row(i, y)) {
                Marked::At(within, place) => *slot = Cut { within, place },
                Marked::Blank => {
                    self.masks.blank = true;
                    break;
                }
                Marked::Lacking => {
                    self.refuse(Cause::Texture);
                    return false;
                }
            }
        }
        self.masks.known = Some(known);
        self.masks.count = paths.end - paths.first;
        !self.masks.blank
    }

    /// Call `put` with each unit of what cuts an item inside `b`: how many
    /// shapes and masks that is, as a record's flags have them. `None` when
    /// nothing of the item is left, or the scene is refused.
    fn each_cut(
        &mut self,
        clip: &Clip<'_>,
        b: &Box4,
        mut put: impl FnMut(&mut Self, [u32; UNIT]),
    ) -> Option<u32> {
        let mut cuts = 0;
        for shape in clip.rect.into_iter().chain(clip.rounded) {
            let o = self.edges(shape)?;
            if !o.cover().holds(b) {
                if cuts >> 16 == 0xFF {
                    // As many as the flags count.
                    self.refuse(Cause::Shape);
                    return None;
                }
                cuts += 1 << 16;
                o.units().into_iter().for_each(|unit| put(self, unit));
            }
        }
        if clip.paths.is_empty() {
            return Some(cuts);
        }
        if !self.hold(&clip.paths) {
            return None;
        }
        for i in 0..self.masks.count {
            let Cut { within, place } = *self.masks.cuts.get(i)?;
            let inside = within.meet(b)?;
            if place.opaque && inside == *b {
                continue;
            }
            cuts += 1 << 24;
            let edges = [within.x0, within.y0, within.x1, within.y1];
            put(self, edges.map(|v| (v * 64) as u32));
            let at = u32::from(place.x) | u32::from(place.y) << 16;
            put(self, [at, u32::from(place.layer), 0, 0]);
        }
        Some(cuts)
    }

    /// What cuts an item inside `b`: the unit it begins at, and how much there
    /// is (`each_cut`).
    fn cuts(&mut self, clip: &Clip<'_>, b: &Box4) -> Option<(u32, u32)> {
        // Whether they are the ones before again.
        let (at, len) = self.clips.unwrap_or((0, 0));
        let (mut next, mut same) = (at + UNIT, len != 0);
        let mut units = 1;
        let cuts = self.each_cut(clip, b, |me, unit| {
            same = same && me.records.get(next..next + UNIT) == Some(unit.as_slice());
            next += UNIT;
            units += 1;
        })?;
        if units == 1 {
            return Some((0, 0));
        }
        if same && next == at + len {
            return Some(((at / UNIT) as u32 + 1, cuts));
        }
        let start = self.used;
        let mut room = self.put([ITEM_CLIPS, units, 0, 0]);
        self.each_cut(clip, b, |me, unit| room = room && me.put(unit))?;
        if !room {
            return None;
        }
        self.clips = Some((start, self.used - start));
        Some(((start / UNIT) as u32 + 1, cuts))
    }

    /// `shape` as the shader measures it, `None` when the scene is refused.
    fn edges(&mut self, shape: &Shape) -> Option<Edges> {
        match Edges::of(shape, self.whole) {
            Some(edges) => Some(edges),
            None => {
                let square = Shape::edges(
                    i64::from(shape.x0),
                    i64::from(shape.y0),
                    i64::from(shape.x1),
                    i64::from(shape.y1),
                );
                let edges = Edges::of(&square, self.whole)?.edges;
                self.cornered(shape, edges)
            }
        }
    }

    /// `shape`, near the origin, with its edges where they are.
    fn exact(&mut self, shape: &Shape) -> Option<Edges> {
        if !shape.near() {
            self.refuse(Cause::Shape);
            return None;
        }
        match Edges::exact(shape) {
            Some(edges) => Some(edges),
            None => self.cornered(shape, [shape.x0, shape.y0, shape.x1, shape.y1]),
        }
    }

    /// `shape` with its four corners as marks: the pixels whose centre lies as
    /// far out as a corner's square, both ways, moved together into one
    /// picture (`layout`). `edges` measure the others.
    fn cornered(&mut self, shape: &Shape, edges: [i32; 4]) -> Option<Edges> {
        let r = |c: usize, axis: usize| i64::from(shape.radii[c][axis]);
        // The pixels before `inner` and from `outer` on, of `from..to`.
        let sides = |(from, to): (i32, i32), (lo, hi): (i32, i32), inner: i64, outer: i64| {
            let inner = ((i64::from(lo) + inner + 31) >> 6) as i32;
            let outer = ((i64::from(hi) - outer - 32) >> 6) as i32 + 1;
            let inner = inner.max(from).min(to);
            (inner, outer.max(inner).min(to))
        };
        let ((x0, x1), (y0, y1)) = (shape.columns(), shape.rows());
        let (left, right) = sides(
            (x0, x1),
            (shape.x0, shape.x1),
            r(0, 0).max(r(3, 0)),
            r(1, 0).max(r(2, 0)),
        );
        let (top, bottom) = sides(
            (y0, y1),
            (shape.y0, shape.y1),
            r(0, 1).max(r(1, 1)),
            r(3, 1).max(r(2, 1)),
        );
        let (w, h) = (left - x0 + x1 - right, top - y0 + y1 - bottom);
        if w == 0 || h == 0 {
            // No pixel's centre is in a corner.
            return Some(Edges {
                edges,
                radii: [0; 4],
            });
        }
        let most = 0..=CORNERS_AT as i32;
        if !most.contains(&w) || !most.contains(&h) {
            self.refuse(Cause::Shape);
            return None;
        }
        let size = (w as u16, h as u16);
        let mut digest = Digest::new(Kind::Corners, size);
        shape.describe([x0, y0], &mut digest);
        let place = self.atlas.made(true, digest.name(), size, |y, out| {
            let y = y0 + i32::from(y);
            let py = if y < top { y } else { y - top + bottom };
            for (x, out) in (x0..).zip(out) {
                let px = if x < left { x } else { x - left + right };
                *out = shape.at(px, py) as u8;
            }
        });
        let Some(place) = place else {
            self.refuse(Cause::Texture);
            return None;
        };
        // Where the marks of pixel 0 would be, before and after the middle.
        let at = |first: u16, pixel: i32| (i32::from(first) - pixel) as u32 & CORNERS_AT;
        #[allow(
            clippy::manual_clamp,
            reason = "an edge is stored in fifteen bits; `clamp` would link its panic into every module"
        )]
        let within = |v: i32| v.max(0).min(0x7FFF);
        let before = at(place.x, x0) | at(place.y, y0) << 12;
        let after = at(place.x, right - left + x0) | at(place.y, bottom - top + y0) << 12;
        let corners = [
            CORNERS_MARKED | pack(within(left), within(top)),
            pack(within(right), within(bottom)),
            before | u32::from(place.layer) << 24,
            after,
        ];
        Some(Edges {
            edges,
            radii: corners.map(|v| v as i32),
        })
    }

    /// Write an item's record and count it in the squares it reaches.
    fn push(&mut self, item: &Item<'_>, clip: &Clip<'_>) {
        if self.refused.is_some() {
            return;
        }
        let b = &item.within;
        let Some((clips, cuts)) = self.cuts(clip, b) else {
            return;
        };
        let mut flags = item.flags;
        // A shape that covers the box whole is the box.
        let mut outer = item.outer;
        if flags & ITEM_RING == 0 && outer.is_some_and(|o| o.cover().holds(b)) {
            outer = None;
        }
        if let Some(o) = &outer {
            flags |= ITEM_EDGES;
            if o.radii != [0; 4] {
                flags |= ITEM_ROUND;
            }
        }
        let start = self.used;
        let word = |v: [i32; 4]| v.map(|v| v as u32);
        let head = [
            flags | cuts,
            pack(b.x0, b.y0),
            pack(b.x1, b.y1),
            item.colour,
        ];
        let mut room = self.put(head) && self.put([clips, item.place, item.mark, item.layers]);
        if let Some(o) = &outer {
            room = room && self.put(word(o.edges));
            if flags & ITEM_ROUND != 0 {
                room = room && self.put(word(o.radii));
            }
        }
        if let Some((ring, inner)) = &item.ring {
            room = room && self.put(word(inner.edges)) && self.put(word(inner.radii));
            if flags & ITEM_SIDES != 0 {
                let [a, b, c, d] = ring.corners;
                let corners = a | b << 8 | c << 16 | d << 24;
                room = room
                    && self.put(word(ring.widths))
                    && self.put(item.sides)
                    && self.put([corners, ring.same, 0, 0]);
            }
        }
        if let Some(steps) = &item.steps {
            for unit in steps {
                room = room && self.put(*unit);
            }
        }
        if !room {
            return;
        }
        // Under an item in a group are the pixels the group is laid over.
        self.count((start / UNIT) as u32, item.opaque && self.open.is_none());
    }

    /// Write where the group of `within` begins or ends, as `flags` say.
    fn bound(&mut self, flags: u32, within: &Box4, second: [u32; UNIT]) {
        if self.refused.is_some() {
            return;
        }
        let unit = (self.used / UNIT) as u32;
        let (from, to) = (pack(within.x0, within.y0), pack(within.x1, within.y1));
        if self.put([flags, from, to, 0]) && self.put(second) {
            self.count(unit, false);
        }
    }

    /// Count the record at `unit` in the squares it reaches. Where it covers one
    /// whole and is `opaque`, nothing before it shows, and the square begins
    /// with it.
    fn count(&mut self, unit: u32, opaque: bool) {
        let Some(outline) = Outline::of(self.records, unit) else {
            return;
        };
        each_square(
            &outline,
            self.origin,
            self.size,
            [i32::from(self.width), i32::from(self.height)],
            self.squares,
            |square, bits| {
                if opaque && bits == ENTRY_WHOLE | ENTRY_CLEAR {
                    *square = Square {
                        first: unit,
                        count: 0,
                    };
                }
                square.add(outline.measures(bits));
            },
        );
    }

    /// One piece of a picture: the pixels `b` of `p`, whose texels begin at
    /// `place`. `false` when they lie past what 32 bits measure.
    fn piece(
        &mut self,
        p: &Picture<'_>,
        clip: &Clip<'_>,
        place: Place,
        b: Box4,
        outer: Edges,
    ) -> bool {
        let ([dx, dy, dw, dh], [sw, sh]) = (p.to, p.extent);
        // Past `to` a layer shows the picture's edge, which is not the texel
        // that follows.
        let inside = |lo: i32, hi: i32, from: i64, d: i64| {
            i64::from(lo) * PIXEL >= from && i64::from(hi) * PIXEL <= from + d
        };
        let one = (dx | dy) & (PIXEL - 1) == 0
            && dw == sw * PIXEL
            && dh == sh * PIXEL
            && inside(b.x0, b.x1, dx, dw)
            && inside(b.y0, b.y1, dy, dh);
        let (x, y) = (
            i32::from(place.x) + p.from[0] as i32,
            i32::from(place.y) + p.from[1] as i32,
        );
        let mut item = Item {
            flags: ITEM_TEXELS,
            within: b,
            place: pack(x, y),
            layers: u32::from(place.layer) | p.alpha << 16,
            outer: Some(outer),
            opaque: p.alpha == 255 && (place.opaque || p.texels.opaque()),
            ..Item::EMPTY
        };
        if one {
            // Texel for pixel: the box's first pixel shows one of them.
            item.place = pack(x + b.x0 - (dx >> 6) as i32, y + b.y0 - (dy >> 6) as i32);
        } else {
            item.flags |= ITEM_SCALED;
            if p.filter != FILTER_NEAREST {
                item.flags |= ITEM_SMOOTH;
            }
            let (Some(across), Some(down)) = (steps(b.x0, dx, dw, sw), steps(b.y0, dy, dh, sh))
            else {
                return false;
            };
            let last = pack(sw as i32 - 1, sh as i32 - 1);
            item.steps = Some([across, down, [dw as u32, dh as u32, last, 0]]);
        }
        self.push(&item, clip);
        true
    }

    /// Call `f` with each part of `within` that one tile of a picture colours,
    /// as `ink` with the texels put in: `make` finds the tile of a box, cut
    /// from `all`, the box of the whole item. Along an axis `level` names every
    /// pixel is alike: a tile is as long as the item there, and its picture as
    /// long as a square (ITEM_LEVEL_X). Parts inside `hole` are left out.
    fn tiled(
        &mut self,
        (within, all): (Box4, Box4),
        level: [bool; 2],
        hole: Option<Whole>,
        ink: Ink,
        make: impl Fn(&mut A, &Box4, (u16, u16)) -> Option<Place>,
        mut f: impl FnMut(&mut Self, Box4, &Ink),
    ) {
        let flag = |level: bool, flag: u32| if level { flag } else { 0 };
        let levels = flag(level[0], ITEM_LEVEL_X) | flag(level[1], ITEM_LEVEL_Y);
        let side = |level: bool, side: i32| if level { i32::MAX } else { side };
        let each = [side(level[0], TILE[0]), side(level[1], TILE[1])];
        for tile in Tiles::over(within, all.around(&within), each) {
            let Some(b) = tile.meet(&within) else {
                continue;
            };
            if hole.is_some_and(|h| h.holds(&b)) {
                continue;
            }
            let long = |level: bool, n: i32| if level { SQUARE as i32 } else { n };
            let (w, h) = (
                long(level[0], tile.x1 - tile.x0),
                long(level[1], tile.y1 - tile.y0),
            );
            let Some(place) = make(self.atlas, &tile, (w as u16, h as u16)) else {
                self.refuse(Cause::Texture);
                continue;
            };
            if place.clear {
                continue;
            }
            let along = |level: bool, n: i32| if level { 0 } else { n };
            let ink = Ink {
                flags: ink.flags | levels,
                place: pack(
                    i32::from(place.x) + along(level[0], b.x0 - tile.x0),
                    i32::from(place.y) + along(level[1], b.y0 - tile.y0),
                ),
                layers: ink.layers | u32::from(place.layer),
                opaque: ink.opaque && place.opaque,
                ..ink
            };
            f(self, b, &ink);
        }
    }

    /// Call `f` with each part of `within` that is coloured alike, and how:
    /// all of it by a solid colour, a tile at a time by any other source.
    /// `all` is the box of the whole item. A border's sides have alphas of
    /// their own, which its record keeps: `sides`, with the box they are
    /// around.
    fn inked<const OPS: u64>(
        &mut self,
        (within, all): (Box4, Box4),
        source: &Source<'_, OPS>,
        sides: Option<Whole>,
        f: impl FnMut(&mut Self, Box4, &Ink),
    ) {
        let mut f = f;
        match source {
            Source::Solid(colour) => f(
                self,
                within,
                &Ink {
                    colour: u32::from_le_bytes(*colour),
                    opaque: colour[3] == 255,
                    ..Ink::EMPTY
                },
            ),
            Source::Paint {
                shader,
                alpha,
                state_alpha,
            } => {
                let premultiplied = shader.premultiplied();
                // A straight colour's alpha takes the record's before the
                // state's; a premultiplied one is scaled by both together.
                let (own, shown) = match (sides, premultiplied) {
                    (Some(_), _) => (255, *state_alpha),
                    (None, true) => (255, div255(alpha * state_alpha)),
                    (None, false) => (*alpha, *state_alpha),
                };
                let ink = Ink {
                    flags: ITEM_TEXELS | if premultiplied { 0 } else { ITEM_STRAIGHT },
                    layers: shown << 16,
                    opaque: shown == 255,
                    ..Ink::EMPTY
                };
                let make = |atlas: &mut A, tile: &Box4, size: (u16, u16)| {
                    let mut digest = Digest::new(Kind::Paint, size);
                    digest.numbers([i64::from(own)]);
                    shader.describe([tile.x0, tile.y0], &mut digest);
                    atlas.made(false, digest.name(), size, |y, out| {
                        let py = tile.y0 + i32::from(y);
                        for (px, out) in (tile.x0..).zip(out.chunks_exact_mut(4)) {
                            let [r, g, b, a] = shader.at(px, py).map_or([0; 4], |s| s.v);
                            out.copy_from_slice(&[
                                r as u8,
                                g as u8,
                                b as u8,
                                div255(own * a) as u8,
                            ]);
                        }
                    })
                };
                self.tiled((within, all), shader.level(), sides, ink, make, f);
            }
            Source::Sampled(s) => {
                let ink = Ink {
                    flags: ITEM_TEXELS,
                    layers: s.state_alpha << 16,
                    opaque: s.state_alpha == 255,
                    ..Ink::EMPTY
                };
                let make = |atlas: &mut A, tile: &Box4, size: (u16, u16)| {
                    let mut digest = Digest::new(Kind::Sampled, size);
                    s.describe([tile.x0, tile.y0], &mut digest);
                    atlas.made(false, digest.name(), size, |y, out| {
                        let py = tile.y0 + i32::from(y);
                        for (px, out) in (tile.x0..).zip(out.chunks_exact_mut(4)) {
                            out.copy_from_slice(&s.value::<OPS>(px, py).map(|v| v as u8));
                        }
                    })
                };
                self.tiled((within, all), [false; 2], None, ink, make, f);
            }
            // Only a premultiplied target has anything to take away. A hole of
            // all there is leaves a pixel as it began.
            Source::Hole(alpha) => {
                if self.clear.is_some() {
                    f(
                        self,
                        within,
                        &Ink {
                            flags: ITEM_HOLE,
                            colour: alpha << 24,
                            opaque: *alpha == 255,
                            ..Ink::EMPTY
                        },
                    );
                }
            }
        }
    }

    /// Paint the box `b` of an item, or what `mark`, whose first is `b`'s first
    /// pixel's, covers of it.
    fn through<const OPS: u64>(
        &mut self,
        (b, all): (Box4, Box4),
        mark: Option<Place>,
        clip: &Clip<'_>,
        source: &Source<'_, OPS>,
    ) {
        let Some(within) = self.boxed((b.x0, b.x1), (b.y0, b.y1), clip) else {
            return;
        };
        self.inked((within, all), source, None, |me, part, ink| {
            let mut item = ink.over(part);
            if let Some(mark) = mark {
                item.mark(&mark, &b);
            }
            me.push(&item, clip);
        });
    }

    /// Paint the box `b` of an item through the marks made of it, where they
    /// cover anything: `place`, or the frame is refused.
    fn stamped<const OPS: u64>(
        &mut self,
        (b, all): (Box4, Box4),
        place: Option<Place>,
        clip: &Clip<'_>,
        source: &Source<'_, OPS>,
    ) {
        match place {
            None => self.refuse(Cause::Texture),
            Some(place) if place.clear => {}
            Some(place) => {
                let mark = (!place.opaque).then_some(place);
                self.through((b, all), mark, clip, source);
            }
        }
    }

    /// Paint the marks on the bench: block `b` of a large path. It is painted
    /// where it covers anything: as a box where it covers all.
    fn block<const OPS: u64>(
        &mut self,
        (b, all): (Box4, Box4),
        clip: &Clip<'_>,
        source: &Source<'_, OPS>,
    ) {
        let mut x = b.x0;
        while x < b.x1 {
            // The run of columns from here on that are of one kind.
            let mut run = b;
            run.x0 = x;
            let mut kind = None;
            while x < b.x1 {
                let next = grid(x, all.x0, RUN).saturating_add(RUN).min(b.x1);
                let (mut low, mut high) = (255u8, 0u8);
                for y in b.y0..b.y1 {
                    for v in on_bench(self.bench, &b, y, x, next) {
                        low = low.min(*v);
                        high = high.max(*v);
                    }
                }
                let this = if high == 0 {
                    Run::Blank
                } else if low == 255 {
                    Run::Whole
                } else {
                    Run::Marked
                };
                if *kind.get_or_insert(this) != this {
                    break;
                }
                x = next;
            }
            run.x1 = x;
            match kind {
                Some(Run::Whole) => self.through((run, all), None, clip, source),
                Some(Run::Marked) => {
                    let bench = &*self.bench;
                    let row = |y: i32| on_bench(bench, &b, y, run.x0, run.x1);
                    match marked(self.atlas, &run, row) {
                        Marked::At(at, place) => {
                            let mark = (!place.opaque).then_some(place);
                            self.through((at, all), mark, clip, source);
                        }
                        Marked::Blank => {}
                        Marked::Lacking => self.refuse(Cause::Texture),
                    }
                }
                _ => {}
            }
        }
    }
}

/// The bytes the bench holds of columns `x0..x1` of row `y` of block `b`.
fn on_bench<'b>(bench: &'b [u8], b: &Box4, y: i32, x0: i32, x1: i32) -> &'b [u8] {
    let row = (y - b.y0) * BLOCK[0] - b.x0;
    bench
        .get((row + x0) as usize..(row + x1) as usize)
        .unwrap_or(&[])
}

/// What a run of a path's columns covers.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Run {
    Blank,
    Whole,
    Marked,
}

/// The first pixel of the tile, `each` pixels long from `from` on, that holds
/// `at`, no less than `from`.
fn grid(at: i32, from: i32, each: i32) -> i32 {
    at - (at - from).checked_rem(each).unwrap_or(0)
}

/// Marks looked for in the textures.
enum Marked {
    /// Every one is 0.
    Blank,
    /// The box around those that are not, and where its first is.
    At(Box4, Place),
    /// They are not there yet.
    Lacking,
}

/// Find the marks of `b`, whose row `y` is `row(y)`, by their bytes.
fn marked<'b, A: Atlas>(atlas: &mut A, b: &Box4, row: impl Fn(i32) -> &'b [u8]) -> Marked {
    let (mut x0, mut x1) = (b.x1, b.x0);
    let (mut y0, mut y1) = (b.y1, b.y0);
    for y in b.y0..b.y1 {
        let marks = row(y);
        if let Some(first) = marks.iter().position(|v| *v != 0) {
            let last = marks.iter().rposition(|v| *v != 0).unwrap_or(first);
            x0 = x0.min(b.x0 + first as i32);
            x1 = x1.max(b.x0 + last as i32 + 1);
            y0 = y0.min(y);
            y1 = y + 1;
        }
    }
    if x0 >= x1 {
        return Marked::Blank;
    }
    let around = Box4 { x0, y0, x1, y1 };
    let cut = |y: i32| {
        row(y)
            .get((x0 - b.x0) as usize..(x1 - b.x0) as usize)
            .unwrap_or(&[])
    };
    let size = ((x1 - x0) as u16, (y1 - y0) as u16);
    let mut digest = Digest::new(Kind::Marks, size);
    for y in y0..y1 {
        digest.bytes(cut(y));
    }
    let place = atlas.made(true, digest.name(), size, |y, out| {
        for (out, v) in out.iter_mut().zip(cut(y0 + i32::from(y))) {
            *out = *v;
        }
    });
    match place {
        Some(place) => Marked::At(around, place),
        None => Marked::Lacking,
    }
}

/// A clip path's mask in the texture of marks, and the box around what it
/// leaves: `place` is that box's first pixel's.
#[derive(Clone, Copy)]
struct Cut {
    within: Box4,
    place: Place,
}

/// The masks last found.
struct Held {
    /// Which they were: their stamp, the first and the end.
    known: Option<[usize; 3]>,
    cuts: [Cut; MASKS],
    count: usize,
    /// One of them leaves nothing.
    blank: bool,
}

impl Held {
    const NONE: Held = Held {
        known: None,
        cuts: [Cut {
            within: Box4::NONE,
            place: Place {
                x: 0,
                y: 0,
                layer: 0,
                opaque: false,
                clear: false,
            },
        }; MASKS],
        count: 0,
        blank: false,
    };
}

/// How a part of an item is coloured: what its record says of it.
#[derive(Clone, Copy)]
struct Ink {
    flags: u32,
    colour: u32,
    place: u32,
    /// The texels' layer, and the alpha they are scaled by.
    layers: u32,
    /// Nothing under a pixel of it shows: each is opaque, or takes all away.
    opaque: bool,
}

impl Ink {
    const EMPTY: Ink = Ink {
        flags: 0,
        colour: 0,
        place: 0,
        layers: 0,
        opaque: false,
    };

    /// An item that is all of `within` in this colour.
    fn over(&self, within: Box4) -> Item<'static> {
        Item {
            flags: self.flags,
            within,
            colour: self.colour,
            place: self.place,
            layers: self.layers,
            opaque: self.opaque,
            ..Item::EMPTY
        }
    }
}

/// The tiles, `each` columns and rows from the first pixel of `all` on, that
/// reach `within`, cut to `all`, which holds it.
struct Tiles {
    within: Box4,
    all: Box4,
    each: [i32; 2],
    next: Option<[i32; 2]>,
}

impl Tiles {
    fn over(within: Box4, all: Box4, each: [i32; 2]) -> Tiles {
        let first = [
            grid(within.x0, all.x0, each[0]),
            grid(within.y0, all.y0, each[1]),
        ];
        Tiles {
            within,
            all,
            each,
            next: Some(first),
        }
    }
}

impl Iterator for Tiles {
    type Item = Box4;

    fn next(&mut self) -> Option<Box4> {
        let [x, y] = self.next?;
        let end = [
            x.saturating_add(self.each[0]),
            y.saturating_add(self.each[1]),
        ];
        self.next = if end[0] < self.within.x1 {
            Some([end[0], y])
        } else if end[1] < self.within.y1 {
            Some([grid(self.within.x0, self.all.x0, self.each[0]), end[1]])
        } else {
            None
        };
        Some(Box4 {
            x0: x,
            y0: y,
            x1: end[0].min(self.all.x1),
            y1: end[1].min(self.all.y1),
        })
    }
}

/// A box of whole pixels.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Box4 {
    x0: i32,
    y0: i32,
    x1: i32,
    y1: i32,
}

impl Box4 {
    const NONE: Box4 = Box4 {
        x0: 0,
        y0: 0,
        x1: 0,
        y1: 0,
    };

    fn of((x0, x1): (i32, i32), (y0, y1): (i32, i32)) -> Box4 {
        Box4 { x0, y0, x1, y1 }
    }

    /// What is in both; `None` when nothing is.
    fn meet(&self, other: &Box4) -> Option<Box4> {
        let b = Box4 {
            x0: self.x0.max(other.x0),
            y0: self.y0.max(other.y0),
            x1: self.x1.min(other.x1),
            y1: self.y1.min(other.y1),
        };
        (b.x0 < b.x1 && b.y0 < b.y1).then_some(b)
    }

    /// The box around both.
    fn around(&self, other: &Box4) -> Box4 {
        Box4 {
            x0: self.x0.min(other.x0),
            y0: self.y0.min(other.y0),
            x1: self.x1.max(other.x1),
            y1: self.y1.max(other.y1),
        }
    }
}

/// An item to write.
struct Item<'a> {
    flags: u32,
    within: Box4,
    colour: u32,
    place: u32,
    mark: u32,
    layers: u32,
    outer: Option<Edges>,
    ring: Option<(&'a Ring, Edges)>,
    sides: [u32; 4],
    steps: Option<[[u32; UNIT]; 3]>,
    /// Where it covers a pixel whole, nothing under it shows.
    opaque: bool,
}

impl Item<'_> {
    const EMPTY: Self = Item {
        flags: 0,
        within: Box4::NONE,
        colour: 0,
        place: 0,
        mark: 0,
        layers: 0,
        outer: None,
        ring: None,
        sides: [0; 4],
        steps: None,
        opaque: false,
    };

    /// Cover what the marks from `place` on do, the first being `b`'s first
    /// pixel's.
    fn mark(&mut self, place: &Place, b: &Box4) {
        self.flags |= ITEM_MARK;
        self.mark = pack(
            i32::from(place.x) + self.within.x0 - b.x0,
            i32::from(place.y) + self.within.y0 - b.y0,
        );
        self.layers |= u32::from(place.layer) << 8;
    }
}

/// A shape as the shader measures one: near the origin, its corners circular
/// and below `SMALL` less a pixel (`rules::coverage`), or marks
/// (`Scene::cornered`).
#[derive(Clone, Copy)]
struct Edges {
    edges: [i32; 4],
    /// The corners' radii, or CORNERS_MARKED and where their marks are.
    radii: [i32; 4],
}

impl Edges {
    /// What `shape` covers of the pixels of `region`. `None` for a shape the
    /// shader has no rule for.
    fn of(shape: &Shape, region: PRect) -> Option<Edges> {
        if shape.radii != [[0; 2]; 4] {
            return Edges::exact(shape);
        }
        // An edge past the region cuts no pixel of it, however far.
        let ((c0, c1), (r0, r1)) = (column_range(region), row_range(region));
        let within = |v: i32, lo: i32, hi: i32| v.max(lo * 64).min(hi * 64);
        Some(Edges {
            edges: [
                within(shape.x0, c0, c1),
                within(shape.y0, r0, r1),
                within(shape.x1, c0, c1),
                within(shape.y1, r0, r1),
            ],
            radii: [0; 4],
        })
    }

    /// `shape` where it stands. `None` for one the shader has no rule for.
    fn exact(shape: &Shape) -> Option<Edges> {
        let r = &shape.radii;
        let small = |r: &[i32; 2]| r[0] == r[1] && r[0] < SMALL as i32 - 64;
        if !shape.near() || !r.iter().all(small) {
            return None;
        }
        Some(Edges {
            edges: [shape.x0, shape.y0, shape.x1, shape.y1],
            radii: [r[0][0], r[1][0], r[2][0], r[3][0]],
        })
    }

    fn cover(&self) -> Whole {
        Whole::of(self.edges, self.radii)
    }

    /// The units that say it.
    fn units(&self) -> [[u32; UNIT]; 2] {
        [self.edges, self.radii].map(|unit| unit.map(|v| v as u32))
    }
}

/// The pixels a shape covers whole, as far as its edges and its corners'
/// squares say: some it covers whole inside a corner's arc are not counted.
#[derive(Clone, Copy)]
struct Whole {
    within: Box4,
    /// For each corner, clockwise from top left, the first column and row
    /// that are clear of its square, or the last ones that are, plus one.
    corners: [[i32; 2]; 4],
}

impl Whole {
    const NONE: Whole = Whole {
        within: Box4 {
            x0: 0,
            y0: 0,
            x1: 0,
            y1: 0,
        },
        corners: [[0; 2]; 4],
    };

    /// Every pixel.
    const ALL: Whole = Whole {
        within: Box4 {
            x0: i32::MIN,
            y0: i32::MIN,
            x1: i32::MAX,
            y1: i32::MAX,
        },
        corners: [
            [i32::MIN; 2],
            [i32::MAX, i32::MIN],
            [i32::MAX; 2],
            [i32::MIN, i32::MAX],
        ],
    };

    fn of([x0, y0, x1, y1]: [i32; 4], r: [i32; 4]) -> Whole {
        // A pixel is in a corner's square when its centre is.
        let low = |v: i32| (v + 31) >> 6;
        let high = |v: i32| ((v - 32) >> 6) + 1;
        let corners = if r[0] as u32 & CORNERS_MARKED != 0 {
            let two = |v: i32| [v & 0x7FFF, (v >> 16) & 0x7FFF];
            let ([left, top], [right, bottom]) = (two(r[0]), two(r[1]));
            [[left, top], [right, top], [right, bottom], [left, bottom]]
        } else {
            [
                [low(x0 + r[0]), low(y0 + r[0])],
                [high(x1 - r[1]), low(y0 + r[1])],
                [high(x1 - r[2]), high(y1 - r[2])],
                [low(x0 + r[3]), high(y1 - r[3])],
            ]
        };
        Whole {
            within: Box4 {
                x0: (x0 + 63) >> 6,
                y0: (y0 + 63) >> 6,
                x1: x1 >> 6,
                y1: y1 >> 6,
            },
            corners,
        }
    }

    /// Whether every pixel of `b` is covered whole.
    fn holds(&self, b: &Box4) -> bool {
        let (w, c) = (&self.within, &self.corners);
        b.x0 >= w.x0
            && b.y0 >= w.y0
            && b.x1 <= w.x1
            && b.y1 <= w.y1
            && !(b.x0 < c[0][0] && b.y0 < c[0][1])
            && !(b.x1 > c[1][0] && b.y0 < c[1][1])
            && !(b.x1 > c[2][0] && b.y1 > c[2][1])
            && !(b.x0 < c[3][0] && b.y1 > c[3][1])
    }
}

/// What a written record says of the squares it reaches.
struct Outline {
    within: Box4,
    /// What it covers whole; `None` where that is not known.
    cover: Option<Whole>,
    /// What a ring leaves out whole.
    hole: Option<Whole>,
    clips: [Whole; CLIPS_TESTED],
    /// Clips in `clips`; `None` when there are more, or masks.
    cut: Option<usize>,
    /// It has no flag but `PLAIN`'s.
    simple: bool,
    /// The shapes it measures where it does not cover a square whole; `None`
    /// when a corner of one has no place in a plain square.
    measured: Option<u32>,
}

/// The units of an item with `flags`.
fn units_of(flags: u32) -> usize {
    let mut units = 2;
    for (flag, more) in [
        (ITEM_EDGES, 1),
        (ITEM_ROUND, 1),
        (ITEM_RING, 2),
        (ITEM_SIDES, 3),
        (ITEM_SCALED, 3),
    ] {
        if flags & flag != 0 {
            units += more;
        }
    }
    units
}

impl Outline {
    /// The outline of the item at `unit` of `records`.
    fn of(records: &[u32], unit: u32) -> Option<Outline> {
        let read = |unit: usize| -> Option<[u32; UNIT]> {
            let at = unit * UNIT;
            let u = records.get(at..at + UNIT)?;
            Some([u[0], u[1], u[2], u[3]])
        };
        let ints = |unit: usize| read(unit).map(|u| u.map(|v| v as i32));
        let shape = |edges: usize, radii: Option<usize>| {
            let radii = match radii {
                Some(at) => ints(at)?,
                None => [0; 4],
            };
            Some(Whole::of(ints(edges)?, radii))
        };
        // Whether the radii at `unit` are those of a shape in a plain square.
        let small = |unit: usize| {
            let radii = read(unit);
            radii.is_some_and(|r| r.iter().all(|r| *r <= PLAIN_RADIUS))
        };
        let unit = unit as usize;
        let [head, from, to, _] = read(unit)?;
        let clips = read(unit + 1)?[0] as usize;
        let within = Box4 {
            x0: (from & 0xFFFF) as i32,
            y0: (from >> 16) as i32,
            x1: (to & 0xFFFF) as i32,
            y1: (to >> 16) as i32,
        };
        let mut next = unit + 2;
        let mut measured = Some(0);
        // Without edges of its own it covers its box.
        let mut cover = Some(Whole::ALL);
        if head & ITEM_EDGES != 0 {
            let round = head & ITEM_ROUND != 0;
            cover = shape(next, round.then_some(next + 1));
            // A mark is its coverage in its place.
            if head & ITEM_MARK == 0 {
                measured = (!round || small(next + 1)).then_some(1);
            }
            next += 1 + usize::from(round);
        }
        let mut hole = None;
        if head & ITEM_RING != 0 {
            cover = None;
            hole = shape(next, Some(next + 1));
            measured = measured.filter(|n| *n == 1 && small(next + 1));
            measured = measured.map(|n| n + 1);
        }
        if head & ITEM_MARK != 0 {
            cover = None;
        }
        let shapes = (head >> 16 & 0xFF) as usize;
        let mut out = Outline {
            within,
            cover,
            hole,
            clips: [Whole::NONE; CLIPS_TESTED],
            cut: (shapes <= CLIPS_TESTED && head >> 24 == 0).then_some(shapes),
            simple: head & 0xFFFF & !PLAIN == 0,
            measured,
        };
        if out.cut.is_some() {
            for (i, slot) in out.clips.iter_mut().enumerate().take(shapes) {
                *slot = shape(clips + i * 2, Some(clips + i * 2 + 1))?;
            }
        }
        Some(out)
    }

    /// The `ENTRY_*` bits of the square `s`, or `None` where the item paints
    /// nothing of it.
    fn entry(&self, s: &Box4) -> Option<u32> {
        if self.hole.is_some_and(|h| h.holds(s)) {
            return None;
        }
        let mut bits = 0;
        // A clip on whole pixels cuts the box and leaves no other trace.
        let b = &self.within;
        let boxed = s.x0 >= b.x0 && s.y0 >= b.y0 && s.x1 <= b.x1 && s.y1 <= b.y1;
        if boxed && self.cover.is_some_and(|c| c.holds(s)) {
            bits |= ENTRY_WHOLE;
        }
        let clear = self
            .cut
            .is_some_and(|n| self.clips.iter().take(n).all(|c| c.holds(s)));
        if clear {
            bits |= ENTRY_CLEAR;
        }
        Some(bits)
    }

    /// The shapes it measures of a square it has `bits` in, `None` where it is
    /// not plain there.
    fn measures(&self, bits: u32) -> Option<u32> {
        if !self.simple || bits & ENTRY_CLEAR == 0 {
            None
        } else if bits & ENTRY_WHOLE != 0 {
            Some(0)
        } else {
            self.measured
        }
    }
}

/// Call `f` with each of `squares` that `item` paints in, and its bits there.
/// `squares` begin at square `origin`, `size` of them across and down, on a
/// surface of `surface` pixels.
fn each_square(
    item: &Outline,
    origin: [i32; 2],
    size: [i32; 2],
    surface: [i32; 2],
    squares: &mut [Square],
    mut f: impl FnMut(&mut Square, u32),
) {
    let side = SQUARE as i32;
    let b = &item.within;
    let (x0, x1) = (b.x0 / side, (b.x1 - 1) / side);
    for sy in b.y0 / side..=(b.y1 - 1) / side {
        let row = (sy - origin[1]) * size[0] - origin[0];
        let Some(row) = squares.get_mut((row + x0) as usize..(row + x1 + 1) as usize) else {
            return;
        };
        for (sx, square) in (x0..).zip(row) {
            let s = Box4 {
                x0: sx * side,
                y0: sy * side,
                x1: ((sx + 1) * side).min(surface[0]),
                y1: ((sy + 1) * side).min(surface[1]),
            };
            if let Some(bits) = item.entry(&s) {
                f(square, bits);
            }
        }
    }
}

/// `x` and `y` in one word.
fn pack(x: i32, y: i32) -> u32 {
    (x as u32 & 0xFFFF) | (y as u32) << 16
}

/// The PIXMAP rule along one axis from pixel `first` on, in 32 bits: at
/// pixel `first + n` the source position, 1/256 texel, is `at + n × step +
/// floor((rest + n × step_rest) / d)`, which is `floor(((first + n) × 64 + 32
/// − origin) × texels × 256 / d) − 128`. `None` when it leaves 32 bits.
fn steps(first: i32, origin: i64, d: i64, texels: i64) -> Option<[u32; UNIT]> {
    let from = (i64::from(first) * PIXEL + PIXEL / 2 - origin) * texels * 256;
    let step = texels * 256 * PIXEL;
    let at = i32::try_from(from.div_by(d) - 128).ok()?;
    let step_whole = i32::try_from(step.div_by(d)).ok()?;
    Some([
        at as u32,
        from.rem_by(d) as u32,
        step_whole as u32,
        step.rem_by(d) as u32,
    ])
}

/// The most pixels along an axis of `d` fx whose remainders sum inside 31
/// bits (`steps`).
fn piece_len(d: i64) -> i32 {
    let most = (1i64 << 31).checked_div(d.max(1)).unwrap_or(1) - 1;
    most.clamp_to(1, 1 << 16) as i32
}

/// Whether the shader can say whose each pixel of `within` is
/// (`rules::owner`): its products are of a side's width and how far the pixel
/// lies, across that side, from the outer corner of its quarter.
fn owned(ring: &Ring, within: &Box4) -> bool {
    let fits =
        |(o0, o1): (i32, i32), (i0, i1): (i32, i32), (p0, p1): (i32, i32), a: i32, b: i32| {
            let [o0, o1, i0, i1, p0, p1] =
                [o0, o1, i0, i1, p0 * PIXEL as i32, p1 * PIXEL as i32].map(i64::from);
            // The quarters meet in the middle of the inner box, but a side is one
            // quarter's however wide it is.
            let middle = i64::midpoint(i0, i1);
            let before = middle.max(i0).min(p1) - o0;
            let after = o1 - middle.min(i1).max(p0);
            let width = i64::from(a.max(b));
            // Less than half a pixel on the outer side of the edge takes no more
            // than this from the other product.
            let most = (1i64 << 31) - i64::from(SMALL) * PIXEL;
            a.min(b) >= 0 && width < i64::from(SMALL) && before.max(after) * width < most
        };
    let (o, i, [top, right, bottom, left]) = (&ring.outer, &ring.inner, ring.widths);
    fits(
        (o.x0, o.x1),
        (i.x0, i.x1),
        (within.x0, within.x1),
        top,
        bottom,
    ) && fits(
        (o.y0, o.y1),
        (i.y0, i.y1),
        (within.y0, within.y1),
        left,
        right,
    )
}

/// `Ord::clamp` without the panic its bounds check carries.
trait ClampTo {
    fn clamp_to(self, lo: Self, hi: Self) -> Self;
}

impl ClampTo for i64 {
    fn clamp_to(self, lo: i64, hi: i64) -> i64 {
        self.max(lo).min(hi)
    }
}

impl<const OPS: u64, A: Atlas> Target<OPS> for Scene<'_, A> {
    const PARTS: bool = true;
    const ROWS: i32 = BLOCK[1];

    fn region(&self) -> PRect {
        self.region
    }

    fn narrow(&mut self, part: Option<(PRect, [i32; 2])>) {
        (self.region, self.from) = part.unwrap_or((self.room, self.from));
    }

    fn premultiplied(&self) -> bool {
        self.clear.is_some() || self.open.is_some()
    }

    fn shape(&mut self, shape: &Shape, all: &Shape, clip: &Clip<'_>, source: &Source<'_, OPS>) {
        let Some(within) = self.boxed(shape.columns(), shape.rows(), clip) else {
            return;
        };
        let Some(outer) = self.edges(shape) else {
            return;
        };
        let all = Box4::of(all.columns(), all.rows());
        self.inked((within, all), source, None, |me, b, ink| {
            let item = Item {
                outer: Some(outer),
                ..ink.over(b)
            };
            me.push(&item, clip);
        });
    }

    fn border(&mut self, border: &Border, clip: &Clip<'_>, sources: &[Source<'_, OPS>; 4]) {
        let ring = &border.ring;
        let (columns, rows) = (ring.outer.columns(), ring.outer.rows());
        let Some(within) = self.boxed(columns, rows, clip) else {
            return;
        };
        let mut sides = [0u32; 4];
        let mut solid = true;
        for (side, source) in sides.iter_mut().zip(sources) {
            *side = match source {
                Source::Solid(colour) => u32::from_le_bytes(*colour),
                Source::Paint { alpha, .. } => {
                    solid = false;
                    alpha << 24
                }
                // A border has the colours of its record.
                Source::Sampled(_) | Source::Hole(_) => return,
            };
        }
        // One colour all round, no corner's coverage halved and rounded
        // twice: whose a pixel is makes no difference.
        let whole = |c: &u32| matches!(*c, CORNER_JOINED | CORNER_HORIZONTAL | CORNER_VERTICAL);
        let one = solid && sides.iter().all(|c| *c == sides[0]) && ring.corners.iter().all(whole);
        if !one && !owned(ring, &within) {
            self.refuse(Cause::Shape);
            return;
        }
        // Whose a pixel is hangs on where the boxes stand, not on what they
        // cover alone.
        let (Some(outer), Some(inner)) = (self.exact(&ring.outer), self.exact(&ring.inner)) else {
            return;
        };
        let all = Box4::of(columns, rows);
        let hole = inner.cover();
        self.inked((within, all), &sources[0], Some(hole), |me, b, ink| {
            let ink = ink.over(b);
            let item = Item {
                flags: ink.flags | ITEM_RING | if one { 0 } else { ITEM_SIDES },
                outer: Some(outer),
                ring: Some((ring, inner)),
                sides,
                opaque: false,
                ..ink
            };
            me.push(&item, clip);
        });
    }

    fn picture(&mut self, p: &Picture<'_>, clip: &Clip<'_>) {
        let Some(within) = self.boxed(p.shown.columns(), p.shown.rows(), clip) else {
            return;
        };
        let Some(outer) = self.edges(&p.shown) else {
            return;
        };
        let ([dx, dy, dw, dh], [sw, sh]) = (p.to, p.extent);
        // A picture stretched far past the surface is drawn in pieces, each
        // short enough for its remainders.
        let (nx, ny) = (piece_len(dw), piece_len(dh));
        let near = (within.x1 - within.x0) / nx < PIECES
            && (within.y1 - within.y0) / ny < PIECES
            && steps(within.x0, dx, dw, sw).is_some()
            && steps(within.x1, dx, dw, sw).is_some()
            && steps(within.y0, dy, dh, sh).is_some()
            && steps(within.y1, dy, dh, sh).is_some();
        if p.samples() != (1, 1) || !near {
            // Its pixels, as they are shown.
            #[allow(
                clippy::manual_clamp,
                reason = "a corner past `FAR` marks as one at it; `clamp` would link its panic into every module"
            )]
            let fx = |v: i64| (v >> 6).max(-FAR).min(FAR) as i32;
            let all = Box4 {
                x0: fx(dx),
                y0: fx(dy),
                x1: fx(dx + dw) + 1,
                y1: fx(dy + dh) + 1,
            };
            let ink = Ink {
                flags: ITEM_TEXELS,
                layers: p.alpha << 16,
                opaque: p.alpha == 255,
                ..Ink::EMPTY
            };
            let make = |atlas: &mut A, tile: &Box4, size: (u16, u16)| {
                let mut digest = Digest::new(Kind::Averaged, size);
                p.describe([tile.x0, tile.y0], &mut digest);
                atlas.made(false, digest.name(), size, |y, out| {
                    let py = tile.y0 + i32::from(y);
                    for (px, out) in (tile.x0..).zip(out.chunks_exact_mut(4)) {
                        out.copy_from_slice(&p.value(px, py).map(|v| v as u8));
                    }
                })
            };
            self.tiled((within, all), [false; 2], None, ink, make, |me, b, ink| {
                let item = Item {
                    outer: Some(outer),
                    ..ink.over(b)
                };
                me.push(&item, clip);
            });
            return;
        }
        let Some(place) = self.atlas.texels(p.texels) else {
            self.refuse(Cause::Texture);
            return;
        };
        for b in Tiles::over(within, within, [nx, ny]) {
            if !self.piece(p, clip, place, b, outer) {
                return;
            }
        }
    }

    fn glyphs(&mut self, run: &GlyphRun<'_>, clip: &Clip<'_>, source: &Source<'_, OPS>) {
        let format = run.strike.format();
        let (first, end) = row_range(self.region);
        let around = |bitmap: &Bitmap<'_>, left: i32, top: i32| {
            Box4::of(
                (left, left.saturating_add(i32::from(bitmap.w))),
                (top, top.saturating_add(i32::from(bitmap.h))),
            )
        };
        // One paint goes across the run.
        let mut all: Option<Box4> = None;
        if !matches!(source, Source::Solid(_)) {
            for (_, bitmap, left, top) in run.placed(i32::MIN, i32::MAX) {
                let b = around(&bitmap, left, top);
                all = Some(all.map_or(b, |a| a.around(&b)));
            }
        }
        for (glyph, bitmap, left, top) in run.placed(first, end) {
            let b = around(&bitmap, left, top);
            if self.boxed((b.x0, b.x1), (b.y0, b.y1), clip).is_none() {
                continue;
            }
            let origin = run.strike.origin(glyph);
            let Some(place) = self.atlas.glyph(origin, &bitmap, format) else {
                self.refuse(Cause::Texture);
                continue;
            };
            if !place.clear {
                let mark = (!place.opaque).then_some(place);
                self.through((b, all.unwrap_or(b)), mark, clip, source);
            }
        }
    }

    /// The marks of a large path are blocks of a few rows, most of which cover
    /// nothing or everything.
    fn cells(
        &mut self,
        cells: &Cells<'_>,
        evenodd: bool,
        all: Span,
        clip: &Clip<'_>,
        source: &Source<'_, OPS>,
    ) {
        let all = Box4::of((all.lo, all.hi), (all.first, all.end));
        let [w, h] = BLOCK;
        let (lo, hi) = cells.columns();
        let (first, end) = cells.rows();
        let mut y = first;
        while y < end {
            let next = grid(y, all.y0, h).saturating_add(h).min(end);
            // Each row's running sum, from block to block.
            let mut sums = [0i32; BLOCK[1] as usize];
            let mut x = lo;
            while x < hi {
                let b = Box4 {
                    x0: x,
                    y0: y,
                    x1: grid(x, all.x0, w).saturating_add(w).min(hi),
                    y1: next,
                };
                let part = (b.x0 - lo) as usize..(b.x1 - lo) as usize;
                let rows = self.bench.chunks_exact_mut(w as usize);
                for ((y, sum), out) in (b.y0..b.y1).zip(sums.iter_mut()).zip(rows) {
                    let row = cells.row(y).get(part.clone()).unwrap_or(&[]);
                    let mut c = coverage(*sum, evenodd) as u8;
                    for (cell, out) in row.iter().zip(out) {
                        if *cell != 0 {
                            *sum = sum.wrapping_add(*cell);
                            c = coverage(*sum, evenodd) as u8;
                        }
                        *out = c;
                    }
                }
                self.block((b, all), clip, source);
                x = b.x1;
            }
            y = next;
        }
    }

    /// The marks of a small path are one picture, all of the part that shows.
    /// Its box is not trimmed to what they cover: that is known only of one
    /// that has just been made.
    fn marks(
        &mut self,
        name: [u32; 4],
        part: Span,
        all: Span,
        clip: &Clip<'_>,
        source: &Source<'_, OPS>,
        mut make: impl FnMut(&mut [u8]),
    ) {
        let (columns, rows) = ((part.lo, part.hi), (part.first, part.end));
        if self.boxed(columns, rows, clip).is_none() {
            return;
        }
        let (w, h) = ((part.hi - part.lo) as u16, (part.end - part.first) as u16);
        let width = usize::from(w);
        let Some(bench) = self.bench.get_mut(..width * usize::from(h)) else {
            // Larger than the painter names one.
            self.refuse(Cause::Texture);
            return;
        };
        // The first row asked for finds the bench with something else on it.
        let mut made = false;
        let place = self.atlas.made(true, name, (w, h), |y, out| {
            if !made {
                bench.fill(0);
                make(bench);
                made = true;
            }
            let row = bench.get(usize::from(y) * width..).unwrap_or(&[]);
            for (out, v) in out.iter_mut().zip(row) {
                *out = *v;
            }
        });
        let all = Box4::of((all.lo, all.hi), (all.first, all.end));
        self.stamped((Box4::of(columns, rows), all), place, clip, source);
    }

    fn covered<C: Cover>(
        &mut self,
        within: Span,
        cover: &C,
        clip: &Clip<'_>,
        source: &Source<'_, OPS>,
    ) {
        let (columns, rows) = ((within.lo, within.hi), (within.first, within.end));
        let Some(seen) = self.boxed(columns, rows, clip) else {
            return;
        };
        let all = Box4::of(columns, rows);
        for tile in Tiles::over(seen, all, TILE) {
            let size = ((tile.x1 - tile.x0) as u16, (tile.y1 - tile.y0) as u16);
            let mut digest = Digest::new(Kind::Cover, size);
            cover.describe([tile.x0, tile.y0], &mut digest);
            let place = self.atlas.made(true, digest.name(), size, |y, out| {
                let py = tile.y0 + i32::from(y);
                for (px, out) in (tile.x0..).zip(out) {
                    *out = cover.at(px, py) as u8;
                }
            });
            self.stamped((tile, all), place, clip, source);
        }
    }

    fn group(&mut self, group: &GroupPixels<'_>, clip: &Clip<'_>) {
        let (columns, rows) = (column_range(group.part), row_range(group.part));
        let Some(seen) = self.boxed(columns, rows, clip) else {
            return;
        };
        let part = Box4::of(columns, rows);
        // Tiles lie where they would were the group whole.
        let from = Box4 {
            x0: self.from[0],
            y0: self.from[1],
            ..part
        };
        let pixels = group.pixels;
        let first = pixels.columns().0;
        for tile in Tiles::over(seen, from.around(&part), TILE) {
            let Some(tile) = tile.meet(&part) else {
                continue;
            };
            let row = |y: i32| -> &[u8] {
                let at = |x: i32| (x - first) as usize * GROUP_BPP;
                pixels
                    .row(y)
                    .and_then(|row| row.get(at(tile.x0)..at(tile.x1)))
                    .unwrap_or(&[])
            };
            let shows = |y: i32| row(y).chunks_exact(GROUP_BPP).any(|px| px[3] != 0);
            if !(tile.y0..tile.y1).any(shows) {
                continue;
            }
            let Some(b) = tile.meet(&seen) else {
                continue;
            };
            let mut mark = None;
            if let Some(mask) = &group.mask {
                let from = i32::from(mask.region.x);
                let marks = |y: i32| {
                    mask.row(mask.first, y)
                        .get((tile.x0 - from) as usize..(tile.x1 - from) as usize)
                        .unwrap_or(&[])
                };
                match marked(self.atlas, &tile, marks) {
                    Marked::At(at, place) => mark = Some((at, place)),
                    Marked::Blank => continue,
                    Marked::Lacking => self.refuse(Cause::Texture),
                }
            }
            let size = ((tile.x1 - tile.x0) as u16, (tile.y1 - tile.y0) as u16);
            let mut digest = Digest::new(Kind::Group, size);
            for y in tile.y0..tile.y1 {
                digest.bytes(row(y));
            }
            let place = self.atlas.made(false, digest.name(), size, |y, out| {
                for (out, v) in out.iter_mut().zip(row(tile.y0 + i32::from(y))) {
                    *out = *v;
                }
            });
            let Some(place) = place else {
                self.refuse(Cause::Texture);
                continue;
            };
            // Nothing shows outside the box around the mask's marks.
            let Some(b) = mark.map_or(Some(b), |(at, _)| b.meet(&at)) else {
                continue;
            };
            let mut item = Item {
                flags: ITEM_TEXELS | ITEM_JOINT,
                within: b,
                place: pack(
                    i32::from(place.x) + b.x0 - tile.x0,
                    i32::from(place.y) + b.y0 - tile.y0,
                ),
                layers: u32::from(place.layer) | group.alpha << 16,
                opaque: group.alpha == 255 && place.opaque,
                ..Item::EMPTY
            };
            if let Some((at, place)) = mark.filter(|(_, place)| !place.opaque) {
                item.mark(&place, &at);
            }
            self.push(&item, clip);
        }
    }

    /// The group's box is what shows of it, so nothing in it is worked out that
    /// does not. A frame refused already, or by the group's own clip, takes it
    /// all the same: there is no use in its pixels as a picture.
    fn begin(&mut self, extent: PRect, clip: &Clip<'_>, alpha: u32) -> bool {
        if self.open.is_some() || alpha == 0 {
            return false;
        }
        let Some(within) = self.boxed(column_range(extent), row_range(extent), clip) else {
            return false;
        };
        let (clips, cuts) = self.cuts(clip, &within).unwrap_or((0, 0));
        self.bound(ITEM_GROUP, &within, [0; UNIT]);
        self.open = Some(Open {
            within,
            clips,
            cuts,
            alpha,
        });
        self.room = PRect {
            x: within.x0 as u16,
            y: within.y0 as u16,
            w: (within.x1 - within.x0) as u16,
            h: (within.y1 - within.y0) as u16,
        };
        self.region = self.room;
        true
    }

    fn end(&mut self) {
        let Some(open) = self.open.take() else {
            return;
        };
        self.bound(
            ITEM_GROUP | ITEM_TEXELS | ITEM_JOINT | open.cuts,
            &open.within,
            [open.clips, 0, 0, open.alpha << 16],
        );
        (self.room, self.region) = (self.whole, self.whole);
    }
}
