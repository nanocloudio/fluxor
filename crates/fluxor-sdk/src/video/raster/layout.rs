//! The words a [`Scene`](super::scene::Scene) is written in, as the code
//! that writes them and the shader that reads them both name them: the
//! build translates this file with `rules`.
//!
//! **Records.** A list of records, each a run of units of four words. The
//! first word of a record is its flags. An item is
//!
//! ```text
//! flags | shapes << 16 | masks << 24, x0 | y0 << 16, x1 | y1 << 16, colour
//! clips, place, mark, texel layer | mark layer << 8 | alpha << 16
//! ITEM_EDGES   x0, y0, x1, y1                      of its shape, fx
//! ITEM_ROUND   the radii of its four corners, fx, clockwise from top left
//! ITEM_RING    the inner box's edges, then its radii
//! ITEM_SIDES   the four widths; the four colours; how each corner is
//!              shared, `same`, 0, 0                (`rules::Ring`)
//! ITEM_SCALED  the columns' `at, rest, step, step rest`; the rows'; then
//!              the two divisors, the last texel `x | y << 16`, 0
//! ```
//!
//! in that order, each unit present where its flag is set. `x0..x1` by
//! `y0..y1` is the item's box, in whole pixels: it paints nothing outside.
//! A colour is `r | g << 8 | b << 16 | a << 24`. A place is `x | y << 16` in
//! a layer of the texture of texels or of marks, for the box's first pixel;
//! with ITEM_SCALED it is the first texel's.
//!
//! Along an axis on which every pixel of an item has one texel
//! (ITEM_LEVEL_X, ITEM_LEVEL_Y) the texture holds SQUARE of them, all alike, and
//! the place is the first one's: any pixel there may show any of them.
//!
//! A side's colour is its alpha alone, in the last byte, where ITEM_TEXELS
//! gives the rest. So is an ITEM_HOLE's: how much of what is under the item it
//! takes away.
//!
//! **Corners.** The unit of a shape's radii is, for corners the rules have no
//! 32-bit form for, where a byte a pixel is of them in the texture of marks:
//!
//! ```text
//! CORNERS_MARKED | left | top << 16, right | bottom << 16
//! x | y << 12 | layer << 24, x | y << 12
//! ```
//!
//! A pixel is in a corner when it is before `left` or not before `right`, and
//! before `top` or not before `bottom`. Its mark is at the pixel plus `x` and
//! `y`, modulo CORNERS_AT + 1: along each axis the first pair's on this side of
//! the middle, the second's past it. Any other pixel is the square shape's.
//!
//! `clips` is the unit of the first of what cuts the item: `shapes` pairs of
//! units, a shape's edges and its radii, then `masks` pairs, a mask's box as
//! edges in fx and its `place, layer, 0, 0`. They lie in a record of their
//! own, ITEM_CLIPS, whose second word counts its units; items that follow
//! one another under one clip name one record.
//!
//! **Groups.** A group drawn in place is two records of two units, ITEM_GROUP,
//! before and after those of what is in it, which paint nothing outside its
//! box:
//!
//! ```text
//! ITEM_GROUP, x0 | y0 << 16, x1 | y1 << 16, 0
//! 0, 0, 0, 0
//!
//! ITEM_GROUP | ITEM_TEXELS | ITEM_JOINT | shapes << 16, the box again, 0
//! clips, 0, 0, alpha << 16
//! ```
//!
//! At the first a pixel of the box is put aside, and what follows is painted on
//! one that begins clear and is premultiplied, whatever the lists say. At the
//! second that one is the texel, laid over what was put aside, which is as it
//! was before. No group in place is inside another.
//!
//! **Lists.** `width, height, x | y << 16, across | LISTS_*`: the surface's
//! extent in pixels, the first square drawn, in squares, how many a row has,
//! and what a pixel begins and ends as. Then, for each square, row after row,
//! where its list starts, with SQUARE_FULL where it is no plain one, and after
//! the last of them where that one ends. Then the lists: for each item that
//! reaches a square, in the order they paint, its record's first unit and what
//! is known of it there (ENTRY_*).
//!
//! **Plain squares.** The shader has two forms. The full one draws any square,
//! and reads its list for each pixel. The light one draws a plain square, from
//! items that travel from the shader's first stage to its second. A square is
//! plain while it has at most PLAIN_ITEMS of them, which measure at most
//! PLAIN_SHAPES shapes of their own, inner boxes among them, and each item is
//! plain there:
//!
//! - it has no flag but ITEM_EDGES, ITEM_ROUND, ITEM_RING, ITEM_MARK,
//!   ITEM_TEXELS, ITEM_STRAIGHT, ITEM_LEVEL_X and ITEM_LEVEL_Y;
//! - nothing cuts it in the square;
//! - the corners it measures are arcs of a radius of at most PLAIN_RADIUS: none
//!   where it covers the square whole.

/// A side of a square, in pixels.
pub const SQUARE: u32 = 16;

/// The item covers what its shape does; without it, its whole box.
pub const ITEM_EDGES: u32 = 1;
/// Its shape has rounded corners.
pub const ITEM_ROUND: u32 = 2;
/// It covers what its shape does and the inner box does not.
pub const ITEM_RING: u32 = 4;
/// Each side of the ring has its own colour.
pub const ITEM_SIDES: u32 = 8;
/// Its coverage is a byte a pixel in the texture of marks.
pub const ITEM_MARK: u32 = 16;
/// Its colour is a premultiplied texel, not `colour`.
pub const ITEM_TEXELS: u32 = 32;
/// Its texels are not one to a pixel.
pub const ITEM_SCALED: u32 = 64;
/// They are mixed from the four nearest.
pub const ITEM_SMOOTH: u32 = 128;
/// Its texels are straight colours, painted by the solid rule.
pub const ITEM_STRAIGHT: u32 = 256;
/// Its alpha joins its coverage before the texel is scaled by either, and its
/// mark joins them last.
pub const ITEM_JOINT: u32 = 512;
/// Not an item: what cuts the items that name it.
pub const ITEM_CLIPS: u32 = 1024;
/// It paints nothing and takes away what is under it: only where the lists
/// say LISTS_CLEAR.
pub const ITEM_HOLE: u32 = 2048;
/// A group drawn in place begins, or with ITEM_TEXELS ends.
pub const ITEM_GROUP: u32 = 4096;
/// Its texels are alike along x, and SQUARE of them are there.
pub const ITEM_LEVEL_X: u32 = 8192;
/// Along y.
pub const ITEM_LEVEL_Y: u32 = 16384;

/// The four corners are marks, not radii.
pub const CORNERS_MARKED: u32 = 0x8000_0000;
/// The bits of where a corner's marks are, along one axis, and of each place that
/// shares a word with its layer. So no texture has a side longer than
/// CORNERS_AT + 1.
pub const CORNERS_AT: u32 = 0xFFF;

/// The item covers every pixel of the square whole.
pub const ENTRY_WHOLE: u32 = 0x8000_0000;
/// Nothing cuts the item in the square.
pub const ENTRY_CLEAR: u32 = 0x4000_0000;
/// The bits of an entry that name the record.
pub const ENTRY_UNIT: u32 = 0x3FFF_FFFF;

/// The square is no plain one: a bit of where its list starts.
pub const SQUARE_FULL: u32 = 0x8000_0000;
/// The most items of a plain square.
pub const PLAIN_ITEMS: u32 = 8;
/// The most shapes they measure.
pub const PLAIN_SHAPES: u32 = 4;
/// The largest radius of a corner they measure, fx. An edge that travels has
/// sixteen bits, from the corner of the square: one farther off is taken to be
/// as far as those say, which is still more than this radius from every pixel
/// of the square.
pub const PLAIN_RADIUS: u32 = 0x7C00;

/// Words of the lists before the first square's start.
pub const LISTS_HEAD: u32 = 4;
/// The bits of the head's last word that say how many squares a row has.
pub const LISTS_ACROSS: u32 = 0xFFFF;
/// Every pixel begins clear and is premultiplied. Without it, it begins black
/// and is opaque.
pub const LISTS_CLEAR: u32 = 0x1_0000;
/// Its colours are divided by its alpha once all is drawn: only with
/// LISTS_CLEAR.
pub const LISTS_STRAIGHT: u32 = 0x2_0000;
