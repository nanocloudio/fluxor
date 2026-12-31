//! Paths: the reference code for the PATHS rules of the `VideoDraw`
//! contract. A path is placed through its transform, flattened in device
//! space, stroked into an outline if it is a stroke, and its coverage is
//! the signed area its segments leave in a strip of pixel cells.
//!
//! Everything is integer arithmetic of explicit width, and the sums in the
//! cells are commutative: the order segments arrive in changes nothing,
//! and each row is computed alone, so any strip or band height gives the
//! same pixels. A curve whose control points all lie outside the strip's
//! rows (widened by a stroke's reach) is taken as its chord: every segment
//! either gives misses those rows, so no cell changes.

use super::atlas::{Digest, Kind};
use super::coverage::isqrt;
use super::round::{mul_add_div, Euclid};
use fluxor_abi::contracts::video_draw::path::{
    Command, Header, Path, CLOSE, CUBIC, LINE, MOVE, QUAD,
};
use fluxor_abi::contracts::video_draw::{
    unit_circle, Transform, CAP_ROUND, CAP_SQUARE, CURVE_SEGMENTS_MAX, JOIN_MITER, JOIN_ROUND,
    MATRIX_MAX, MITER_MAX, MITER_MIN, PATH_COORD_MAX, PLACE_MAX, STROKE_ROW_SEGMENTS,
    STROKE_WIDTH_MAX,
};

/// A cell sum of a pixel covered once: twice its area in 1/4096 pixel.
pub const FULL: i32 = 8192;

// Every division here has a positive divisor its caller has checked;
// each is written so that no input can make it panic.

/// `n / d` rounded down, `d > 0`.
#[inline(always)]
fn floor_div(n: i64, d: i64) -> i64 {
    n.div_by(d)
}

/// `n / d` rounded down, `d > 0`, in 32 bits.
#[inline(always)]
fn floor_div32(n: i32, d: i32) -> i32 {
    n.div_by(d)
}

/// `n / d` rounded to nearest (the floor of the value plus a half),
/// `d > 0`.
#[inline(always)]
fn round_div(n: i64, d: i64) -> i64 {
    floor_div(2 * n + d, 2 * d)
}

/// A path's transform with the paint state's translation added, held to
/// the contract's bounds (which a validated stream is already inside).
#[derive(Clone, Copy)]
pub struct Place {
    a: i64,
    b: i64,
    c: i64,
    d: i64,
    tx: i64,
    ty: i64,
}

impl Place {
    pub fn new(t: &Transform, dx: i32, dy: i32) -> Place {
        let m = |v: i32| i64::from(v.clamp(-MATRIX_MAX, MATRIX_MAX));
        let p = |v: i64| v.clamp(-i64::from(PLACE_MAX), i64::from(PLACE_MAX));
        Place {
            a: m(t.a),
            b: m(t.b),
            c: m(t.c),
            d: m(t.d),
            tx: p(i64::from(t.tx) + i64::from(dx)),
            ty: p(i64::from(t.ty) + i64::from(dy)),
        }
    }

    /// A composed transform (the paint state's matrix already in it).
    pub fn of(t: &Transform) -> Place {
        Place::new(t, 0, 0)
    }

    /// Path point `p` in device fx: `((a x + c y + 2^15) >> 16) + tx`.
    #[inline]
    pub fn point(&self, p: [i32; 2]) -> [i32; 2] {
        let x = i64::from(p[0].clamp(-PATH_COORD_MAX, PATH_COORD_MAX));
        let y = i64::from(p[1].clamp(-PATH_COORD_MAX, PATH_COORD_MAX));
        [
            (((self.a * x + self.c * y + (1 << 15)) >> 16) + self.tx) as i32,
            (((self.b * x + self.d * y + (1 << 15)) >> 16) + self.ty) as i32,
        ]
    }

    /// The device box, fx, inclusive, of everything a path inside `h`'s
    /// box places: its corners through the transform, widened by 1 fx.
    pub fn bounds(&self, h: &Header) -> [i32; 4] {
        let (mut x0, mut y0, mut x1, mut y1) = (i32::MAX, i32::MAX, i32::MIN, i32::MIN);
        for corner in [[h.x0, h.y0], [h.x1, h.y0], [h.x0, h.y1], [h.x1, h.y1]] {
            let [x, y] = self.point(corner);
            x0 = x0.min(x);
            y0 = y0.min(y);
            x1 = x1.max(x);
            y1 = y1.max(y);
        }
        [x0 - 1, y0 - 1, x1 + 1, y1 + 1]
    }

    /// The reach of a stroke's pen beyond its path, fx, along x and y.
    pub fn reach(&self, width: i32, join: u8, miter_limit: u16) -> [i32; 2] {
        let width = i64::from(width.clamp(0, STROKE_WIDTH_MAX));
        let limit = if join == JOIN_MITER {
            i64::from(miter_limit.clamp(MITER_MIN, MITER_MAX))
        } else {
            0
        };
        // h × max(limit, 1.5), h = width / 2, limit in 8.8.
        let r = (width * limit.max(384)) >> 9;
        let r = r + (r >> 10) + 4;
        [
            (((self.a.abs() + self.c.abs()) * r) >> 16) as i32 + 2,
            (((self.b.abs() + self.d.abs()) * r) >> 16) as i32 + 2,
        ]
    }
}

/// The strip of pixel cells a path is accumulated into: `rows` rows from
/// row `top`, each `width` columns from column `lo`, one `i32` a pixel.
pub struct Cells<'c> {
    cells: &'c mut [i32],
    lo: i32,
    width: i32,
    top: i32,
    rows: i32,
}

impl<'c> Cells<'c> {
    /// The strip over the front of `cells`, cleared. `None` when it does
    /// not fit.
    pub fn new(cells: &'c mut [i32], lo: i32, width: i32, top: i32, rows: i32) -> Option<Self> {
        if width <= 0 || rows <= 0 {
            return None;
        }
        let len = (width as usize).checked_mul(rows as usize)?;
        let cells = cells.get_mut(..len)?;
        cells.fill(0);
        Some(Cells {
            cells,
            lo,
            width,
            top,
            rows,
        })
    }

    /// The rows it holds: `first..end`.
    pub fn rows(&self) -> (i32, i32) {
        (self.top, self.top + self.rows)
    }

    /// The columns it holds: `first..end`.
    pub fn columns(&self) -> (i32, i32) {
        (self.lo, self.lo + self.width)
    }

    /// The cells of row `py`.
    pub fn row(&self, py: i32) -> &[i32] {
        let r = py - self.top;
        if r < 0 || r >= self.rows {
            return &[];
        }
        let at = (r * self.width) as usize;
        self.cells.get(at..at + self.width as usize).unwrap_or(&[])
    }

    /// Accumulate the segment from `p` to `q`, device fx.
    pub fn edge(&mut self, p: [i32; 2], q: [i32; 2]) {
        if let Some(line) = Line::of(p, q) {
            self.part(&line, i32::MIN, i32::MAX, line.sign);
        }
    }

    /// Accumulate the part of `line` between heights `ylo` and `yhi`, fx,
    /// counted `sign` (1 as a segment going down, -1 as one going up). Its
    /// x at every row boundary is the whole line's, so the parts of one
    /// row add as `edge` would give them, row by row.
    fn part(&mut self, line: &Line, ylo: i32, yhi: i32, sign: i32) {
        let ya = line.ya.max(ylo);
        let yb = line.yb.min(yhi);
        if yb <= ya {
            return;
        }
        // Rows are pixel rows of a surface: their fx fit 32 bits.
        if yb <= self.top * 64 || ya >= (self.top + self.rows) * 64 {
            return;
        }
        let first = (ya >> 6).max(self.top);
        let end = ((yb + 63) >> 6).min(self.top + self.rows);
        // Each row boundary's x is computed once, for the rows on both
        // sides of it; at an endpoint the formula gives the endpoint.
        let mut ys = ya.max(first * 64);
        let mut xs = line.x(ys);
        for r in first..end {
            let ye = yb.min(r * 64 + 64);
            if ye <= ys {
                continue;
            }
            let xe = line.x(ye);
            self.piece(r, xs, ys, xe, ye, sign);
            (xs, ys) = (xe, ye);
        }
    }

    /// One row's piece of a segment, from `(xs, ys)` down to `(xe, ye)`.
    fn piece(&mut self, r: i32, xs: i32, ys: i32, xe: i32, ye: i32, sign: i32) {
        let base = ((r - self.top) * self.width) as usize;
        let lo = self.lo;
        let (xl, yl, xr, yr, flip) = if xs <= xe {
            (xs, ys, xe, ye, false)
        } else {
            (xe, ye, xs, ys, true)
        };
        let (cl, cr) = (xl >> 6, xr >> 6);
        if cl == cr {
            self.add(base, cl, sign * (ye - ys), xl - 64 * cl, xr - 64 * cl);
            return;
        }
        let span = xr - xl;
        let dyw = yr - yl;
        // y at column boundary `x`, anchored at the piece's left end;
        // |dyw| <= 64.
        let y_at = |x: i32| -> i32 {
            if span < 1 << 24 {
                yl + floor_div32((x - xl) * dyw, span)
            } else {
                (i64::from(yl)
                    + floor_div(
                        (i64::from(x) - i64::from(xl)) * i64::from(dyw),
                        i64::from(span),
                    )) as i32
            }
        };
        let down = |from: i32, to: i32| if flip { from - to } else { to - from };
        let end = lo + self.width;
        let (mut c, mut x_in, mut y_in) = (cl, xl, yl);
        if c < lo {
            // Everything left of the drawn columns sums into the first.
            let cut = lo * 64;
            let (x_cut, y_cut) = if cut >= xr {
                (xr, yr)
            } else {
                (cut, y_at(cut))
            };
            self.add_left(base, sign * down(yl, y_cut));
            if x_cut >= xr {
                return;
            }
            (c, x_in, y_in) = (lo, x_cut, y_cut);
        }
        let last = cr.min(end - 1);
        while c <= last {
            let boundary = c * 64 + 64;
            let (x_out, y_out) = if boundary >= xr {
                (xr, yr)
            } else {
                (boundary, y_at(boundary))
            };
            self.add(
                base,
                c,
                sign * down(y_in, y_out),
                x_in - 64 * c,
                x_out - 64 * c,
            );
            (x_in, y_in) = (x_out, y_out);
            c += 1;
        }
    }

    /// A part of a piece in cell `c`: downward height `d` between the
    /// positions `fa` and `fb` inside the cell.
    #[inline(always)]
    fn add(&mut self, base: usize, c: i32, d: i32, fa: i32, fb: i32) {
        if d == 0 {
            return;
        }
        if c < self.lo {
            self.add_left(base, d);
            return;
        }
        let i = (c - self.lo) as usize;
        if i >= self.width as usize {
            return;
        }
        let a = d * (fa + fb);
        if let Some(v) = self.cells.get_mut(base + i) {
            *v = v.wrapping_add(128 * d - a);
        }
        if i + 1 < self.width as usize {
            if let Some(v) = self.cells.get_mut(base + i + 1) {
                *v = v.wrapping_add(a);
            }
        }
    }

    /// Downward height `d` left of the drawn columns.
    #[inline(always)]
    fn add_left(&mut self, base: usize, d: i32) {
        if let Some(v) = self.cells.get_mut(base) {
            *v = v.wrapping_add(128 * d);
        }
    }
}

/// A segment as the cells take it: top endpoint first, `sign` 1 when it
/// goes down and -1 when it goes up.
#[derive(Clone, Copy)]
struct Line {
    xa: i32,
    ya: i32,
    yb: i32,
    dx: i64,
    dy: i64,
    small: bool,
    sign: i32,
}

impl Line {
    /// A placeholder: no segment.
    const LEVEL: Line = Line {
        xa: 0,
        ya: 0,
        yb: 0,
        dx: 0,
        dy: 1,
        small: true,
        sign: 0,
    };

    /// The segment from `p` to `q`; `None` when it is level (it leaves no
    /// area).
    fn of(p: [i32; 2], q: [i32; 2]) -> Option<Line> {
        if p[1] == q[1] {
            return None;
        }
        let (sign, [xa, ya], [xb, yb]) = if p[1] < q[1] { (1, p, q) } else { (-1, q, p) };
        let (dx, dy) = (i64::from(xb) - i64::from(xa), i64::from(yb) - i64::from(ya));
        Some(Line {
            xa,
            ya,
            yb,
            dx,
            dy,
            small: dx.unsigned_abs() < 1 << 15 && dy < 1 << 16,
            sign,
        })
    }

    /// x at height `y`, anchored at the top endpoint.
    #[inline(always)]
    fn x(&self, y: i32) -> i32 {
        if self.small {
            let n = (y - self.ya) * self.dx as i32;
            self.xa + floor_div32(n, self.dy as i32)
        } else {
            (i64::from(self.xa) + floor_div((i64::from(y) - i64::from(self.ya)) * self.dx, self.dy))
                as i32
        }
    }
}

/// Where a stroke's outline goes: the cells, or a list kept for its union.
/// One stroker serves both, chosen as it runs, so its code is linked once.
pub enum Edges<'a, 'c> {
    Cells(&'a mut Cells<'c>),
    List(&'a mut EdgeList<'c>),
}

impl Edges<'_, '_> {
    /// The outline goes from `p` to `q`, device fx.
    fn edge(&mut self, p: [i32; 2], q: [i32; 2]) {
        match self {
            Edges::Cells(cells) => cells.edge(p, q),
            Edges::List(list) => list.edge(p, q),
        }
    }
}

/// An outline's segments that reach a span of heights, kept four `i32`
/// each (`p`, then `q`) in a buffer, level ones left out; counted past
/// what the buffer holds.
pub struct EdgeList<'b> {
    buf: &'b mut [i32],
    len: usize,
    ylo: i32,
    yhi: i32,
}

impl<'b> EdgeList<'b> {
    /// `i32`s a segment takes in the buffer, and in the order `union`
    /// sorts by.
    pub const EACH: usize = 4;

    /// A list over `buf` of the segments reaching heights `ylo..yhi`, fx.
    pub fn new(buf: &'b mut [i32], (ylo, yhi): (i32, i32)) -> Self {
        EdgeList {
            buf,
            len: 0,
            ylo,
            yhi,
        }
    }

    /// The segments given, kept or not.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether no segment was given.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The segments kept: all of them unless the buffer was short.
    pub fn kept(&self) -> Option<&[i32]> {
        self.buf.get(..self.len.checked_mul(Self::EACH)?)
    }
}

impl EdgeList<'_> {
    /// Keep the segment from `p` to `q`, device fx, if it reaches the span
    /// and is not level.
    pub fn edge(&mut self, p: [i32; 2], q: [i32; 2]) {
        if p[1] == q[1] || p[1].max(q[1]) <= self.ylo || p[1].min(q[1]) >= self.yhi {
            return;
        }
        let at = self.len * Self::EACH;
        if let Some(slot) = self.buf.get_mut(at..at + Self::EACH) {
            slot.copy_from_slice(&[p[0], p[1], q[0], q[1]]);
        }
        self.len += 1;
    }
}

/// The first height in `(lo, hi]` at which segments `a` and `b`, which
/// both span `lo..=hi`, are in the other order than at `lo`: where they
/// cross. `None` when they are in the same order at both ends, or touch
/// at one. A function of the two segments alone.
fn crossing(a: &Line, b: &Line) -> Option<i32> {
    let lo = a.ya.max(b.ya);
    let hi = a.yb.min(b.yb);
    if hi <= lo {
        return None;
    }
    let side = |y: i32| (a.x(y) - b.x(y)).signum();
    let (s_lo, s_hi) = (side(lo), side(hi));
    if s_lo == 0 || s_hi == 0 || s_lo == s_hi {
        return None;
    }
    // The order at `lo` holds at `l`; `s_hi`'s holds at `h`.
    let (mut l, mut h) = (lo, hi);
    while h - l > 1 {
        let m = l + (h - l) / 2;
        if side(m) == s_hi {
            h = m;
        } else {
            l = m;
        }
    }
    Some(h)
}

/// The most segments a row the union sweeps holds.
const ROW: usize = STROKE_ROW_SEGMENTS as usize;
// A place in a row is a `u8`.
const _: () = assert!(ROW <= 256);

/// A row's segments, as the sweep takes them: in the outline's order, each
/// decoded once.
struct RowLines {
    lines: [Line; ROW],
    len: usize,
}

impl RowLines {
    /// The segments of `edges` reaching heights `y0..y1`, or `None` when
    /// more than `STROKE_ROW_SEGMENTS` do.
    fn gather(edges: &[i32], (y0, y1): (i32, i32)) -> Option<RowLines> {
        let mut row = RowLines {
            lines: [Line::LEVEL; ROW],
            len: 0,
        };
        for e in edges.chunks_exact(EdgeList::EACH) {
            let (Some(&x0), Some(&p1), Some(&x1), Some(&q1)) =
                (e.first(), e.get(1), e.get(2), e.get(3))
            else {
                continue;
            };
            let Some(l) = Line::of([x0, p1], [x1, q1]) else {
                continue;
            };
            if l.ya < y1 && l.yb > y0 {
                *row.lines.get_mut(row.len)? = l;
                row.len += 1;
            }
        }
        Some(row)
    }

    fn get(&self, j: usize) -> Option<&Line> {
        self.lines.get(..self.len)?.get(j)
    }
}

/// Sort `order[..k]`, places in `row`, by x at height `y`, ties by place:
/// one order whatever the list's arrangement. Each segment's x is taken
/// once.
fn sort_at(row: &RowLines, order: &mut [u8; ROW], k: usize, y: i32) {
    let mut keys = [0i32; ROW];
    for (key, &j) in keys.iter_mut().zip(order.iter()).take(k) {
        *key = row.get(usize::from(j)).map_or(i32::MAX, |l| l.x(y));
    }
    for j in 1..k {
        let mut m = j;
        while m > 0 {
            let (Some(&a), Some(&b), Some(&ka), Some(&kb)) =
                (order.get(m - 1), order.get(m), keys.get(m - 1), keys.get(m))
            else {
                break;
            };
            if ka < kb || (ka == kb && a < b) {
                break;
            }
            order.swap(m - 1, m);
            keys.swap(m - 1, m);
            m -= 1;
        }
    }
}

/// The union of an outline whose pieces overlap, into `cells`: what a
/// stroke covers counted once where its pieces lie on one another.
///
/// Each row of the cells is taken alone. Its height is cut into slabs at
/// every segment end and every crossing of two segments inside it; within
/// a slab the segments keep one order, and the winding number between
/// them is constant. A segment across which the winding goes from zero to
/// not, or back, bounds the union there, and is accumulated over the
/// slab, down for the first and up for the second; any other lies inside
/// and is left out. A row in which no segment lies inside, over a slab of
/// some height, is accumulated as `edge` would: segment by segment, the
/// same cells. Every cut is a function of the segments that reach the
/// row, so any strip or band height gives the same pixels.
///
/// A segment bounding the union over consecutive slabs the same way is
/// accumulated once over them all, so a segment that bounds it across a
/// whole row is accumulated as `edge` would. A row more than
/// `STROKE_ROW_SEGMENTS` segments reach is accumulated as `edge` would.
///
/// `edges` holds the outline's segments as `EdgeList` keeps them. A row
/// takes them once, into the at most `STROKE_ROW_SEGMENTS` reaching it,
/// and sweeps those alone.
pub fn union(cells: &mut Cells<'_>, edges: &[i32]) {
    for r in cells.top..cells.top + cells.rows {
        let (y0, y1) = (r * 64, r * 64 + 64);
        match RowLines::gather(edges, (y0, y1)) {
            Some(row) if union_row(cells, &row, (y0, y1), false) => {
                union_row(cells, &row, (y0, y1), true);
            }
            Some(row) => {
                for j in 0..row.len {
                    if let Some(l) = row.get(j) {
                        cells.part(l, y0, y1, l.sign);
                    }
                }
            }
            None => {
                for e in edges.chunks_exact(EdgeList::EACH) {
                    let (Some(&x0), Some(&p1), Some(&x1), Some(&q1)) =
                        (e.first(), e.get(1), e.get(2), e.get(3))
                    else {
                        continue;
                    };
                    if let Some(l) = Line::of([x0, p1], [x1, q1]) {
                        cells.part(&l, y0, y1, l.sign);
                    }
                }
            }
        }
    }
}

/// No bound open: `open`'s value for a segment not bounding the union.
const SHUT: i32 = i32::MIN;

/// Accumulate the open bound of the segment at place `j`, if any, up to
/// height `y`, and shut it.
fn shut(cells: &mut Cells<'_>, row: &RowLines, open: &mut [i32; ROW], j: usize, y: i32) {
    let Some(slot) = open.get_mut(j) else {
        return;
    };
    let was = core::mem::replace(slot, SHUT);
    if was == SHUT {
        return;
    }
    if let Some(l) = row.get(j) {
        // The bound's top height, and its way: odd down (+1), even up (−1).
        let sign = (was & 1) * 2 - 1;
        cells.part(l, was >> 1, y, sign);
    }
}

/// Sweep the slabs of rows `y0..y1`: with `emit`, accumulate the union's
/// bounds; without, only find whether a segment lies inside the union over
/// a slab of some height, which is the answer either way. `open` holds,
/// for each segment bounding the union from some slab on, that slab's top
/// and the bound's way.
fn union_row(cells: &mut Cells<'_>, row: &RowLines, (y0, y1): (i32, i32), emit: bool) -> bool {
    let mut open = [SHUT; ROW];
    let mut order = [0u8; ROW];
    let mut overlap = false;
    let mut cur = y0;
    while cur < y1 {
        // The segments across the slab's top, and its bottom: the nearest
        // end of one below `cur`.
        let mut next = y1;
        let mut k = 0usize;
        for j in 0..row.len {
            let Some(l) = row.get(j) else {
                continue;
            };
            if l.ya <= cur && l.yb > cur {
                if let Some(slot) = order.get_mut(k) {
                    *slot = j as u8;
                    k += 1;
                }
                next = next.min(l.yb);
            } else if l.ya > cur {
                next = next.min(l.ya);
            } else if emit {
                // A bound whose segment ends here ends with it.
                shut(cells, row, &mut open, j, cur);
            }
        }
        if k == 0 {
            cur = next;
            continue;
        }
        // Neighbours at the top that change places cross: the first
        // crossing ends the slab.
        sort_at(row, &mut order, k, cur);
        for j in 1..k {
            let (Some(a), Some(b)) = (
                order.get(j - 1).and_then(|&i| row.get(usize::from(i))),
                order.get(j).and_then(|&i| row.get(usize::from(i))),
            ) else {
                continue;
            };
            if let Some(y) = crossing(a, b) {
                if y > cur && y < next {
                    next = y;
                }
            }
        }
        sort_at(row, &mut order, k, cur + (next - cur) / 2);
        let mut w = 0i32;
        for j in 0..k {
            let Some(i) = order.get(j).map(|&i| usize::from(i)) else {
                continue;
            };
            let Some(l) = row.get(i) else {
                continue;
            };
            let before = w;
            w += l.sign;
            if (before == 0) == (w == 0) {
                overlap = true;
                if !emit {
                    return true;
                }
                shut(cells, row, &mut open, i, cur);
            } else if emit {
                // Down where the union starts, up where it ends.
                let way = i32::from(w != 0);
                let held = open.get(i).copied();
                if held.is_some_and(|h| h != SHUT && h & 1 != way) {
                    shut(cells, row, &mut open, i, cur);
                }
                if let Some(slot) = open.get_mut(i) {
                    if *slot == SHUT {
                        *slot = (cur << 1) | way;
                    }
                }
            }
        }
        cur = next;
    }
    if emit {
        for j in 0..row.len {
            shut(cells, row, &mut open, j, y1);
        }
    }
    overlap
}

/// A pixel's coverage, `0..=255`, from the running sum of its row's cells.
#[inline(always)]
pub fn coverage(sum: i32, evenodd: bool) -> u32 {
    let v = sum.unsigned_abs();
    let v = if evenodd {
        let m = v % (2 * FULL as u32);
        if m > FULL as u32 {
            2 * FULL as u32 - m
        } else {
            m
        }
    } else {
        v.min(FULL as u32)
    };
    (v * 255 + 4096) >> 13
}

/// Where flattened points go.
pub trait Outline {
    /// A subpath starts at `p`.
    fn start(&mut self, p: [i32; 2]);
    /// The subpath goes on to `p`. `corner`: `p` ends a command (rather
    /// than lying inside a flattened curve).
    fn to(&mut self, p: [i32; 2], corner: bool);
    /// CLOSE.
    fn close(&mut self);
    /// The subpath ends open.
    fn finish(&mut self);
}

/// The L1 length of `p − 2q + r`.
fn second(p: [i32; 2], q: [i32; 2], r: [i32; 2]) -> i64 {
    let d = |i: usize| (i64::from(p[i]) - 2 * i64::from(q[i]) + i64::from(r[i])).abs();
    d(0) + d(1)
}

/// The least `k` with `factor × 4^k >= d`, at most log2 of the cap.
fn segments(d: i64, factor: i64) -> u32 {
    let mut k = 0;
    while (1u32 << k) < CURVE_SEGMENTS_MAX && factor << (2 * k) < d {
        k += 1;
    }
    k
}

/// Hand `out` the points of a curve whose numerator, per axis, is the
/// cubic `a i³ + b i² + c i + d` (a quadratic has `a` 0) over `2^shift`,
/// for `i` in `1..=n`.
fn forward(coef: [[i64; 4]; 2], n: u32, shift: u32, end: [i32; 2], out: &mut impl Outline) {
    let half = (1i64 << shift) >> 1;
    let mut num = [coef[0][3], coef[1][3]];
    let mut d1 = [0i64; 2];
    let mut d2 = [0i64; 2];
    let mut d3 = [0i64; 2];
    for ax in 0..2 {
        let [a, b, c, _] = coef[ax];
        d1[ax] = a + b + c;
        d2[ax] = 6 * a + 2 * b;
        d3[ax] = 6 * a;
    }
    for _ in 1..n {
        for ax in 0..2 {
            num[ax] += d1[ax];
            d1[ax] += d2[ax];
            d2[ax] += d3[ax];
        }
        out.to(
            [
                ((num[0] + half) >> shift) as i32,
                ((num[1] + half) >> shift) as i32,
            ],
            false,
        );
    }
    out.to(end, true);
}

fn quad(p0: [i32; 2], p1: [i32; 2], p2: [i32; 2], fine: u32, out: &mut impl Outline) {
    let k = segments(second(p0, p1, p2), 12 >> fine);
    let n = 1i64 << k;
    let axis = |ax: usize| {
        let (p0, p1, p2) = (i64::from(p0[ax]), i64::from(p1[ax]), i64::from(p2[ax]));
        [0, p0 - 2 * p1 + p2, 2 * (p1 - p0) * n, p0 * n * n]
    };
    let coef = [axis(0), axis(1)];
    forward(coef, 1 << k, 2 * k, p2, out);
}

fn cubic(
    p0: [i32; 2],
    p1: [i32; 2],
    p2: [i32; 2],
    p3: [i32; 2],
    fine: u32,
    out: &mut impl Outline,
) {
    let k = segments(second(p0, p1, p2).max(second(p1, p2, p3)), 4 >> fine);
    let n = 1i64 << k;
    let axis = |ax: usize| {
        let (p0, p1, p2, p3) = (
            i64::from(p0[ax]),
            i64::from(p1[ax]),
            i64::from(p2[ax]),
            i64::from(p3[ax]),
        );
        [
            p3 - 3 * p2 + 3 * p1 - p0,
            3 * (p0 - 2 * p1 + p2) * n,
            3 * (p1 - p0) * n * n,
            p0 * n * n * n,
        ]
    };
    let coef = [axis(0), axis(1)];
    forward(coef, 1 << k, 3 * k, p3, out);
}

/// The extra halvings a dashed path's curves are flattened with: a dash
/// pattern is measured along the flattening, and each halving cuts the
/// chords' shortfall from the curve's arc length about fourfold.
pub const DASH_FINE: u32 = 2;

/// The name of the marks of a path: of the `size` pixels from `origin` on of
/// `path` placed by `place`, filled by the rule `evenodd` names or stroked by a
/// pen, dashed when it has a pattern.
///
/// It is a digest of everything that decides those marks, and of nothing else:
///
/// - `size`, and where `path` lies from `origin`, its fraction of a pixel
///   included: so a path moved by whole pixels keeps its name, and one that a
///   clip cuts has another for each part that shows;
/// - the four entries of the linear part;
/// - the rule; the pen's width, join and cap, with the miter limit where the
///   join is a miter; the dashes, with where in their period they begin;
/// - every command, with its points.
///
/// The path's stated box and counts are left out: they decide what part is
/// asked for, which is said. So are the colour, which is laid through the marks
/// later, and the cells they are worked out in: a target's painter is lent as
/// many for every frame.
///
/// No resource's id is in it. A resource defined again under one id is other
/// commands, so another name; the same commands under another id are the same
/// marks.
pub(super) fn name_of(
    path: &Path<'_>,
    place: &Place,
    evenodd: bool,
    pen: Option<(&Pen, Option<dash::Pattern<'_>>)>,
    [x, y]: [i32; 2],
    size: (u16, u16),
) -> [u32; 4] {
    let mut to = Digest::new(Kind::Path, size);
    to.numbers([place.a, place.b, place.c, place.d]);
    to.numbers([
        place.tx - i64::from(x) * 64,
        place.ty - i64::from(y) * 64,
        i64::from(evenodd),
        i64::from(pen.is_some()),
    ]);
    if let Some((pen, pattern)) = pen {
        let miter = if pen.join == JOIN_MITER { pen.miter } else { 0 };
        to.numbers([pen.width, i64::from(pen.join), i64::from(pen.cap), miter]);
        match pattern {
            Some(pattern) => pattern.describe(&mut to),
            None => to.numbers([0]),
        }
    }
    // Last, and each as long as its verb says: no two paths say the same.
    for command in path.commands() {
        let verb = match command {
            Command::Move(_) => MOVE,
            Command::Line(_) => LINE,
            Command::Quad(..) => QUAD,
            Command::Cubic(..) => CUBIC,
            Command::Close => CLOSE,
        };
        to.bytes(&[verb]);
        let (points, count) = command.points();
        for [x, y] in points.iter().take(count) {
            to.bytes(&x.to_le_bytes());
            to.bytes(&y.to_le_bytes());
        }
    }
    to.name()
}

/// Flatten `path` through `place` into `out`. A curve whose points all lie
/// above `rows.0` or below `rows.1` (device fx) is taken as its chord.
pub fn flatten(path: &Path<'_>, place: &Place, rows: (i32, i32), out: &mut impl Outline) {
    flatten_at(path, place, rows, 0, out);
}

/// Flatten `path` whole for dashing: every curve taken, each [`DASH_FINE`]
/// halvings finer than [`flatten`] (within the same segment cap), so the
/// pattern is laid along a flattening within a few hundredths of a percent
/// of each curve's length.
pub fn flatten_dashed(path: &Path<'_>, place: &Place, out: &mut impl Outline) {
    flatten_at(path, place, FULL_ROWS, DASH_FINE, out);
}

fn flatten_at(path: &Path<'_>, place: &Place, rows: (i32, i32), fine: u32, out: &mut impl Outline) {
    let mut open = false;
    let (mut at, mut start) = ([0i32; 2], [0i32; 2]);
    let outside = |ys: &[i32]| ys.iter().all(|y| *y <= rows.0) || ys.iter().all(|y| *y >= rows.1);
    for command in path.commands() {
        match command {
            Command::Move(p) => {
                if open {
                    out.finish();
                }
                at = place.point(p);
                start = at;
                out.start(at);
                open = true;
            }
            Command::Close => {
                if open {
                    out.close();
                }
                open = false;
                at = start;
            }
            _ if !open => {}
            Command::Line(p) => {
                at = place.point(p);
                out.to(at, true);
            }
            Command::Quad(c, p) => {
                let (c, p) = (place.point(c), place.point(p));
                if outside(&[at[1], c[1], p[1]]) {
                    out.to(p, true);
                } else {
                    quad(at, c, p, fine, out);
                }
                at = p;
            }
            Command::Cubic(c1, c2, p) => {
                let (c1, c2, p) = (place.point(c1), place.point(c2), place.point(p));
                if outside(&[at[1], c1[1], c2[1], p[1]]) {
                    out.to(p, true);
                } else {
                    cubic(at, c1, c2, p, fine, out);
                }
                at = p;
            }
        }
    }
    if open {
        out.finish();
    }
}

/// A fill: every subpath closed, its segments into the cells.
pub struct Fill<'a, 'c> {
    cells: &'a mut Cells<'c>,
    start: [i32; 2],
    at: [i32; 2],
}

impl<'a, 'c> Fill<'a, 'c> {
    pub fn new(cells: &'a mut Cells<'c>) -> Self {
        Fill {
            cells,
            start: [0; 2],
            at: [0; 2],
        }
    }
}

impl Outline for Fill<'_, '_> {
    fn start(&mut self, p: [i32; 2]) {
        self.start = p;
        self.at = p;
    }

    fn to(&mut self, p: [i32; 2], _corner: bool) {
        self.cells.edge(self.at, p);
        self.at = p;
    }

    fn close(&mut self) {
        self.cells.edge(self.at, self.start);
        self.at = self.start;
    }

    fn finish(&mut self) {
        self.close();
    }
}

/// A unit vector, 2^14 long, in the path's own coordinates.
type Unit = [i64; 2];

const UNIT: i64 = 1 << 14;

fn cross(u: Unit, v: Unit) -> i64 {
    u[0] * v[1] - u[1] * v[0]
}

fn dot(u: Unit, v: Unit) -> i64 {
    u[0] * v[0] + u[1] * v[1]
}

fn neg(u: Unit) -> Unit {
    [-u[0], -u[1]]
}

/// A segment's direction, its left normal and the device offset of the
/// normal: the left side is `p + o`, the right `p − o`.
#[derive(Clone, Copy)]
struct Dir {
    u: Unit,
    n: Unit,
    o: [i32; 2],
}

/// Point `k` of the unit circle as a `Unit`.
fn circle(k: u32) -> Unit {
    let (c, s) = unit_circle(k);
    [i64::from(c), i64::from(s)]
}

/// The unit-circle point at or before `v`'s angle: `0..64`.
fn angle_index(v: Unit) -> u32 {
    let (q, x, y) = match (v[0] > 0, v[1] >= 0, v[0] <= 0 && v[1] > 0, v[0] < 0) {
        (true, true, _, _) => (0, v[0], v[1]),
        (_, _, true, _) => (1, v[1], -v[0]),
        (_, _, _, true) => (2, -v[0], -v[1]),
        _ => (3, -v[1], v[0]),
    };
    // The last of points 0..16 of the quarter at or before (x, y).
    let (mut lo, mut hi) = (0u32, 16u32);
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        let u = circle(mid);
        if u[0] * y - u[1] * x >= 0 {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    16 * q + lo
}

fn moved(p: [i32; 2], o: [i32; 2]) -> [i32; 2] {
    [p[0] + o[0], p[1] + o[1]]
}

fn back(p: [i32; 2], o: [i32; 2]) -> [i32; 2] {
    [p[0] - o[0], p[1] - o[1]]
}

/// The unit direction, in the path's coordinates, of device segment `p →
/// q` placed by `place`: the segment through the adjugate of the linear
/// part (negated for a negative determinant), reduced below 2^15, scaled
/// to 2^14. `None` for a segment of no length. Every step rounds alike
/// either side of zero, so `q → p` is exactly the negation: a path traced
/// backwards has the same outline.
fn direction(place: &Place, p: [i32; 2], q: [i32; 2]) -> Option<Unit> {
    let (dx, dy) = (
        i64::from(q[0]) - i64::from(p[0]),
        i64::from(q[1]) - i64::from(p[1]),
    );
    let pl = place;
    let mut v = [pl.d * dx - pl.c * dy, pl.a * dy - pl.b * dx];
    if pl.a * pl.d - pl.b * pl.c < 0 {
        v = neg(v);
    }
    while v[0].abs() >= 1 << 15 || v[1].abs() >= 1 << 15 {
        v = [v[0] / 2, v[1] / 2];
    }
    // Each part is below 2^15: the squares, the root and the products
    // with 2^14 fit 32 bits.
    let (x, y) = (v[0] as i32, v[1] as i32);
    let len = isqrt((x * x + y * y) as u64) as i32;
    if len == 0 {
        return None;
    }
    let unit = |c: i32| c.signum() * floor_div32(2 * c.abs() * UNIT as i32 + len, 2 * len);
    Some([i64::from(unit(x)), i64::from(unit(y))])
}

/// The pen of a stroke.
pub struct Pen {
    place: Place,
    width: i64,
    join: u8,
    cap: u8,
    miter: i64,
    /// Unit-circle points round parts take: every `2^shift`th.
    shift: u32,
}

impl Pen {
    pub fn new(place: Place, width: i32, join: u8, cap: u8, miter_limit: u16) -> Pen {
        let width = i64::from(width.clamp(0, STROKE_WIDTH_MAX));
        let r = (width * (place.a.abs() + place.b.abs() + place.c.abs() + place.d.abs())) >> 17;
        let mut n = 8i64;
        while n < 64 && 3 * n * n < 5 * r {
            n *= 2;
        }
        Pen {
            place,
            width,
            join,
            cap,
            miter: i64::from(miter_limit.clamp(MITER_MIN, MITER_MAX)),
            shift: 6 - n.trailing_zeros(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.width == 0
    }

    /// The direction of device segment `p → q` in the path's coordinates.
    fn dir(&self, p: [i32; 2], q: [i32; 2]) -> Option<Dir> {
        let u = direction(&self.place, p, q)?;
        let n = [-u[1], u[0]];
        Some(Dir {
            u,
            n,
            o: self.offset(n),
        })
    }

    /// The device offset of pen offset `k` (2^14 units of half the width),
    /// rounded to nearest with halves away from zero: `-k` is exactly the
    /// negation.
    fn offset(&self, k: Unit) -> [i32; 2] {
        let pl = &self.place;
        let w = self.width;
        let round = |v: i64| (v.signum() * ((v.abs() + (1 << 30)) >> 31)) as i32;
        [
            round((pl.a * k[0] + pl.c * k[1]) * w),
            round((pl.b * k[0] + pl.d * k[1]) * w),
        ]
    }

    /// `p` moved by pen offset `k`.
    fn at(&self, p: [i32; 2], k: Unit) -> [i32; 2] {
        moved(p, self.offset(k))
    }
}

/// A stroke: the outline of each subpath into the cells, or into a list
/// for its union (`union`). Geometry about a
/// vertex outside the strip's rows (widened by the pen's reach), and a
/// segment both of whose ends are outside on one side, is left out: none
/// of it reaches the strip.
pub struct Stroke<'a, 'c> {
    cells: Edges<'a, 'c>,
    pen: &'a Pen,
    /// The rows, fx, outside which geometry is left out.
    rows: (i32, i32),
    start: [i32; 2],
    at: [i32; 2],
    /// `at` ends a command.
    corner: bool,
    /// The first and last segments' directions, `None` for one left out.
    first: Option<Dir>,
    last: Option<Dir>,
    /// The subpath has a segment of some length.
    segments: bool,
    /// The subpath has a drawing command.
    drew: bool,
    open: bool,
}

impl<'a, 'c> Stroke<'a, 'c> {
    /// A stroke into `cells`, leaving out geometry about points above
    /// `rows.0` or below `rows.1` (device fx).
    pub fn new(cells: Edges<'a, 'c>, pen: &'a Pen, rows: (i32, i32)) -> Self {
        Stroke {
            cells,
            pen,
            rows,
            start: [0; 2],
            at: [0; 2],
            corner: true,
            first: None,
            last: None,
            segments: false,
            drew: false,
            open: false,
        }
    }

    fn line(&mut self, p: [i32; 2], q: [i32; 2]) {
        self.cells.edge(p, q);
    }

    /// The edges of a polyline through `points`.
    fn chain(&mut self, points: &[[i32; 2]]) {
        for pair in points.windows(2) {
            self.line(pair[0], pair[1]);
        }
    }

    fn outside(&self, p: [i32; 2]) -> bool {
        p[1] < self.rows.0 || p[1] > self.rows.1
    }

    /// One side's join at `p`, from outline point `a` (offset `from`) to
    /// `b` (offset `to`): through the vertex on the inner side, the join on
    /// the outer. `turn` is the way round an arc goes when the two offsets
    /// are opposite.
    fn side(
        &mut self,
        p: [i32; 2],
        (from, a): (Unit, [i32; 2]),
        (to, b): (Unit, [i32; 2]),
        outer: bool,
        join: u8,
        turn: i64,
    ) {
        if !outer {
            self.chain(&[a, p, b]);
            return;
        }
        match join {
            JOIN_MITER => {
                let den = UNIT * UNIT + dot(from, to);
                if den * self.pen.miter * self.pen.miter >= 1 << 45 {
                    let m = [
                        round_div((from[0] + to[0]) * (UNIT * UNIT), den),
                        round_div((from[1] + to[1]) * (UNIT * UNIT), den),
                    ];
                    let m = self.pen.at(p, m);
                    self.chain(&[a, m, b]);
                } else {
                    self.line(a, b);
                }
            }
            JOIN_ROUND => {
                let c = cross(from, to);
                let turn = if c != 0 { c.signum() } else { turn };
                self.arc(p, (from, a), b, to, turn);
            }
            _ => self.line(a, b),
        }
    }

    /// An arc about `p` from outline point `a` (offset `from`) to `b`
    /// (offset `to`), turning `turn` (1 the way of increasing angle),
    /// through the unit-circle points strictly between them.
    fn arc(&mut self, p: [i32; 2], (from, a): (Unit, [i32; 2]), b: [i32; 2], to: Unit, turn: i64) {
        let shift = self.pen.shift;
        let inside = |u: Unit| {
            let (s, t) = (cross(from, u), cross(u, to));
            if turn > 0 {
                s > 0 && t > 0
            } else {
                s < 0 && t < 0
            }
        };
        let k = angle_index(from);
        let mut prev = a;
        for i in 1..=64u32.wrapping_shr(shift) {
            let index = if turn > 0 {
                (k.wrapping_shr(shift) + i).wrapping_shl(shift)
            } else {
                let exact = cross(circle(k), from) == 0 && dot(circle(k), from) > 0;
                let ceil = if exact { k } else { k + 1 };
                let up = (ceil + (1u32.wrapping_shl(shift) - 1)).wrapping_shr(shift);
                (up + 64 - i).wrapping_shl(shift)
            };
            let u = circle(index);
            if !inside(u) {
                break;
            }
            let next = self.pen.at(p, u);
            self.line(prev, next);
            prev = next;
        }
        self.line(prev, b);
    }

    /// The joins of vertex `p` between segments `a` and `b`.
    fn join(&mut self, p: [i32; 2], a: Dir, b: Dir, corner: bool) {
        let kind = if corner { self.pen.join } else { JOIN_ROUND };
        let c = cross(a.u, b.u);
        let (la, lb) = (moved(p, a.o), moved(p, b.o));
        let (ra, rb) = (back(p, a.o), back(p, b.o));
        if c == 0 && dot(a.u, b.u) > 0 {
            self.line(la, lb);
            self.line(rb, ra);
            return;
        }
        // Turning toward the left normal leaves the left side inner; a
        // reversal takes the left side as outer, its arc through `a.u`.
        let left_outer = c <= 0;
        self.side(p, (a.n, la), (b.n, lb), left_outer, kind, -1);
        self.side(p, (neg(b.n), rb), (neg(a.n), ra), !left_outer, kind, -1);
    }

    /// A cap at `p` from the outline's left point round to its right, out
    /// along `u`; `n` the left normal and `o` its device offset.
    fn cap(&mut self, p: [i32; 2], n: Unit, o: [i32; 2], u: Unit) {
        let (a, b) = (moved(p, o), back(p, o));
        match self.pen.cap {
            CAP_SQUARE => {
                let c = self.pen.at(p, [n[0] + u[0], n[1] + u[1]]);
                let d = self.pen.at(p, [u[0] - n[0], u[1] - n[1]]);
                self.chain(&[a, c, d, b]);
            }
            CAP_ROUND => self.arc(p, (n, a), b, neg(n), -1),
            _ => self.line(a, b),
        }
    }

    /// A subpath of no length: a disc, a square along the path's x axis,
    /// or nothing.
    fn dot(&mut self, p: [i32; 2]) {
        if self.outside(p) {
            return;
        }
        match self.pen.cap {
            CAP_ROUND => {
                let shift = self.pen.shift;
                let mut prev = self.pen.at(p, circle(0));
                for i in 1..=64u32.wrapping_shr(shift) {
                    let next = self.pen.at(p, circle(i.wrapping_shl(shift)));
                    self.line(prev, next);
                    prev = next;
                }
            }
            CAP_SQUARE => {
                let at = |x: i64, y: i64| self.pen.at(p, [x * UNIT, y * UNIT]);
                let corners = [at(1, 1), at(-1, 1), at(-1, -1), at(1, -1), at(1, 1)];
                self.chain(&corners);
            }
            _ => {}
        }
    }

    fn reset(&mut self) {
        self.first = None;
        self.last = None;
        self.segments = false;
        self.drew = false;
        self.open = false;
        self.corner = true;
    }
}

impl Outline for Stroke<'_, '_> {
    fn start(&mut self, p: [i32; 2]) {
        self.reset();
        self.start = p;
        self.at = p;
        self.open = true;
    }

    fn to(&mut self, p: [i32; 2], corner: bool) {
        if !self.open {
            return;
        }
        self.drew = true;
        if p == self.at {
            self.corner |= corner;
            return;
        }
        let at = self.at;
        let first = !self.segments;
        self.segments = true;
        let (above, below) = (
            at[1] < self.rows.0 && p[1] < self.rows.0,
            at[1] > self.rows.1 && p[1] > self.rows.1,
        );
        let dir = if above || below {
            None
        } else {
            self.pen.dir(at, p)
        };
        if let Some(dir) = dir {
            if let Some(last) = self.last {
                if !self.outside(at) {
                    self.join(at, last, dir, self.corner);
                }
            }
            self.line(moved(at, dir.o), moved(p, dir.o));
            self.line(back(p, dir.o), back(at, dir.o));
        }
        if first {
            self.first = dir;
        }
        self.last = dir;
        self.at = p;
        self.corner = corner;
    }

    fn close(&mut self) {
        if !self.open {
            return;
        }
        self.drew = true;
        let start = self.start;
        self.to(start, true);
        if !self.segments {
            self.dot(start);
        } else if let (Some(first), Some(last)) = (self.first, self.last) {
            if !self.outside(start) {
                self.join(start, last, first, true);
            }
        }
        self.reset();
    }

    fn finish(&mut self) {
        if !self.open {
            return;
        }
        if !self.segments {
            if self.drew {
                let start = self.start;
                self.dot(start);
            }
        } else {
            let (end, start) = (self.at, self.start);
            if let Some(last) = self.last {
                if !self.outside(end) {
                    self.cap(end, last.n, last.o, last.u);
                }
            }
            if let Some(first) = self.first {
                if !self.outside(start) {
                    self.cap(
                        start,
                        neg(first.n),
                        [-first.o[0], -first.o[1]],
                        neg(first.u),
                    );
                }
            }
        }
        self.reset();
    }
}

/// Dashes: the reference code of STROKE_PATH_DASHED's measurement. A
/// pattern of "on" and "off" lengths (path units) is laid along each
/// subpath of the path's full dashing flattening (`flatten_dashed`) from
/// the pattern's offset, and each "on" run is handed on as an open subpath
/// of its own, so the stroker caps it and joins it at the vertices inside
/// it. Lengths are measured in 1/2^[`dash::SUB`] fx, so what a segment's
/// rounding leaves over carries into the next rather than accumulating.
pub mod dash {
    use super::{direction, isqrt, mul_add_div, Digest, Euclid, Outline, Path, Place};
    use fluxor_abi::contracts::video_draw::DASH_LENGTH;

    /// The fraction bits below an fx a dash measurement keeps.
    pub const SUB: u32 = 8;

    /// A dash pattern: its lengths (`DASH_LENGTH` little-endian fx bytes
    /// each, path units, none negative) and its offset into the pattern
    /// at each subpath's start.
    #[derive(Clone, Copy)]
    pub struct Pattern<'a> {
        offset: i32,
        lengths: &'a [u8],
    }

    impl<'a> Pattern<'a> {
        pub fn new(offset: i32, lengths: &'a [u8]) -> Self {
            Pattern { offset, lengths }
        }

        fn count(&self) -> usize {
            self.lengths.len() / DASH_LENGTH
        }

        /// Length `i`, fx; a negative one (which a validated stream never
        /// sends) reads as 0.
        fn length(&self, i: usize) -> i64 {
            self.lengths
                .get(i * DASH_LENGTH..(i + 1) * DASH_LENGTH)
                .map_or(0, |b| {
                    i64::from(i32::from_le_bytes([b[0], b[1], b[2], b[3]])).max(0)
                })
        }

        /// The pattern's period: the sum of its lengths.
        fn period(&self) -> i64 {
            (0..self.count()).map(|i| self.length(i)).sum()
        }

        /// Whether the pattern strokes solid: every length zero (or no
        /// lengths), drawn exactly as STROKE_PATH.
        pub fn solid(&self) -> bool {
            self.period() == 0
        }

        /// Say which pattern this is: how many lengths it has, where in its
        /// period a subpath starts, and each length.
        pub(super) fn describe(&self, to: &mut Digest) {
            let count = self.count();
            let from = i64::from(self.offset).rem_by(self.period());
            to.numbers([count as i64, from]);
            for i in 0..count {
                to.numbers([self.length(i)]);
            }
        }

        /// Where a subpath starts in the pattern: the entry and what is
        /// left of it. `offset` is taken modulo the period (Euclidean);
        /// an entry the position lies at or past is passed over, except a
        /// zero-length entry the position is exactly at (a dot at the
        /// start).
        fn start(&self) -> (usize, i64) {
            let period = self.period();
            let n = self.count();
            if period == 0 || n == 0 {
                return (0, 0);
            }
            let mut pos = i64::from(self.offset).rem_by(period);
            for i in 0..n {
                let len = self.length(i);
                if pos < len || (len == 0 && pos == 0) {
                    return (i, (len - pos) << SUB);
                }
                pos -= len;
            }
            (0, self.length(0) << SUB)
        }
    }

    /// An outline that cuts the subpaths it is handed into dashes and
    /// hands the "on" runs to `out`, each as an open subpath. Every
    /// segment is measured as `measure` says; at most `limit` runs are
    /// handed on, after which the dasher stops.
    pub struct Dasher<'o, O: Outline> {
        out: &'o mut O,
        place: Place,
        pattern: Pattern<'o>,
        /// The pattern entry the position is in, and what is left of it
        /// (1/2^SUB fx).
        entry: usize,
        rem: i64,
        at: [i32; 2],
        start: [i32; 2],
        /// A subpath is open.
        open: bool,
        /// "On" runs started.
        runs: u32,
        limit: u32,
    }

    impl<'o, O: Outline> Dasher<'o, O> {
        /// A dasher of `pattern` (not solid) along paths placed by
        /// `place`, into `out`, handing on at most `limit` runs.
        pub fn new(out: &'o mut O, place: Place, pattern: Pattern<'o>, limit: u32) -> Self {
            Dasher {
                out,
                place,
                pattern,
                entry: 0,
                rem: 0,
                at: [0; 2],
                start: [0; 2],
                open: false,
                runs: 0,
                limit,
            }
        }

        /// "On" runs started: past `limit`, `limit + 1`.
        pub fn runs(&self) -> u32 {
            self.runs
        }

        fn on(&self) -> bool {
            self.entry.is_multiple_of(2)
        }

        fn stopped(&self) -> bool {
            self.runs > self.limit
        }

        /// An "on" run begins at `p`.
        fn begin(&mut self, p: [i32; 2]) {
            self.runs += 1;
            if !self.stopped() {
                self.out.start(p);
            }
        }

        /// The next entry of the pattern.
        fn advance(&mut self) {
            self.entry = (self.entry + 1) % self.pattern.count().max(1);
            self.rem = self.pattern.length(self.entry) << SUB;
        }
    }

    /// The measurement of device segment `p → q` placed by `place`:
    /// `(ℓ_path, ℓ_dev, k)`, both lengths in 1/2^SUB fx. `u` is the
    /// segment's unit direction in path space as the pen computes it, `k =
    /// isqrt(((a u.x + c u.y) >> 14)² + ((b u.x + d u.y) >> 14)²)` the
    /// device fx a path fx makes along it (16.16), `ℓ_dev =
    /// isqrt((d.x² + d.y²) << 2 SUB)` (for a segment of 2^23 fx or more,
    /// `isqrt(d.x² + d.y²) << SUB`) and `ℓ_path = (ℓ_dev << 16) / k`, 0 when
    /// `k = 0`.
    pub fn measure(place: &Place, p: [i32; 2], q: [i32; 2]) -> (i64, i64, i64) {
        let (dx, dy) = (
            i64::from(q[0]) - i64::from(p[0]),
            i64::from(q[1]) - i64::from(p[1]),
        );
        let sq = (dx * dx + dy * dy) as u64;
        let dev = if sq < 1 << (63 - 2 * SUB) {
            i64::from(isqrt(sq << (2 * SUB)))
        } else {
            i64::from(isqrt(sq)) << SUB
        };
        let Some(u) = direction(place, p, q) else {
            return (0, dev, 0);
        };
        let fx = (place.a * u[0] + place.c * u[1]) >> 14;
        let fy = (place.b * u[0] + place.d * u[1]) >> 14;
        let k = i64::from(isqrt((fx * fx + fy * fy) as u64));
        if k == 0 {
            return (0, dev, 0);
        }
        ((dev << 16).checked_div(k).unwrap_or(0), dev, k)
    }

    /// The point `g` (1/2^SUB fx of path) along device segment `p → q` of
    /// device length `dev` (1/2^SUB fx): at device distance `e = (g k +
    /// 2^15) >> 16`, `p + floor((2 d e + dev) / 2 dev)`, each in 128 bits
    /// (`round::mul_add_div`).
    fn along(p: [i32; 2], q: [i32; 2], g: i64, dev: i64, k: i64) -> [i32; 2] {
        if dev <= 0 {
            return p;
        }
        // `max`/`min`: no panic path in a PIC image. `e` is then within
        // `0..=dev`.
        let e = mul_add_div(g, k, 1 << 15, 1 << 16)
            .max(0)
            .min(i128::from(dev)) as i64;
        let step = |a: i32, b: i32| {
            let d = i64::from(b) - i64::from(a);
            // `round_div`'s rounding: floor((2n + dev) / 2 dev).
            let r = mul_add_div(2 * d, e, dev, 2 * dev);
            (i128::from(a) + r) as i32
        };
        [step(p[0], q[0]), step(p[1], q[1])]
    }

    impl<O: Outline> Outline for Dasher<'_, O> {
        fn start(&mut self, p: [i32; 2]) {
            self.finish();
            self.at = p;
            self.start = p;
            self.open = true;
            (self.entry, self.rem) = self.pattern.start();
            if self.on() {
                self.begin(p);
            }
        }

        fn to(&mut self, q: [i32; 2], corner: bool) {
            if !self.open {
                return;
            }
            let p = self.at;
            self.at = q;
            if self.stopped() {
                return;
            }
            let (path, dev, k) = measure(&self.place, p, q);
            let mut g = 0i64;
            loop {
                // A boundary exactly at the segment's end is taken at the
                // next segment's start, so one at a subpath's end begins
                // nothing.
                if self.rem >= path - g {
                    self.rem -= path - g;
                    if self.on() {
                        self.out.to(q, corner);
                    }
                    return;
                }
                g += self.rem;
                let point = along(p, q, g, dev, k);
                if self.on() {
                    self.out.to(point, false);
                    self.out.finish();
                }
                self.advance();
                if self.on() {
                    self.begin(point);
                    if self.stopped() {
                        return;
                    }
                }
            }
        }

        fn close(&mut self) {
            if !self.open {
                return;
            }
            let start = self.start;
            self.to(start, true);
            self.finish();
        }

        fn finish(&mut self) {
            if !self.open {
                return;
            }
            self.open = false;
            if self.on() && !self.stopped() {
                self.out.finish();
            }
        }
    }

    /// An outline that keeps nothing.
    struct Nothing;

    impl Outline for Nothing {
        fn start(&mut self, _p: [i32; 2]) {}
        fn to(&mut self, _p: [i32; 2], _corner: bool) {}
        fn close(&mut self) {}
        fn finish(&mut self) {}
    }

    /// The "on" runs `pattern` cuts from `path` placed by `place`, over its
    /// full flattening; the walk stops past `limit`, answering `limit + 1`.
    /// A solid pattern cuts none. What a consumer answers
    /// `Sequence::dashed` with.
    pub fn count(path: &Path<'_>, place: &Place, pattern: Pattern<'_>, limit: u32) -> u32 {
        if pattern.solid() {
            return 0;
        }
        let mut nothing = Nothing;
        let mut dasher = Dasher::new(&mut nothing, *place, pattern, limit);
        super::flatten_dashed(path, place, &mut dasher);
        dasher.runs()
    }
}

/// The rows to `flatten` over to take every curve whole: the full
/// flattening a dash pattern is measured along.
pub const FULL_ROWS: (i32, i32) = (i32::MIN, i32::MAX);
