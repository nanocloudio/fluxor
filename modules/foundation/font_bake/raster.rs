//! Coverage rasterising: a glyph outline, scaled to pixels, as the exact area
//! of each pixel it covers.
//!
//! Each line segment adds its signed area to an accumulation buffer, row by
//! row; a running sum over the buffer then gives each pixel's winding-weighted
//! coverage, clamped to one. Quadratic and cubic curves are flattened first,
//! by uniform subdivision fine enough to keep every chord within 1/50 pixel
//! of its curve, well under a pixel's coverage step.
//!
//! `Bold` grows an outline before it is drawn, for an emboldened bake.

use super::ttf::{Font, FontError, Point, Sink, Transform};

pub fn floor(v: f32) -> f32 {
    let t = v as i32 as f32;
    if t > v {
        t - 1.0
    } else {
        t
    }
}

pub fn ceil(v: f32) -> f32 {
    let t = v as i32 as f32;
    if t < v {
        t + 1.0
    } else {
        t
    }
}

fn sqrt(v: f32) -> f32 {
    if v <= 0.0 {
        return 0.0;
    }
    let mut x = f32::from_bits((v.to_bits() >> 1) + 0x1fbd_1df5);
    for _ in 0..4 {
        x = 0.5 * (x + v / x);
    }
    x
}

fn abs(v: f32) -> f32 {
    if v < 0.0 {
        -v
    } else {
        v
    }
}

/// The bounds of an outline, from every point and control point: a hull
/// bound, which holds every curve.
pub struct Bounds {
    pub x0: f32,
    pub y0: f32,
    pub x1: f32,
    pub y1: f32,
    pub any: bool,
}

impl Bounds {
    pub fn new() -> Bounds {
        Bounds {
            x0: 0.0,
            y0: 0.0,
            x1: 0.0,
            y1: 0.0,
            any: false,
        }
    }

    fn add(&mut self, x: f32, y: f32) {
        if !self.any {
            *self = Bounds {
                x0: x,
                y0: y,
                x1: x,
                y1: y,
                any: true,
            };
            return;
        }
        self.x0 = self.x0.min(x);
        self.y0 = self.y0.min(y);
        self.x1 = self.x1.max(x);
        self.y1 = self.y1.max(y);
    }
}

impl Default for Bounds {
    fn default() -> Self {
        Bounds::new()
    }
}

impl Sink for Bounds {
    fn move_to(&mut self, x: f32, y: f32) {
        self.add(x, y);
    }
    fn line_to(&mut self, x: f32, y: f32) {
        self.add(x, y);
    }
    fn quad_to(&mut self, cx: f32, cy: f32, x: f32, y: f32) {
        self.add(cx, cy);
        self.add(x, y);
    }
    fn cubic_to(&mut self, c1x: f32, c1y: f32, c2x: f32, c2y: f32, x: f32, y: f32) {
        self.add(c1x, c1y);
        self.add(c2x, c2y);
        self.add(x, y);
    }
    fn close(&mut self) {}
}

/// Rasterises into `acc`, `w × h` pixels plus slack, from an outline in
/// font units: a point (x, y) lands at pixel ((x·scale − left),
/// (top − y·scale)).
pub struct Raster<'a> {
    pub w: usize,
    pub h: usize,
    acc: &'a mut [f32],
    scale: f32,
    left: f32,
    top: f32,
    cur: (f32, f32),
    start: (f32, f32),
}

impl<'a> Raster<'a> {
    /// `acc` must hold at least `w * h + w + 4` values; it is cleared here.
    pub fn new(
        acc: &'a mut [f32],
        w: usize,
        h: usize,
        scale: f32,
        left: f32,
        top: f32,
    ) -> Raster<'a> {
        let n = (w * h + w + 4).min(acc.len());
        for v in acc[..n].iter_mut() {
            *v = 0.0;
        }
        Raster {
            w,
            h,
            acc,
            scale,
            left,
            top,
            cur: (0.0, 0.0),
            start: (0.0, 0.0),
        }
    }

    fn map(&self, x: f32, y: f32) -> (f32, f32) {
        (x * self.scale - self.left, self.top - y * self.scale)
    }

    fn add(&mut self, i: isize, v: f32) {
        if i >= 0 {
            if let Some(a) = self.acc.get_mut(i as usize) {
                *a += v;
            }
        }
    }

    fn line(&mut self, p0: (f32, f32), p1: (f32, f32)) {
        if p0.1 == p1.1 {
            return;
        }
        let w = self.w as f32;
        let clamp = |v: f32| v.max(0.0).min(w);
        let (dir, p0, p1) = if p0.1 < p1.1 {
            (1.0, p0, p1)
        } else {
            (-1.0, p1, p0)
        };
        let dxdy = (p1.0 - p0.0) / (p1.1 - p0.1);
        let mut x = p0.0;
        let y_start = p0.1.max(0.0);
        if p0.1 < 0.0 {
            x -= p0.1 * dxdy;
        }
        let y_end = (ceil(p1.1) as usize).min(self.h);
        let mut y = y_start as usize;
        while y < y_end {
            let line_start = (y * self.w) as isize;
            let dy = ((y + 1) as f32).min(p1.1) - (y as f32).max(p0.1);
            let x_next = x + dxdy * dy;
            let d = dy * dir;
            let (x0, x1) = if x < x_next { (x, x_next) } else { (x_next, x) };
            let (x0, x1) = (clamp(x0), clamp(x1));
            let x0f = floor(x0);
            let x0i = x0f as isize;
            let x1c = ceil(x1);
            let x1i = x1c as isize;
            if x1i <= x0i + 1 {
                let xmf = 0.5 * (clamp(x) + clamp(x_next)) - x0f;
                self.add(line_start + x0i, d - d * xmf);
                self.add(line_start + x0i + 1, d * xmf);
            } else {
                let s = 1.0 / (x1 - x0);
                let x0r = x0 - x0f;
                let a0 = 0.5 * s * (1.0 - x0r) * (1.0 - x0r);
                let x1r = x1 - x1c + 1.0;
                let am = 0.5 * s * x1r * x1r;
                self.add(line_start + x0i, d * a0);
                if x1i == x0i + 2 {
                    self.add(line_start + x0i + 1, d * (1.0 - a0 - am));
                } else {
                    let a1 = s * (1.5 - x0r);
                    self.add(line_start + x0i + 1, d * (a1 - a0));
                    let mut xi = x0i + 2;
                    while xi < x1i - 1 {
                        self.add(line_start + xi, d * s);
                        xi += 1;
                    }
                    let a2 = a1 + (x1i - x0i - 3) as f32 * s;
                    self.add(line_start + x1i - 1, d * (1.0 - a2 - am));
                }
                self.add(line_start + x1i, d * am);
            }
            x = x_next;
            y += 1;
        }
    }

    /// Write the coverage as a8, one byte a pixel, rows of `w` bytes.
    pub fn a8(&self, out: &mut [u8]) {
        let mut sum = 0.0;
        for (i, o) in out.iter_mut().enumerate().take(self.w * self.h) {
            sum += self.acc[i];
            let c = abs(sum).min(1.0);
            *o = (c * 255.0 + 0.5) as u8;
        }
    }

    /// Write the coverage as a1: a pixel is set when at least half covered;
    /// rows padded to whole bytes, most significant bit first.
    pub fn a1(&self, out: &mut [u8]) {
        let row = self.w.div_ceil(8);
        for b in out.iter_mut().take(row * self.h) {
            *b = 0;
        }
        let mut sum = 0.0;
        for y in 0..self.h {
            for x in 0..self.w {
                sum += self.acc[y * self.w + x];
                if abs(sum) >= 0.5 {
                    out[y * row + x / 8] |= 0x80 >> (x % 8);
                }
            }
        }
    }
}

impl Sink for Raster<'_> {
    fn move_to(&mut self, x: f32, y: f32) {
        let p = self.map(x, y);
        self.cur = p;
        self.start = p;
    }

    fn line_to(&mut self, x: f32, y: f32) {
        let p = self.map(x, y);
        self.line(self.cur, p);
        self.cur = p;
    }

    fn quad_to(&mut self, cx: f32, cy: f32, x: f32, y: f32) {
        let p0 = self.cur;
        let p1 = self.map(cx, cy);
        let p2 = self.map(x, y);
        let devx = p0.0 - 2.0 * p1.0 + p2.0;
        let devy = p0.1 - 2.0 * p1.1 + p2.1;
        // A quadratic strays at most |p0 − 2p1 + p2| / 4 from its chord, and
        // n chords cut that by n²: enough of them to keep within 1/50 px.
        let dev = sqrt(devx * devx + devy * devy);
        if dev < 0.08 {
            self.line(p0, p2);
            self.cur = p2;
            return;
        }
        let n = (1 + floor(sqrt(dev * 12.5)) as usize).min(64);
        let step = 1.0 / n as f32;
        let mut t = 0.0;
        let mut prev = p0;
        for _ in 0..n - 1 {
            t += step;
            let mt = 1.0 - t;
            let q = (
                mt * mt * p0.0 + 2.0 * mt * t * p1.0 + t * t * p2.0,
                mt * mt * p0.1 + 2.0 * mt * t * p1.1 + t * t * p2.1,
            );
            self.line(prev, q);
            prev = q;
        }
        self.line(prev, p2);
        self.cur = p2;
    }

    fn cubic_to(&mut self, c1x: f32, c1y: f32, c2x: f32, c2y: f32, x: f32, y: f32) {
        let p0 = self.cur;
        let p1 = self.map(c1x, c1y);
        let p2 = self.map(c2x, c2y);
        let p3 = self.map(x, y);
        // A cubic's second derivative is at most 6·max(|p0 − 2p1 + p2|,
        // |p1 − 2p2 + p3|), so n chords stray from it by at most 3/4 of that
        // maximum over n²: enough of them to keep within 1/50 px.
        let (ax, ay) = (p0.0 - 2.0 * p1.0 + p2.0, p0.1 - 2.0 * p1.1 + p2.1);
        let (bx, by) = (p1.0 - 2.0 * p2.0 + p3.0, p1.1 - 2.0 * p2.1 + p3.1);
        let dev = sqrt(ax * ax + ay * ay).max(sqrt(bx * bx + by * by));
        if dev < 0.026 {
            self.line(p0, p3);
            self.cur = p3;
            return;
        }
        let n = (1 + floor(sqrt(dev * 37.5)) as usize).min(64);
        let step = 1.0 / n as f32;
        let mut t = 0.0;
        let mut prev = p0;
        for _ in 0..n - 1 {
            t += step;
            let mt = 1.0 - t;
            let (k0, k1, k2, k3) = (mt * mt * mt, 3.0 * mt * mt * t, 3.0 * mt * t * t, t * t * t);
            let q = (
                k0 * p0.0 + k1 * p1.0 + k2 * p2.0 + k3 * p3.0,
                k0 * p0.1 + k1 * p1.1 + k2 * p2.1 + k3 * p3.1,
            );
            self.line(prev, q);
            prev = q;
        }
        self.line(prev, p3);
        self.cur = p3;
    }

    fn close(&mut self) {
        if self.cur != self.start {
            self.line(self.cur, self.start);
        }
        self.cur = self.start;
    }
}

/// A point of an outline held whole to be grown: x, y, and its role
/// (`N_MOVE`, `N_ON`, `N_OFF`).
pub type Node = (f32, f32, u8);

/// A contour's first point.
pub const N_MOVE: u8 = 0;
/// A point on the curve.
pub const N_ON: u8 = 1;
/// A control point: one between two points on the curve is a quadratic's,
/// two a cubic's.
pub const N_OFF: u8 = 2;

/// Emboldening: every outline grown by `strength` (in the units of the
/// outline after its transform) in x and in y before it is drawn.
///
/// Each edge of a contour's control polygon moves outward by half the
/// strength along its normal; each point moves along the bisector of the
/// normals of its two edges, as far as keeps both edges at that offset
/// (half the strength over the cosine of half the angle between the
/// normals), but never further than the whole strength, so a corner
/// sharper than 60 degrees is blunted rather than spiking out. The whole
/// outline then moves right and up by half the strength: its left and
/// bottom edges stay where they were and the growth goes right and up.
/// Outward is the side the glyph does not fill, read from the outline's
/// winding (the sign of its area, every contour together): counter-clockwise
/// (`CFF `) fills on the left, clockwise (`glyf`) on the right, so an
/// outer contour grows and a counter shrinks. An outline of no area only
/// moves.
///
/// `nodes` holds the outline while it is grown: its first half the
/// points, its second half their shifts. A strength of 0 draws the outline
/// as it is.
pub struct Bold<'b> {
    pub strength: f32,
    pub nodes: &'b mut [Node],
}

impl Bold<'_> {
    /// Whether outlines are grown.
    pub fn on(&self) -> bool {
        self.strength > 0.0
    }

    /// Draw `glyph`'s outline through `m` into `sink`, grown when `on`;
    /// when not, the outline goes to `sink` as the font gives it and `m`
    /// is not read. An outline past `nodes` is `FontError::Points`.
    pub fn outline<S: Sink>(
        &mut self,
        font: &Font,
        glyph: u16,
        points: &mut [Point],
        m: &Transform,
        sink: &mut S,
    ) -> Result<(), FontError> {
        if !self.on() {
            return font.outline(glyph, points, sink);
        }
        let half = self.nodes.len() / 2;
        let (held, shifts) = self.nodes.split_at_mut(half);
        let mut hold = Hold {
            nodes: held,
            n: 0,
            m: *m,
            over: false,
        };
        font.outline(glyph, points, &mut hold)?;
        if hold.over {
            return Err(FontError::Points { glyph });
        }
        let n = hold.n;
        let nodes = &mut held[..n];
        grow(nodes, &mut shifts[..n], self.strength);
        emit_nodes(nodes, sink);
        Ok(())
    }
}

/// An outline held as nodes, through a transform.
struct Hold<'b> {
    nodes: &'b mut [Node],
    n: usize,
    m: Transform,
    over: bool,
}

impl Hold<'_> {
    fn push(&mut self, x: f32, y: f32, role: u8) {
        let (x, y) = self.m.apply(x, y);
        match self.nodes.get_mut(self.n) {
            Some(slot) => {
                *slot = (x, y, role);
                self.n += 1;
            }
            None => self.over = true,
        }
    }
}

impl Sink for Hold<'_> {
    fn move_to(&mut self, x: f32, y: f32) {
        self.push(x, y, N_MOVE);
    }
    fn line_to(&mut self, x: f32, y: f32) {
        self.push(x, y, N_ON);
    }
    fn quad_to(&mut self, cx: f32, cy: f32, x: f32, y: f32) {
        self.push(cx, cy, N_OFF);
        self.push(x, y, N_ON);
    }
    fn cubic_to(&mut self, c1x: f32, c1y: f32, c2x: f32, c2y: f32, x: f32, y: f32) {
        self.push(c1x, c1y, N_OFF);
        self.push(c2x, c2y, N_OFF);
        self.push(x, y, N_ON);
    }
    fn close(&mut self) {}
}

/// The contour starting at `a`: its end, past its last node, and how many
/// of its nodes are distinct points of its polygon (a last point on the
/// curve back at the first is the closing edge, left out).
fn contour(nodes: &[Node], a: usize) -> (usize, usize) {
    let mut b = a + 1;
    while b < nodes.len() && nodes[b].2 != N_MOVE {
        b += 1;
    }
    let mut len = b - a;
    let (first, last) = (nodes[a], nodes[b - 1]);
    if len > 1 && last.2 == N_ON && last.0 == first.0 && last.1 == first.1 {
        len -= 1;
    }
    (b, len)
}

/// `(x, y)` scaled to length one; `None` for a zero vector.
fn unit(x: f32, y: f32) -> Option<(f32, f32)> {
    let l = sqrt(x * x + y * y);
    (l > 0.0).then(|| (x / l, y / l))
}

/// Grow `nodes` by `strength` (`Bold`), using `shifts` (as many) to hold
/// each point's move until every one is known.
fn grow(nodes: &mut [Node], shifts: &mut [Node], strength: f32) {
    let half = strength * 0.5;
    // The winding: twice the outline's signed area, positive
    // counter-clockwise.
    let mut area = 0.0;
    let mut a = 0;
    while a < nodes.len() {
        let (b, len) = contour(nodes, a);
        for i in 0..len {
            let p = nodes[a + i];
            let q = nodes[a + (i + 1) % len];
            area += p.0 * q.1 - q.0 * p.1;
        }
        a = b;
    }
    // The outward normal of a direction (dx, dy).
    let ccw = area > 0.0;
    let outward = |d: (f32, f32)| if ccw { (d.1, -d.0) } else { (-d.1, d.0) };
    let mut a = 0;
    while a < nodes.len() {
        let (b, len) = contour(nodes, a);
        for i in 0..len {
            let p = nodes[a + i];
            shifts[a + i] = (half, half, 0);
            if area == 0.0 {
                continue;
            }
            // The nearest distinct points before and after.
            let distinct = |step: usize| {
                (1..len)
                    .map(|k| nodes[a + (i + k * step) % len])
                    .find(|q| q.0 != p.0 || q.1 != p.1)
            };
            let (Some(prev), Some(next)) = (distinct(len - 1), distinct(1)) else {
                continue;
            };
            let (Some(d_in), Some(d_out)) = (
                unit(p.0 - prev.0, p.1 - prev.1),
                unit(next.0 - p.0, next.1 - p.1),
            ) else {
                continue;
            };
            let (n_in, n_out) = (outward(d_in), outward(d_out));
            let (bx, by) = (n_in.0 + n_out.0, n_in.1 + n_out.1);
            // Along the bisector, half the strength over the cosine of half
            // the angle between the normals (|bisector| / 2), at most the
            // whole strength; where the contour turns back on itself, the
            // whole strength along the way it came.
            let (dir, len_shift) = match unit(bx, by) {
                Some(dir) => {
                    let lb = sqrt(bx * bx + by * by);
                    (dir, (2.0 * half / lb).min(strength))
                }
                None => (d_in, strength),
            };
            shifts[a + i] = (half + dir.0 * len_shift, half + dir.1 * len_shift, 0);
        }
        // The closing point left out moves with the first.
        let first = shifts[a];
        for s in &mut shifts[a + len..b] {
            *s = first;
        }
        a = b;
    }
    for (p, s) in nodes.iter_mut().zip(shifts.iter()) {
        p.0 += s.0;
        p.1 += s.1;
    }
}

/// Draw `nodes` into `sink`, contour by contour, each closed.
fn emit_nodes<S: Sink>(nodes: &[Node], sink: &mut S) {
    let mut a = 0;
    while a < nodes.len() {
        let (b, len) = contour(nodes, a);
        let end = a + len;
        let at = |k: usize| if k >= end { nodes[a] } else { nodes[k] };
        sink.move_to(nodes[a].0, nodes[a].1);
        let mut j = a + 1;
        while j < end {
            let p = nodes[j];
            if p.2 != N_OFF {
                sink.line_to(p.0, p.1);
                j += 1;
            } else if at(j + 1).2 != N_OFF {
                let q = at(j + 1);
                sink.quad_to(p.0, p.1, q.0, q.1);
                j += 2;
            } else {
                let (c2, q) = (at(j + 1), at(j + 2));
                sink.cubic_to(p.0, p.1, c2.0, c2.1, q.0, q.1);
                j += 3;
            }
        }
        sink.close();
        a = b;
    }
}
