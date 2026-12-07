//! Colour outlines: a font's `COLR` table (version 0, and the part of
//! version 1 a picture pack draws) and its `CPAL` palettes, read as each
//! colour glyph's layers: fills (an outline glyph through a transform, with
//! a paint), clips (an outline glyph clipping what follows it) and groups.
//!
//! Version 1's paint graph is walked from a glyph's paint:
//! `PaintColrLayers`, `PaintGlyph`, `PaintSolid`, the linear, radial and
//! sweep gradients, `PaintColrGlyph`, every transform paint (applied to the
//! outline's points, and to a gradient's geometry), and `PaintComposite` in
//! source-over as a group (the backdrop, then the source, composited as
//! one). A `PaintGlyph` whose paint is a solid or a gradient (through any
//! transforms) is one fill; one whose paint is anything else clips that
//! paint by its outline, inside a group of its own unless nothing follows
//! it in the enclosing group or drawing. Variable paints are read at their
//! default instance, which is exact at that instance (or when the table has
//! no variation store); baked at another instance, a glyph that meets one
//! is refused (`Variable`). Anything else refuses the glyph: it is never
//! drawn approximately. `ClipList` boxes are not read (in a conforming font they
//! bound the paint).
//!
//! Colours are resolved from palette 0 when the pack has one palette; when
//! it has more (the font's, plus any derived at bake time), a layer and a
//! gradient stop name the palette entry instead (`indexed`), and the pack's
//! `pals` section holds every palette.

use fluxor_abi::contracts::video_draw::{self as vd, off, MATRIX_MAX, PATH_COORD_MAX};

use super::raster::floor;
use super::ttf::{be16, be32, bei16, Font, FontError, Transform, IDENTITY, T_COLR, T_CPAL};

/// Why a colour glyph is left out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refuse {
    /// A gradient whose geometry is degenerate or outside the contract's
    /// range, or with no stops or more than a PAINT holds.
    Gradient,
    /// A composite mode other than source-over.
    Composite,
    /// A paint format not read, a malformed paint, a palette index past the
    /// palette, or a graph nested past `DEPTH`.
    Paint,
    /// A variable paint, at an instance other than the default one.
    Variable,
}

/// How deep a paint graph is walked.
const DEPTH: u32 = 32;

/// The stops a PAINT holds.
pub const STOPS_MAX: usize = u8::MAX as usize;

/// A gradient paint: its paint at `at` in the `COLR` table, and the
/// transform from its space (font units) to the layer's outline space
/// (font units, before the y flip).
#[derive(Clone, Copy)]
pub struct Gradient {
    pub at: usize,
    pub m: Transform,
}

/// A fill's paint.
#[derive(Clone, Copy)]
pub enum Paint {
    /// `[r, g, b, a]`, sRGB, not premultiplied.
    Solid([u8; 4]),
    /// The text's colour.
    Current,
    /// The text's colour with an alpha of its own.
    CurrentAlpha(u8),
    /// Entry `entry` of the selected palette, alpha `alpha`.
    Palette { entry: u16, alpha: u8 },
    /// A linear, radial or sweep gradient.
    Gradient(Gradient),
}

/// What a layer is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// `glyph`'s outline through `m`, filled non-zero with `paint`.
    Fill,
    /// `glyph`'s outline through `m` clips what follows, to the end of the
    /// enclosing group or drawing.
    Clip,
    /// A group begins (alpha 255).
    GroupBegin,
    /// The innermost group ends.
    GroupEnd,
}

/// One layer of a colour glyph.
#[derive(Clone, Copy)]
pub struct Layer {
    pub kind: Kind,
    pub glyph: u16,
    pub m: Transform,
    pub paint: Paint,
}

impl Layer {
    pub const fn fill(glyph: u16, m: Transform, paint: Paint) -> Layer {
        Layer {
            kind: Kind::Fill,
            glyph,
            m,
            paint,
        }
    }

    const fn clip(glyph: u16, m: Transform) -> Layer {
        Layer {
            kind: Kind::Clip,
            glyph,
            m,
            paint: Paint::Solid([0; 4]),
        }
    }

    const fn group(kind: Kind) -> Layer {
        Layer {
            kind,
            glyph: 0,
            m: IDENTITY,
            paint: Paint::Solid([0; 4]),
        }
    }

    /// Whether the layer has an outline (a fill or a clip).
    pub fn has_path(&self) -> bool {
        matches!(self.kind, Kind::Fill | Kind::Clip)
    }
}

/// A font's colour outlines.
pub struct Colr<'a> {
    colr: &'a [u8],
    cpal: &'a [u8],
    /// Where the colour records start in `cpal`.
    records: usize,
    entries: u16,
    palettes: u16,
    /// The palette type array's offset in `cpal` (CPAL version 1); 0 for
    /// none.
    types: usize,
    base_v0: (usize, usize),
    layers_v0: (usize, usize),
    /// Version 1: the base glyph list's offset, the layer list's.
    base_v1: usize,
    layers_v1: usize,
    /// Name palette entries (paint 6, palette stops) rather than palette
    /// 0's colours: the pack holds more than one palette.
    pub indexed: bool,
    /// The bake's instance is not the default one and the table has an
    /// item variation store: variable paints are refused (`fixed_at`).
    varied: bool,
}

fn f2dot14(b: &[u8], at: usize) -> Option<f32> {
    Some(f32::from(bei16(b, at)?) / 16384.0)
}

fn fixed(b: &[u8], at: usize) -> Option<f32> {
    Some(be32(b, at)? as i32 as f32 / 65536.0)
}

fn be24(b: &[u8], at: usize) -> Option<usize> {
    let s = b.get(at..at + 3)?;
    Some(usize::from(s[0]) << 16 | usize::from(s[1]) << 8 | usize::from(s[2]))
}

/// `v` to the nearest integer (a half up), when it lies within `±limit`.
fn round_within(v: f32, limit: i32) -> Option<i32> {
    let r = floor(v + 0.5);
    (r.abs() <= limit as f32).then_some(r as i32)
}

/// An alpha in 0..=1 as a byte, to the nearest.
fn alpha8(alpha: f32) -> u8 {
    floor(alpha.clamp(0.0, 1.0) * 255.0 + 0.5) as u8
}

/// `sin` and `cos` of `t × π`.
pub fn sin_cos_pi(t: f32) -> (f32, f32) {
    // Reduce to (-1, 1] half turns.
    let mut t = t - 2.0 * floor((t + 1.0) / 2.0);
    if t <= -1.0 {
        t += 2.0;
    }
    // Quarter and half turns are exact.
    let exact = [
        (0.0, (0.0, 1.0)),
        (0.5, (1.0, 0.0)),
        (1.0, (0.0, -1.0)),
        (-0.5, (-1.0, 0.0)),
    ];
    for (at, v) in exact {
        if t == at {
            return v;
        }
    }
    // sin(π − x) = sin x, cos(π − x) = −cos x: fold to |t| <= 1/2.
    let (folded, flip) = if t > 0.5 {
        (1.0 - t, true)
    } else if t < -0.5 {
        (-1.0 - t, true)
    } else {
        (t, false)
    };
    let x = folded * core::f32::consts::PI;
    let x2 = x * x;
    let sin = x * (1.0 - x2 / 6.0 * (1.0 - x2 / 20.0 * (1.0 - x2 / 42.0 * (1.0 - x2 / 72.0))));
    let cos = 1.0 - x2 / 2.0 * (1.0 - x2 / 12.0 * (1.0 - x2 / 30.0 * (1.0 - x2 / 56.0)));
    (sin, if flip { -cos } else { cos })
}

fn translate(dx: f32, dy: f32) -> Transform {
    Transform { dx, dy, ..IDENTITY }
}

fn scale(sx: f32, sy: f32) -> Transform {
    Transform {
        xx: sx,
        yy: sy,
        ..IDENTITY
    }
}

/// `inner` about the centre `(cx, cy)`.
fn around(inner: &Transform, cx: f32, cy: f32) -> Transform {
    translate(cx, cy).then(inner).then(&translate(-cx, -cy))
}

/// A gradient's `video_draw` kind and stop count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GradientShape {
    pub kind: u8,
    pub stops: usize,
}

impl GradientShape {
    /// Bytes its PAINT payload takes.
    pub const fn len(&self) -> usize {
        vd::PAINT_FIXED + vd::PAINT_STOP * self.stops
    }
}

impl<'a> Colr<'a> {
    /// The font's `COLR` and `CPAL`. `Missing(T_COLR)` for a font without
    /// colour outlines.
    pub fn parse(font: &Font<'a>) -> Result<Colr<'a>, FontError> {
        let colr = font.table(b"COLR").ok_or(FontError::Missing(T_COLR))?;
        let cpal = font.table(b"CPAL").ok_or(FontError::Missing(T_CPAL))?;
        let bad_colr = FontError::Malformed(T_COLR);
        let bad_cpal = FontError::Malformed(T_CPAL);
        let version = be16(colr, 0).ok_or(bad_colr)?;
        let n_base = usize::from(be16(colr, 2).ok_or(bad_colr)?);
        let base = be32(colr, 4).ok_or(bad_colr)? as usize;
        let layers = be32(colr, 8).ok_or(bad_colr)? as usize;
        let n_layers = usize::from(be16(colr, 12).ok_or(bad_colr)?);
        if colr.len() < base + n_base * 6 || colr.len() < layers + n_layers * 4 {
            return Err(bad_colr);
        }
        let (base_v1, layers_v1) = if version >= 1 {
            (
                be32(colr, 14).ok_or(bad_colr)? as usize,
                be32(colr, 18).ok_or(bad_colr)? as usize,
            )
        } else {
            (0, 0)
        };
        let cpal_version = be16(cpal, 0).ok_or(bad_cpal)?;
        let entries = be16(cpal, 2).ok_or(bad_cpal)?;
        let palettes = be16(cpal, 4).ok_or(bad_cpal)?;
        let records = be32(cpal, 8).ok_or(bad_cpal)? as usize;
        if palettes == 0 {
            return Err(bad_cpal);
        }
        // Every palette's colours lie in the table.
        for p in 0..usize::from(palettes) {
            let first = usize::from(be16(cpal, 12 + 2 * p).ok_or(bad_cpal)?);
            cpal.get(records + first * 4..records + (first + usize::from(entries)) * 4)
                .ok_or(bad_cpal)?;
        }
        let types = if cpal_version >= 1 {
            let at = be32(cpal, 12 + 2 * usize::from(palettes)).ok_or(bad_cpal)? as usize;
            if at != 0 && cpal.len() < at + 4 * usize::from(palettes) {
                return Err(bad_cpal);
            }
            at
        } else {
            0
        };
        Ok(Colr {
            colr,
            cpal,
            records,
            entries,
            palettes,
            types,
            base_v0: (base, n_base),
            layers_v0: (layers, n_layers),
            base_v1,
            layers_v1,
            indexed: false,
            varied: version >= 1
                && !font.instance.is_default()
                && be32(colr, 30).is_some_and(|o| o != 0),
        })
    }

    /// A paint of `format` is read at the default instance: refused when
    /// the bake's is another and the table varies it.
    fn fixed_at(&self, format: u8) -> Result<(), Refuse> {
        let variable = format % 2 == 1 && (3..=31).contains(&format) && format != 11;
        if variable && self.varied {
            Err(Refuse::Variable)
        } else {
            Ok(())
        }
    }

    /// The font's palettes.
    pub fn palettes(&self) -> u16 {
        self.palettes
    }

    /// Entries each palette has.
    pub fn entries(&self) -> u16 {
        self.entries
    }

    /// Palette `p`'s CPAL v1 flags: bit 0 usable with a light background,
    /// bit 1 with a dark one; 0 for a version 0 table.
    pub fn palette_flags(&self, p: u16) -> u16 {
        if self.types == 0 || p >= self.palettes {
            return 0;
        }
        be32(self.cpal, self.types + 4 * usize::from(p)).unwrap_or(0) as u16 & 0b11
    }

    /// Palette `p`'s entry `e`, `[r, g, b, a]`.
    pub fn palette_colour(&self, p: u16, e: u16) -> Option<[u8; 4]> {
        if p >= self.palettes || e >= self.entries {
            return None;
        }
        let first = usize::from(be16(self.cpal, 12 + 2 * usize::from(p))?);
        let at = self.records + (first + usize::from(e)) * 4;
        let c = self.cpal.get(at..at + 4)?;
        Some([c[2], c[1], c[0], c[3]])
    }

    /// Version 0's base glyph record of `glyph`: its first layer and count.
    fn base_v0(&self, glyph: u16) -> Option<(usize, usize)> {
        let (at, n) = self.base_v0;
        let (mut lo, mut hi) = (0usize, n);
        while lo < hi {
            let mid = lo.midpoint(hi);
            let r = at + mid * 6;
            let g = be16(self.colr, r)?;
            if g == glyph {
                return Some((
                    usize::from(be16(self.colr, r + 2)?),
                    usize::from(be16(self.colr, r + 4)?),
                ));
            }
            if g < glyph {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        None
    }

    /// Version 1's paint of `glyph`: its offset in the table.
    fn base_v1(&self, glyph: u16) -> Option<usize> {
        if self.base_v1 == 0 {
            return None;
        }
        let list = self.base_v1;
        let n = be32(self.colr, list)? as usize;
        let (mut lo, mut hi) = (0usize, n);
        while lo < hi {
            let mid = lo.midpoint(hi);
            let r = list + 4 + mid * 6;
            let g = be16(self.colr, r)?;
            if g == glyph {
                return Some(list + be32(self.colr, r + 2)? as usize);
            }
            if g < glyph {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        None
    }

    /// Whether `glyph` has a colour drawing.
    pub fn has(&self, glyph: u16) -> bool {
        self.base_v1(glyph).is_some() || self.base_v0(glyph).is_some()
    }

    /// Palette colour `index` with `alpha` applied: the text colour for
    /// `0xFFFF`; the entry itself when `indexed`, else palette 0's colour.
    fn colour(&self, index: u16, alpha: f32) -> Result<Paint, Refuse> {
        let a = alpha8(alpha);
        if index == 0xFFFF {
            return Ok(if a == 255 {
                Paint::Current
            } else {
                Paint::CurrentAlpha(a)
            });
        }
        if index >= self.entries {
            return Err(Refuse::Paint);
        }
        if self.indexed {
            return Ok(Paint::Palette {
                entry: index,
                alpha: a,
            });
        }
        let c = self.palette_colour(0, index).ok_or(Refuse::Paint)?;
        let a = f32::from(c[3]) * alpha.clamp(0.0, 1.0);
        Ok(Paint::Solid([c[0], c[1], c[2], floor(a + 0.5) as u8]))
    }

    /// Call `f` with each layer of `glyph`'s colour drawing, bottom first.
    /// Version 1's paint wins over version 0's records for a glyph in both.
    pub fn walk(&self, glyph: u16, f: &mut impl FnMut(&Layer)) -> Result<(), Refuse> {
        if let Some(at) = self.base_v1(glyph) {
            return self.paint(at, &IDENTITY, f, 0, true);
        }
        let (first, n) = self.base_v0(glyph).ok_or(Refuse::Paint)?;
        let (at, count) = self.layers_v0;
        if first + n > count {
            return Err(Refuse::Paint);
        }
        for i in first..first + n {
            let r = at + i * 4;
            let g = be16(self.colr, r).ok_or(Refuse::Paint)?;
            let index = be16(self.colr, r + 2).ok_or(Refuse::Paint)?;
            f(&Layer::fill(g, IDENTITY, self.colour(index, 1.0)?));
        }
        Ok(())
    }

    /// The transform of transform paint `format` at `at`, and its child's
    /// offset.
    fn transform(&self, at: usize, format: u8) -> Result<(Transform, usize), Refuse> {
        const BAD: Refuse = Refuse::Paint;
        let c = self.colr;
        let child = at + be24(c, at + 1).ok_or(BAD)?;
        let num = |o: usize| f2dot14(c, at + o).ok_or(BAD);
        let word = |o: usize| bei16(c, at + o).map(f32::from).ok_or(BAD);
        let t = match format {
            12 | 13 => {
                let t = at + be24(c, at + 4).ok_or(BAD)?;
                let v = |o: usize| fixed(c, t + o).ok_or(BAD);
                Transform {
                    xx: v(0)?,
                    yx: v(4)?,
                    xy: v(8)?,
                    yy: v(12)?,
                    dx: v(16)?,
                    dy: v(20)?,
                }
            }
            14 | 15 => translate(word(4)?, word(6)?),
            16 | 17 => scale(num(4)?, num(6)?),
            18 | 19 => around(&scale(num(4)?, num(6)?), word(8)?, word(10)?),
            20 | 21 => scale(num(4)?, num(4)?),
            22 | 23 => around(&scale(num(4)?, num(4)?), word(6)?, word(8)?),
            24..=27 => {
                let (s, k) = sin_cos_pi(num(4)?);
                let r = Transform {
                    xx: k,
                    xy: -s,
                    yx: s,
                    yy: k,
                    ..IDENTITY
                };
                if format >= 26 {
                    around(&r, word(6)?, word(8)?)
                } else {
                    r
                }
            }
            28..=31 => {
                let (sx, cx) = sin_cos_pi(-num(4)?);
                let (sy, cy) = sin_cos_pi(num(6)?);
                if cx == 0.0 || cy == 0.0 {
                    return Err(BAD);
                }
                let k = Transform {
                    xy: sx / cx,
                    yx: sy / cy,
                    ..IDENTITY
                };
                if format >= 30 {
                    around(&k, word(8)?, word(10)?)
                } else {
                    k
                }
            }
            _ => return Err(BAD),
        };
        Ok((t, child))
    }

    /// The paint a `PaintGlyph` fills its outline with, when it is one: a
    /// solid or a gradient, through any transforms (which move a gradient,
    /// and nothing of a solid colour); `inner` the transforms met so far.
    /// `None` for any other paint (the outline then clips it).
    fn fill(&self, at: usize, inner: &Transform, depth: u32) -> Result<Option<Paint>, Refuse> {
        const BAD: Refuse = Refuse::Paint;
        if depth > DEPTH {
            return Err(BAD);
        }
        let c = self.colr;
        let format = *c.get(at).ok_or(BAD)?;
        self.fixed_at(format)?;
        match format {
            2 | 3 => {
                let index = be16(c, at + 1).ok_or(BAD)?;
                Ok(Some(self.colour(index, f2dot14(c, at + 3).ok_or(BAD)?)?))
            }
            4..=9 => Ok(Some(Paint::Gradient(Gradient { at, m: *inner }))),
            12..=31 => {
                let (t, child) = self.transform(at, format)?;
                self.fill(child, &inner.then(&t), depth + 1)
            }
            _ => Ok(None),
        }
    }

    /// Walk the paint at `at` through `m`; `tail` when nothing follows it
    /// in the enclosing group or drawing (a clip it opens then needs no
    /// group of its own).
    fn paint(
        &self,
        at: usize,
        m: &Transform,
        f: &mut impl FnMut(&Layer),
        depth: u32,
        tail: bool,
    ) -> Result<(), Refuse> {
        const BAD: Refuse = Refuse::Paint;
        if depth > DEPTH {
            return Err(BAD);
        }
        let c = self.colr;
        let format = *c.get(at).ok_or(BAD)?;
        self.fixed_at(format)?;
        let child = || Some(at + be24(c, at + 1)?);
        match format {
            1 => {
                let n = usize::from(*c.get(at + 1).ok_or(BAD)?);
                let first = be32(c, at + 2).ok_or(BAD)? as usize;
                let list = self.layers_v1;
                let count = if list == 0 {
                    0
                } else {
                    be32(c, list).ok_or(BAD)? as usize
                };
                if first + n > count {
                    return Err(BAD);
                }
                for i in first..first + n {
                    let off = be32(c, list + 4 + i * 4).ok_or(BAD)? as usize;
                    self.paint(list + off, m, f, depth + 1, tail && i + 1 == first + n)?;
                }
                Ok(())
            }
            // A solid colour or a gradient over everything: no outline to
            // fill, so not a layer a picture holds.
            2..=9 => Err(BAD),
            10 => {
                let glyph = be16(c, at + 4).ok_or(BAD)?;
                let paint = child().ok_or(BAD)?;
                match self.fill(paint, &IDENTITY, depth + 1)? {
                    Some(Paint::Gradient(g)) => {
                        let g = Gradient {
                            at: g.at,
                            m: m.then(&g.m),
                        };
                        f(&Layer::fill(glyph, *m, Paint::Gradient(g)));
                    }
                    Some(p) => f(&Layer::fill(glyph, *m, p)),
                    None => {
                        if !tail {
                            f(&Layer::group(Kind::GroupBegin));
                        }
                        f(&Layer::clip(glyph, *m));
                        self.paint(paint, m, f, depth + 1, true)?;
                        if !tail {
                            f(&Layer::group(Kind::GroupEnd));
                        }
                    }
                }
                Ok(())
            }
            11 => {
                let glyph = be16(c, at + 1).ok_or(BAD)?;
                let base = self.base_v1(glyph).ok_or(BAD)?;
                self.paint(base, m, f, depth + 1, tail)
            }
            12..=31 => {
                let (t, child) = self.transform(at, format)?;
                self.paint(child, &m.then(&t), f, depth + 1, tail)
            }
            32 => {
                // Source-over: the backdrop, then the source over it,
                // composited as one group.
                const SRC_OVER: u8 = 3;
                if *c.get(at + 4).ok_or(BAD)? != SRC_OVER {
                    return Err(Refuse::Composite);
                }
                let source = child().ok_or(BAD)?;
                let backdrop = at + be24(c, at + 5).ok_or(BAD)?;
                f(&Layer::group(Kind::GroupBegin));
                self.paint(backdrop, m, f, depth + 1, false)?;
                self.paint(source, m, f, depth + 1, true)?;
                f(&Layer::group(Kind::GroupEnd));
                Ok(())
            }
            _ => Err(BAD),
        }
    }

    /// The gradient's colour line: its extend byte, its stop count, where
    /// its stops start, and the bytes a stop takes.
    fn colour_line(&self, g: &Gradient) -> Result<(u8, usize, usize, usize), Refuse> {
        const BAD: Refuse = Refuse::Paint;
        let c = self.colr;
        let format = *c.get(g.at).ok_or(BAD)?;
        let line = g.at + be24(c, g.at + 1).ok_or(BAD)?;
        let extend = *c.get(line).ok_or(BAD)?;
        let n = usize::from(be16(c, line + 1).ok_or(BAD)?);
        // A variable colour line's stops carry a variation index.
        let stride = if format & 1 == 1 { 10 } else { 6 };
        c.get(line + 3..line + 3 + n * stride).ok_or(BAD)?;
        Ok((extend, n, line + 3, stride))
    }

    /// The gradient's `video_draw` kind and stop count; refused when it has
    /// no stops or more than a PAINT holds.
    pub fn gradient_shape(&self, g: &Gradient) -> Result<GradientShape, Refuse> {
        let format = *self.colr.get(g.at).ok_or(Refuse::Paint)?;
        let kind = match format {
            4 | 5 => vd::PAINT_LINEAR,
            6 | 7 => vd::PAINT_RADIAL,
            8 | 9 => vd::PAINT_SWEEP,
            _ => return Err(Refuse::Paint),
        };
        let (_, stops, _, _) = self.colour_line(g)?;
        if stops == 0 || stops > STOPS_MAX {
            return Err(Refuse::Gradient);
        }
        Ok(GradientShape { kind, stops })
    }

    /// Write the gradient as a `video_draw` PAINT payload into `p` (exactly
    /// `gradient_shape(g).len()` bytes), in a layer's path coordinates
    /// (font units of 64 fx, y down): the geometry in font units of 64 fx
    /// as the font states it (y up), and the paint's transform `g.m`
    /// followed by the y flip, so the paint's own space is the font's.
    /// Stops in offset order (a stable sort), interpolated premultiplied.
    /// Whether any stop names a palette entry; refused when the geometry is
    /// degenerate or leaves the contract's range.
    pub fn write_gradient(&self, g: &Gradient, p: &mut [u8]) -> Result<bool, Refuse> {
        const BAD: Refuse = Refuse::Paint;
        const GRAD: Refuse = Refuse::Gradient;
        let shape = self.gradient_shape(g)?;
        let p = p.get_mut(..shape.len()).ok_or(BAD)?;
        p.fill(0);
        let c = self.colr;
        let at = g.at;
        let word = |o: usize| bei16(c, at + o).map(f32::from).ok_or(BAD);
        let fx = |v: f32| round_within(v * 64.0, PATH_COORD_MAX).ok_or(GRAD);
        let geometry: [i32; 6] = match shape.kind {
            vd::PAINT_LINEAR => {
                let (x0, y0, x1, y1, x2, y2) = (
                    word(4)?,
                    word(6)?,
                    word(8)?,
                    word(10)?,
                    word(12)?,
                    word(14)?,
                );
                // The colour is constant along p0p2: p1 projected onto the
                // normal of p0p2 through p0 is the two-point line's end.
                let (dx, dy) = (x2 - x0, y2 - y0);
                let dd = dx * dx + dy * dy;
                if dd == 0.0 {
                    return Err(GRAD);
                }
                let k = ((x1 - x0) * dx + (y1 - y0) * dy) / dd;
                let (ex, ey) = (x1 - k * dx, y1 - k * dy);
                let (p0, p1) = ([fx(x0)?, fx(y0)?], [fx(ex)?, fx(ey)?]);
                if p0 == p1 {
                    return Err(GRAD);
                }
                [p0[0], p0[1], p1[0], p1[1], 0, 0]
            }
            vd::PAINT_RADIAL => {
                let r0 = be16(c, at + 8).map(f32::from).ok_or(BAD)?;
                let r1 = be16(c, at + 14).map(f32::from).ok_or(BAD)?;
                [
                    fx(word(4)?)?,
                    fx(word(6)?)?,
                    fx(r0)?,
                    fx(word(10)?)?,
                    fx(word(12)?)?,
                    fx(r1)?,
                ]
            }
            _ => {
                // F2DOT14 half turns to 1/65,536 turn: one unit is two.
                let angle = |o: usize| bei16(c, at + o).map(|v| i32::from(v) * 2).ok_or(BAD);
                [fx(word(4)?)?, fx(word(6)?)?, angle(8)?, angle(10)?, 0, 0]
            }
        };
        // The paint's transform: `m`, then (x, y) → (x, −y), in fx.
        let m = &g.m;
        let entry = |v: f32| round_within(v * 65536.0, MATRIX_MAX).ok_or(GRAD);
        let shift = |v: f32| round_within(v * 64.0, 1 << 30).ok_or(GRAD);
        let t = [
            entry(m.xx)?,
            entry(-m.yx)?,
            entry(m.xy)?,
            entry(-m.yy)?,
            shift(m.dx)?,
            shift(-m.dy)?,
        ];
        if i64::from(t[0]) * i64::from(t[3]) == i64::from(t[1]) * i64::from(t[2]) {
            return Err(GRAD);
        }
        let (extend, n, stops, stride) = self.colour_line(g)?;
        p[off::PAINT_KIND] = shape.kind;
        p[off::PAINT_EXTEND] = if extend <= vd::EXTEND_REFLECT {
            extend
        } else {
            vd::EXTEND_PAD
        };
        p[off::PAINT_FLAGS] = vd::PAINT_PREMULTIPLIED;
        p[off::PAINT_STOPS] = n as u8;
        for (i, v) in t.into_iter().enumerate() {
            put_i32(p, off::PAINT_TRANSFORM + 4 * i, v);
        }
        for (i, v) in geometry.into_iter().enumerate() {
            put_i32(p, off::PAINT_GEOMETRY + 4 * i, v);
        }
        let mut palette = false;
        for i in 0..n {
            let s = stops + i * stride;
            let offset = i32::from(bei16(c, s).ok_or(BAD)?) << 2;
            let index = be16(c, s + 2).ok_or(BAD)?;
            let (kind, entry, colour) = match self.colour(index, f2dot14(c, s + 4).ok_or(BAD)?)? {
                Paint::Solid(c) => (vd::STOP_RGBA, 0, c),
                Paint::Current => (vd::STOP_CURRENT, 0, [0, 0, 0, 255]),
                Paint::CurrentAlpha(a) => (vd::STOP_CURRENT, 0, [0, 0, 0, a]),
                Paint::Palette { entry, alpha } => {
                    palette = true;
                    (vd::STOP_PALETTE, entry, [0, 0, 0, alpha])
                }
                Paint::Gradient(_) => return Err(BAD),
            };
            let stop = vd::stop_entry(&vd::Stop {
                offset,
                kind,
                index: entry,
                colour,
            });
            let e = off::PAINT_STOP_ENTRIES + i * vd::PAINT_STOP;
            for (k, b) in stop.into_iter().enumerate() {
                p[e + k] = b;
            }
        }
        sort_stops(&mut p[off::PAINT_STOP_ENTRIES..], n);
        Ok(palette)
    }
}

fn put_i32(p: &mut [u8], at: usize, v: i32) {
    for (k, b) in v.to_le_bytes().into_iter().enumerate() {
        p[at + k] = b;
    }
}

/// The offset of stop `i` of `stops`.
fn stop_offset(stops: &[u8], i: usize) -> i32 {
    let e = i * vd::PAINT_STOP + off::STOP_OFFSET;
    i32::from_le_bytes([stops[e], stops[e + 1], stops[e + 2], stops[e + 3]])
}

/// Sort `n` stops by offset, stable (an insertion sort: core's sorts
/// reference a panic PIC modules cannot link).
fn sort_stops(stops: &mut [u8], n: usize) {
    for i in 1..n {
        let mut j = i;
        while j > 0 && stop_offset(stops, j - 1) > stop_offset(stops, j) {
            for k in 0..vd::PAINT_STOP {
                stops.swap((j - 1) * vd::PAINT_STOP + k, j * vd::PAINT_STOP + k);
            }
            j -= 1;
        }
    }
}
