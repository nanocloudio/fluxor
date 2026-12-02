//! Colour outlines: a font's `COLR` table (version 0, and the part of
//! version 1 a picture pack draws) and its `CPAL` palette 0, read as each
//! colour glyph's layers: an outline glyph, the transform it is drawn
//! through, and a solid paint.
//!
//! Version 1's paint graph is walked from a glyph's paint: `PaintColrLayers`,
//! `PaintGlyph` over a solid fill, `PaintSolid`, `PaintColrGlyph`, every
//! transform paint (applied to the outline's points), and `PaintComposite` in
//! source-over (the backdrop, then the source). Variable paints are read at
//! their default instance. Anything else, gradients first among it, refuses
//! the glyph: it is never drawn approximately.

use super::ttf::{be16, be32, bei16, Font, FontError, Transform, IDENTITY, T_COLR, T_CPAL};

/// Why a colour glyph is left out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refuse {
    /// A linear, radial or sweep gradient.
    Gradient,
    /// A composite mode other than source-over.
    Composite,
    /// The text colour (palette index 0xFFFF) with an alpha of its own.
    CurrentAlpha,
    /// A paint format not read, a malformed paint, a palette index past the
    /// palette, or a graph nested past `DEPTH`.
    Paint,
}

/// How deep a paint graph is walked.
const DEPTH: u32 = 32;

/// A layer's paint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Paint {
    /// `[r, g, b, a]`, sRGB, not premultiplied.
    Solid([u8; 4]),
    /// The text's colour.
    Current,
}

/// One layer of a colour glyph: glyph `glyph`'s outline, in font units,
/// through `m`, filled non-zero with `paint`.
#[derive(Clone, Copy)]
pub struct Layer {
    pub glyph: u16,
    pub m: Transform,
    pub paint: Paint,
}

/// A font's colour outlines.
pub struct Colr<'a> {
    colr: &'a [u8],
    /// Palette 0's colour records, `[b, g, r, a]` each.
    palette: &'a [u8],
    entries: u16,
    base_v0: (usize, usize),
    layers_v0: (usize, usize),
    /// Version 1: the base glyph list's offset, the layer list's.
    base_v1: usize,
    layers_v1: usize,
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

/// `sin` and `cos` of `t × π`.
pub fn sin_cos_pi(t: f32) -> (f32, f32) {
    // Reduce to (-1, 1] half turns.
    let mut t = t - 2.0 * super::raster::floor((t + 1.0) / 2.0);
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

impl<'a> Colr<'a> {
    /// The font's `COLR` and `CPAL` palette 0. `Missing(T_COLR)` for a
    /// font without colour outlines.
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
        let entries = be16(cpal, 2).ok_or(bad_cpal)?;
        let palettes = be16(cpal, 4).ok_or(bad_cpal)?;
        let records = be32(cpal, 8).ok_or(bad_cpal)? as usize;
        let first = usize::from(be16(cpal, 12).ok_or(bad_cpal)?);
        if palettes == 0 {
            return Err(bad_cpal);
        }
        let palette = cpal
            .get(records + first * 4..records + (first + usize::from(entries)) * 4)
            .ok_or(bad_cpal)?;
        Ok(Colr {
            colr,
            palette,
            entries,
            base_v0: (base, n_base),
            layers_v0: (layers, n_layers),
            base_v1,
            layers_v1,
        })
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

    /// Palette 0's colour `index` with `alpha` applied; `Current` for the
    /// text colour.
    fn colour(&self, index: u16, alpha: f32) -> Result<Paint, Refuse> {
        if index == 0xFFFF {
            return if alpha == 1.0 {
                Ok(Paint::Current)
            } else {
                Err(Refuse::CurrentAlpha)
            };
        }
        if index >= self.entries {
            return Err(Refuse::Paint);
        }
        let c = &self.palette[usize::from(index) * 4..usize::from(index) * 4 + 4];
        let a = f32::from(c[3]) * alpha.clamp(0.0, 1.0);
        Ok(Paint::Solid([
            c[2],
            c[1],
            c[0],
            super::raster::floor(a + 0.5) as u8,
        ]))
    }

    /// Call `f` with each layer of `glyph`'s colour drawing, bottom first.
    /// Version 1's paint wins over version 0's records for a glyph in both.
    pub fn walk(&self, glyph: u16, f: &mut impl FnMut(&Layer)) -> Result<(), Refuse> {
        if let Some(at) = self.base_v1(glyph) {
            return self.paint(at, &IDENTITY, f, 0);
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
            f(&Layer {
                glyph: g,
                m: IDENTITY,
                paint: self.colour(index, 1.0)?,
            });
        }
        Ok(())
    }

    /// The solid fill a `PaintGlyph` fills its outline with: a solid paint,
    /// through any transforms (which move nothing of a solid colour).
    fn fill(&self, at: usize, depth: u32) -> Result<Paint, Refuse> {
        const BAD: Refuse = Refuse::Paint;
        if depth > DEPTH {
            return Err(BAD);
        }
        let c = self.colr;
        let format = *c.get(at).ok_or(BAD)?;
        match format {
            2 | 3 => {
                let index = be16(c, at + 1).ok_or(BAD)?;
                self.colour(index, f2dot14(c, at + 3).ok_or(BAD)?)
            }
            4..=9 => Err(Refuse::Gradient),
            12..=31 => self.fill(at + be24(c, at + 1).ok_or(BAD)?, depth + 1),
            _ => Err(BAD),
        }
    }

    /// Walk the paint at `at` through `m`.
    fn paint(
        &self,
        at: usize,
        m: &Transform,
        f: &mut impl FnMut(&Layer),
        depth: u32,
    ) -> Result<(), Refuse> {
        const BAD: Refuse = Refuse::Paint;
        if depth > DEPTH {
            return Err(BAD);
        }
        let c = self.colr;
        let format = *c.get(at).ok_or(BAD)?;
        let child = || Some(at + be24(c, at + 1)?);
        let num = |o: usize| f2dot14(c, at + o).ok_or(BAD);
        let word = |o: usize| bei16(c, at + o).map(f32::from).ok_or(BAD);
        let mut transformed = |t: Transform| -> Result<(), Refuse> {
            self.paint(child().ok_or(BAD)?, &m.then(&t), f, depth + 1)
        };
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
                    self.paint(list + off, m, f, depth + 1)?;
                }
                Ok(())
            }
            // A solid colour or a gradient over everything: no outline to
            // fill, so not a layer a picture holds.
            2 | 3 => Err(BAD),
            4..=9 => Err(Refuse::Gradient),
            10 => {
                let glyph = be16(c, at + 4).ok_or(BAD)?;
                let paint = self.fill(child().ok_or(BAD)?, depth + 1)?;
                f(&Layer {
                    glyph,
                    m: *m,
                    paint,
                });
                Ok(())
            }
            11 => {
                let glyph = be16(c, at + 1).ok_or(BAD)?;
                let base = self.base_v1(glyph).ok_or(BAD)?;
                self.paint(base, m, f, depth + 1)
            }
            12 | 13 => {
                let t = at + be24(c, at + 4).ok_or(BAD)?;
                let v = |o: usize| fixed(c, t + o).ok_or(BAD);
                transformed(Transform {
                    xx: v(0)?,
                    yx: v(4)?,
                    xy: v(8)?,
                    yy: v(12)?,
                    dx: v(16)?,
                    dy: v(20)?,
                })
            }
            14 | 15 => transformed(translate(word(4)?, word(6)?)),
            16 | 17 => transformed(scale(num(4)?, num(6)?)),
            18 | 19 => transformed(around(&scale(num(4)?, num(6)?), word(8)?, word(10)?)),
            20 | 21 => transformed(scale(num(4)?, num(4)?)),
            22 | 23 => transformed(around(&scale(num(4)?, num(4)?), word(6)?, word(8)?)),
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
                    transformed(around(&r, word(6)?, word(8)?))
                } else {
                    transformed(r)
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
                    transformed(around(&k, word(8)?, word(10)?))
                } else {
                    transformed(k)
                }
            }
            32 => {
                // Source-over: the backdrop, then the source over it.
                const SRC_OVER: u8 = 3;
                if *c.get(at + 4).ok_or(BAD)? != SRC_OVER {
                    return Err(Refuse::Composite);
                }
                let source = child().ok_or(BAD)?;
                let backdrop = at + be24(c, at + 5).ok_or(BAD)?;
                self.paint(backdrop, m, f, depth + 1)?;
                self.paint(source, m, f, depth + 1)
            }
            _ => Err(BAD),
        }
    }
}
