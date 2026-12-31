//! Frames to draw both ways: random ones of everything the shader of
//! `fluxor_sdk::video::raster::scene` draws, and the textures they draw from.
//!
//! A seed is a frame. [`World::draw`] paints it on any `Target`, record by
//! record through one `Painter`, so a scene and a band are given the same
//! items. The numbers lie at the edges the rules turn on more often than not:
//! whole pixels and halves, no radius, opaque and clear.

use fluxor_abi::contracts::glyph_pack::{row_bytes, Bitmap, FORMAT_A1, FORMAT_A8, FORMAT_RGBA8};
use fluxor_abi::contracts::video_draw::{
    BorderSides, Colour, Glyphs, PRect, Radii, Record, Rect, CORNER_VERTICAL_FIRST, FILTER_AREA,
    OPS_ALL, PIXMAP_RGB565, PIXMAP_RGBA8,
};
use fluxor_sdk::video::raster::atlas::Name;
use fluxor_sdk::video::raster::scene::Place;
use fluxor_sdk::video::raster::{
    Atlas, NoSurfaces, Origin, Painter, Resources, Saved, Shape, Strike, Target, Texels,
};

/// Side of the textures.
pub const SIDE: usize = 1024;

/// xorshift64: the same numbers every run.
pub struct Draws(pub u64);

impl Draws {
    pub fn next(&mut self) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 16) as u32
    }

    /// `lo..=hi`.
    pub fn within(&mut self, lo: i32, hi: i32) -> i32 {
        let span = (i64::from(hi) - i64::from(lo) + 1) as u32;
        lo.wrapping_add((self.next() % span) as i32)
    }

    /// Whether one of `n` came up.
    pub fn one_in(&mut self, n: u32) -> bool {
        self.next().is_multiple_of(n)
    }

    /// `0..=255`, its ends one time in four.
    pub fn level(&mut self) -> u32 {
        match self.next() % 8 {
            0 => 0,
            1 => 255,
            _ => self.next() % 256,
        }
    }

    pub fn pixel(&mut self) -> [u32; 4] {
        std::array::from_fn(|_| self.level())
    }

    /// Premultiplied: no channel above the alpha.
    pub fn sample(&mut self) -> [u32; 4] {
        let a = self.level();
        let mut c = || self.level() * a / 255;
        [c(), c(), c(), a]
    }

    pub fn colour(&mut self) -> Colour {
        let mut c = [0; 4].map(|_| self.level() as u8);
        if self.one_in(2) {
            c[3] = 255;
        }
        c
    }

    /// A length in fx: whole pixels one time in two.
    pub fn fx(&mut self, lo: i32, hi: i32) -> i32 {
        let whole = self.within(lo, hi) * 64;
        if self.one_in(2) {
            whole
        } else {
            whole + self.within(0, 63)
        }
    }

    /// A rectangle that reaches a `w × h` surface, or nearly.
    pub fn rect(&mut self, w: i32, h: i32) -> Rect {
        let long = |d: &mut Self, side: i32| match d.next() % 8 {
            0 => d.fx(0, 2),
            1 => d.fx(side, side * 2),
            2..5 => d.fx(1, 40),
            _ => d.fx(1, side),
        };
        Rect {
            x: self.fx(-20, w),
            y: self.fx(-20, h),
            w: long(self, w),
            h: long(self, h),
        }
    }

    /// Circular corners; none of them one time in four.
    pub fn radii(&mut self) -> Radii {
        if self.one_in(4) {
            return Radii::default();
        }
        let same = self.fx(0, 30);
        let each = self.one_in(3);
        Radii([0; 4].map(|_| {
            let r = if each { self.fx(0, 60) } else { same };
            [r, r]
        }))
    }
}

/// A picture's texels as a RES_DEF would bring them.
struct Pixels {
    w: u16,
    h: u16,
    format: u8,
    bytes: Vec<u8>,
}

/// The pictures and strikes the frames draw with.
pub struct World {
    pixmaps: Vec<Pixels>,
    strikes: Vec<(u8, Vec<u8>)>,
}

impl Resources for World {
    fn strike(&self, id: u16) -> Option<Strike<'_>> {
        let (format, bytes) = self.strikes.get(usize::from(id))?;
        Some(Strike::parse(bytes, *format)?.stamped(1000 + u32::from(id)))
    }

    fn pixmap(&self, id: u16) -> Option<Texels<'_>> {
        let p = self.pixmaps.get(usize::from(id))?;
        let texels = Texels::pixmap(&p.bytes, p.w, p.h, p.format)?;
        Some(texels.from_origin(Origin::Resource(1 + u32::from(id))))
    }
}

/// A strike of `count` glyphs of random marks in `format`.
pub fn strike(d: &mut Draws, format: u8, count: u16) -> Vec<u8> {
    let (mut entries, mut bitmaps) = (Vec::new(), Vec::new());
    for i in 0..count {
        let (w, h) = (d.within(1, 19) as u16, d.within(1, 22) as u16);
        entries.extend_from_slice(&w.to_le_bytes());
        entries.extend_from_slice(&h.to_le_bytes());
        entries.extend_from_slice(&((i % 3) as i16 - 1).to_le_bytes());
        entries.extend_from_slice(&(h as i16 - 3).to_le_bytes());
        entries.extend_from_slice(&(bitmaps.len() as u32).to_le_bytes());
        for _ in 0..h {
            let mut row = vec![0u8; row_bytes(format, w)];
            for x in 0..usize::from(w) {
                let v = d.level() as u8;
                match format {
                    FORMAT_A1 => row[x / 8] |= (v & 0x80) >> (x % 8),
                    FORMAT_RGBA8 => row[x * 4..x * 4 + 4].fill(v),
                    _ => row[x] = v,
                }
            }
            bitmaps.extend_from_slice(&row);
        }
    }
    let mut out = Vec::new();
    out.extend_from_slice(&16u16.to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&u32::from(count).to_le_bytes());
    for i in 0..count {
        out.extend_from_slice(&i.to_le_bytes());
    }
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
    out.extend_from_slice(&entries);
    out.extend_from_slice(&bitmaps);
    out
}

impl World {
    pub fn new() -> World {
        let mut d = Draws(0x5EED);
        let mut pixmaps = Vec::new();
        for i in 0..24 {
            let (w, h) = (d.within(1, 70) as u16, d.within(1, 50) as u16);
            let format = if i % 3 == 2 {
                PIXMAP_RGB565
            } else {
                PIXMAP_RGBA8
            };
            let n = usize::from(w) * usize::from(h);
            let bytes = if format == PIXMAP_RGB565 {
                (0..n * 2).map(|_| d.next() as u8).collect()
            } else {
                // Opaque all over in every other one.
                let clear = i % 2 == 1;
                (0..n)
                    .flat_map(|_| {
                        let mut c = [0; 4].map(|_| d.level() as u8);
                        if !clear {
                            c[3] = 255;
                        }
                        c
                    })
                    .collect()
            };
            pixmaps.push(Pixels {
                w,
                h,
                format,
                bytes,
            });
        }
        let strikes = [FORMAT_A8, FORMAT_A1]
            .map(|format| (format, strike(&mut d, format, 40)))
            .into();
        World { pixmaps, strikes }
    }

    /// Paint frame `seed`, for a surface of `w × h` pixels, on `target`.
    pub fn draw<T: Target<OPS_ALL>>(&self, seed: u64, (w, h): (u16, u16), target: &mut T) {
        let mut stack = vec![Saved::EMPTY; 32];
        let mut clips = vec![Shape::EMPTY; 32];
        let mut painter = Painter::<OPS_ALL>::admitting(&mut stack, &mut clips);
        painter.begin(PRect { x: 0, y: 0, w, h });
        let mut d = Draws(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let (sw, sh) = (i32::from(w), i32::from(h));
        let mut depth = 0;
        for _ in 0..d.within(1, 90) {
            let mut apply = |r: &Record<'_>| painter.apply(target, r, self, &NoSurfaces);
            match d.next() % 16 {
                0 if depth < 6 => {
                    apply(&Record::Save);
                    depth += 1;
                    let mut rect = d.rect(sw, sh);
                    (rect.w, rect.h) = (rect.w.max(40 * 64), rect.h.max(40 * 64));
                    if d.one_in(2) {
                        apply(&Record::ClipRect(rect));
                    } else {
                        let radii = d.radii();
                        apply(&Record::ClipRRect { rect, radii });
                    }
                }
                1 if depth > 0 => {
                    apply(&Record::Restore);
                    depth -= 1;
                }
                2 => {
                    let (dx, dy) = (d.fx(-9, 9), d.fx(-9, 9));
                    apply(&Record::Translate { dx, dy });
                }
                3 => apply(&Record::Alpha(d.level().max(1) as u8)),
                4..7 => apply(&Record::FillRect {
                    rect: d.rect(sw, sh),
                    colour: d.colour(),
                    current: false,
                    paint: false,
                }),
                7..9 => apply(&Record::FillRRect {
                    rect: d.rect(sw, sh),
                    radii: d.radii(),
                    colour: d.colour(),
                    current: false,
                    paint: false,
                }),
                9..11 => apply(&self.border(&mut d, sw, sh)),
                11..14 => {
                    let id = d.next() as usize % self.pixmaps.len();
                    apply(&self.pixmap(&mut d, id, sw, sh));
                }
                _ => {
                    let id = d.next() as usize % self.strikes.len();
                    let mut entries = Vec::new();
                    for _ in 0..d.within(1, 40) {
                        // A glyph past the strike now and then.
                        entries.extend_from_slice(&(d.within(0, 41) as u16).to_le_bytes());
                        entries.extend_from_slice(&(d.within(-64, 1100) as i16).to_le_bytes());
                        entries.extend_from_slice(&(d.within(-90, 90) as i16).to_le_bytes());
                    }
                    let (x, y) = (d.fx(-20, sw), d.fx(-10, sh + 10));
                    let run = Glyphs::new(id as u16, d.colour(), x, y, &entries);
                    apply(&Record::Glyphs(run.expect("whole entries")));
                }
            }
        }
    }

    /// A border whose inner corners are circles: its widths all one, or its
    /// corners square.
    fn border(&self, d: &mut Draws, sw: i32, sh: i32) -> Record<'static> {
        let (mut rect, mut radii) = (d.rect(sw, sh), d.radii());
        (rect.w, rect.h) = (rect.w.max(640), rect.h.max(640));
        let width = d.fx(0, 7);
        let mut widths = [width; 4];
        if d.one_in(2) {
            radii = Radii::default();
            widths = widths.map(|_| d.fx(0, 9));
        }
        let one = d.colour();
        let two = d.one_in(2);
        let colours = [0; 4].map(|_| if two { d.colour() } else { one });
        if d.one_in(2) {
            return Record::Border {
                rect,
                radii,
                widths,
                colours,
                current: false,
                paint: false,
            };
        }
        let rules = [0, 1, 2, CORNER_VERTICAL_FIRST];
        Record::BorderSides(BorderSides {
            rect,
            radii,
            widths,
            colours,
            corners: [0; 4].map(|_| rules[d.next() as usize % 4]),
            current: false,
            paint: false,
        })
    }

    fn pixmap(&self, d: &mut Draws, id: usize, sw: i32, sh: i32) -> Record<'static> {
        let p = &self.pixmaps[id];
        let (pw, ph) = (i32::from(p.w), i32::from(p.h));
        let mut src = PRect {
            x: 0,
            y: 0,
            w: p.w,
            h: p.h,
        };
        if d.one_in(2) {
            (src.x, src.y) = (d.within(0, pw - 1) as u16, d.within(0, ph - 1) as u16);
            // Past the picture's end now and then: it is cut to it.
            src.w = d.within(1, pw - i32::from(src.x) + 2) as u16;
            src.h = d.within(1, ph - i32::from(src.y) + 2) as u16;
        }
        let (w, h) = (
            i32::from(src.w).min(pw - i32::from(src.x)),
            i32::from(src.h).min(ph - i32::from(src.y)),
        );
        let mut dst = d.rect(sw, sh);
        let mut filter = d.next() as u8 % 3;
        match d.next() % 4 {
            0 => (dst.w, dst.h) = (w * 64, h * 64),
            1 => (dst.w, dst.h) = (w * 64 * d.within(1, 6), h * 64 * d.within(1, 6)),
            // Far larger than the surface.
            2 if d.one_in(4) => {
                (dst.x, dst.w) = (d.fx(-9000, 0), d.fx(9000, 30_000));
                (dst.y, dst.h) = (d.fx(-9000, 0), d.fx(9000, 30_000));
            }
            _ => {}
        }
        // An averaged picture is not the shader's.
        if filter == FILTER_AREA && (dst.w < w * 64 || dst.h < h * 64) {
            filter = 1;
        }
        Record::Pixmap {
            id: id as u16,
            filter,
            src,
            dst,
        }
    }
}

/// Two textures with room for what a test draws, filled as pictures are asked
/// for.
#[derive(Default)]
pub struct Shelves {
    pub texels: Shelf<[u32; 4]>,
    pub marks: Shelf<u32>,
}

/// One texture: pictures side by side in rows.
pub struct Shelf<T> {
    pub px: Vec<T>,
    x: usize,
    y: usize,
    tall: usize,
    held: Vec<(Name, Place)>,
}

impl<T: Copy + Default> Default for Shelf<T> {
    fn default() -> Self {
        Shelf {
            px: vec![T::default(); SIDE * SIDE],
            x: 0,
            y: 0,
            tall: 0,
            held: Vec::new(),
        }
    }
}

impl<T: Copy> Shelf<T> {
    /// Rows of the texture with a picture in them.
    pub fn rows(&self) -> usize {
        self.y + self.tall
    }

    /// The place of the picture `name` names, put there now if it is new.
    /// `alpha` is what a pixel hides, `0..=255`.
    fn place(
        &mut self,
        name: Name,
        (w, h): (u16, u16),
        alpha: impl Fn(T) -> u32,
        mut row: impl FnMut(usize, &mut [T]),
    ) -> Place {
        let unnamed = Name::Of(Origin::Unnamed);
        assert_ne!(name, unnamed, "a picture says what it is");
        if let Some((_, place)) = self.held.iter().find(|(n, _)| *n == name) {
            return *place;
        }
        assert!(w > 0 && h > 0, "a picture has pixels");
        let (w, h) = (usize::from(w), usize::from(h));
        if self.x + w > SIDE {
            (self.x, self.y, self.tall) = (0, self.y + self.tall, 0);
        }
        assert!(w <= SIDE && self.y + h <= SIDE, "the texture is full");
        let (mut opaque, mut clear) = (true, true);
        for y in 0..h {
            let at = (self.y + y) * SIDE + self.x;
            let out = &mut self.px[at..at + w];
            row(y, out);
            opaque &= out.iter().all(|v| alpha(*v) == 255);
            clear &= out.iter().all(|v| alpha(*v) == 0);
        }
        let place = Place {
            x: self.x as u16,
            y: self.y as u16,
            layer: 0,
            opaque,
            clear,
        };
        self.x += w;
        self.tall = self.tall.max(h);
        self.held.push((name, place));
        place
    }
}

impl Atlas for Shelves {
    fn texels(&mut self, t: &Texels<'_>) -> Option<Place> {
        let size = (t.width(), t.height());
        Some(self.texels.place(
            Name::Of(t.origin()),
            size,
            |v| v[3],
            |y, out| {
                for (x, out) in out.iter_mut().enumerate() {
                    *out = t.texel(x as u32, y as u32);
                }
            },
        ))
    }

    fn glyph(&mut self, origin: Origin, b: &Bitmap<'_>, format: u8) -> Option<Place> {
        let stride = row_bytes(format, b.w);
        Some(self.marks.place(
            Name::Of(origin),
            (b.w, b.h),
            |v| v,
            |y, out| {
                let row = &b.data[y * stride..(y + 1) * stride];
                for (x, out) in out.iter_mut().enumerate() {
                    *out = match format {
                        FORMAT_A1 => u32::from(row[x / 8] >> (7 - x % 8) & 1) * 255,
                        FORMAT_RGBA8 => u32::from(row[x * 4 + 3]),
                        _ => u32::from(row[x]),
                    };
                }
            },
        ))
    }

    fn made(
        &mut self,
        marks: bool,
        name: [u32; 4],
        size: (u16, u16),
        mut row: impl FnMut(u16, &mut [u8]),
    ) -> Option<Place> {
        let name = Name::Made(name);
        let mut bytes = vec![0u8; usize::from(size.0) * if marks { 1 } else { 4 }];
        Some(if marks {
            self.marks.place(
                name,
                size,
                |v| v,
                |y, out| {
                    row(y as u16, &mut bytes);
                    for (out, v) in out.iter_mut().zip(&bytes) {
                        *out = u32::from(*v);
                    }
                },
            )
        } else {
            self.texels.place(
                name,
                size,
                |v| v[3],
                |y, out| {
                    row(y as u16, &mut bytes);
                    for (out, v) in out.iter_mut().zip(bytes.chunks_exact(4)) {
                        *out = [v[0], v[1], v[2], v[3]].map(u32::from);
                    }
                },
            )
        })
    }
}
