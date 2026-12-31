//! A display of several pictures: the one on `pixels`, and the layers its
//! `placement` puts under it (`abi::contracts::video_placement`).
//!
//! Each layer is a raster input of its own that never passes through the
//! rasteriser. What shows is black, the layers bottom to top, each scaled
//! into its hole, and the picture over them by its alpha. The layers are
//! drawn by the rasteriser's own rule (`Painter::draw_layer`), so a layer
//! looks as it would drawn into the picture.
//!
//! One set of layers comes ahead of each picture, on a channel of its own, so
//! a picture may still arrive before its set. [`Pairs`] puts the two together
//! before the stage has either.
//!
//! A display that has a GPU open puts the same together there
//! ([`Stage::on_gpu`]). The stage then keeps the pictures that come as bytes
//! and how all of them lie, and [`Stage::scene`] says what a GPU has to draw:
//! which picture is on top and how, and under it each layer with everything
//! about its place worked out ([`Scene::lie`]). What a pixel becomes is the
//! same rule for both, `fluxor_sdk::video::raster::rules`.

use std::collections::VecDeque;
use std::ops::Range;

use fluxor_abi::contracts::video_draw::{PRect, Radii, FILTER_AREA, FILTER_NEAREST};
use fluxor_abi::contracts::video_placement::{Layer, Set, RECORD_SIZE};
use fluxor_sdk::video::raster::{rules, Band, Painter, Shape, TexelFormat, Texels};

use crate::display::{GPU_INPUTS, LAYERS};
use crate::display_surface::Picture;

/// A whole picture that came as bytes: `width` x `height`, four bytes a pixel.
#[derive(Default)]
pub struct Whole {
    width: u16,
    height: u16,
    /// Red, green, blue and alpha, not premultiplied, rows top to bottom.
    pixels: Vec<u8>,
}

impl From<Picture<'_>> for Whole {
    fn from(picture: Picture<'_>) -> Whole {
        let mut pixels = Vec::with_capacity(picture.pixels.len() * 4);
        for p in picture.pixels {
            let [b, g, r, a] = p.to_le_bytes();
            pixels.extend_from_slice(&[r, g, b, a]);
        }
        Whole {
            width: picture.width,
            height: picture.height,
            pixels,
        }
    }
}

/// A picture of `pixels`, and the layers under it.
pub struct Paired {
    pub picture: Whole,
    /// `None`: the layers stay where they are.
    pub set: Option<Vec<Layer>>,
}

impl Paired {
    /// This one in place of `before`, which did not show: it lies over the
    /// layers of that one when it brings no set.
    pub fn instead_of(self, before: Option<Paired>) -> Paired {
        let set = self.set.or_else(|| before.and_then(|b| b.set));
        Paired { set, ..self }
    }
}

/// The pictures of `pixels` and the sets of `placement`, one for each, put
/// together in the order they come.
///
/// A set is written ahead of its picture and read ahead of it, so a picture
/// that finds none came between the two reads. It waits until `placement` has
/// been read once more. A set that is not there then is lost: the picture goes
/// over the layers as they are, and the one after it takes the newest set.
#[derive(Default)]
pub struct Pairs {
    /// `placement` brings no sets, and each picture goes as it comes.
    bare: bool,
    /// The bytes of the record being read, and the set so far.
    record: Vec<u8>,
    set: Option<Set>,
    /// Sets whose pictures have not arrived, and pictures whose sets have not,
    /// each with whether `placement` was read since. One of the two is empty.
    sets: VecDeque<Vec<Layer>>,
    waiting: VecDeque<(Whole, bool)>,
    /// The sets are not known to be one for each picture: the next one takes
    /// the newest.
    astray: bool,
    paired: VecDeque<Paired>,
    /// Sets that do not read.
    pub refused: u32,
}

impl Pairs {
    /// `sets`: `placement` is wired.
    pub fn new(sets: bool) -> Pairs {
        Pairs {
            bare: !sets,
            ..Pairs::default()
        }
    }

    /// Take the next bytes of `placement`.
    pub fn placement(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            let take = (RECORD_SIZE - self.record.len()).min(bytes.len());
            self.record.extend_from_slice(&bytes[..take]);
            bytes = &bytes[take..];
            let Some(record) = self.record.first_chunk::<RECORD_SIZE>() else {
                break;
            };
            let set = self.set.get_or_insert(Set::EMPTY);
            let ended = set.take(record);
            self.record.clear();
            if !ended {
                continue;
            }
            if set.spoilt() {
                self.refused = self.refused.wrapping_add(1);
            }
            let layers = set.layers().to_vec();
            self.set = None;
            self.sets.push_back(layers);
            self.pair();
        }
    }

    /// The next picture of `pixels` is whole.
    pub fn picture(&mut self, picture: impl Into<Whole>) {
        let picture = picture.into();
        if self.bare {
            self.paired.push_back(Paired { picture, set: None });
            return;
        }
        self.waiting.push_back((picture, false));
        self.pair();
    }

    /// A record of `pixels` was refused, and the count of sets to pictures with
    /// it.
    pub fn lost(&mut self) {
        self.waiting.clear();
        self.sets.drain(..self.sets.len().saturating_sub(1));
        self.astray = true;
    }

    /// Everything that was there of `placement`, and then of `pixels`, has been
    /// read. Whether a picture waits for both to be read again at once: one
    /// whose set has begun to arrive waits for the rest of it.
    pub fn read(&mut self) -> bool {
        if self.set.is_some() || !self.record.is_empty() {
            return false;
        }
        while self.waiting.front().is_some_and(|&(_, known)| known) {
            if let Some((picture, _)) = self.waiting.pop_front() {
                self.paired.push_back(Paired { picture, set: None });
                self.astray = true;
            }
        }
        for (_, known) in &mut self.waiting {
            *known = true;
        }
        self.waits()
    }

    /// Whether a picture waits for its set.
    pub fn waits(&self) -> bool {
        !self.waiting.is_empty()
    }

    /// The next picture that waits for nothing more.
    pub fn next_pair(&mut self) -> Option<Paired> {
        self.paired.pop_front()
    }

    fn pair(&mut self) {
        while !self.waiting.is_empty() && !self.sets.is_empty() {
            if std::mem::take(&mut self.astray) {
                self.sets.drain(..self.sets.len() - 1);
            }
            let set = self.sets.pop_front();
            if let Some((picture, _)) = self.waiting.pop_front() {
                self.paired.push_back(Paired { picture, set });
            }
        }
    }
}

/// A picture kept.
#[derive(Default)]
struct Kept {
    picture: Whole,
    /// No other picture of this display has the same.
    stamp: u64,
}

impl Kept {
    fn whole(&self) -> PRect {
        PRect {
            x: 0,
            y: 0,
            w: self.picture.width,
            h: self.picture.height,
        }
    }

    fn image<P>(&self) -> Image<'_, P> {
        Image::Raster(Raster {
            stamp: self.stamp,
            width: self.picture.width,
            height: self.picture.height,
            pixels: &self.picture.pixels,
        })
    }
}

/// A picture in GPU memory, and its extent.
#[derive(Clone)]
pub struct Open<P> {
    pub picture: P,
    pub width: u16,
    pub height: u16,
}

/// A picture that came as bytes.
#[derive(Clone, Copy)]
pub struct Raster<'a> {
    /// No other picture of the display has the same, so one that is on the
    /// GPU already is known by it.
    pub stamp: u64,
    pub width: u16,
    pub height: u16,
    /// Red, green, blue and alpha, not premultiplied, rows top to bottom.
    pub pixels: &'a [u8],
}

/// Where the pixels of a picture are.
pub enum Image<'a, P> {
    Gpu(&'a P),
    Raster(Raster<'a>),
}

/// How the picture on top lies over what is under it. `compose.wgsl` has the
/// same numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Over {
    /// It hides it: its alpha is not used.
    Opaque = 0,
    /// By its alpha, which its colours are not multiplied by.
    Straight = 1,
    /// By its alpha, which its colours are multiplied by.
    Premultiplied = 2,
}

/// A layer that shows: some of its box is on the display, and some of its
/// `src`, here cut to its picture, is of the picture.
pub struct Under<'a, P> {
    pub layer: Layer,
    pub image: Image<'a, P>,
}

/// What a display shows, for a GPU to put together: black, the layers from the
/// bottom, and the picture on top, which gives the whole its extent.
pub struct Scene<'a, P> {
    pub width: u16,
    pub height: u16,
    pub over: Over,
    pub top: Image<'a, P>,
    pub layers: Vec<Under<'a, P>>,
}

/// What the picture on top is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum On {
    #[default]
    Nothing,
    /// The one kept from `pixels`.
    Pixels,
    /// The one GPU input 0 shows, and its extent.
    Frame { width: u16, height: u16 },
}

/// What a frame of a GPU provider's took the place of.
pub struct Before {
    on: On,
    placed: Option<Vec<Layer>>,
}

/// The pictures of a display and how they lie.
#[derive(Default)]
pub struct Stage {
    /// A GPU puts the pictures together, not this.
    gpu: bool,
    /// Pictures of `pixels` come with no set of layers, and hide what is
    /// under them.
    bare: bool,
    /// How many pictures have been kept.
    stamp: u64,
    /// The picture on top, the one kept from `pixels`, and the layers under
    /// it.
    on: On,
    over: Kept,
    placed: Vec<Layer>,
    layers: [Kept; LAYERS],
    /// What shows, `0x00RRGGBB`.
    shown: Vec<u32>,
    band: Vec<u8>,
    /// The inputs a set has named that this display has no layer for.
    pub unknown: u16,
}

impl Stage {
    /// Of a display whose GPU puts the pictures together. `sets`: `placement`
    /// brings a set for each picture of `pixels`. Without it one is shown as it
    /// comes, and hides the layers a GPU provider's frame has placed.
    pub fn on_gpu(sets: bool) -> Stage {
        Stage {
            gpu: true,
            bare: !sets,
            ..Stage::default()
        }
    }

    /// The picture of `pixels` is on top, over the layers of its set. Whether
    /// what shows has changed.
    pub fn pixels(&mut self, Paired { picture, set }: Paired) -> bool {
        self.stamp += 1;
        let stamp = self.stamp;
        (self.on, self.over) = (On::Pixels, Kept { picture, stamp });
        if let Some(set) = set {
            self.note_unknown(&set);
            self.placed = set;
        }
        if self.gpu {
            return true;
        }
        self.shown.clear();
        self.shown.resize(self.over.picture.pixels.len() / 4, 0);
        self.compose(self.over.whole())
    }

    /// The next picture of layer `at` is whole. Whether what shows has changed.
    pub fn layer(&mut self, at: usize, picture: impl Into<Whole>) -> bool {
        let Some(layer) = self.layers.get_mut(at) else {
            return false;
        };
        self.stamp += 1;
        *layer = Kept {
            picture: picture.into(),
            stamp: self.stamp,
        };
        let Some(region) = self.region(at) else {
            return false;
        };
        self.gpu || self.compose(region)
    }

    /// Whether layer `at` is placed under a picture that lets it show, some of
    /// its box on that picture.
    pub fn places(&self, at: usize) -> bool {
        self.region(at).is_some()
    }

    /// What of layer `at`'s box is on the picture on top, if that lets it show.
    fn region(&self, at: usize) -> Option<PRect> {
        let (width, height) = match self.on {
            On::Pixels if !self.bare => (self.over.picture.width, self.over.picture.height),
            On::Frame { width, height } => (width, height),
            On::Pixels | On::Nothing => return None,
        };
        let layer = self.placed.iter().find(|l| usize::from(l.input) == at)?;
        cut(&layer.show, width, height)
    }

    /// The picture GPU input 0 shows, of `width` x `height`, is on top, over the
    /// layers of `set`; over those that are there when it brings none.
    pub fn frame_on_top(&mut self, set: Option<Vec<Layer>>, width: u16, height: u16) -> Before {
        let on = std::mem::replace(&mut self.on, On::Frame { width, height });
        let placed = set.map(|set| {
            self.note_unknown(&set);
            std::mem::replace(&mut self.placed, set)
        });
        Before { on, placed }
    }

    /// The frame that took the place of `before` does not show after all.
    pub fn back(&mut self, before: Before) {
        self.on = before.on;
        if let Some(placed) = before.placed {
            self.placed = placed;
        }
    }

    /// Note the inputs of `set` that this display has no layer for.
    fn note_unknown(&mut self, set: &[Layer]) {
        for l in set {
            if usize::from(l.input) >= LAYERS {
                self.unknown |= 1 << l.input;
            }
        }
    }

    /// What shows, for a GPU to put together, `open` the picture each GPU input
    /// shows. `None` until there is one on top.
    pub fn scene<'a, P>(&'a self, open: &'a [Option<Open<P>>; GPU_INPUTS]) -> Option<Scene<'a, P>> {
        let [frame, under @ ..] = open;
        let mut scene = match self.on {
            On::Nothing => return None,
            On::Pixels => Scene {
                width: self.over.picture.width,
                height: self.over.picture.height,
                over: if self.bare {
                    Over::Opaque
                } else {
                    Over::Straight
                },
                top: self.over.image(),
                layers: Vec::new(),
            },
            On::Frame { .. } => {
                let frame = frame.as_ref()?;
                Scene {
                    width: frame.width,
                    height: frame.height,
                    over: Over::Premultiplied,
                    top: Image::Gpu(&frame.picture),
                    layers: Vec::new(),
                }
            }
        };
        if scene.over == Over::Opaque {
            return Some(scene);
        }
        for layer in &self.placed {
            let at = usize::from(layer.input);
            let (Some(kept), Some(open)) = (self.layers.get(at), under.get(at)) else {
                continue;
            };
            let (image, width, height) = match open {
                Some(open) => (Image::Gpu(&open.picture), open.width, open.height),
                None => (kept.image(), kept.picture.width, kept.picture.height),
            };
            let shows = cut(&layer.show, scene.width, scene.height).is_some();
            if let (true, Some(src)) = (shows, cut(&layer.src, width, height)) {
                let layer = Layer { src, ..*layer };
                scene.layers.push(Under { layer, image });
            }
        }
        Some(scene)
    }

    /// Put `region`, a part of the picture on top, together again. `false` when
    /// there is nothing of it.
    fn compose(&mut self, region: PRect) -> bool {
        self.band.clear();
        self.band.resize(Band::bytes(region), 0);
        let Some(mut band) = Band::new(&mut self.band, region) else {
            return false;
        };
        let mut clips = [Shape::EMPTY; 1];
        let mut painter = Painter::new(&mut [], &mut clips);
        for layer in &self.placed {
            let kept = self.layers.get(usize::from(layer.input));
            let texels = kept
                .map(|k| &k.picture)
                .and_then(|p| Texels::new(&p.pixels, p.width, p.height, TexelFormat::Rgbx8));
            if let Some(texels) = texels {
                painter.draw_layer(&mut band, layer, &texels);
            }
        }
        let stride = usize::from(self.over.picture.width);
        let (x, w) = (usize::from(region.x), usize::from(region.w));
        let mut row = vec![0u8; w * 4];
        for dy in 0..usize::from(region.h) {
            let y = usize::from(region.y) + dy;
            let from = y * stride + x;
            let (Some(over), Some(shown)) = (
                self.over.picture.pixels.get(from * 4..(from + w) * 4),
                self.shown.get_mut(from..from + w),
            ) else {
                return false;
            };
            if band.row_rgba8(y as i32, &mut row).is_none() {
                return false;
            }
            for ((under, over), out) in row
                .chunks_exact(4)
                .zip(over.chunks_exact(4))
                .zip(shown.iter_mut())
            {
                let a = u32::from(over[3]);
                let mix = |c: usize| {
                    (u32::from(over[c]) * a + u32::from(under[c]) * (255 - a) + 127) / 255
                };
                *out = (mix(0) << 16) | (mix(1) << 8) | mix(2);
            }
        }
        true
    }

    /// What shows, once a picture has.
    pub fn picture(&self) -> Option<Picture<'_>> {
        (!self.shown.is_empty()).then_some(Picture {
            width: self.over.picture.width,
            height: self.over.picture.height,
            pixels: &self.shown,
        })
    }
}

/// The part of `area` that a picture of `width` x `height` has, if any.
fn cut(area: &PRect, width: u16, height: u16) -> Option<PRect> {
    let end = |from: u16, len: u16, most: u16| from.saturating_add(len).min(most);
    let (x1, y1) = (end(area.x, area.w, width), end(area.y, area.h, height));
    (area.x < x1 && area.y < y1).then(|| PRect {
        w: x1 - area.x,
        h: y1 - area.y,
        ..*area
    })
}

/// The words a [`Lie`] begins with, and those each layer has.
const HEAD_WORDS: usize = 4;
const LAYER_WORDS: usize = 16;

/// The words of a [`Lie`] that are the same for every pixel: its first.
pub const PLACE_WORDS: usize = HEAD_WORDS + LAYER_WORDS * LAYERS;

/// How the pictures of a [`Scene`] lie, as `compose.wgsl` reads it, and what
/// is to be drawn for it.
pub struct Lie {
    /// In fours, up to [`PLACE_WORDS`]:
    ///
    /// - how the picture on top lies over the layers, and how many pixels of
    ///   the target one of the display is, each way;
    /// - for each layer, from the bottom, the edges of the box it shows in:
    ///   left, top, right and bottom, in pixels;
    /// - the radii of the box's corners in 1/64 pixel, the ones that fit it:
    ///   top left, top right, bottom right and bottom left;
    /// - how many samples a pixel is the mean of, across and down, and the
    ///   words at which the taps of its columns and of its rows begin;
    /// - what to add to a pixel, across and down, to have its texel in the
    ///   picture that is read for the layer when all is put together.
    ///
    /// Those of a layer that is not there are 0, and so is its box. The taps
    /// follow ([`Axis::taps`]): where a sample falls needs more than 32 bits,
    /// so it is worked out here for each column and each row, and a shader
    /// looks it up.
    pub words: Vec<u32>,
    /// By the layer, how it is drawn by itself before all is put together.
    /// `None`: each of its pixels is a texel of its picture, so that is read
    /// where it is.
    pub alone: Vec<Option<Alone>>,
    /// Where the corner of a layer is cut, the parts of the display that have
    /// all of its pixels that are not covered whole.
    pub corners: Vec<PRect>,
}

/// How a layer is drawn by itself.
pub struct Alone {
    /// The extent of what of its box is on the display.
    pub width: u16,
    pub height: u16,
    /// How many samples a pixel is the mean of, across and down.
    pub samples: [u32; 2],
    /// Where among the words its taps are, those of its columns and then those
    /// of its rows. With its picture, its extent and the samples they are all
    /// that says what is drawn.
    pub taps: Range<usize>,
}

impl<P> Scene<'_, P> {
    /// How its pictures lie on a target that has `scale` x `scale` pixels for
    /// each of the display's.
    pub fn lie(&self, scale: u32) -> Lie {
        let mut words = vec![0; PLACE_WORDS];
        words[..2].copy_from_slice(&[self.over as u32, scale]);
        let mut alone = Vec::new();
        let mut corners = Vec::new();
        let places = (HEAD_WORDS..PLACE_WORDS).step_by(LAYER_WORDS);
        for (Under { layer, .. }, place) in self.layers.iter().zip(places) {
            let (show, src, dst) = (&layer.show, &layer.src, &layer.dst);
            let (right, bottom) = (show.x.saturating_add(show.w), show.y.saturating_add(show.h));
            let edges = [show.x, show.y, right, bottom];

            let [x0, y0, x1, y1] = edges.map(|v| i64::from(v) << 6);
            let radii = Radii(layer.radii.map(|r| [i32::from(r) << 6; 2]));
            let shape = Shape::edges(x0, y0, x1, y1).with_radii(&radii);
            let radii = shape.radii.map(|[r, _]| r as u32);
            // No radius is past a side of the box.
            let [tl, tr, br, bl] = radii.map(|r| r.div_ceil(64) as u16);
            for (x, y, side) in [
                (show.x, show.y, tl),
                (right - tr, show.y, tr),
                (right - br, bottom - br, br),
                (show.x, bottom - bl, bl),
            ] {
                let (w, h) = (side, side);
                corners.extend(cut(&PRect { x, y, w, h }, self.width, self.height));
            }

            let across = Axis {
                first: src.x,
                extent: src.w,
                origin: dst.x,
                len: dst.w,
                filter: layer.filter,
            };
            let down = Axis {
                first: src.y,
                extent: src.h,
                origin: dst.y,
                len: dst.h,
                filter: layer.filter,
            };
            let (right, bottom) = (right.min(self.width), bottom.min(self.height));
            let columns = words.len();
            across.taps(show.x..right, &mut words);
            let rows = words.len();
            down.taps(show.y..bottom, &mut words);
            let samples = [across.samples(), down.samples()].map(|n| n as u32);
            let texels = in_order(&words[columns..rows]).zip(in_order(&words[rows..]));
            let texels = texels.filter(|_| samples == [1; 2]);
            alone.push(texels.is_none().then(|| Alone {
                width: right - show.x,
                height: bottom - show.y,
                samples,
                taps: columns..words.len(),
            }));

            let (x, y) = texels.unwrap_or_default();
            let shift = [x.wrapping_sub(show.x.into()), y.wrapping_sub(show.y.into())];
            let by = [samples[0], samples[1], columns as u32, rows as u32];
            let of_layer = [edges.map(u32::from), radii, by, [shift[0], shift[1], 0, 0]];
            words[place..place + LAYER_WORDS].copy_from_slice(of_layer.as_flattened());
        }
        Lie {
            words,
            alone,
            corners,
        }
    }
}

/// The first texel of `taps`, when each of them is one texel as it is, and the
/// one after that of the tap before.
fn in_order(taps: &[u32]) -> Option<u32> {
    let texel = |tap: u32| (tap >> 24 == 0).then_some(tap & 0xffff);
    let first = texel(*taps.first()?)?;
    let follow = taps.iter().zip(first..).all(|(&t, n)| texel(t) == Some(n));
    follow.then_some(first)
}

/// One axis of a picture scaled into its place: `extent` texels from `first`
/// on, over `len` from `origin`, both in 1/64 pixel.
struct Axis {
    first: u16,
    extent: u16,
    origin: i32,
    len: i32,
    filter: u8,
}

impl Axis {
    /// How many samples a pixel is the mean of along this axis.
    fn samples(&self) -> i32 {
        if self.filter == FILTER_AREA {
            rules::area_samples(i32::from(self.extent) << 6, self.len)
        } else {
            1
        }
    }

    /// The taps of `pixels`, those of a pixel's samples one after another, each
    /// in a word: the texel of the first tap, from bit 16 whether the second is
    /// the one after it, and from bit 24 the weight of the second.
    fn taps(&self, pixels: Range<u16>, out: &mut Vec<u32>) {
        // `rules::taps` takes positions this far out. One past it reads the
        // picture's edge twice, whatever the weight.
        const FAR: i64 = 1 << 30;
        let samples = self.samples();
        for pixel in pixels {
            for sample in 0..samples {
                let at = (i64::from(pixel) << 6) + i64::from(rules::area_offset(sample, samples));
                let from = (at - i64::from(self.origin)) * i64::from(self.extent) * 256;
                let position = from.div_euclid(i64::from(self.len)) - 128;
                let taps = rules::taps(
                    position.clamp(-FAR, FAR) as i32,
                    i32::from(self.extent),
                    self.filter != FILTER_NEAREST,
                );
                let first = u32::from(self.first) + taps.first as u32;
                let after = (taps.second - taps.first) as u32;
                out.push(first | (after << 16) | (taps.weight << 24));
            }
        }
    }
}
