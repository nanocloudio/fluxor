//! A display of several pictures: the one on `pixels`, and the layers its
//! `placement` puts under it (`abi::contracts::video_placement`).
//!
//! Each layer is a raster input of its own that never passes through the
//! rasteriser. What shows is black, the layers bottom to top, each scaled
//! into its hole, and the picture over them by its alpha. The layers are
//! drawn by the rasteriser's own rule (`Painter::draw_layer`), so a layer
//! looks as it would drawn into the picture.
//!
//! One set of layers comes ahead of each frame, on a channel of its own, so
//! a frame may still arrive before its set. It then waits for it: a frame is
//! only ever shown with its own.

use std::collections::VecDeque;

use fluxor_abi::contracts::video_draw::PRect;
use fluxor_abi::contracts::video_placement::{Layer, Set, RECORD_SIZE};
use fluxor_sdk::video::raster::{Band, Painter, Shape, TexelFormat, Texels};

use crate::display::LAYERS;
use crate::display_surface::Picture;

/// Frames that may wait for their sets. The rasteriser sends a set before its
/// frame, so past this the sets are not coming.
const WAITING_MAX: usize = 4;

/// A picture kept: `width` x `height`, four bytes a pixel.
#[derive(Default)]
struct Kept {
    width: u16,
    height: u16,
    /// Red, green, blue and alpha, not premultiplied.
    pixels: Vec<u8>,
}

impl Kept {
    fn take(&mut self, picture: Picture<'_>) {
        self.width = picture.width;
        self.height = picture.height;
        self.pixels.clear();
        self.pixels.reserve(picture.pixels.len() * 4);
        for p in picture.pixels {
            let [b, g, r, a] = p.to_le_bytes();
            self.pixels.extend_from_slice(&[r, g, b, a]);
        }
    }

    fn whole(&self) -> PRect {
        PRect {
            x: 0,
            y: 0,
            w: self.width,
            h: self.height,
        }
    }
}

/// The pictures of a display and how they lie.
#[derive(Default)]
pub struct Stage {
    /// The bytes of the placement record being read, and its set so far.
    record: Vec<u8>,
    set: Option<Set>,
    /// Sets whose frames have not arrived, and frames whose sets have not.
    /// One of the two is empty.
    sets: VecDeque<Vec<Layer>>,
    waiting: VecDeque<Kept>,
    /// The picture on top, and the layers under it.
    over: Kept,
    placed: Vec<Layer>,
    layers: [Kept; LAYERS],
    /// What shows, `0x00RRGGBB`.
    shown: Vec<u32>,
    band: Vec<u8>,
    /// Sets refused, and the inputs named that this display has no layer for.
    pub refused: u32,
    pub unknown: u16,
}

impl Stage {
    /// Take the next bytes of `placement`. Whether what shows has changed.
    pub fn placement(&mut self, mut bytes: &[u8]) -> bool {
        let mut changed = false;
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
            self.sets.push_back(layers);
            changed |= self.settle();
        }
        changed
    }

    /// The next frame of the picture on top is whole. Whether what shows has
    /// changed.
    pub fn frame(&mut self, picture: Picture<'_>) -> bool {
        let mut kept = Kept::default();
        kept.take(picture);
        self.waiting.push_back(kept);
        if self.waiting.len() > WAITING_MAX {
            // Its layers stay where they are.
            self.waiting.drain(..WAITING_MAX);
            self.sets.push_back(self.placed.clone());
        }
        self.settle()
    }

    /// A record of the picture on top was refused, and the count of sets to
    /// frames with it: the next frame takes the newest set that has arrived.
    pub fn lost(&mut self) {
        self.waiting.clear();
        self.sets.drain(..self.sets.len().saturating_sub(1));
    }

    /// The next frame of layer `at` is whole. Whether what shows has changed.
    pub fn layer(&mut self, at: usize, picture: Picture<'_>) -> bool {
        let Some(layer) = self.layers.get_mut(at) else {
            return false;
        };
        layer.take(picture);
        let show = self
            .placed
            .iter()
            .find(|l| usize::from(l.input) == at)
            .map(|l| l.show);
        show.is_some_and(|region| self.compose(region))
    }

    /// Show each frame that has its set.
    fn settle(&mut self) -> bool {
        let mut changed = false;
        while !self.waiting.is_empty() {
            let Some(layers) = self.sets.pop_front() else {
                break;
            };
            if let Some(frame) = self.waiting.pop_front() {
                self.over = frame;
                for l in &layers {
                    if usize::from(l.input) >= LAYERS {
                        self.unknown |= 1 << l.input;
                    }
                }
                self.placed = layers;
                self.shown.clear();
                self.shown.resize(self.over.pixels.len() / 4, 0);
                changed |= self.compose(self.over.whole());
            }
        }
        changed
    }

    /// Put `region` of the display together again. `false` when it lies in
    /// no picture.
    fn compose(&mut self, region: PRect) -> bool {
        self.band.clear();
        self.band.resize(Band::bytes(region), 0);
        let Some(mut band) = Band::new(&mut self.band, region) else {
            return false;
        };
        let mut clips = [Shape::EMPTY; 1];
        let mut painter = Painter::new(&mut [], &mut clips);
        for layer in &self.placed {
            let texels = self
                .layers
                .get(usize::from(layer.input))
                .and_then(|k| Texels::new(&k.pixels, k.width, k.height, TexelFormat::Rgbx8));
            if let Some(texels) = texels {
                painter.draw_layer(&mut band, layer, &texels);
            }
        }
        let stride = usize::from(self.over.width);
        let (x, w) = (usize::from(region.x), usize::from(region.w));
        let mut row = vec![0u8; w * 4];
        for dy in 0..usize::from(region.h) {
            let y = usize::from(region.y) + dy;
            let from = y * stride + x;
            let (Some(over), Some(shown)) = (
                self.over.pixels.get(from * 4..(from + w) * 4),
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

    /// What shows, once a frame has.
    pub fn picture(&self) -> Option<Picture<'_>> {
        (!self.shown.is_empty()).then_some(Picture {
            width: self.over.width,
            height: self.over.height,
            pixels: &self.shown,
        })
    }
}
