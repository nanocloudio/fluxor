//! A consumer of `VideoDraw` for tests of what a painter draws on: it takes a
//! stream and hands over every frame the stream commits, ready to be drawn
//! whole.

#![allow(dead_code, reason = "each test binary uses part of this shared module")]

use fluxor_abi::contracts::video_draw::{self as vd, OPS_ALL};
use fluxor_abi::contracts::video_raster as vr;
use fluxor_sdk::video::raster::{
    self, Entry, Event, Held, Index, Ingest, Origin, Painter, Resources, Shape, Slot, Store,
    Strike, Surfaces, Target, Texels,
};

/// A stream, and what its consumer holds for it.
pub struct Given<'a> {
    pub name: &'a str,
    pub stream: &'a [u8],
    /// Byte strings RES_REF digests resolve to.
    pub blobs: &'a [Vec<u8>],
    /// Raster inputs, each a whole committed frame.
    pub surfaces: &'a [(vr::Header, Vec<u8>)],
    /// Rows of the surface in a band of the painter's; `u16::MAX`: all.
    pub rows: u16,
}

/// A consumer's raster inputs, each as its first frame left it.
pub struct Inputs<'a>(Vec<(vr::Header, &'a [u8])>);

impl Surfaces for Inputs<'_> {
    fn surface(&self, input: u8) -> Option<Texels<'_>> {
        let (h, pixels) = self.0.get(usize::from(input))?;
        let texels = Texels::raster(pixels, h.surface_w, h.surface_h, h.format)?;
        Some(texels.from_origin(Origin::Surface { input, commit: 1 }))
    }
}

/// Raster inputs the display shows itself, on layers under the picture.
pub struct OnLayers;

impl Surfaces for OnLayers {
    fn surface(&self, _input: u8) -> Option<Texels<'_>> {
        None
    }

    fn placed(&self) -> bool {
        true
    }
}

/// What the consumer admits.
pub const LIMITS: vd::Limits = vd::Limits {
    ops: vd::OPS_ALL,
    pixmap_formats: 0b11,
    glyph_formats: 0b1111,
    max_width: 4096,
    max_height: 4096,
    max_depth: 32,
    max_resources: 16,
    resource_bytes: 256 * 1024,
    frame_bytes: 256 * 1024,
    band_rows: 0,
    damage_full: true,
    surfaces: 2,
    path_commands: 4096,
    path_edges: 16384,
    layer_depth: 4,
    mask_depth: 2,
    clip_paths: 4,
    gradient_stops: 16,
    filter_reach: 64,
    filter_results: 4,
};

/// A frame as it is drawn: its records, the index over them, and everything
/// they are drawn with.
pub struct Frame<'a, 'm, 'p> {
    pub name: &'a str,
    /// Frames of the stream before it.
    pub number: usize,
    pub width: u16,
    pub height: u16,
    /// Rows of the most the painter draws on along rows at once.
    pub rows: u16,
    pub records: &'a [u8],
    pub index: &'a Index<'m>,
    pub painter: &'a mut Painter<'p, OPS_ALL>,
    pub store: &'a Store<'m>,
    pub surfaces: &'a Inputs<'a>,
    /// The display shows the raster inputs itself: `false` from `each_frame`.
    pub placed: bool,
}

impl Frame<'_, '_, '_> {
    /// Draw the frame on `target`: each raster input's pixels, or a hole for
    /// it where the display shows it.
    pub fn replay<T: Target<OPS_ALL>>(&mut self, target: &mut T) {
        let (records, index, store) = (self.records, self.index, self.store);
        if self.placed {
            raster::replay(records, index, self.painter, target, store, &OnLayers);
        } else {
            raster::replay(records, index, self.painter, target, store, self.surfaces);
        }
    }
}

/// Resources of a frame that uses none.
struct Nothing;

impl Resources for Nothing {
    fn strike(&self, _id: u16) -> Option<Strike<'_>> {
        None
    }

    fn pixmap(&self, _id: u16) -> Option<Texels<'_>> {
        None
    }
}

/// Take four holes out of the `w × h` picture on `target`, other ones for each
/// `n`. The first three take away as much as `n`'s last byte says: one uncut,
/// one through a clip rectangle, one through a rounded clip. The fourth takes
/// away all there is. Every other one has its edges between pixels.
pub fn holes<T: Target<OPS_ALL>>(n: u32, (w, h): (u16, u16), target: &mut T) {
    let mut stack = [raster::Saved::EMPTY; 2];
    let mut clips = [Shape::EMPTY; 2];
    let mut painter = Painter::<OPS_ALL>::admitting(&mut stack, &mut clips);
    painter.begin(vd::PRect { x: 0, y: 0, w, h });
    let (w, h) = (i32::from(w) * vd::FX_ONE, i32::from(h) * vd::FX_ONE);
    let mut seed = n;
    // `0..most`.
    let mut next = |most: i32| {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        (seed >> 8) as i32 % most
    };
    for i in 0..4 {
        let whole: i32 = if (n + i).is_multiple_of(2) { !63 } else { !0 };
        let mut rect = || vd::Rect {
            x: next(w) & whole,
            y: next(h) & whole,
            w: (next(w) + vd::FX_ONE) & whole,
            h: (next(h) + vd::FX_ONE) & whole,
        };
        let (dst, clip) = (rect(), rect());
        let radius = next(20 * vd::FX_ONE);
        let mut apply = |r: &vd::Record<'_>| painter.apply(target, r, &Nothing, &OnLayers);
        apply(&vd::Record::Save);
        match i {
            1 => apply(&vd::Record::ClipRect(clip)),
            2 => apply(&vd::Record::ClipRRect {
                rect: clip,
                radii: vd::Radii([[radius; 2]; 4]),
            }),
            _ => {}
        }
        apply(&vd::Record::Alpha(if i == 3 { 255 } else { n as u8 }));
        apply(&vd::Record::Surface {
            input: 0,
            filter: vd::FILTER_NEAREST,
            src: vd::PRect {
                x: 0,
                y: 0,
                w: 1,
                h: 1,
            },
            dst,
        });
        apply(&vd::Record::Restore);
    }
}

/// Call `f` with every frame `spec` commits.
pub fn each_frame(spec: &Given<'_>, mut f: impl FnMut(Frame<'_, '_, '_>)) {
    let surfaces = Inputs(
        spec.surfaces
            .iter()
            .map(|(h, p)| (*h, p.as_slice()))
            .collect(),
    );
    let vd::Parse::Record {
        record: vd::Record::Stream(opened),
        ..
    } = vd::parse(spec.stream, vd::MAX_RECORD)
    else {
        panic!("{}: a stream starts with STREAM", spec.name);
    };
    let (width, height) = (opened.width, opened.height);
    let rows = spec.rows.min(height);
    let mut resources = vec![vd::Resource::FREE; 16];
    let mut saves = vec![vd::Saved::EMPTY; 32];
    let mut slots = vec![Slot::FREE; 16];
    let mut arena = vec![0u8; LIMITS.resource_bytes as usize];
    let mut held: Vec<Held<'_>> = spec.blobs.iter().map(|b| Held::new(b)).collect();
    let mut carry = vec![0u8; vd::MAX_RECORD];
    let mut frames = [0; 2].map(|_| vec![0u8; LIMITS.frame_bytes as usize]);
    let [frame_a, frame_b] = &mut frames;
    let mut entries = vec![Entry::EMPTY; 4096];
    let mut ingest = Ingest::new(
        vd::Sequence::new(LIMITS, &mut resources, &mut saves),
        Store::new(&mut slots, &mut arena, &mut held),
        &mut carry,
        [frame_a, frame_b],
        Index::new(&mut entries),
    );
    // A level, and its paint, more than the limits: for a target that takes
    // parts.
    let mut stack = vec![raster::Saved::EMPTY; Painter::stack_levels(&LIMITS) + 1];
    let mut clips = vec![Shape::EMPTY; 32];
    let mut cells = vec![0i32; 4096];
    let mut paints =
        vec![0u8; Painter::paint_bytes(&LIMITS) + Painter::paint_slot(LIMITS.gradient_stops)];
    let mut layers = vec![0u8; Painter::layer_bytes(&LIMITS, width, rows)];
    let mut masks = vec![0u8; Painter::mask_bytes(&LIMITS, width, rows)];
    let mut clip_masks = vec![0u8; Painter::clip_path_bytes(&LIMITS, width, rows)];
    let mut filters = vec![0u8; Painter::filter_bytes(&LIMITS, width, rows)];
    let mut painter = Painter::new(&mut stack, &mut clips)
        .with_paths(&mut cells)
        .with_paints(&mut paints)
        .with_layers(&mut layers)
        .with_masks(&mut masks)
        .with_clip_paths(&mut clip_masks)
        .with_filters(&mut filters)
        .admit(&LIMITS, width, rows)
        .and_then(|painter| painter.with_parts(&LIMITS))
        .expect("the painter holds what the limits admit");
    while !ingest.prepare(1000) {}
    let (mut at, mut frames) = (0, 0);
    while at < spec.stream.len() {
        let space = ingest.space();
        let n = space.len().min(spec.stream.len() - at);
        space[..n].copy_from_slice(&spec.stream[at..at + n]);
        ingest.filled(n);
        at += n;
        loop {
            match ingest.advance() {
                Event::NeedMore => break,
                Event::Ended | Event::Opened => {}
                Event::Faulted { fault, offset } => {
                    panic!("{}: {fault:?} at byte {offset}", spec.name)
                }
                Event::Committed => {
                    assert!(ingest.present(&mut painter));
                    let (records, index) = ingest.frame().expect("a presented frame is retained");
                    f(Frame {
                        name: spec.name,
                        number: frames,
                        width,
                        height,
                        rows,
                        records,
                        index,
                        painter: &mut painter,
                        store: ingest.store(),
                        surfaces: &surfaces,
                        placed: false,
                    });
                    frames += 1;
                }
            }
        }
    }
    assert!(frames > 0, "{}: draws a frame", spec.name);
}
