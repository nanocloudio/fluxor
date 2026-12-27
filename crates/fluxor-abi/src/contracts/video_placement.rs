// Contract: video_placement — where a drawn picture leaves room for the
// surfaces it is shown over.
//
// Layer: contracts (public, stable).
//
// A rasteriser can carry out a SURFACE record of `video_draw` in two ways.
// It can draw the raster input's pixels into its own, or it can leave a
// transparent hole there and let the display show the input itself, on a
// layer of its own under the drawn picture. This record is the second
// way's: it tells the display which input goes where. The input's pixels
// never pass through the rasteriser.
//
// Record (fixed 48 bytes, little-endian):
//
//   [0]       msg        MSG_PLACE
//   [1]       flags      FLAG_LAST | FLAG_NONE; other bits zero
//   [2]       input      u8   the raster input the SURFACE names
//   [3]       filter     u8   `video_draw::FILTER_*`: how it is scaled
//   [4..6]    surface_w  u16  the drawn picture's extent, in whose pixels
//   [6..8]    surface_h  u16  everything below but `src` is
//   [8..16]   show       x, y, w, h u16: the whole pixels the layer shows
//                        in, inside the picture's extent
//   [16..24]  radii      4 × u16, whole pixels: how far the layer is cut
//                        back at the top-left, top-right, bottom-right and
//                        bottom-left corners of `show`
//   [24..40]  dst        x, y, w, h i32 in 1/64 pixel: where the part of
//                        the input `src` names falls. It may reach past
//                        `show`, which cuts it
//   [40..48]  src        x, y, w, h u16: the part of the input shown, in
//                        its own pixels, as the SURFACE names it. The
//                        display cuts it to the input's extent (THE CUT)
//
// A SET is the records from one to the next with `FLAG_LAST`: every layer
// under one frame, bottom to top, each input at most once. A set that
// places nothing is one record with `FLAG_NONE`, whose other fields but the
// extent are zero.
//
// ONE SET A FRAME. The rasteriser sends a set ahead of each frame it sends
// on its `VideoRaster` output, so the nth set belongs to the nth frame, and
// the display moves its layers when it shows that frame. A display that
// refused a frame's records has lost the count: it takes the newest set
// that has arrived, and counts on from there.
//
// ALL OF THE PICTURE. A set holds every layer the picture is shown over,
// whatever part of the picture its frame repaints. A layer is placed by the
// clips the frame sets for its SURFACE, not by the frame's damage, which a
// `video_draw` clip starts from. So a frame that repaints a box carries
// every SURFACE of the picture, those outside the box too, and an input it
// leaves out is no longer shown.
//
// THE CUT. The rasteriser never sees an input, so `src` may reach past the
// input's extent: `0, 0, 65535, 65535` is all of it, whatever its size. The
// display knows the extent, and cuts `src` to it before anything else, as a
// SURFACE that is drawn is cut: what is left is scaled onto the whole of
// `dst`. It cuts against the frame it shows, so again when a frame of
// another extent comes. A `src` that lies wholly outside shows nothing of
// the input.
//
// WHAT SHOWS. The hole carries the SURFACE's alpha and every clip on it,
// with their anti-aliased edges, so the drawn picture over the layers is
// right by itself. `show` and `radii` keep a layer out of what the drawn
// picture leaves transparent around the hole. A layer paints every pixel of
// `show` whole, one `dst` covers in part with the picture's edge, and its
// corners are cut less than the hole's: it reaches under every pixel the
// hole's edge partly uncovers, and no more than a few pixels past it at a
// corner. A layer is opaque: an input's own alpha is not used, and where two
// layers overlap the later one covers the earlier. An input no record of
// the set names is not shown.

use crate::contracts::video_draw::{PRect, Rect, FILTER_AREA};
use crate::wire::le;

/// Whole-record bytes, for stride reads.
pub const RECORD_SIZE: usize = 48;

/// Byte offsets of the record's fields.
pub const OFF_MSG: usize = 0;
pub const OFF_FLAGS: usize = 1;
pub const OFF_INPUT: usize = 2;
pub const OFF_FILTER: usize = 3;
pub const OFF_SURFACE_W: usize = 4;
pub const OFF_SURFACE_H: usize = 6;
pub const OFF_SHOW: usize = 8;
pub const OFF_RADII: usize = 16;
pub const OFF_DST: usize = 24;
pub const OFF_SRC: usize = 40;

/// One layer, or none.
pub const MSG_PLACE: u8 = 0x01;

/// The set's last record.
pub const FLAG_LAST: u8 = 0x01;
/// The set places nothing.
pub const FLAG_NONE: u8 = 0x02;
const FLAGS_KNOWN: u8 = FLAG_LAST | FLAG_NONE;

/// Layers one set places at most: the raster inputs a rasteriser has.
pub const LAYERS_MAX: usize = 15;

/// Where one raster input shows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Layer {
    pub input: u8,
    pub filter: u8,
    pub show: PRect,
    pub radii: [u16; 4],
    pub dst: Rect,
    pub src: PRect,
}

impl Layer {
    /// An empty slot of a table of layers.
    pub const NONE: Layer = Layer {
        input: 0,
        filter: 0,
        show: EMPTY,
        radii: [0; 4],
        dst: Rect {
            x: 0,
            y: 0,
            w: 0,
            h: 0,
        },
        src: EMPTY,
    };
}

const EMPTY: PRect = PRect {
    x: 0,
    y: 0,
    w: 0,
    h: 0,
};

/// One record, by field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Placement {
    pub surface_w: u16,
    pub surface_h: u16,
    /// Whether the set ends here.
    pub last: bool,
    /// `None` in the one record of a set that places nothing.
    pub layer: Option<Layer>,
}

const fn prect(b: &[u8; RECORD_SIZE], at: usize) -> PRect {
    PRect {
        x: le::read_u16(b, at),
        y: le::read_u16(b, at + 2),
        w: le::read_u16(b, at + 4),
        h: le::read_u16(b, at + 6),
    }
}

/// Read a record. `None` for another message type or an unallocated flag; a
/// layer past [`LAYERS_MAX`], with an unallocated filter, an empty `dst` or
/// `src`, or a `show` that is empty or leaves the picture; a `FLAG_NONE`
/// record that does not end its set or sets a field.
pub const fn decode(b: &[u8; RECORD_SIZE]) -> Option<Placement> {
    let flags = b[OFF_FLAGS];
    if b[OFF_MSG] != MSG_PLACE || flags & !FLAGS_KNOWN != 0 {
        return None;
    }
    let surface_w = le::read_u16(b, OFF_SURFACE_W);
    let surface_h = le::read_u16(b, OFF_SURFACE_H);
    let last = flags & FLAG_LAST != 0;
    if flags & FLAG_NONE != 0 {
        let mut i = OFF_SHOW;
        while i < RECORD_SIZE {
            if b[i] != 0 {
                return None;
            }
            i += 1;
        }
        if !last || b[OFF_INPUT] != 0 || b[OFF_FILTER] != 0 {
            return None;
        }
        return Some(Placement {
            surface_w,
            surface_h,
            last,
            layer: None,
        });
    }
    let layer = Layer {
        input: b[OFF_INPUT],
        filter: b[OFF_FILTER],
        show: prect(b, OFF_SHOW),
        radii: [
            le::read_u16(b, OFF_RADII),
            le::read_u16(b, OFF_RADII + 2),
            le::read_u16(b, OFF_RADII + 4),
            le::read_u16(b, OFF_RADII + 6),
        ],
        dst: Rect {
            x: le::read_i32(b, OFF_DST),
            y: le::read_i32(b, OFF_DST + 4),
            w: le::read_i32(b, OFF_DST + 8),
            h: le::read_i32(b, OFF_DST + 12),
        },
        src: prect(b, OFF_SRC),
    };
    let show = &layer.show;
    if layer.input as usize >= LAYERS_MAX
        || layer.filter > FILTER_AREA
        || show.w == 0
        || show.h == 0
        || show.x as u32 + show.w as u32 > surface_w as u32
        || show.y as u32 + show.h as u32 > surface_h as u32
        || layer.dst.w <= 0
        || layer.dst.h <= 0
        || layer.src.w == 0
        || layer.src.h == 0
    {
        return None;
    }
    Some(Placement {
        surface_w,
        surface_h,
        last,
        layer: Some(layer),
    })
}

/// `v` at `at`, little-endian; every offset below is inside the record.
fn put<const N: usize>(b: &mut [u8; RECORD_SIZE], at: usize, v: [u8; N]) {
    if let Some(field) = b.get_mut(at..).and_then(<[u8]>::first_chunk_mut::<N>) {
        *field = v;
    }
}

/// The record for `p`.
pub fn encode(p: &Placement) -> [u8; RECORD_SIZE] {
    let mut b = [0u8; RECORD_SIZE];
    b[OFF_MSG] = MSG_PLACE;
    b[OFF_FLAGS] = if p.last { FLAG_LAST } else { 0 };
    put(&mut b, OFF_SURFACE_W, p.surface_w.to_le_bytes());
    put(&mut b, OFF_SURFACE_H, p.surface_h.to_le_bytes());
    let Some(layer) = &p.layer else {
        b[OFF_FLAGS] = FLAG_NONE | FLAG_LAST;
        return b;
    };
    b[OFF_INPUT] = layer.input;
    b[OFF_FILTER] = layer.filter;
    let (show, src, dst) = (&layer.show, &layer.src, &layer.dst);
    let [tl, tr, br, bl] = layer.radii;
    let words = [
        (OFF_SHOW, [show.x, show.y, show.w, show.h]),
        (OFF_RADII, [tl, tr, br, bl]),
        (OFF_SRC, [src.x, src.y, src.w, src.h]),
    ];
    for (at, [w0, w1, w2, w3]) in words {
        put(&mut b, at, w0.to_le_bytes());
        put(&mut b, at + 2, w1.to_le_bytes());
        put(&mut b, at + 4, w2.to_le_bytes());
        put(&mut b, at + 6, w3.to_le_bytes());
    }
    put(&mut b, OFF_DST, dst.x.to_le_bytes());
    put(&mut b, OFF_DST + 4, dst.y.to_le_bytes());
    put(&mut b, OFF_DST + 8, dst.w.to_le_bytes());
    put(&mut b, OFF_DST + 12, dst.h.to_le_bytes());
    b
}

/// A set as a display collects it, record by record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Set {
    layers: [Layer; LAYERS_MAX],
    len: u8,
    /// The set ended with the last record taken.
    ended: bool,
    /// A record of the set was refused.
    spoilt: bool,
}

impl Set {
    pub const EMPTY: Set = Set {
        layers: [Layer::NONE; LAYERS_MAX],
        len: 0,
        ended: false,
        spoilt: false,
    };

    /// Take the next record; `true` when it ends the set, which `layers`
    /// then answers whole. The record after that one starts another set. A
    /// record `decode` refuses, one that names an input the set has already
    /// placed, or one past `LAYERS_MAX` spoils its set: the set still ends
    /// where it says, and places nothing.
    pub fn take(&mut self, record: &[u8; RECORD_SIZE]) -> bool {
        if self.ended {
            *self = Set::EMPTY;
        }
        match decode(record) {
            Some(Placement {
                layer: Some(layer), ..
            }) => {
                let again = self.layers().iter().any(|l| l.input == layer.input);
                match self.layers.get_mut(self.len as usize) {
                    Some(slot) if !again => {
                        *slot = layer;
                        self.len += 1;
                    }
                    _ => self.spoilt = true,
                }
            }
            Some(_) => {}
            None => self.spoilt = true,
        }
        if self.spoilt {
            self.len = 0;
        }
        self.ended = record[OFF_FLAGS] & FLAG_LAST != 0;
        self.ended
    }

    /// The layers of the set, bottom to top.
    pub fn layers(&self) -> &[Layer] {
        self.layers.get(..self.len as usize).unwrap_or(&[])
    }

    /// Whether a record of the set was refused.
    pub const fn spoilt(&self) -> bool {
        self.spoilt
    }
}

const _: () = assert!(OFF_MSG == 0);
const _: () = assert!(OFF_MSG + 1 == OFF_FLAGS);
const _: () = assert!(OFF_FLAGS + 1 == OFF_INPUT);
const _: () = assert!(OFF_INPUT + 1 == OFF_FILTER);
const _: () = assert!(OFF_FILTER + 1 == OFF_SURFACE_W);
const _: () = assert!(OFF_SURFACE_W + 2 == OFF_SURFACE_H);
const _: () = assert!(OFF_SURFACE_H + 2 == OFF_SHOW);
const _: () = assert!(OFF_SHOW + 8 == OFF_RADII);
const _: () = assert!(OFF_RADII + 8 == OFF_DST);
const _: () = assert!(OFF_DST + 16 == OFF_SRC);
const _: () = assert!(OFF_SRC + 8 == RECORD_SIZE);
