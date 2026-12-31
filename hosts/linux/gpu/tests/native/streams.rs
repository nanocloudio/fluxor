//! Random streams of every drawing operation, one a seed.
//!
//! Where `scenes` lays one item over another through a painter, these are
//! whole `VideoDraw` streams: records with their resources, groups, masks,
//! filters and clip paths one inside another, under matrices and paints. A
//! consumer (`frames`) takes them as it takes a producer's, so what is drawn
//! is what the contract admits, through `replay`.

#![allow(dead_code, reason = "each test binary uses part of this shared module")]

use super::frames::{Given, LIMITS};
use super::scenes::{strike, Draws};
use fluxor_abi::contracts::glyph_pack::{FORMAT_A1, FORMAT_A8, FORMAT_RGBA8};
use fluxor_abi::contracts::picture_pack as pp;
use fluxor_abi::contracts::video_draw::path::{self, Command};
use fluxor_abi::contracts::video_draw::{self as vd, filter, Record, Transform};
use fluxor_abi::contracts::video_raster as vr;
use fluxor_sdk::crypto::sha256::sha256;
use fluxor_sdk::video::raster::layout::{PLAIN_RADIUS, SQUARE};

const FX: i32 = vd::FX_ONE;
const ONE: i32 = vd::MATRIX_ONE;

// The ids every stream defines.
const PIXMAPS: [(u16, u8, (u16, u16)); 4] = [
    (0, vd::PIXMAP_RGBA8, (23, 17)),
    (1, vd::PIXMAP_RGBA8, (40, 9)),
    (2, vd::PIXMAP_RGB565, (31, 26)),
    (3, vd::PIXMAP_RGBA8, (5, 4)),
];
const STRIKES: [(u16, u8); 3] = [(4, FORMAT_A8), (5, FORMAT_A1), (6, FORMAT_RGBA8)];
const GLYPHS: u16 = 12;
pub const PATHS: std::ops::Range<u16> = 7..12;
/// Two pictures: paths alone, and paths in a group behind a clip.
pub const PACK: u16 = 12;
/// The raster inputs, in the order of their numbers.
const INPUTS: [(u16, u16, u8); 2] = [(37, 29, vr::FORMAT_RGB565), (18, 22, vr::FORMAT_RGBA8)];

/// A stream and what its consumer holds for it.
pub struct Made {
    pub name: String,
    pub stream: Vec<u8>,
    pub blobs: Vec<Vec<u8>>,
    pub surfaces: Vec<(vr::Header, Vec<u8>)>,
    /// Rows of the surface in a band of its consumer's.
    pub rows: u16,
}

impl Made {
    pub fn given(&self) -> Given<'_> {
        Given {
            name: &self.name,
            stream: &self.stream,
            blobs: &self.blobs,
            surfaces: &self.surfaces,
            rows: self.rows,
        }
    }
}

/// What a record may be, where the writer stands.
#[derive(Clone, Copy)]
struct At {
    /// Under a matrix that is no translation.
    matrix: bool,
    paint: bool,
    clip_paths: u8,
    groups: u8,
    masks: u8,
    filter: bool,
    /// Levels below.
    depth: u8,
}

impl At {
    /// Where a frame begins.
    const TOP: At = At {
        matrix: false,
        paint: false,
        clip_paths: 0,
        groups: 0,
        masks: 0,
        filter: false,
        depth: 0,
    };
}

struct Writer {
    d: Draws,
    out: Vec<u8>,
    w: i32,
    h: i32,
}

/// Stream `seed`, of one frame on a `w × h` surface.
pub fn made(seed: u64, size: (u16, u16)) -> Made {
    let name = format!("stream {seed}");
    let mut made = stream(name, seed, size, |s| {
        let items = s.d.within(8, 60);
        let mut at = At::TOP;
        s.content(&mut at, items);
        if s.d.one_in(3) {
            for _ in 0..12 {
                s.faded();
            }
        }
    });
    // Buffers a consumer that draws in bands lends, one time in two.
    if seed.is_multiple_of(2) {
        made.rows = 16;
    }
    made
}

/// Stream `seed` of groups alone: plain ones, one after another, each laid down
/// through clips and an alpha, with everything a stream draws inside.
pub fn groups(seed: u64, size: (u16, u16)) -> Made {
    let mut made = stream(format!("groups {seed}"), seed, size, |s| {
        for _ in 0..s.d.within(2, 6) {
            s.plain();
        }
    });
    if seed.is_multiple_of(2) {
        made.rows = 16;
    }
    made
}

/// A stream of one frame: `records`, with the resources any stream has.
pub fn of(name: &str, size: (u16, u16), records: &[Record<'_>]) -> Made {
    stream(name.into(), 11, size, |s| {
        records.iter().for_each(|record| s.put(record));
    })
}

/// Streams of what the random numbers do not come to, and whether a scene
/// takes each: things drawn in parts whose last one ends where the thing does,
/// shapes far larger than the surface, and corners smaller than a pixel.
pub fn rare() -> Vec<(Made, bool)> {
    let half = |s: &mut Writer, y: i32, w: i32| {
        s.put(&Record::FillRect {
            rect: rect(0, y, w, 90),
            colour: [250, 40, 10, 128],
            current: false,
            paint: false,
        });
    };
    let mut out = Vec::new();
    // Heights of whole parts: of 320 rows, of 64 and of 16.
    for (surface, w, h) in [
        ((1030, 700), 1000, 640),
        ((1030, 700), 1020, 320),
        ((400, 300), 390, 256),
    ] {
        let name = format!("a picture of {w} by {h} in parts");
        let mut made = stream(name, 5, surface, |s| {
            s.put(&Record::Picture {
                res: PACK,
                entry: 1,
                dst: rect(0, 0, w, h),
                colour: [9, 200, 90, 255],
                current: false,
            });
            half(s, h - 10, surface.0.into());
        });
        made.rows = 1;
        out.push((made, true));
    }
    // A pixel far from the corners of its border, by how wide its sides are.
    let side = |widths: [i32; 4], rect, radii| vd::BorderSides {
        rect,
        radii: vd::Radii(radii),
        widths,
        colours: [
            [255, 0, 0, 255],
            [0, 255, 0, 255],
            [0, 0, 255, 255],
            [255, 255, 0, 255],
        ],
        corners: [vd::CORNER_SPLIT; 4],
        current: false,
        paint: false,
    };
    let round = [[1000 * FX, 500 * FX], [0; 2], [0; 2], [0; 2]];
    let borders = [
        // Between pixels along its left side, a long way down it.
        (
            side(
                [FX, FX, FX, 500 * FX + 21],
                rect(-40, -2500, 3000, 6000),
                [[0; 2]; 4],
            ),
            false,
        ),
        (
            side(
                [FX, FX, FX, 50 * FX + 21],
                rect(-40, -2500, 3000, 6000),
                [[0; 2]; 4],
            ),
            true,
        ),
        (
            side([400 * FX, FX, FX, FX], rect(0, 0, 3000, 3000), round),
            false,
        ),
        (
            side([30 * FX, FX, FX, 9 * FX], rect(0, 0, 3000, 3000), round),
            true,
        ),
    ];
    for (i, (border, drawn)) in borders.into_iter().enumerate() {
        let made = stream(format!("large border {i}"), 6, (1600, 450), |s| {
            s.put(&Record::BorderSides(border));
        });
        out.push((made, drawn));
    }
    // Corners no pixel's centre lies in: along one axis, along both.
    let corners = [[10, 20], [200, 20], [20, 200], [31, 30]].map(|r| vd::Radii([r; 4]));
    let made = stream("corners within a pixel".into(), 7, (300, 120), |s| {
        for (i, radii) in corners.into_iter().enumerate() {
            let x = 10 + 60 * i as i32;
            s.put(&Record::FillRRect {
                rect: rect(x, 5, 40, 40),
                radii,
                colour: [20, 90, 250, 200],
                current: false,
                paint: false,
            });
            // Its inner corners are what is left of 256 beside each side.
            let ring = vd::BorderSides {
                rect: rect(x, 60, 40, 40),
                radii: vd::Radii([[256; 2]; 4]),
                ..side(
                    [240, 250, 245, 230 + i as i32],
                    rect(0, 0, 0, 0),
                    [[0; 2]; 4],
                )
            };
            s.put(&Record::BorderSides(ring));
        }
    });
    out.push((made, true));
    // Fewer columns than a part may have, and more rows than a texture has.
    let mut made = stream("tall clip paths".into(), 8, (64, 1900), |s| {
        for (i, path) in PATHS.enumerate() {
            s.put(&Record::Save);
            s.put(&Record::ClipPath {
                path,
                rule: vd::RULE_NONZERO,
                transform: Transform {
                    a: ONE / 3,
                    d: 31 * ONE,
                    ..Transform::at(10 * i as i32 * FX, 0)
                },
            });
            for y in (10 * i as i32..1900).step_by(300) {
                half(s, y, 64);
            }
            s.put(&Record::Restore);
        }
    });
    made.rows = 16;
    out.push((made, true));
    out
}

/// A rectangle of whole pixels.
pub fn rect(x: i32, y: i32, w: i32, h: i32) -> vd::Rect {
    let [x, y, w, h] = [x, y, w, h].map(|v| v * FX);
    vd::Rect { x, y, w, h }
}

pub fn fill_rect(rect: vd::Rect, colour: vd::Colour) -> Record<'static> {
    Record::FillRect {
        rect,
        colour,
        current: false,
        paint: false,
    }
}

fn fill_rrect(rect: vd::Rect, radii: [i32; 2], colour: vd::Colour) -> Record<'static> {
    Record::FillRRect {
        rect,
        radii: vd::Radii([radii; 4]),
        colour,
        current: false,
        paint: false,
    }
}

// ── A page ──────────────────────────────────────────────────────────────

/// The glyphs of a line of a card.
pub fn line() -> Vec<u8> {
    let advance = |n: u16| if n == 0 { 0 } else { 9 * FX as i16 };
    let entries = (0..10).flat_map(|n| vd::glyph_entry(n, advance(n), 0));
    entries.collect()
}

/// `across × down` cards from `(x, y)` on: a picture and four lines of text on
/// each, `line` the glyphs of one.
pub fn cards<'a>(
    out: &mut Vec<Record<'a>>,
    line: &'a [u8],
    (x, y): (i32, i32),
    (across, down): (i32, i32),
) {
    for i in 0..across * down {
        let (x, y) = (x + i % across * 128, y + i / across * 128);
        let card = rect(x + 6, y + 6, 116, 116);
        out.push(fill_rrect(card, [10 * FX; 2], [236, 238, 244, 255]));
        out.push(Record::Pixmap {
            id: 2,
            filter: vd::FILTER_NEAREST,
            src: vd::PRect {
                x: 0,
                y: 0,
                w: 31,
                h: 26,
            },
            dst: rect(x + 14, y + 14, 31, 26),
        });
        for n in 0..4 {
            let (x, y) = ((x + 14) * FX, (y + 60 + n * 16) * FX);
            let run = vd::Glyphs::new(4, [20, 24, 40, 255], x, y, line);
            out.push(Record::Glyphs(run.expect("whole entries")));
        }
    }
}

/// A page of what most have, on a `w × h` surface: an opaque ground, and on it
/// as many cards as fit, `line` the glyphs of a line of each.
pub fn page(line: &[u8], (w, h): (u16, u16)) -> Vec<Record<'_>> {
    let (w, h) = (w.into(), h.into());
    let mut out = vec![fill_rect(rect(0, 0, w, h), [250, 250, 252, 255])];
    cards(&mut out, line, (0, 0), (w / 128, h / 128));
    out
}

// ── The limits of a plain square ────────────────────────────────────────

/// A square on one side of a limit of the plain ones (`layout`).
pub struct Beside {
    pub what: &'static str,
    /// Where it is, in squares.
    pub at: (usize, usize),
    /// It is past the limit: no plain one.
    pub full: bool,
}

/// The surface of `limits`.
pub const LIMITS_ON: (u16, u16) = (400, 300);

/// A frame with a square on each side of every limit of the plain ones, no two
/// of them neighbours, on an opaque ground.
pub fn limits() -> (Made, Vec<Beside>) {
    let (w, h) = (i32::from(LIMITS_ON.0), i32::from(LIMITS_ON.1));
    let mut records = vec![fill_rect(rect(0, 0, w, h), [30, 90, 200, 255])];
    let mut squares = Vec::new();
    for n in 0.. {
        let at = (1 + n % 12 * 2, 1 + n / 12 * 2);
        let corner = [at.0, at.1].map(|v| (v * SQUARE as usize) as i32 * FX);
        let Some((what, full, drawn)) = limit(n, corner) else {
            break;
        };
        records.extend(drawn);
        squares.push(Beside { what, at, full });
    }
    (
        of("the limits of plain squares", LIMITS_ON, &records),
        squares,
    )
}

/// The `n`th square of `limits`, which begins at `x, y`: what is there, whether
/// that is past a limit, and what is drawn there over the ground.
fn limit(n: usize, [x, y]: [i32; 2]) -> Option<(&'static str, bool, Vec<Record<'static>>)> {
    const GLYPH: [u8; vd::GLYPH_ENTRY] = vd::glyph_entry(3, 0, 0);
    const fn end(offset: i32, colour: vd::Colour) -> [u8; vd::PAINT_STOP] {
        vd::stop_entry(&vd::Stop {
            offset,
            kind: vd::STOP_RGBA,
            index: 0,
            colour,
        })
    }
    static ENDS: [[u8; vd::PAINT_STOP]; 2] =
        [end(0, [250, 60, 20, 255]), end(ONE, [20, 90, 240, 90])];
    let at = |dx: i32, dy: i32, w: i32, h: i32| vd::Rect {
        x: x + dx,
        y: y + dy,
        w,
        h,
    };
    let ink = |i: i32| {
        [
            (40 * i) as u8,
            250 - (30 * i) as u8,
            90,
            100 + (12 * i) as u8,
        ]
    };
    // Boxes of whole pixels measure nothing; one with its sides between pixels
    // measures a shape, and a ring two.
    let boxes = |n: i32| -> Vec<_> {
        (0..n)
            .map(|i| fill_rect(at((1 + i) * FX, (9 - i) * FX, 5 * FX, 4 * FX), ink(i)))
            .collect()
    };
    let between = |n: i32| -> Vec<_> {
        (0..n)
            .map(|i| fill_rect(at(80 + 90 * i, 500 - 70 * i, 333, 290), ink(i)))
            .collect()
    };
    let ring = |inset: i32| Record::Border {
        rect: at(inset, inset + 7, 1000 - 2 * inset, 980 - 2 * inset),
        radii: vd::Radii([[220; 2]; 4]),
        widths: [70; 4],
        colours: [[250, 250, 80, 190]; 4],
        current: false,
        paint: false,
    };
    // A shape far larger than the square, whose first corner's arc crosses it.
    let corner = |radius: i32| {
        fill_rrect(
            at(-8785, -8771, 1000 * FX, 1000 * FX),
            [radius; 2],
            [240, 230, 20, 200],
        )
    };
    let picture = |filter: u8, dst: vd::Rect| Record::Pixmap {
        id: 0,
        filter,
        src: vd::PRect {
            x: 3,
            y: 2,
            w: 9,
            h: 7,
        },
        dst,
    };
    let stretched = picture(vd::FILTER_BILINEAR, at(FX, FX, 14 * FX, 11 * FX));
    let square = at(0, 0, SQUARE as i32 * FX, SQUARE as i32 * FX);
    let here = |records: Vec<Record<'static>>| {
        let mut out = vec![Record::Save, Record::ClipRect(square)];
        out.extend(records);
        out.push(Record::Restore);
        out
    };
    let within = |clip: vd::Rect, records: Vec<Record<'static>>| {
        let radii = vd::Radii([[250; 2]; 4]);
        let mut out = vec![Record::Save, Record::ClipRRect { rect: clip, radii }];
        out.extend(records);
        out.push(Record::Restore);
        out
    };
    // A gradient along one axis, on a box that begins nearly a square before
    // this one and ends as far behind it.
    let slope = |premultiplied: bool, [dx, dy]: [i32; 2]| {
        let line = vd::Geometry::Linear {
            x0: x,
            y0: y,
            x1: x + dx,
            y1: y + dy,
        };
        let paint = vd::Paint::new(
            vd::EXTEND_REFLECT,
            premultiplied,
            Transform::IDENTITY,
            line,
            ENDS.as_flattened(),
        );
        let ground = Record::FillRect {
            rect: at(-900, -900, 2700, 2700),
            colour: [0, 0, 0, 230],
            current: false,
            paint: true,
        };
        vec![Record::Paint(paint.expect("two stops")), ground]
    };
    let largest = PLAIN_RADIUS as i32;
    Some(match n {
        // The ground is the eighth.
        0 => ("eight items", false, boxes(7)),
        1 => ("nine items", true, boxes(8)),
        2 => ("four shapes", false, between(4)),
        3 => ("five shapes", true, between(5)),
        4 => ("two rings", false, vec![ring(30), ring(180)]),
        5 => {
            let shapes = [vec![ring(30), ring(180)], between(1)];
            ("two rings and a shape", true, shapes.concat())
        }
        6 => {
            let shapes = [between(3), vec![ring(30)]];
            ("three shapes and a ring", true, shapes.concat())
        }
        7 => {
            let over = fill_rect(at(-530, -530, 2100, 2100), [90, 0, 60, 100]);
            let shapes = [between(4), vec![over]];
            ("four shapes and one all over it", false, shapes.concat())
        }
        8 => ("the largest corner", false, here(vec![corner(largest)])),
        9 => ("a larger corner", true, here(vec![corner(largest + 1)])),
        10 => {
            let far = [
                fill_rect(at(-90_000, 300, 90_333, 90_000), ink(2)),
                fill_rrect(at(-90_000, -90_000, 90_900, 90_700), [120; 2], ink(5)),
                fill_rect(at(610, -90_000, 90_000, 90_410), ink(1)),
            ];
            ("edges far off", false, here(far.to_vec()))
        }
        11 => {
            let clip = at(-300, -300, 1624, 1624);
            ("inside a round clip", false, within(clip, between(2)))
        }
        12 => {
            let clip = at(100, 100, 800, 800);
            ("cut by a round clip", true, within(clip, boxes(1)))
        }
        13 => {
            let begin = Record::LayerBegin {
                bounds: at(128, 128, 640, 640),
                alpha: 150,
                kind: vd::LAYER_GROUP,
            };
            let group = [vec![begin], boxes(2), vec![Record::LayerEnd]];
            ("a group", true, group.concat())
        }
        14 => {
            let run = vd::Glyphs::new(4, [250, 240, 90, 222], x + 2 * FX, y + 14 * FX, &GLYPH);
            let run = Record::Glyphs(run.expect("whole entries"));
            ("a glyph", false, vec![run])
        }
        15 => {
            let records = vec![
                Record::Alpha(171),
                picture(vd::FILTER_NEAREST, at(4 * FX, 6 * FX, 9 * FX, 7 * FX)),
            ];
            ("a picture through an alpha", false, here(records))
        }
        16 => ("a stretched picture", true, vec![stretched]),
        17 => {
            let corners = fill_rrect(at(90, 70, 800, 850), [300, 120], ink(4));
            ("elliptical corners", true, vec![corners])
        }
        18 => {
            let covered = [
                boxes(9),
                vec![stretched, fill_rect(square, [200, 210, 220, 255])],
                boxes(1),
            ];
            ("a long list all covered", false, covered.concat())
        }
        19 => {
            let washed = [boxes(9), vec![fill_rect(square, [200, 210, 220, 254])]];
            ("a long list under a wash", true, washed.concat())
        }
        20 => {
            let shape = fill_rrect(at(-600, -600, 2200, 2200), [300, 120], ink(4));
            ("inside elliptical corners", false, vec![shape])
        }
        21 => ("a gradient across", false, slope(false, [700, 0])),
        22 => ("a gradient down", false, slope(true, [0, 700])),
        _ => return None,
    })
}

/// A stream of one frame on a `w × h` surface: what `draw` puts, with the
/// numbers and the resources of `seed`.
fn stream(name: String, seed: u64, (w, h): (u16, u16), draw: impl FnOnce(&mut Writer)) -> Made {
    let mut s = Writer {
        d: Draws(seed.wrapping_mul(0xD129_0DDB_53C4_3E49) | 1),
        out: Vec::new(),
        w: w.into(),
        h: h.into(),
    };
    s.put(&Record::Stream(vd::Stream {
        width: w,
        height: h,
        band_rows: 0,
        max_depth: LIMITS.max_depth,
        max_resources: LIMITS.max_resources,
        resource_bytes: LIMITS.resource_bytes,
        generation: 3,
    }));
    for (id, format, size) in PIXMAPS {
        let bytes = s.pixels(usize::from(size.0) * usize::from(size.1), format, id != 0);
        s.define(id, vd::RES_PIXMAP, format, size, &bytes);
    }
    for (id, format) in STRIKES {
        let bytes = strike(&mut s.d, format, GLYPHS);
        s.define(id, vd::RES_GLYPH_STRIKE, format, (0, 0), &bytes);
    }
    for id in PATHS {
        let bytes = s.path(id % 2 == 0);
        s.define(id, vd::RES_PATH, vd::PATH_FX, (0, 0), &bytes);
    }
    let pack = s.pack();
    s.put(&Record::ResRef(vd::ResRef {
        id: PACK,
        kind: vd::RES_PICTURE_PACK,
        format: 0,
        selector: 0,
        digest: sha256(&pack),
    }));
    let surfaces = INPUTS
        .map(|(w, h, format)| {
            let pixel = if format == vr::FORMAT_RGB565 {
                vd::PIXMAP_RGB565
            } else {
                vd::PIXMAP_RGBA8
            };
            let bytes = s.pixels(usize::from(w) * usize::from(h), pixel, true);
            (vr::Header::whole(w, h, format), bytes)
        })
        .into();
    let damage = vd::PRect { x: 0, y: 0, w, h };
    s.put(&Record::Frame {
        generation: 3,
        revision: 1,
        damage,
    });
    if s.d.one_in(2) {
        let rect = vd::Rect {
            x: 0,
            y: 0,
            w: s.w * FX,
            h: s.h * FX,
        };
        let colour = s.d.colour();
        s.put(&Record::FillRect {
            rect,
            colour,
            current: false,
            paint: false,
        });
    }
    draw(&mut s);
    s.put(&Record::Commit { revision: 1 });
    s.put(&Record::End);
    Made {
        name,
        stream: s.out,
        blobs: vec![pack],
        surfaces,
        rows: u16::MAX,
    }
}

impl Writer {
    fn put(&mut self, record: &Record<'_>) {
        let mut bytes = vec![0u8; vd::MAX_RECORD];
        let n = vd::write(&mut bytes, record)
            .unwrap_or_else(|| panic!("the contract admits {record:?}"));
        self.out.extend_from_slice(&bytes[..n]);
    }

    fn define(&mut self, id: u16, kind: u8, format: u8, (width, height): (u16, u16), bytes: &[u8]) {
        self.put(&Record::ResDef(vd::ResDef {
            id,
            kind,
            format,
            total_len: bytes.len() as u32,
            digest: sha256(bytes),
            width,
            height,
        }));
        for (i, part) in bytes.chunks(4096).enumerate() {
            self.put(&Record::ResData {
                id,
                offset: (i * 4096) as u32,
                bytes: part,
            });
        }
    }

    // ── What is drawn with ──────────────────────────────────────────────

    fn pixels(&mut self, n: usize, format: u8, clear: bool) -> Vec<u8> {
        if format == vd::PIXMAP_RGB565 {
            return (0..n * 2).map(|_| self.d.next() as u8).collect();
        }
        let mut one = || {
            let mut c = [0; 4].map(|_| self.d.level() as u8);
            if !clear {
                c[3] = 255;
            }
            c
        };
        (0..n).flat_map(|_| one()).collect()
    }

    fn point(&mut self) -> [i32; 2] {
        let far = self.d.one_in(12);
        let (lo, hi) = if far { (-90, 160) } else { (0, 60) };
        [self.d.fx(lo, hi), self.d.fx(lo, hi)]
    }

    /// A path of a few subpaths: polygons alone, or curves among them.
    fn path(&mut self, curves: bool) -> Vec<u8> {
        let mut commands = Vec::new();
        for _ in 0..self.d.within(1, 3) {
            commands.push(Command::Move(self.point()));
            for _ in 0..self.d.within(2, 7) {
                commands.push(match self.d.next() % 3 {
                    1 if curves => Command::Quad(self.point(), self.point()),
                    2 if curves => Command::Cubic(self.point(), self.point(), self.point()),
                    _ => Command::Line(self.point()),
                });
            }
            if self.d.one_in(2) {
                commands.push(Command::Close);
            }
        }
        let mut out = vec![0; path::encoded_len(&commands)];
        path::encode(&commands, &mut out).expect("the contract admits the path");
        out
    }

    /// A pack of two pictures: fills, strokes and a gradient, and the same in
    /// a group behind a clip.
    fn pack(&mut self) -> Vec<u8> {
        let paths = [self.path(true), self.path(false), self.path(true)];
        let paths = paths.each_ref().map(Vec::as_slice);
        let stops = self.stops(false);
        let paint = vd::Paint::new(
            vd::EXTEND_REFLECT,
            false,
            Transform::IDENTITY,
            vd::Geometry::Linear {
                x0: 0,
                y0: 5 * FX,
                x1: 30 * FX,
                y1: 20 * FX,
            },
            &stops,
        )
        .expect("whole stops");
        let mut gradient = vec![0; vd::PAINT_FIXED + stops.len()];
        vd::put_paint(&mut gradient, &paint);
        let gradients = [gradient.as_slice()];
        let first = pp::gradient_offset(&gradients, 0);
        let flat = [
            pp::Layer::fill(0, pp::MODE_NONZERO, self.d.colour()),
            pp::Layer::fill(1, pp::MODE_EVENODD, [0; 4]).gradient(vd::PAINT_LINEAR, first),
            pp::Layer::stroke(2, [0; 4], 150, vd::JOIN_ROUND, vd::CAP_ROUND, 4 << 8).current(),
        ];
        let grouped = [
            pp::Layer::group_begin(self.d.level() as u8),
            pp::Layer::fill(0, pp::MODE_NONZERO, self.d.colour()),
            pp::Layer::clip(1, vd::RULE_NONZERO),
            pp::Layer::fill(2, pp::MODE_EVENODD, self.d.colour()),
            pp::Layer::group_end(),
            pp::Layer::fill(1, pp::MODE_NONZERO, [0; 4]).current_alpha(90),
        ];
        let view_box = vd::Rect {
            x: 0,
            y: 0,
            w: 60 * FX,
            h: 60 * FX,
        };
        let pictures = [
            pp::Picture {
                view_box,
                layers: &flat,
            },
            pp::Picture {
                view_box,
                layers: &grouped,
            },
        ];
        let parts = pp::Parts {
            paths: &paths,
            pictures: &pictures,
            gradients: &gradients,
            ..pp::Parts::default()
        };
        let mut out = vec![0; pp::encoded_len_of(&parts)];
        let n = pp::write_with(&mut out, &parts).expect("the contract admits the pack");
        out.truncate(n);
        out
    }

    fn stops(&mut self, current: bool) -> Vec<u8> {
        let mut offset = self.d.within(-2000, 30_000);
        let mut out = Vec::new();
        for _ in 0..self.d.within(1, 5) {
            let mut colour = self.d.colour();
            let current = current && self.d.one_in(4);
            if current {
                colour = [0, 0, 0, colour[3]];
            }
            out.extend_from_slice(&vd::stop_entry(&vd::Stop {
                offset,
                kind: if current {
                    vd::STOP_CURRENT
                } else {
                    vd::STOP_RGBA
                },
                index: 0,
                colour,
            }));
            // Two at one offset now and then.
            offset += if self.d.one_in(5) {
                0
            } else {
                self.d.within(1, 30_000)
            };
        }
        out
    }

    // ── The records ─────────────────────────────────────────────────────

    fn content(&mut self, at: &mut At, items: i32) {
        for _ in 0..items {
            match self.d.next() % 36 {
                0..4 if at.depth < 5 => self.saved(*at),
                4..6 if at.depth < 5 && at.groups < 3 => self.group(*at),
                6..9 if at.depth < 5 && at.groups < 3 && at.masks < 2 => self.masked(*at),
                9 if at.depth < 5 && at.groups < 3 && !at.filter => self.filtered(*at),
                10 => {
                    let (dx, dy) = (self.d.fx(-9, 9), self.d.fx(-9, 9));
                    self.put(&Record::Translate { dx, dy });
                }
                11 => {
                    let alpha = self.d.level() as u8;
                    self.put(&Record::Alpha(alpha));
                }
                12 => {
                    let colour = self.d.colour();
                    self.put(&Record::CurrentColor(colour));
                }
                13..16 => {
                    self.paint();
                    at.paint = true;
                }
                _ => self.draw(*at),
            }
        }
    }

    /// SAVE, a clip or a matrix or both, some of the picture, RESTORE.
    fn saved(&mut self, mut at: At) {
        self.put(&Record::Save);
        at.depth += 1;
        if !at.matrix && self.d.one_in(3) {
            let linear = self.linear();
            let m = Transform {
                tx: self.d.fx(0, self.w),
                ty: self.d.fx(0, self.h),
                ..linear
            };
            self.put(&Record::Transform(m));
            at.matrix = true;
        }
        let mut rect = self.d.rect(self.w, self.h);
        (rect.w, rect.h) = (rect.w.max(30 * FX), rect.h.max(30 * FX));
        let room = at.clip_paths < 3;
        match self.d.next() % 5 {
            0 | 1 if room => {
                let clip = Record::ClipPath {
                    path: self.path_id(),
                    rule: self.d.next() as u8 % 2,
                    transform: self.placed(),
                };
                self.put(&clip);
                at.clip_paths += 1;
            }
            2 if !at.matrix => {
                let radii = self.radii();
                self.put(&Record::ClipRRect { rect, radii });
            }
            _ if !at.matrix || room => {
                self.put(&Record::ClipRect(rect));
                at.clip_paths += u8::from(at.matrix);
            }
            _ => {}
        }
        let items = self.d.within(1, 6);
        self.content(&mut at, items);
        self.put(&Record::Restore);
    }

    fn begin(&mut self, at: &mut At, kind: u8) {
        let mut bounds = self.d.rect(self.w, self.h);
        if self.d.one_in(3) {
            (bounds.x, bounds.y) = (0, 0);
            (bounds.w, bounds.h) = (self.w * FX, self.h * FX);
        }
        let alpha = self.d.level() as u8;
        self.put(&Record::LayerBegin {
            bounds,
            alpha,
            kind,
        });
        at.depth += 1;
        at.groups += 1;
    }

    fn group(&mut self, at: At) {
        let mut inner = at;
        self.begin(&mut inner, vd::LAYER_GROUP);
        let items = self.d.within(1, 6);
        self.content(&mut inner, items);
        self.put(&Record::LayerEnd);
    }

    /// A plain group on its own: what it lies on, what it is laid down through,
    /// and what lies on it. A clip path it sets lasts as long as it does.
    fn plain(&mut self) {
        let mut at = At::TOP;
        self.put(&Record::Save);
        at.depth += 1;
        for _ in 0..self.d.next() % 3 {
            let mut rect = self.d.rect(self.w, self.h);
            (rect.w, rect.h) = (rect.w.max(40 * FX), rect.h.max(40 * FX));
            let radii = self.radii();
            let clip = if self.d.one_in(3) {
                Record::ClipRect(rect)
            } else {
                Record::ClipRRect { rect, radii }
            };
            self.put(&clip);
        }
        if self.d.one_in(3) {
            let m = self.placed();
            self.put(&Record::Transform(m));
            at.matrix = true;
        }
        self.draw(at);
        let alpha = self.d.level() as u8;
        self.put(&Record::Alpha(alpha));
        let mut inner = at;
        self.begin(&mut inner, vd::LAYER_GROUP);
        let items = self.d.within(1, 8);
        self.content(&mut inner, items);
        if self.d.one_in(3) {
            let clip = Record::ClipPath {
                path: self.path_id(),
                rule: self.d.next() as u8 % 2,
                transform: self.placed(),
            };
            self.put(&clip);
            inner.clip_paths += 1;
            let items = self.d.within(1, 4);
            self.content(&mut inner, items);
        }
        self.put(&Record::LayerEnd);
        self.draw(at);
        self.put(&Record::Restore);
    }

    fn masked(&mut self, at: At) {
        let mut inner = At {
            masks: at.masks + 1,
            ..at
        };
        let kind = if self.d.one_in(2) {
            vd::LAYER_MASK_ALPHA
        } else {
            vd::LAYER_MASK_LUMINANCE
        };
        self.begin(&mut inner, kind);
        let items = self.d.within(1, 4);
        self.content(&mut inner, items);
        self.put(&Record::LayerEnd);
        self.group(At {
            masks: at.masks + 1,
            ..at
        });
    }

    /// A group that is faded, masked by a ramp and clipped to a small shape
    /// between pixels: along the clip's edge all three take a part of it, and
    /// the order they are rounded in shows.
    fn faded(&mut self) {
        let mut rect = self.d.rect(self.w, self.h);
        (rect.w, rect.h) = (self.d.fx(6, 40), self.d.fx(6, 40));
        let radii = self.radii();
        let ends = [0, 255].map(|alpha| {
            vd::stop_entry(&vd::Stop {
                offset: alpha * ONE / 255,
                kind: vd::STOP_RGBA,
                index: 0,
                colour: [255, 255, 255, alpha as u8],
            })
        });
        let ramp = vd::Paint::new(
            0,
            false,
            Transform::IDENTITY,
            vd::Geometry::Linear {
                x0: rect.x,
                y0: rect.y,
                x1: rect.x + rect.w,
                y1: rect.y + rect.h,
            },
            ends.as_flattened(),
        );
        let begin = |kind, alpha| Record::LayerBegin {
            bounds: rect,
            alpha,
            kind,
        };
        let fill = |colour, paint| Record::FillRect {
            rect,
            colour,
            current: false,
            paint,
        };
        self.put(&Record::Save);
        self.put(&Record::ClipRRect { rect, radii });
        self.put(&Record::Paint(ramp.expect("two stops")));
        self.put(&begin(vd::LAYER_MASK_ALPHA, 255));
        self.put(&fill([0, 0, 0, 255], true));
        self.put(&Record::LayerEnd);
        let alpha = self.d.within(1, 254) as u8;
        let [r, g, b, _] = self.d.colour();
        self.put(&begin(vd::LAYER_GROUP, alpha));
        self.put(&fill([r, g, b, 255], false));
        self.put(&Record::LayerEnd);
        self.put(&Record::Restore);
    }

    fn filtered(&mut self, at: At) {
        // One the consumer admits: several wide blurs together are not.
        let bytes = loop {
            let bytes = self.program();
            let program = filter::Program::parse(&bytes).expect("the contract admits the program");
            if program.reach() <= u32::from(LIMITS.filter_reach) {
                break bytes;
            }
        };
        let program = filter::Program::parse(&bytes).expect("it did above");
        self.put(&Record::Filter(program));
        let mut inner = At { filter: true, ..at };
        self.begin(&mut inner, vd::LAYER_FILTER);
        let items = self.d.within(1, 4);
        self.content(&mut inner, items);
        self.put(&Record::LayerEnd);
    }

    /// A program of a few primitives, each reading what the last one wrote.
    fn program(&mut self) -> Vec<u8> {
        let count = self.d.within(1, 4) as u8;
        let mut out = vec![0; filter::PROGRAM_MAX];
        let mut len = filter::put_head(&mut out, count).expect("room");
        for i in 0..count {
            let before = |d: &mut Draws| match d.next() % 4 {
                0 => filter::SOURCE_ALPHA,
                1 => filter::SOURCE_GRAPHIC,
                _ if i == 0 => filter::SOURCE_GRAPHIC,
                _ => (i - 1) % 2,
            };
            let input = before(&mut self.d);
            let second = before(&mut self.d);
            let pair = |a: i32, b: i32| [a.to_le_bytes(), b.to_le_bytes()].concat();
            let (op, params) = match self.d.next() % 8 {
                0 => {
                    let (x, y) = (self.d.within(0, 300), self.d.within(0, 300));
                    (filter::BLUR, pair(x, y))
                }
                1 => (filter::OFFSET, pair(self.d.fx(-6, 6), self.d.fx(-6, 6))),
                2 => {
                    let c = self.d.colour();
                    (filter::FLOOD, [c, [0; 4]].concat())
                }
                3 => {
                    let m: Vec<u8> = (0..20)
                        .flat_map(|k| {
                            let own = if k % 6 == 0 { ONE } else { 0 };
                            (own + self.d.within(-ONE / 3, ONE / 3)).to_le_bytes()
                        })
                        .collect();
                    (filter::COLOR_MATRIX, m)
                }
                4 => {
                    let rule = self.d.next() as u8 % (filter::XOR + 1);
                    (filter::COMPOSITE, [vec![rule], vec![0; 19]].concat())
                }
                5 => (filter::MERGE, vec![2, 0, 0, 0, input, second]),
                6 => {
                    let rule = self.d.next() as u8 % 2;
                    let (x, y) = (self.d.within(0, 3) as u8, self.d.within(0, 3) as u8);
                    (filter::MORPHOLOGY, vec![rule, 0, 0, 0, x, 0, y, 0])
                }
                _ => {
                    let mode = self.d.next() as u8 % filter::BLEND_COUNT;
                    (filter::BLEND, vec![mode, 0, 0, 0])
                }
            };
            let (input, second) = match op {
                filter::COMPOSITE | filter::BLEND => (input, second),
                filter::FLOOD | filter::MERGE => (0, 0),
                _ => (input, 0),
            };
            let mut within = vd::Rect {
                x: 0,
                y: 0,
                w: self.w * FX,
                h: self.h * FX,
            };
            if self.d.one_in(4) {
                within = self.d.rect(self.w, self.h);
            }
            let head = (op, input, second, i % 2);
            let linear = self.d.one_in(4);
            len += filter::put_primitive(&mut out[len..], head, linear, &within, &params)
                .unwrap_or_else(|| panic!("the contract admits {head:?}"));
        }
        out.truncate(len);
        out
    }

    fn paint(&mut self) {
        let stops = self.stops(true);
        let (w, h) = (self.w, self.h);
        let mut coordinate = |side: i32| match self.d.next() % 3 {
            0 => 0,
            1 => side * FX,
            _ => self.d.fx(-20, side + 20),
        };
        let (x0, y0) = (coordinate(w), coordinate(h));
        let (x1, y1) = (coordinate(w), coordinate(h));
        let geometry = match self.d.next() % 5 {
            // Down, across, and aslant.
            0 => vd::Geometry::Linear { x0, y0, x1: x0, y1 },
            1 => vd::Geometry::Linear { x0, y0, x1, y1: y0 },
            2 => vd::Geometry::Linear { x0, y0, x1, y1 },
            3 => vd::Geometry::Radial {
                cx0: x0,
                cy0: y0,
                r0: self.d.fx(0, 20),
                cx1: x1,
                cy1: y1,
                r1: self.d.fx(0, 90),
            },
            _ if self.d.one_in(2) => {
                let start = self.d.within(-ONE, ONE);
                vd::Geometry::Sweep {
                    cx: x0,
                    cy: y0,
                    start,
                    end: start + self.d.within(0, 2 * ONE),
                }
            }
            _ => {
                let (res, _, (tw, th)) = PIXMAPS[self.d.next() as usize % PIXMAPS.len()];
                let (x, y) = (
                    self.d.within(0, i32::from(tw) - 1) as u16,
                    self.d.within(0, i32::from(th) - 1) as u16,
                );
                vd::Geometry::Pattern {
                    res,
                    filter: self.d.next() as u8 % 2,
                    tile: vd::PRect {
                        x,
                        y,
                        w: self.d.within(1, i32::from(tw - x)) as u16,
                        h: self.d.within(1, i32::from(th - y)) as u16,
                    },
                }
            }
        };
        let stops: &[u8] = if matches!(geometry, vd::Geometry::Pattern { .. }) {
            &[]
        } else {
            &stops
        };
        let transform = self.placed();
        let extend = self.d.next() as u8 % 3;
        let premultiplied = self.d.one_in(2);
        let paint = vd::Paint::new(extend, premultiplied, transform, geometry, stops);
        self.put(&Record::Paint(paint.expect("whole stops")));
    }

    /// The linear part of a matrix: a scale, a turn, or both and a skew.
    fn linear(&mut self) -> Transform {
        let mut within = |lo: i32, hi: i32| self.d.within(lo, hi);
        let (a, b, c, d) = match within(0, 4) {
            0 => (within(ONE / 3, 2 * ONE), 0, 0, within(ONE / 3, 2 * ONE)),
            1 => (0, ONE, -ONE, 0),
            2 => (46341, 46341, -46341, 46341),
            3 => (-ONE, 0, 0, ONE),
            _ => (
                within(ONE / 2, ONE),
                within(-ONE / 2, ONE / 2),
                within(-ONE / 2, ONE / 2),
                within(ONE / 2, ONE),
            ),
        };
        Transform {
            a,
            b,
            c,
            d,
            tx: 0,
            ty: 0,
        }
    }

    /// Where a path or a paint lies: moved alone, one time in two.
    fn placed(&mut self) -> Transform {
        let (tx, ty) = (self.d.fx(-20, self.w), self.d.fx(-20, self.h));
        if self.d.one_in(2) {
            return Transform::at(tx, ty);
        }
        Transform {
            tx,
            ty,
            ..self.linear()
        }
    }

    fn path_id(&mut self) -> u16 {
        PATHS.start + self.d.next() as u16 % PATHS.len() as u16
    }

    /// Corners of one radius, of two, or none.
    fn radii(&mut self) -> vd::Radii {
        if self.d.one_in(2) {
            return self.d.radii();
        }
        let far = if self.d.one_in(5) { 900 } else { 40 };
        vd::Radii([0; 4].map(|_| [self.d.fx(0, far), self.d.fx(0, far)]))
    }

    /// A record's colour, and whether it takes the current one or the paint.
    fn colour(&mut self, at: At) -> (vd::Colour, bool, bool) {
        let colour = self.d.colour();
        match self.d.next() % 6 {
            0..3 if at.paint => ([0, 0, 0, colour[3]], false, true),
            3 => ([0; 4], true, false),
            _ => (colour, false, false),
        }
    }

    fn draw(&mut self, at: At) {
        let mut kind = self.d.next() % 20;
        if at.matrix && kind < 8 {
            // The kinds that no matrix but a translation places.
            kind += 8;
        }
        let rect = self.d.rect(self.w, self.h);
        let (colour, current, paint) = self.colour(at);
        match kind {
            0 | 1 => {
                let radii = self.radii();
                self.put(&Record::FillRRect {
                    rect,
                    radii,
                    colour,
                    current,
                    paint,
                });
            }
            2..5 => self.border(rect, at),
            5 => self.arc_band(at),
            6 | 7 => {
                let (res, _) = STRIKES[self.d.next() as usize % STRIKES.len()];
                let mut entries = Vec::new();
                for _ in 0..self.d.within(1, 20) {
                    entries.extend_from_slice(&vd::glyph_entry(
                        self.d.next() as u16 % GLYPHS,
                        self.d.within(-64, 1100) as i16,
                        self.d.within(-90, 90) as i16,
                    ));
                }
                let (x, y) = (self.d.fx(-20, self.w), self.d.fx(-10, self.h + 10));
                let mut run = vd::Glyphs::new(res, colour, x, y, &entries).expect("whole entries");
                (run.current, run.paint) = (current, paint);
                self.put(&Record::Glyphs(run));
            }
            8..11 => self.put(&Record::FillRect {
                rect,
                colour,
                current,
                paint,
            }),
            11 | 12 => {
                let (path, transform) = (self.path_id(), self.placed());
                let rule = self.d.next() as u8 % 2;
                self.put(&Record::FillPath {
                    path,
                    rule,
                    colour,
                    current,
                    paint,
                    transform,
                });
            }
            13 | 14 => self.stroke((colour, current, paint)),
            15 => {
                let radii = self.radii();
                let sigma = if self.d.one_in(3) { 0 } else { self.d.fx(0, 9) };
                let spread = if self.d.one_in(2) {
                    0
                } else {
                    self.d.fx(-6, 9)
                };
                let (colour, inset) = (self.d.colour(), self.d.one_in(3));
                self.put(&Record::ShadowRRect {
                    rect,
                    radii,
                    sigma,
                    spread,
                    colour,
                    inset,
                });
            }
            16 if !at.matrix || at.clip_paths < 3 => {
                let entry = self.d.next() % 2;
                // The second picture has a group and a clip of its own.
                let entry = if at.groups < 3 && at.clip_paths < 2 {
                    entry
                } else {
                    0
                };
                let current = self.d.one_in(2);
                self.put(&Record::Picture {
                    res: PACK,
                    entry,
                    dst: rect,
                    colour: if current { [0; 4] } else { colour },
                    current,
                });
            }
            _ => self.pixels_of(rect),
        }
    }

    fn border(&mut self, mut rect: vd::Rect, at: At) {
        (rect.w, rect.h) = (rect.w.max(10 * FX), rect.h.max(10 * FX));
        let radii = self.radii();
        let width = self.d.fx(0, 9);
        let same = self.d.one_in(2);
        let widths = [0; 4].map(|_| if same { width } else { self.d.fx(0, 9) });
        let (one, current, paint) = self.colour(at);
        let two = self.d.one_in(2) && !current;
        let colours = [0; 4].map(|_| {
            let c = self.d.colour();
            match (two, paint) {
                (false, _) => one,
                (true, true) => [0, 0, 0, c[3]],
                (true, false) => c,
            }
        });
        if self.d.one_in(2) {
            return self.put(&Record::Border {
                rect,
                radii,
                widths,
                colours,
                current,
                paint,
            });
        }
        let rules = [
            vd::CORNER_SPLIT,
            vd::CORNER_HORIZONTAL,
            vd::CORNER_VERTICAL,
            vd::CORNER_VERTICAL_FIRST,
        ];
        let corners = [0; 4].map(|_| rules[self.d.next() as usize % 4]);
        self.put(&Record::BorderSides(vd::BorderSides {
            rect,
            radii,
            widths,
            colours,
            corners,
            current,
            paint,
        }));
    }

    fn arc_band(&mut self, at: At) {
        let mut way = || {
            let (x, y) = vd::unit_circle(self.d.next() % 256);
            [x, y]
        };
        let (from, to) = (way(), way());
        let centre = [self.d.fx(-9, self.w), self.d.fx(-9, self.h)];
        let inner = [self.d.fx(0, 30), self.d.fx(0, 30)];
        let outer = inner.map(|r| r + self.d.fx(0, 14));
        let (colour, current, paint) = self.colour(at);
        self.put(&Record::FillArcBand(vd::ArcBand {
            centre,
            inner,
            outer,
            from,
            to,
            colour,
            current,
            paint,
        }));
    }

    fn stroke(&mut self, (colour, current, paint): (vd::Colour, bool, bool)) {
        let (path, transform) = (self.path_id(), self.placed());
        let (join, cap) = (self.d.next() as u8 % 3, self.d.next() as u8 % 3);
        let width = self.d.fx(0, 9);
        let miter_limit = (self.d.within(1, 8) << 8) as u16;
        if self.d.one_in(2) {
            return self.put(&Record::StrokePath {
                path,
                join,
                cap,
                colour,
                current,
                paint,
                transform,
                width,
                miter_limit,
            });
        }
        let lengths: Vec<u8> = (0..2 * self.d.within(1, 3))
            .flat_map(|_| self.d.fx(1, 12).to_le_bytes())
            .collect();
        let offset = self.d.fx(-9, 9);
        let mut dashed = vd::Dashed::new(
            path,
            join,
            cap,
            colour,
            transform,
            width,
            miter_limit,
            offset,
            &lengths,
        )
        .expect("whole lengths");
        (dashed.current, dashed.paint) = (current, paint);
        self.put(&Record::StrokePathDashed(dashed));
    }

    /// A pixmap or a surface, at its own size, at another, or far larger.
    fn pixels_of(&mut self, mut dst: vd::Rect) {
        let n = self.d.next() as usize % (PIXMAPS.len() + INPUTS.len());
        let (w, h) = match PIXMAPS.get(n) {
            Some((_, _, size)) => *size,
            None => {
                let (w, h, _) = INPUTS[n - PIXMAPS.len()];
                (w, h)
            }
        };
        let mut src = vd::PRect { x: 0, y: 0, w, h };
        if self.d.one_in(2) {
            src.x = self.d.within(0, i32::from(w) - 1) as u16;
            src.y = self.d.within(0, i32::from(h) - 1) as u16;
            src.w = self.d.within(1, i32::from(w - src.x)) as u16;
            src.h = self.d.within(1, i32::from(h - src.y)) as u16;
        }
        match self.d.next() % 5 {
            0 | 1 => (dst.w, dst.h) = (i32::from(src.w) * FX, i32::from(src.h) * FX),
            2 => {
                (dst.x, dst.w) = (self.d.fx(-900, 0), self.d.fx(900, 3000));
                (dst.y, dst.h) = (self.d.fx(-900, 0), self.d.fx(900, 3000));
            }
            _ => {}
        }
        let filter = self.d.next() as u8 % 3;
        match PIXMAPS.get(n) {
            Some((id, ..)) => self.put(&Record::Pixmap {
                id: *id,
                filter,
                src,
                dst,
            }),
            None => self.put(&Record::Surface {
                input: (n - PIXMAPS.len()) as u8,
                filter,
                src,
                dst,
            }),
        }
    }
}
