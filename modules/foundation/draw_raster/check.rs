//! What the GPU is asked to draw before it is trusted with a frame: a small
//! picture that reaches every part of the shader. It is read back and held to
//! what the processor draws. A driver whose arithmetic, or whose reading of a
//! texture, gives another byte anywhere in it draws nothing here.
//!
//! The shader has two forms, and each square of the picture is drawn by one.
//! The bottom row of squares is of plain ones, for the light form; every other
//! square has something in it that only the full form draws.
//!
//! For an instance whose display shows the raster inputs the picture has holes
//! in it, and its pixels begin clear, as its frames' do.

use super::*;
use abi::contracts::glyph_pack as gp;
use fluxor_sdk::video::raster::layout::PLAIN_RADIUS;
use fluxor_sdk::video::raster::{Origin, Resources, Strike, Target};
use vd::path::{self, Command, Path};

/// The picture's extent.
pub const SIZE: (u16, u16) = (96, 80);

/// The operations it is drawn with beside those every build has.
const DRAWN: u64 = vd::OP_TRANSFORM
    | vd::OP_ALPHA
    | vd::OP_GRADIENT_LINEAR
    | vd::OP_SHADOW
    | vd::OP_ARC_BAND
    | vd::OP_BORDER_SIDES
    | vd::OP_FILTER_AREA
    | vd::OP_LAYER
    | vd::OP_MASK
    | vd::OP_CLIP_PATH;
const _: () = assert!(OPS & DRAWN == DRAWN);

/// Bytes with every bit in use.
const fn mixed<const N: usize>(step: usize) -> [u8; N] {
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = (i * step + i / 7 * 29) as u8;
        i += 1;
    }
    out
}

const PICTURE: (u16, u16) = (9, 7);
static TEXELS: [u8; 9 * 7 * 4] = mixed(37);

/// A strike of one glyph, `GLYPH` pixels, in `gp::FORMAT_A8`.
const GLYPH: (usize, usize) = (11, 10);
static STRIKE: [u8; 24 + 110] = strike();

const fn strike() -> [u8; 24 + 110] {
    let marks: [u8; 110] = mixed(53);
    let mut out = [0u8; 24 + 110];
    // The size, the count, and the code of the one glyph.
    out[0] = 12;
    out[4] = 1;
    // Its extent, how far from the pen it stands, and its first byte.
    out[12] = GLYPH.0 as u8;
    out[14] = GLYPH.1 as u8;
    out[18] = GLYPH.1 as u8;
    let mut i = 0;
    while i < marks.len() {
        out[24 + i] = marks[i];
        i += 1;
    }
    out
}

/// The stops of a gradient as a PAINT carries them, `BYTES` of them.
const fn stops<const N: usize, const BYTES: usize>(list: [(i32, vd::Colour); N]) -> [u8; BYTES] {
    let mut out = [0u8; BYTES];
    let mut i = 0;
    while i < N {
        let (offset, colour) = list[i];
        let entry = vd::stop_entry(&vd::Stop {
            offset,
            kind: vd::STOP_RGBA,
            index: 0,
            colour,
        });
        let mut k = 0;
        while k < vd::PAINT_STOP {
            out[i * vd::PAINT_STOP + k] = entry[k];
            k += 1;
        }
        i += 1;
    }
    out
}

/// Opaque all the way.
static DUSK: [u8; 2 * vd::PAINT_STOP] = stops([
    (0, [19, 41, 93, 255]),
    (vd::MATRIX_ONE, [231, 197, 118, 255]),
]);
/// Clear for a while about its middle.
static FADE: [u8; 4 * vd::PAINT_STOP] = stops([
    (0, [250, 90, 20, 255]),
    (vd::MATRIX_ONE * 2 / 5, [60, 200, 10, 0]),
    (vd::MATRIX_ONE * 3 / 5, [60, 200, 10, 0]),
    (vd::MATRIX_ONE, [30, 180, 240, 255]),
]);

/// Bytes of the one path: four commands of six points.
const PATH: usize = path::HEADER + 4 + 6 * path::POINT;

/// Stamps no stream's resources have: theirs count from 1.
const STAMP: u32 = u32::MAX;

struct Held<'a> {
    path: Option<Path<'a>>,
}

impl Resources for Held<'_> {
    fn strike(&self, _: u16) -> Option<Strike<'_>> {
        Some(Strike::parse(&STRIKE, gp::FORMAT_A8)?.stamped(STAMP))
    }

    fn pixmap(&self, _: u16) -> Option<Texels<'_>> {
        let texels = Texels::pixmap(&TEXELS, PICTURE.0, PICTURE.1, vd::PIXMAP_RGBA8)?;
        Some(texels.from_origin(Origin::Resource(STAMP)))
    }

    fn path(&self, _: u16) -> Option<Path<'_>> {
        self.path
    }
}

/// The first two rasters, which a display shows itself when they are `placed`.
/// None is ever drawn.
struct Shown {
    placed: bool,
}

impl Surfaces for Shown {
    fn surface(&self, _: u8) -> Option<Texels<'_>> {
        None
    }

    fn placed(&self) -> bool {
        self.placed
    }
}

/// Paint the picture on `target`. Each thing beyond the first few has a part of
/// the picture to itself, so that nothing drawn later hides a byte of it.
///
/// With `placed`, what lies under all the rest has holes cut in it first: what
/// follows is painted on clear, half-clear and opaque pixels.
pub fn draw<T: Target<OPS>>(painter: &mut Painter<'static, OPS>, target: &mut T, placed: bool) {
    let (w, h) = SIZE;
    painter.begin(vd::PRect { x: 0, y: 0, w, h });
    let commands = [
        Command::Move([130, 850]),
        Command::Quad([300, 20], [760, 90]),
        Command::Cubic([1500, 160], [1290, 990], [700, 800]),
        Command::Close,
    ];
    let mut bytes = [0u8; PATH];
    let len = path::encode(&commands, &mut bytes).unwrap_or(0);
    let held = Held {
        path: bytes.get(..len).and_then(Path::read),
    };
    let shown = Shown { placed };
    let mut apply = |record: &vd::Record<'_>| {
        if !painter.group_in_place(target, record) {
            painter.apply(target, record, &held, &shown);
        }
    };
    let rect = |x: i32, y: i32, w: i32, h: i32| vd::Rect { x, y, w, h };
    let round = |r: i32| vd::Radii([[r; 2]; 4]);
    let fill = |rect: vd::Rect, colour: vd::Colour| vd::Record::FillRect {
        rect,
        colour,
        current: false,
        paint: false,
    };
    let pixmap = |filter: u8, dst: vd::Rect| vd::Record::Pixmap {
        id: 0,
        filter,
        src: vd::PRect {
            x: 0,
            y: 0,
            w: PICTURE.0,
            h: PICTURE.1,
        },
        dst,
    };
    // One that is clear, and one in part through corners cut round.
    let holes = |[clear, part]: [vd::Rect; 2]| {
        let hole = |input: u8, dst: vd::Rect| vd::Record::Surface {
            input,
            filter: vd::FILTER_NEAREST,
            src: vd::PRect { x: 0, y: 0, w, h },
            dst,
        };
        [
            hole(0, clear),
            vd::Record::Save,
            vd::Record::ClipRRect {
                rect: part,
                radii: round(290),
            },
            vd::Record::Alpha(171),
            hole(1, part),
            vd::Record::Restore,
        ]
    };
    apply(&fill(rect(0, 0, 48 * 64, 20 * 64 + 13), [31, 97, 203, 255]));
    apply(&fill(rect(150, 77, 1717, 990), [240, 18, 77, 131]));
    if placed {
        let clear = rect(700, 200, 900, 1000);
        holes([clear, rect(1500, 100, 1100, 1111)])
            .iter()
            .for_each(&mut apply);
    }
    apply(&vd::Record::FillRRect {
        rect: rect(1203, 190, 1501, 1402),
        radii: vd::Radii([[611; 2], [90; 2], [700; 2], [0; 2]]),
        colour: [17, 200, 90, 190],
        current: false,
        paint: false,
    });
    apply(&vd::Record::Border {
        rect: rect(70, 900, 1300, 1090),
        radii: round(420),
        widths: [170; 4],
        colours: [[250, 240, 10, 222]; 4],
        current: false,
        paint: false,
    });
    apply(&vd::Record::BorderSides(vd::BorderSides {
        rect: rect(1500, 1000, 1400, 1000),
        radii: round(0),
        widths: [100, 210, 330, 90],
        colours: [
            [255, 0, 0, 255],
            [0, 255, 0, 140],
            [0, 0, 255, 255],
            [255, 255, 255, 70],
        ],
        corners: [
            vd::CORNER_SPLIT,
            vd::CORNER_HORIZONTAL,
            vd::CORNER_VERTICAL,
            vd::CORNER_VERTICAL_FIRST,
        ],
        current: false,
        paint: false,
    }));
    apply(&vd::Record::Save);
    apply(&vd::Record::ClipRRect {
        rect: rect(260, 300, 2500, 1500),
        radii: round(500),
    });
    apply(&vd::Record::Alpha(171));
    apply(&pixmap(vd::FILTER_BILINEAR, rect(300, 330, 1333, 700)));
    apply(&pixmap(vd::FILTER_NEAREST, rect(1700, 1100, 1000, 900)));
    apply(&vd::Record::Restore);
    apply(&pixmap(
        vd::FILTER_NEAREST,
        rect(37 * 64, 64, 9 * 64, 7 * 64),
    ));
    // The glyph at the front of the strike, twice: its pen on a whole pixel,
    // and a part of one further on.
    let entries = [0, 0, 0, 0, 0, 0, 0, 0, 0x71, 1, 9, 0];
    for (x, y) in [(20 * 64, 15 * 64), (1345, 1831)] {
        if let Some(run) = vd::Glyphs::new(0, [250, 250, 250, 201], x, y, &entries) {
            apply(&vd::Record::Glyphs(run));
        }
    }

    // The rest of it in cells of 24 by 16 pixels: `[2, 0]` is the third from
    // the left in the top row.
    let at = |[column, row]: [i32; 2]| vd::Transform::at(column * 24 * 64, row * 16 * 64);
    let cell = |of: [i32; 2], x: i32, y: i32, w: i32, h: i32| {
        let from = at(of);
        rect(from.tx + x, from.ty + y, w, h)
    };
    // And the bottom row in its squares, from the left.
    let square = |n: i32, x: i32, y: i32, w: i32, h: i32| rect(n * 1024 + x, 4096 + y, w, h);
    let gradient = |premultiplied: bool, [x0, y0, x1, y1]: [i32; 4], stops: &'static [u8]| {
        let line = vd::Geometry::Linear { x0, y0, x1, y1 };
        let transform = vd::Transform::IDENTITY;
        vd::Paint::new(vd::EXTEND_REFLECT, premultiplied, transform, line, stops)
    };
    let toned = |rect: vd::Rect, alpha: u8| vd::Record::FillRect {
        rect,
        colour: [0, 0, 0, alpha],
        current: false,
        paint: true,
    };
    let group = |bounds: vd::Rect, alpha: u8, kind: u8| vd::Record::LayerBegin {
        bounds,
        alpha,
        kind,
    };

    // On the right, on a gradient down: straight, its texels alike along a row.
    // Three of the plain squares have a strip of it, from inside the first on.
    if let Some(paint) = gradient(false, [0, 100, 0, 1900], &DUSK) {
        apply(&vd::Record::Paint(paint));
    }
    apply(&toned(rect(48 * 64, 0, 48 * 64, 32 * 64), 255));
    apply(&toned(square(3, 512, 640, 1792, 320), 99));
    if placed {
        let clear = rect(3571, 300, 900, 1500);
        holes([clear, rect(4881, 200, 900, 1600)])
            .iter()
            .for_each(&mut apply);
    }
    // Corners that are no circle: a shape's, both of a ring's, a clip's.
    apply(&vd::Record::FillRRect {
        rect: cell([2, 0], 75, 70, 1280, 830),
        radii: vd::Radii([[600, 300], [200, 410], [0, 0], [500, 350]]),
        colour: [220, 30, 90, 200],
        current: false,
        paint: false,
    });
    apply(&vd::Record::Border {
        rect: cell([3, 0], 30, 45, 1440, 930),
        radii: vd::Radii([[560, 380], [350, 350], [420, 300], [0, 0]]),
        widths: [130, 200, 90, 260],
        colours: [
            [240, 60, 0, 255],
            [0, 90, 210, 160],
            [70, 250, 130, 255],
            [255, 255, 255, 90],
        ],
        current: false,
        paint: false,
    });
    apply(&vd::Record::Save);
    apply(&vd::Record::ClipRRect {
        rect: cell([2, 1], 17, 60, 1400, 880),
        radii: vd::Radii([[300, 420], [610, 330], [256, 256], [90, 200]]),
    });
    apply(&fill(cell([2, 1], 0, 0, 1536, 1024), [15, 120, 60, 230]));
    apply(&vd::Record::Restore);
    // A clip that is a path.
    apply(&vd::Record::Save);
    apply(&vd::Record::ClipPath {
        path: 0,
        rule: vd::RULE_NONZERO,
        transform: at([3, 1]),
    });
    apply(&fill(cell([3, 1], 100, 0, 1300, 1024), [250, 220, 40, 210]));
    apply(&vd::Record::Restore);

    // Below, on a gradient across: premultiplied, its texels alike along a
    // column, and clear about the middle, where what is under it stays. That is
    // a stretched picture, for which every square there is the full form's. All
    // the plain squares but the last are on one too, which begins above them.
    let below = rect(0, 32 * 64, 96 * 64, 32 * 64);
    apply(&fill(below, [70, 60, 140, 255]));
    apply(&pixmap(vd::FILTER_BILINEAR, below));
    if let Some(paint) = gradient(true, [300, 0, 5500, 0], &FADE) {
        apply(&vd::Record::Paint(paint));
    }
    apply(&toned(below, 230));
    apply(&toned(rect(0, 56 * 64, 80 * 64, 24 * 64), 180));
    if placed {
        // The first covers whole squares of the scene.
        let clear = rect(10 * 64, 32 * 64, 70 * 64, 16 * 64 + 9);
        holes([clear, rect(333, 50 * 64, 5400, 700)])
            .iter()
            .for_each(&mut apply);
    }
    // Texels of straight colours, and a border's sides in them, joined where
    // they meet.
    let sides = |rect: vd::Rect| vd::Record::Border {
        rect,
        radii: round(300),
        widths: [180; 4],
        colours: [255, 140, 220, 60].map(|alpha| [0, 0, 0, alpha]),
        current: false,
        paint: true,
    };
    if let Some(paint) = gradient(false, [0, 0, 1000, 700], &FADE) {
        apply(&vd::Record::Paint(paint));
    }
    apply(&sides(cell([2, 2], 40, 50, 1430, 900)));
    apply(&toned(cell([2, 2], 420, 380, 600, 250), 200));
    // The same premultiplied, and one side laid after the other.
    if let Some(paint) = gradient(true, [0, 0, 1000, 700], &FADE) {
        apply(&vd::Record::Paint(paint));
    }
    apply(&sides(cell([3, 2], 40, 50, 1430, 900)));
    apply(&vd::Record::BorderSides(vd::BorderSides {
        rect: cell([0, 3], 50, 40, 1400, 910),
        radii: round(0),
        widths: [150, 260, 200, 320],
        colours: [255, 120, 230, 170].map(|alpha| [0, 0, 0, alpha]),
        corners: [
            vd::CORNER_SPLIT,
            vd::CORNER_VERTICAL_FIRST,
            vd::CORNER_HORIZONTAL,
            vd::CORNER_SPLIT,
        ],
        current: false,
        paint: true,
    }));
    // A path's marks with texels in them.
    apply(&vd::Record::FillPath {
        path: 0,
        rule: vd::RULE_EVENODD,
        colour: [0, 0, 0, 240],
        current: false,
        paint: true,
        transform: at([0, 2]),
    });
    // A group through a mask, which is a picture.
    apply(&group(
        cell([1, 2], 60, 70, 1400, 880),
        255,
        vd::LAYER_MASK_ALPHA,
    ));
    apply(&vd::Record::FillRRect {
        rect: cell([1, 2], 130, 150, 1210, 730),
        radii: round(340),
        colour: [255, 255, 255, 215],
        current: false,
        paint: false,
    });
    apply(&vd::Record::LayerEnd);
    apply(&group(cell([1, 2], 0, 0, 1536, 1024), 190, vd::LAYER_GROUP));
    apply(&fill(cell([1, 2], 0, 0, 1536, 1024), [200, 230, 40, 150]));
    apply(&fill(cell([1, 2], 500, 333, 700, 400), [90, 10, 160, 255]));
    apply(&vd::Record::LayerEnd);
    // One drawn in place, clear in part and through a rounded clip: it covers a
    // whole square of the scene, and holds a border and texels.
    apply(&vd::Record::Save);
    apply(&vd::Record::ClipRRect {
        rect: cell([1, 3], 90, 0, 1446, 1024),
        radii: round(300),
    });
    apply(&group(
        cell([1, 3], 30, 0, 1506, 1024),
        140,
        vd::LAYER_GROUP,
    ));
    apply(&fill(cell([1, 3], 210, 170, 380, 610), [10, 240, 200, 233]));
    apply(&vd::Record::Border {
        rect: cell([1, 3], 110, 40, 660, 300),
        radii: round(130),
        widths: [70; 4],
        colours: [[250, 120, 40, 170]; 4],
        current: false,
        paint: false,
    });
    apply(&pixmap(
        vd::FILTER_NEAREST,
        cell([1, 3], 3 * 64, 9 * 64, 9 * 64, 7 * 64),
    ));
    apply(&vd::Record::LayerEnd);
    apply(&vd::Record::Restore);
    // Marks of an arc and of a shadow.
    let ring = at([1, 3]);
    apply(&vd::Record::FillArcBand(vd::ArcBand {
        centre: [ring.tx + 1130, ring.ty + 500],
        inner: [120, 90],
        outer: [330, 400],
        from: [3, -4],
        to: [-5, 2],
        colour: [255, 240, 230, 205],
        current: false,
        paint: false,
    }));
    apply(&vd::Record::ShadowRRect {
        rect: cell([3, 3], 290, 330, 300, 330),
        radii: round(90),
        sigma: 70,
        spread: 20,
        colour: [10, 10, 30, 220],
        inset: false,
    });
    // Pictures the processor samples: a turned one, and one it averages.
    apply(&vd::Record::Save);
    let turned = at([2, 3]);
    apply(&vd::Record::Transform(vd::Transform {
        a: 56_756,
        b: 32_768,
        c: -32_768,
        d: 56_756,
        tx: turned.tx + 330,
        ty: turned.ty + 40,
    }));
    apply(&pixmap(vd::FILTER_BILINEAR, rect(0, 0, 14 * 64, 7 * 64)));
    apply(&vd::Record::Restore);
    apply(&pixmap(vd::FILTER_AREA, cell([3, 3], 900, 300, 300, 230)));

    // The plain squares. As many items as one takes, and as many shapes: a
    // ring's two, corners of several radii, sides between pixels, and boxes over
    // them.
    apply(&vd::Record::Border {
        rect: square(0, 60, 40, 800, 900),
        radii: round(250),
        widths: [90; 4],
        colours: [[250, 200, 30, 210]; 4],
        current: false,
        paint: false,
    });
    apply(&vd::Record::FillRRect {
        rect: square(0, 333, 90, 610, 700),
        radii: vd::Radii([[200; 2], [77; 2], [300; 2], [0; 2]]),
        colour: [20, 90, 240, 150],
        current: false,
        paint: false,
    });
    apply(&fill(square(0, 45, 500, 900, 333), [230, 30, 160, 120]));
    for (n, colour) in (0..4).zip([
        [255, 0, 0, 99],
        [0, 255, 0, 71],
        [9, 80, 255, 130],
        [240; 4],
    ]) {
        let at = square(0, 64 * (1 + 3 * n), 64 * (10 - 3 * n), 64 * 4, 64 * 5);
        apply(&fill(at, colour));
    }
    // Marks, and texels one to a pixel through an alpha.
    if let Some(run) = vd::Glyphs::new(0, [250, 240, 90, 222], 17 * 64, 76 * 64, &entries) {
        apply(&vd::Record::Glyphs(run));
    }
    apply(&vd::Record::Save);
    apply(&vd::Record::Alpha(171));
    apply(&pixmap(
        vd::FILTER_NEAREST,
        square(1, 4 * 64, 6 * 64, 9 * 64, 7 * 64),
    ));
    // On the last, most of which has nothing under it.
    apply(&pixmap(
        vd::FILTER_NEAREST,
        square(5, 5 * 64, 5 * 64, 9 * 64, 7 * 64),
    ));
    apply(&vd::Record::Restore);
    apply(&vd::Record::FillRRect {
        rect: square(5, 70, 55, 850, 880),
        radii: round(330),
        colour: [20, 240, 130, 160],
        current: false,
        paint: false,
    });
    // Marks with straight texels in them.
    if let Some(paint) = gradient(false, [2200, 4200, 3400, 5000], &FADE) {
        apply(&vd::Record::Paint(paint));
    }
    apply(&vd::Record::FillPath {
        path: 0,
        rule: vd::RULE_EVENODD,
        colour: [0, 0, 0, 240],
        current: false,
        paint: true,
        transform: vd::Transform::at(2 * 1024, 4096),
    });
    // The largest corner there is in one, whose arc crosses the square, on a
    // shape that ends farther off than sixteen bits say.
    apply(&vd::Record::Save);
    apply(&vd::Record::ClipRect(square(4, 0, 0, 1024, 1024)));
    apply(&vd::Record::FillRRect {
        rect: rect(-4689, -4675, 1000 * 64, 1000 * 64),
        radii: round(PLAIN_RADIUS as i32),
        colour: [210, 160, 250, 190],
        current: false,
        paint: false,
    });
    apply(&vd::Record::Restore);
    // One that begins farther off than they say, and ends in its square.
    apply(&vd::Record::Save);
    apply(&vd::Record::ClipRect(square(3, 0, 0, 1024, 1024)));
    apply(&vd::Record::FillRRect {
        rect: square(3, -40_000, -40_000, 40_700, 40_800),
        radii: round(200),
        colour: [40, 30, 200, 120],
        current: false,
        paint: false,
    });
    apply(&vd::Record::Restore);
}
