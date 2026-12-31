//! Whole frames of the rasteriser's shader on the device, against the same
//! frames drawn along rows by this processor.
//!
//! `fluxor_sdk::video::raster` writes a frame as records (`Scene`) or draws it
//! (`Band`) from one painter. The shader that reads the records is the pixel
//! rules translated with `shared.wgsl`, and one of its two forms behind them,
//! as the build puts it together. Every pixel of random frames is held to the
//! band's, on any adapter: the items the shader has a rule of its own for,
//! whole frames and parts drawn over the frame before; and streams of every
//! operation. Both again on pixels that begin clear, with holes in them, in
//! each way such pixels are given. And streams of groups, which are drawn in
//! place, on all of those; a page; and squares on both sides of each limit of
//! the plain ones.
//!
//! Every frame is drawn twice: as `draw_raster` does, its plain squares by the
//! light form (`plain.wgsl`) and the others by the full one (`scene.wgsl`), and
//! all of it by the full one.

use super::scenes::{Draws, Shelves, World, SIDE};
use super::*;
use super::{frames, streams};
use fluxor_abi::contracts::video_draw::{PRect, OPS_ALL};
use fluxor_sdk::video::raster::layout::{LISTS_HEAD, SQUARE, SQUARE_FULL};
use fluxor_sdk::video::raster::scene::{Clear, Scene, Square, BENCH};
use fluxor_sdk::video::raster::{Band, Target};

#[path = "times.rs"]
mod times;

const RASTER: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../crates/fluxor-sdk/src/video/raster"
);

/// Bytes the records and the lists of one frame may take.
const RECORDS: usize = 256 * 1024;
const LISTS: usize = 256 * 1024;

/// A buffer with a view to fill it by and one to read it by.
struct Filled {
    to: u64,
    from: u64,
}

fn filled(p: &mut Provider, ids: &mut Ids, len: usize, usage: u32) -> Filled {
    let len = len as u64;
    let res = buffer(p, ids.next(), len, usage | USAGE_COPY_DST);
    let mut of = |usage: u32, rights: u32| view(p, ids.next(), res, len, usage, rights);
    let to = of(USAGE_COPY_DST, RIGHT_WRITE);
    let from = of(usage, RIGHT_READ | RIGHT_BIND);
    Filled { to, from }
}

/// Upload `bytes`, a request at a time, each fence released before the next.
fn fill(p: &mut Provider, ids: &mut Ids, view: u64, bytes: &[u8]) {
    let mut rec = vec![0u8; 40 * 1024];
    for (i, chunk) in bytes.chunks(32 * 1024).enumerate() {
        let corr = ids.next();
        let n = req_upload(&mut rec, corr, view, (i * 32 * 1024) as u64, chunk).unwrap();
        p.send(&rec[..n]);
        assert_ok(&p.drain(), corr, "upload");
    }
    p.release_settled(ids.next());
}

fn le_bytes(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}

/// A layered texture of `SIDE` a side: the view the shader reads it by, and
/// what it is filled through.
struct Layered {
    from: u64,
    to: u64,
    staging: Filled,
    across: usize,
}

fn texture(p: &mut Provider, ids: &mut Ids, format: u32, across: usize) -> Layered {
    let desc = TextureDesc {
        dimension: TEXTURE_DIM_2D_ARRAY,
        depth_or_layers: 2,
        ..tex2d(
            SIDE as u32,
            SIDE as u32,
            format,
            USAGE_TEXTURE_SAMPLE | USAGE_COPY_DST,
        )
    };
    let tex = texture_of(p, ids.next(), &desc);
    let mut of = |usage: u32, rights: u32| {
        let desc = TextureViewDesc {
            texture: tex,
            base_mip: 0,
            mip_count: 1,
            dimension: TEXTURE_DIM_2D_ARRAY,
            aspect: ASPECT_COLOUR,
            base_layer: 0,
            layer_count: 2,
            format,
            usage,
            rights,
        };
        texture_view_of(p, ids.next(), &desc)
    };
    let to = of(USAGE_COPY_DST, RIGHT_WRITE);
    let from = of(USAGE_TEXTURE_SAMPLE, RIGHT_READ | RIGHT_BIND);
    let staging = filled(p, ids, across * SIDE, USAGE_COPY_SRC);
    Layered {
        from,
        to,
        staging,
        across,
    }
}

/// Fill the first `rows` rows of `t` from `texels`.
fn picture(p: &mut Provider, ids: &mut Ids, t: &Layered, texels: &[u8], rows: usize) {
    if rows == 0 {
        return;
    }
    fill(p, ids, t.staging.to, &texels[..t.across * rows]);
    let mut items = [0u8; 256];
    let n = item_copy_buffer_texture(
        &mut items,
        &BufferCopy {
            view: t.staging.from,
            offset: 0,
            bytes_per_row: t.across as u32,
            rows_per_image: rows as u32,
        },
        &TextureCopy {
            view: t.to,
            aspect: ASPECT_COLOUR,
            ..TextureCopy::default()
        },
        &CopyExtent {
            width: SIDE as u32,
            height: rows as u32,
            depth_or_layers: 1,
        },
    )
    .unwrap();
    submit(p, ids.next(), QUEUE_RASTER, &[], &items[..n]);
    p.release_settled(ids.next());
}

/// A frame as the device is given it, and what it is to draw.
struct Written {
    name: String,
    surface: (u16, u16),
    region: PRect,
    /// How its pixels begin and are given.
    clear: Option<Clear>,
    squares: u32,
    /// Those of them that are no plain ones.
    full: u32,
    records: Vec<u8>,
    lists: Vec<u8>,
    /// The whole of it along rows, four bytes a pixel.
    rows: Vec<[u8; 4]>,
}

/// What `draw` paints, on a scene and on bands: once on each.
trait Paint {
    /// The most rows of a band it paints on.
    fn rows(&self) -> u16 {
        u16::MAX
    }

    fn scene(&mut self, scene: &mut Scene<'_, Shelves>);
    fn band(&mut self, band: &mut Band<'_>);
}

/// What `paint` draws both ways: opaque, or begun clear and given as `clear`
/// says.
fn write(
    name: String,
    surface: (u16, u16),
    region: PRect,
    clear: Option<Clear>,
    shelves: &mut Shelves,
    paint: &mut impl Paint,
) -> Written {
    let mut records = vec![0u32; RECORDS / 4];
    let mut squares = vec![Square::EMPTY; Scene::<Shelves>::squares(surface.0, surface.1)];
    let mut lists = vec![0u32; LISTS / 4];
    let mut bench = vec![0u8; BENCH];
    let scene = Scene::new(
        surface,
        region,
        &mut records,
        &mut squares,
        &mut bench,
        shelves,
    )
    .expect("the region lies on the surface");
    let mut scene = match clear {
        Some(answers) => scene.clear(answers),
        None => scene,
    };
    paint.scene(&mut scene);
    let extent = scene
        .finish(&mut lists)
        .unwrap_or_else(|cause| panic!("{name}: {cause:?}"));
    let mut rows = Vec::new();
    let mut row = vec![0u8; usize::from(surface.0) * 4];
    let each = paint.rows().min(surface.1);
    for y in (0..surface.1).step_by(each.into()) {
        let h = each.min(surface.1 - y);
        let region = PRect {
            y,
            h,
            ..whole(surface)
        };
        let mut bytes = vec![0u8; Band::group_bytes(region)];
        let mut band = match clear {
            Some(_) => Band::group(&mut bytes, region),
            None => Band::new(&mut bytes, region),
        }
        .expect("the band fits");
        paint.band(&mut band);
        for y in y..y + h {
            if clear == Some(Clear::Premultiplied) {
                row.copy_from_slice(band.row(y.into()).expect("a row of the band"));
            } else {
                band.row_rgba8(y.into(), &mut row)
                    .expect("a row of the band");
            }
            rows.extend(row.chunks_exact(4).map(|p| [p[0], p[1], p[2], p[3]]));
        }
    }
    Written {
        name,
        surface,
        region,
        clear,
        squares: extent.squares,
        full: extent.full,
        records: le_bytes(&records[..extent.records]),
        lists: le_bytes(&lists[..extent.lists]),
        rows,
    }
}

fn whole((w, h): (u16, u16)) -> PRect {
    PRect { x: 0, y: 0, w, h }
}

/// Frame `seed` of the random ones, with the holes of a number
/// (`frames::holes`) in it and another of the frames over those.
struct Items<'a> {
    world: &'a World,
    seed: u64,
    surface: (u16, u16),
    holes: Option<u32>,
}

impl Items<'_> {
    fn paint<T: Target<OPS_ALL>>(&self, target: &mut T) {
        self.world.draw(self.seed, self.surface, target);
        if let Some(n) = self.holes {
            frames::holes(n, self.surface, target);
            self.world.draw(self.seed + 60, self.surface, target);
        }
    }
}

impl Paint for Items<'_> {
    fn scene(&mut self, scene: &mut Scene<'_, Shelves>) {
        self.paint(scene);
    }

    fn band(&mut self, band: &mut Band<'_>) {
        self.paint(band);
    }
}

impl Paint for frames::Frame<'_, '_, '_> {
    fn rows(&self) -> u16 {
        self.rows
    }

    fn scene(&mut self, scene: &mut Scene<'_, Shelves>) {
        self.replay(scene);
    }

    fn band(&mut self, band: &mut Band<'_>) {
        self.replay(band);
    }
}

/// Extents whose last squares are cut, and one that is a single square.
const SURFACES: [(u16, u16); 3] = [(200, 150), (333, 97), (9, 16)];

/// Those of `streams::rare`.
const RARE: [(u16, u16); 5] = [(1030, 700), (400, 300), (1600, 450), (300, 120), (64, 1900)];

/// How a scene's pixels begin, and are given, and what the last line of the
/// light form says for each.
const GIVEN: [(Option<Clear>, &str); 3] = [
    (None, ""),
    (Some(Clear::Premultiplied), " | LISTS_CLEAR"),
    (Some(Clear::Straight), " | LISTS_CLEAR | LISTS_STRAIGHT"),
];

/// The shader and everything it draws with.
struct Kit {
    /// Its full form, and its light one for each of `GIVEN`.
    full: u64,
    light: [u64; 3],
    records: Filled,
    lists: Filled,
    texels: Layered,
    marks: Layered,
    /// To draw into, to read back, and the bytes of one: an extent each.
    targets: Vec<(u64, u64, usize)>,
    /// What each target holds: a part leaves the rest of the frame before.
    held: Vec<Vec<[u8; 4]>>,
}

impl Kit {
    fn new(p: &mut Provider, ids: &mut Ids) -> Kit {
        let parts = shader_rules::scene(RASTER.as_ref()).unwrap_or_else(|e| panic!("{e}"));
        let [(_, shared), (_, full), (_, light)] = parts;
        let align = p.inner.limits().min_align;
        let layered = texture_binding_arg(TEXTURE_DIM_2D_ARRAY, SAMPLE_UINT, false);
        let bindings = [
            binding(0, BIND_STORAGE, BIND_ACCESS_READ, 16, align),
            binding(1, BIND_STORAGE, BIND_ACCESS_READ, 16, align),
            binding(2, BIND_TEXTURE, BIND_ACCESS_READ, layered, 0),
            binding(3, BIND_TEXTURE, BIND_ACCESS_READ, layered, 0),
        ];
        let state = RasterState {
            topology: TOPOLOGY_TRIANGLE_STRIP,
            ..ext_state(FORMAT_RGBA8_UNORM, FORMAT_NONE)
        };
        let mut pipe = |form: &str, name: &str| {
            let text = format!("{shared}{form}");
            let program = raster_program(p, ids.next(), &text, &bindings);
            let began = std::time::Instant::now();
            let pipe = raster_of(p, ids.next(), program, &state);
            eprintln!("{name}: pipeline in {} ms", began.elapsed().as_millis());
            pipe
        };
        let full = pipe(&full, "the full form");
        let light = GIVEN.map(|(clear, terms)| {
            let form = format!("{light}const GIVEN: u32 = 0u{terms};\n");
            pipe(&form, &format!("the light form, {clear:?}"))
        });
        let target = |(w, h): (u16, u16)| {
            let desc = tex2d(
                w.into(),
                h.into(),
                FORMAT_RGBA8_UNORM,
                USAGE_RENDER_TARGET | USAGE_COPY_SRC | USAGE_MAP_READ,
            );
            let tex = texture_of(p, ids.next(), &desc);
            let size = bytes_of(&desc);
            let draw = view(
                p,
                ids.next(),
                tex,
                size,
                USAGE_RENDER_TARGET,
                RIGHT_READ | RIGHT_WRITE,
            );
            (draw, map_view(p, ids.next(), tex, size), size as usize)
        };
        let targets: Vec<_> = SURFACES.into_iter().chain(RARE).map(target).collect();
        Kit {
            full,
            light,
            records: filled(p, ids, RECORDS, USAGE_STORAGE),
            lists: filled(p, ids, LISTS, USAGE_STORAGE),
            texels: texture(p, ids, FORMAT_RGBA8_UINT, SIDE * 4),
            marks: texture(p, ids, FORMAT_R8_UINT, SIDE),
            targets,
            held: vec![Vec::new(); SURFACES.len() + RARE.len()],
        }
    }

    /// Fill the textures with what `shelves` holds.
    fn pictures(&mut self, p: &mut Provider, ids: &mut Ids, shelves: &Shelves) {
        let texels = &shelves.texels;
        let bytes: Vec<u8> = (texels.px.iter())
            .flat_map(|t| t.map(|v| v as u8))
            .collect();
        picture(p, ids, &self.texels, &bytes, texels.rows());
        let marks = &shelves.marks;
        let bytes: Vec<u8> = marks.px.iter().map(|v| *v as u8).collect();
        picture(p, ids, &self.marks, &bytes, marks.rows());
    }

    /// Write the items that draw `f` inside a pass: its plain squares by the
    /// light form and the others by the full one, each where there are any.
    fn drawings(&self, items: &mut [u8], f: &Written) -> usize {
        let light = GIVEN.iter().position(|(clear, _)| *clear == f.clear);
        let light = self.light[light.expect("a form for each")];
        let binds = [
            (0, self.records.from),
            (1, self.lists.from),
            (2, self.texels.from),
            (3, self.marks.from),
        ];
        let mut n = 0;
        for (pipeline, squares) in [(light, f.squares - f.full), (self.full, f.full)] {
            if squares != 0 {
                let set = BindSet {
                    pipeline,
                    bindings: &binds,
                    dynamic: &[],
                };
                let range = draw_range(&[], 4, f.squares);
                n += item_draw_ext(&mut items[n..], &set, &range).unwrap();
            }
        }
        n
    }

    /// Draw `f` on the device and hold the target to it: by both forms, and by
    /// the full one alone.
    fn hold(&mut self, p: &mut Provider, ids: &mut Ids, f: &Written) {
        fill(p, ids, self.records.to, &f.records);
        self.hold_by(p, ids, f, "by both forms");
        if f.full != f.squares {
            let mut lists = f.lists.clone();
            let starts = lists.chunks_exact_mut(4).skip(LISTS_HEAD as usize);
            for start in starts.take(f.squares as usize) {
                start[3] |= SQUARE_FULL.to_le_bytes()[3];
            }
            let by_one = Written {
                name: f.name.clone(),
                rows: f.rows.clone(),
                records: Vec::new(),
                full: f.squares,
                lists,
                ..*f
            };
            self.hold_by(p, ids, &by_one, "by the full form");
        }
    }

    /// Draw `f`, whose records are there, as its lists say.
    fn hold_by(&mut self, p: &mut Provider, ids: &mut Ids, f: &Written, how: &str) {
        let k = SURFACES.iter().chain(&RARE).position(|s| *s == f.surface);
        let k = k.expect("a target of each extent");
        let (draw, read, size) = self.targets[k];
        fill(p, ids, self.lists.to, &f.lists);
        let colour = [ColourAttachment {
            load: if (f.region.w, f.region.h) == f.surface {
                LOAD_CLEAR
            } else {
                LOAD_LOAD
            },
            ..colour_attachment(draw, OPAQUE_BLUE)
        }];
        let mut items = [0u8; 1024];
        let mut n = item_begin_pass_ext(&mut items, &pass_ext(&colour, DepthAttachment::default()))
            .unwrap();
        n += self.drawings(&mut items[n..], f);
        n += item_end_pass(&mut items[n..]).unwrap();
        submit(p, ids.next(), QUEUE_RASTER, &[], &items[..n]);
        let got = read_all(p, ids.next(), read, size);
        p.release_settled(ids.next());

        let held = &mut self.held[k];
        held.resize(f.rows.len(), [0; 4]);
        let width = usize::from(f.surface.0);
        let side = SQUARE as usize;
        let reached = |first: u16, long: u16| {
            let (first, end) = (usize::from(first), usize::from(first) + usize::from(long));
            first / side..end.div_ceil(side)
        };
        let across = reached(f.region.x, f.region.w);
        let down = reached(f.region.y, f.region.h);
        for (i, want) in f.rows.iter().enumerate() {
            let (x, y) = (i % width, i / width);
            if across.contains(&(x / side)) && down.contains(&(y / side)) {
                held[i] = *want;
            }
        }
        for (i, (got, want)) in got.chunks_exact(4).zip(&*held).enumerate() {
            let (x, y) = (i % width, i / width);
            assert_eq!(got, want, "{} {:?} {how}: {x},{y}", f.name, f.region);
        }
    }
}

/// A part of `surface`.
fn part(d: &mut Draws, (w, h): (u16, u16)) -> PRect {
    let (w, h) = (i32::from(w), i32::from(h));
    let (x, y) = (d.within(0, w - 1), d.within(0, h - 1));
    PRect {
        x: x as u16,
        y: y as u16,
        w: d.within(1, w - x) as u16,
        h: d.within(1, h - y) as u16,
    }
}

/// Hold the random frames of `seeds`, from 1 on; those whose pixels begin
/// `clear`, with holes.
fn hold_frames(
    p: &mut Provider,
    ids: &mut Ids,
    kit: &mut Kit,
    seeds: std::ops::RangeInclusive<u64>,
    clear: Option<Clear>,
) {
    // The frames, and the textures that hold what all of them draw with.
    let world = World::new();
    let mut shelves = Shelves::default();
    let frames: Vec<Written> = seeds
        .map(|seed| {
            let surface = SURFACES[seed as usize % SURFACES.len()];
            let mut d = Draws(seed);
            let region = if seed as usize <= SURFACES.len() || d.one_in(2) {
                whole(surface)
            } else {
                part(&mut d, surface)
            };
            let mut items = Items {
                world: &world,
                seed,
                surface,
                holes: clear.map(|_| seed as u32 * 4 + 15),
            };
            let name = format!("frame {seed}, {clear:?}");
            write(name, surface, region, clear, &mut shelves, &mut items)
        })
        .collect();
    kit.pictures(p, ids, &shelves);
    for f in &frames {
        kit.hold(p, ids, f);
    }
}

/// A stream of a seed, on a surface.
type Make = fn(u64, (u16, u16)) -> streams::Made;

/// Hold the random streams `make` makes of `seeds`; those whose pixels begin
/// `clear`, with a hole for each raster input.
fn hold_streams(
    p: &mut Provider,
    ids: &mut Ids,
    kit: &mut Kit,
    (make, seeds): (Make, std::ops::RangeInclusive<u64>),
    clear: Option<Clear>,
) {
    for seed in seeds {
        let surface = SURFACES[seed as usize % SURFACES.len()];
        let made = make(seed, surface);
        frames::each_frame(&made.given(), |mut f| {
            f.placed = clear.is_some();
            // A consumer's names are its own: so are its textures.
            let mut shelves = Shelves::default();
            let name = format!("{} frame {}, {clear:?}", f.name, f.number);
            let region = whole((f.width, f.height));
            let written = write(name, surface, region, clear, &mut shelves, &mut f);
            kit.pictures(p, ids, &shelves);
            kit.hold(p, ids, &written);
        });
    }
}

#[test]
fn the_shader_draws_random_frames_as_the_rows_do() {
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let p = &mut p;
    let ids = &mut Ids(100);
    let kit = &mut Kit::new(p, ids);
    hold_frames(p, ids, kit, 1..=120, None);
}

#[test]
fn the_shader_draws_random_streams_as_the_rows_do() {
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let p = &mut p;
    let ids = &mut Ids(100);
    let kit = &mut Kit::new(p, ids);
    hold_streams(p, ids, kit, (streams::made, 1..=80), None);
}

#[test]
fn the_shader_draws_groups_in_place_as_the_rows_do() {
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let p = &mut p;
    let ids = &mut Ids(100);
    let kit = &mut Kit::new(p, ids);
    for clear in [None, Some(Clear::Premultiplied), Some(Clear::Straight)] {
        hold_streams(p, ids, kit, (streams::groups, 1..=40), clear);
    }
}

/// Pixels that begin clear, given premultiplied as a band of a group holds
/// them, and straight as it gives them.
#[test]
fn the_shader_draws_clear_frames_as_the_rows_do() {
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let p = &mut p;
    let ids = &mut Ids(100);
    let kit = &mut Kit::new(p, ids);
    for clear in [Clear::Premultiplied, Clear::Straight].map(Some) {
        hold_frames(p, ids, kit, 1..=60, clear);
        hold_streams(p, ids, kit, (streams::made, 1..=40), clear);
    }
}

#[test]
fn the_shader_draws_what_random_streams_do_not_come_to_as_the_rows_do() {
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let p = &mut p;
    let ids = &mut Ids(100);
    let kit = &mut Kit::new(p, ids);
    for (made, _) in streams::rare().iter().filter(|(_, drawn)| *drawn) {
        frames::each_frame(&made.given(), |mut f| {
            let mut shelves = Shelves::default();
            let surface = (f.width, f.height);
            let region = whole(surface);
            let written = write(f.name.into(), surface, region, None, &mut shelves, &mut f);
            kit.pictures(p, ids, &shelves);
            kit.hold(p, ids, &written);
        });
    }
}

/// A page, all of it plain squares, and squares on both sides of each limit of
/// those.
#[test]
fn the_shader_draws_plain_squares_and_those_beside_them_as_the_rows_do() {
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let p = &mut p;
    let ids = &mut Ids(100);
    let kit = &mut Kit::new(p, ids);
    let line = streams::line();
    let surface = streams::LIMITS_ON;
    let page = streams::of("a page", surface, &streams::page(&line, surface));
    let (limits, _) = streams::limits();
    for (made, plain) in [(page, true), (limits, false)] {
        for (clear, _) in GIVEN {
            frames::each_frame(&made.given(), |mut f| {
                let mut shelves = Shelves::default();
                let name = format!("{}, {clear:?}", f.name);
                let region = whole(surface);
                let written = write(name, surface, region, clear, &mut shelves, &mut f);
                assert_eq!(written.full == 0, plain, "whether all of it is plain");
                kit.pictures(p, ids, &shelves);
                kit.hold(p, ids, &written);
            });
        }
    }
}
