//! What a group that fades in over a page costs a frame, beside the page alone:
//! the time the shader takes to draw it on this adapter, the time this
//! processor takes to write it, and the bytes of pictures that go up, for the
//! first frame and for each one after; and the time this processor takes to
//! draw the frame itself. What the group holds stays the same while it fades,
//! or is another in every frame.
//!
//! Nothing here is held to a figure. A run prints them, to be set beside those
//! of other code on the same machine, with nothing else at work on it:
//!
//!   cargo test --release --test native times_of_a_group -- \
//!     --ignored --nocapture

use super::*;
use fluxor_abi::contracts::video_draw::{self as vd, Record};
use fluxor_sdk::video::raster::atlas::{self, Lack, Picture, Shelf};
use fluxor_sdk::video::raster::Textures;
use std::time::{Duration, Instant};

/// No more pixels than the suite's textures hold.
const SURFACE: (u16, u16) = (1280, 704);
/// Rows of a band of the painter's.
const ROWS: u16 = 32;
/// Frames of a fade, each of another alpha.
const FRAMES: u8 = 16;
/// Drawings in a submission beside the first: what they add to its time, each,
/// is the time of one.
const MORE: u32 = 8;
const ROUNDS: usize = 25;

/// What fades in over the page.
#[derive(Clone, Copy, Debug)]
enum Over {
    Nothing,
    Card,
    Page,
}

/// The page, and `over` it at `alpha`, on a ground of `shade`.
fn page(over: Over, (alpha, shade): (u8, u8), line: &[u8]) -> Vec<Record<'_>> {
    let mut out = streams::page(line, SURFACE);
    let (at, grid) = match over {
        Over::Nothing => return out,
        Over::Card => ((448, 160), (3, 3)),
        Over::Page => ((0, 0), (10, 5)),
    };
    let bounds = streams::rect(at.0, at.1, grid.0 * 128, grid.1 * 128);
    out.push(Record::LayerBegin {
        bounds,
        alpha,
        kind: vd::LAYER_GROUP,
    });
    out.push(streams::fill_rect(bounds, [30, 34, shade, 255]));
    streams::cards(&mut out, line, at, grid);
    out.push(Record::LayerEnd);
    out
}

/// What a consumer's textures borrow, as many as `draw_raster` has.
struct Tables {
    texels: (Vec<Picture>, Vec<Shelf>),
    marks: (Vec<Picture>, Vec<Shelf>),
    stage: Vec<u8>,
    copies: Vec<atlas::Copy>,
}

impl Tables {
    fn new() -> Tables {
        let of = || (vec![Picture::EMPTY; 2048], vec![Shelf::EMPTY; 256]);
        Tables {
            texels: of(),
            marks: of(),
            stage: vec![0; 512 * 1024],
            copies: vec![atlas::Copy::EMPTY; 192],
        }
    }

    fn textures(&mut self) -> Textures<'_> {
        let of = atlas::Shelves::new;
        Textures::new(
            of(2048, 2, &mut self.texels.0, &mut self.texels.1).expect("a table"),
            of(2048, 1, &mut self.marks.0, &mut self.marks.1).expect("a table"),
            &mut self.stage,
            &mut self.copies,
        )
    }
}

/// What a scene is written in.
struct Buffers {
    records: Vec<u32>,
    squares: Vec<Square>,
    lists: Vec<u32>,
    bench: Vec<u8>,
}

impl Buffers {
    fn new() -> Buffers {
        let squares = Scene::<Shelves>::squares(SURFACE.0, SURFACE.1);
        Buffers {
            records: vec![1; RECORDS / 4],
            squares: vec![Square::EMPTY; squares],
            lists: vec![1; LISTS / 4],
            bench: vec![1; BENCH],
        }
    }

    /// Write `f` until it is whole, a stage of pictures at a time: how long
    /// that takes, and the bytes of pictures.
    fn write(
        &mut self,
        textures: &mut Textures<'_>,
        f: &mut frames::Frame<'_, '_, '_>,
    ) -> (Duration, usize) {
        let (mut up, began) = (0, Instant::now());
        loop {
            textures.begin();
            let mut scene = Scene::new(
                SURFACE,
                whole(SURFACE),
                &mut self.records,
                &mut self.squares,
                &mut self.bench,
                textures,
            )
            .expect("the region lies on the surface");
            f.replay(&mut scene);
            let made = scene.finish(&mut self.lists);
            up += textures.staged().len();
            match made {
                Ok(_) => return (began.elapsed(), up),
                Err(cause) => assert_eq!(textures.lack(), Lack::Stage, "{cause:?}"),
            }
        }
    }
}

/// How long the shader takes to draw `f` into `target`, time after time, the
/// shortest first.
fn drawn(p: &mut Provider, ids: &mut Ids, kit: &Kit, target: u64, f: &Written) -> Vec<Duration> {
    fill(p, ids, kit.records.to, &f.records);
    fill(p, ids, kit.lists.to, &f.lists);
    let colour = [ColourAttachment {
        load: LOAD_CLEAR,
        ..colour_attachment(target, OPAQUE_BLUE)
    }];
    let mut items = vec![0u8; 1024 * (1 + MORE as usize)];
    let mut took = |drawings: u32| {
        let mut n = 0;
        for _ in 0..drawings {
            let pass = pass_ext(&colour, DepthAttachment::default());
            n += item_begin_pass_ext(&mut items[n..], &pass).unwrap();
            n += kit.drawings(&mut items[n..], f);
            n += item_end_pass(&mut items[n..]).unwrap();
        }
        let began = Instant::now();
        submit(p, ids.next(), QUEUE_RASTER, &[], &items[..n]);
        let took = began.elapsed();
        p.release_settled(ids.next());
        took
    };
    took(1);
    let mut each: Vec<Duration> = (0..ROUNDS)
        .map(|_| {
            let one = took(1);
            took(1 + MORE).saturating_sub(one) / MORE
        })
        .collect();
    each.sort();
    each
}

/// How long this processor takes to draw `f` without a GPU, a band after
/// another on one thread, and to give its rows as RGBA8.
fn by_rows(f: &mut frames::Frame<'_, '_, '_>) -> Vec<Duration> {
    let (w, h) = SURFACE;
    let line = usize::from(w) * 4;
    let mut bytes = vec![0u8; Band::group_bytes(whole((w, ROWS)))];
    let mut out = vec![0u8; line * usize::from(h)];
    let mut took = || {
        let began = Instant::now();
        let bands = out.chunks_mut(line * usize::from(ROWS));
        for (y, rows) in (0..h).step_by(ROWS.into()).zip(bands) {
            let region = PRect {
                x: 0,
                y,
                w,
                h: ROWS.min(h - y),
            };
            let mut band = Band::new(&mut bytes, region).expect("the band fits");
            band.clear();
            f.replay(&mut band);
            for (y, row) in (y..).zip(rows.chunks_exact_mut(line)) {
                band.row_rgba8(y.into(), row).expect("a row of the band");
            }
        }
        began.elapsed()
    };
    (0..ROUNDS).map(|_| took()).collect()
}

/// The least of `times` and the one in the middle, in milliseconds.
fn told(times: &mut [Duration]) -> String {
    times.sort();
    let ms = |d: Option<&Duration>| d.map_or(0.0, |d| d.as_secs_f64() * 1000.0);
    let (least, middle) = (ms(times.first()), ms(times.get(times.len() / 2)));
    format!("{middle:.2} ms (least {least:.2})")
}

#[test]
#[ignore = "prints times: run alone, with --release and the adapter named"]
fn times_of_a_group() {
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let adapter = p.inner.adapter().expect("it is live").0.to_string();
    let p = &mut p;
    let ids = &mut Ids(100);
    let kit = &mut Kit::new(p, ids);
    let desc = tex2d(
        SURFACE.0.into(),
        SURFACE.1.into(),
        FORMAT_RGBA8_UNORM,
        USAGE_RENDER_TARGET,
    );
    let texture = texture_of(p, ids.next(), &desc);
    let (size, rights) = (bytes_of(&desc), RIGHT_READ | RIGHT_WRITE);
    let target = view(p, ids.next(), texture, size, USAGE_RENDER_TARGET, rights);
    let line = streams::line();
    let mut buffers = Buffers::new();
    eprintln!("{adapter}, {} x {}", SURFACE.0, SURFACE.1);
    for (over, changes) in [
        (Over::Nothing, false),
        (Over::Card, false),
        (Over::Page, false),
        (Over::Card, true),
        (Over::Page, true),
    ] {
        let mut tables = Tables::new();
        let mut textures = tables.textures();
        let (mut first, mut written, mut up) = (None, Vec::new(), 0);
        for step in 0..FRAMES {
            let shade = if changes { step * 9 } else { 52 };
            let records = page(over, (40 + step * 12, shade), &line);
            let mut made = streams::of("a fade", SURFACE, &records);
            made.rows = ROWS;
            frames::each_frame(&made.given(), |mut f| {
                let (took, bytes) = buffers.write(&mut textures, &mut f);
                if first.is_none() {
                    // It brings the page's own pictures too.
                    first = Some((took, bytes));
                } else {
                    written.push(took);
                    up += bytes;
                }
                if step != FRAMES - 1 {
                    return;
                }
                let mut shelves = Shelves::default();
                let region = whole(SURFACE);
                let last = write(f.name.into(), SURFACE, region, None, &mut shelves, &mut f);
                kit.pictures(p, ids, &shelves);
                let mut drawn = drawn(p, ids, kit, target, &last);
                let (began, brought) = first.unwrap_or_default();
                let kept = if changes { "changing" } else { "the same" };
                eprintln!(
                    "{over:?}, {kept}: drawn in {}; {} of {} squares are plain, records {} KiB, \
                     lists {} KiB",
                    told(&mut drawn),
                    last.squares - last.full,
                    last.squares,
                    last.records.len() / 1024,
                    last.lists.len() / 1024,
                );
                eprintln!(
                    "    written in {}, {} KiB of pictures; the first in {}, {} KiB",
                    told(&mut written),
                    up / usize::from(FRAMES - 1) / 1024,
                    told(&mut [began]),
                    brought / 1024,
                );
                eprintln!(
                    "    without the GPU, drawn by this processor in {}",
                    told(&mut by_rows(&mut f)),
                );
            });
        }
    }
}
