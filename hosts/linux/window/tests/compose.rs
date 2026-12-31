//! What a display's GPU puts together is what the processor would: scene after
//! scene, drawn at random, every byte.
//!
//! The processor's side is the display's own without a GPU, `Stage`, which
//! draws layers with the rasteriser. Under a GPU provider's picture, which it
//! does not show, it draws the layers alone, and the shared rule lays the
//! picture over them.
//!
//! Both sides go through all of the scenes as one display does, and in each a
//! layer and then the picture on top change by themselves: what either side
//! keeps from one to the next is held to the same bytes.
//!
//! A machine with no GPU that shares pictures skips. A run that names the
//! adapter it expects, `FLUXOR_GPU_ADAPTER=<part of its name or driver>`, skips
//! nothing.
//!
//! Run with:
//!   cargo test -p fluxor-provider-window --release \
//!     --target aarch64-unknown-linux-gnu --test compose -- --nocapture

#![allow(
    clippy::print_stderr,
    reason = "a suite that skips on a machine with no adapter says so on stderr"
)]

use fluxor_abi::contracts::gpu::{FORMAT_BGRA8_UNORM, FORMAT_RGBA8_UNORM};
use fluxor_abi::contracts::video_draw::{
    PRect, Rect, FILTER_AREA, FILTER_BILINEAR, FILTER_NEAREST,
};
use fluxor_abi::contracts::video_placement::Layer;
use fluxor_contracts::host_lane::link::Picture as Said;
use fluxor_gpu_picture::{choose, give, identity, instance, make, Identity, Shape, MEMORY_HINTS};
use fluxor_provider_window::display::{GPU_INPUTS, LAYERS};
use fluxor_provider_window::display_surface::Picture;
use fluxor_provider_window::frames::Gpu as _;
use fluxor_provider_window::stage::{Lie, Open, Over, Paired, Stage};
use fluxor_sdk::video::raster::rules;
use gpu::{checked, Gpu, Onto, Ready};
use wgpu::TextureFormat::{self, Bgra8Unorm, Rgba8Unorm};

/// The display's own, which its binary has.
#[allow(
    dead_code,
    reason = "a display does with it what no scene here asks for"
)]
#[path = "../src/gpu.rs"]
mod gpu;

/// How many scenes are drawn, and how many of them there are to a large one.
const SCENES: u64 = 120;
const TO_A_LARGE: u64 = 24;

/// All of a layer's picture, whatever its extent.
const ALL: PRect = PRect {
    x: 0,
    y: 0,
    w: u16::MAX,
    h: u16::MAX,
};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u32 {
        const STEP: u64 = 6_364_136_223_846_793_005;
        const ODD: u64 = 1_442_695_040_888_963_407;
        self.0 = self.0.wrapping_mul(STEP).wrapping_add(ODD);
        (self.0 >> 33) as u32
    }

    /// Below `n`, which is not 0.
    fn below(&mut self, n: u16) -> u16 {
        (self.next() % u32::from(n)) as u16
    }

    /// From 1 to `n`.
    fn up_to(&mut self, n: u16) -> u16 {
        1 + self.below(n)
    }

    fn within(&mut self, from: i32, to: i32) -> i32 {
        from + (self.next() % (to - from + 1) as u32) as i32
    }
}

/// Pixels as `pixels` and a layer's port bring them, `0xAARRGGBB`, no two
/// alike: patches of them clear, solid and in between.
fn noise([w, h]: [u16; 2], seed: u32) -> Vec<u32> {
    let pixel = |x: u32, y: u32| {
        let mut v = seed ^ (x << 16) ^ y;
        for _ in 0..2 {
            v = (v ^ (v >> 15)).wrapping_mul(0x2C1B_3C6D);
        }
        v ^= v >> 12;
        let alpha = match (x / 7 + y / 5) % 4 {
            0 => 0,
            1 => 255,
            _ => v >> 24,
        };
        (v & 0x00FF_FFFF) | (alpha << 24)
    };
    let (w, h) = (u32::from(w), u32::from(h));
    (0..h)
        .flat_map(|y| (0..w).map(move |x| pixel(x, y)))
        .collect()
}

/// `pixels` as a port brings them.
fn picture([width, height]: [u16; 2], pixels: &[u32]) -> Picture<'_> {
    Picture {
        width,
        height,
        pixels,
    }
}

/// Red, green, blue and alpha of a pixel.
fn parts(px: u32) -> [u32; 4] {
    let [b, g, r, a] = px.to_le_bytes().map(u32::from);
    [r, g, b, a]
}

/// A GPU provider's side: a device of its own.
struct Provider {
    device: wgpu::Device,
    queue: wgpu::Queue,
    identity: Identity,
}

/// Both sides of this host's GPU, or `None` when it has none that shares
/// pictures.
fn open() -> Option<(Gpu, Provider)> {
    let expected = std::env::var("FLUXOR_GPU_ADAPTER").ok();
    let found = instance()
        .and_then(|instance| choose(&instance))
        .and_then(|adapter| {
            let info = adapter.get_info();
            eprintln!("adapter {} via {}", info.name, info.driver);
            if let Some(want) = &expected {
                assert!(
                    info.name.contains(want.as_str()) || info.driver.contains(want.as_str()),
                    "FLUXOR_GPU_ADAPTER={want}, and the adapter is another"
                );
            }
            let identity = identity(&adapter).ok_or("it cannot share pictures")?;
            Ok((Gpu::open()?, adapter, identity))
        });
    let (gpu, adapter, identity) = match found {
        Ok(found) => found,
        Err(why) => {
            assert!(expected.is_none(), "FLUXOR_GPU_ADAPTER is set, but {why}");
            eprintln!("skipped: {why}");
            return None;
        }
    };
    let (device, queue) = pollster::block_on(adapter.request_device(&wgpu::DeviceDescriptor {
        required_limits: wgpu::Limits::downlevel_defaults().using_resolution(adapter.limits()),
        memory_hints: MEMORY_HINTS,
        ..Default::default()
    }))
    .expect("a second device");
    let provider = Provider {
        device,
        queue,
        identity,
    };
    Some((gpu, provider))
}

impl Provider {
    /// A picture of `pixels`, handed over and open in `gpu`.
    fn picture(
        &self,
        gpu: &Gpu,
        format: TextureFormat,
        [w, h]: [u16; 2],
        pixels: &[u32],
    ) -> Open<wgpu::Texture> {
        let (width, height) = (u32::from(w), u32::from(h));
        let shape = Shape {
            width,
            height,
            format,
        };
        let (made, memory, bytes) = make(&self.device, shape).expect("a picture to share");
        let bgra = format == Bgra8Unorm;
        let said = Said {
            slot: 0,
            width,
            height,
            format: if bgra {
                FORMAT_BGRA8_UNORM
            } else {
                FORMAT_RGBA8_UNORM
            },
            bytes,
            device: self.identity.device,
            driver: self.identity.driver,
        };
        let picture = gpu.open(&said, memory).expect("the display opens it");
        let texel = |px: &u32| {
            let [b, g, r, a] = px.to_le_bytes();
            if bgra {
                [b, g, r, a]
            } else {
                [r, g, b, a]
            }
        };
        let texels: Vec<u8> = pixels.iter().flat_map(texel).collect();
        let rows = wgpu::TexelCopyBufferLayout {
            offset: 0,
            bytes_per_row: Some(width * 4),
            rows_per_image: None,
        };
        let size = made.size();
        self.queue
            .write_texture(made.as_image_copy(), &texels, rows, size);
        let mut encoder = self.device.create_command_encoder(&Default::default());
        give(&mut encoder, &made);
        self.queue.submit([encoder.finish()]);
        self.device
            .poll(wgpu::PollType::Wait)
            .expect("the picture is filled");
        Open {
            picture,
            width: w,
            height: h,
        }
    }
}

/// How a picture comes to the display: `None`, as bytes; else in GPU memory, a
/// provider's, of this format.
type By = Option<TextureFormat>;

/// One display twice, put together by the GPU and by the processor.
struct Twice {
    gpu: Gpu,
    provider: Provider,
    /// The last pass, onto a picture of the suite's own.
    onto: Onto,
    stage: Stage,
    /// What the GPU inputs show.
    open: [Option<Open<wgpu::Texture>>; GPU_INPUTS],
    /// Has every picture as bytes, but for a provider's on top: it has a clear
    /// one in place of that.
    processor: Stage,
    /// The provider's picture on top, if it is one.
    frame: Option<Vec<u32>>,
    size: [u16; 2],
}

impl Twice {
    /// `None` when this host has no GPU that shares pictures.
    fn new() -> Option<Twice> {
        let (gpu, provider) = open()?;
        Some(Twice {
            onto: gpu.passes.onto(&gpu.device, Rgba8Unorm),
            gpu,
            provider,
            stage: Stage::on_gpu(true),
            open: [const { None }; GPU_INPUTS],
            processor: Stage::default(),
            frame: None,
            size: [0; 2],
        })
    }

    /// Give layer `input` another picture. Both sides say whether what shows is
    /// another for it.
    fn layer(&mut self, input: u8, by: By, size: [u16; 2], pixels: &[u32]) {
        let at = usize::from(input);
        let shows = self.processor.layer(at, picture(size, pixels));
        let provider = |format| self.provider.picture(&self.gpu, format, size, pixels);
        self.open[1 + at] = by.map(provider);
        let changed = match by {
            None => self.stage.layer(at, picture(size, pixels)),
            Some(_) => self.stage.places(at),
        };
        assert_eq!(changed, shows, "whether layer {input} shows");
    }

    /// Put another picture on top, over the layers of `set`; over those that
    /// are there without one.
    fn top(&mut self, by: By, size: [u16; 2], pixels: &[u32], set: Option<&[Layer]>) {
        self.size = size;
        let set = set.map(<[Layer]>::to_vec);
        let paired = |pixels: &[u32], set| Paired {
            picture: picture(size, pixels).into(),
            set,
        };
        let Some(format) = by else {
            self.frame = None;
            self.processor.pixels(paired(pixels, set.clone()));
            self.stage.pixels(paired(pixels, set));
            return;
        };
        let clear = vec![0; pixels.len()];
        self.processor.pixels(paired(&clear, set.clone()));
        let premultiplied = |&px: &u32| {
            let [r, g, b, a] = rules::premultiplied(parts(px));
            (a << 24) | (r << 16) | (g << 8) | b
        };
        let frame: Vec<u32> = pixels.iter().map(premultiplied).collect();
        self.stage.frame_on_top(set, size[0], size[1]);
        self.open[0] = Some(self.provider.picture(&self.gpu, format, size, &frame));
        self.frame = Some(frame);
    }

    /// Red, green, blue and alpha of what the processor shows.
    fn want(&self) -> Vec<[u8; 4]> {
        let shown = self.processor.picture().expect("a picture is on top");
        let opaque = |[r, g, b, _]: [u32; 4]| [r as u8, g as u8, b as u8, 255];
        let Some(frame) = &self.frame else {
            let shown = shown.pixels.iter();
            return shown.map(|&px| opaque(parts(px))).collect();
        };
        let both = shown.pixels.iter().zip(frame);
        both.map(|(&under, &top)| {
            let [r, g, b, _] = parts(under);
            opaque(rules::sampled([r, g, b, 255], parts(top)))
        })
        .collect()
    }

    /// Put together what shows, and hold every byte of it against what the
    /// processor shows: in the picture the display keeps, or, with a `scale`,
    /// in one of the suite's own that has so many pixels for each of the
    /// display's, each way, and a few more that stay black.
    fn check(&mut self, scale: Option<u32>, ways: &mut Ways, what: &str) {
        let want = self.want();
        let [w, h] = self.size.map(usize::from);
        let scene = self.stage.scene(&self.open).expect("a picture is on top");
        let lie = scene.lie(1);
        ways.count(&lie);
        let (got, [across, down], scale) = match scale {
            None => {
                self.gpu.compose(&scene).expect("it is put together");
                (self.gpu.composed().expect("it is read back"), [w, h], 1)
            }
            Some(scale) => {
                let (ready, _) = self.gpu.prepare(&scene, scale);
                ways.kept += lie.alone.iter().flatten().count() - ready.alone.len();
                let size = self.size.map(|v| u32::from(v) * scale + 3);
                let got = drawn(&self.gpu, &self.onto, &ready, size);
                (got, size.map(|v| v as usize), scale as usize)
            }
        };
        assert_eq!(got.len(), across * down * 4, "{what}");
        let pixel = |x: usize, y: usize| {
            let (x, y) = (x / scale, y / scale);
            if x < w && y < h {
                want[y * w + x]
            } else {
                [0, 0, 0, 255]
            }
        };
        let pixels = got.chunks_exact(4).enumerate();
        let mut wrong = pixels.filter(|(at, got)| *got != pixel(at % across, at / across));
        if let Some((at, got)) = wrong.next() {
            let (x, y) = (at % across, at / across);
            let layers: Vec<&Layer> = scene.layers.iter().map(|under| &under.layer).collect();
            panic!(
                "{what}, {w}x{h} at {scale}: {} pixels are wrong, the first at {x}, {y}: \
                 {got:?}, not {:?}; {layers:?}",
                wrong.count() + 1,
                pixel(x, y)
            );
        }
    }

    /// How many layers of what shows are to be drawn by themselves. `draw`: it
    /// is drawn then.
    fn alone(&mut self, draw: bool) -> usize {
        let scene = self.stage.scene(&self.open).expect("a picture is on top");
        let (ready, _) = self.gpu.prepare(&scene, 1);
        if draw {
            drawn(&self.gpu, &self.onto, &ready, self.size.map(u32::from));
        }
        ready.alone.len()
    }
}

/// The bytes of a picture of `width` x `height` that what is `ready` is drawn
/// onto.
fn drawn(gpu: &Gpu, onto: &Onto, ready: &Ready, [width, height]: [u32; 2]) -> Vec<u8> {
    let target = gpu.device.create_texture(&wgpu::TextureDescriptor {
        label: Some("a target"),
        size: wgpu::Extent3d {
            width,
            height,
            depth_or_array_layers: 1,
        },
        mip_level_count: 1,
        sample_count: 1,
        dimension: wgpu::TextureDimension::D2,
        format: Rgba8Unorm,
        usage: wgpu::TextureUsages::RENDER_ATTACHMENT | wgpu::TextureUsages::COPY_SRC,
        view_formats: &[],
    });
    let view = target.create_view(&Default::default());
    checked(&gpu.device, || {
        gpu.run(|encoder| gpu.draw(encoder, ready, onto, &view))?;
        gpu.pixels(&target, false)
    })
    .expect("it is drawn")
}

/// `v` pixels as `dst` counts.
fn fx(v: u16) -> i32 {
    i32::from(v) * 64
}

/// The whole of a `w` x `h` picture.
fn whole([w, h]: [u16; 2]) -> PRect {
    PRect { x: 0, y: 0, w, h }
}

/// A picture over the box `show`.
fn over(show: &PRect) -> Rect {
    Rect {
        x: fx(show.x),
        y: fx(show.y),
        w: fx(show.w),
        h: fx(show.h),
    }
}

/// A layer of a `sw` x `sh` picture somewhere on `w` x `h`, or past it: at its
/// own size, scaled a little or as far as a record can say, its corners square,
/// round, or rounder than the box.
fn layer(rng: &mut Rng, input: u8, [w, h]: [u16; 2], [sw, sh]: [u16; 2]) -> Layer {
    let show = match rng.below(6) {
        0 | 1 => whole([w, h]),
        // As a picture larger than this one placed it: some of it is on this
        // one, or none.
        2 => PRect {
            x: rng.below(w + w / 3 + 1),
            y: rng.below(h + h / 3 + 1),
            w: rng.up_to(w),
            h: rng.up_to(h),
        },
        _ => {
            let (x, y) = (rng.below(w), rng.below(h));
            PRect {
                x,
                y,
                w: rng.up_to(w - x),
                h: rng.up_to(h - y),
            }
        }
    };
    let src = match rng.below(3) {
        0 => PRect {
            x: rng.below(sw),
            y: rng.below(sh),
            w: rng.up_to(sw),
            h: rng.up_to(sh),
        },
        _ => ALL,
    };
    let (left, top) = (fx(show.x), fx(show.y));
    let dst = match rng.below(5) {
        0 => over(&show),
        // At its own size.
        1 => Rect {
            x: left,
            y: top,
            w: fx((sw - src.x).min(src.w)),
            h: fx((sh - src.y).min(src.h)),
        },
        // As far as it goes.
        2 => Rect {
            x: rng.within(-1 << 30, 1 << 20),
            y: rng.within(-1 << 30, 1 << 20),
            w: rng.within(1, i32::MAX - 1),
            h: rng.within(1, i32::MAX - 1),
        },
        _ => Rect {
            x: left - rng.within(0, 9000),
            y: top - rng.within(0, 9000),
            w: rng.within(1, 40_000),
            h: rng.within(1, 40_000),
        },
    };
    let radii = match rng.below(4) {
        0 | 1 => [0; 4],
        2 => [rng.below(40), rng.below(40), 0, rng.below(9)],
        _ => [
            rng.below(6000),
            rng.below(700),
            rng.below(6000),
            rng.below(300),
        ],
    };
    Layer {
        input,
        filter: rng.below(3) as u8,
        show,
        radii,
        dst,
        src,
    }
}

/// How a picture comes, a `share` of `of` in GPU memory, of either format.
fn by(rng: &mut Rng, share: u16, of: u16) -> By {
    let format = if rng.below(2) == 0 {
        Rgba8Unorm
    } else {
        Bgra8Unorm
    };
    (rng.below(of) < share).then_some(format)
}

/// What the scenes have asked for.
#[derive(Debug, Default)]
struct Ways {
    /// Layers read where they are, drawn by themselves with one sample a pixel
    /// and with several, and those that were there as they had been drawn.
    in_place: usize,
    one_point: usize,
    averaged: usize,
    kept: usize,
    /// Corners cut, and those of a radius that takes the shader's other rule.
    corners: usize,
    wide_corners: usize,
    /// Boxes partly and wholly past the picture.
    past: usize,
    off: usize,
    /// Pictures of one texel, and providers' of the format with blue first.
    one_texel: usize,
    bgra: usize,
}

impl Ways {
    fn count(&mut self, lie: &Lie) {
        for alone in &lie.alone {
            match alone {
                None => self.in_place += 1,
                Some(alone) if alone.samples == [1; 2] => self.one_point += 1,
                Some(_) => self.averaged += 1,
            }
        }
        self.corners += lie.corners.len();
        let wide = |corner: &&PRect| corner.w.max(corner.h) >= WIDE;
        self.wide_corners += lie.corners.iter().filter(wide).count();
    }
}

/// The least radius `covered` in `compose.wgsl` gives to `corner_large`.
const WIDE: u16 = 511;

#[test]
fn a_gpu_puts_together_what_the_processor_would() {
    let Some(mut twice) = Twice::new() else {
        return;
    };
    let mut ways = Ways::default();
    for scene in 0..SCENES {
        let mut rng = Rng(scene.wrapping_mul(0x9E37_79B9_7F4A_7C15) + 77);
        for _ in 0..4 {
            rng.next();
        }
        let large = scene % TO_A_LARGE == TO_A_LARGE - 1;
        let size = if large {
            [900 + rng.below(1100), 700 + rng.below(500)]
        } else {
            [rng.up_to(330), rng.up_to(260)]
        };

        let mut inputs: [u8; LAYERS] = std::array::from_fn(|n| n as u8);
        for n in 0..LAYERS {
            inputs.swap(n, n + usize::from(rng.below((LAYERS - n) as u16)));
        }
        let count = if large {
            rng.up_to(LAYERS as u16)
        } else {
            rng.below(LAYERS as u16 + 1)
        };
        let mut set = Vec::new();
        let mut sources = Vec::new();
        for &input in &inputs[..usize::from(count)] {
            let from = match rng.below(7) {
                0 => size,
                1 => [rng.up_to(1200), rng.up_to(900)],
                2 => [1; 2],
                _ => [rng.up_to(300), rng.up_to(300)],
            };
            set.push(layer(&mut rng, input, size, from));
            let by = by(&mut rng, 1, 3);
            twice.layer(input, by, from, &noise(from, rng.next()));
            sources.push((from, by));
            ways.one_texel += usize::from(from == [1; 2]);
            ways.bgra += usize::from(by == Some(Bgra8Unorm));
        }
        if let (true, Some(uppermost)) = (large, set.last_mut()) {
            uppermost.show = whole(size);
            uppermost.radii = [0; 4];
            uppermost.radii[usize::from(rng.below(4))] = WIDE + rng.below(700 - WIDE);
        }
        for PRect { x, y, w, h } in set.iter().map(|layer| layer.show) {
            if x >= size[0] || y >= size[1] {
                ways.off += 1;
            } else if x + w > size[0] || y + h > size[1] {
                ways.past += 1;
            }
        }
        let on_top = by(&mut rng, 1, 2);
        twice.top(on_top, size, &noise(size, rng.next()), Some(&set));
        twice.check(None, &mut ways, &format!("scene {scene}"));

        // One layer has another picture, more often than not one like the last.
        let one = (count != 0).then(|| usize::from(rng.below(count)));
        if let Some(one) = one {
            let (mut from, mut source) = sources[one];
            if rng.below(3) == 0 {
                from = [rng.up_to(300), rng.up_to(300)];
            }
            if rng.below(3) == 0 {
                source = by(&mut rng, 1, 2);
            }
            twice.layer(set[one].input, source, from, &noise(from, rng.next()));
            let what = format!("scene {scene}, another picture for layer {one}");
            twice.check(None, &mut ways, &what);
        }

        // Nothing under the picture on top changes.
        let mut scale = || if large { 1 } else { u32::from(rng.up_to(3)) };
        let scales = [scale(), scale()];
        let on_top = by(&mut rng, 1, 2);
        twice.top(on_top, size, &noise(size, rng.next()), None);
        let what = format!("scene {scene}, another picture on top");
        twice.check(Some(scales[0]), &mut ways, &what);

        // One layer lies otherwise, and has the picture it had.
        if let (Some(one), false) = (one, large) {
            let moved = &mut set[one];
            match rng.below(3) {
                0 => moved.dst.x += rng.within(-300, 300),
                1 => moved.filter = (moved.filter + 1) % 3,
                _ => {
                    moved.show.y += 1;
                    moved.dst.y += 64;
                }
            }
            twice.top(on_top, size, &noise(size, rng.next()), Some(&set));
            let what = format!("scene {scene}, layer {one} lies otherwise");
            twice.check(Some(scales[1]), &mut ways, &what);
        }
    }
    eprintln!("{SCENES} scenes: {ways:?}");
    let Ways {
        in_place,
        one_point,
        averaged,
        kept,
        corners,
        wide_corners,
        past,
        off,
        one_texel,
        bgra,
    } = ways;
    let all = [
        in_place,
        one_point,
        averaged,
        kept,
        corners,
        wide_corners,
        past,
        off,
        one_texel,
        bgra,
    ];
    assert!(all.iter().all(|&n| n != 0), "the scenes leave a way out");
}

/// Two opposite corners of a box may both have a pixel. It is cut by the first
/// of them, from the top left on clockwise.
#[test]
fn the_first_corner_that_has_a_pixel_cuts_it() {
    let Some(mut twice) = Twice::new() else {
        return;
    };
    const SOLID: u32 = 0xFF30_90F0;
    let size = [100; 2];
    let solid = vec![SOLID; 100 * 100];
    // The radii, and the pixel in the corner that is cut and in the one across
    // from it.
    let cases = [
        ([100, 0, 100, 0], 0, 100 * 100 - 1),
        ([0, 100, 0, 100], 99, 99 * 100),
    ];
    for (radii, cut, across) in cases {
        let layer = Layer {
            input: 0,
            filter: FILTER_NEAREST,
            show: whole(size),
            radii,
            dst: over(&whole(size)),
            src: ALL,
        };
        twice.layer(0, None, size, &solid);
        twice.top(None, size, &vec![0; solid.len()], Some(&[layer]));
        let want = twice.want();
        assert_eq!(want[cut], [0, 0, 0, 255], "{radii:?}");
        assert_eq!(want[across], [0x30, 0x90, 0xF0, 255], "{radii:?}");
        twice.check(None, &mut Ways::default(), &format!("{radii:?}"));
    }
}

/// A picture of `pixels` that comes with no layers hides those of a provider's
/// frame, and its own alpha is not used.
#[test]
fn a_picture_that_brings_no_layers_hides_them() {
    let Some((mut gpu, provider)) = open() else {
        return;
    };
    let size = [40, 30];
    let (under, on_top) = (noise(size, 1), noise(size, 2));
    let opaque = |pixels: &[u32]| -> Vec<u8> {
        let pixels = pixels.iter().map(|&px| parts(px));
        pixels
            .flat_map(|[r, g, b, _]| [r as u8, g as u8, b as u8, 255])
            .collect()
    };
    let layer = Layer {
        input: 0,
        filter: FILTER_NEAREST,
        show: whole(size),
        radii: [0; 4],
        dst: over(&whole(size)),
        src: ALL,
    };
    let mut open: [Option<Open<wgpu::Texture>>; GPU_INPUTS] = [const { None }; GPU_INPUTS];
    let clear = vec![0; under.len()];
    open[0] = Some(provider.picture(&gpu, Rgba8Unorm, size, &clear));

    let mut stage = Stage::on_gpu(false);
    stage.layer(0, picture(size, &under));
    stage.frame_on_top(Some(vec![layer]), size[0], size[1]);
    assert!(stage.places(0), "a frame lies over its layers");
    let scene = stage.scene(&open).expect("the frame");
    gpu.compose(&scene).expect("it is put together");
    let got = gpu.composed().expect("it is read back");
    assert!(got == opaque(&under), "the layer shows through the frame");

    stage.pixels(Paired {
        picture: picture(size, &on_top).into(),
        set: None,
    });
    assert!(!stage.places(0), "the picture hides the layer");
    assert!(!stage.layer(0, picture(size, &clear)), "and another of it");
    let scene = stage.scene(&open).expect("the picture");
    assert_eq!((scene.over, scene.layers.len()), (Over::Opaque, 0));
    gpu.compose(&scene).expect("it is put together");
    let got = gpu.composed().expect("it is read back");
    assert!(got == opaque(&on_top), "the picture alone shows");
}

/// A scaled layer is drawn by itself when its picture or how it is scaled is
/// another, or when what was made ready was not drawn, and else is there.
#[test]
fn a_scaled_layer_is_drawn_again_when_it_is_another() {
    let Some(mut twice) = Twice::new() else {
        return;
    };
    let (size, from) = ([90, 70], [50, 40]);
    let show = PRect {
        x: 4,
        y: 6,
        w: 60,
        h: 50,
    };
    let mut layer = Layer {
        input: 1,
        filter: FILTER_BILINEAR,
        show,
        radii: [0; 4],
        dst: over(&show),
        src: ALL,
    };
    twice.layer(1, None, from, &noise(from, 1));
    twice.top(None, size, &noise(size, 2), Some(&[layer]));
    assert_eq!(twice.alone(true), 1, "it is new");
    assert_eq!(twice.alone(true), 0, "nothing is another");
    twice.top(None, size, &noise(size, 3), None);
    assert_eq!(twice.alone(true), 0, "the picture on top is another");
    layer.show.x += 1;
    layer.dst.x += 64;
    twice.top(None, size, &noise(size, 3), Some(&[layer]));
    assert_eq!(twice.alone(true), 0, "it moved with its box");
    layer.dst.w += 64;
    twice.top(None, size, &noise(size, 3), Some(&[layer]));
    assert_eq!(twice.alone(true), 1, "it is wider");

    twice.layer(1, None, from, &noise(from, 4));
    assert_eq!(twice.alone(false), 1, "its picture is another");
    assert_eq!(twice.alone(true), 1, "what was ready was not drawn");
    assert_eq!(twice.alone(true), 0, "it was drawn");
    twice.gpu.forget();
    assert_eq!(twice.alone(true), 1, "what is on the GPU is not known");

    twice.layer(1, Some(Rgba8Unorm), from, &noise(from, 5));
    assert_eq!(twice.alone(true), 1, "its picture is a provider's");
    assert_eq!(twice.alone(true), 1, "which may be filled again");
}

/// A box that reaches past the picture, as one placed on a larger picture may,
/// is cut to it, its corners where they were. When its layer has another
/// picture, what of the box is on the picture is another and nothing else; when
/// nothing of it is, nothing.
#[test]
fn a_box_is_cut_to_the_picture() {
    const BEFORE: [u32; 1] = [0xFF10_2030];
    const AFTER: [u32; 1] = [0xFF40_5060];
    let size = [64; 2];
    let clear = vec![0; 64 * 64];
    // The box, and the columns and the rows of the picture that are in it.
    let cases = [
        ([32, 0, 64, 64], 32..64, 0..64),
        ([0, 32, 64, 64], 0..64, 32..64),
        ([40, 50, 90, 90], 40..64, 50..64),
        ([64, 0, 8, 8], 0..0, 0..0),
        ([0, 64, 8, 8], 0..0, 0..0),
        ([10, 90, 8, 8], 0..0, 0..0),
    ];
    for ([x, y, w, h], columns, rows) in cases {
        let show = PRect { x, y, w, h };
        let shows = !columns.is_empty();
        let paired = || Paired {
            picture: picture(size, &clear).into(),
            set: Some(vec![Layer {
                input: 0,
                filter: FILTER_NEAREST,
                show,
                // The bottom right corner, which is past the picture.
                radii: [0, 0, 16, 0],
                dst: over(&show),
                src: ALL,
            }]),
        };
        let mut processor = Stage::default();
        processor.layer(0, picture([1; 2], &BEFORE));
        processor.pixels(paired());
        let changed = processor.layer(0, picture([1; 2], &AFTER));
        assert_eq!(changed, shows, "{show:?}");
        let shown = processor.picture().expect("a picture is on top").pixels;
        for (at, &px) in shown.iter().enumerate() {
            let (x, y) = (at % 64, at / 64);
            let inside = columns.contains(&x) && rows.contains(&y);
            let want = if inside { AFTER[0] & 0x00FF_FFFF } else { 0 };
            assert_eq!(px, want, "{show:?} at {x}, {y}");
        }

        let mut stage = Stage::on_gpu(true);
        stage.pixels(paired());
        assert_eq!(stage.layer(0, picture([1; 2], &AFTER)), shows, "{show:?}");
        stage.frame_on_top(None, 64, 64);
        assert_eq!(stage.places(0), shows, "{show:?} under a frame");
        stage.frame_on_top(None, 128, 128);
        assert!(stage.places(0), "{show:?} under a larger frame");
    }
}

/// What a layer costs is by what it needs: one that is there texel for pixel is
/// read where it is, whatever its corners, by either filter and by the mean.
/// One that is not is drawn by itself, with one sample a pixel unless it is
/// shrunk by averaging.
#[test]
fn a_layer_at_its_own_size_is_read_where_it_is() {
    let show = PRect {
        x: 5,
        y: 3,
        w: 40,
        h: 30,
    };
    let pixels = vec![0xFF12_3456; 200 * 100];
    // The filter, the columns of the picture that are shown on the 40, and the
    // radius of the corners; then whether the layer is drawn by itself, and
    // whether with several samples a pixel.
    let cases = [
        (FILTER_NEAREST, 40, 0, None),
        (FILTER_BILINEAR, 40, 0, None),
        (FILTER_AREA, 40, 0, None),
        (FILTER_BILINEAR, 40, 6, None),
        (FILTER_NEAREST, 41, 0, Some(false)),
        (FILTER_BILINEAR, 20, 6, Some(false)),
        (FILTER_AREA, 20, 0, Some(false)),
        (FILTER_AREA, 80, 6, Some(true)),
        (FILTER_BILINEAR, 80, 0, Some(false)),
    ];
    for (filter, columns, radius, drawn) in cases {
        let layer = Layer {
            input: 2,
            filter,
            show,
            radii: [radius; 4],
            dst: over(&show),
            src: PRect {
                x: 7,
                y: 9,
                w: columns,
                h: 30,
            },
        };
        let mut stage = Stage::on_gpu(true);
        stage.layer(2, picture([200, 100], &pixels));
        stage.pixels(Paired {
            picture: picture([60, 50], &pixels[..60 * 50]).into(),
            set: Some(vec![layer]),
        });
        let open: [Option<Open<()>>; GPU_INPUTS] = [const { None }; GPU_INPUTS];
        let lie = stage.scene(&open).expect("a scene").lie(1);
        let what = format!("filter {filter}, {columns} columns, radius {radius}");
        let alone: Vec<Option<bool>> = lie
            .alone
            .iter()
            .map(|alone| alone.as_ref().map(|a| a.samples != [1; 2]))
            .collect();
        assert_eq!(alone, [drawn], "{what}");
        let corners = if radius == 0 { 0 } else { 4 };
        assert_eq!(lie.corners.len(), corners, "{what}");
        assert!(lie.corners.iter().all(|c| (c.w, c.h) == (radius, radius)));
    }
}
