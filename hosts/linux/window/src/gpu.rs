//! The GPU a display opens the pictures of its GPU providers on and puts
//! together what shows, through wgpu on Vulkan. What lies beneath wgpu, a
//! picture's memory and its change of hands, is `fluxor_gpu_picture`'s.
//!
//! What shows is put together in two steps, so that it can go to any target:
//! [`Gpu::prepare`] brings a scene's pictures and words to the GPU, and
//! [`Gpu::draw`] draws them, the last pass for the target's format: first each
//! layer that is scaled into a picture of its own, unless what it was drawn
//! from last is the same, then all of them in one pass, and in it, again, where
//! the corner of a layer is cut. The target here is a picture that is kept, for
//! the files. A window's is `screen`'s.

use std::num::NonZeroU64;
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use fluxor_abi::contracts::gpu::{FORMAT_BGRA8_UNORM, FORMAT_RGBA8_UNORM};
use fluxor_abi::contracts::video_draw::PRect;
use fluxor_contracts::host_lane::link::Picture;
use fluxor_gpu_picture::{Identity, Shape};
use fluxor_provider_window::display::{GPU_INPUTS, LAYERS};
use fluxor_provider_window::frames::{self, Fault};
use fluxor_provider_window::stage::{Image, Raster, Scene, PLACE_WORDS};

/// Puts together what a display shows: `compose.wgsl`, after the pixel rules
/// the build translates.
const COMPOSE: &str = include_str!(concat!(env!("OUT_DIR"), "/compose.wgsl"));

/// A picture that came as bytes, on the GPU.
struct Uploaded {
    stamp: u64,
    texture: wgpu::Texture,
}

/// What a layer is drawn into by itself, and what it is drawn from.
struct Drawn {
    texture: wgpu::Texture,
    /// Its picture's. `None` for a provider's, which is filled again without
    /// another texture.
    stamp: Option<u64>,
    /// As `stage::Alone` has them.
    samples: [u32; 2],
    taps: Vec<u32>,
    /// Whether it has been: a scene that is prepared may not be drawn.
    done: Arc<AtomicBool>,
}

impl Drawn {
    /// Whether the picture of `stamp` is in it, by these taps.
    fn has(&self, stamp: Option<u64>, samples: [u32; 2], taps: &[u32]) -> bool {
        stamp.is_some()
            && (self.stamp, self.samples) == (stamp, samples)
            && self.taps == taps
            && self.done.load(Ordering::Relaxed)
    }
}

/// A layer that is to be drawn by itself before all is put together.
pub struct Alone {
    /// Its place among the layers.
    at: u32,
    averaged: bool,
    /// Its picture, as `compose.wgsl` names it.
    source: wgpu::BindGroup,
    target: wgpu::TextureView,
    /// Its [`Drawn::done`].
    done: Arc<AtomicBool>,
}

/// A scene ready to be drawn.
pub struct Ready {
    /// Its words, and what is read of each picture when all is put together,
    /// as `compose.wgsl` names them.
    words: wgpu::BindGroup,
    pictures: wgpu::BindGroup,
    /// Those of its scaled layers that are not there as they were drawn last.
    pub alone: Vec<Alone>,
    /// All of it, and the parts of that in which the corner of a layer is cut,
    /// in pixels of the display's, each `scale` x `scale` of the target.
    whole: PRect,
    corners: Vec<PRect>,
    scale: u32,
    /// Its pictures that are providers', each this process's only while it is
    /// drawn from.
    shared: Vec<wgpu::Texture>,
}

/// The GPU, open.
pub struct Gpu {
    pub device: wgpu::Device,
    queue: wgpu::Queue,
    /// Why the device is lost, once it is. wgpu takes what it is given after
    /// that without an error.
    lost: Arc<OnceLock<String>>,
    identity: Identity,
    pub passes: Passes,
    /// The last pass, onto a target of [`KEPT`].
    onto_kept: Onto,
    /// In place of the picture of a layer that is not there.
    none: wgpu::TextureView,
    /// By the input, the pictures of the scene before that came as bytes.
    uploaded: [Option<Uploaded>; GPU_INPUTS],
    /// By the input under the picture on top, what its layer in the scene
    /// before was drawn into by itself.
    drawn: [Option<Drawn>; LAYERS],
    /// The words of the scene before.
    words: Option<(Vec<u32>, wgpu::Buffer)>,
    /// What was last put together, kept for the next of its size.
    composed: Option<wgpu::Texture>,
}

/// The format of what is kept for the files.
const KEPT: wgpu::TextureFormat = wgpu::TextureFormat::Rgba8Unorm;

impl Gpu {
    /// Open the GPU every Fluxor process of this host opens. An error says
    /// why it can open no picture of another process.
    pub fn open() -> Result<Gpu, String> {
        let instance = fluxor_gpu_picture::instance()?;
        Gpu::open_on(&fluxor_gpu_picture::choose(&instance)?)
    }

    /// The same on `adapter`, that GPU, for a window that has asked it more.
    pub fn open_on(adapter: &wgpu::Adapter) -> Result<Gpu, String> {
        let identity = fluxor_gpu_picture::identity(adapter).ok_or_else(|| {
            let info = adapter.get_info();
            format!("{} ({}) cannot share pictures", info.name, info.driver)
        })?;
        let limits = wgpu::Limits::downlevel_defaults().using_resolution(adapter.limits());
        let (device, queue) = pollster::block_on(adapter.request_device(&wgpu::DeviceDescriptor {
            label: Some("fluxor-window"),
            required_features: wgpu::Features::empty(),
            required_limits: limits,
            // The pictures' memory is their providers'. What it takes
            // itself is little.
            memory_hints: fluxor_gpu_picture::MEMORY_HINTS,
            trace: wgpu::Trace::Off,
        }))
        .map_err(|e| format!("device: {e}"))?;
        device.on_uncaptured_error(Box::new(|e| {
            fluxor_host_lane::error!("wgpu: {e}");
        }));
        let lost = Arc::new(OnceLock::new());
        let losing = Arc::clone(&lost);
        device.set_device_lost_callback(move |_, why| {
            let _ = losing.set(why);
        });
        device.push_error_scope(wgpu::ErrorFilter::Validation);
        let passes = Passes::new(&device);
        let onto_kept = passes.onto(&device, KEPT);
        let none = picture(&device, "none", 1, 1, wgpu::TextureUsages::TEXTURE_BINDING)
            .create_view(&Default::default());
        if let Some(e) = pollster::block_on(device.pop_error_scope()) {
            return Err(format!("wgpu: {e}"));
        }
        Ok(Gpu {
            device,
            queue,
            lost,
            identity,
            passes,
            onto_kept,
            none,
            uploaded: [const { None }; GPU_INPUTS],
            drawn: [const { None }; LAYERS],
            words: None,
            composed: None,
        })
    }

    /// Why the device is lost, once it is.
    pub fn lost(&self) -> Option<&str> {
        self.lost.get().map(String::as_str)
    }

    /// Something asked of it was not done: what is on the GPU may not be what
    /// was to be brought there.
    pub fn forget(&mut self) {
        self.uploaded = Default::default();
        self.drawn = Default::default();
        self.words = None;
    }

    /// Run what `record` writes, and wait for its end: nothing makes the
    /// provider's GPU work wait for this side's.
    pub fn run(&self, record: impl FnOnce(&mut wgpu::CommandEncoder)) -> Result<(), Fault> {
        let mut encoder = self.device.create_command_encoder(&Default::default());
        record(&mut encoder);
        self.queue.submit([encoder.finish()]);
        self.wait()
    }

    fn wait(&self) -> Result<(), Fault> {
        let ended = self.device.poll(wgpu::PollType::Wait);
        if let Some(why) = self.lost() {
            return Err(Fault::Gpu(format!("the GPU device is lost: {why}")));
        }
        ended
            .map(|_| ())
            .map_err(|e| Fault::Gpu(format!("the GPU did not end its work ({e:?})")))
    }

    /// The pixels of `texture`, four bytes each, rows top to bottom with
    /// nothing between them. `shared`: it is a provider's picture, which is
    /// this process's from a `take` to a `give`.
    pub fn pixels(&self, texture: &wgpu::Texture, shared: bool) -> Result<Vec<u8>, Fault> {
        let size = texture.size();
        let row = size.width * 4;
        // A copy's rows start at multiples of this.
        let pitch = row.next_multiple_of(wgpu::COPY_BYTES_PER_ROW_ALIGNMENT);
        let copy = self.device.create_buffer(&wgpu::BufferDescriptor {
            label: None,
            size: u64::from(pitch) * u64::from(size.height),
            usage: wgpu::BufferUsages::MAP_READ | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        self.run(|encoder| {
            if shared {
                fluxor_gpu_picture::take(encoder, texture);
            }
            encoder.copy_texture_to_buffer(
                texture.as_image_copy(),
                wgpu::TexelCopyBufferInfo {
                    buffer: &copy,
                    layout: wgpu::TexelCopyBufferLayout {
                        offset: 0,
                        bytes_per_row: Some(pitch),
                        rows_per_image: Some(size.height),
                    },
                },
                size,
            );
            if shared {
                fluxor_gpu_picture::give(encoder, texture);
            }
        })?;
        let (tell, told) = std::sync::mpsc::channel();
        copy.slice(..).map_async(wgpu::MapMode::Read, move |r| {
            let _ = tell.send(r);
        });
        self.wait()?;
        if !matches!(told.recv(), Ok(Ok(()))) {
            return Err(Fault::Gpu("what it copied cannot be read".into()));
        }
        // Out of the mapping at once: it may be slow to read by the byte.
        let rows = copy.slice(..).get_mapped_range().to_vec();
        Ok(rows
            .chunks_exact(pitch as usize)
            .flat_map(|r| &r[..row as usize])
            .copied()
            .collect())
    }

    /// Bring to the GPU what of `scene` is not there, for a target that has
    /// `scale` x `scale` pixels for each of the display's. Answers, with the
    /// scene ready, how many bytes of pictures went. One that was ready before
    /// is not to be drawn after this: they share what they are drawn from.
    pub fn prepare(&mut self, scene: &Scene<'_, wgpu::Texture>, scale: u32) -> (Ready, u64) {
        let mut before = std::mem::take(&mut self.uploaded);
        let mut bytes = 0;
        let mut shared = Vec::new();
        let layers = scene.layers.iter();
        let layers = layers.map(|l| (1 + usize::from(l.layer.input), &l.image));
        let mut views = Vec::with_capacity(GPU_INPUTS);
        for (k, image) in std::iter::once((0, &scene.top)).chain(layers) {
            views.push(match image {
                Image::Gpu(picture) => {
                    shared.push((*picture).clone());
                    picture.create_view(&Default::default())
                }
                Image::Raster(raster) => {
                    let known = before[k].take();
                    let (uploaded, went) = self.upload(raster, known);
                    bytes += went;
                    let view = uploaded.texture.create_view(&Default::default());
                    self.uploaded[k] = Some(uploaded);
                    view
                }
            });
        }

        let lie = scene.lie(scale);
        let known = self.words.take().filter(|(known, _)| *known == lie.words);
        let fresh = known.is_none();
        let (words, buffer) = known.unwrap_or_else(|| {
            let buffer = self.device.create_buffer(&wgpu::BufferDescriptor {
                label: Some("how the pictures lie"),
                size: lie.words.len() as u64 * 4,
                usage: wgpu::BufferUsages::UNIFORM
                    | wgpu::BufferUsages::STORAGE
                    | wgpu::BufferUsages::COPY_DST,
                mapped_at_creation: false,
            });
            let bytes: Vec<u8> = lie.words.iter().flat_map(|w| w.to_le_bytes()).collect();
            self.queue.write_buffer(&buffer, 0, &bytes);
            (lie.words, buffer)
        });
        if fresh || bytes != 0 {
            // V3D reads what is written in the submission that writes it too
            // early, so what was written goes ahead in one of its own.
            self.queue.submit([]);
        }

        let mut before = std::mem::take(&mut self.drawn);
        let mut alone = Vec::new();
        for (at, (how, under)) in (0u32..).zip(lie.alone.iter().zip(&scene.layers)) {
            let Some(how) = how else {
                continue;
            };
            let input = usize::from(under.layer.input);
            let (width, height) = (u32::from(how.width), u32::from(how.height));
            let stamp = match under.image {
                Image::Gpu(_) => None,
                Image::Raster(raster) => Some(raster.stamp),
            };
            let (samples, taps) = (how.samples, &words[how.taps.clone()]);
            let kept = before[input].take();
            let fits = kept.filter(|d| (d.texture.width(), d.texture.height()) == (width, height));
            let view = &mut views[1 + at as usize];
            let texture = match fits {
                Some(drawn) if drawn.has(stamp, samples, taps) => {
                    *view = drawn.texture.create_view(&Default::default());
                    self.drawn[input] = Some(drawn);
                    continue;
                }
                Some(drawn) => drawn.texture,
                None => {
                    let usage = wgpu::TextureUsages::RENDER_ATTACHMENT
                        | wgpu::TextureUsages::TEXTURE_BINDING;
                    picture(&self.device, "a layer by itself", width, height, usage)
                }
            };
            let target = texture.create_view(&Default::default());
            let source = pictures(&self.device, &self.passes.source, [&*view]);
            *view = target.clone();
            let done = Arc::new(AtomicBool::new(false));
            alone.push(Alone {
                at,
                averaged: samples != [1; 2],
                source,
                target,
                done: Arc::clone(&done),
            });
            self.drawn[input] = Some(Drawn {
                texture,
                stamp,
                samples,
                taps: taps.to_vec(),
                done,
            });
        }

        let read = views.iter().chain(std::iter::repeat(&self.none));
        let ready = Ready {
            words: self.passes.words(&self.device, &buffer),
            pictures: pictures(&self.device, &self.passes.shown, read.take(GPU_INPUTS)),
            alone,
            whole: PRect {
                x: 0,
                y: 0,
                w: scene.width,
                h: scene.height,
            },
            corners: lie.corners,
            scale,
            shared,
        };
        self.words = Some((words, buffer));
        (ready, bytes)
    }

    /// `raster` on the GPU, `known` what is there of its input, and how many
    /// bytes went for it.
    fn upload(&self, raster: &Raster<'_>, known: Option<Uploaded>) -> (Uploaded, u64) {
        let (width, height) = (u32::from(raster.width), u32::from(raster.height));
        let texture = match known {
            Some(known) if known.stamp == raster.stamp => return (known, 0),
            Some(Uploaded { texture, .. })
                if (texture.width(), texture.height()) == (width, height) =>
            {
                texture
            }
            _ => {
                let usage = wgpu::TextureUsages::TEXTURE_BINDING | wgpu::TextureUsages::COPY_DST;
                picture(&self.device, "a picture of bytes", width, height, usage)
            }
        };
        self.queue.write_texture(
            texture.as_image_copy(),
            raster.pixels,
            wgpu::TexelCopyBufferLayout {
                offset: 0,
                bytes_per_row: Some(width * 4),
                rows_per_image: Some(height),
            },
            texture.size(),
        );
        let stamp = raster.stamp;
        (Uploaded { stamp, texture }, raster.pixels.len() as u64)
    }

    /// Draw what is `ready` onto `target`, from its top left corner on, by
    /// `onto`, which is of the target's format. Past what shows it is black.
    pub fn draw(
        &self,
        encoder: &mut wgpu::CommandEncoder,
        ready: &Ready,
        onto: &Onto,
        target: &wgpu::TextureView,
    ) {
        for picture in &ready.shared {
            fluxor_gpu_picture::take(encoder, picture);
        }
        for layer in &ready.alone {
            let mut pass = begin(encoder, &layer.target);
            pass.set_pipeline(if layer.averaged {
                &self.passes.averaged
            } else {
                &self.passes.one_point
            });
            pass.set_bind_group(0, &ready.words, &[]);
            pass.set_bind_group(1, &layer.source, &[]);
            pass.draw(0..3, layer.at..layer.at + 1);
            layer.done.store(true, Ordering::Relaxed);
        }
        let mut pass = begin(encoder, target);
        pass.set_bind_group(0, &ready.words, &[]);
        pass.set_bind_group(1, &ready.pictures, &[]);
        let size = target.texture().size();
        let corners = ready.corners.iter().map(|part| (&onto.cut, part));
        for (pipeline, part) in std::iter::once((&onto.shown, &ready.whole)).chain(corners) {
            let [x, y, w, h] = [part.x, part.y, part.w, part.h].map(|v| u32::from(v) * ready.scale);
            let width = w.min(size.width.saturating_sub(x));
            let height = h.min(size.height.saturating_sub(y));
            if width == 0 || height == 0 {
                continue;
            }
            pass.set_scissor_rect(x, y, width, height);
            pass.set_pipeline(pipeline);
            pass.draw(0..3, 0..1);
        }
        drop(pass);
        for picture in &ready.shared {
            fluxor_gpu_picture::give(encoder, picture);
        }
    }

    /// Put `scene` together in the picture that is kept.
    fn keep(&mut self, scene: &Scene<'_, wgpu::Texture>) -> Result<u64, Fault> {
        let (ready, bytes) = self.prepare(scene, 1);
        let (width, height) = (u32::from(scene.width), u32::from(scene.height));
        let kept = self.composed.take();
        let kept = kept.filter(|c| (c.width(), c.height()) == (width, height));
        let kept = kept.unwrap_or_else(|| {
            let usage = wgpu::TextureUsages::RENDER_ATTACHMENT | wgpu::TextureUsages::COPY_SRC;
            picture(&self.device, "what shows", width, height, usage)
        });
        let target = kept.create_view(&Default::default());
        self.run(|encoder| self.draw(encoder, &ready, &self.onto_kept, &target))?;
        self.composed = Some(kept);
        Ok(bytes)
    }
}

/// A picture of this process's own, in [`KEPT`].
fn picture(
    device: &wgpu::Device,
    label: &str,
    width: u32,
    height: u32,
    usage: wgpu::TextureUsages,
) -> wgpu::Texture {
    device.create_texture(&wgpu::TextureDescriptor {
        label: Some(label),
        size: wgpu::Extent3d {
            width,
            height,
            depth_or_array_layers: 1,
        },
        mip_level_count: 1,
        sample_count: 1,
        dimension: wgpu::TextureDimension::D2,
        format: KEPT,
        usage,
        view_formats: &[],
    })
}

/// A pass onto `target`, black at first.
pub fn begin<'e>(
    encoder: &'e mut wgpu::CommandEncoder,
    target: &wgpu::TextureView,
) -> wgpu::RenderPass<'e> {
    encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
        label: Some("what shows"),
        color_attachments: &[Some(wgpu::RenderPassColorAttachment {
            view: target,
            depth_slice: None,
            resolve_target: None,
            ops: wgpu::Operations {
                load: wgpu::LoadOp::Clear(wgpu::Color::BLACK),
                store: wgpu::StoreOp::Store,
            },
        })],
        depth_stencil_attachment: None,
        timestamp_writes: None,
        occlusion_query_set: None,
    })
}

/// `compose.wgsl`: how its passes find what they read, the words in the first
/// group and the pictures in the second, and those that draw a layer by itself.
pub struct Passes {
    module: wgpu::ShaderModule,
    words: wgpu::BindGroupLayout,
    /// The picture of a layer that is drawn by itself.
    source: wgpu::BindGroupLayout,
    /// The picture on top, and the layers.
    shown: wgpu::BindGroupLayout,
    one_point: wgpu::RenderPipeline,
    averaged: wgpu::RenderPipeline,
}

/// The two pipelines of the last pass, onto targets of one format.
pub struct Onto {
    shown: wgpu::RenderPipeline,
    /// Where the corner of a layer is cut.
    cut: wgpu::RenderPipeline,
}

impl Passes {
    fn new(device: &wgpu::Device) -> Passes {
        let module = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("compose.wgsl"),
            source: wgpu::ShaderSource::Wgsl(COMPOSE.into()),
        });
        let pictures = |count: u32| {
            let entry = |binding| wgpu::BindGroupLayoutEntry {
                binding,
                visibility: wgpu::ShaderStages::FRAGMENT,
                ty: wgpu::BindingType::Texture {
                    sample_type: wgpu::TextureSampleType::Float { filterable: false },
                    view_dimension: wgpu::TextureViewDimension::D2,
                    multisampled: false,
                },
                count: None,
            };
            device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
                label: Some("what shows"),
                entries: &(0..count).map(entry).collect::<Vec<_>>(),
            })
        };
        let buffer = |ty| wgpu::BindingType::Buffer {
            ty,
            has_dynamic_offset: false,
            min_binding_size: None,
        };
        // The places are for the vertices too, and what follows them is not.
        let words = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("how the pictures lie"),
            entries: &[
                wgpu::BindGroupLayoutEntry {
                    binding: 0,
                    visibility: wgpu::ShaderStages::VERTEX_FRAGMENT,
                    ty: buffer(wgpu::BufferBindingType::Uniform),
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 1,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: buffer(wgpu::BufferBindingType::Storage { read_only: true }),
                    count: None,
                },
            ],
        });
        let (source, shown) = (pictures(1), pictures(GPU_INPUTS as u32));
        let alone = |entry| {
            let entries = ["by_itself", entry];
            pipeline(device, &module, entries, [&words, &source], KEPT)
        };
        let (one_point, averaged) = (alone("one_point"), alone("averaged"));
        Passes {
            module,
            words,
            source,
            shown,
            one_point,
            averaged,
        }
    }

    /// The last pass, onto targets of `format`.
    pub fn onto(&self, device: &wgpu::Device, format: wgpu::TextureFormat) -> Onto {
        let last = |entry| {
            let layouts = [&self.words, &self.shown];
            pipeline(device, &self.module, ["everywhere", entry], layouts, format)
        };
        Onto {
            shown: last("shown"),
            cut: last("cut"),
        }
    }

    /// `words` as the passes read them: the places, then all of them.
    fn words(&self, device: &wgpu::Device, words: &wgpu::Buffer) -> wgpu::BindGroup {
        device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("how the pictures lie"),
            layout: &self.words,
            entries: &[
                wgpu::BindGroupEntry {
                    binding: 0,
                    resource: wgpu::BindingResource::Buffer(wgpu::BufferBinding {
                        buffer: words,
                        offset: 0,
                        size: NonZeroU64::new(PLACE_WORDS as u64 * 4),
                    }),
                },
                wgpu::BindGroupEntry {
                    binding: 1,
                    resource: words.as_entire_binding(),
                },
            ],
        })
    }
}

/// `views` as the pictures of a pass, by `layout`.
fn pictures<'a>(
    device: &wgpu::Device,
    layout: &wgpu::BindGroupLayout,
    views: impl IntoIterator<Item = &'a wgpu::TextureView>,
) -> wgpu::BindGroup {
    let entries = (0..)
        .zip(views)
        .map(|(binding, view)| wgpu::BindGroupEntry {
            binding,
            resource: wgpu::BindingResource::TextureView(view),
        });
    device.create_bind_group(&wgpu::BindGroupDescriptor {
        label: Some("what shows"),
        layout,
        entries: &entries.collect::<Vec<_>>(),
    })
}

/// The vertex and the fragment entry of `module` that `entries` names, reading
/// by `layouts`, onto targets of `format`.
fn pipeline(
    device: &wgpu::Device,
    module: &wgpu::ShaderModule,
    [vertex, fragment]: [&str; 2],
    layouts: [&wgpu::BindGroupLayout; 2],
    format: wgpu::TextureFormat,
) -> wgpu::RenderPipeline {
    let layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
        label: Some("what shows"),
        bind_group_layouts: &layouts,
        push_constant_ranges: &[],
    });
    device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
        label: Some(fragment),
        layout: Some(&layout),
        vertex: wgpu::VertexState {
            module,
            entry_point: Some(vertex),
            compilation_options: Default::default(),
            buffers: &[],
        },
        primitive: Default::default(),
        depth_stencil: None,
        multisample: Default::default(),
        fragment: Some(wgpu::FragmentState {
            module,
            entry_point: Some(fragment),
            compilation_options: Default::default(),
            targets: &[Some(format.into())],
        }),
        multiview: None,
        cache: None,
    })
}

impl frames::Gpu for Gpu {
    type Picture = wgpu::Texture;

    fn is(&self, device: &[u8; 16], driver: &[u8; 16]) -> bool {
        (&self.identity.device, &self.identity.driver) == (device, driver)
    }

    fn open(&self, said: &Picture, memory: OwnedFd) -> Result<wgpu::Texture, Fault> {
        let format = match said.format {
            FORMAT_RGBA8_UNORM => wgpu::TextureFormat::Rgba8Unorm,
            FORMAT_BGRA8_UNORM => wgpu::TextureFormat::Bgra8Unorm,
            other => return Err(Fault::Asked(format!("format {other} is no picture's"))),
        };
        let shape = Shape {
            width: said.width,
            height: said.height,
            format,
        };
        checked(&self.device, || {
            let picture = fluxor_gpu_picture::open(&self.device, shape, said.bytes, memory)
                .map_err(|fault| match fault {
                    fluxor_gpu_picture::Fault::Asked(why) => Fault::Asked(why),
                    fluxor_gpu_picture::Fault::Gpu(why) => Fault::Gpu(why),
                })?;
            // Vulkan lets a driver throw away what is in a picture at its first
            // use here. That use is this one, before there is anything in it:
            // it moves the picture to the state it is read in, and draws
            // nothing.
            self.run(|encoder| fluxor_gpu_picture::give(encoder, &picture))?;
            Ok(picture)
        })
    }

    fn read(&self, picture: &wgpu::Texture) -> Result<Vec<u8>, Fault> {
        checked(&self.device, || self.pixels(picture, true))
    }

    fn compose(&mut self, scene: &Scene<'_, wgpu::Texture>) -> Result<u64, Fault> {
        let device = self.device.clone();
        let done = checked(&device, || self.keep(scene));
        if done.is_err() {
            self.forget();
        }
        done
    }

    fn composed(&self) -> Result<Vec<u8>, Fault> {
        let nothing = || Fault::Asked("nothing was put together".into());
        let composed = self.composed.as_ref().ok_or_else(nothing)?;
        checked(&self.device, || self.pixels(composed, false))
    }
}

/// `ask` something of `device`, and what it says of that: that it has no
/// memory for it is the GPU's fault, and that wgpu does not take it, not.
pub fn checked<T>(
    device: &wgpu::Device,
    ask: impl FnOnce() -> Result<T, Fault>,
) -> Result<T, Fault> {
    device.push_error_scope(wgpu::ErrorFilter::Validation);
    device.push_error_scope(wgpu::ErrorFilter::OutOfMemory);
    let done = ask();
    let short = pollster::block_on(device.pop_error_scope());
    let refused = pollster::block_on(device.pop_error_scope());
    match (done, short, refused) {
        (Err(Fault::Gpu(why)), ..) => Err(Fault::Gpu(why)),
        (_, Some(e), _) => Err(Fault::Gpu(format!("wgpu: {e}"))),
        (_, _, Some(e)) => Err(Fault::Asked(format!("wgpu: {e}"))),
        (done, ..) => done,
    }
}
