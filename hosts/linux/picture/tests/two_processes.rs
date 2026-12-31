//! One picture and two processes, on a real GPU: this one makes and fills
//! it, a second one of the same binary opens it and compares every pixel.
//!
//! A machine with no Vulkan adapter, or with a driver that cannot share
//! pictures, skips rather than fails. A run that names the adapter it
//! expects, `FLUXOR_GPU_ADAPTER=<part of its name or driver>`, skips nothing.
//! Which driver the loader offers is `VK_DRIVER_FILES`, which the second
//! process inherits.
//!
//! What no test here shows is a [`take`] or a [`give`] left out. Vulkan asks
//! for the change of owner they record, and neither V3D nor llvmpipe needs it:
//! with both functions empty every pixel is still right, and Vulkan's
//! validation layer reports nothing. That layer does report a change of owner
//! that is recorded wrongly, which these drivers forgive too. It is no part of
//! the suite; to run under it, name it in `VK_INSTANCE_LAYERS`.
//!
//! Run with:
//!   cargo test -p fluxor-gpu-picture --target aarch64-unknown-linux-gnu \
//!     --test two_processes -- --nocapture

#![allow(
    unsafe_code,
    reason = "a handle crosses a socket by sendmsg and recvmsg, and what a process holds of a \
              GPU's memory is a question to Vulkan"
)]
#![allow(
    clippy::print_stderr,
    reason = "without a GPU that shares pictures the suite skips, and stderr says why"
)]

use std::ffi::CStr;
use std::fs::File;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use fluxor_gpu_picture::{
    choose, give, identity, instance, make, open, take, test_pixel, Fault, Identity, Shape,
    MEMORY_HINTS,
};
use wgpu::hal::api::Vulkan;
use wgpu::TextureFormat::{self, Bgra8Unorm, Rgba8Unorm};

/// Set in the second process.
const SECOND: &str = "FLUXOR_PICTURE_SECOND";

/// Sizes that fill a tile, miss one by a pixel, are a single row or column,
/// and are a screen.
const SIZES: [(u32, u32); 9] = [
    (64, 64),
    (1, 1),
    (63, 65),
    (4096, 1),
    (1, 4096),
    (257, 129),
    (640, 360),
    (1023, 767),
    (1920, 1080),
];

/// A frame drawn by the GPU in one colour, where the others are copied.
const DRAWN: u32 = u32::MAX;
/// The frame that is the test picture.
const TEST: u32 = u32::MAX - 1;

/// The four bytes of a pixel as they lie in memory.
fn pixel(format: TextureFormat, frame: u32, x: u32, y: u32) -> [u8; 4] {
    match frame {
        DRAWN => in_memory(format, [51, 102, 153, 204]),
        TEST => test_pixel(x, y),
        _ => {
            let mut n = x.wrapping_mul(0x9E37_79B1)
                ^ y.wrapping_mul(0x85EB_CA6B).rotate_left(13)
                ^ frame.wrapping_mul(0xC2B2_AE35);
            n = (n ^ n >> 15).wrapping_mul(0x2C1B_3C6D);
            (n ^ n >> 13).to_le_bytes()
        }
    }
}

/// Red, green, blue and alpha in the order `format` keeps them, or back.
fn in_memory(format: TextureFormat, [r, g, b, a]: [u8; 4]) -> [u8; 4] {
    match format {
        Bgra8Unorm => [b, g, r, a],
        _ => [r, g, b, a],
    }
}

/// One process has one device at a time: a GPU driver may not survive a
/// device for every test thread at once.
static ONE_DEVICE: Mutex<()> = Mutex::new(());

struct Gpu {
    adapter: wgpu::Adapter,
    device: wgpu::Device,
    queue: wgpu::Queue,
    identity: Identity,
    _one: MutexGuard<'static, ()>,
}

impl Gpu {
    /// The GPU of this host, or `None` when it has none that shares pictures.
    fn open() -> Option<Gpu> {
        let one = ONE_DEVICE.lock().unwrap_or_else(PoisonError::into_inner);
        let expected = std::env::var("FLUXOR_GPU_ADAPTER").ok();
        let chosen = instance().and_then(|instance| choose(&instance));
        let found = chosen.and_then(|adapter| {
            let info = adapter.get_info();
            if let Some(want) = &expected {
                assert!(
                    info.name.contains(want.as_str()) || info.driver.contains(want.as_str()),
                    "FLUXOR_GPU_ADAPTER={want}, but the adapter is {} via {}",
                    info.name,
                    info.driver
                );
            }
            match identity(&adapter) {
                Some(id) => Ok((adapter, id)),
                None => Err(format!("{} cannot share pictures", info.name)),
            }
        });
        let (adapter, identity) = match found {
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
        .expect("a device");
        Some(Gpu {
            adapter,
            device,
            queue,
            identity,
            _one: one,
        })
    }

    fn encoder(&self) -> wgpu::CommandEncoder {
        self.device.create_command_encoder(&Default::default())
    }

    /// Submit, and wait until this side has nothing left to do.
    fn finish(&self, encoder: wgpu::CommandEncoder) {
        self.queue.submit([encoder.finish()]);
        self.settle();
    }

    fn settle(&self) {
        self.device.poll(wgpu::PollType::Wait).expect("the GPU");
    }

    /// A texture of this process's own.
    fn texture(&self, width: u32, height: u32, format: TextureFormat) -> wgpu::Texture {
        self.device.create_texture(&wgpu::TextureDescriptor {
            label: None,
            size: wgpu::Extent3d {
                width,
                height,
                depth_or_array_layers: 1,
            },
            mip_level_count: 1,
            sample_count: 1,
            dimension: wgpu::TextureDimension::D2,
            format,
            usage: wgpu::TextureUsages::COPY_SRC
                | wgpu::TextureUsages::COPY_DST
                | wgpu::TextureUsages::RENDER_ATTACHMENT,
            view_formats: &[],
        })
    }

    /// Put `frame` in `picture`, as one whole turn of this process.
    fn fill(&self, picture: &wgpu::Texture, frame: u32) {
        let format = picture.format();
        let mut encoder;
        if frame == DRAWN {
            encoder = self.encoder();
            take(&mut encoder, picture);
            let [r, g, b, a] = [51.0, 102.0, 153.0, 204.0].map(|v: f64| v / 255.0);
            clear(&mut encoder, picture, wgpu::Color { r, g, b, a });
        } else {
            let (width, height) = (picture.width(), picture.height());
            let own = self.texture(width, height, format);
            let bytes: Vec<u8> = (0..height)
                .flat_map(|y| (0..width).flat_map(move |x| pixel(format, frame, x, y)))
                .collect();
            self.queue.write_texture(
                own.as_image_copy(),
                &bytes,
                wgpu::TexelCopyBufferLayout {
                    offset: 0,
                    bytes_per_row: Some(width * 4),
                    rows_per_image: None,
                },
                own.size(),
            );
            // The upload is a submission of its own: V3D may read a texture
            // too early that the same submission uploads.
            self.finish(self.encoder());
            encoder = self.encoder();
            take(&mut encoder, picture);
            encoder.copy_texture_to_texture(
                own.as_image_copy(),
                picture.as_image_copy(),
                picture.size(),
            );
        }
        give(&mut encoder, picture);
        self.finish(encoder);
    }

    /// How many pixels of `picture` are not those of `frame`, as one whole
    /// turn: copied out of it, or, `drawn`, read by a shader.
    fn wrong(&self, picture: &wgpu::Texture, frame: u32, drawn: bool) -> u64 {
        let (width, height) = (picture.width(), picture.height());
        let row = (width * 4).next_multiple_of(wgpu::COPY_BYTES_PER_ROW_ALIGNMENT);
        let out = self.device.create_buffer(&wgpu::BufferDescriptor {
            label: None,
            size: u64::from(row) * u64::from(height),
            usage: wgpu::BufferUsages::COPY_DST | wgpu::BufferUsages::MAP_READ,
            mapped_at_creation: false,
        });
        let copy = |encoder: &mut wgpu::CommandEncoder, from: &wgpu::Texture| {
            encoder.copy_texture_to_buffer(
                from.as_image_copy(),
                wgpu::TexelCopyBufferInfo {
                    buffer: &out,
                    layout: wgpu::TexelCopyBufferLayout {
                        offset: 0,
                        bytes_per_row: Some(row),
                        rows_per_image: None,
                    },
                },
                from.size(),
            );
        };
        let mut encoder = self.encoder();
        take(&mut encoder, picture);
        if drawn {
            let shown = self.texture(width, height, Rgba8Unorm);
            self.show(&mut encoder, picture, &shown);
            give(&mut encoder, picture);
            self.finish(encoder);
            encoder = self.encoder();
            copy(&mut encoder, &shown);
        } else {
            copy(&mut encoder, picture);
            give(&mut encoder, picture);
        }
        self.queue.submit([encoder.finish()]);
        out.slice(..)
            .map_async(wgpu::MapMode::Read, |r| r.expect("mapped"));
        self.settle();
        let bytes = out.slice(..).get_mapped_range().to_vec();
        let format = picture.format();
        let mut wrong = 0;
        for (y, line) in (0..height).zip(bytes.chunks(row as usize)) {
            for (x, got) in (0..width).zip(line.chunks(4)) {
                let mut want = pixel(format, frame, x, y);
                if drawn {
                    want = in_memory(format, want);
                }
                wrong += u64::from(got != want);
            }
        }
        wrong
    }

    /// Draw `from` over all of `to`, pixel for pixel.
    fn show(&self, encoder: &mut wgpu::CommandEncoder, from: &wgpu::Texture, to: &wgpu::Texture) {
        let module = self
            .device
            .create_shader_module(wgpu::ShaderModuleDescriptor {
                label: None,
                source: wgpu::ShaderSource::Wgsl(
                    "@group(0) @binding(0) var picture: texture_2d<f32>;
                     @vertex fn corner(@builtin(vertex_index) i: u32) -> @builtin(position) vec4f {
                         return vec4f(f32(i & 1u) * 4.0 - 1.0, f32(i >> 1u) * 4.0 - 1.0, 0.0, 1.0);
                     }
                     @fragment fn colour(@builtin(position) at: vec4f) -> @location(0) vec4f {
                         return textureLoad(picture, vec2i(at.xy), 0);
                     }"
                    .into(),
                ),
            });
        let pipeline = self
            .device
            .create_render_pipeline(&wgpu::RenderPipelineDescriptor {
                label: None,
                layout: None,
                vertex: wgpu::VertexState {
                    module: &module,
                    entry_point: Some("corner"),
                    compilation_options: Default::default(),
                    buffers: &[],
                },
                primitive: Default::default(),
                depth_stencil: None,
                multisample: Default::default(),
                fragment: Some(wgpu::FragmentState {
                    module: &module,
                    entry_point: Some("colour"),
                    compilation_options: Default::default(),
                    targets: &[Some(to.format().into())],
                }),
                multiview: None,
                cache: None,
            });
        let bound = self.device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: None,
            layout: &pipeline.get_bind_group_layout(0),
            entries: &[wgpu::BindGroupEntry {
                binding: 0,
                resource: wgpu::BindingResource::TextureView(
                    &from.create_view(&Default::default()),
                ),
            }],
        });
        let mut pass = begin(encoder, to, wgpu::Color::TRANSPARENT);
        pass.set_pipeline(&pipeline);
        pass.set_bind_group(0, &bound, &[]);
        pass.draw(0..3, 0..1);
    }

    /// Open a picture and give it at once, as the crate asks.
    fn take_in(&self, shape: Shape, bytes: u64, handle: OwnedFd) -> Result<wgpu::Texture, Fault> {
        let picture = open(&self.device, shape, bytes, handle)?;
        let mut encoder = self.encoder();
        give(&mut encoder, &picture);
        self.finish(encoder);
        Ok(picture)
    }

    /// What this process holds: descriptors, and bytes of memory that
    /// pictures are made of. A GPU's memory is what its driver counts for
    /// this process; the software one's is what is mapped from handles.
    fn held(&self) -> [u64; 2] {
        self.settle();
        let descriptors = std::fs::read_dir("/proc/self/fd").expect("/proc").count() as u64;
        if self.adapter.get_info().device_type != wgpu::DeviceType::Cpu {
            return [descriptors, self.heap_used()];
        }
        let maps = std::fs::read_to_string("/proc/self/maps").expect("/proc");
        let mapped = maps
            .lines()
            .filter(|l| l.contains("memfd:") || l.contains("dmabuf"))
            .filter_map(|l| l.split_once(' ')?.0.split_once('-'))
            .map(|(from, to)| {
                let at = |v| u64::from_str_radix(v, 16).expect("an address");
                at(to) - at(from)
            })
            .sum();
        [descriptors, mapped]
    }

    /// The driver's own count, 0 where it keeps none.
    fn heap_used(&self) -> u64 {
        use ash::vk;
        // SAFETY: nothing of the adapter is destroyed through the guard.
        let Some(gpu) = (unsafe { self.adapter.as_hal::<Vulkan>() }) else {
            return 0;
        };
        if !gpu
            .physical_device_capabilities()
            .supports_extension(ash::ext::memory_budget::NAME)
        {
            return 0;
        }
        let mut budget = vk::PhysicalDeviceMemoryBudgetPropertiesEXT::default();
        let mut memory = vk::PhysicalDeviceMemoryProperties2::default().push_next(&mut budget);
        // SAFETY: the GPU is of this live instance and has the extension
        // whose structure is filled; `identity` found it to be of Vulkan 1.1,
        // which has the call.
        unsafe {
            gpu.shared_instance()
                .raw_instance()
                .get_physical_device_memory_properties2(gpu.raw_physical_device(), &mut memory);
        }
        budget.heap_usage.iter().sum()
    }
}

fn begin<'e>(
    encoder: &'e mut wgpu::CommandEncoder,
    to: &wgpu::Texture,
    colour: wgpu::Color,
) -> wgpu::RenderPass<'e> {
    encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
        label: None,
        color_attachments: &[Some(wgpu::RenderPassColorAttachment {
            view: &to.create_view(&Default::default()),
            depth_slice: None,
            resolve_target: None,
            ops: wgpu::Operations {
                load: wgpu::LoadOp::Clear(colour),
                store: wgpu::StoreOp::Store,
            },
        })],
        depth_stencil_attachment: None,
        timestamp_writes: None,
        occlusion_query_set: None,
    })
}

fn clear(encoder: &mut wgpu::CommandEncoder, to: &wgpu::Texture, colour: wgpu::Color) {
    drop(begin(encoder, to, colour));
}

// ── The two processes ───────────────────────────────────────────────────

/// What one tells the other, in the words after the kind.
type Message = [u64; 5];

/// Second: device and driver, two words each.
const HELLO: u64 = 1;
/// First: width, height, 1 for `bgra8unorm`, bytes, and a handle.
const PICTURE: u64 = 2;
/// Second: the picture is the first's to fill.
const FREE: u64 = 3;
/// Second: it did not open the picture.
const REFUSED: u64 = 4;
/// First: the frame, and 1 to read it by a shader.
const FILLED: u64 = 5;
/// Second: how many pixels were wrong.
const SEEN: u64 = 6;
/// First: let go of the picture. Second: descriptors and memory it holds.
const LET_GO: u64 = 7;

/// One end of the socket pair.
struct Line(UnixStream);

impl Line {
    fn new(end: UnixStream) -> Line {
        // Neither side waits for ever for one that is stuck.
        end.set_read_timeout(Some(Duration::from_secs(120)))
            .expect("a time limit");
        Line(end)
    }

    fn send(&self, message: Message, handle: Option<BorrowedFd<'_>>) {
        let mut bytes = message.map(u64::to_le_bytes);
        let mut data = libc::iovec {
            iov_base: bytes.as_mut_ptr().cast(),
            iov_len: size_of_val(&bytes),
        };
        let mut control = [0u64; 4];
        // SAFETY: a zeroed header is a valid empty one. `data` and `control`
        // outlive the call; `control` is aligned for a header and longer than
        // one that carries one descriptor, which is live for the call.
        let sent = unsafe {
            let mut header: libc::msghdr = std::mem::zeroed();
            header.msg_iov = &mut data;
            header.msg_iovlen = 1;
            if let Some(handle) = handle {
                header.msg_control = control.as_mut_ptr().cast();
                header.msg_controllen = libc::CMSG_SPACE(4) as _;
                let c = libc::CMSG_FIRSTHDR(&header);
                (*c).cmsg_level = libc::SOL_SOCKET;
                (*c).cmsg_type = libc::SCM_RIGHTS;
                (*c).cmsg_len = libc::CMSG_LEN(4) as _;
                libc::CMSG_DATA(c)
                    .cast::<RawFd>()
                    .write_unaligned(handle.as_raw_fd());
            }
            libc::sendmsg(self.0.as_raw_fd(), &header, libc::MSG_NOSIGNAL)
        };
        assert_eq!(
            sent,
            size_of::<Message>() as isize,
            "the other side is gone"
        );
    }

    /// The next message, or `None` once the other side has closed.
    fn receive(&self) -> Option<(Message, Option<OwnedFd>)> {
        let mut bytes = [[0u8; 8]; 5];
        let mut data = libc::iovec {
            iov_base: bytes.as_mut_ptr().cast(),
            iov_len: size_of_val(&bytes),
        };
        let mut control = [0u64; 4];
        // SAFETY: as in `send`; a descriptor in the control data was made for
        // this process by the call and belongs to nobody else. Messages are
        // 40 bytes and each is answered before the next, so one is whole.
        let (got, handle) = unsafe {
            let mut header: libc::msghdr = std::mem::zeroed();
            header.msg_iov = &mut data;
            header.msg_iovlen = 1;
            header.msg_control = control.as_mut_ptr().cast();
            header.msg_controllen = libc::CMSG_SPACE(4) as _;
            let got = libc::recvmsg(
                self.0.as_raw_fd(),
                &mut header,
                libc::MSG_CMSG_CLOEXEC | libc::MSG_WAITALL,
            );
            let c = libc::CMSG_FIRSTHDR(&header);
            let handle = (got > 0 && !c.is_null() && (*c).cmsg_type == libc::SCM_RIGHTS)
                .then(|| OwnedFd::from_raw_fd(libc::CMSG_DATA(c).cast::<RawFd>().read_unaligned()));
            (got, handle)
        };
        if got == 0 {
            return None;
        }
        assert_eq!(
            got,
            size_of::<Message>() as isize,
            "{}",
            std::io::Error::last_os_error()
        );
        Some((bytes.map(u64::from_le_bytes), handle))
    }
}

/// The second process, seen from the first.
struct Second {
    process: Child,
    line: Option<Line>,
}

impl Second {
    /// Start it and see that it came to the same GPU.
    fn start(gpu: &Gpu) -> Second {
        let (here, there) = UnixStream::pair().expect("a socket pair");
        let process = Command::new(std::env::current_exe().expect("this binary"))
            .args(["--exact", "the_second_process", "--ignored", "--nocapture"])
            .env(SECOND, "1")
            .stdin(Stdio::from(OwnedFd::from(there)))
            .stdout(Stdio::null())
            .spawn()
            .expect("a second process");
        let second = Second {
            process,
            line: Some(Line::new(here)),
        };
        let [device, driver] = [gpu.identity.device, gpu.identity.driver].map(halves);
        second.hears([HELLO, device[0], device[1], driver[0], driver[1]]);
        second
    }

    fn line(&self) -> &Line {
        self.line.as_ref().expect("open until `end`")
    }

    fn answer(&self) -> Message {
        self.line().receive().expect("an answer").0
    }

    fn hears(&self, want: Message) {
        assert_eq!(self.answer(), want);
    }

    /// Hand over a picture, saying `bytes` of it. Whether it was taken in.
    fn hand(&self, shape: Shape, bytes: u64, handle: &OwnedFd) -> bool {
        let said = [
            PICTURE,
            u64::from(shape.width),
            u64::from(shape.height),
            u64::from(shape.format == Bgra8Unorm),
            bytes,
        ];
        self.line().send(said, Some(handle.as_fd()));
        match self.answer()[0] {
            FREE => true,
            REFUSED => false,
            other => panic!("answer {other} to a picture"),
        }
    }

    /// Say that `frame` is in the picture. How many pixels it finds wrong.
    fn wrong(&self, frame: u32, drawn: bool) -> u64 {
        self.line()
            .send([FILLED, u64::from(frame), u64::from(drawn), 0, 0], None);
        let [kind, wrong, ..] = self.answer();
        assert_eq!(kind, SEEN);
        wrong
    }

    /// Have it let go of its picture. What it still holds.
    fn let_go(&self) -> [u64; 2] {
        self.line().send([LET_GO, 0, 0, 0, 0], None);
        let [kind, descriptors, memory, ..] = self.answer();
        assert_eq!(kind, LET_GO);
        [descriptors, memory]
    }

    /// Close the line, at which it ends by itself, and well.
    fn end(mut self) {
        self.line = None;
        let status = self.process.wait().expect("its status");
        assert!(status.success(), "the second process: {status}");
    }
}

impl Drop for Second {
    fn drop(&mut self) {
        // After `end` both do nothing; after a failed test it must not stay.
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

fn halves(id: [u8; 16]) -> [u64; 2] {
    let n = u128::from_le_bytes(id);
    [n as u64, (n >> 64) as u64]
}

/// Not a test of its own: what the second process runs.
#[test]
#[ignore = "started by the other tests, with a socket for its input"]
fn the_second_process() {
    if std::env::var_os(SECOND).is_none() {
        return;
    }
    let input = std::io::stdin().as_fd().try_clone_to_owned();
    let line = Line::new(UnixStream::from(input.expect("the socket")));
    let gpu = Gpu::open().expect("the GPU the first process opened");
    let [device, driver] = [gpu.identity.device, gpu.identity.driver].map(halves);
    line.send([HELLO, device[0], device[1], driver[0], driver[1]], None);
    let mut picture = None;
    while let Some((message, handle)) = line.receive() {
        let [kind, a, b, c, d] = message;
        match kind {
            PICTURE => {
                picture = None;
                let shape = Shape {
                    width: a as u32,
                    height: b as u32,
                    format: if c == 1 { Bgra8Unorm } else { Rgba8Unorm },
                };
                match gpu.take_in(shape, d, handle.expect("a handle")) {
                    Ok(p) => {
                        picture = Some(p);
                        line.send([FREE, 0, 0, 0, 0], None);
                    }
                    Err(_) => line.send([REFUSED, 0, 0, 0, 0], None),
                }
            }
            FILLED => {
                let picture = picture.as_ref().expect("a picture");
                let wrong = gpu.wrong(picture, a as u32, b == 1);
                line.send([SEEN, wrong, 0, 0, 0], None);
            }
            LET_GO => {
                picture = None;
                let [descriptors, memory] = gpu.held();
                line.send([LET_GO, descriptors, memory, 0, 0], None);
            }
            other => panic!("message {other}"),
        }
    }
}

// ── What is asked of them ───────────────────────────────────────────────

/// Frames that were copied into the picture and one that was drawn there,
/// each read in the other process by a copy and by a shader. Last, a frame is
/// announced that was never put there, which the comparison must notice.
#[test]
fn a_picture_filled_here_is_whole_in_the_other_process() {
    let Some(gpu) = Gpu::open() else { return };
    let second = Second::start(&gpu);
    for format in [Rgba8Unorm, Bgra8Unorm] {
        for (n, (width, height)) in (0u32..).zip(SIZES) {
            let what = format!("{width} x {height} {format:?}");
            let shape = Shape {
                width,
                height,
                format,
            };
            let (picture, handle, bytes) = make(&gpu.device, shape).expect(&what);
            assert!(second.hand(shape, bytes, &handle), "{what}: refused");
            for (frame, drawn) in [(n, false), (n + 100, true), (DRAWN, false), (DRAWN, true)] {
                gpu.fill(&picture, frame);
                let wrong = second.wrong(frame, drawn);
                assert_eq!(wrong, 0, "{what}: pixels wrong of frame {frame}, {drawn}");
            }
            assert!(second.wrong(n, false) > 0, "{what}: no frame was missed");
        }
    }
    second.end();
}

/// The picture is the other process's while it holds it, whatever becomes of
/// the maker's, and the maker's is right after the other process has gone.
#[test]
fn a_picture_outlasts_either_process() {
    let Some(gpu) = Gpu::open() else { return };
    let second = Second::start(&gpu);
    let shape = Shape {
        width: 640,
        height: 360,
        format: Rgba8Unorm,
    };
    let (picture, handle, bytes) = make(&gpu.device, shape).expect("a picture");
    assert!(second.hand(shape, bytes, &handle));
    gpu.fill(&picture, 7);
    drop((picture, handle));
    gpu.settle();
    // Memory that was let go of would be used again here.
    let (other, _handle, _) = make(&gpu.device, shape).expect("another picture");
    gpu.fill(&other, 8);
    assert_eq!(second.wrong(7, false), 0, "after the maker let go");

    let (picture, handle, bytes) = make(&gpu.device, shape).expect("a third picture");
    assert!(second.hand(shape, bytes, &handle));
    gpu.fill(&picture, 9);
    assert_eq!(second.wrong(9, true), 0);
    drop(second);
    assert_eq!(
        gpu.wrong(&picture, 9, false),
        0,
        "after the other was killed"
    );
}

/// Neither process keeps a descriptor or memory of the pictures it let go
/// of, nor of those that were refused.
#[test]
fn descriptors_and_memory_return() {
    let Some(gpu) = Gpu::open() else { return };
    let second = Second::start(&gpu);
    let round = |n: u32| {
        let shape = Shape {
            width: 1 + n * 97 % 1200,
            height: 1 + n * 61 % 700,
            format: if n.is_multiple_of(2) {
                Rgba8Unorm
            } else {
                Bgra8Unorm
            },
        };
        let (picture, handle, bytes) = make(&gpu.device, shape).expect("a picture");
        assert!(second.hand(shape, bytes, &handle));
        gpu.fill(&picture, n);
        assert_eq!(second.wrong(n, n.is_multiple_of(3)), 0, "size {n}");
        assert!(!second.hand(shape, bytes + 1, &handle));
        let taller = Shape {
            height: shape.height + 256,
            ..shape
        };
        assert!(!second.hand(taller, bytes, &handle));
    };
    (0..12).for_each(round);
    let before = [gpu.held(), second.let_go()];
    (12..72).for_each(round);
    let after = [gpu.held(), second.let_go()];
    eprintln!("descriptors and bytes, here and there: {before:?}, then {after:?}");
    for ([descriptors, memory], [then, later]) in before.into_iter().zip(after) {
        assert_eq!(then, descriptors, "descriptors");
        // A driver keeps some small memory of its own for the next use.
        assert!(
            later <= memory + (4 << 20),
            "memory: {memory}, then {later}"
        );
    }
    second.end();
}

/// Why `got` was refused, for what was asked and not for the GPU's state.
fn refusal<T>(what: &str, got: Result<T, Fault>) -> String {
    match got {
        Err(Fault::Asked(why)) => why,
        Err(Fault::Gpu(why)) => panic!("{what}: laid to the GPU: {why}"),
        Ok(_) => panic!("{what}: not refused"),
    }
}

/// A shape no picture has, and every way in which size, format and memory
/// can disagree: refused in words, with nothing kept, on a device that still
/// opens the true one.
#[test]
fn a_false_word_about_a_picture_is_refused() {
    let Some(gpu) = Gpu::open() else { return };
    let shape = Shape {
        width: 64,
        height: 64,
        format: Rgba8Unorm,
    };
    let sized = |width, height| Shape {
        width,
        height,
        ..shape
    };
    let (picture, handle, bytes) = make(&gpu.device, shape).expect("a picture");
    // What a larger picture takes, for a lie that agrees with itself.
    let (large, _large, more) = make(&gpu.device, sized(1024, 1024)).expect("a picture");
    let held = gpu.held();
    let wide = Shape {
        format: TextureFormat::Rgba16Float,
        ..shape
    };
    for (what, shape, bytes) in [
        ("a larger picture", sized(1024, 1024), bytes),
        ("a larger picture and its bytes", sized(1024, 1024), more),
        ("a smaller picture", sized(16, 16), bytes),
        ("twice the bytes", shape, bytes * 2),
        ("half the bytes", shape, bytes / 2),
        ("no bytes", shape, 0),
        ("more bytes than there are", shape, u64::MAX),
        ("no width", sized(0, 64), bytes),
        ("no height", sized(64, 0), bytes),
        ("too wide", sized(4097, 1), bytes),
        ("too high", sized(1, u32::MAX), bytes),
        ("another format", wide, bytes),
    ] {
        let copy = handle.try_clone().expect("a copy of the handle");
        let why = refusal(what, open(&gpu.device, shape, bytes, copy));
        assert!(!why.is_empty(), "{what}");
        assert_eq!(gpu.held(), held, "{what}: {why}");
    }
    for shape in [sized(0, 1), sized(4097, 4097), wide] {
        refusal("a shape no picture has", make(&gpu.device, shape));
    }
    assert_eq!(gpu.held(), held);
    let copy = handle.try_clone().expect("a copy of the handle");
    let opened = gpu.take_in(shape, bytes, copy).expect("the true picture");
    gpu.fill(&picture, 3);
    assert_eq!(gpu.wrong(&opened, 3, false), 0);
    drop(large);
}

/// With no descriptor to be had there is no picture. That is laid to the
/// GPU's state and not to what was asked, nothing is kept, and the same
/// picture is had once it has passed.
#[test]
fn a_shortage_is_not_laid_to_the_picture() {
    let Some(gpu) = Gpu::open() else { return };
    let shape = Shape {
        width: 640,
        height: 360,
        format: Rgba8Unorm,
    };
    drop(make(&gpu.device, shape).expect("a picture"));
    let held = gpu.held();
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a whole one to write to.
    let asked = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) };
    assert_eq!(asked, 0);
    let none = libc::rlimit {
        rlim_cur: 0,
        ..limit
    };
    // SAFETY: both limits are whole ones to read. What is open stays open,
    // and no other test is under way: this one has the only device.
    let (set, short, back) = unsafe {
        (
            libc::setrlimit(libc::RLIMIT_NOFILE, &none),
            make(&gpu.device, shape),
            libc::setrlimit(libc::RLIMIT_NOFILE, &limit),
        )
    };
    assert_eq!((set, back), (0, 0));
    let why = short.map(drop).expect_err("a handle with none to be had");
    assert!(matches!(why, Fault::Gpu(_)), "{why:?}");
    assert_eq!(gpu.held(), held, "{why}");
    drop(make(&gpu.device, shape).expect("the same picture"));
}

/// A program that either process starts is not handed the memory with it.
#[test]
fn a_handle_closes_in_a_started_program() {
    let Some(gpu) = Gpu::open() else { return };
    let shape = Shape {
        width: 64,
        height: 64,
        format: Rgba8Unorm,
    };
    let (_picture, handle, _) = make(&gpu.device, shape).expect("a picture");
    let path = format!("/proc/self/fdinfo/{}", handle.as_raw_fd());
    let info = std::fs::read_to_string(path).expect("/proc");
    let flags = info.lines().find_map(|l| l.strip_prefix("flags:"));
    let flags = i32::from_str_radix(flags.expect("flags").trim(), 8).expect("flags");
    assert_ne!(flags & libc::O_CLOEXEC, 0);
}

/// Handles of things that are no picture's memory.
#[test]
fn a_handle_of_something_else_is_refused() {
    // Memory that is too short, or that its maker could shorten while it is
    // read, is refused before the driver sees it; the driver knows the rest.
    const SHORT: &str = "and the memory is";
    const SHORTENS: &str = "could be made shorter";
    let Some(gpu) = Gpu::open() else { return };
    let shape = Shape {
        width: 64,
        height: 64,
        format: Rgba8Unorm,
    };
    let (_picture, _handle, bytes) = make(&gpu.device, shape).expect("a picture");
    let held = gpu.held();
    let memory = |length: u64, seals: libc::c_int| {
        // SAFETY: the name is a C string; the descriptor returned, checked
        // below by its use, belongs to nobody else.
        let file = unsafe {
            File::from_raw_fd(libc::memfd_create(
                c"no picture".as_ptr(),
                libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
            ))
        };
        file.set_len(length).expect("memory of that length");
        // SAFETY: the descriptor is open, and the call takes a number.
        let sealed = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, seals) };
        assert_eq!(sealed, 0, "seals {seals:#x}");
        OwnedFd::from(file)
    };
    let sealed = |length| memory(length, libc::F_SEAL_SHRINK | libc::F_SEAL_GROW);
    let socket = || OwnedFd::from(UnixStream::pair().expect("a socket").0);
    let null = || OwnedFd::from(File::open("/dev/null").expect("/dev/null"));
    let program = || {
        let path = std::env::current_exe().expect("this program");
        OwnedFd::from(File::open(path).expect("this program"))
    };
    let things: [(&str, &str, &dyn Fn() -> OwnedFd); 8] = [
        ("empty memory", SHORT, &|| sealed(0)),
        ("memory a byte short", SHORT, &|| sealed(bytes - 1)),
        ("memory with no seal", SHORTENS, &|| memory(bytes, 0)),
        ("memory that only cannot grow", SHORTENS, &|| {
            memory(bytes, libc::F_SEAL_GROW)
        }),
        ("a file on a disk", SHORTENS, &program),
        ("memory nobody made a picture of", "", &|| sealed(bytes * 4)),
        ("a socket", "", &socket),
        ("a device that is no GPU", "", &null),
    ];
    for (what, reason, thing) in things {
        let why = refusal(what, open(&gpu.device, shape, bytes, thing()));
        assert_eq!(gpu.held(), held, "{what}: {why}");
        let ours = [SHORT, SHORTENS].into_iter().find(|w| why.contains(w));
        assert_eq!(ours.unwrap_or(""), reason, "{what}: {why}");
    }
}

/// Nobody who holds a picture's handle can shorten the memory while another
/// process reads it, which would end that process: not the maker after the
/// other side opened it, and not the other side.
#[test]
fn the_memory_of_a_picture_cannot_be_made_shorter() {
    let Some(gpu) = Gpu::open() else { return };
    let shape = Shape {
        width: 640,
        height: 360,
        format: Rgba8Unorm,
    };
    let (picture, handle, bytes) = make(&gpu.device, shape).expect("a picture");
    let copy = || handle.try_clone().expect("a copy of the handle");
    let opened = gpu.take_in(shape, bytes, copy()).expect("the picture");
    let memory = File::from(copy());
    for length in [0, bytes - 1] {
        memory.set_len(length).expect_err("the memory is shorter");
    }
    assert!(memory.metadata().expect("its length").len() >= bytes);
    gpu.fill(&picture, 5);
    assert_eq!(gpu.wrong(&opened, 5, false), 0);
}

/// `choose` comes to one GPU whoever asks, and no two GPUs or drivers of
/// this host pass for one another.
#[test]
fn every_gpu_has_an_identity_of_its_own() {
    let Some(gpu) = Gpu::open() else { return };
    let instance = instance().expect("Vulkan");
    let again = choose(&instance).expect("the same adapter");
    assert_eq!(identity(&again), Some(gpu.identity));
    let all: Vec<Identity> = instance
        .enumerate_adapters(wgpu::Backends::VULKAN)
        .iter()
        .filter_map(identity)
        .collect();
    assert!(all.contains(&gpu.identity));
    for (i, one) in all.iter().enumerate() {
        assert!(!all[..i].contains(one), "two adapters are both {one:?}");
    }
}

/// The extensions `instance` holds to be enabled, and whether the Vulkan
/// loader has the calls of `VK_KHR_display` for it, which it has only for an
/// instance that was made with it.
fn enabled(instance: &wgpu::Instance) -> (Vec<&'static CStr>, bool) {
    // SAFETY: nothing of the instance is destroyed through it.
    let instance = unsafe { instance.as_hal::<Vulkan>() }.expect("Vulkan");
    let shared = instance.shared_instance();
    let monitors = c"vkGetPhysicalDeviceDisplayPropertiesKHR";
    // SAFETY: the instance is live and of this loader, and the name ends in a
    // zero. What comes back is not called.
    let call = unsafe {
        let made = shared.raw_instance().handle();
        shared
            .entry()
            .get_instance_proc_addr(made, monitors.as_ptr())
    };
    (shared.extensions().to_vec(), call.is_some())
}

/// The instance is wgpu's own but for the extensions that drive a monitor,
/// with which V3D opens no window where none is connected, and it comes to
/// the GPU that wgpu's own comes to.
#[test]
fn the_instance_is_wgpus_own_without_the_means_to_drive_a_monitor() {
    const MONITOR: [&CStr; 4] = [
        c"VK_KHR_display",
        c"VK_KHR_get_display_properties2",
        c"VK_EXT_direct_mode_display",
        c"VK_EXT_acquire_drm_display",
    ];
    let Some(gpu) = Gpu::open() else { return };
    let wgpus = wgpu::Instance::new(&wgpu::InstanceDescriptor {
        backends: wgpu::Backends::VULKAN,
        ..Default::default()
    });
    let (all, drives) = enabled(&wgpus);
    assert_eq!(drives, all.contains(&MONITOR[0]), "wgpu's own: {all:?}");
    let ours = instance().expect("Vulkan");
    let (kept, drives) = enabled(&ours);
    assert!(!drives, "the loader has the calls of VK_KHR_display");
    let less: Vec<_> = all.into_iter().filter(|e| !MONITOR.contains(e)).collect();
    assert_eq!(kept, less);
    let [wgpus, ours] = [wgpus, ours].map(|i| choose(&i).expect("an adapter"));
    assert_eq!(wgpus.get_info(), ours.get_info());
    assert_eq!(identity(&wgpus), Some(gpu.identity));
    assert_eq!(identity(&ours), Some(gpu.identity));
}

/// An indirect call is run as its record says, with nothing of wgpu's before
/// it. The third corner of this triangle lies in its buffer, past the part of
/// it that is bound. wgpu's check would have the call draw nothing; Vulkan is
/// told where that part begins and not where it ends, and draws it.
#[test]
fn an_indirect_call_is_left_to_the_gpu() {
    const CORNER: u64 = 8;
    let Some(gpu) = Gpu::open() else { return };
    let shape = Shape {
        width: 8,
        height: 8,
        format: Rgba8Unorm,
    };
    let (picture, _handle, _) = make(&gpu.device, shape).expect("a picture");
    // The colour is that of `DRAWN`.
    let module = gpu
        .device
        .create_shader_module(wgpu::ShaderModuleDescriptor {
            label: None,
            source: wgpu::ShaderSource::Wgsl(
                "@vertex fn corner(@location(0) at: vec2f) -> @builtin(position) vec4f {
                     return vec4f(at, 0.0, 1.0);
                 }
                 @fragment fn colour() -> @location(0) vec4f {
                     return vec4f(0.2, 0.4, 0.6, 0.8);
                 }"
                .into(),
            ),
        });
    let pipeline = gpu
        .device
        .create_render_pipeline(&wgpu::RenderPipelineDescriptor {
            label: None,
            layout: None,
            vertex: wgpu::VertexState {
                module: &module,
                entry_point: Some("corner"),
                compilation_options: Default::default(),
                buffers: &[wgpu::VertexBufferLayout {
                    array_stride: CORNER,
                    step_mode: wgpu::VertexStepMode::Vertex,
                    attributes: &[wgpu::VertexAttribute {
                        format: wgpu::VertexFormat::Float32x2,
                        offset: 0,
                        shader_location: 0,
                    }],
                }],
            },
            primitive: Default::default(),
            depth_stencil: None,
            multisample: Default::default(),
            fragment: Some(wgpu::FragmentState {
                module: &module,
                entry_point: Some("colour"),
                compilation_options: Default::default(),
                targets: &[Some(picture.format().into())],
            }),
            multiview: None,
            cache: None,
        });
    let buffer = |bytes: &[u8], usage: wgpu::BufferUsages| {
        let buffer = gpu.device.create_buffer(&wgpu::BufferDescriptor {
            label: None,
            size: bytes.len() as u64,
            usage: usage | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        gpu.queue.write_buffer(&buffer, 0, bytes);
        buffer
    };
    // One triangle over all of the picture, and more.
    let corners = [-1.0f32, -1.0, 3.0, -1.0, -1.0, 3.0].map(f32::to_le_bytes);
    let corners = buffer(&corners.concat(), wgpu::BufferUsages::VERTEX);
    // Three corners, once, from the first of each.
    let record = [3u32, 1, 0, 0].map(u32::to_le_bytes);
    let record = buffer(&record.concat(), wgpu::BufferUsages::INDIRECT);
    // As in `Gpu::fill`, the upload is a submission of its own.
    gpu.finish(gpu.encoder());
    let mut encoder = gpu.encoder();
    take(&mut encoder, &picture);
    {
        let mut pass = begin(&mut encoder, &picture, wgpu::Color::TRANSPARENT);
        pass.set_pipeline(&pipeline);
        pass.set_vertex_buffer(0, corners.slice(..2 * CORNER));
        // No dispatch: on V3D one whose record shares memory with what it binds may never end.
        pass.draw_indirect(&record, 0);
    }
    give(&mut encoder, &picture);
    gpu.finish(encoder);
    assert_eq!(gpu.wrong(&picture, DRAWN, false), 0, "pixels not drawn");
}

/// The test picture crosses, and it shows what it is there to show: no two
/// of its pixels are alike and none is clear.
#[test]
fn the_test_picture_tells_every_pixel_from_every_other() {
    let all: std::collections::BTreeSet<[u8; 4]> = (0..64)
        .flat_map(|y| (0..64).map(move |x| test_pixel(x, y)))
        .collect();
    assert_eq!(all.len(), 64 * 64);
    assert!(all.iter().all(|p| p[3] != 0));
    let Some(gpu) = Gpu::open() else { return };
    let second = Second::start(&gpu);
    let shape = Shape {
        width: 64,
        height: 64,
        format: Rgba8Unorm,
    };
    let (picture, handle, bytes) = make(&gpu.device, shape).expect("a picture");
    assert!(second.hand(shape, bytes, &handle));
    gpu.fill(&picture, TEST);
    assert_eq!(second.wrong(TEST, false), 0);
    second.end();
}
