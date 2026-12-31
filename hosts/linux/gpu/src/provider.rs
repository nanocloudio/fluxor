//! Native GPU compute and raster over wgpu/Vulkan, headless — the device
//! behind a graph's `linux_gpu`.
//!
//! The generic GPU contract on a real device, with no swapchain and no
//! window: a graph builds and runs here on a Pi 5's V3D exactly as it does on
//! a workstation's discrete card, because nothing in the path touches
//! presentation. A display the graph wires is another process, which this one
//! shares pictures in GPU memory with: a frame the graph exports is copied
//! into one of them on the device, and the display shows it from there
//! (`scanout.rs`). Without a display none is made, and an export is refused.
//!
//! ## The split
//!
//! Validation, handles, views, sealing, residency, fences, dependency order,
//! candidate-output commit, retained item lists and epochs are the shared
//! cores (`crates/fluxor-sdk/src/gpu/`) — the same code the `gpu_replay`
//! provider runs, so both are held to one lifetime corpus. This file owns
//! exactly what wgpu owns: adapters, buffers, textures, samplers, shader
//! modules, bind-group layouts, pipelines, encoders and mapped memory.
//!
//! ## Why a worker thread
//!
//! A cooperative step must not block. Adapter and device creation are
//! asynchronous; shader compilation can take tens of milliseconds; `map_async`
//! completes on a poll. Doing any of that inline would blow a step budget the
//! whole scheduler depends on.
//!
//! So the device lives on a dedicated thread. A step translates admitted work
//! into owned jobs, hands them over, and applies whatever results have come
//! back. The translation is where bytes are copied — an upload leaves the
//! record it arrived in, because the record is gone by the time the queue
//! writes it — and that copy is a real cost, counted rather than hidden.
//!
//! ## Bytes in, bytes out
//!
//! [`GpuProvider`] takes command bytes and produces outcome bytes. It touches
//! no lane, which is what lets the same provider be driven by the provider
//! process in a live graph or on its own against a real adapter. I/O belongs
//! at the edge; this is not the edge.
//!
//! ## What it advertises
//!
//! Only what is executed here and demonstrated on the adapter it actually
//! opened. WGSL is the one accepted program target: SPIR-V passthrough needs
//! an exact-version validation story this provider does not have, so it is
//! refused rather than half-supported. The per-format table is the
//! intersection of what the device was created to guarantee and what the
//! adapter reports, narrowed further to the questions this provider answers:
//! a format whose bytes cannot be copied is not offered at all, depth formats
//! are offered as attachments only, and stencil, multisampling, timestamps,
//! subgroups and surfaces shared with another owner stay absent because none
//! of them is executed here — a union of what wgpu could do would make the
//! capability record worthless. The hand-off to a display is advertised once a
//! picture drawn here was read there as it was drawn, and requests wait until
//! that is known.

use std::collections::HashMap;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::sync::mpsc::{Receiver, Sender, TryRecvError};

use fluxor_abi::wire::le;
use fluxor_sdk::gpu as gpu_wire;

use crate::scanout::{Answer, Ask, Scanout};

// ── Sizing ──────────────────────────────────────────────────────────────

const MAX_RESOURCES: usize = 256;
const MAX_VIEWS: usize = 512;
const MAX_PROGRAMS: usize = 64;
const MAX_PIPELINES: usize = 64;
const MAX_FENCES: usize = 256;
const MAX_SURFACES: usize = 4;
/// The sets of `video_placement` records that the surfaces bring.
const SET_BYTES: usize = MAX_SURFACES * gpu_wire::video_scanout::PLACEMENT_MAX;
/// References one fence may hold: every resource and object a submission
/// reaches, including through the lists it executes.
const REFS_PER_FENCE: usize = 64;
/// Retained item lists, and the references each may hold.
const MAX_ITEM_LISTS: usize = 64;
const REFS_PER_LIST: usize = 64;
/// Largest retained item list, in bytes.
const ITEM_LIST_BYTES: u32 = 256 * 1024;
/// Command bytes buffered from the input channel; one whole record must fit.
const CMD_BUF: usize = gpu_wire::MAX_RECORD + 64 * 1024;
/// Outcome ring, sized to hold several maximal readback chunks so a consumer
/// draining once per step never stalls the device on one large result.
const RING_BYTES: usize = 512 * 1024;
/// Outcome bytes a caller holds before a step adds no more to them. What the
/// step would have added waits in the ring, and a full ring admits nothing.
const OUTCOMES_HELD: usize = 2 * crate::OUTCOME_PIECE;
/// Readback bytes one outcome carries at most: with them it is as long as a
/// lane record, which carries whole outcomes.
const RESULT_BYTES: usize = crate::OUTCOME_PIECE - gpu_wire::HEADER_LEN - gpu_wire::RESULT_PREFIX;
/// Assembly buffer for one chunked program pack at a time.
const PACK_BUF: usize = 1024 * 1024;
/// Row pitch a buffer side of a texture copy is laid out with. wgpu's copy
/// alignment, published rather than hidden behind a staging copy.
pub(crate) const ROW_PITCH_ALIGN: u32 = 256;
/// Upload bytes that share one queue submission at most, where the staging
/// budget allows it: a gathered upload holds its staging until its fence ends.
const GATHERED_UPLOAD_BYTES: u64 = 4 * 1024 * 1024;
/// How long gathered uploads wait for another job before they go to the
/// queue. Longer than the gap between two pieces of one frame's commands, and
/// what a consumer waits at most for an upload that nothing follows.
const GATHER_UPLOADS: std::time::Duration = std::time::Duration::from_millis(2);
/// Buffer-to-texture copies recorded into one command buffer at most.
const TEXTURE_FILL_RUN: usize = 64;

const OWNER: u16 = 0;

// ── Worker protocol ─────────────────────────────────────────────────────
//
// Everything crossing the thread boundary is owned. Nothing borrows a record,
// a table or a device object, so neither side can be blocked by the other's
// lifetimes.

/// The subresource range a texture view names, as a wgpu view needs it.
#[derive(Clone, Copy, Debug)]
struct ViewShape {
    dimension: u8,
    aspect: u8,
    base_mip: u8,
    mip_count: u8,
    base_layer: u32,
    layer_count: u32,
}

impl ViewShape {
    fn of(v: &gpu_wire::ViewSlot) -> Self {
        Self {
            dimension: v.dimension,
            aspect: v.aspect,
            base_mip: v.base_mip,
            mip_count: v.mip_count,
            base_layer: v.base_layer,
            layer_count: v.layer_count,
        }
    }
}

/// One binding of a bind group, in terms of table slots. The binding number
/// is the pack's slot: one number, declared once in the manifest and used
/// unchanged as the shader's `@binding`.
enum Bind {
    Buffer {
        binding: u32,
        slot: u16,
        offset: u64,
        size: u64,
    },
    Texture {
        binding: u32,
        slot: u16,
        shape: ViewShape,
    },
    Sampler {
        binding: u32,
        slot: u16,
    },
}

impl Bind {
    fn binding(&self) -> u32 {
        match self {
            Self::Buffer { binding, .. }
            | Self::Texture { binding, .. }
            | Self::Sampler { binding, .. } => *binding,
        }
    }
}

/// A pipeline and everything bound to it for one item.
struct Bound {
    pipeline: u16,
    binds: Vec<Bind>,
    /// Dynamic offsets in ascending binding order, which is the order wgpu
    /// applies them in.
    dynamic: Vec<u32>,
}

/// `(buffer slot, absolute byte offset, byte length)`.
type Range = (u16, u64, u64);

/// The buffer side of a texture copy.
#[derive(Clone, Copy)]
struct BufferLoc {
    slot: u16,
    offset: u64,
    bytes_per_row: u32,
    rows_per_image: u32,
}

/// The texture side of a texture copy, with the view already resolved to an
/// absolute mip level and layer.
#[derive(Clone, Copy)]
struct TextureLoc {
    slot: u16,
    mip: u32,
    origin: [u32; 3],
    aspect: u8,
}

/// One colour attachment of an explicit pass.
struct ColourOut {
    slot: u16,
    shape: ViewShape,
    resolve: Option<(u16, ViewShape)>,
    /// `Some` to clear to this colour, `None` to load.
    clear: Option<[f32; 4]>,
    store: bool,
}

/// The depth attachment of an explicit pass.
struct DepthOut {
    slot: u16,
    shape: ViewShape,
    depth_clear: Option<f32>,
    depth_store: bool,
    stencil_clear: Option<u32>,
    stencil_store: bool,
}

/// One validated item, in terms of table slots.
enum ExecItem {
    Dispatch {
        bound: Bound,
        groups: [u32; 3],
    },
    DispatchIndirect {
        bound: Bound,
        /// `(buffer slot, absolute byte offset)` of the argument record.
        args: (u16, u64),
    },
    Copy {
        src: u16,
        src_offset: u64,
        dst: u16,
        dst_offset: u64,
        len: u64,
    },
    BufferToTexture {
        src: BufferLoc,
        dst: TextureLoc,
        extent: [u32; 3],
    },
    TextureToBuffer {
        src: TextureLoc,
        dst: BufferLoc,
        extent: [u32; 3],
    },
    TextureToTexture {
        src: TextureLoc,
        dst: TextureLoc,
        extent: [u32; 3],
    },
    BeginPass {
        /// Texture slot of the colour attachment.
        target: u16,
        flags: u32,
        clear: u32,
    },
    BeginPassExt {
        colour: Vec<ColourOut>,
        depth: Option<DepthOut>,
        viewport: Option<[f32; 6]>,
        scissor: Option<[u32; 4]>,
    },
    Draw {
        bound: Bound,
        /// One range per vertex buffer, in buffer order.
        vertex: Vec<Range>,
        /// The index buffer and its `INDEX_*` width, or `None`.
        index: Option<(Range, u8)>,
        first: u32,
        count: u32,
        base_vertex: i32,
        first_instance: u32,
        instances: u32,
    },
    DrawIndirect {
        bound: Bound,
        vertex: Vec<Range>,
        index: Option<(Range, u8)>,
        args: (u16, u64),
        draw_count: u32,
        stride: u32,
    },
    EndPass,
}

/// The request a job answers: its fence slot, and that slot's generation.
///
/// An answer comes back steps later, and by then a device reset may have
/// ended the request and given its slot to another. The generation tells them
/// apart, so a late answer ends nothing but the request it is for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Ticket {
    pub(crate) slot: u16,
    pub(crate) generation: u16,
}

impl Ticket {
    pub(crate) fn of(dev: &gpu_wire::GpuDevice<'_>, slot: u16) -> Self {
        Self {
            slot,
            generation: dev.fence(slot).map_or(0, |f| f.generation),
        }
    }

    /// Whether the slot is still this request's.
    fn stands(self, dev: &gpu_wire::GpuDevice<'_>) -> bool {
        dev.fence(self.slot)
            .is_some_and(|f| f.generation == self.generation && f.state != gpu_wire::FENCE_FREE)
    }
}

enum Job {
    CreateResource {
        fence: Ticket,
        slot: u16,
        /// The slot the core filled: kind, size, usage and, for a texture,
        /// its whole shape. A texture is a texture here, not a buffer, which
        /// could be neither a render target nor sampled.
        res: gpu_wire::ResourceSlot,
    },
    CreateSampler {
        fence: Ticket,
        slot: u16,
        desc: gpu_wire::SamplerDesc,
    },
    /// Destroy the object of a slot the core has given up, which nothing in
    /// flight reaches. Answers nothing of its own: the request that retired
    /// the handle ends at its admission.
    DestroyResource {
        slot: u16,
    },
    LoadProgram {
        fence: Ticket,
        slot: u16,
        wgsl: String,
        entry: String,
    },
    CreatePipeline {
        fence: Ticket,
        slot: u16,
        program: u16,
        /// The program's binding declarations, which the bind-group layout
        /// is built from rather than inferred from the shader.
        bindings: Vec<gpu_wire::PackBinding>,
        /// `Some` for a raster pipeline, carrying everything a draw needs
        /// that the program pack and the submission do not.
        raster: Option<Box<gpu_wire::RasterState>>,
    },
    ReleaseProgram {
        fence: Ticket,
        slot: u16,
    },
    /// Drop the pipeline of a slot the core has given up, like
    /// [`Job::DestroyResource`] and with no answer either.
    ReleasePipeline {
        slot: u16,
    },
    Upload {
        fence: Ticket,
        slot: u16,
        offset: u64,
        bytes: Vec<u8>,
    },
    /// Hand the uploads gathered so far to the queue now: something waits for
    /// their fences. Answers nothing of its own.
    FlushUploads,
    Submit {
        fence: Ticket,
        items: Vec<ExecItem>,
    },
    Readback {
        fence: Ticket,
        slot: u16,
        offset: u64,
        len: u32,
    },
    Drain {
        fence: Ticket,
    },
    /// Prove quiescence, then drop every device object of the old epoch. The
    /// pictures shared with a display are none of them, and stay. Answers the
    /// request that asked for it, where one did.
    Reset {
        fence: Option<Ticket>,
    },
    /// Something for the pictures shared with a display.
    Picture(Ask),
}

enum Done {
    /// The adapter opened; these are the facts it published.
    Ready(Box<AdapterFacts>),
    /// The adapter could not be opened. The provider stays refusing.
    Unavailable(String),
    /// The device is lost, and why. The first of these counts, and nothing
    /// after it does: wgpu takes what a lost device is given without an
    /// error, and does none of it.
    Lost(String),
    Completed {
        fence: Ticket,
        gpu_nanos: u64,
    },
    Failed {
        fence: Ticket,
        reason: u16,
        detail: u32,
    },
    PipelineReady {
        fence: Ticket,
        slot: u16,
        ok: bool,
    },
    Bytes {
        fence: Ticket,
        offset: u64,
        bytes: Vec<u8>,
    },
    /// The answer to a [`Job::Picture`].
    Picture(Answer),
}

/// What the opened adapter can actually do, read off the adapter rather than
/// assumed from the backend's name.
struct AdapterFacts {
    name: String,
    driver: String,
    limits: gpu_wire::DeviceLimits,
}

// ── Module state ────────────────────────────────────────────────────────

/// The thread that owns the adapter, waited for when dropped.
///
/// It closes the device as it ends, which unloads the driver. A process that
/// left its `main` meanwhile would run the driver's exit handlers in code
/// being unmapped.
struct DeviceThread(Option<std::thread::JoinHandle<()>>);

impl DeviceThread {
    /// Whether it has ended, or never began.
    fn has_ended(&self) -> bool {
        self.0
            .as_ref()
            .is_none_or(std::thread::JoinHandle::is_finished)
    }
}

impl Drop for DeviceThread {
    fn drop(&mut self) {
        if let Some(thread) = self.0.take() {
            // A thread that panicked has said so, and has nothing to close.
            let _ = thread.join();
        }
    }
}

/// A GPU provider: command bytes in, outcome bytes out.
pub struct GpuProvider {
    /// Set once the worker answers with an adapter's facts. Nothing is
    /// admitted before then, because there is no device to admit against.
    live: bool,
    /// The adapter could not be opened and never will be in this process.
    unavailable: bool,
    /// Why the device is lost, once it is ([`Self::lost`]).
    lost: Option<String>,
    /// The adapter's name and its driver, once it is open.
    adapter: Option<(String, String)>,

    to_worker: Sender<Job>,
    from_worker: Receiver<Done>,
    /// Behind `to_worker`, whose end is what ends the thread: fields are
    /// dropped in this order.
    device_thread: DeviceThread,

    /// The pictures shared with the display `scanout` leads to; `None`
    /// without one ([`Self::share_pictures`]).
    scanout: Option<Scanout>,
    /// Whether it is known if frames reach that display. No request is
    /// admitted before: its client reads in the capability record how to show
    /// what it draws.
    settled: bool,

    limits: gpu_wire::DeviceLimits,
    /// Which start of the provider this is, as its capability record says.
    provider_epoch: u32,

    cmd: Vec<u8>,
    cmd_len: u32,
    ring: Vec<u8>,
    out_buf: Vec<u8>,

    resources: Vec<gpu_wire::ResourceSlot>,
    views: Vec<gpu_wire::ViewSlot>,
    programs: Vec<gpu_wire::ProgramSlot>,
    pipelines: Vec<gpu_wire::PipelineSlot>,
    fences: Vec<gpu_wire::FenceSlot>,
    surfaces: Vec<gpu_wire::SurfaceSlot>,
    surface_sets: Vec<u8>,
    fence_refs: Vec<gpu_wire::FenceRef>,
    plan: Vec<gpu_wire::PlanEntry>,
    lists: Vec<gpu_wire::ItemListSlot>,
    list_refs: Vec<gpu_wire::ListRef>,
    saved: gpu_wire::DeviceScalars,

    packs: ProgramPacks,
    items: ItemLists,
    out: gpu_wire::OutCursor,
    faulted: bool,

    /// Submissions admitted but not yet runnable, keyed by fence slot. Held
    /// here because the record they were decoded from is gone by the time
    /// their dependencies settle.
    deferred: HashMap<u16, Vec<ExecItem>>,
    /// Readbacks the worker has answered but whose bytes have not all reached
    /// the outcome ring: `(fence, offset, bytes, sent)`.
    pending_bytes: Vec<(Ticket, u64, Vec<u8>, usize)>,
}

/// Chunked program packs on their way to the worker: the one being
/// assembled, and the programs whose packs validated but whose WGSL the
/// worker has not been handed yet.
struct ProgramPacks {
    cursor: gpu_wire::PackCursor,
    /// Assembly buffer for the pack in progress.
    buf: Vec<u8>,
    /// The artifact bytes (WGSL, entry point) of a program the worker has
    /// not been told about yet — a pack is validated by the core before its
    /// WGSL is handed over.
    source: HashMap<u16, (String, String)>,
}

/// Retained item lists, by list slot: those still arriving in chunks, and
/// those the core has validated whole. A ready list is kept as its bytes and
/// walked again every time a submission executes it, so its handles resolve
/// against the tables as they stand at that submission.
#[derive(Default)]
struct ItemLists {
    assembling: HashMap<u16, Vec<u8>>,
    ready: HashMap<u16, Vec<u8>>,
}

// ── The worker ──────────────────────────────────────────────────────────

mod worker {
    use super::{
        AdapterFacts, Bind, Bound, BufferLoc, ColourOut, Done, ExecItem, Job, TextureLoc, Ticket,
        ViewShape, GATHERED_UPLOAD_BYTES, GATHER_UPLOADS, ITEM_LIST_BYTES, ROW_PITCH_ALIGN,
        TEXTURE_FILL_RUN,
    };
    use std::cell::Cell;
    use std::collections::HashMap;
    use std::ops::Range;
    use std::os::fd::OwnedFd;
    use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};

    use fluxor_abi::wire::le;
    use fluxor_gpu_picture as picture;
    use fluxor_sdk::gpu as w;

    use crate::copies;
    use crate::scanout::{Answer, Ask, Shape, Source, TEST};

    thread_local! {
        /// Whether this thread's device is lost. Every call to the device is
        /// made on this thread, so the driver says it here, or a wait here
        /// does not end ([`unfinished`]).
        static LOST: Cell<bool> = const { Cell::new(false) };
    }

    /// Whether the device is lost, with `out` told. The driver's own word is
    /// there already where it gave one, and of two the first counts.
    fn is_lost(out: &Sender<Done>) -> bool {
        let lost = LOST.get();
        if lost {
            let why = "it hangs: work it was given did not end";
            let _ = out.send(Done::Lost(why.to_string()));
        }
        lost
    }

    /// Open an adapter and serve jobs until the channel closes or the device
    /// is lost.
    ///
    /// Every error here becomes a structured outcome rather than a panic: a
    /// GPU that will not open is a capability the graph must be told about,
    /// not a reason to take the process down. One that was open and is lost
    /// is such a reason ([`Done::Lost`]). A driver that says so in a wait has
    /// wgpu panic besides, which ends this thread after its word is sent.
    pub fn run(jobs: Receiver<Job>, out: Sender<Done>, resident_bytes: u64, staging_bytes: u64) {
        // The one a display opens too, chosen without naming a surface: a
        // graph must build where no display server exists.
        let opened = picture::instance().and_then(|vulkan| picture::choose(&vulkan));
        let adapter = match opened {
            Ok(a) => a,
            Err(why) => {
                let _ = out.send(Done::Unavailable(why));
                return;
            }
        };
        let info = adapter.get_info();
        let a = adapter.limits();
        let downlevel = adapter.get_downlevel_capabilities().flags;

        // Request what the contract publishes and nothing more. Each raised
        // limit is one the capability record reports, so a consumer is told
        // the number the device was created to enforce.
        let mut wanted = wgpu::Limits::downlevel_defaults().using_resolution(a.clone());
        wanted.max_storage_buffer_binding_size = a.max_storage_buffer_binding_size;
        wanted.max_uniform_buffer_binding_size = a.max_uniform_buffer_binding_size;
        wanted.max_buffer_size = a.max_buffer_size;
        wanted.max_compute_workgroup_size_x = a.max_compute_workgroup_size_x;
        wanted.max_compute_workgroup_size_y = a.max_compute_workgroup_size_y;
        wanted.max_compute_workgroup_size_z = a.max_compute_workgroup_size_z;
        wanted.max_compute_invocations_per_workgroup = a.max_compute_invocations_per_workgroup;
        wanted.max_compute_workgroups_per_dimension = a.max_compute_workgroups_per_dimension;
        wanted.max_compute_workgroup_storage_size = a.max_compute_workgroup_storage_size;
        wanted.max_texture_array_layers = a.max_texture_array_layers;
        wanted.max_storage_buffers_per_shader_stage = a.max_storage_buffers_per_shader_stage;
        wanted.max_uniform_buffers_per_shader_stage = a.max_uniform_buffers_per_shader_stage;
        wanted.max_storage_textures_per_shader_stage = a.max_storage_textures_per_shader_stage;
        wanted.max_sampled_textures_per_shader_stage = a.max_sampled_textures_per_shader_stage;
        wanted.max_samplers_per_shader_stage = a.max_samplers_per_shader_stage;
        wanted.max_dynamic_uniform_buffers_per_pipeline_layout =
            a.max_dynamic_uniform_buffers_per_pipeline_layout;
        wanted.max_dynamic_storage_buffers_per_pipeline_layout =
            a.max_dynamic_storage_buffers_per_pipeline_layout;
        wanted.max_vertex_buffers = a.max_vertex_buffers;
        wanted.max_vertex_attributes = a.max_vertex_attributes;
        wanted.max_vertex_buffer_array_stride = a.max_vertex_buffer_array_stride;
        wanted.max_color_attachments = a.max_color_attachments;
        wanted.max_color_attachment_bytes_per_sample = a.max_color_attachment_bytes_per_sample;
        // A non-zero first instance in a device-written draw record is one
        // optional feature requested, and only where the adapter has it.
        // Clearing a texture at creation is the other, so that no resource is
        // first initialised inside the submission that uses it.
        let required_features = adapter.features()
            & (wgpu::Features::INDIRECT_FIRST_INSTANCE | wgpu::Features::CLEAR_TEXTURE);
        let (device, queue) =
            match pollster::block_on(adapter.request_device(&wgpu::DeviceDescriptor {
                label: Some("fluxor-gpu"),
                required_features,
                required_limits: wanted,
                memory_hints: picture::MEMORY_HINTS,
                trace: wgpu::Trace::Off,
            })) {
                Ok(pair) => pair,
                Err(e) => {
                    let _ = out.send(Done::Unavailable(format!("device: {e}")));
                    return;
                }
            };

        // Validation errors arrive asynchronously. Logging them is the whole
        // reason a wgpu failure is debuggable at all; the fence that caused
        // one still fails through the normal path.
        device.on_uncaptured_error(Box::new(|e| {
            fluxor_host_lane::error!("wgpu: {e}");
        }));
        // Called once, from within the call that finds the device lost: what
        // is said here goes ahead of whatever that call's job is answered.
        let told = out.clone();
        device.set_device_lost_callback(move |_, why| {
            LOST.set(true);
            let _ = told.send(Done::Lost(why));
        });

        // The DEVICE's limits and features, not the adapter's. The adapter
        // says what it could do; the device says what it was created to
        // enforce — asking for `downlevel_defaults` raises
        // `min_uniform_buffer_offset_alignment` to 256 on hardware whose
        // adapter reports 32, and a capability record has to describe the
        // thing that will answer the requests.
        let facts = Facts {
            adapter: &adapter,
            limits: device.limits(),
            features: device.features(),
            downlevel,
        };
        let mut limits = facts.device_limits(resident_bytes, staging_bytes);
        // A copy fact is a claim about bytes, which no format query answers:
        // each copyable colour format is round-tripped once, and a format
        // whose texels do not come back exactly is withdrawn whole, since
        // every other fact about it is put to use through copies.
        for (id, fact) in limits.formats.iter_mut().enumerate() {
            if *fact & w::FMT_COPY != 0 && !copies_exactly(&device, &queue, id as u32) {
                fluxor_host_lane::warn!("format {id}: copies are not exact; withdrawn");
                *fact = 0;
            }
            if is_lost(&out) {
                return;
            }
        }
        let _ = out.send(Done::Ready(Box::new(AdapterFacts {
            name: info.name.clone(),
            driver: format!("{} ({})", info.driver, info.driver_info),
            limits,
        })));

        let ctx = Ctx {
            device: &device,
            queue: &queue,
            vertex_storage: downlevel.contains(wgpu::DownlevelFlags::VERTEX_STORAGE),
        };
        let mut modules: HashMap<u16, (wgpu::ShaderModule, String)> = HashMap::new();
        let mut objects = DeviceObjects::default();
        let mut uploads = Uploads::new(staging_bytes);
        let mut pictures: HashMap<u8, wgpu::Texture> = HashMap::new();

        // The end of the jobs, or of the device.
        while !is_lost(&out) {
            let job = if uploads.queued {
                match jobs.recv_timeout(GATHER_UPLOADS) {
                    Ok(job) => job,
                    Err(RecvTimeoutError::Timeout) => {
                        uploads.flush(&ctx, &out);
                        continue;
                    }
                    Err(RecvTimeoutError::Disconnected) => {
                        uploads.flush(&ctx, &out);
                        break;
                    }
                }
            } else {
                match jobs.recv() {
                    Ok(job) => job,
                    Err(_) => break,
                }
            };
            // Whatever follows an upload finds its bytes in place, and none
            // of it shares a submission with them.
            if !matches!(job, Job::Upload { .. }) {
                uploads.flush(&ctx, &out);
            }
            let answer = match job {
                Job::CreateResource { fence, slot, res } => settle(
                    fence,
                    ctx.scoped(|| create_resource(&ctx, &mut objects, slot, &res)),
                ),

                Job::CreateSampler { fence, slot, desc } => settle(
                    fence,
                    ctx.scoped(|| {
                        let s = create_sampler(&device, &desc)?;
                        objects.samplers.insert(slot, s);
                        Ok(())
                    }),
                ),

                Job::DestroyResource { slot } => {
                    if let Some(b) = objects.buffers.remove(&slot) {
                        b.destroy();
                    }
                    objects.drop_texture(slot);
                    objects.samplers.remove(&slot);
                    continue;
                }

                Job::LoadProgram {
                    fence,
                    slot,
                    wgsl,
                    entry,
                } => {
                    // Parsing happens here, off the cooperative step, and its
                    // errors become the pipeline's failure rather than a log
                    // line nobody correlates.
                    let module = device.create_shader_module(wgpu::ShaderModuleDescriptor {
                        label: None,
                        source: wgpu::ShaderSource::Wgsl(wgsl.into()),
                    });
                    modules.insert(slot, (module, entry));
                    settle(fence, Ok(()))
                }

                Job::CreatePipeline {
                    fence,
                    slot,
                    program,
                    bindings,
                    raster,
                } => {
                    let Some((module, entry)) = modules.get(&program) else {
                        let _ = out.send(Done::PipelineReady {
                            fence,
                            slot,
                            ok: false,
                        });
                        let _ = out.send(Done::Failed {
                            fence,
                            reason: w::REASON_BAD_HANDLE,
                            detail: u32::from(program),
                        });
                        continue;
                    };
                    // Compilation errors arrive asynchronously, so the scope
                    // is what turns them into this fence's failure instead of
                    // a log line nobody correlates.
                    device.push_error_scope(wgpu::ErrorFilter::Validation);
                    let built = build_pipeline(&ctx, module, entry, &bindings, raster.as_deref());
                    let err = pollster::block_on(device.pop_error_scope());
                    match built.filter(|_| err.is_none()) {
                        Some(pipe) => {
                            objects.pipelines.insert(slot, pipe);
                            let _ = out.send(Done::PipelineReady {
                                fence,
                                slot,
                                ok: true,
                            });
                            settle(fence, Ok(()))
                        }
                        None => {
                            // A shader that does not compile is a graph-visible
                            // outcome, never a silently skipped dispatch or draw.
                            if let Some(e) = err {
                                fluxor_host_lane::warn!("pipeline {slot}: {e}");
                            }
                            let _ = out.send(Done::PipelineReady {
                                fence,
                                slot,
                                ok: false,
                            });
                            settle(fence, Err((w::REASON_BAD_PROGRAM, 0)))
                        }
                    }
                }

                Job::ReleaseProgram { fence, slot } => {
                    // A shader module the graph can no longer name is a leak
                    // that grows for the life of the process.
                    modules.remove(&slot);
                    settle(fence, Ok(()))
                }

                Job::ReleasePipeline { slot } => {
                    objects.pipelines.remove(&slot);
                    continue;
                }

                Job::Upload {
                    fence,
                    slot,
                    offset,
                    bytes,
                } => {
                    let range = offset..offset + bytes.len() as u64;
                    // Of two writes to the same bytes the later one stands,
                    // which two submissions in order make certain.
                    if uploads.touches(slot, &range) {
                        uploads.flush(&ctx, &out);
                    }
                    uploads.queued = true;
                    match ctx.scoped(|| upload(&ctx, &objects, slot, offset, &bytes)) {
                        Ok(()) => {
                            uploads.gather(fence, slot, range);
                            if uploads.full() {
                                uploads.flush(&ctx, &out);
                            }
                            continue;
                        }
                        Err(e) => settle(fence, Err(e)),
                    }
                }

                Job::FlushUploads => continue,

                Job::Submit { fence, items } => {
                    // Scoped, because wgpu reports encoder and bind-group
                    // faults asynchronously. Without this a submission whose
                    // bindings the device refused completes successfully and
                    // draws nothing — the consumer is told its frame was
                    // rendered and reads back an empty target.
                    // Conservative queue completion: every segment is waited
                    // on before the fence is reported. Not a per-submit GPU
                    // timestamp, and the outcome says so rather than
                    // reporting a CPU reading as one.
                    let r = ctx.scoped(|| record_and_submit(&ctx, &mut objects, &items));
                    if let Err((reason, _)) = r {
                        fluxor_host_lane::warn!("submission {}: reason {reason}", fence.slot);
                    }
                    settle(fence, r)
                }

                Job::Readback {
                    fence,
                    slot,
                    offset,
                    len,
                } => match readback(&ctx, &objects, slot, offset, len) {
                    // Bytes only. The fence completes when they have all
                    // reached the outcome ring, which the step decides —
                    // completing here would report a result the consumer has
                    // no way to read.
                    Ok(bytes) => Done::Bytes {
                        fence,
                        offset,
                        bytes,
                    },
                    Err(e) => settle(fence, Err(e)),
                },

                Job::Drain { fence } => {
                    // Physical quiescence, not "the channel is empty": the
                    // device is polled to completion before the fence answers.
                    settle(fence, ctx.quiesce())
                }

                Job::Reset { fence } => {
                    // Quiescence first, reclamation second, and in that order
                    // for a reason: work still in flight can reach any of
                    // these objects, so destroying them before the device has
                    // finished would free memory the GPU is still reading. A
                    // timeout on its own frees nothing precisely because it
                    // proves nothing about this poll.
                    let quiesced = ctx.quiesce().is_ok();
                    for (_, b) in objects.buffers.drain() {
                        b.destroy();
                    }
                    for (_, t) in objects.textures.drain() {
                        t.texture.destroy();
                    }
                    for (_, t) in objects.depths.drain() {
                        t.destroy();
                    }
                    objects.samplers.clear();
                    // Pipelines and shader modules hold compiled code and a
                    // pipeline cache keyed on the old epoch's identities.
                    objects.pipelines.clear();
                    modules.clear();
                    let Some(fence) = fence else {
                        continue;
                    };
                    // The device would not drain, and is lost: its memory
                    // stays with the driver until this process has ended, and
                    // the caller is told the reset did not happen.
                    settle(
                        fence,
                        if quiesced {
                            Ok(())
                        } else {
                            Err((w::REASON_DEVICE_LOST, 0))
                        },
                    )
                }

                Job::Picture(ask) => match share(&ctx, &adapter, &objects, &mut pictures, ask) {
                    Some(answer) => Done::Picture(answer),
                    None => continue,
                },
            };
            let _ = out.send(answer);
        }
    }

    /// A fence's answer from an operation's result.
    fn settle(fence: Ticket, r: Result<(), (u16, u32)>) -> Done {
        match r {
            Ok(()) => Done::Completed {
                fence,
                gpu_nanos: 0,
            },
            Err((reason, detail)) => Done::Failed {
                fence,
                reason,
                detail,
            },
        }
    }

    /// Uploads written to the queue and not yet submitted.
    ///
    /// A queued write sits in a staging belt until some submission carries it,
    /// and a belt entry is not what an upload's fence promises: [`flush`]
    /// submits the belt with no commands beside it and waits, so a completion
    /// is reported true of the device. A run of uploads shares that one
    /// submission and wait. They never share a submission with the work that
    /// reads them: the belt's copies would be ordered before that work by
    /// barriers alone, which drivers that run copies, vertex and compute work
    /// on separate hardware queues do not all honour.
    ///
    /// [`flush`]: Uploads::flush
    struct Uploads {
        /// The fence each upload answers, and the slot and bytes it wrote.
        gathered: Vec<(Ticket, u16, Range<u64>)>,
        /// Whether the staging belt may hold a write. Set before the first is
        /// made: an upload that fails part way leaves writes behind it, and
        /// they must not ride in a later submission either.
        queued: bool,
        /// Bytes gathered, and the most that may be.
        bytes: u64,
        most: u64,
    }

    impl Uploads {
        /// At most half the staging budget is gathered, so uploads still
        /// arriving have the other half to be admitted into.
        fn new(staging_bytes: u64) -> Self {
            Self {
                gathered: Vec::new(),
                queued: false,
                bytes: 0,
                most: GATHERED_UPLOAD_BYTES.min(staging_bytes / 2),
            }
        }

        /// Whether a gathered upload wrote any byte of `range` of `slot`.
        fn touches(&self, slot: u16, range: &Range<u64>) -> bool {
            self.gathered
                .iter()
                .any(|(_, s, r)| *s == slot && r.start < range.end && range.start < r.end)
        }

        fn gather(&mut self, fence: Ticket, slot: u16, range: Range<u64>) {
            self.bytes += range.end - range.start;
            self.gathered.push((fence, slot, range));
        }

        fn full(&self) -> bool {
            self.bytes >= self.most
        }

        /// Submit what is queued, wait for it, and answer every fence.
        fn flush(&mut self, ctx: &Ctx<'_>, out: &Sender<Done>) {
            if !self.queued {
                return;
            }
            let r = ctx.scoped(|| {
                ctx.queue.submit([]);
                ctx.quiesce()
            });
            for (fence, _, _) in self.gathered.drain(..) {
                let _ = out.send(settle(fence, r));
            }
            self.queued = false;
            self.bytes = 0;
        }
    }

    /// The device and its queue, and the one adapter fact recording needs.
    struct Ctx<'a> {
        device: &'a wgpu::Device,
        queue: &'a wgpu::Queue,
        /// Whether read-only storage buffers may be visible to the vertex
        /// stage of a raster pipeline.
        vertex_storage: bool,
    }

    /// A wait that did not end within wgpu's bound: the work has not run, and
    /// the device takes no more. Only the end of this process ends the work
    /// and lets go of what it can reach.
    fn unfinished(_: wgpu::PollError) -> (u16, u32) {
        LOST.set(true);
        (w::REASON_TIMEOUT, 0)
    }

    /// Wait for everything submitted so far. An error is work that has not
    /// run, and the fence that waited says so rather than completing: a
    /// submission that lost the device returned as any other does.
    fn wait_for(device: &wgpu::Device) -> Result<(), (u16, u32)> {
        if LOST.get() {
            return Err((w::REASON_DEVICE_LOST, 0));
        }
        device
            .poll(wgpu::PollType::Wait)
            .map(|_| ())
            .map_err(unfinished)
    }

    impl Ctx<'_> {
        /// What a copy into a texture is made with.
        fn gpu(&self) -> copies::Gpu<'_> {
            copies::Gpu {
                device: self.device,
                queue: self.queue,
            }
        }

        /// [`wait_for`] this device.
        fn quiesce(&self) -> Result<(), (u16, u32)> {
            wait_for(self.device)
        }

        /// Run `f` inside a validation scope, so an error wgpu raises
        /// asynchronously becomes this operation's failure rather than a log
        /// line after the caller was told it succeeded.
        fn scoped(&self, f: impl FnOnce() -> Result<(), (u16, u32)>) -> Result<(), (u16, u32)> {
            self.device.push_error_scope(wgpu::ErrorFilter::Validation);
            let r = f();
            let err = pollster::block_on(self.device.pop_error_scope());
            match (r, err) {
                (Err(e), _) => Err(e),
                (Ok(()), None) => Ok(()),
                (Ok(()), Some(e)) => {
                    fluxor_host_lane::warn!("wgpu refused: {e}");
                    Err((w::REASON_MALFORMED, 0))
                }
            }
        }
    }

    /// The device objects the worker holds for the graph, by slot.
    #[derive(Default)]
    pub struct DeviceObjects {
        pub buffers: HashMap<u16, wgpu::Buffer>,
        pub textures: HashMap<u16, Texture>,
        pub samplers: HashMap<u16, wgpu::Sampler>,
        pub pipelines: HashMap<u16, Pipe>,
        /// Depth attachments of passes that ask the provider for one. Such
        /// an attachment is pass-local and nothing outside a pass can name
        /// it, so it is kept here keyed by extent and reused rather than
        /// allocated per pass, for as long as there is a texture of that
        /// extent.
        pub depths: HashMap<(u32, u32), wgpu::Texture>,
    }

    impl DeviceObjects {
        /// Give up the texture in `slot`, and with the last one of its extent
        /// the depth attachment kept for them. The client's budget counts
        /// textures and not these, so none outlasts what it is counted by.
        fn drop_texture(&mut self, slot: u16) {
            let Some(t) = self.textures.remove(&slot) else {
                return;
            };
            t.texture.destroy();
            let extent = (t.width, t.height);
            if self
                .textures
                .values()
                .any(|o| (o.width, o.height) == extent)
            {
                return;
            }
            if let Some(depth) = self.depths.remove(&extent) {
                depth.destroy();
            }
        }
    }

    /// A texture, with the shape the contract created it with.
    pub struct Texture {
        pub texture: wgpu::Texture,
        pub format: wgpu::TextureFormat,
        /// The contract's `FORMAT_*`, for its byte layout.
        pub format_id: u32,
        pub width: u32,
        pub height: u32,
        pub depth_or_layers: u32,
        pub dimension: u8,
        pub mip_levels: u8,
        pub sample_count: u8,
    }

    /// One built pipeline. The two kinds cannot be interchanged: a draw
    /// against a compute pipeline is a caller error the contract already
    /// refuses, and this makes it unrepresentable here too.
    pub enum Pipe {
        Compute {
            pipeline: wgpu::ComputePipeline,
            layout: wgpu::BindGroupLayout,
        },
        Raster {
            pipeline: wgpu::RenderPipeline,
            layout: wgpu::BindGroupLayout,
            /// The colour format a pipeline without an extension block was
            /// built for, kept so a draw into a provider-attached target of
            /// another format is refused with a reason instead of becoming
            /// an asynchronous driver error after the pipeline was reported
            /// ready.
            colour: Option<wgpu::TextureFormat>,
            /// Whether it was built with a depth attachment.
            depth: bool,
            stencil_reference: u32,
        },
    }

    impl Pipe {
        fn layout(&self) -> &wgpu::BindGroupLayout {
            match self {
                Self::Compute { layout, .. } | Self::Raster { layout, .. } => layout,
            }
        }
    }

    /// Translate the contract's format enumeration into wgpu's.
    ///
    /// `None` for anything with no wgpu equivalent this provider creates —
    /// refused with the number rather than substituted, because a texture
    /// silently created in another format draws the wrong colours and reads
    /// back the wrong bytes.
    pub fn texture_format(format: u32) -> Option<wgpu::TextureFormat> {
        use wgpu::TextureFormat as F;
        Some(match format {
            w::FORMAT_RGBA8_UNORM => F::Rgba8Unorm,
            w::FORMAT_RGBA8_UNORM_SRGB => F::Rgba8UnormSrgb,
            w::FORMAT_BGRA8_UNORM => F::Bgra8Unorm,
            w::FORMAT_BGRA8_UNORM_SRGB => F::Bgra8UnormSrgb,
            w::FORMAT_DEPTH32_FLOAT => F::Depth32Float,
            w::FORMAT_R32_UINT => F::R32Uint,
            w::FORMAT_R8_UNORM => F::R8Unorm,
            w::FORMAT_R8_SNORM => F::R8Snorm,
            w::FORMAT_R8_UINT => F::R8Uint,
            w::FORMAT_R8_SINT => F::R8Sint,
            w::FORMAT_R16_UINT => F::R16Uint,
            w::FORMAT_R16_SINT => F::R16Sint,
            w::FORMAT_R16_FLOAT => F::R16Float,
            w::FORMAT_RG8_UNORM => F::Rg8Unorm,
            w::FORMAT_RG8_SNORM => F::Rg8Snorm,
            w::FORMAT_RG8_UINT => F::Rg8Uint,
            w::FORMAT_RG8_SINT => F::Rg8Sint,
            w::FORMAT_R32_SINT => F::R32Sint,
            w::FORMAT_R32_FLOAT => F::R32Float,
            w::FORMAT_RG16_UINT => F::Rg16Uint,
            w::FORMAT_RG16_SINT => F::Rg16Sint,
            w::FORMAT_RG16_FLOAT => F::Rg16Float,
            w::FORMAT_RGBA8_SNORM => F::Rgba8Snorm,
            w::FORMAT_RGBA8_UINT => F::Rgba8Uint,
            w::FORMAT_RGBA8_SINT => F::Rgba8Sint,
            w::FORMAT_RGB10A2_UNORM => F::Rgb10a2Unorm,
            w::FORMAT_RG11B10_UFLOAT => F::Rg11b10Ufloat,
            w::FORMAT_RG32_UINT => F::Rg32Uint,
            w::FORMAT_RG32_SINT => F::Rg32Sint,
            w::FORMAT_RG32_FLOAT => F::Rg32Float,
            w::FORMAT_RGBA16_UINT => F::Rgba16Uint,
            w::FORMAT_RGBA16_SINT => F::Rgba16Sint,
            w::FORMAT_RGBA16_FLOAT => F::Rgba16Float,
            w::FORMAT_RGBA32_UINT => F::Rgba32Uint,
            w::FORMAT_RGBA32_SINT => F::Rgba32Sint,
            w::FORMAT_RGBA32_FLOAT => F::Rgba32Float,
            w::FORMAT_DEPTH16_UNORM => F::Depth16Unorm,
            w::FORMAT_DEPTH24_PLUS => F::Depth24Plus,
            w::FORMAT_DEPTH24_PLUS_STENCIL8 => F::Depth24PlusStencil8,
            w::FORMAT_STENCIL8 => F::Stencil8,
            _ => return None,
        })
    }

    /// Translate the contract's usage mask into wgpu's texture usages,
    /// within what the format allows.
    ///
    /// `COPY_DST` is added wherever the format permits it: an upload is a
    /// queue write, and a texture nothing can put bytes into is not a
    /// resource any graph wants. So is `COPY_SRC`: a frame is copied from to
    /// be shown, and a copy of a texture's last texel takes the one before it
    /// along ([`copies`]).
    fn texture_usage(usage: u32, allowed: wgpu::TextureUsages) -> wgpu::TextureUsages {
        let mut u = wgpu::TextureUsages::COPY_DST | wgpu::TextureUsages::COPY_SRC;
        if usage & w::USAGE_TEXTURE_SAMPLE != 0 {
            u |= wgpu::TextureUsages::TEXTURE_BINDING;
        }
        if usage & w::USAGE_RENDER_TARGET != 0 {
            u |= wgpu::TextureUsages::RENDER_ATTACHMENT;
        }
        if usage & w::USAGE_STORAGE != 0 {
            u |= wgpu::TextureUsages::STORAGE_BINDING;
        }
        u & allowed
    }

    /// Translate the contract's usage mask into wgpu's.
    ///
    /// `COPY_DST` is added unconditionally: an upload is a queue write, which
    /// wgpu requires the flag for, and a buffer nobody can put bytes into is
    /// not a resource any graph wants.
    fn buffer_usage(usage: u32) -> wgpu::BufferUsages {
        let mut u = wgpu::BufferUsages::COPY_DST;
        if usage & w::USAGE_STORAGE != 0 {
            u |= wgpu::BufferUsages::STORAGE;
        }
        if usage & w::USAGE_UNIFORM != 0 {
            u |= wgpu::BufferUsages::UNIFORM;
        }
        if usage & w::USAGE_VERTEX != 0 {
            u |= wgpu::BufferUsages::VERTEX;
        }
        if usage & w::USAGE_INDEX != 0 {
            u |= wgpu::BufferUsages::INDEX;
        }
        if usage & w::USAGE_INDIRECT != 0 {
            u |= wgpu::BufferUsages::INDIRECT;
        }
        // An indirect buffer is a copy source too: a dispatch's grid record
        // is read off the device before the dispatch is recorded. So is a
        // frame, which is copied from to be shown.
        let copied_from =
            w::USAGE_COPY_SRC | w::USAGE_MAP_READ | w::USAGE_INDIRECT | w::USAGE_SCANOUT;
        if usage & copied_from != 0 {
            u |= wgpu::BufferUsages::COPY_SRC;
        }
        u
    }

    /// Create a resource and zero it before the fence answers.
    ///
    /// Zeroed here, in a submission of its own that completes, rather than
    /// left for wgpu to clear on first use: that clear would be recorded
    /// into the submission that reads the resource, ordered before the read
    /// only by a barrier, and a fresh resource's bytes are then whatever the
    /// driver's ordering makes of the memory's last owner. A buffer is
    /// zeroed by mapping it at creation — zero bytes written from the CPU —
    /// not by a device fill, which on some drivers does not reach the
    /// buffer at all.
    fn create_resource(
        ctx: &Ctx<'_>,
        objects: &mut DeviceObjects,
        slot: u16,
        r: &w::ResourceSlot,
    ) -> Result<(), (u16, u32)> {
        if r.kind != w::KIND_TEXTURE {
            let buf = ctx.device.create_buffer(&wgpu::BufferDescriptor {
                label: None,
                size: r.size.max(4).next_multiple_of(4),
                usage: buffer_usage(r.usage),
                mapped_at_creation: true,
            });
            buf.unmap();
            ctx.queue.submit([]);
            objects.buffers.insert(slot, buf);
            return ctx.quiesce();
        }
        // A format outside the ones this provider creates is refused with
        // the fact rather than substituted.
        let format = texture_format(r.format).ok_or((w::REASON_UNSUPPORTED_FEATURE, r.format))?;
        let allowed = format
            .guaranteed_format_features(ctx.device.features())
            .allowed_usages;
        let depth_or_layers = r.depth_or_layers.max(1);
        let texture = ctx.device.create_texture(&wgpu::TextureDescriptor {
            label: None,
            size: wgpu::Extent3d {
                width: r.width,
                height: r.height,
                depth_or_array_layers: depth_or_layers,
            },
            mip_level_count: u32::from(r.mip_levels.max(1)),
            sample_count: u32::from(r.sample_count.max(1)),
            dimension: if r.dimension == w::TEXTURE_DIM_3D {
                wgpu::TextureDimension::D3
            } else {
                wgpu::TextureDimension::D2
            },
            format,
            usage: texture_usage(r.usage, allowed),
            view_formats: &[],
        });
        if r.dimension == w::TEXTURE_DIM_3D {
            copies::clear_volume(ctx.gpu(), &texture).map_err(unfinished)?;
        } else if ctx
            .device
            .features()
            .contains(wgpu::Features::CLEAR_TEXTURE)
        {
            let mut enc = ctx.device.create_command_encoder(&Default::default());
            enc.clear_texture(&texture, &wgpu::ImageSubresourceRange::default());
            ctx.queue.submit([enc.finish()]);
        }
        objects.textures.insert(
            slot,
            Texture {
                texture,
                format,
                format_id: r.format,
                width: r.width,
                height: r.height,
                depth_or_layers,
                dimension: r.dimension,
                mip_levels: r.mip_levels.max(1),
                sample_count: r.sample_count.max(1),
            },
        );
        ctx.quiesce()
    }

    fn address(mode: u8) -> wgpu::AddressMode {
        match mode {
            w::ADDRESS_REPEAT => wgpu::AddressMode::Repeat,
            w::ADDRESS_MIRROR_REPEAT => wgpu::AddressMode::MirrorRepeat,
            _ => wgpu::AddressMode::ClampToEdge,
        }
    }

    fn filter(f: u8) -> wgpu::FilterMode {
        if f == w::FILTER_LINEAR {
            wgpu::FilterMode::Linear
        } else {
            wgpu::FilterMode::Nearest
        }
    }

    fn compare(c: u8) -> Option<wgpu::CompareFunction> {
        use wgpu::CompareFunction as C;
        Some(match c {
            w::COMPARE_ALWAYS => C::Always,
            w::COMPARE_LESS => C::Less,
            w::COMPARE_LESS_EQUAL => C::LessEqual,
            w::COMPARE_GREATER => C::Greater,
            w::COMPARE_GREATER_EQUAL => C::GreaterEqual,
            w::COMPARE_EQUAL => C::Equal,
            w::COMPARE_NOT_EQUAL => C::NotEqual,
            w::COMPARE_NEVER => C::Never,
            _ => return None,
        })
    }

    fn create_sampler(
        device: &wgpu::Device,
        d: &w::SamplerDesc,
    ) -> Result<wgpu::Sampler, (u16, u32)> {
        let compare_fn = if d.compare == w::COMPARE_NONE {
            None
        } else {
            Some(compare(d.compare).ok_or((w::REASON_MALFORMED, u32::from(d.compare)))?)
        };
        Ok(device.create_sampler(&wgpu::SamplerDescriptor {
            label: None,
            address_mode_u: address(d.address_u),
            address_mode_v: address(d.address_v),
            address_mode_w: address(d.address_w),
            mag_filter: filter(d.mag_filter),
            min_filter: filter(d.min_filter),
            mipmap_filter: filter(d.mip_filter),
            lod_min_clamp: f32::from_bits(d.lod_min_bits),
            lod_max_clamp: f32::from_bits(d.lod_max_bits),
            compare: compare_fn,
            anisotropy_clamp: u16::from(d.max_anisotropy.max(1)),
            border_color: None,
        }))
    }

    fn view_dimension(dim: u8) -> wgpu::TextureViewDimension {
        match dim {
            w::TEXTURE_DIM_2D_ARRAY => wgpu::TextureViewDimension::D2Array,
            w::TEXTURE_DIM_CUBE => wgpu::TextureViewDimension::Cube,
            w::TEXTURE_DIM_CUBE_ARRAY => wgpu::TextureViewDimension::CubeArray,
            w::TEXTURE_DIM_3D => wgpu::TextureViewDimension::D3,
            _ => wgpu::TextureViewDimension::D2,
        }
    }

    fn aspect(a: u8) -> wgpu::TextureAspect {
        match a {
            w::ASPECT_DEPTH => wgpu::TextureAspect::DepthOnly,
            w::ASPECT_STENCIL => wgpu::TextureAspect::StencilOnly,
            _ => wgpu::TextureAspect::All,
        }
    }

    /// A wgpu view over the subresources a contract view names.
    fn view_of(t: &Texture, s: ViewShape) -> wgpu::TextureView {
        t.texture.create_view(&wgpu::TextureViewDescriptor {
            label: None,
            format: None,
            dimension: Some(view_dimension(s.dimension)),
            usage: None,
            aspect: aspect(s.aspect),
            base_mip_level: u32::from(s.base_mip),
            mip_level_count: Some(u32::from(s.mip_count.max(1))),
            base_array_layer: s.base_layer,
            array_layer_count: Some(s.layer_count.max(1)),
        })
    }

    /// An attachment view: one mip, one layer, every aspect the format has —
    /// a pass loads and stores the whole of what it is given.
    fn attachment_of(t: &Texture, s: ViewShape) -> wgpu::TextureView {
        t.texture.create_view(&wgpu::TextureViewDescriptor {
            label: None,
            format: None,
            dimension: Some(wgpu::TextureViewDimension::D2),
            usage: None,
            aspect: wgpu::TextureAspect::All,
            base_mip_level: u32::from(s.base_mip),
            mip_level_count: Some(1),
            base_array_layer: s.base_layer,
            array_layer_count: Some(1),
        })
    }

    // ── Pipelines ───────────────────────────────────────────────────────

    /// The bind-group layout a program's binding declarations describe.
    ///
    /// Built from the manifest rather than inferred from the shader, so a
    /// dynamic offset, a filtering sampler or a storage texture's format is
    /// what the pack declared and the core admitted against, and a shader
    /// that disagrees fails its pipeline instead of binding something else.
    fn bind_layout(
        ctx: &Ctx<'_>,
        bindings: &[w::PackBinding],
        raster: bool,
    ) -> Option<wgpu::BindGroupLayout> {
        let mut entries = Vec::with_capacity(bindings.len());
        for b in bindings {
            let dynamic = b.access & w::BIND_FLAG_DYNAMIC != 0;
            let writes = b.access & w::BIND_ACCESS_WRITE != 0;
            let ty = match b.kind {
                w::BIND_STORAGE | w::BIND_VERTEX | w::BIND_INDEX => wgpu::BindingType::Buffer {
                    ty: wgpu::BufferBindingType::Storage { read_only: !writes },
                    has_dynamic_offset: dynamic,
                    min_binding_size: None,
                },
                w::BIND_UNIFORM => wgpu::BindingType::Buffer {
                    ty: wgpu::BufferBindingType::Uniform,
                    has_dynamic_offset: dynamic,
                    min_binding_size: None,
                },
                w::BIND_TEXTURE => {
                    let (dim, sample, multisampled) = w::texture_decl(b);
                    wgpu::BindingType::Texture {
                        sample_type: match sample {
                            w::SAMPLE_FLOAT => wgpu::TextureSampleType::Float { filterable: true },
                            w::SAMPLE_UNFILTERABLE_FLOAT => {
                                wgpu::TextureSampleType::Float { filterable: false }
                            }
                            w::SAMPLE_UINT => wgpu::TextureSampleType::Uint,
                            w::SAMPLE_SINT => wgpu::TextureSampleType::Sint,
                            _ => wgpu::TextureSampleType::Depth,
                        },
                        view_dimension: view_dimension(dim),
                        multisampled,
                    }
                }
                w::BIND_STORAGE_TEXTURE => {
                    let (dim, _, _) = w::texture_decl(b);
                    wgpu::BindingType::StorageTexture {
                        access: if b.access & w::BIND_ACCESS_READ != 0 {
                            wgpu::StorageTextureAccess::ReadWrite
                        } else {
                            wgpu::StorageTextureAccess::WriteOnly
                        },
                        format: texture_format(b.align)?,
                        view_dimension: view_dimension(dim),
                    }
                }
                w::BIND_SAMPLER => wgpu::BindingType::Sampler(match b.min_size.to_le_bytes()[0] {
                    w::SAMPLER_BIND_FILTERING => wgpu::SamplerBindingType::Filtering,
                    w::SAMPLER_BIND_NON_FILTERING => wgpu::SamplerBindingType::NonFiltering,
                    _ => wgpu::SamplerBindingType::Comparison,
                }),
                _ => return None,
            };
            // A compute binding is the compute stage's. A raster binding is
            // visible to both stages, except what only a fragment stage may
            // reach: writable storage, and read-only storage on a device
            // whose vertex stage has none.
            let visibility = if !raster {
                wgpu::ShaderStages::COMPUTE
            } else {
                let storage_buffer =
                    matches!(b.kind, w::BIND_STORAGE | w::BIND_VERTEX | w::BIND_INDEX);
                let fragment_only = b.kind == w::BIND_STORAGE_TEXTURE
                    || (storage_buffer && (writes || !ctx.vertex_storage));
                if fragment_only {
                    wgpu::ShaderStages::FRAGMENT
                } else {
                    wgpu::ShaderStages::VERTEX_FRAGMENT
                }
            };
            entries.push(wgpu::BindGroupLayoutEntry {
                binding: u32::from(b.slot),
                visibility,
                ty,
                count: None,
            });
        }
        Some(
            ctx.device
                .create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
                    label: None,
                    entries: &entries,
                }),
        )
    }

    fn build_pipeline(
        ctx: &Ctx<'_>,
        module: &wgpu::ShaderModule,
        entry: &str,
        bindings: &[w::PackBinding],
        raster: Option<&w::RasterState>,
    ) -> Option<Pipe> {
        let layout = bind_layout(ctx, bindings, raster.is_some())?;
        let pipeline_layout = ctx
            .device
            .create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
                label: None,
                bind_group_layouts: &[&layout],
                push_constant_ranges: &[],
            });
        Some(match raster {
            Some(st) => Pipe::Raster {
                pipeline: build_raster(ctx.device, module, entry, st, &pipeline_layout)?,
                layout,
                colour: if st.ext.present {
                    None
                } else {
                    texture_format(st.colour_format)
                },
                depth: st.depth_format != w::FORMAT_NONE,
                stencil_reference: if st.ext.present {
                    u32::from(st.ext.stencil_reference)
                } else {
                    0
                },
            },
            None => Pipe::Compute {
                pipeline: ctx
                    .device
                    .create_compute_pipeline(&wgpu::ComputePipelineDescriptor {
                        label: None,
                        layout: Some(&pipeline_layout),
                        module,
                        entry_point: Some(entry),
                        compilation_options: Default::default(),
                        cache: None,
                    }),
                layout,
            },
        })
    }

    fn vertex_format(format: u16) -> Option<wgpu::VertexFormat> {
        use wgpu::VertexFormat as V;
        Some(match format {
            w::VATTR_F32 => V::Float32,
            w::VATTR_F32X2 => V::Float32x2,
            w::VATTR_F32X3 => V::Float32x3,
            w::VATTR_F32X4 => V::Float32x4,
            w::VATTR_U32 => V::Uint32,
            w::VATTR_U32X2 => V::Uint32x2,
            w::VATTR_U32X3 => V::Uint32x3,
            w::VATTR_U32X4 => V::Uint32x4,
            w::VATTR_U8X4_UNORM => V::Unorm8x4,
            w::VATTR_S32 => V::Sint32,
            w::VATTR_S32X2 => V::Sint32x2,
            w::VATTR_S32X3 => V::Sint32x3,
            w::VATTR_S32X4 => V::Sint32x4,
            w::VATTR_U8X2 => V::Uint8x2,
            w::VATTR_U8X4 => V::Uint8x4,
            w::VATTR_S8X2 => V::Sint8x2,
            w::VATTR_S8X4 => V::Sint8x4,
            w::VATTR_U8X2_UNORM => V::Unorm8x2,
            w::VATTR_S8X2_SNORM => V::Snorm8x2,
            w::VATTR_S8X4_SNORM => V::Snorm8x4,
            w::VATTR_U16X2 => V::Uint16x2,
            w::VATTR_U16X4 => V::Uint16x4,
            w::VATTR_S16X2 => V::Sint16x2,
            w::VATTR_S16X4 => V::Sint16x4,
            w::VATTR_U16X2_UNORM => V::Unorm16x2,
            w::VATTR_U16X4_UNORM => V::Unorm16x4,
            w::VATTR_S16X2_SNORM => V::Snorm16x2,
            w::VATTR_S16X4_SNORM => V::Snorm16x4,
            w::VATTR_F16X2 => V::Float16x2,
            w::VATTR_F16X4 => V::Float16x4,
            w::VATTR_UNORM10_10_10_2 => V::Unorm10_10_10_2,
            _ => return None,
        })
    }

    fn blend_factor(f: u8) -> Option<wgpu::BlendFactor> {
        use wgpu::BlendFactor as B;
        Some(match f {
            w::BLEND_FACTOR_ZERO => B::Zero,
            w::BLEND_FACTOR_ONE => B::One,
            w::BLEND_FACTOR_SRC => B::Src,
            w::BLEND_FACTOR_ONE_MINUS_SRC => B::OneMinusSrc,
            w::BLEND_FACTOR_SRC_ALPHA => B::SrcAlpha,
            w::BLEND_FACTOR_ONE_MINUS_SRC_ALPHA => B::OneMinusSrcAlpha,
            w::BLEND_FACTOR_DST => B::Dst,
            w::BLEND_FACTOR_ONE_MINUS_DST => B::OneMinusDst,
            w::BLEND_FACTOR_DST_ALPHA => B::DstAlpha,
            w::BLEND_FACTOR_ONE_MINUS_DST_ALPHA => B::OneMinusDstAlpha,
            w::BLEND_FACTOR_SRC_ALPHA_SATURATED => B::SrcAlphaSaturated,
            _ => return None,
        })
    }

    fn blend_component(src: u8, dst: u8, op: u8) -> Option<wgpu::BlendComponent> {
        use wgpu::BlendOperation as O;
        Some(wgpu::BlendComponent {
            src_factor: blend_factor(src)?,
            dst_factor: blend_factor(dst)?,
            operation: match op {
                w::BLEND_OP_ADD => O::Add,
                w::BLEND_OP_SUBTRACT => O::Subtract,
                w::BLEND_OP_REVERSE_SUBTRACT => O::ReverseSubtract,
                w::BLEND_OP_MIN => O::Min,
                w::BLEND_OP_MAX => O::Max,
                _ => return None,
            },
        })
    }

    fn stencil_op(op: u8) -> Option<wgpu::StencilOperation> {
        use wgpu::StencilOperation as S;
        Some(match op {
            w::STENCIL_KEEP => S::Keep,
            w::STENCIL_ZERO => S::Zero,
            w::STENCIL_REPLACE => S::Replace,
            w::STENCIL_INVERT => S::Invert,
            w::STENCIL_INCREMENT_CLAMP => S::IncrementClamp,
            w::STENCIL_DECREMENT_CLAMP => S::DecrementClamp,
            w::STENCIL_INCREMENT_WRAP => S::IncrementWrap,
            w::STENCIL_DECREMENT_WRAP => S::DecrementWrap,
            _ => return None,
        })
    }

    fn stencil_face(f: w::StencilFace) -> Option<wgpu::StencilFaceState> {
        Some(wgpu::StencilFaceState {
            compare: compare(f.compare)?,
            fail_op: stencil_op(f.fail)?,
            depth_fail_op: stencil_op(f.depth_fail)?,
            pass_op: stencil_op(f.pass)?,
        })
    }

    /// Build a render pipeline from the contract's state descriptor.
    ///
    /// The descriptor was validated by the wire decoder and admitted by the
    /// core before it reached here — formats allocated and renderable,
    /// attributes inside their stride, buffers owning the attributes in
    /// order, depth state consistent with the attachment — so this is a
    /// translation. `None` means a field the contract allocates has no wgpu
    /// equivalent, which is a gap in this provider rather than a caller
    /// error.
    fn build_raster(
        device: &wgpu::Device,
        module: &wgpu::ShaderModule,
        entry: &str,
        st: &w::RasterState,
        layout: &wgpu::PipelineLayout,
    ) -> Option<wgpu::RenderPipeline> {
        let ext = &st.ext;
        let mut attrs: Vec<wgpu::VertexAttribute> = Vec::with_capacity(st.attrs().len());
        for a in st.attrs() {
            attrs.push(wgpu::VertexAttribute {
                format: vertex_format(a.format)?,
                offset: u64::from(a.offset),
                shader_location: u32::from(a.location),
            });
        }
        // Buffers own the attributes in order. A state with no buffer
        // layouts has one stream of `vertex_stride` when it declares any
        // attribute, and none otherwise, so a shader that generates its own
        // positions needs no dummy geometry bound.
        let mut buffers: Vec<wgpu::VertexBufferLayout<'_>> = Vec::new();
        if ext.present && ext.vb_count > 0 {
            let mut at = 0usize;
            for b in ext.buffers() {
                let n = usize::from(b.attr_count);
                buffers.push(wgpu::VertexBufferLayout {
                    array_stride: u64::from(b.stride),
                    step_mode: if b.step == w::STEP_INSTANCE {
                        wgpu::VertexStepMode::Instance
                    } else {
                        wgpu::VertexStepMode::Vertex
                    },
                    attributes: attrs.get(at..at + n)?,
                });
                at += n;
            }
        } else if !attrs.is_empty() {
            buffers.push(wgpu::VertexBufferLayout {
                array_stride: u64::from(st.vertex_stride),
                step_mode: wgpu::VertexStepMode::Vertex,
                attributes: &attrs,
            });
        }

        let mut targets: Vec<Option<wgpu::ColorTargetState>> = Vec::new();
        if ext.present {
            for t in ext.targets() {
                let blend = if t.blend_enable {
                    Some(wgpu::BlendState {
                        color: blend_component(t.colour_src, t.colour_dst, t.colour_op)?,
                        alpha: blend_component(t.alpha_src, t.alpha_dst, t.alpha_op)?,
                    })
                } else {
                    None
                };
                targets.push(Some(wgpu::ColorTargetState {
                    format: texture_format(t.format)?,
                    blend,
                    write_mask: wgpu::ColorWrites::from_bits_truncate(u32::from(t.write_mask)),
                }));
            }
        } else {
            targets.push(Some(wgpu::ColorTargetState {
                format: texture_format(st.colour_format)?,
                blend: match st.blend {
                    w::BLEND_ALPHA => Some(wgpu::BlendState::ALPHA_BLENDING),
                    _ => None,
                },
                write_mask: wgpu::ColorWrites::ALL,
            }));
        }

        let depth_stencil = if st.depth_format == w::FORMAT_NONE {
            None
        } else {
            let stencil = if ext.present && ext.flags & w::RASTER_EXT_STENCIL != 0 {
                wgpu::StencilState {
                    front: stencil_face(ext.stencil_front)?,
                    back: stencil_face(ext.stencil_back)?,
                    read_mask: u32::from(ext.stencil_read_mask),
                    write_mask: u32::from(ext.stencil_write_mask),
                }
            } else {
                wgpu::StencilState::default()
            };
            let bias = if ext.present {
                wgpu::DepthBiasState {
                    constant: ext.depth_bias,
                    slope_scale: f32::from_bits(ext.depth_bias_slope_bits),
                    clamp: f32::from_bits(ext.depth_bias_clamp_bits),
                }
            } else {
                wgpu::DepthBiasState::default()
            };
            Some(wgpu::DepthStencilState {
                format: texture_format(st.depth_format)?,
                depth_write_enabled: st.depth_write,
                depth_compare: compare(st.depth_compare)?,
                stencil,
                bias,
            })
        };

        let strip_index_format = match ext.strip_index_format {
            w::INDEX_U16 if ext.present => Some(wgpu::IndexFormat::Uint16),
            w::INDEX_U32 if ext.present => Some(wgpu::IndexFormat::Uint32),
            _ => None,
        };
        Some(
            device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
                label: None,
                layout: Some(layout),
                vertex: wgpu::VertexState {
                    module,
                    entry_point: Some(entry),
                    compilation_options: Default::default(),
                    buffers: &buffers,
                },
                primitive: wgpu::PrimitiveState {
                    topology: match st.topology {
                        w::TOPOLOGY_TRIANGLE_STRIP => wgpu::PrimitiveTopology::TriangleStrip,
                        w::TOPOLOGY_LINE_LIST => wgpu::PrimitiveTopology::LineList,
                        w::TOPOLOGY_LINE_STRIP => wgpu::PrimitiveTopology::LineStrip,
                        w::TOPOLOGY_POINT_LIST => wgpu::PrimitiveTopology::PointList,
                        _ => wgpu::PrimitiveTopology::TriangleList,
                    },
                    strip_index_format,
                    front_face: match st.front_face {
                        w::FRONT_FACE_CW => wgpu::FrontFace::Cw,
                        _ => wgpu::FrontFace::Ccw,
                    },
                    cull_mode: match st.cull {
                        w::CULL_BACK => Some(wgpu::Face::Back),
                        w::CULL_FRONT => Some(wgpu::Face::Front),
                        _ => None,
                    },
                    unclipped_depth: ext.present && ext.flags & w::RASTER_EXT_DEPTH_CLAMP != 0,
                    polygon_mode: wgpu::PolygonMode::Fill,
                    conservative: false,
                },
                depth_stencil,
                multisample: wgpu::MultisampleState {
                    count: if ext.present {
                        u32::from(ext.sample_count.max(1))
                    } else {
                        1
                    },
                    mask: !0,
                    alpha_to_coverage_enabled: ext.present
                        && ext.flags & w::RASTER_EXT_ALPHA_TO_COVERAGE != 0,
                },
                // The program envelope names one entry, the vertex stage's.
                // A raster module carries exactly one `@fragment` function, and
                // `None` selects it: WGSL needs distinct names for the two
                // stages, so reusing the vertex name could never resolve.
                fragment: Some(wgpu::FragmentState {
                    module,
                    entry_point: None,
                    compilation_options: Default::default(),
                    targets: &targets,
                }),
                multiview: None,
                cache: None,
            }),
        )
    }

    // ── Recording ───────────────────────────────────────────────────────

    /// The bind group one item binds. A program that declares no bindings
    /// still has a group 0 in its layout — empty — and wgpu requires every
    /// group a layout names to be set before a draw or dispatch.
    fn bind_group(
        ctx: &Ctx<'_>,
        objects: &DeviceObjects,
        bound: &Bound,
    ) -> Result<Option<wgpu::BindGroup>, (u16, u32)> {
        let pipe = objects
            .pipelines
            .get(&bound.pipeline)
            .ok_or((w::REASON_BAD_HANDLE, u32::from(bound.pipeline)))?;
        // Texture views first: a bind group entry borrows its view, so every
        // view has to exist before the first entry naming one.
        let mut views = Vec::new();
        for b in &bound.binds {
            if let Bind::Texture { slot, shape, .. } = b {
                let t = objects
                    .textures
                    .get(slot)
                    .ok_or((w::REASON_BAD_HANDLE, u32::from(*slot)))?;
                views.push(view_of(t, *shape));
            }
        }
        let mut next_view = views.iter();
        let mut entries = Vec::with_capacity(bound.binds.len());
        for b in &bound.binds {
            let resource = match b {
                Bind::Buffer {
                    slot, offset, size, ..
                } => wgpu::BindingResource::Buffer(wgpu::BufferBinding {
                    buffer: objects
                        .buffers
                        .get(slot)
                        .ok_or((w::REASON_BAD_HANDLE, u32::from(*slot)))?,
                    offset: *offset,
                    size: std::num::NonZeroU64::new(*size),
                }),
                Bind::Texture { .. } => wgpu::BindingResource::TextureView(
                    next_view.next().ok_or((w::REASON_MALFORMED, 0))?,
                ),
                Bind::Sampler { slot, .. } => wgpu::BindingResource::Sampler(
                    objects
                        .samplers
                        .get(slot)
                        .ok_or((w::REASON_BAD_HANDLE, u32::from(*slot)))?,
                ),
            };
            entries.push(wgpu::BindGroupEntry {
                binding: b.binding(),
                resource,
            });
        }
        Ok(Some(ctx.device.create_bind_group(
            &wgpu::BindGroupDescriptor {
                label: None,
                layout: pipe.layout(),
                entries: &entries,
            },
        )))
    }

    fn buffer(objects: &DeviceObjects, slot: u16) -> Result<&wgpu::Buffer, (u16, u32)> {
        objects
            .buffers
            .get(&slot)
            .ok_or((w::REASON_BAD_HANDLE, u32::from(slot)))
    }

    fn texture(objects: &DeviceObjects, slot: u16) -> Result<&Texture, (u16, u32)> {
        objects
            .textures
            .get(&slot)
            .ok_or((w::REASON_BAD_HANDLE, u32::from(slot)))
    }

    fn extent(e: [u32; 3]) -> wgpu::Extent3d {
        wgpu::Extent3d {
            width: e[0],
            height: e[1],
            depth_or_array_layers: e[2],
        }
    }

    fn texel_copy<'o>(
        objects: &'o DeviceObjects,
        loc: TextureLoc,
    ) -> Result<wgpu::TexelCopyTextureInfo<'o>, (u16, u32)> {
        Ok(wgpu::TexelCopyTextureInfo {
            texture: &texture(objects, loc.slot)?.texture,
            mip_level: loc.mip,
            origin: wgpu::Origin3d {
                x: loc.origin[0],
                y: loc.origin[1],
                z: loc.origin[2],
            },
            aspect: aspect(loc.aspect),
        })
    }

    fn buffer_copy<'o>(
        objects: &'o DeviceObjects,
        loc: BufferLoc,
    ) -> Result<wgpu::TexelCopyBufferInfo<'o>, (u16, u32)> {
        Ok(wgpu::TexelCopyBufferInfo {
            buffer: buffer(objects, loc.slot)?,
            layout: wgpu::TexelCopyBufferLayout {
                offset: loc.offset,
                // Zero is the contract's "one row" or "one image", which is
                // wgpu's "not needed".
                bytes_per_row: (loc.bytes_per_row != 0).then_some(loc.bytes_per_row),
                rows_per_image: (loc.rows_per_image != 0).then_some(loc.rows_per_image),
            },
        })
    }

    /// Record one submission's items in the caller's declared order and run
    /// them to completion.
    ///
    /// Order is the caller's, not an optimiser's: a provider that hoisted
    /// every copy to the end would silently change what the work computes.
    /// The items are cut into segments — a run of dispatches, a run of
    /// buffer-to-texture copies, any other one copy, one render pass — and
    /// each segment is its own queue submission, waited on before the next is
    /// recorded. Barriers inside one command buffer are
    /// what Vulkan promises orders a dispatch's writes before a later draw's
    /// vertex fetch or an indirect read; drivers that schedule compute and
    /// render jobs on separate hardware queues do not all honour them, and a
    /// completed submission is an ordering no driver can get wrong. A
    /// dispatch that reads its grid from a buffer starts a segment of its
    /// own for the same reason: its record may be what the dispatch before
    /// it wrote.
    fn record_and_submit(
        ctx: &Ctx<'_>,
        objects: &mut DeviceObjects,
        items: &[ExecItem],
    ) -> Result<(), (u16, u32)> {
        let mut i = 0usize;
        while i < items.len() {
            let mut enc = ctx.device.create_command_encoder(&Default::default());
            match &items[i] {
                ExecItem::Dispatch { .. } | ExecItem::DispatchIndirect { .. } => {
                    i = record_compute(ctx, objects, &mut enc, items, i)?;
                }
                ExecItem::Copy {
                    src,
                    src_offset,
                    dst,
                    dst_offset,
                    len,
                } => {
                    let s = buffer(objects, *src)?;
                    let d = buffer(objects, *dst)?;
                    enc.copy_buffer_to_buffer(s, *src_offset, d, *dst_offset, *len);
                    i += 1;
                }
                ExecItem::BufferToTexture { .. } => {
                    i = record_texture_fills(ctx, objects, &mut enc, items, i)?;
                }
                ExecItem::TextureToBuffer {
                    src,
                    dst,
                    extent: e,
                } => {
                    enc.copy_texture_to_buffer(
                        texel_copy(objects, *src)?,
                        buffer_copy(objects, *dst)?,
                        extent(*e),
                    );
                    i += 1;
                }
                ExecItem::TextureToTexture {
                    src,
                    dst,
                    extent: e,
                } => {
                    copies::from_texture(
                        ctx.gpu(),
                        &mut enc,
                        texel_copy(objects, *src)?,
                        texel_copy(objects, *dst)?,
                        extent(*e),
                    )
                    .map_err(unfinished)?;
                    i += 1;
                }
                ExecItem::BeginPass { .. } | ExecItem::BeginPassExt { .. } => {
                    i = record_pass(ctx, objects, &mut enc, items, i)?;
                }
                // Reached only if a draw or an end-pass arrived outside a
                // pass, which admission refuses. Failing here rather than
                // ignoring it keeps the two layers' views of the submission
                // from drifting apart silently.
                ExecItem::Draw { .. } | ExecItem::DrawIndirect { .. } | ExecItem::EndPass => {
                    return Err((w::REASON_MALFORMED, 0));
                }
            }
            ctx.queue.submit([enc.finish()]);
            ctx.quiesce()?;
        }
        Ok(())
    }

    /// Record a run of buffer-to-texture copies, answering the index after
    /// the run.
    ///
    /// A copy of the run reads only buffers and writes only textures, so none
    /// reads what another wrote. The run ends before a copy into texels it
    /// already writes, so it means the same in whatever order its copies are
    /// carried out, and asks the driver for no ordering inside it. A copy that
    /// goes by way of a texture of its own is a run of one.
    fn record_texture_fills(
        ctx: &Ctx<'_>,
        objects: &DeviceObjects,
        enc: &mut wgpu::CommandEncoder,
        items: &[ExecItem],
        start: usize,
    ) -> Result<usize, (u16, u32)> {
        let mut filled: Vec<(TextureLoc, [u32; 3])> = Vec::new();
        for item in items[start..].iter().take(TEXTURE_FILL_RUN) {
            let ExecItem::BufferToTexture {
                src,
                dst,
                extent: e,
            } = item
            else {
                break;
            };
            if filled.iter().any(|(d, size)| overlap(d, *size, dst, *e)) {
                break;
            }
            let (to, size) = (texel_copy(objects, *dst)?, extent(*e));
            let alone = copies::by_texture(&to, size);
            if alone && !filled.is_empty() {
                break;
            }
            copies::from_buffer(ctx.gpu(), enc, buffer_copy(objects, *src)?, to, size)
                .map_err(unfinished)?;
            filled.push((*dst, *e));
            if alone {
                break;
            }
        }
        Ok(start + filled.len())
    }

    /// Whether two boxes of texels, each `(origin, size)`, share any of a
    /// mip level of one texture.
    fn overlap(a: &TextureLoc, a_size: [u32; 3], b: &TextureLoc, b_size: [u32; 3]) -> bool {
        a.slot == b.slot
            && a.mip == b.mip
            && (0..3).all(|i| {
                u64::from(a.origin[i]) < u64::from(b.origin[i]) + u64::from(b_size[i])
                    && u64::from(b.origin[i]) < u64::from(a.origin[i]) + u64::from(a_size[i])
            })
    }

    /// Record a run of dispatches in one compute pass, answering the index
    /// after the run.
    fn record_compute(
        ctx: &Ctx<'_>,
        objects: &DeviceObjects,
        enc: &mut wgpu::CommandEncoder,
        items: &[ExecItem],
        mut i: usize,
    ) -> Result<usize, (u16, u32)> {
        let first = i;
        let mut pass = enc.begin_compute_pass(&Default::default());
        while let Some(item) = items.get(i) {
            let bound = match item {
                ExecItem::DispatchIndirect { .. } if i > first => break,
                ExecItem::Dispatch { bound, .. } | ExecItem::DispatchIndirect { bound, .. } => {
                    bound
                }
                _ => break,
            };
            let Some(Pipe::Compute { pipeline, .. }) = objects.pipelines.get(&bound.pipeline)
            else {
                return Err((w::REASON_BAD_HANDLE, u32::from(bound.pipeline)));
            };
            pass.set_pipeline(pipeline);
            if let Some(bg) = bind_group(ctx, objects, bound)? {
                pass.set_bind_group(0, &bg, &bound.dynamic);
            }
            match item {
                ExecItem::Dispatch { groups: g, .. } => pass.dispatch_workgroups(g[0], g[1], g[2]),
                ExecItem::DispatchIndirect {
                    args: (slot, offset),
                    ..
                } => {
                    // A zero dimension dispatches nothing, and a dimension
                    // past the device's limit is a record the hardware could
                    // not run either.
                    let g = grid(ctx, objects, *slot, *offset)?;
                    let max = ctx.device.limits().max_compute_workgroups_per_dimension;
                    if g.iter().all(|&n| n != 0 && n <= max) {
                        pass.dispatch_workgroups(g[0], g[1], g[2]);
                    }
                }
                _ => {}
            }
            i += 1;
        }
        Ok(i)
    }

    /// The grid record an indirect dispatch reads, as the buffer holds it
    /// now.
    ///
    /// Read rather than handed to the driver: the dispatch that reads it
    /// opens its own segment, so every earlier write has completed and the
    /// record is final, and a direct dispatch of the counts read is the
    /// same work on every driver — including those whose indirect compute
    /// path waits on the record's memory and never returns. On V3D the
    /// kernel driver waits for ever, likely because the record shares a
    /// memory object with what the dispatch binds.
    fn grid(
        ctx: &Ctx<'_>,
        objects: &DeviceObjects,
        slot: u16,
        offset: u64,
    ) -> Result<[u32; 3], (u16, u32)> {
        let src = buffer(objects, slot)?;
        let len = w::INDIRECT_DISPATCH_LEN as u64;
        let (staging, bytes) = map_staging(ctx, len, |enc, staging| {
            enc.copy_buffer_to_buffer(src, offset, staging, 0, len);
        })?;
        staging.destroy();
        let at = |k: usize| le::u32_at(&bytes, k * 4).ok_or((w::REASON_MALFORMED, 0));
        Ok([at(0)?, at(1)?, at(2)?])
    }

    /// Record one render pass — its begin item, its draws and its end item —
    /// answering the index after it.
    fn record_pass(
        ctx: &Ctx<'_>,
        objects: &mut DeviceObjects,
        enc: &mut wgpu::CommandEncoder,
        items: &[ExecItem],
        i: usize,
    ) -> Result<usize, (u16, u32)> {
        // Views a pass attaches must exist for the descriptor that names
        // them; they are made here and live until the pass is begun.
        let mut colour_views: Vec<wgpu::TextureView> = Vec::new();
        let mut resolve_views: Vec<Option<wgpu::TextureView>> = Vec::new();
        let mut depth_view: Option<wgpu::TextureView> = None;
        // `Some` for a provider-attached pass: the colour format and whether
        // a provider-owned depth attachment is present, which every draw's
        // pipeline must agree with.
        let mut provider_attached: Option<(wgpu::TextureFormat, bool)> = None;
        let mut colour_ops: Vec<wgpu::Operations<wgpu::Color>> = Vec::new();
        let mut depth_ops: Option<wgpu::Operations<f32>> = None;
        let mut stencil_ops: Option<wgpu::Operations<u32>> = None;
        let mut viewport = None;
        let mut scissor = None;

        match &items[i] {
            ExecItem::BeginPass {
                target,
                flags,
                clear,
            } => {
                let t = texture(objects, *target)?;
                colour_views.push(t.texture.create_view(&Default::default()));
                resolve_views.push(None);
                colour_ops.push(wgpu::Operations {
                    load: if flags & w::PASS_CLEAR_COLOUR != 0 {
                        wgpu::LoadOp::Clear(clear_colour(*clear))
                    } else {
                        wgpu::LoadOp::Load
                    },
                    store: wgpu::StoreOp::Store,
                });
                let want_depth = flags & w::PASS_DEPTH != 0;
                provider_attached = Some((t.format, want_depth));
                if want_depth {
                    let (width, height) = (t.width, t.height);
                    // Pass-local, so the provider owns it: nothing outside the
                    // pass can name, bind, copy or read it back.
                    let tex = objects.depths.entry((width, height)).or_insert_with(|| {
                        ctx.device.create_texture(&wgpu::TextureDescriptor {
                            label: Some("fluxor-gpu-depth"),
                            size: wgpu::Extent3d {
                                width,
                                height,
                                depth_or_array_layers: 1,
                            },
                            mip_level_count: 1,
                            sample_count: 1,
                            dimension: wgpu::TextureDimension::D2,
                            format: wgpu::TextureFormat::Depth32Float,
                            usage: wgpu::TextureUsages::RENDER_ATTACHMENT,
                            view_formats: &[],
                        })
                    });
                    depth_view = Some(tex.create_view(&Default::default()));
                    depth_ops = Some(wgpu::Operations {
                        // Far plane. A reversed-Z consumer asks for
                        // `DEPTH_GREATER` and clears through an explicit
                        // attachment; the comparison is the caller's.
                        load: if flags & w::PASS_CLEAR_DEPTH != 0 {
                            wgpu::LoadOp::Clear(1.0)
                        } else {
                            wgpu::LoadOp::Load
                        },
                        store: wgpu::StoreOp::Store,
                    });
                }
            }
            ExecItem::BeginPassExt {
                colour,
                depth,
                viewport: vp,
                scissor: sc,
            } => {
                for c in colour {
                    colour_views.push(attachment_of(texture(objects, c.slot)?, c.shape));
                    resolve_views.push(match c.resolve {
                        Some((slot, shape)) => Some(attachment_of(texture(objects, slot)?, shape)),
                        None => None,
                    });
                    colour_ops.push(colour_operations(c));
                }
                if let Some(d) = depth {
                    let t = texture(objects, d.slot)?;
                    depth_view = Some(attachment_of(t, d.shape));
                    if t.format.has_depth_aspect() {
                        depth_ops = Some(wgpu::Operations {
                            load: d
                                .depth_clear
                                .map_or(wgpu::LoadOp::Load, wgpu::LoadOp::Clear),
                            store: store(d.depth_store),
                        });
                    }
                    if t.format.has_stencil_aspect() {
                        stencil_ops = Some(wgpu::Operations {
                            load: d
                                .stencil_clear
                                .map_or(wgpu::LoadOp::Load, wgpu::LoadOp::Clear),
                            store: store(d.stencil_store),
                        });
                    }
                }
                viewport = *vp;
                scissor = *sc;
            }
            _ => return Err((w::REASON_MALFORMED, 0)),
        }

        let attachments: Vec<Option<wgpu::RenderPassColorAttachment<'_>>> = colour_views
            .iter()
            .zip(&resolve_views)
            .zip(&colour_ops)
            .map(|((view, resolve), ops)| {
                Some(wgpu::RenderPassColorAttachment {
                    view,
                    depth_slice: None,
                    resolve_target: resolve.as_ref(),
                    ops: *ops,
                })
            })
            .collect();
        let objects: &DeviceObjects = objects;
        let mut pass = enc.begin_render_pass(&wgpu::RenderPassDescriptor {
            label: None,
            color_attachments: &attachments,
            depth_stencil_attachment: depth_view.as_ref().map(|view| {
                wgpu::RenderPassDepthStencilAttachment {
                    view,
                    depth_ops,
                    stencil_ops,
                }
            }),
            timestamp_writes: None,
            occlusion_query_set: None,
        });
        if let Some(v) = viewport {
            pass.set_viewport(v[0], v[1], v[2], v[3], v[4], v[5]);
        }
        if let Some(s) = scissor {
            pass.set_scissor_rect(s[0], s[1], s[2], s[3]);
        }

        let mut i = i + 1;
        while let Some(item) = items.get(i) {
            match item {
                ExecItem::Draw { bound, .. } | ExecItem::DrawIndirect { bound, .. } => {
                    let Some(Pipe::Raster {
                        pipeline,
                        colour,
                        depth,
                        stencil_reference,
                        ..
                    }) = objects.pipelines.get(&bound.pipeline)
                    else {
                        return Err((w::REASON_BAD_HANDLE, u32::from(bound.pipeline)));
                    };
                    // Attachment agreement on a provider-attached pass,
                    // checked rather than assumed: wgpu would raise it
                    // asynchronously, long after this pipeline was reported
                    // ready.
                    if let Some((format, has_depth)) = provider_attached {
                        if *colour != Some(format) {
                            return Err((w::REASON_UNSUPPORTED_FEATURE, 0));
                        }
                        if *depth != has_depth {
                            return Err((w::REASON_MALFORMED, w::PASS_DEPTH));
                        }
                    }
                    pass.set_pipeline(pipeline);
                    pass.set_stencil_reference(*stencil_reference);
                    if let Some(bg) = bind_group(ctx, objects, bound)? {
                        pass.set_bind_group(0, &bg, &bound.dynamic);
                    }
                    record_draw(objects, &mut pass, item)?;
                }
                ExecItem::EndPass => return Ok(i + 1),
                _ => break,
            }
            i += 1;
        }
        // The core proves every pass is closed; a submission that ended
        // inside one would not have been admitted.
        Err((w::REASON_MALFORMED, 0))
    }

    /// Bind one draw's geometry and issue it.
    fn record_draw(
        objects: &DeviceObjects,
        pass: &mut wgpu::RenderPass<'_>,
        item: &ExecItem,
    ) -> Result<(), (u16, u32)> {
        let (vertex, index) = match item {
            ExecItem::Draw { vertex, index, .. } | ExecItem::DrawIndirect { vertex, index, .. } => {
                (vertex, index)
            }
            _ => return Err((w::REASON_MALFORMED, 0)),
        };
        // Geometry a compute dispatch in this same submission, or a fence
        // this one waited on, wrote is bound here directly: no CPU detour,
        // no readback, and the dependency is the submission's own order.
        for (n, (slot, offset, len)) in vertex.iter().enumerate() {
            let vb = buffer(objects, *slot)?;
            pass.set_vertex_buffer(n as u32, vb.slice(*offset..*offset + *len));
        }
        if let Some(((slot, offset, len), fmt)) = index {
            let ib = buffer(objects, *slot)?;
            let format = if *fmt == w::INDEX_U16 {
                wgpu::IndexFormat::Uint16
            } else {
                wgpu::IndexFormat::Uint32
            };
            pass.set_index_buffer(ib.slice(*offset..*offset + *len), format);
        }
        match item {
            ExecItem::Draw {
                first,
                count,
                base_vertex,
                first_instance,
                instances,
                ..
            } => {
                let vertices = *first..first.saturating_add(*count);
                let inst = *first_instance..first_instance.saturating_add(*instances);
                if index.is_some() {
                    pass.draw_indexed(vertices, *base_vertex, inst);
                } else {
                    pass.draw(vertices, inst);
                }
            }
            ExecItem::DrawIndirect {
                args: (slot, offset),
                draw_count,
                stride,
                ..
            } => {
                // The repeated form: `draw_count` records at `stride`, each
                // one draw. Admission reserved against exactly this count.
                let args = buffer(objects, *slot)?;
                for k in 0..u64::from(*draw_count) {
                    let at = offset + k * u64::from(*stride);
                    if index.is_some() {
                        pass.draw_indexed_indirect(args, at);
                    } else {
                        pass.draw_indirect(args, at);
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn store(s: bool) -> wgpu::StoreOp {
        if s {
            wgpu::StoreOp::Store
        } else {
            wgpu::StoreOp::Discard
        }
    }

    fn colour_operations(c: &ColourOut) -> wgpu::Operations<wgpu::Color> {
        wgpu::Operations {
            load: match c.clear {
                Some(v) => wgpu::LoadOp::Clear(wgpu::Color {
                    r: f64::from(v[0]),
                    g: f64::from(v[1]),
                    b: f64::from(v[2]),
                    a: f64::from(v[3]),
                }),
                None => wgpu::LoadOp::Load,
            },
            store: store(c.store),
        }
    }

    /// Unpack a provider-attached pass's `clear_rgba` word into wgpu's linear
    /// clear colour.
    ///
    /// The word is one RGBA8 texel, low byte red, which is the order the
    /// contract's `FORMAT_RGBA8_UNORM` names. No sRGB conversion: the target
    /// format decides that, and applying it twice would wash the clear out.
    fn clear_colour(rgba: u32) -> wgpu::Color {
        let ch = |shift: u32| f64::from((rgba >> shift) & 0xFF) / 255.0;
        wgpu::Color {
            r: ch(0),
            g: ch(8),
            b: ch(16),
            a: ch(24),
        }
    }

    // ── Bytes in and out ────────────────────────────────────────────────

    /// One subresource of a texture in the contract's byte layout: mip-major,
    /// then layer or depth slice, rows of whole blocks packed tight.
    struct Subresource {
        mip: u32,
        slice: u32,
        width: u32,
        height: u32,
        /// Absolute byte offset of the subresource within the layout.
        start: u64,
        row: u64,
        rows: u64,
    }

    impl Subresource {
        fn bytes(&self) -> u64 {
            self.row * self.rows
        }

        /// Row pitch of this subresource in a staging copy.
        fn pitch(&self) -> u64 {
            self.row.next_multiple_of(u64::from(ROW_PITCH_ALIGN))
        }
    }

    /// Every subresource of `t`, in layout order. `None` for a texture whose
    /// bytes have no layout this provider moves: multisampled contents and
    /// depth or stencil aspects never cross the boundary as bytes here.
    fn subresources(t: &Texture) -> Option<Vec<Subresource>> {
        let info = w::format_info(t.format_id)?;
        if t.sample_count != 1 || info.aspect != w::ASPECT_COLOUR {
            return None;
        }
        let (bw, bh, bb) = (
            u32::from(info.block_w),
            u32::from(info.block_h),
            u64::from(info.block_bytes),
        );
        let mut out = Vec::new();
        let mut start = 0u64;
        for mip in 0..u32::from(t.mip_levels) {
            let width = (t.width >> mip).max(1);
            let height = (t.height >> mip).max(1);
            let slices = if t.dimension == w::TEXTURE_DIM_3D {
                (t.depth_or_layers >> mip).max(1)
            } else {
                t.depth_or_layers
            };
            let row = u64::from(width.div_ceil(bw)) * bb;
            let rows = u64::from(height.div_ceil(bh));
            for slice in 0..slices {
                let s = Subresource {
                    mip,
                    slice,
                    width,
                    height,
                    start,
                    row,
                    rows,
                };
                start += s.bytes();
                out.push(s);
            }
        }
        Some(out)
    }

    /// Queue bytes to be written at an absolute offset into a buffer, or into
    /// a texture in the contract's layout. [`Uploads::flush`] hands them to
    /// the device.
    fn upload(
        ctx: &Ctx<'_>,
        objects: &DeviceObjects,
        slot: u16,
        offset: u64,
        bytes: &[u8],
    ) -> Result<(), (u16, u32)> {
        if let Some(t) = objects.textures.get(&slot) {
            return upload_texture(ctx, t, offset, bytes);
        }
        ctx.queue
            .write_buffer(buffer(objects, slot)?, offset, bytes);
        Ok(())
    }

    /// A texture upload, split at subresource boundaries. Each piece must
    /// start and end on a whole row: a partial row has no texel copy, and
    /// writing it would mean reading the rest of the row back first.
    fn upload_texture(
        ctx: &Ctx<'_>,
        t: &Texture,
        offset: u64,
        bytes: &[u8],
    ) -> Result<(), (u16, u32)> {
        let subs = subresources(t).ok_or((w::REASON_UNSUPPORTED_FEATURE, t.format_id))?;
        let end = offset + bytes.len() as u64;
        let bh = w::format_info(t.format_id).map_or(1, |i| u32::from(i.block_h));
        for s in subs
            .iter()
            .filter(|s| s.start < end && offset < s.start + s.bytes())
        {
            let lo = offset.max(s.start) - s.start;
            let hi = end.min(s.start + s.bytes()) - s.start;
            if lo % s.row != 0 || hi % s.row != 0 {
                return Err((w::REASON_BAD_ALIGNMENT, s.row as u32));
            }
            let first_row = (lo / s.row) as u32;
            let rows = ((hi - lo) / s.row) as u32;
            let src = (s.start + lo - offset) as usize;
            let len = (hi - lo) as usize;
            copies::write(
                ctx.gpu(),
                wgpu::TexelCopyTextureInfo {
                    texture: &t.texture,
                    mip_level: s.mip,
                    origin: wgpu::Origin3d {
                        x: 0,
                        y: first_row * bh,
                        z: s.slice,
                    },
                    aspect: wgpu::TextureAspect::All,
                },
                &bytes[src..src + len],
                s.row as u32,
                wgpu::Extent3d {
                    width: s.width,
                    height: (rows * bh).min(s.height - first_row * bh),
                    depth_or_array_layers: 1,
                },
            )
            .map_err(unfinished)?;
        }
        Ok(())
    }

    /// Copy into a mappable staging buffer, wait for it and map it.
    fn map_staging(
        ctx: &Ctx<'_>,
        size: u64,
        record: impl FnOnce(&mut wgpu::CommandEncoder, &wgpu::Buffer),
    ) -> Result<(wgpu::Buffer, Vec<u8>), (u16, u32)> {
        let staging = ctx.device.create_buffer(&wgpu::BufferDescriptor {
            label: None,
            size: size.max(4),
            usage: wgpu::BufferUsages::MAP_READ | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        let mut enc = ctx.device.create_command_encoder(&Default::default());
        ctx.device.push_error_scope(wgpu::ErrorFilter::Validation);
        record(&mut enc, &staging);
        ctx.queue.submit([enc.finish()]);
        if let Some(e) = pollster::block_on(ctx.device.pop_error_scope()) {
            fluxor_host_lane::warn!("readback refused: {e}");
            staging.destroy();
            return Err((w::REASON_MALFORMED, 0));
        }
        let slice = staging.slice(..);
        let (tx, rx) = std::sync::mpsc::channel();
        slice.map_async(wgpu::MapMode::Read, move |r| {
            let _ = tx.send(r);
        });
        ctx.quiesce()?;
        match rx.recv() {
            Ok(Ok(())) => {}
            _ => return Err((w::REASON_TIMEOUT, 0)),
        }
        let bytes = slice.get_mapped_range().to_vec();
        staging.unmap();
        Ok((staging, bytes))
    }

    fn readback(
        ctx: &Ctx<'_>,
        objects: &DeviceObjects,
        slot: u16,
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, (u16, u32)> {
        if let Some(t) = objects.textures.get(&slot) {
            return readback_texture(ctx, t, offset, len);
        }
        let src = buffer(objects, slot)?;
        // Copy sizes and offsets must be 4-aligned for wgpu; round the window
        // out and trim, so a caller's byte-granular request still works.
        let start = offset & !3;
        let lead = (offset - start) as usize;
        let span = ((lead + len as usize) as u64).div_ceil(4) * 4;
        let (staging, bytes) = map_staging(ctx, span, |enc, staging| {
            enc.copy_buffer_to_buffer(src, start, staging, 0, span);
        })?;
        staging.destroy();
        Ok(bytes[lead..lead + len as usize].to_vec())
    }

    /// Read a texture back in the tightly packed layout the contract's size
    /// accounting describes.
    ///
    /// wgpu requires a copy's rows to be 256-byte aligned, which the
    /// contract's layout is not. Each subresource the window touches is
    /// copied into a padded staging region and its rows are compacted here,
    /// so a consumer sees packed rows and the padding never reaches the wire.
    fn readback_texture(
        ctx: &Ctx<'_>,
        t: &Texture,
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, (u16, u32)> {
        let subs = subresources(t).ok_or((w::REASON_UNSUPPORTED_FEATURE, t.format_id))?;
        let end = offset + u64::from(len);
        let touched: Vec<&Subresource> = subs
            .iter()
            .filter(|s| s.start < end && offset < s.start + s.bytes())
            .collect();
        let total: u64 = subs.last().map_or(0, |s| s.start + s.bytes());
        if end > total {
            return Err((w::REASON_BAD_RANGE, 0));
        }
        let mut at = 0u64;
        let mut regions = Vec::with_capacity(touched.len());
        for s in &touched {
            regions.push(at);
            at += s.pitch() * s.rows;
        }
        let (staging, mapped) = map_staging(ctx, at, |enc, staging| {
            for (s, region) in touched.iter().zip(&regions) {
                enc.copy_texture_to_buffer(
                    wgpu::TexelCopyTextureInfo {
                        texture: &t.texture,
                        mip_level: s.mip,
                        origin: wgpu::Origin3d {
                            x: 0,
                            y: 0,
                            z: s.slice,
                        },
                        aspect: wgpu::TextureAspect::All,
                    },
                    wgpu::TexelCopyBufferInfo {
                        buffer: staging,
                        layout: wgpu::TexelCopyBufferLayout {
                            offset: *region,
                            bytes_per_row: Some(s.pitch() as u32),
                            rows_per_image: Some(s.rows as u32),
                        },
                    },
                    wgpu::Extent3d {
                        width: s.width,
                        height: s.height,
                        depth_or_array_layers: 1,
                    },
                );
            }
        })?;
        staging.destroy();
        let mut out = Vec::with_capacity(len as usize);
        for (s, region) in touched.iter().zip(&regions) {
            let lo = offset.max(s.start) - s.start;
            let hi = end.min(s.start + s.bytes()) - s.start;
            let mut pos = lo;
            while pos < hi {
                let row = pos / s.row;
                let within = pos % s.row;
                let take = (s.row - within).min(hi - pos);
                let src = (region + row * s.pitch() + within) as usize;
                out.extend_from_slice(&mapped[src..src + take as usize]);
                pos += take;
            }
        }
        Ok(out)
    }

    // ── Pictures shared with a display ──────────────────────────────────

    /// Do what is asked of the pictures a display has open too, by slot. The
    /// GPU has ended its work on a picture when this returns: nothing makes
    /// the display's work wait for this process's.
    fn share(
        ctx: &Ctx<'_>,
        adapter: &wgpu::Adapter,
        objects: &DeviceObjects,
        pictures: &mut HashMap<u8, wgpu::Texture>,
        ask: Ask,
    ) -> Option<Answer> {
        match ask {
            Ask::Identify => Some(Answer::Identity(picture::identity(adapter))),
            Ask::Make { link, slot, shape } => {
                // The one it replaces goes first, so that no moment holds both.
                pictures.remove(&slot);
                let made = make_picture(ctx, shape).map(|(texture, handle, bytes)| {
                    pictures.insert(slot, texture);
                    (handle, bytes)
                });
                Some(Answer::Made {
                    link,
                    slot,
                    shape,
                    made,
                })
            }
            Ask::DrawTest { link, slot } => {
                let drawn = match pictures.get(&slot) {
                    Some(p) => ctx
                        .scoped(|| draw_test(ctx, p))
                        .map_err(|(reason, _)| format!("it was not drawn (reason {reason})")),
                    None => Err("there is none to draw in".to_string()),
                };
                Some(Answer::Drawn { link, slot, drawn })
            }
            Ask::Fill { link, slot, from } => {
                let filled = match pictures.get(&slot) {
                    Some(p) => ctx.scoped(|| copy_frame(ctx, objects, p, from)),
                    None => Err((w::REASON_BAD_HANDLE, u32::from(slot))),
                };
                Some(Answer::Filled { link, slot, filled })
            }
            Ask::Drop { slot } => {
                pictures.remove(&slot);
                None
            }
        }
    }

    fn make_picture(ctx: &Ctx<'_>, shape: Shape) -> Result<(wgpu::Texture, OwnedFd, u64), String> {
        let format = texture_format(shape.format)
            .ok_or_else(|| format!("format {} is none a picture has", shape.format))?;
        let shape = picture::Shape {
            width: shape.width,
            height: shape.height,
            format,
        };
        picture::make(ctx.device, shape).map_err(|fault| fault.to_string())
    }

    /// Draw the picture that tries the path to the display in `p`, which the
    /// display has just given back.
    fn draw_test(ctx: &Ctx<'_>, p: &wgpu::Texture) -> Result<(), (u16, u32)> {
        // Its rows are as long as a copy wants them, with nothing between.
        const _: () = assert!(TEST.width * 4 == ROW_PITCH_ALIGN);
        let pixels: Vec<u8> = (0..TEST.height)
            .flat_map(|y| (0..TEST.width).flat_map(move |x| picture::test_pixel(x, y)))
            .collect();
        let src = ctx.device.create_buffer(&wgpu::BufferDescriptor {
            label: None,
            size: pixels.len() as u64,
            usage: wgpu::BufferUsages::COPY_SRC,
            mapped_at_creation: true,
        });
        src.slice(..)
            .get_mapped_range_mut()
            .copy_from_slice(&pixels);
        src.unmap();
        // As for an upload: the bytes are in place before anything reads them.
        ctx.queue.submit([]);
        ctx.quiesce()?;
        fill_picture(ctx, p, |enc| {
            enc.copy_buffer_to_texture(
                wgpu::TexelCopyBufferInfo {
                    buffer: &src,
                    layout: wgpu::TexelCopyBufferLayout {
                        offset: 0,
                        bytes_per_row: Some(ROW_PITCH_ALIGN),
                        rows_per_image: Some(TEST.height),
                    },
                },
                p.as_image_copy(),
                p.size(),
            );
            Ok(())
        })?;
        src.destroy();
        Ok(())
    }

    /// Copy the frame at `from` into the picture `p`.
    fn copy_frame(
        ctx: &Ctx<'_>,
        objects: &DeviceObjects,
        p: &wgpu::Texture,
        from: Source,
    ) -> Result<(), (u16, u32)> {
        fill_picture(ctx, p, |enc| {
            match from {
                Source::Buffer { slot, offset } => {
                    let from = BufferLoc {
                        slot,
                        offset,
                        // Four bytes a pixel, in either format a picture has.
                        bytes_per_row: p.width() * 4,
                        rows_per_image: 0,
                    };
                    let from = buffer_copy(objects, from)?;
                    enc.copy_buffer_to_texture(from, p.as_image_copy(), p.size());
                }
                Source::Texture { slot, mip, layer } => {
                    let from = TextureLoc {
                        slot,
                        mip,
                        origin: [0, 0, layer],
                        aspect: w::ASPECT_COLOUR,
                    };
                    let from = texel_copy(objects, from)?;
                    enc.copy_texture_to_texture(from, p.as_image_copy(), p.size());
                }
            }
            Ok(())
        })
    }

    /// Write the picture `p`, which is this process's turn to, with the one
    /// copy that `copy` records, and wait for it. The copy writes all of the
    /// picture: what it held is another frame's, and V3D spoils what lies
    /// beside a rectangle copied into a large picture.
    fn fill_picture(
        ctx: &Ctx<'_>,
        p: &wgpu::Texture,
        copy: impl FnOnce(&mut wgpu::CommandEncoder) -> Result<(), (u16, u32)>,
    ) -> Result<(), (u16, u32)> {
        let mut enc = ctx.device.create_command_encoder(&Default::default());
        picture::take(&mut enc, p);
        copy(&mut enc)?;
        picture::give(&mut enc, p);
        ctx.queue.submit([enc.finish()]);
        ctx.quiesce()
    }

    // ── Capability facts ────────────────────────────────────────────────

    /// Whether a 16×16 texture of `id` returns, through a buffer-to-texture
    /// and a texture-to-buffer copy at the published row pitch, exactly the
    /// bytes it was given. The bytes are pseudo-random, so the texels reach
    /// encodings — packed-float NaNs among them — that a driver copying
    /// through a format conversion rewrites.
    fn copies_exactly(device: &wgpu::Device, queue: &wgpu::Queue, id: u32) -> bool {
        const SIDE: u32 = 16;
        let (Some(format), Some(info)) = (texture_format(id), w::format_info(id)) else {
            return false;
        };
        let row = u64::from(info.block_bytes) * u64::from(SIDE);
        let pitch = u64::from(ROW_PITCH_ALIGN);
        let size = pitch * u64::from(SIDE);
        let mut seed = 0x9E37_79B9_u32;
        let pattern: Vec<u8> = (0..size)
            .map(|_| {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (seed >> 24) as u8
            })
            .collect();
        let usage = wgpu::BufferUsages::COPY_SRC | wgpu::BufferUsages::COPY_DST;
        let src = device.create_buffer(&wgpu::BufferDescriptor {
            label: None,
            size,
            usage,
            mapped_at_creation: true,
        });
        src.slice(..)
            .get_mapped_range_mut()
            .copy_from_slice(&pattern);
        src.unmap();
        // The mapped bytes reach the buffer through a queued write; it is
        // complete before anything reads it.
        queue.submit([]);
        if wait_for(device).is_err() {
            return false;
        }
        let dst = device.create_buffer(&wgpu::BufferDescriptor {
            label: None,
            size,
            usage: wgpu::BufferUsages::COPY_DST | wgpu::BufferUsages::MAP_READ,
            mapped_at_creation: false,
        });
        let extent = wgpu::Extent3d {
            width: SIDE,
            height: SIDE,
            depth_or_array_layers: 1,
        };
        let texture = device.create_texture(&wgpu::TextureDescriptor {
            label: None,
            size: extent,
            mip_level_count: 1,
            sample_count: 1,
            dimension: wgpu::TextureDimension::D2,
            format,
            usage: wgpu::TextureUsages::COPY_SRC | wgpu::TextureUsages::COPY_DST,
            view_formats: &[],
        });
        let layout = |buffer| wgpu::TexelCopyBufferInfo {
            buffer,
            layout: wgpu::TexelCopyBufferLayout {
                offset: 0,
                bytes_per_row: Some(ROW_PITCH_ALIGN),
                rows_per_image: Some(SIDE),
            },
        };
        device.push_error_scope(wgpu::ErrorFilter::Validation);
        // One copy per submission, each waited on: the second reads what the
        // first wrote.
        let mut enc = device.create_command_encoder(&Default::default());
        enc.copy_buffer_to_texture(layout(&src), texture.as_image_copy(), extent);
        queue.submit([enc.finish()]);
        let mut waited = wait_for(device).is_ok();
        let mut enc = device.create_command_encoder(&Default::default());
        enc.copy_texture_to_buffer(texture.as_image_copy(), layout(&dst), extent);
        queue.submit([enc.finish()]);
        let refused = pollster::block_on(device.pop_error_scope()).is_some();
        let (tx, rx) = std::sync::mpsc::channel();
        dst.slice(..).map_async(wgpu::MapMode::Read, move |r| {
            let _ = tx.send(r);
        });
        waited &= wait_for(device).is_ok();
        let exact = !refused && waited && matches!(rx.recv(), Ok(Ok(()))) && {
            let got = dst.slice(..).get_mapped_range();
            (0..u64::from(SIDE)).all(|y| {
                let at = (y * pitch) as usize;
                got[at..at + row as usize] == pattern[at..at + row as usize]
            })
        };
        src.destroy();
        dst.destroy();
        texture.destroy();
        exact
    }

    /// What the facts are read from: the adapter for format support, the
    /// device for limits and features, and the adapter's downlevel flags for
    /// the indirect and vertex-storage questions.
    struct Facts<'a> {
        adapter: &'a wgpu::Adapter,
        limits: wgpu::Limits,
        features: wgpu::Features,
        downlevel: wgpu::DownlevelFlags,
    }

    impl Facts<'_> {
        /// One format's `FMT_*` byte.
        ///
        /// The intersection of what the device guarantees and what the
        /// adapter reports, narrowed to what this provider executes: a
        /// colour format is offered only when its bytes can be copied both
        /// ways, because uploads, readbacks and texture copies are how every
        /// other fact is put to use; storage only where a program may write
        /// it; and a depth format only as an attachment, with no stencil
        /// aspect, since stencil is not executed here. Multisampling and
        /// resolve are never offered — passes and textures here have one
        /// sample.
        fn format(&self, id: u32) -> u8 {
            let Some(format) = texture_format(id) else {
                return 0;
            };
            let guaranteed = format.guaranteed_format_features(self.features);
            let reported = self.adapter.get_texture_format_features(format);
            let usages = guaranteed.allowed_usages & reported.allowed_usages;
            let flags = guaranteed.flags & reported.flags;
            if format.has_stencil_aspect() {
                return 0;
            }
            if format.has_depth_aspect() {
                return if usages.contains(wgpu::TextureUsages::RENDER_ATTACHMENT) {
                    w::FMT_RENDER
                } else {
                    0
                };
            }
            let copy = wgpu::TextureUsages::COPY_SRC | wgpu::TextureUsages::COPY_DST;
            if !usages.contains(copy) {
                return 0;
            }
            let mut f = w::FMT_COPY;
            if usages.contains(wgpu::TextureUsages::TEXTURE_BINDING) {
                f |= w::FMT_SAMPLE;
                if flags.contains(wgpu::TextureFormatFeatureFlags::FILTERABLE) {
                    f |= w::FMT_FILTER;
                }
            }
            if usages.contains(wgpu::TextureUsages::RENDER_ATTACHMENT) {
                f |= w::FMT_RENDER;
                if flags.contains(wgpu::TextureFormatFeatureFlags::BLENDABLE) {
                    f |= w::FMT_BLEND;
                }
            }
            if usages.contains(wgpu::TextureUsages::STORAGE_BINDING)
                && flags.contains(wgpu::TextureFormatFeatureFlags::STORAGE_WRITE_ONLY)
            {
                f |= w::FMT_STORAGE;
            }
            f
        }

        /// Build the contract's device facts.
        ///
        /// Every entry is either read off the device and adapter or is a
        /// decision this provider stands behind. Nothing is inherited from
        /// what another backend can do, and the arithmetic table in
        /// particular is filled from the device's declared features rather
        /// than from what WGSL can spell.
        fn device_limits(&self, resident_bytes: u64, staging_bytes: u64) -> w::DeviceLimits {
            let limits = &self.limits;
            let mut l = w::DeviceLimits::baseline();

            let mut arith = [0u8; w::ARITH_TYPE_COUNT];
            let native = w::ARITH_STORAGE | w::ARITH_COMPUTE | w::ARITH_ACCUM | w::ARITH_NATIVE;
            // WGSL's scalar types on any conformant device.
            arith[w::ARITH_I32] = native;
            arith[w::ARITH_U32] = native;
            arith[w::ARITH_F32] = native;
            // Storable in a buffer, not computable as a type: a packed i8
            // tensor is bytes, and calling that "i8 arithmetic" is the exact
            // confusion the four independent fact bits exist to prevent.
            arith[w::ARITH_I8] = w::ARITH_STORAGE;
            arith[w::ARITH_U8] = w::ARITH_STORAGE;
            arith[w::ARITH_I16] = w::ARITH_STORAGE;
            arith[w::ARITH_U16] = w::ARITH_STORAGE;
            // f16 only where the device says so. On a Pi 5's V3D it does not,
            // and advertising it because "some Vulkan device has it" would be
            // the union-of-backends claim this contract forbids.
            if self.features.contains(wgpu::Features::SHADER_F16) {
                arith[w::ARITH_F16] = native;
            }
            // BF16, packed INT4 and ternary have no path here — native or
            // emulated — so they stay declared absent.
            l.arith_types = arith;
            l.arith_ops = w::AOP_FMA_F32 | w::AOP_ATOMIC_I32;

            // Executed here, so advertised:
            //   - compute and raster, from the contract's pack and state
            //     descriptor, with bind-group layouts built from the pack's
            //     declarations: buffers with dynamic offsets, sampled
            //     textures, samplers and write-only storage textures;
            //   - compute output bound as geometry with no CPU detour: a
            //     buffer created with both usages is one wgpu buffer;
            //   - device reset, because quiescence is demonstrated — the
            //     reset polls the device to completion before it destroys
            //     anything;
            //   - texture copies, explicit attachments and the raster
            //     extension block, several vertex streams with instance
            //     stepping, retained item lists re-walked per submission,
            //     and general submissions run in item order, each segment
            //     completing before the next.
            let mut features = w::FEATURE_COMPUTE
                | w::FEATURE_RASTER
                | w::FEATURE_COMPUTE_TO_RASTER
                | w::FEATURE_READBACK
                | w::FEATURE_DEVICE_RESET
                | w::FEATURE_TEXTURE_COPY
                | w::FEATURE_TEXTURE_BINDING
                | w::FEATURE_STORAGE_TEXTURE
                | w::FEATURE_DYNAMIC_OFFSET
                | w::FEATURE_MIXED_SUBMIT
                | w::FEATURE_ITEM_LIST
                | w::FEATURE_RASTER_EXT
                | w::FEATURE_EXPLICIT_ATTACHMENTS
                | w::FEATURE_VERTEX_STREAMS
                // An indirect dispatch reads its grid record off the device
                // and dispatches it directly, so it needs nothing of the
                // adapter beyond compute.
                | w::FEATURE_INDIRECT_DISPATCH;
            // Indirect draws are a downlevel fact of the adapter, and a
            // device-written first instance an optional feature of them.
            if self
                .downlevel
                .contains(wgpu::DownlevelFlags::INDIRECT_EXECUTION)
            {
                features |= w::FEATURE_INDIRECT_DRAW | w::FEATURE_INDIRECT_DRAW_INDEXED;
                if self
                    .features
                    .contains(wgpu::Features::INDIRECT_FIRST_INSTANCE)
                {
                    features |= w::FEATURE_FIRST_INSTANCE;
                }
            }
            // Still not advertised, because still not executed here: surfaces
            // shared with another owner, subgroups, preemption, stencil,
            // depth clamp, multisampling, read-write storage textures,
            // compressed families — and timestamps: the adapter may carry
            // `TIMESTAMP_QUERY`, but this provider places no query and every
            // completion reports `gpu_nanos` of zero. The hand-off to a
            // display is no fact of the adapter's alone, and is added once it
            // is known (`GpuProvider::follow_display`).
            l.features = features;
            l.features2 = 0;

            for (id, fact) in l.formats.iter_mut().enumerate() {
                *fact = self.format(id as u32);
            }

            l.targets = [
                w::TARGET_WGSL,
                w::TARGET_NONE,
                w::TARGET_NONE,
                w::TARGET_NONE,
            ];
            l.min_align = limits
                .min_storage_buffer_offset_alignment
                .max(limits.min_uniform_buffer_offset_alignment);
            l.storage_align = limits.min_storage_buffer_offset_alignment;
            l.uniform_align = limits.min_uniform_buffer_offset_alignment;
            l.max_bindings =
                (w::MAX_PROGRAM_BINDINGS as u32).min(limits.max_bindings_per_bind_group);
            l.max_workgroup = [
                limits.max_compute_workgroup_size_x,
                limits.max_compute_workgroup_size_y,
                limits.max_compute_workgroup_size_z,
            ];
            l.max_workgroup_invocations = limits.max_compute_invocations_per_workgroup;
            let grid = limits.max_compute_workgroups_per_dimension;
            l.max_grid = [grid, grid, grid];
            l.max_alloc_bytes = limits
                .max_buffer_size
                .min(u64::from(limits.max_storage_buffer_binding_size));
            // Memory budgets are a deployment decision, not an adapter fact:
            // the adapter will happily let a graph allocate until the system
            // dies.
            l.max_resident_bytes = resident_bytes.min(l.max_alloc_bytes.saturating_mul(64));
            // No one allocation can take more than the whole budget, and a
            // request that asks for it is refused as too large, not as one
            // that may fit later.
            l.max_alloc_bytes = l.max_alloc_bytes.min(l.max_resident_bytes);
            l.max_staging_bytes = staging_bytes;
            l.max_scratch_bytes = l.max_resident_bytes;
            l.max_queue_depth = 64;

            l.max_item_list_bytes = ITEM_LIST_BYTES;
            l.max_vertex_buffers = (w::MAX_VERTEX_BUFFERS as u32).min(limits.max_vertex_buffers);
            l.max_vertex_attrs = (w::MAX_VERTEX_ATTRS as u32).min(limits.max_vertex_attributes);
            l.max_vertex_stride = limits.max_vertex_buffer_array_stride;
            l.max_colour_attachments =
                (w::MAX_COLOUR_ATTACHMENTS as u32).min(limits.max_color_attachments);
            l.storage_buffers_per_stage = limits.max_storage_buffers_per_shader_stage;
            l.uniform_buffers_per_stage = limits.max_uniform_buffers_per_shader_stage;
            l.storage_textures_per_stage = limits.max_storage_textures_per_shader_stage;
            l.sampled_textures_per_stage = limits.max_sampled_textures_per_shader_stage;
            l.samplers_per_stage = limits.max_samplers_per_shader_stage;
            l.workgroup_memory = limits.max_compute_workgroup_storage_size;
            l.max_texture_2d = limits.max_texture_dimension_2d;
            l.max_texture_3d = limits.max_texture_dimension_3d;
            l.max_texture_layers = limits.max_texture_array_layers;
            // One sample, no anisotropy and no subgroup facts: none of them
            // is executed here.
            l.sample_counts = 1;
            l.max_anisotropy = 1;
            l.subgroup_min = 0;
            l.subgroup_max = 0;
            l.subgroup_ops = 0;
            l.row_pitch_align = ROW_PITCH_ALIGN;
            l.max_storage_binding = u64::from(limits.max_storage_buffer_binding_size);
            l.max_uniform_binding = u64::from(limits.max_uniform_buffer_binding_size);
            l
        }
    }
}

// ── Driving the provider ────────────────────────────────────────────────

impl GpuProvider {
    /// Open an adapter on a dedicated thread and build the provider around it.
    ///
    /// Returns immediately: the adapter is not open yet, and [`Self::live`]
    /// answers when it is. A constructor that blocked here would put hundreds
    /// of milliseconds of driver initialisation inside whatever called it.
    #[must_use]
    pub fn new(resident_bytes: u64, staging_bytes: u64) -> Self {
        let (to_worker, jobs) = std::sync::mpsc::channel::<Job>();
        let (results, from_worker) = std::sync::mpsc::channel::<Done>();

        let device_thread = std::thread::Builder::new()
            .name("gpu-device".into())
            .spawn(move || worker::run(jobs, results, resident_bytes, staging_bytes))
            .inspect_err(|e| fluxor_host_lane::error!("cannot spawn the device thread: {e}"))
            .ok();

        Self {
            live: false,
            unavailable: false,
            lost: None,
            adapter: None,
            to_worker,
            from_worker,
            device_thread: DeviceThread(device_thread),
            scanout: None,
            settled: true,
            provider_epoch: 1,
            // Until the adapter answers, these size nothing that runs: no
            // request is admitted before `live`.
            limits: gpu_wire::DeviceLimits::baseline(),
            cmd: vec![0u8; CMD_BUF],
            cmd_len: 0,
            ring: vec![0u8; RING_BYTES],
            out_buf: vec![0u8; gpu_wire::MAX_RECORD],
            resources: vec![gpu_wire::ResourceSlot::EMPTY; MAX_RESOURCES],
            views: vec![gpu_wire::ViewSlot::EMPTY; MAX_VIEWS],
            programs: vec![gpu_wire::ProgramSlot::EMPTY; MAX_PROGRAMS],
            pipelines: vec![gpu_wire::PipelineSlot::EMPTY; MAX_PIPELINES],
            fences: vec![gpu_wire::FenceSlot::EMPTY; MAX_FENCES],
            surfaces: vec![gpu_wire::SurfaceSlot::EMPTY; MAX_SURFACES],
            surface_sets: vec![0u8; SET_BYTES],
            fence_refs: vec![gpu_wire::FenceRef::EMPTY; MAX_FENCES * REFS_PER_FENCE],
            plan: vec![gpu_wire::PlanEntry::EMPTY; REFS_PER_FENCE],
            lists: vec![gpu_wire::ItemListSlot::EMPTY; MAX_ITEM_LISTS],
            list_refs: vec![gpu_wire::ListRef::EMPTY; MAX_ITEM_LISTS * REFS_PER_LIST],
            saved: gpu_wire::DeviceScalars::initial(),
            packs: ProgramPacks {
                cursor: gpu_wire::PackCursor::idle(),
                buf: vec![0u8; PACK_BUF],
                source: HashMap::new(),
            },
            items: ItemLists::default(),
            out: gpu_wire::OutCursor::default(),
            faulted: false,
            deferred: HashMap::new(),
            pending_bytes: Vec::new(),
        }
    }

    /// Whether an adapter is open and requests can be admitted.
    #[must_use]
    pub fn live(&self) -> bool {
        self.live
    }

    /// Whether no adapter will ever open in this process — the build has no
    /// backend, or the driver refused. A graph is better told this than left
    /// waiting for outcomes that cannot come.
    #[must_use]
    pub fn unavailable(&self) -> bool {
        self.unavailable
    }

    /// Why the device is lost, once it is: the driver says so, it has not
    /// finished work within the bound wgpu waits, or its thread has ended.
    /// Nothing is taken, done or answered from then on. A client's reset is
    /// no loss.
    ///
    /// A process has one device, so the provider ends with it. The next start
    /// tells the client ([`Self::begin`]) and links to the display afresh.
    #[must_use]
    pub fn lost(&self) -> Option<&str> {
        self.lost.as_deref()
    }

    /// The adapter's name and its driver (`driver (driver info)`), once it
    /// is live: which device, hardware or software, the provider runs on.
    #[must_use]
    pub fn adapter(&self) -> Option<(&str, &str)> {
        self.adapter
            .as_ref()
            .map(|(name, driver)| (name.as_str(), driver.as_str()))
    }

    /// The adapter's published facts, once it is live.
    #[must_use]
    pub fn limits(&self) -> &gpu_wire::DeviceLimits {
        &self.limits
    }

    /// The device's telemetry readings, in instrument-id order: what
    /// [`gpu_wire::DeviceScalars::metrics`] states, as of the last step.
    #[must_use]
    pub fn metrics(&self) -> [(u8, u64); gpu_wire::GPU_METRICS] {
        self.saved.metrics()
    }

    /// Room left in the command buffer.
    #[must_use]
    pub fn command_space(&self) -> usize {
        self.cmd.len() - self.cmd_len as usize
    }

    /// Buffer command bytes, answering how many were taken.
    ///
    /// A short answer is backpressure, not loss: the caller keeps the rest and
    /// offers it again. A faulted stream takes nothing at all.
    pub fn feed(&mut self, bytes: &[u8]) -> usize {
        if self.faulted {
            return 0;
        }
        let room = self.command_space();
        let n = room.min(bytes.len());
        let at = self.cmd_len as usize;
        self.cmd[at..at + n].copy_from_slice(&bytes[..n]);
        self.cmd_len += n as u32;
        n
    }

    /// One cooperative step: apply the worker's answers, admit what is
    /// buffered, dispatch what has become runnable, and append outcome records
    /// to `out`.
    ///
    /// `out` grows by whole records only: a consumer decoding a byte FIFO
    /// cannot recover from half a header. It holds what the caller has not
    /// handed on yet, and once that is two outcome pieces a step adds nothing
    /// to it: the outcomes wait in the ring ([`Self::holds_outcomes`]), then
    /// the requests in the command buffer, then their producer.
    ///
    /// Nothing is admitted until the adapter is open and, with a display on
    /// `scanout`, until it is known whether frames reach it. Once the device
    /// is lost a step does nothing ([`Self::lost`]).
    pub fn step(&mut self, out: &mut Vec<u8>) {
        if self.lost.is_none() {
            self.apply_worker_results();
        }
        if self.lost.is_some() {
            return;
        }
        if self.unavailable {
            self.refuse_buffered(out);
            return;
        }
        self.follow_display();
        if !self.live || !self.settled {
            return;
        }
        self.pump(out);
    }

    /// Whether outcomes wait for the caller to hand on what it holds.
    #[must_use]
    pub fn holds_outcomes(&self) -> bool {
        self.out.pending > 0 || self.saved.out_len > 0
    }

    /// Answer every buffered request with a rejection, because no device will
    /// ever open here.
    fn refuse_buffered(&mut self, out: &mut Vec<u8>) {
        gpu_wire::refuse_records(
            &mut self.cmd,
            &mut self.cmd_len,
            &mut self.faulted,
            gpu_wire::REASON_DEVICE_LOST,
            |bytes| hand_over(out, bytes),
        );
    }
}

/// Give the caller a run of whole outcome records, unless it holds
/// [`OUTCOMES_HELD`] already. Answers how many bytes it took: all or none.
fn hand_over(out: &mut Vec<u8>, bytes: &[u8]) -> i32 {
    if out.len() >= OUTCOMES_HELD {
        return 0;
    }
    out.extend_from_slice(bytes);
    bytes.len() as i32
}

/// The device's tables, borrowed for one step.
macro_rules! tables {
    ($resources:expr, $views:expr, $programs:expr, $pipelines:expr, $fences:expr,
     $surfaces:expr, $ring:expr, $fence_refs:expr, $plan:expr, $lists:expr,
     $list_refs:expr) => {
        gpu_wire::GpuTables {
            resources: $resources,
            views: $views,
            programs: $programs,
            pipelines: $pipelines,
            fences: $fences,
            surfaces: $surfaces,
            outcomes: $ring,
            fence_refs: $fence_refs,
            plan: $plan,
            lists: $lists,
            list_refs: $list_refs,
            // No catalogue programs are executed here.
            catalogue: &[],
        }
    };
}

impl GpuProvider {
    /// Take `incarnation` as this start's and announce it: the first bytes in
    /// `out` say `OUT_DEVICE_LOST`, before an adapter is open and whether or
    /// not one will be. Whoever reads them may hold handles of an earlier
    /// start, which ended with it, and requests that start never answered.
    /// Both epochs are this start's own, so what was meant for that one does
    /// not pass for something of this one's.
    pub fn begin(&mut self, incarnation: [u8; 16], out: &mut Vec<u8>) {
        let [a, b, c, d, e, f, ..] = incarnation;
        self.provider_epoch = u32::from_le_bytes([a, b, c, d]);
        let mut announced = [0u8; gpu_wire::RESERVE_LOST];
        let n = self.with_device(|dev| {
            dev.begin(u16::from_le_bytes([e, f]));
            dev.drain_outcomes(&mut announced)
        });
        out.extend_from_slice(&announced[..n]);
    }

    /// Give the device's broker what the sink of `scanout` says of a frame.
    pub fn scanout_outcome(&mut self, rec: &[u8]) {
        if let Some(s) = &mut self.scanout {
            s.outcome(rec);
        }
        self.with_device(|dev| dev.scanout_outcome(rec));
    }

    /// `scanout` leads to a display, which a link comes to
    /// ([`Self::linked`]): find out whether this GPU shares pictures with it,
    /// and take no request before that is known. No clock ends the wait: a
    /// display that does not start is started again, and this client has
    /// nowhere else to show what it draws.
    pub fn share_pictures(&mut self) {
        self.scanout = Some(Scanout::new());
        self.settled = false;
        ask_worker(&mut self.scanout, &self.to_worker);
    }

    /// Advertise the hand-off to the display if frames reach it, by the one
    /// way they go: a copy on the device. Before the first request that is
    /// one more fact of the device. After it the client has read the facts
    /// already, so when another link gives another answer the device is
    /// announced again.
    fn follow_display(&mut self) {
        let Some(presents) = self.scanout.as_ref().and_then(Scanout::presents) else {
            return;
        };
        let advertised = self.limits.features & gpu_wire::FEATURE_PRESENT_HANDOFF != 0;
        if presents {
            self.limits.features |= gpu_wire::FEATURE_PRESENT_HANDOFF;
            self.limits.present_transfer = gpu_wire::video_scanout::TRANSFER_DEVICE_COPY;
        } else {
            self.limits.features &= !gpu_wire::FEATURE_PRESENT_HANDOFF;
            self.limits.present_transfer = gpu_wire::video_scanout::TRANSFER_UNPROVEN;
        }
        if self.settled && presents != advertised {
            self.announce_again();
        }
        self.settled = true;
    }

    /// End the device's epoch for the client, who then holds nothing and asks
    /// for the facts. What the worker made in it goes as at a reset, before
    /// anything the next one asks for.
    fn announce_again(&mut self) {
        self.with_device(|dev| dev.bump_epoch(gpu_wire::NO_SLOT));
        self.deferred.clear();
        self.items.ready.clear();
        self.items.assembling.clear();
        self.packs.source.clear();
        // A worker that is gone took its objects with it, and is reported by
        // the next job that carries a fence.
        let _ = self.to_worker.send(Job::Reset { fence: None });
    }

    /// The display runs, and is linked.
    pub fn linked(&mut self) {
        if let Some(s) = &mut self.scanout {
            s.linked();
        }
        ask_worker(&mut self.scanout, &self.to_worker);
    }

    /// The display's link has ended. The frames it had not answered are
    /// answered as dropped.
    pub fn unlinked(&mut self) {
        let mut scanout = self.scanout.take();
        if let Some(s) = &mut scanout {
            self.with_device(|dev| s.unlinked(dev));
        }
        self.scanout = scanout;
        ask_worker(&mut self.scanout, &self.to_worker);
    }

    /// The display says `msg` on its link. An error is a message this side
    /// cannot go on from.
    pub fn display_says(
        &mut self,
        msg: &[u8],
        handle: Option<OwnedFd>,
    ) -> Result<(), &'static str> {
        let Some(s) = &mut self.scanout else {
            return Err("a message, and no picture is shared with it");
        };
        s.said(msg, handle)?;
        ask_worker(&mut self.scanout, &self.to_worker);
        Ok(())
    }

    /// The next message for the display, and the handle that goes with it,
    /// until [`Self::message_sent`].
    #[must_use]
    pub fn message(&self) -> Option<(&[u8], Option<BorrowedFd<'_>>)> {
        self.scanout.as_ref()?.message()
    }

    /// The link has taken the message.
    pub fn message_sent(&mut self) {
        if let Some(s) = &mut self.scanout {
            s.sent();
        }
    }

    /// The next record for `scanout`, a frame's with the set it brings, until
    /// [`Self::frame_sent`]. The messages there are go first: they tell the
    /// display where the frame is.
    #[must_use]
    pub fn frame(&self) -> Option<&[u8]> {
        self.scanout.as_ref()?.frame()
    }

    /// `scanout` has taken the record.
    pub fn frame_sent(&mut self) {
        if let Some(s) = &mut self.scanout {
            s.frame_sent();
        }
    }

    /// Run `f` on the device over this provider's tables, and keep what it
    /// changed.
    fn with_device<R>(&mut self, f: impl FnOnce(&mut gpu_wire::GpuDevice<'_>) -> R) -> R {
        let mut dev = gpu_wire::GpuDevice::restore(
            tables!(
                &mut self.resources,
                &mut self.views,
                &mut self.programs,
                &mut self.pipelines,
                &mut self.fences,
                &mut self.surfaces,
                &mut self.ring,
                &mut self.fence_refs,
                &mut self.plan,
                &mut self.lists,
                &mut self.list_refs
            ),
            self.limits,
            gpu_wire::BACKEND_WGPU_NATIVE,
            self.provider_epoch,
            self.saved,
        )
        .with_surface_sets(&mut self.surface_sets);
        let r = f(&mut dev);
        self.saved = dev.save();
        r
    }

    /// Drain the worker's answers and apply them to the device.
    fn apply_worker_results(&mut self) {
        let st = self;
        let mut batch: Vec<Done> = Vec::new();
        // Asked first: all that a thread said is there once it has ended.
        let ended = st.device_thread.has_ended();
        loop {
            match st.from_worker.try_recv() {
                Ok(Done::Ready(facts)) => {
                    fluxor_host_lane::info!(
                        "{} via {} — align {} B, workgroup {}x{}x{}, {} \
                         bindings, f16 {}, features {:#010x}",
                        facts.name,
                        facts.driver,
                        facts.limits.min_align,
                        facts.limits.max_workgroup[0],
                        facts.limits.max_workgroup[1],
                        facts.limits.max_workgroup[2],
                        facts.limits.max_bindings,
                        facts.limits.arith_types[gpu_wire::ARITH_F16] & gpu_wire::ARITH_NATIVE != 0,
                        facts.limits.features,
                    );
                    st.limits = facts.limits;
                    st.adapter = Some((facts.name, facts.driver));
                    st.live = true;
                }
                Ok(Done::Unavailable(why)) => {
                    fluxor_host_lane::warn!("no GPU: {why}");
                    st.unavailable = true;
                    if let Some(s) = &mut st.scanout {
                        s.no_gpu();
                    }
                    return;
                }
                Ok(Done::Lost(why)) => {
                    st.lost = Some(why);
                    return;
                }
                Ok(msg) => batch.push(msg),
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
            }
        }
        if ended && st.live {
            st.lost = Some("its thread ended".to_string());
            return;
        }
        if ended && !st.unavailable {
            fluxor_host_lane::error!("the device thread ended before opening an adapter");
            st.unavailable = true;
            if let Some(s) = &mut st.scanout {
                s.no_gpu();
            }
        }
        if batch.is_empty() {
            return;
        }

        let Self {
            to_worker,
            scanout,
            limits,
            provider_epoch,
            ring,
            resources,
            views,
            programs,
            pipelines,
            fences,
            surfaces,
            surface_sets,
            fence_refs,
            plan,
            lists,
            list_refs,
            saved,
            pending_bytes,
            ..
        } = st;
        let mut dev = gpu_wire::GpuDevice::restore(
            tables!(
                resources, views, programs, pipelines, fences, surfaces, ring, fence_refs, plan,
                lists, list_refs
            ),
            *limits,
            gpu_wire::BACKEND_WGPU_NATIVE,
            *provider_epoch,
            *saved,
        )
        .with_surface_sets(surface_sets);
        for msg in batch {
            match msg {
                Done::Completed { fence, .. }
                | Done::Failed { fence, .. }
                | Done::PipelineReady { fence, .. }
                | Done::Bytes { fence, .. }
                    if !fence.stands(&dev) => {}
                Done::Completed { fence, gpu_nanos } => dev.complete(fence.slot, gpu_nanos),
                Done::Failed {
                    fence,
                    reason,
                    detail,
                } => dev.fail(fence.slot, reason, detail),
                Done::PipelineReady { slot, ok, .. } => dev.mark_pipeline_ready(slot, ok),
                // The bytes exist; getting them into the ring may take several
                // steps, and until they are all there the fence is not finished.
                Done::Bytes {
                    fence,
                    offset,
                    bytes,
                } => pending_bytes.push((fence, offset, bytes, 0)),
                Done::Picture(answer) => {
                    if let Some(s) = scanout {
                        s.answered(answer, &mut dev);
                    }
                }
                Done::Ready(_) | Done::Unavailable(_) | Done::Lost(_) => {}
            }
        }
        *saved = dev.save();
        ask_worker(scanout, to_worker);
    }

    /// Admit what is buffered, dispatch what has become runnable, and append
    /// outcome records.
    ///
    /// The state is destructured once: the device borrows the tables for the whole
    /// step, so the command buffer, the pack assembly, the worker handle and the
    /// pending results all have to be disjoint borrows taken at the same moment.
    fn pump(&mut self, sink: &mut Vec<u8>) {
        let Self {
            to_worker,
            scanout,
            limits,
            provider_epoch,
            cmd,
            cmd_len,
            ring,
            out_buf,
            resources,
            views,
            programs,
            pipelines,
            fences,
            surfaces,
            surface_sets,
            fence_refs,
            plan,
            lists,
            list_refs,
            saved,
            packs,
            items,
            out,
            faulted,
            deferred,
            pending_bytes,
            ..
        } = self;

        let mut dev = gpu_wire::GpuDevice::restore(
            tables!(
                resources, views, programs, pipelines, fences, surfaces, ring, fence_refs, plan,
                lists, list_refs
            ),
            *limits,
            gpu_wire::BACKEND_WGPU_NATIVE,
            *provider_epoch,
            *saved,
        )
        .with_surface_sets(surface_sets);
        if let Some(s) = scanout {
            s.count(&mut dev);
        }
        // The caller owns the transport. It takes a run of whole records or
        // refuses it, so the staging cursor never has to hold a partial run.
        let mut write = |bytes: &[u8]| hand_over(sink, bytes);

        // Results the device already has must reach the ring before more work is
        // taken on, or a large readback would be starved by fresh submissions.
        drain_pending_bytes(&mut dev, pending_bytes);
        gpu_wire::flush_outcomes(&mut dev, out_buf, out, &mut write);

        // What the last answers made runnable was admitted before anything
        // that is admitted now, and goes first.
        dispatch(&mut dev, scanout, to_worker, deferred);
        destroy_freed(&mut dev, to_worker);

        let mut state = Translate {
            to_worker,
            scanout,
            packs,
            items,
            deferred,
        };
        gpu_wire::pump_admit(
            &mut dev,
            OWNER,
            cmd,
            cmd_len,
            faulted,
            |dev, record, work| {
                let goes_on = translate(dev, &mut state, record, work);
                // A reset ends the count of what is resident, and leaves the
                // shared pictures: they are in it again before the next request.
                if let Some(s) = &mut *state.scanout {
                    s.count(dev);
                }
                goes_on
            },
        );

        dispatch(&mut dev, scanout, to_worker, deferred);
        drain_pending_bytes(&mut dev, pending_bytes);
        // What ended since the last look gave up its slots too.
        destroy_freed(&mut dev, to_worker);
        gpu_wire::flush_outcomes(&mut dev, out_buf, out, &mut write);
        // Saved last: draining is what advances the ring's cursor, and a save
        // taken before it would roll that cursor back and re-emit every record.
        *saved = dev.save();
    }
}

/// Hand the device thread what the shared pictures need of it.
fn ask_worker(scanout: &mut Option<Scanout>, to_worker: &Sender<Job>) {
    let Some(s) = scanout else {
        return;
    };
    for ask in s.asks() {
        // A worker that is gone took the pictures with it.
        let _ = to_worker.send(Job::Picture(ask));
    }
}

/// Move readback bytes into the outcome ring in bounded chunks, completing a
/// fence only once every byte it owes has landed there.
fn drain_pending_bytes(
    dev: &mut gpu_wire::GpuDevice<'_>,
    pending: &mut Vec<(Ticket, u64, Vec<u8>, usize)>,
) {
    pending.retain(|(fence, ..)| fence.stands(dev));
    let mut i = 0;
    while i < pending.len() {
        let (fence, offset, bytes, sent) = &mut pending[i];
        let mut progressed = true;
        while *sent < bytes.len() && progressed {
            // Sized to what the ring will take now, not to a constant: a chunk
            // the ring cannot hold is re-offered at the same size next step,
            // so a fixed chunk turns a slow readback into a stalled one.
            let room = dev.max_result_chunk().min(RESULT_BYTES);
            if room == 0 {
                break;
            }
            let chunk = (bytes.len() - *sent).min(room);
            progressed = dev.push_result(
                fence.slot,
                *offset + *sent as u64,
                &bytes[*sent..*sent + chunk],
            );
            if progressed {
                *sent += chunk;
            }
        }
        if *sent >= bytes.len() {
            // Every owed byte is in the ring, so the fence can finish. Doing
            // this earlier would report a result the consumer cannot read.
            dev.complete(fence.slot, 0);
            pending.remove(i);
        } else {
            // The ring is full. Leave the rest here and retry next step —
            // dropping it would be indistinguishable from work that never ran.
            i += 1;
        }
    }
}

/// Settle dependencies, and hand the worker what is runnable, in the order it
/// was admitted.
fn dispatch(
    dev: &mut gpu_wire::GpuDevice<'_>,
    scanout: &mut Option<Scanout>,
    to_worker: &Sender<Job>,
    deferred: &mut HashMap<u16, Vec<ExecItem>>,
) {
    dev.advance();
    let mut next = 0;
    let mut frames_wait = false;
    while let Some(fence) = dev.ready_from(next) {
        let (op, order) = dev.fence(fence).map_or((0, next), |f| (f.op, f.order));
        if op == gpu_wire::OP_EXPORT_SURFACE {
            // It stays ready until its frame is on its way, and is passed
            // over. One that waits holds up the frames behind it and no other
            // work.
            next = order + 1;
            if let Some(s) = scanout {
                frames_wait = frames_wait || !s.export(fence, dev);
            }
            continue;
        }
        dev.mark_running(fence);
        let ticket = Ticket::of(dev, fence);
        let job = if let Some(items) = deferred.remove(&fence) {
            Job::Submit {
                fence: ticket,
                items,
            }
        } else if op == gpu_wire::OP_DRAIN {
            Job::Drain { fence: ticket }
        } else if op == gpu_wire::OP_RESET {
            Job::Reset {
                fence: Some(ticket),
            }
        } else if op == gpu_wire::OP_SUBMIT {
            // A submission whose plan is gone cannot be reported as done: the
            // work never reached the queue, and completing it here would be
            // the one failure mode a caller has no way to detect. The provider
            // has lost the ability to run it, which is what device-lost means
            // to a caller that is holding the fence.
            dev.fail(fence, gpu_wire::REASON_DEVICE_LOST, 0);
            continue;
        } else {
            // Nothing to run: the request was handled at admission and the
            // device is waiting for a completion that will never come.
            dev.complete(fence, 0);
            continue;
        };
        if to_worker.send(job).is_err() {
            dev.fail(fence, gpu_wire::REASON_DEVICE_LOST, 0);
        }
    }
    // The copies of frames, ahead of what may destroy the resources they
    // read.
    ask_worker(scanout, to_worker);
}

/// Have the worker destroy the object of every slot the core has given up:
/// of a handle retired with nothing in flight, or of one whose last user has
/// ended since. The core gives a slot out again only once it is named here,
/// so the object is gone before another is made in its place.
fn destroy_freed(dev: &mut gpu_wire::GpuDevice<'_>, to_worker: &Sender<Job>) {
    while let Some(slot) = dev.take_freed() {
        // A worker that is gone took its objects with it, and is reported by
        // the next job that carries a fence.
        let _ = to_worker.send(Job::DestroyResource { slot });
    }
    while let Some(slot) = dev.take_freed_pipeline() {
        let _ = to_worker.send(Job::ReleasePipeline { slot });
    }
}

/// What translation needs beside the device: the worker, the frames on their
/// way to a display, the pack and list assembly, and the plans waiting on
/// their dependencies.
struct Translate<'a> {
    to_worker: &'a Sender<Job>,
    scanout: &'a mut Option<Scanout>,
    packs: &'a mut ProgramPacks,
    items: &'a mut ItemLists,
    deferred: &'a mut HashMap<u16, Vec<ExecItem>>,
}

/// Give the worker the job `fence` waits for.
fn send(
    to_worker: &Sender<Job>,
    dev: &mut gpu_wire::GpuDevice<'_>,
    fence: u16,
    job: impl FnOnce(Ticket) -> Job,
) {
    dev.mark_running(fence);
    if to_worker.send(job(Ticket::of(dev, fence))).is_err() {
        dev.fail(fence, gpu_wire::REASON_DEVICE_LOST, 0);
    }
}

/// Turn one admitted request into an owned job for the worker.
///
/// Everything crossing the thread boundary is copied here, because the record
/// it came from is gone by the time the queue writes it. That copy is the
/// explicit transfer cost this contract insists on reporting rather than
/// hiding. Answers whether admission may continue past this record.
fn translate(
    dev: &mut gpu_wire::GpuDevice<'_>,
    st: &mut Translate<'_>,
    record: &[u8],
    work: gpu_wire::Work,
) -> bool {
    use gpu_wire::Work;
    let ProgramPacks {
        cursor: pack,
        buf: pack_buf,
        source: program_source,
    } = &mut *st.packs;
    let to_worker = st.to_worker;
    // A fence slot is reused as soon as it is released, and a plan left
    // under its index outlives it: the fence that `dispatch` never came to
    // — cancelled, or poisoned by a dependency — left one behind, and the
    // next fence at that index would find it and submit another request's
    // work. So the index is cleared the moment it names something new,
    // before the arms below put anything under it.
    if let Some(fence) = work.fence() {
        st.deferred.remove(&fence);
    }
    // Settled here, with nothing for the device to do.
    let settle = |dev: &mut gpu_wire::GpuDevice<'_>, fence: u16, r: Result<(), (u16, u32)>| {
        dev.mark_running(fence);
        match r {
            Ok(()) => dev.complete(fence, 0),
            Err((reason, detail)) => dev.fail(fence, reason, detail),
        }
    };

    match work {
        Work::None => true,

        Work::CreateBuffer { fence, slot } | Work::CreateTexture { fence, slot } => {
            // The kind comes from the slot the core filled, not from which
            // arm matched: a texture has to become a texture, because a
            // buffer cannot be a render attachment or be sampled.
            let Some(res) = dev.resource(slot).copied() else {
                dev.fail(fence, gpu_wire::REASON_BAD_HANDLE, u32::from(slot));
                return true;
            };
            send(to_worker, dev, fence, |fence| Job::CreateResource {
                fence,
                slot,
                res,
            });
            true
        }

        Work::CreateSampler { fence, slot, desc } => {
            send(to_worker, dev, fence, |fence| Job::CreateSampler {
                fence,
                slot,
                desc,
            });
            true
        }

        Work::DestroyResource { fence, .. } | Work::ReleasePipeline { fence, .. } => {
            // The handle is retired, which is all the request is answered
            // for. The object goes now, or after the last work in flight that
            // reaches it: a submission still waiting for its dependencies
            // names its pipelines by slot.
            destroy_freed(dev, to_worker);
            settle(dev, fence, Ok(()));
            true
        }

        Work::LoadProgram {
            fence,
            slot,
            chunk_offset,
            payload_offset,
            chunk_len,
        } => {
            let Some(bytes) = record.get(payload_offset..payload_offset + chunk_len) else {
                dev.fail(fence, gpu_wire::REASON_MALFORMED, 0);
                return true;
            };
            // How many bytes the whole pack is, read before absorbing: the
            // cursor is cleared the moment the last chunk validates.
            let declared = dev.program(slot).map_or(0, |p| p.declared) as usize;
            // The pack is validated by the shared core before a single byte of
            // it reaches a shader compiler.
            if gpu_wire::absorb_pack_chunk(dev, pack, pack_buf, fence, slot, chunk_offset, bytes)
                != gpu_wire::PackChunk::Loaded
            {
                return true;
            }
            // Re-decode the assembled pack for its artifact bytes and entry
            // point: the program slot keeps the validated manifest, not the
            // source. It decoded once already, so this cannot fail — and the
            // arm below says so rather than inventing a reason.
            match gpu_wire::decode(&pack_buf[..declared.min(pack_buf.len())]) {
                Ok(p) => match (
                    core::str::from_utf8(p.artifact()),
                    core::str::from_utf8(p.entry()),
                ) {
                    (Ok(wgsl), Ok(entry)) => {
                        program_source.insert(slot, (wgsl.to_string(), entry.to_string()));
                        send(to_worker, dev, fence, |fence| Job::LoadProgram {
                            fence,
                            slot,
                            wgsl: wgsl.to_string(),
                            entry: entry.to_string(),
                        });
                    }
                    _ => {
                        // WGSL is text. Bytes that are not text are not WGSL,
                        // whatever the manifest declared.
                        dev.fail(fence, gpu_wire::REASON_BAD_PROGRAM, 0);
                    }
                },
                Err(e) => dev.fail(fence, gpu_wire::REASON_BAD_PROGRAM, u32::from(e)),
            }
            true
        }

        Work::CreatePipeline {
            fence,
            slot,
            program,
        } => {
            if !program_source.contains_key(&program) {
                dev.fail(fence, gpu_wire::REASON_BAD_HANDLE, u32::from(program));
                return true;
            }
            let bindings = dev.program(program).map_or_else(Vec::new, |p| {
                p.bindings[..usize::from(p.binding_count)].to_vec()
            });
            // The pipeline kind and its state blob are read back out of the
            // record. The core validated both and does not carry the state
            // forward, because only a backend has any use for it.
            let payload = &record[gpu_wire::HEADER_LEN..];
            let kind = gpu_wire::get_u8(payload, 8).unwrap_or(gpu_wire::QUEUE_COMPUTE);
            let raster = if kind == gpu_wire::QUEUE_RASTER {
                let len = le::u32_at(payload, 12).unwrap_or(0) as usize;
                let state = payload.get(16..16 + len).unwrap_or(&[]);
                match gpu_wire::RasterState::decode(state) {
                    Ok(st) => Some(Box::new(st)),
                    // The descriptor is refused here rather than at the first
                    // draw, where the caller has already been told its
                    // pipeline is ready.
                    Err(reason) => {
                        dev.fail(fence, reason, 0);
                        dev.mark_pipeline_ready(slot, false);
                        return true;
                    }
                }
            } else {
                None
            };
            send(to_worker, dev, fence, |fence| Job::CreatePipeline {
                fence,
                slot,
                program,
                bindings,
                raster,
            });
            true
        }

        Work::ReleaseProgram { fence, slot } => {
            program_source.remove(&slot);
            send(to_worker, dev, fence, |fence| Job::ReleaseProgram {
                fence,
                slot,
            });
            true
        }

        Work::Upload {
            fence,
            resource,
            offset,
            payload_offset,
            len,
        } => {
            let Some(bytes) = record.get(payload_offset..payload_offset + len as usize) else {
                dev.fail(fence, gpu_wire::REASON_MALFORMED, 0);
                return true;
            };
            send(to_worker, dev, fence, |fence| Job::Upload {
                fence,
                slot: resource,
                offset,
                bytes: bytes.to_vec(),
            });
            true
        }

        Work::Readback {
            fence,
            resource,
            offset,
            len,
        } => {
            send(to_worker, dev, fence, |fence| Job::Readback {
                fence,
                slot: resource,
                offset,
                len,
            });
            true
        }

        Work::Submit {
            fence,
            items_offset,
            items_len,
            ..
        } => {
            match plan_submission(dev, st.items, record, items_offset, items_len) {
                // It goes to the worker now, so that what is admitted after
                // it comes after it, unless it waits. One that does is held
                // until its dependencies settle: the record it was decoded
                // from is gone by then, so the plan has to outlive it.
                Some(items) => {
                    st.deferred.insert(fence, items);
                    dispatch(dev, st.scanout, to_worker, st.deferred);
                    if st.deferred.contains_key(&fence) {
                        // It may wait for uploads that would otherwise wait
                        // for more of their kind. A worker that is gone is
                        // reported by the job that carries the submission.
                        let _ = to_worker.send(Job::FlushUploads);
                    }
                }
                None => dev.fail(fence, gpu_wire::REASON_BAD_HANDLE, 0),
            }
            true
        }

        Work::LoadItemList {
            fence,
            slot,
            chunk_offset,
            payload_offset,
            chunk_len,
        } => {
            let r = load_list_chunk(
                dev,
                st.items,
                slot,
                chunk_offset,
                record.get(payload_offset..payload_offset + chunk_len),
            );
            settle(dev, fence, r);
            true
        }

        Work::ReleaseItemList { fence, slot } => {
            st.items.ready.remove(&slot);
            st.items.assembling.remove(&slot);
            settle(dev, fence, Ok(()));
            // A resource destroyed while the list named it goes with the
            // list, and what is admitted next may need its slot.
            destroy_freed(dev, to_worker);
            true
        }

        Work::Drain { .. } => {
            // A drain waits for every upload before it.
            let _ = to_worker.send(Job::FlushUploads);
            true
        }

        Work::Cancel { fence, .. } => {
            // No preemption is advertised, so there is nothing to ask the
            // device for. The disposition the core already reported is the
            // truth: the work runs, only its publication is suppressed.
            settle(dev, fence, Ok(()));
            true
        }

        Work::Reset { .. } => {
            // The core has already terminated every other outstanding request
            // with `DEVICE_LOST`, bumped the epoch and retired every handle.
            // What is left is the physical half: drain the device and drop the
            // objects the old epoch's handles named. Plans and lists held for
            // the old epoch go with them — a slot reused in the new epoch
            // must not find the old epoch's work under its index.
            //
            // Dispatched from the step's ready loop like a drain, not sent
            // from here, so one place decides when a fence's work reaches the
            // device. Admission stops at this record: anything admitted after
            // it belongs to the new epoch, and its objects would reach the
            // worker ahead of the reset job and be destroyed by it.
            st.deferred.clear();
            st.items.ready.clear();
            st.items.assembling.clear();
            program_source.clear();
            false
        }

        Work::ExportSurface { fence, slot } => {
            // It waits for the work that draws the frame, and then for a
            // picture to copy it into (`dispatch`). Without a display none is
            // admitted.
            if let Some(s) = &mut *st.scanout {
                s.exported(Ticket::of(dev, fence), slot, dev);
            }
            true
        }
    }
}

/// Absorb one chunk of a retained list and, once every declared byte is in,
/// have the core validate the whole. The list's bytes are kept only once the
/// core has made it executable.
fn load_list_chunk(
    dev: &mut gpu_wire::GpuDevice<'_>,
    lists: &mut ItemLists,
    slot: u16,
    chunk_offset: u32,
    chunk: Option<&[u8]>,
) -> Result<(), (u16, u32)> {
    let chunk = chunk.ok_or((gpu_wire::REASON_MALFORMED, 0))?;
    let declared = dev.list(slot).map_or(0, |l| l.declared);
    let at = chunk_offset as usize;
    let end = at + chunk.len();
    if end > declared as usize || declared > ITEM_LIST_BYTES {
        lists.assembling.remove(&slot);
        return Err((gpu_wire::REASON_RESOURCE_EXHAUSTED, declared));
    }
    let buf = lists.assembling.entry(slot).or_default();
    if at == 0 {
        // The first chunk of a list; whatever a failed earlier assembly at
        // this slot left behind is not part of it.
        buf.clear();
    }
    if buf.len() < end {
        buf.resize(end, 0);
    }
    buf[at..end].copy_from_slice(chunk);
    if dev.list_outstanding(slot) != 0 {
        return Ok(());
    }
    let bytes = lists.assembling.remove(&slot).unwrap_or_default();
    dev.finish_item_list(slot, &bytes)?;
    lists.ready.insert(slot, bytes);
    Ok(())
}

/// Resolve a validated submission into slot-addressed work.
///
/// Admission already proved every handle, range, alignment, usage and right;
/// this only translates. A `None` here means a handle stopped resolving
/// between admission and now, which is a device-epoch change rather than a
/// caller error.
fn plan_submission(
    dev: &gpu_wire::GpuDevice<'_>,
    lists: &ItemLists,
    record: &[u8],
    items_offset: usize,
    items_len: usize,
) -> Option<Vec<ExecItem>> {
    let walk = dev.items(record, items_offset, items_len);
    let mut out = Vec::new();
    plan_items(dev, lists, walk.bytes(), &mut out, true)?;
    Some(out)
}

/// Resolve one item stream — a submission's, or a retained list's executed
/// from it — appending to `out`. A list is walked in place every time it is
/// executed, so its handles resolve against the tables as they stand now.
fn plan_items(
    dev: &gpu_wire::GpuDevice<'_>,
    lists: &ItemLists,
    bytes: &[u8],
    out: &mut Vec<ExecItem>,
    top: bool,
) -> Option<()> {
    use gpu_wire::SubmitItem as S;
    let acc = gpu_wire::ItemWalk::over(bytes);
    for item in gpu_wire::ItemWalk::over(bytes) {
        let planned = match item {
            S::Dispatch {
                pipeline,
                binds_offset,
                bind_count,
                dyn_offset,
                dyn_count,
                groups,
            } => ExecItem::Dispatch {
                bound: bound(
                    dev,
                    &acc,
                    pipeline,
                    (binds_offset, bind_count),
                    (dyn_offset, dyn_count),
                )?,
                groups,
            },
            S::DispatchIndirect {
                pipeline,
                binds_offset,
                bind_count,
                dyn_offset,
                dyn_count,
                args,
                offset,
            } => ExecItem::DispatchIndirect {
                bound: bound(
                    dev,
                    &acc,
                    pipeline,
                    (binds_offset, bind_count),
                    (dyn_offset, dyn_count),
                )?,
                args: args_at(dev, args, offset)?,
            },
            S::Copy { src, dst, len } => {
                let (src, src_offset, _) = view_range(dev, src)?;
                let (dst, dst_offset, _) = view_range(dev, dst)?;
                ExecItem::Copy {
                    src,
                    src_offset,
                    dst,
                    dst_offset,
                    len,
                }
            }
            S::CopyBufferTexture { src, dst, extent } => ExecItem::BufferToTexture {
                src: buffer_loc(dev, &src)?,
                dst: texture_loc(dev, &dst)?,
                extent: [extent.width, extent.height, extent.depth_or_layers],
            },
            S::CopyTextureBuffer { src, dst, extent } => ExecItem::TextureToBuffer {
                src: texture_loc(dev, &src)?,
                dst: buffer_loc(dev, &dst)?,
                extent: [extent.width, extent.height, extent.depth_or_layers],
            },
            S::CopyTextureTexture { src, dst, extent } => ExecItem::TextureToTexture {
                src: texture_loc(dev, &src)?,
                dst: texture_loc(dev, &dst)?,
                extent: [extent.width, extent.height, extent.depth_or_layers],
            },
            S::BeginPass {
                target,
                flags,
                clear,
            } => ExecItem::BeginPass {
                // The pass target is a resource handle, not a view: a
                // provider-attached pass renders into the whole texture.
                target: dev.slot_of(target, gpu_wire::KIND_TEXTURE, OWNER)?,
                flags,
                clear,
            },
            S::BeginPassExt {
                at,
                colour_count,
                flags,
                ..
            } => begin_pass_ext(dev, &acc, at, colour_count, flags)?,
            S::Draw {
                pipeline,
                binds_offset,
                bind_count,
                dyn_offset,
                dyn_count,
                vertex,
                index,
                first,
                count,
                instances,
            } => ExecItem::Draw {
                bound: bound(
                    dev,
                    &acc,
                    pipeline,
                    (binds_offset, bind_count),
                    (dyn_offset, dyn_count),
                )?,
                vertex: vec![view_range(dev, vertex)?],
                // A draw with no index buffer names the null handle, which
                // is not a handle that failed to resolve.
                index: if index == gpu_wire::HANDLE_NONE {
                    None
                } else {
                    Some((view_range(dev, index)?, gpu_wire::INDEX_U32))
                },
                first,
                count,
                base_vertex: 0,
                first_instance: 0,
                instances,
            },
            S::DrawExt {
                pipeline,
                binds_offset,
                bind_count,
                dyn_offset,
                dyn_count,
                index_format,
                vb_offset,
                vb_count,
                index,
                first,
                count,
                base_vertex,
                first_instance,
                instances,
            } => ExecItem::Draw {
                bound: bound(
                    dev,
                    &acc,
                    pipeline,
                    (binds_offset, bind_count),
                    (dyn_offset, dyn_count),
                )?,
                vertex: streams(dev, &acc, vb_offset, vb_count)?,
                index: index_stream(dev, index, index_format).ok()?,
                first,
                count,
                base_vertex,
                first_instance,
                instances,
            },
            S::DrawIndirect {
                pipeline,
                binds_offset,
                bind_count,
                dyn_offset,
                dyn_count,
                index_format,
                vb_offset,
                vb_count,
                index,
                args,
                offset,
                draw_count,
                stride,
            } => ExecItem::DrawIndirect {
                bound: bound(
                    dev,
                    &acc,
                    pipeline,
                    (binds_offset, bind_count),
                    (dyn_offset, dyn_count),
                )?,
                vertex: streams(dev, &acc, vb_offset, vb_count)?,
                index: index_stream(dev, index, index_format).ok()?,
                args: args_at(dev, args, offset)?,
                draw_count,
                stride,
            },
            S::ExecuteList { list } => {
                // The core refuses a list inside a list; a nested one here
                // would be the two layers disagreeing.
                if !top {
                    return None;
                }
                let slot = dev.slot_of(list, gpu_wire::KIND_ITEM_LIST, OWNER)?;
                plan_items(dev, lists, lists.ready.get(&slot)?, out, false)?;
                continue;
            }
            S::EndPass => ExecItem::EndPass,
        };
        out.push(planned);
    }
    Some(())
}

/// A view's resource slot and absolute byte range.
fn view_range(dev: &gpu_wire::GpuDevice<'_>, view: u64) -> Option<Range> {
    let v = dev.slot_of(view, gpu_wire::KIND_VIEW, OWNER)?;
    dev.view_range(v)
}

/// The argument record of an indirect item: its buffer slot and absolute
/// byte offset.
fn args_at(dev: &gpu_wire::GpuDevice<'_>, view: u64, offset: u64) -> Option<(u16, u64)> {
    let (slot, base, _) = view_range(dev, view)?;
    Some((slot, base + offset))
}

/// A texture view's slot table entry.
fn texture_view(dev: &gpu_wire::GpuDevice<'_>, view: u64) -> Option<gpu_wire::ViewSlot> {
    let v = dev.slot_of(view, gpu_wire::KIND_VIEW, OWNER)?;
    dev.t
        .views
        .get(usize::from(v))
        .copied()
        .filter(|v| v.live && v.texture)
}

fn buffer_loc(dev: &gpu_wire::GpuDevice<'_>, bc: &gpu_wire::BufferCopy) -> Option<BufferLoc> {
    let (slot, base, _) = view_range(dev, bc.view)?;
    Some(BufferLoc {
        slot,
        offset: base + bc.offset,
        bytes_per_row: bc.bytes_per_row,
        rows_per_image: bc.rows_per_image,
    })
}

/// The texture side of a copy, with the view's base mip and layer applied:
/// the item's mip and layer are relative to its view.
fn texture_loc(dev: &gpu_wire::GpuDevice<'_>, tc: &gpu_wire::TextureCopy) -> Option<TextureLoc> {
    let v = texture_view(dev, tc.view)?;
    let res = dev.resource(v.resource)?;
    let z = if res.dimension == gpu_wire::TEXTURE_DIM_3D {
        tc.z
    } else {
        v.base_layer + tc.z
    };
    Some(TextureLoc {
        slot: v.resource,
        mip: u32::from(v.base_mip) + tc.mip,
        origin: [tc.x, tc.y, z],
        aspect: tc.aspect,
    })
}

/// The vertex buffers of an extended or indirect draw, in buffer order.
fn streams(
    dev: &gpu_wire::GpuDevice<'_>,
    acc: &gpu_wire::ItemWalk<'_>,
    vb_offset: usize,
    vb_count: usize,
) -> Option<Vec<Range>> {
    (0..vb_count)
        .map(|i| view_range(dev, acc.vertex_view(vb_offset, i)?))
        .collect()
}

/// A draw's index stream: absent with `INDEX_NONE`, otherwise the range its
/// view names, or `Err` when that view no longer resolves.
fn index_stream(
    dev: &gpu_wire::GpuDevice<'_>,
    index: u64,
    format: u8,
) -> Result<Option<(Range, u8)>, Unresolved> {
    if format == gpu_wire::INDEX_NONE {
        return Ok(None);
    }
    let range = view_range(dev, index).ok_or(Unresolved)?;
    Ok(Some((range, format)))
}

/// A handle an admitted item named no longer resolves.
struct Unresolved;

/// Resolve an item's pipeline, bindings and dynamic offsets.
///
/// Each binding is resolved by what the program declared for its slot: a
/// buffer is a byte range — the dynamic window of `min_size` bytes from the
/// view's start for a dynamic binding, the whole view otherwise — a texture
/// is the subresource range its view names, and a sampler is a sampler.
fn bound(
    dev: &gpu_wire::GpuDevice<'_>,
    acc: &gpu_wire::ItemWalk<'_>,
    pipeline: u64,
    (binds_offset, bind_count): (usize, usize),
    (dyn_offset, dyn_count): (usize, usize),
) -> Option<Bound> {
    let pslot = dev.slot_of(pipeline, gpu_wire::KIND_PIPELINE, OWNER)?;
    let program = dev.pipeline(pslot)?.program;
    let p = dev.program(program)?;
    let decls = &p.bindings[..usize::from(p.binding_count)];
    let mut binds = Vec::with_capacity(bind_count);
    for i in 0..bind_count {
        let (slot, handle) = acc.binding(binds_offset, i)?;
        let decl = decls.iter().find(|b| b.slot == slot)?;
        let binding = u32::from(slot);
        binds.push(match decl.kind {
            gpu_wire::BIND_TEXTURE | gpu_wire::BIND_STORAGE_TEXTURE => {
                let v = texture_view(dev, handle)?;
                Bind::Texture {
                    binding,
                    slot: v.resource,
                    shape: ViewShape::of(&v),
                }
            }
            gpu_wire::BIND_SAMPLER => Bind::Sampler {
                binding,
                slot: dev.slot_of(handle, gpu_wire::KIND_SAMPLER, OWNER)?,
            },
            _ => {
                let (res, offset, len) = view_range(dev, handle)?;
                let size = if decl.access & gpu_wire::BIND_FLAG_DYNAMIC != 0 {
                    u64::from(decl.min_size)
                } else {
                    len
                };
                Bind::Buffer {
                    binding,
                    slot: res,
                    offset,
                    size,
                }
            }
        });
    }
    // wgpu wants the bind group's entries in any order but its dynamic
    // offsets in binding order, which is the order the contract carries.
    binds.sort_by_key(Bind::binding);
    let dynamic = (0..dyn_count)
        .map(|i| acc.dynamic(dyn_offset, i))
        .collect::<Option<Vec<u32>>>()?;
    Some(Bound {
        pipeline: pslot,
        binds,
        dynamic,
    })
}

/// Resolve an explicit pass's attachments, viewport and scissor.
fn begin_pass_ext(
    dev: &gpu_wire::GpuDevice<'_>,
    acc: &gpu_wire::ItemWalk<'_>,
    at: usize,
    colour_count: usize,
    flags: u8,
) -> Option<ExecItem> {
    let mut colour = Vec::with_capacity(colour_count);
    for i in 0..colour_count {
        let c = acc.pass_colour(at, i)?;
        let v = texture_view(dev, c.view)?;
        let resolve = if c.resolve == gpu_wire::HANDLE_NONE {
            None
        } else {
            let r = texture_view(dev, c.resolve)?;
            Some((r.resource, ViewShape::of(&r)))
        };
        colour.push(ColourOut {
            slot: v.resource,
            shape: ViewShape::of(&v),
            resolve,
            clear: (c.load == gpu_wire::LOAD_CLEAR).then(|| c.clear.map(f32::from_bits)),
            store: c.store == gpu_wire::STORE_STORE,
        });
    }
    let d = acc.pass_depth(at, colour_count)?;
    let depth = if d.view == gpu_wire::HANDLE_NONE {
        None
    } else {
        let v = texture_view(dev, d.view)?;
        Some(DepthOut {
            slot: v.resource,
            shape: ViewShape::of(&v),
            depth_clear: (d.depth_load == gpu_wire::LOAD_CLEAR)
                .then(|| f32::from_bits(d.depth_clear)),
            depth_store: d.depth_store == gpu_wire::STORE_STORE,
            stencil_clear: (d.stencil_load == gpu_wire::LOAD_CLEAR).then_some(d.stencil_clear),
            stencil_store: d.stencil_store == gpu_wire::STORE_STORE,
        })
    };
    let viewport = if flags & gpu_wire::PASS_EXT_VIEWPORT != 0 {
        Some(acc.pass_viewport(at, colour_count)?)
    } else {
        None
    };
    let scissor = if flags & gpu_wire::PASS_EXT_SCISSOR != 0 {
        Some(acc.pass_scissor(at, colour_count)?)
    } else {
        None
    };
    Some(ExecItem::BeginPassExt {
        colour,
        depth,
        viewport,
        scissor,
    })
}
