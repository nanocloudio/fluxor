// gpu_device_core — the portable half of a GPU provider.
//
// Every GPU backend has two halves. One owns OS or browser objects: adapters,
// queues, command encoders, shader modules, mapped memory. The other decides
// whether a request is allowed at all, what a handle means, when an output
// becomes observable, what a fence is worth and what a failure did to the
// caller's data. The second half is identical on WebGPU, on native
// wgpu/Vulkan, on a direct V3D driver and on a provider with no hardware — so
// it lives here, once, and every backend gets the same answers.
//
// That split is the point. The rules that are easy to get subtly wrong —
// stale handles from a dead epoch, a destroy racing work in flight, a
// candidate output published after a failure, a result dropped under
// backpressure and mistaken for work that never ran — are exactly the rules
// that are cheapest to test with no GPU present and most expensive to debug
// with one.
//
// Pure logic over caller-owned slices: no allocation, no clock, no syscall,
// no I/O. The caller supplies the tables, supplies the bytes, and executes the
// [`Work`] this core hands back. `no_std`.
//
// Mount alongside `sdk/wire/gpu_wire.rs`, `sdk/cores/gpu_pack.rs` and
// `sdk/crypto/sha256.rs`; this core reads their items from the flat namespace
// the `include!` chain produces.
//
// ## The admission rule
//
// Nothing observable changes until a request is fully validated. `admit`
// decodes, resolves every handle, checks every range, alignment, usage,
// right, residency and budget, and reserves queue, fence and outcome-ring
// capacity — and only then allocates anything. A rejection therefore leaves
// the caller's resources bit-identical, which is what makes "rejection is
// safe to retry" true rather than hopeful.
//
// ## Why dependency cycles cannot arise
//
// A submission may only wait on fences that are already live, and its own
// fence is allocated after its waits are validated. The wait graph is
// therefore a DAG by construction, not by a cycle detector that has to be
// right, so the contract has no cycle refusal: a test asserts the structural
// property instead.

// ── Capacities ──────────────────────────────────────────────────────────
//
// Fixed per-slot array bounds. These are identifier-width ceilings, not
// memory budgets: they bound the core's own work per request so a step's cost
// is knowable, and the caller sizes the tables themselves.

/// Waits one submission may declare.
use super::*;

pub const MAX_WAITS: usize = 8;
/// Bindings a loaded program may declare. Copied out of the pack at load so
/// the program stays self-describing after the producer's bytes are gone.
pub const MAX_PROGRAM_BINDINGS: usize = 16;
/// What the start and the length of an upload into a buffer, and of a copy
/// between two, are multiples of.
pub const COPY_ALIGN: u32 = 4;

/// "No slot". Never a valid table index because a table larger than this
/// would exceed the handle's 16-bit index field anyway.
pub const NO_SLOT: u16 = u16::MAX;

// ── Fence lifecycle ─────────────────────────────────────────────────────

/// Slot is unallocated.
pub const FENCE_FREE: u8 = 0;
/// Admitted; at least one wait has not completed.
pub const FENCE_WAITING: u8 = 1;
/// Dependencies met; not yet handed to the backend.
pub const FENCE_READY: u8 = 2;
/// Handed to the backend and physically in flight.
pub const FENCE_RUNNING: u8 = 3;
/// Outcome decided. Retained — with its result bytes — until the consumer
/// acknowledges it with `OP_RELEASE_FENCE`.
pub const FENCE_TERMINAL: u8 = 4;

// ── Tables ──────────────────────────────────────────────────────────────

/// A buffer, texture or sampler. One table, because compute and raster share
/// one resource service; the `kind` field is what keeps a sampler from being
/// dispatched as a storage buffer.
#[derive(Clone, Copy, Debug)]
pub struct ResourceSlot {
    pub generation: u16,
    pub kind: u8,
    pub residency: u8,
    pub live: bool,
    /// Handle retired but storage still held because work in flight can
    /// reach it. Freed at quiescence, never at the retirement request.
    pub retiring: bool,
    /// The storage is off this core's books and the backend's object still
    /// stands. The slot is given out again once the backend has taken it with
    /// [`GpuDevice::take_freed`].
    pub freed: bool,
    pub sealed: bool,
    /// A candidate output that has completed and been committed. Until this
    /// is set, the contents are not a valid output and cannot be read.
    pub published: bool,
    pub usage: u32,
    pub rights: u32,
    pub owner: u16,
    pub size: u64,
    pub width: u32,
    pub height: u32,
    pub format: u32,
    /// A texture's layer count, or a 3D texture's depth.
    pub depth_or_layers: u32,
    /// `TEXTURE_DIM_*` of a texture.
    pub dimension: u8,
    pub mip_levels: u8,
    pub sample_count: u8,
    /// A sampler's [`SAMPLER_FILTERING`] / [`SAMPLER_COMPARISON`] bits.
    pub sampler: u8,
    /// Accepted-but-not-terminal requests — and live item lists — that can
    /// reach this resource.
    pub in_flight: u16,
}

/// The sampler filters linearly somewhere.
pub const SAMPLER_FILTERING: u8 = 1 << 0;
/// The sampler compares.
pub const SAMPLER_COMPARISON: u8 = 1 << 1;

impl ResourceSlot {
    pub const EMPTY: Self = Self {
        generation: 0,
        kind: 0,
        residency: 0,
        live: false,
        retiring: false,
        freed: false,
        sealed: false,
        published: false,
        usage: 0,
        rights: 0,
        owner: 0,
        size: 0,
        width: 0,
        height: 0,
        format: 0,
        depth_or_layers: 0,
        dimension: 0,
        mip_levels: 0,
        sample_count: 0,
        sampler: 0,
        in_flight: 0,
    };
}

/// A bounded, aligned subrange of a resource with its own rights.
///
/// A view is the unit of binding, transfer and lease — never the resource
/// itself. That is what makes "narrow this grant" expressible: a lease is a
/// view with fewer rights over the same bytes, and revoking it retires one
/// view rather than the resource everything else is using.
#[derive(Clone, Copy, Debug)]
pub struct ViewSlot {
    pub generation: u16,
    pub live: bool,
    pub resource: u16,
    pub resource_gen: u16,
    pub offset: u64,
    pub length: u64,
    pub usage: u32,
    pub rights: u32,
    pub owner: u16,
    /// The view names texture subresources, not just bytes: the fields
    /// below are meaningful.
    pub texture: bool,
    pub base_mip: u8,
    pub mip_count: u8,
    /// `TEXTURE_DIM_*` the view presents.
    pub dimension: u8,
    /// `ASPECT_*`.
    pub aspect: u8,
    pub base_layer: u32,
    pub layer_count: u32,
    pub format: u32,
}

impl ViewSlot {
    pub const EMPTY: Self = Self {
        generation: 0,
        live: false,
        resource: NO_SLOT,
        resource_gen: 0,
        offset: 0,
        length: 0,
        usage: 0,
        rights: 0,
        owner: 0,
        texture: false,
        base_mip: 0,
        mip_count: 0,
        dimension: 0,
        aspect: 0,
        base_layer: 0,
        layer_count: 0,
        format: 0,
    };
}

/// A loaded program pack. The binding table is copied in at load so the
/// program keeps describing itself after the producer's buffer is reused.
#[derive(Clone, Copy, Debug)]
pub struct ProgramSlot {
    pub generation: u16,
    pub live: bool,
    /// The whole pack arrived and passed validation. Until this is set the
    /// slot names a load in progress, and no pipeline can be built from it —
    /// a partially received artifact has no digest anyone has checked.
    pub ready: bool,
    pub owner: u16,
    pub target_isa: u32,
    pub target_rev: u32,
    pub workgroup: [u32; 3],
    pub binding_count: u8,
    pub bindings: [PackBinding; MAX_PROGRAM_BINDINGS],
    /// Full-manifest identity — the pipeline-cache key.
    pub identity: [u8; 32],
    pub artifact_len: u32,
    /// Bytes of a chunked pack received so far; the load fence completes only
    /// when this reaches the declared total.
    pub received: u32,
    pub declared: u32,
    /// The catalogue identity of a [`TARGET_CATALOGUE`] program.
    pub catalogue_id: u32,
    /// The largest grid dimension its catalogue entry admits, or 0 for the
    /// device's own limit.
    pub max_grid: u32,
}

impl ProgramSlot {
    pub const EMPTY: Self = Self {
        generation: 0,
        live: false,
        ready: false,
        owner: 0,
        target_isa: 0,
        target_rev: 0,
        workgroup: [0; 3],
        binding_count: 0,
        bindings: [PackBinding {
            slot: 0,
            kind: 0,
            access: 0,
            min_size: 0,
            align: 0,
        }; MAX_PROGRAM_BINDINGS],
        identity: [0u8; 32],
        artifact_len: 0,
        received: 0,
        declared: 0,
        catalogue_id: 0,
        max_grid: 0,
    };
}

/// A pipeline built from a program. Readiness is explicit: a dispatch against
/// a pipeline whose compilation has not completed is refused with
/// `REASON_NOT_READY`, never skipped and reported as success.
#[derive(Clone, Copy, Debug)]
pub struct PipelineSlot {
    pub generation: u16,
    pub live: bool,
    pub owner: u16,
    pub program: u16,
    pub program_gen: u16,
    pub kind: u8,
    pub ready: bool,
    /// Fence whose completion makes this pipeline ready.
    pub build_fence: u16,
    /// The handle is released, and the backend has yet to take the slot
    /// ([`GpuDevice::take_freed_pipeline`]). The pipeline stands until then
    /// for the work accepted before its release.
    pub retiring: bool,
    /// [`FenceSlot::order`] of the release: a request of a lower one may name
    /// the pipeline, and no other can.
    pub released_at: u64,
    // Raster facts the core checks draws and passes against.
    /// Vertex buffers a draw binds.
    pub vertex_buffers: u8,
    /// Strides of those buffers, and whether each steps per instance.
    pub vb_stride: [u32; MAX_VERTEX_BUFFERS],
    pub vb_instance: [bool; MAX_VERTEX_BUFFERS],
    /// A strip topology, and the index format its indexed draws must use.
    pub strip: bool,
    pub strip_index: u8,
    /// The pipeline has an extension block (explicit targets).
    pub explicit: bool,
    pub colour_count: u8,
    /// Colour target formats, in attachment order. Format ids fit a byte.
    pub colour_formats: [u8; MAX_COLOUR_ATTACHMENTS],
    pub depth_format: u8,
    pub sample_count: u8,
}

impl PipelineSlot {
    pub const EMPTY: Self = Self {
        generation: 0,
        live: false,
        owner: 0,
        program: NO_SLOT,
        program_gen: 0,
        kind: 0,
        ready: false,
        build_fence: NO_SLOT,
        retiring: false,
        released_at: 0,
        vertex_buffers: 0,
        vb_stride: [0; MAX_VERTEX_BUFFERS],
        vb_instance: [false; MAX_VERTEX_BUFFERS],
        strip: false,
        strip_index: INDEX_NONE,
        explicit: false,
        colour_count: 0,
        colour_formats: [0; MAX_COLOUR_ATTACHMENTS],
        depth_format: 0,
        sample_count: 1,
    };
}

/// One accepted request's completion record.
#[derive(Clone, Copy, Debug)]
pub struct FenceSlot {
    pub generation: u16,
    pub state: u8,
    pub owner: u16,
    pub queue: u8,
    /// The op that produced this fence — read by drain and by diagnostics.
    pub op: u16,
    pub corr: u64,
    /// Requests admitted before this one, which is the order they take
    /// effect in.
    pub order: u64,
    /// Terminal outcome kind, once `state == FENCE_TERMINAL`.
    pub outcome: u16,
    pub reason: u16,
    pub detail: u32,
    pub disposition: u8,
    pub gpu_nanos: u64,
    /// Whether the terminal record has been written to the outcome ring. The
    /// slot is not reusable until it has been, and until the consumer acks.
    pub delivered: bool,
    pub cancel_requested: bool,
    /// The fences it waits for, by slot. One that ends is taken off, so each
    /// is of a request that has yet to end.
    pub waits: [u16; MAX_WAITS],
    /// Requests it waits for that have not completed.
    pub wait_count: u8,
    /// How the first request it waits for that did not complete has ended, an
    /// `OUT_*`; 0 while there is none. This request then ends the same way,
    /// even if the backend has it already. It is noted here because the fence
    /// of the other may be released, and its slot be another's, by then.
    pub wait_outcome: u16,
    /// Resources this request holds a reference on, released at terminal.
    /// The references themselves live in the fence's stripe of
    /// [`GpuTables::fence_refs`], whose width is the published submission
    /// ceiling; candidate outputs are the ones flagged there.
    pub ref_count: u16,
    /// Readback bytes owed to the consumer, and how many have been sent. The
    /// fence stays non-terminal until they are all delivered, so a full
    /// output ring stalls rather than loses bytes.
    pub result_len: u64,
    pub result_sent: u64,
    /// Staging bytes reserved for this request, returned at terminal.
    pub staging_bytes: u64,
    /// Outcome-ring bytes reserved at admission, released as records are
    /// written. Reserving up front is what makes "results are never dropped"
    /// enforceable rather than aspirational.
    pub ring_reserved: u32,
}

impl FenceSlot {
    pub const EMPTY: Self = Self {
        generation: 0,
        state: FENCE_FREE,
        owner: 0,
        queue: 0,
        op: 0,
        corr: 0,
        order: 0,
        outcome: 0,
        reason: 0,
        detail: 0,
        disposition: 0,
        gpu_nanos: 0,
        delivered: false,
        cancel_requested: false,
        waits: [NO_SLOT; MAX_WAITS],
        wait_count: 0,
        wait_outcome: 0,
        ref_count: 0,
        result_len: 0,
        result_sent: 0,
        staging_bytes: 0,
        ring_reserved: 0,
    };

    /// Whether it is of a request that has yet to end.
    #[must_use]
    pub fn is_open(&self) -> bool {
        matches!(self.state, FENCE_WAITING | FENCE_READY | FENCE_RUNNING)
    }

    /// Whether a request it waits for decides how this one ends, and has yet to
    /// end itself.
    ///
    /// A backend whose device keeps the order of what it is given may have this
    /// one already, and does not report it before that is decided.
    #[must_use]
    pub fn undecided(&self) -> bool {
        self.wait_count != 0 && self.wait_outcome == 0 && !self.cancel_requested
    }

    /// The request of `fence` has ended as `outcome`: do not wait for it.
    fn wait_ended(&mut self, fence: u16, outcome: u16) {
        for w in self.waits.iter_mut().filter(|w| **w == fence) {
            *w = NO_SLOT;
            if outcome == OUT_COMPLETED {
                self.wait_count = self.wait_count.saturating_sub(1);
            } else if self.wait_outcome == 0 {
                self.wait_outcome = outcome;
            }
        }
    }
}

/// One resource a fence holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FenceRef {
    /// [`REF_RESOURCE`] or [`KIND_ITEM_LIST`].
    pub kind: u8,
    pub res: u16,
    pub gen: u16,
    /// A candidate output this fence publishes on success.
    pub candidate: bool,
}

impl FenceRef {
    pub const EMPTY: Self = Self {
        kind: REF_RESOURCE,
        res: NO_SLOT,
        gen: 0,
        candidate: false,
    };
}

/// A reference into the resource table, whatever the resource's kind.
pub const REF_RESOURCE: u8 = 0;

/// A retained item list: items validated once and executed by name.
///
/// The core holds the list's identity and what it reaches; the bytes are the
/// backend's, exactly as a program pack's are.
#[derive(Clone, Copy, Debug)]
pub struct ItemListSlot {
    pub generation: u16,
    pub live: bool,
    /// Whole, digest-checked and validated. Until then nothing can execute it.
    pub ready: bool,
    pub owner: u16,
    /// The queue class whose item rules the list was validated under.
    pub queue: u8,
    pub declared: u32,
    pub received: u32,
    pub digest: [u8; 32],
    /// References in this list's stripe of [`GpuTables::list_refs`].
    pub ref_count: u16,
    /// Distinct resources among them — what an executing submission counts.
    pub resource_count: u16,
    /// Indirect draw records the list can issue.
    pub indirect_draws: u32,
    /// Admitted submissions that execute this list and have not terminated.
    /// A list is not released under them.
    pub in_flight: u16,
}

impl ItemListSlot {
    pub const EMPTY: Self = Self {
        generation: 0,
        live: false,
        ready: false,
        owner: 0,
        queue: 0,
        declared: 0,
        received: 0,
        digest: [0; 32],
        ref_count: 0,
        resource_count: 0,
        indirect_draws: 0,
        in_flight: 0,
    };
}

/// One object a retained list reaches, with the generation it was admitted
/// against. A list whose view or pipeline has since been released is not
/// executable; its resources it holds against destruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListRef {
    /// [`REF_RESOURCE`], `KIND_VIEW` or `KIND_PIPELINE`.
    pub kind: u8,
    /// `PLAN_READ` / `PLAN_WRITE` / `PLAN_CANDIDATE` for a resource.
    pub role: u8,
    pub slot: u16,
    pub gen: u16,
}

impl ListRef {
    pub const EMPTY: Self = Self {
        kind: 0,
        role: 0,
        slot: NO_SLOT,
        gen: 0,
    };
}

/// The export fence has not yet forwarded the frame.
pub const SURFACE_EXPORTING: u8 = 0;
/// The frame is with the sink; its storage stays retained until the sink's
/// outcome arrives.
pub const SURFACE_AT_SINK: u8 = 1;
/// The sink's outcome arrived and was returned to the producer.
pub const SURFACE_RETIRED: u8 = 2;

/// What an exported frame is, in the resource its view is of. A provider hands
/// on the first two; of the others its display has nothing to show, and answers
/// `refused`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameSource {
    /// Rows one behind the other in a buffer, from [`SurfaceSlot::offset`] on.
    Buffer,
    /// The top left of one image of a texture: of all that its view spans, the
    /// first level of the first layer.
    Image { mip: u8, layer: u32 },
    /// A run of a texture's bytes, which is no image of it.
    TextureBytes,
    /// More than the image holds.
    LargerThanImage,
}

impl FrameSource {
    /// Of a frame of `width` × `height` pixels, exported by the view `v` of
    /// `r`.
    fn of(v: &ViewSlot, r: &ResourceSlot, width: u32, height: u32) -> Self {
        if r.kind != KIND_TEXTURE {
            return Self::Buffer;
        }
        if !v.texture {
            return Self::TextureBytes;
        }
        let mip = v.base_mip;
        let side = |whole: u32| whole.checked_shr(mip.into()).unwrap_or(0).max(1);
        if width > side(r.width) || height > side(r.height) {
            return Self::LargerThanImage;
        }
        let layer = v.base_layer;
        Self::Image { mip, layer }
    }
}

/// A surface handed to the provider's `display.scanout` sink.
#[derive(Clone, Copy, Debug)]
pub struct SurfaceSlot {
    pub generation: u16,
    pub live: bool,
    pub owner: u16,
    pub state: u8,
    /// The producer released the surface while the sink still held it; the
    /// slot is reclaimed when the outcome arrives.
    pub released: bool,
    pub view: u16,
    pub view_gen: u16,
    /// The export's own fence, which forwards the frame.
    pub fence: u16,
    pub fence_gen: u16,
    /// The resource retained while the frame is at the sink.
    pub resource: u16,
    pub resource_gen: u16,
    /// Where in it the frame starts, as its view said when the export was
    /// taken: the view may be released before the frame leaves.
    pub offset: u64,
    /// What of it the frame is, by the same view.
    pub source: FrameSource,
    pub corr: u64,
    /// Outcome-ring bytes held for the one `OUT_SURFACE_RETIRED` record.
    pub ring_reserved: u32,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub format: u32,
    pub colour_space: u32,
    pub sink_generation: u32,
    pub damage: [u32; 4],
    pub sequence: u32,
    /// `video_scanout::TRANSFER_*` modes the provider can serve this frame by.
    pub transfer: u32,
    pub time: u64,
    /// Bytes of the set the frame brings ([`GpuDevice::surface_set`]).
    pub placement: u32,
}

impl SurfaceSlot {
    pub const EMPTY: Self = Self {
        generation: 0,
        live: false,
        owner: 0,
        state: SURFACE_EXPORTING,
        released: false,
        view: NO_SLOT,
        view_gen: 0,
        fence: NO_SLOT,
        fence_gen: 0,
        resource: NO_SLOT,
        resource_gen: 0,
        offset: 0,
        source: FrameSource::Buffer,
        corr: 0,
        ring_reserved: 0,
        width: 0,
        height: 0,
        stride: 0,
        format: 0,
        colour_space: 0,
        sink_generation: 0,
        damage: [0; 4],
        sequence: 0,
        transfer: 0,
        time: 0,
        placement: 0,
    };
}

// ── Device facts ────────────────────────────────────────────────────────

/// The numeric facts a provider advertises and this core enforces.
///
/// Four classes, kept apart because they bind for different reasons and a
/// single `MAX_GPU_*` number would hide which one a workload actually hit:
/// R1 is memory bytes, R2 is identifier and table widths, R3 is what the
/// hardware can do, and rate/deadline budgets (R4) belong to the caller's
/// step budget rather than to a ledger this core keeps.
#[derive(Clone, Copy, Debug)]
pub struct DeviceLimits {
    pub features: u32,
    /// The second feature word (`FEATURE2_*`).
    pub features2: u32,
    pub arith_ops: u32,
    pub arith_types: [u8; ARITH_TYPE_COUNT],
    /// Accepted program-pack targets and the minimum revision of each.
    pub targets: [u32; CAPS_TARGET_SLOTS],
    pub target_min_rev: [u32; CAPS_TARGET_SLOTS],
    // R3 — hardware.
    pub max_bindings: u32,
    pub min_align: u32,
    pub max_workgroup: [u32; 3],
    pub max_workgroup_invocations: u32,
    pub max_grid: [u32; 3],
    pub max_alloc_bytes: u64,
    // R1 — memory.
    pub max_resident_bytes: u64,
    pub max_staging_bytes: u64,
    pub max_scratch_bytes: u64,
    // R2 — widths.
    pub max_queue_depth: u16,
    /// One `FMT_*` fact byte per format id. Zero is "absent".
    pub formats: [u8; FORMAT_COUNT],
    // R2 — the grown record.
    pub max_item_list_bytes: u32,
    pub max_vertex_buffers: u32,
    pub max_vertex_attrs: u32,
    pub max_colour_attachments: u32,
    pub max_indirect_draws: u32,
    // R3 — the grown record.
    pub max_vertex_stride: u32,
    pub storage_buffers_per_stage: u32,
    pub uniform_buffers_per_stage: u32,
    pub storage_textures_per_stage: u32,
    pub sampled_textures_per_stage: u32,
    pub samplers_per_stage: u32,
    /// Offset alignment of a storage / uniform binding, dynamic ones included.
    pub storage_align: u32,
    pub uniform_align: u32,
    pub workgroup_memory: u32,
    pub max_texture_2d: u32,
    pub max_texture_3d: u32,
    pub max_texture_layers: u32,
    /// Bit `i` set: `1 << i` samples per pixel are supported.
    pub sample_counts: u32,
    pub max_anisotropy: u32,
    pub subgroup_min: u16,
    pub subgroup_max: u16,
    pub subgroup_ops: u32,
    /// `bytes_per_row` alignment of a buffer↔texture copy.
    pub row_pitch_align: u32,
    pub max_storage_binding: u64,
    pub max_uniform_binding: u64,
    /// The generation of the provider's program catalogue; 0 without one.
    pub catalogue_generation: u32,
    /// `video_scanout::TRANSFER_*` modes the provider has demonstrated for
    /// its sink. 0 (`unproven`) until one has been.
    pub present_transfer: u32,
}

impl DeviceLimits {
    /// A conservative baseline: compute and readback only, F32/I32/U32
    /// arithmetic, 64-byte alignment, modest ceilings.
    ///
    /// Deliberately not a union of what some backend might manage. A provider
    /// starts here and widens each fact it has actually demonstrated, so an
    /// unset field can only ever under-promise.
    #[must_use]
    pub const fn baseline() -> Self {
        let mut arith = [0u8; ARITH_TYPE_COUNT];
        let native = ARITH_STORAGE | ARITH_COMPUTE | ARITH_ACCUM | ARITH_NATIVE;
        arith[ARITH_I32] = native;
        arith[ARITH_U32] = native;
        arith[ARITH_F32] = native;
        // Byte and half-word types are storable in a buffer everywhere; that
        // says nothing about arithmetic, and this table is the one place the
        // difference is recorded rather than assumed.
        arith[ARITH_I8] = ARITH_STORAGE;
        arith[ARITH_U8] = ARITH_STORAGE;
        arith[ARITH_I16] = ARITH_STORAGE;
        arith[ARITH_U16] = ARITH_STORAGE;
        Self {
            features: FEATURE_COMPUTE | FEATURE_READBACK,
            features2: 0,
            arith_ops: AOP_FMA_F32,
            arith_types: arith,
            targets: [TARGET_NONE; CAPS_TARGET_SLOTS],
            target_min_rev: [0; CAPS_TARGET_SLOTS],
            max_bindings: MAX_PROGRAM_BINDINGS as u32,
            min_align: 64,
            max_workgroup: [256, 256, 64],
            max_workgroup_invocations: 256,
            max_grid: [65535, 65535, 65535],
            max_alloc_bytes: 64 * 1024 * 1024,
            max_resident_bytes: 256 * 1024 * 1024,
            max_staging_bytes: 8 * 1024 * 1024,
            max_scratch_bytes: 16 * 1024 * 1024,
            max_queue_depth: 64,
            formats: [0; FORMAT_COUNT],
            max_item_list_bytes: 256 * 1024,
            max_vertex_buffers: MAX_VERTEX_BUFFERS as u32,
            max_vertex_attrs: MAX_VERTEX_ATTRS as u32,
            max_colour_attachments: 1,
            max_indirect_draws: 1024,
            max_vertex_stride: 2048,
            storage_buffers_per_stage: 8,
            uniform_buffers_per_stage: 12,
            storage_textures_per_stage: 4,
            sampled_textures_per_stage: 16,
            samplers_per_stage: 16,
            storage_align: 256,
            uniform_align: 256,
            workgroup_memory: 16 * 1024,
            max_texture_2d: 8192,
            max_texture_3d: 2048,
            max_texture_layers: 256,
            sample_counts: 1,
            max_anisotropy: 1,
            subgroup_min: 0,
            subgroup_max: 0,
            subgroup_ops: 0,
            row_pitch_align: 256,
            max_storage_binding: 128 * 1024 * 1024,
            max_uniform_binding: 64 * 1024,
            catalogue_generation: 0,
            present_transfer: 0,
        }
    }

    /// Whether `count` samples per pixel are supported.
    #[must_use]
    pub const fn sample_count_ok(&self, count: u8) -> bool {
        count != 0
            && count.is_power_of_two()
            && self.sample_counts & (1 << count.trailing_zeros()) != 0
    }

    /// The fact byte of `format`, zero for an absent or unallocated one.
    #[must_use]
    pub fn format_facts(&self, format: u32) -> u8 {
        self.formats.get(format as usize).copied().unwrap_or(0)
    }

    /// The pack validator's view of these facts.
    #[must_use]
    pub fn pack_limits(&self) -> PackLimits {
        PackLimits {
            targets: self.targets,
            target_min_rev: self.target_min_rev,
            features: self.features,
            features2: self.features2,
            arith_ops: self.arith_ops,
            arith_types: self.arith_types,
            formats: self.formats,
            max_bindings: self.max_bindings,
            min_align: self.min_align,
            max_workgroup: self.max_workgroup,
            max_workgroup_invocations: self.max_workgroup_invocations,
            max_resident_bytes: self.max_resident_bytes,
            max_scratch_bytes: self.max_scratch_bytes,
        }
    }
}

/// Counters and high-water marks. Reported through the ordinary telemetry
/// surface by the provider that owns this core — this file records the facts
/// and emits nothing itself, so one core serves a module with a metric ring
/// and a host test with neither.
#[derive(Clone, Copy, Debug, Default)]
pub struct DeviceStats {
    pub admitted: u64,
    pub rejected: u64,
    pub completed: u64,
    pub failed: u64,
    pub cancelled: u64,
    pub device_losses: u64,
    pub upload_bytes: u64,
    pub readback_bytes: u64,
    /// Times the outcome ring lacked room and the caller was asked to drain
    /// before more input was read. Backpressure, not loss.
    pub output_stalls: u64,
    /// Terminal records re-attempted because the ring could not take them
    /// when their fence finished. Every accepted request reserves room for
    /// its own terminal record, so this stays zero unless that reservation
    /// has been undermined — a non-zero value is a defect signal, not load.
    pub terminal_retries: u64,
    pub peak_resident_bytes: u64,
    pub peak_staging_bytes: u64,
    pub peak_fences: u16,
    pub peak_queue_depth: [u16; QUEUE_COUNT],
    pub peak_resources: u16,
    /// Last rejection reason, for the diagnostic path that wants one number.
    pub last_reason: u16,
    /// Sink outcomes the broker ignored: malformed, or naming a lease that
    /// is not at the sink — stale, of an ended epoch, or never minted.
    pub stray_scanout_outcomes: u64,
}

// ── Work handed back to the backend ─────────────────────────────────────

/// What the caller's backend must physically do for an admitted request.
///
/// Payload-bearing variants carry offsets into the record payload the caller
/// already holds rather than copies of it: this core never owns bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Work {
    /// Fully handled here. The fence is already terminal; the backend has
    /// nothing to do.
    None,
    CreateBuffer {
        fence: u16,
        slot: u16,
    },
    CreateTexture {
        fence: u16,
        slot: u16,
    },
    /// Materialise a sampler from its admitted descriptor, then complete.
    CreateSampler {
        fence: u16,
        slot: u16,
        desc: SamplerDesc,
    },
    /// The handle is retired already. Destroy the objects
    /// [`GpuDevice::take_freed`] names, then complete `fence`. This slot is
    /// among them only if nothing in flight can reach it; otherwise it is
    /// named once its last user has ended.
    DestroyResource {
        fence: u16,
        slot: u16,
    },
    LoadProgram {
        fence: u16,
        slot: u16,
        /// Byte offset of this chunk within the whole pack.
        chunk_offset: u32,
        /// Offset of the chunk bytes within the record payload.
        payload_offset: usize,
        chunk_len: usize,
    },
    CreatePipeline {
        fence: u16,
        slot: u16,
        program: u16,
    },
    /// The handle is retired. Free the backend's shader module.
    ///
    /// A release that settled in the core alone would leave the backend
    /// holding a compiled module for a program nothing can name — a leak that
    /// grows for the life of a long-running graph.
    ReleaseProgram {
        fence: u16,
        slot: u16,
    },
    /// The handle is retired already. Free the pipelines
    /// [`GpuDevice::take_freed_pipeline`] names, then complete `fence`. This
    /// slot is among them only if nothing in flight can name it; otherwise it
    /// is named once the last such request has ended.
    ReleasePipeline {
        fence: u16,
        slot: u16,
    },
    Upload {
        fence: u16,
        resource: u16,
        offset: u64,
        payload_offset: usize,
        len: u32,
    },
    Readback {
        fence: u16,
        resource: u16,
        offset: u64,
        len: u32,
    },
    /// A validated submission. Walk its items with [`GpuDevice::items`].
    Submit {
        fence: u16,
        queue: u8,
        items_offset: usize,
        items_len: usize,
    },
    /// Ask the backend to stop `target` if it can. The disposition was
    /// already decided here and reported; this is the hardware hint.
    Cancel {
        fence: u16,
        target: u16,
    },
    /// Complete `fence` only once the device is physically quiescent.
    Drain {
        fence: u16,
    },
    /// Every handle of the old epoch is already invalid and every
    /// outstanding request already terminated. Reset the hardware, then
    /// complete `fence`.
    Reset {
        fence: u16,
        old_epoch: u16,
        new_epoch: u16,
    },
    ExportSurface {
        fence: u16,
        slot: u16,
    },
    /// One chunk of a retained item list. The backend appends the chunk and,
    /// once [`GpuDevice::list_outstanding`] is zero, hands the whole list to
    /// [`GpuDevice::finish_item_list`] and settles the fence by its answer.
    LoadItemList {
        fence: u16,
        slot: u16,
        chunk_offset: u32,
        payload_offset: usize,
        chunk_len: usize,
    },
    /// The handle is retired. Free the backend's copy of the list and any
    /// native bundle built from it.
    ReleaseItemList {
        fence: u16,
        slot: u16,
    },
}
impl Work {
    /// The fence this work settles, or `None` for [`Work::None`], which
    /// names no outstanding fence because the request is already terminal.
    ///
    /// Every other variant carries one, and a provider holding state
    /// alongside a fence needs it without matching all fourteen — a match
    /// each provider writes for itself is a match each provider can miss a
    /// variant in.
    #[must_use]
    pub fn fence(&self) -> Option<u16> {
        match *self {
            Work::None => None,
            Work::CreateBuffer { fence, .. }
            | Work::CreateTexture { fence, .. }
            | Work::CreateSampler { fence, .. }
            | Work::DestroyResource { fence, .. }
            | Work::LoadProgram { fence, .. }
            | Work::CreatePipeline { fence, .. }
            | Work::ReleaseProgram { fence, .. }
            | Work::ReleasePipeline { fence, .. }
            | Work::Upload { fence, .. }
            | Work::Readback { fence, .. }
            | Work::Submit { fence, .. }
            | Work::Cancel { fence, .. }
            | Work::Drain { fence, .. }
            | Work::Reset { fence, .. }
            | Work::ExportSurface { fence, .. }
            | Work::LoadItemList { fence, .. }
            | Work::ReleaseItemList { fence, .. } => Some(fence),
        }
    }
}

/// The result of offering bytes to [`GpuDevice::admit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admit {
    /// The record has not fully arrived. Buffer more input.
    NeedMore,
    /// The outcome ring cannot hold this request's answers. Drain outcomes
    /// and offer the same bytes again — nothing was consumed and nothing
    /// changed.
    Backpressure,
    /// One record was consumed.
    Consumed { bytes: usize, work: Work },
    /// Framing is broken. A rejection was emitted if there was room; the
    /// caller must tear the stream down, because a byte FIFO cannot be
    /// resynchronised by hunting for the next plausible header.
    Fault { bytes: usize },
}

// ── The device ──────────────────────────────────────────────────────────

/// Caller-owned tables. Their lengths are the device's R2 ceilings; a table
/// longer than `u16::MAX - 1` is refused at construction because a handle
/// cannot name past it.
pub struct GpuTables<'a> {
    pub resources: &'a mut [ResourceSlot],
    pub views: &'a mut [ViewSlot],
    pub programs: &'a mut [ProgramSlot],
    pub pipelines: &'a mut [PipelineSlot],
    pub fences: &'a mut [FenceSlot],
    pub surfaces: &'a mut [SurfaceSlot],
    /// Outcome ring: whole encoded records, oldest first.
    pub outcomes: &'a mut [u8],
    /// Every fence's references, one equal stripe per fence. The stripe's
    /// width is the submission ceiling this device publishes, so it is set by
    /// how much the provider instantiates and never more than it can hold.
    pub fence_refs: &'a mut [FenceRef],
    /// Scratch for one submission's validation; at least one stripe wide,
    /// which construction checks.
    pub plan: &'a mut [PlanEntry],
    /// Retained item lists. Empty for a provider without them.
    pub lists: &'a mut [ItemListSlot],
    /// Every list's references, one equal stripe per list.
    pub list_refs: &'a mut [ListRef],
    /// The provider's program catalogue: whole `CATALOGUE_ENTRY_LEN` entries.
    /// Empty without one.
    pub catalogue: &'a [u8],
}

impl GpuTables<'_> {
    /// References one fence can hold: the published submission ceiling.
    ///
    /// The stripe alone, never the plan scratch's length: admission lends
    /// that scratch out of the tables for the walk, and a ceiling read
    /// through it then would be zero.
    #[must_use]
    pub fn refs_per_fence(&self) -> usize {
        if self.fences.is_empty() {
            return 0;
        }
        self.fence_refs.len() / self.fences.len()
    }

    /// References one retained list can hold.
    #[must_use]
    pub fn refs_per_list(&self) -> usize {
        if self.lists.is_empty() {
            return 0;
        }
        self.list_refs.len() / self.lists.len()
    }
}

pub struct GpuDevice<'a> {
    pub t: GpuTables<'a>,
    /// The sets exported frames bring, `video_scanout::PLACEMENT_MAX` bytes a
    /// surface slot; empty in a provider that keeps none
    /// ([`Self::with_surface_sets`]).
    pub surface_sets: &'a mut [u8],
    pub limits: DeviceLimits,
    pub stats: DeviceStats,
    pub backend: u32,
    pub provider_epoch: u32,
    pub epoch: u16,
    pub resident_bytes: u64,
    pub staging_bytes: u64,
    pub queue_depth: [u16; QUEUE_COUNT],
    /// Live bytes in the outcome ring.
    pub out_len: usize,
    /// Bytes promised to admitted requests that have not yet been written.
    pub out_reserved: usize,
    pub surface_sequence: u32,
}

/// Ring bytes an admitted request may still need to write: the acceptance
/// ack, an optional handle record, and the largest terminal record.
pub const RESERVE_ACCEPTED: usize = HEADER_LEN + 8;
pub const RESERVE_HANDLE: usize = HEADER_LEN + 8;
pub const RESERVE_TERMINAL: usize = HEADER_LEN + 24;
pub const RESERVE_BASE: usize = RESERVE_ACCEPTED + RESERVE_HANDLE + RESERVE_TERMINAL;
/// A rejection must always be affordable, or the caller cannot be told why.
pub const RESERVE_REJECT: usize = HEADER_LEN + 8;
/// The one `OUT_SURFACE_RETIRED` record an export may still owe after its
/// fence has ended. Held by the surface, not the fence.
pub const RESERVE_RETIRED: usize = HEADER_LEN + SURFACE_RETIRED_LEN;
/// The `OUT_DEVICE_LOST` record that announces the end of an epoch. No
/// request owes it, so its room is kept from every request and every result.
pub const RESERVE_LOST: usize = HEADER_LEN + 16;

/// Smallest outcome ring a device can be built over: enough for a capability
/// record plus one request's full set of answers, beside the room kept for
/// announcing a loss. A smaller ring could not answer `QUERY_CAPS` at all.
pub const MIN_RING_BYTES: usize = HEADER_LEN + CAPS_LEN + RESERVE_BASE + RESERVE_LOST;

/// Fixed fields ahead of the bytes in an `OUT_RESULT` record: fence handle,
/// offset, length.
pub const RESULT_PREFIX: usize = 24;

/// The device state that does not live in the caller's tables.
///
/// A provider whose device is rebuilt each step — a PIC module reconstituting
/// borrowed slices from raw pointers, say — saves this between steps.
/// Everything else (which handle is live, what a fence is waiting on, how far
/// a readback got) is table state the caller already owns; these are the
/// scalars, and losing them would silently reset the epoch, the budgets and
/// the outcome ring's cursors.
#[derive(Clone, Copy, Debug)]
pub struct DeviceScalars {
    pub epoch: u16,
    pub resident_bytes: u64,
    pub staging_bytes: u64,
    pub queue_depth: [u16; QUEUE_COUNT],
    pub out_len: usize,
    pub out_reserved: usize,
    pub surface_sequence: u32,
    pub stats: DeviceStats,
}

/// Metrics [`DeviceScalars::metrics`] answers. A GPU provider declares them
/// in this order as its `[observability].metrics`: `admitted`, `rejected`,
/// `completed`, `failed`, `cancelled`, `device_losses`, `upload_bytes`,
/// `readback_bytes`, `output_stalls`, `stray_scanout_outcomes` (cumulative
/// counters) and `resident_bytes` (a level).
pub const GPU_METRICS: usize = 11;

impl DeviceScalars {
    /// The provider's telemetry, as `(kind, value)` by metric id: what was
    /// admitted and how it ended, the bytes that crossed to and from the CPU
    /// — which is how a fixture shows intermediate results stayed resident —
    /// and the memory held now.
    #[must_use]
    pub fn metrics(&self) -> [(u8, u64); GPU_METRICS] {
        use fluxor_abi::contracts::telemetry::{METRIC_COUNTER as C, METRIC_UPDOWN as U};
        let s = &self.stats;
        [
            (C, s.admitted),
            (C, s.rejected),
            (C, s.completed),
            (C, s.failed),
            (C, s.cancelled),
            (C, s.device_losses),
            (C, s.upload_bytes),
            (C, s.readback_bytes),
            (C, s.output_stalls),
            (C, s.stray_scanout_outcomes),
            (U, self.resident_bytes),
        ]
    }

    /// The state of a device that has never run: epoch 1 (never 0, so a
    /// zeroed handle cannot look current), nothing committed, nothing owed.
    #[must_use]
    pub fn initial() -> Self {
        Self {
            epoch: 1,
            resident_bytes: 0,
            staging_bytes: 0,
            queue_depth: [0; QUEUE_COUNT],
            out_len: 0,
            out_reserved: 0,
            surface_sequence: 0,
            stats: DeviceStats::default(),
        }
    }
}

impl<'a> GpuDevice<'a> {
    /// Build a device over caller-owned tables.
    ///
    /// `None` when a table is longer than the handle index field can name, or
    /// when the outcome ring is too small to hold the largest single record —
    /// both are composition errors, and discovering them at construction beats
    /// discovering them when a capability query cannot be answered.
    #[must_use]
    pub fn new(
        t: GpuTables<'a>,
        limits: DeviceLimits,
        backend: u32,
        provider_epoch: u32,
    ) -> Option<Self> {
        let cap = NO_SLOT as usize;
        if t.resources.len() >= cap
            || t.views.len() >= cap
            || t.programs.len() >= cap
            || t.pipelines.len() >= cap
            || t.fences.len() >= cap
            || t.surfaces.len() >= cap
        {
            return None;
        }
        if t.outcomes.len() < MIN_RING_BYTES {
            return None;
        }
        // The contract's guaranteed minimum is a floor every provider meets;
        // a provider may publish more only by instantiating more.
        if t.refs_per_fence() < MAX_SUBMISSION_RESOURCES
            || t.plan.len() < t.refs_per_fence()
            || t.lists.len() >= cap
            || !t.catalogue.len().is_multiple_of(CATALOGUE_ENTRY_LEN)
        {
            return None;
        }
        t.fence_refs.fill(FenceRef::EMPTY);
        t.plan.fill(PlanEntry::EMPTY);
        t.lists.fill(ItemListSlot::EMPTY);
        t.list_refs.fill(ListRef::EMPTY);
        t.resources.fill(ResourceSlot::EMPTY);
        t.views.fill(ViewSlot::EMPTY);
        t.programs.fill(ProgramSlot::EMPTY);
        t.pipelines.fill(PipelineSlot::EMPTY);
        t.fences.fill(FenceSlot::EMPTY);
        t.surfaces.fill(SurfaceSlot::EMPTY);
        Some(Self {
            t,
            surface_sets: &mut [],
            limits,
            stats: DeviceStats::default(),
            backend,
            provider_epoch,
            epoch: 1,
            resident_bytes: 0,
            staging_bytes: 0,
            queue_depth: [0; QUEUE_COUNT],
            out_len: 0,
            out_reserved: 0,
            surface_sequence: 0,
        })
    }

    /// Rebuild a device over tables that already hold live state.
    ///
    /// Unlike [`Self::new`] this clears nothing and validates nothing: the
    /// tables came from a previous step of the same provider, and the widths
    /// were checked when they were first built. A caller that constructs
    /// tables only through `restore` asserts those widths at its mount site,
    /// where they are compile-time constants.
    #[must_use]
    pub fn restore(
        t: GpuTables<'a>,
        limits: DeviceLimits,
        backend: u32,
        provider_epoch: u32,
        saved: DeviceScalars,
    ) -> Self {
        Self {
            t,
            surface_sets: &mut [],
            limits,
            stats: saved.stats,
            backend,
            provider_epoch,
            epoch: saved.epoch,
            resident_bytes: saved.resident_bytes,
            staging_bytes: saved.staging_bytes,
            queue_depth: saved.queue_depth,
            out_len: saved.out_len,
            out_reserved: saved.out_reserved,
            surface_sequence: saved.surface_sequence,
        }
    }

    /// Keep the sets of `video_placement` records that exports bring in
    /// `sets`: [`video_scanout::PLACEMENT_MAX`] bytes for each surface slot,
    /// lent again after each [`Self::restore`] like the tables. A device that
    /// is lent none, or less, refuses an export that brings one as
    /// [`REASON_UNSUPPORTED_FEATURE`]: a set is sent on or refused, never
    /// dropped.
    #[must_use]
    pub fn with_surface_sets(mut self, sets: &'a mut [u8]) -> Self {
        self.surface_sets = sets;
        self
    }

    /// The scalars to carry to the next [`Self::restore`].
    #[must_use]
    pub fn save(&self) -> DeviceScalars {
        DeviceScalars {
            epoch: self.epoch,
            resident_bytes: self.resident_bytes,
            staging_bytes: self.staging_bytes,
            queue_depth: self.queue_depth,
            out_len: self.out_len,
            out_reserved: self.out_reserved,
            surface_sequence: self.surface_sequence,
            stats: self.stats,
        }
    }

    #[must_use]
    pub const fn epoch(&self) -> u16 {
        self.epoch
    }
    #[must_use]
    pub const fn resident_bytes(&self) -> u64 {
        self.resident_bytes
    }
    #[must_use]
    pub const fn staging_bytes(&self) -> u64 {
        self.staging_bytes
    }

    // ── Handle resolution ───────────────────────────────────────────────
    //
    // One check, used everywhere. Epoch first: a handle from a dead epoch is
    // the case a per-table generation counter alone would miss, because the
    // slot may legitimately have been reallocated to the same generation in
    // the new epoch.

    pub fn check_handle(&self, h: u64, kind: u8, owner: u16) -> Result<u16, u16> {
        if h == HANDLE_NONE || !handle_reserved_clear(h) {
            return Err(REASON_BAD_HANDLE);
        }
        if handle_epoch(h) != self.epoch {
            return Err(REASON_DEVICE_LOST);
        }
        if handle_kind(h) != kind {
            return Err(REASON_BAD_KIND);
        }
        let idx = handle_index(h);
        let gen = handle_generation(h);
        let (live, slot_gen, slot_owner) = match kind {
            KIND_BUFFER | KIND_TEXTURE | KIND_SAMPLER => {
                let s = self
                    .t
                    .resources
                    .get(idx as usize)
                    .ok_or(REASON_BAD_HANDLE)?;
                // A retired-but-retained slot is not reachable: the handle is
                // dead the moment destroy is accepted, even though the bytes
                // survive until quiescence.
                (
                    s.live && !s.retiring && s.kind == kind,
                    s.generation,
                    s.owner,
                )
            }
            KIND_VIEW => {
                let s = self.t.views.get(idx as usize).ok_or(REASON_BAD_HANDLE)?;
                (s.live, s.generation, s.owner)
            }
            KIND_PROGRAM => {
                let s = self.t.programs.get(idx as usize).ok_or(REASON_BAD_HANDLE)?;
                (s.live, s.generation, s.owner)
            }
            KIND_PIPELINE => {
                let s = self
                    .t
                    .pipelines
                    .get(idx as usize)
                    .ok_or(REASON_BAD_HANDLE)?;
                (s.live, s.generation, s.owner)
            }
            KIND_FENCE => {
                let s = self.t.fences.get(idx as usize).ok_or(REASON_BAD_HANDLE)?;
                (s.state != FENCE_FREE, s.generation, s.owner)
            }
            KIND_SURFACE => {
                let s = self.t.surfaces.get(idx as usize).ok_or(REASON_BAD_HANDLE)?;
                (s.live, s.generation, s.owner)
            }
            KIND_ITEM_LIST => {
                let s = self.t.lists.get(idx as usize).ok_or(REASON_BAD_HANDLE)?;
                (s.live, s.generation, s.owner)
            }
            _ => return Err(REASON_BAD_KIND),
        };
        if !live || slot_gen != gen {
            return Err(REASON_BAD_HANDLE);
        }
        // Ownership is checked here and nowhere else. A handle number that
        // reached another owner by any route is refused: possession of the
        // number was never the grant.
        if slot_owner != owner {
            return Err(REASON_ACCESS_DENIED);
        }
        Ok(idx)
    }

    /// Resolve a resource handle of any resource kind.
    ///
    /// The epoch is checked first, exactly as in [`Self::check_handle`]: a
    /// handle left over from a dead epoch should report the loss, not a kind
    /// mismatch. The caller did nothing wrong, and telling it the wrong thing
    /// sends it looking for a bug it does not have.
    pub fn check_resource(&self, h: u64, owner: u16) -> Result<u16, u16> {
        if h == HANDLE_NONE || !handle_reserved_clear(h) {
            return Err(REASON_BAD_HANDLE);
        }
        if handle_epoch(h) != self.epoch {
            return Err(REASON_DEVICE_LOST);
        }
        for kind in [KIND_BUFFER, KIND_TEXTURE, KIND_SAMPLER] {
            if handle_kind(h) == kind {
                return self.check_handle(h, kind, owner);
            }
        }
        Err(REASON_BAD_KIND)
    }

    pub fn handle_for(&self, kind: u8, idx: u16, generation: u16) -> u64 {
        handle_pack(idx, generation, kind, self.epoch)
    }

    // ── Slot allocation ─────────────────────────────────────────────────

    /// A freed slot the backend has not taken is not free: the backend knows
    /// its objects by slot, and the old one still stands there.
    pub fn alloc_resource(&mut self) -> Option<u16> {
        let free = |s: &ResourceSlot| !s.live && !s.freed;
        let idx = self.t.resources.iter().position(free)? as u16;
        let s = &mut self.t.resources[idx as usize];
        s.generation = next_gen(s.generation);
        s.live = true;
        s.retiring = false;
        s.sealed = false;
        s.published = false;
        s.in_flight = 0;
        Some(idx)
    }

    pub fn alloc_view(&mut self) -> Option<u16> {
        let idx = self.t.views.iter().position(|s| !s.live)? as u16;
        let s = &mut self.t.views[idx as usize];
        s.generation = next_gen(s.generation);
        s.live = true;
        Some(idx)
    }

    pub fn alloc_program(&mut self) -> Option<u16> {
        let idx = self.t.programs.iter().position(|s| !s.live)? as u16;
        let s = &mut self.t.programs[idx as usize];
        let g = next_gen(s.generation);
        *s = ProgramSlot::EMPTY;
        s.generation = g;
        s.live = true;
        Some(idx)
    }

    /// The slot of a released pipeline is not free until the backend has
    /// taken it: work accepted before the release finds its pipeline there.
    pub fn alloc_pipeline(&mut self) -> Option<u16> {
        let mut slots = self.t.pipelines.iter();
        let idx = slots.position(|s| !s.live && !s.retiring)? as u16;
        let s = &mut self.t.pipelines[idx as usize];
        let g = next_gen(s.generation);
        *s = PipelineSlot::EMPTY;
        s.generation = g;
        s.live = true;
        Some(idx)
    }

    pub fn alloc_surface(&mut self) -> Option<u16> {
        let idx = self.t.surfaces.iter().position(|s| !s.live)? as u16;
        let s = &mut self.t.surfaces[idx as usize];
        let g = next_gen(s.generation);
        *s = SurfaceSlot::EMPTY;
        s.generation = g;
        s.live = true;
        Some(idx)
    }

    /// A fence slot is free only when it has never been used, or its terminal
    /// record was both delivered and acknowledged. Reclaiming one earlier is
    /// how a completed result silently disappears.
    pub fn alloc_fence(&mut self, owner: u16, op: u16, corr: u64, queue: u8) -> Option<u16> {
        let idx = self.t.fences.iter().position(|s| s.state == FENCE_FREE)? as u16;
        let s = &mut self.t.fences[idx as usize];
        let g = next_gen(s.generation);
        *s = FenceSlot::EMPTY;
        s.generation = g;
        s.state = FENCE_WAITING;
        s.owner = owner;
        s.op = op;
        s.corr = corr;
        s.order = self.stats.admitted;
        s.queue = queue;
        let live = self.live_fences();
        if live > self.stats.peak_fences {
            self.stats.peak_fences = live;
        }
        Some(idx)
    }

    pub fn live_fences(&self) -> u16 {
        self.t
            .fences
            .iter()
            .filter(|f| f.state != FENCE_FREE)
            .count() as u16
    }

    // ── Outcome ring ────────────────────────────────────────────────────
    //
    // A linear buffer compacted on drain, not a wrapping ring: records are
    // variable-length and a wrap that splits one would need either a second
    // copy path or a reserved gap. Compaction costs a memmove per drain and
    // buys a decoder that never sees a torn record.

    /// Bytes nothing has claimed: not written, not promised to an admitted
    /// request, and not kept for announcing a loss.
    pub fn ring_free(&self) -> usize {
        self.t
            .outcomes
            .len()
            .saturating_sub(self.out_len)
            .saturating_sub(self.out_reserved)
            .saturating_sub(RESERVE_LOST)
    }

    /// Append a record, consuming `from_reserved` bytes of a prior
    /// reservation. Answers false only when the caller failed to reserve —
    /// a programming error this core makes visible rather than silently
    /// dropping the record.
    pub fn emit(&mut self, op: u16, corr: u64, payload: &[u8], from_reserved: usize) -> bool {
        let need = HEADER_LEN + payload.len();
        let released = from_reserved.min(self.out_reserved);
        self.out_reserved -= released;
        if self.t.outcomes.len() - self.out_len < need {
            // Put the reservation back: the record still has to be written.
            self.out_reserved += released;
            return false;
        }
        let start = self.out_len;
        match encode_record(&mut self.t.outcomes[start..], op, corr, payload) {
            Some(n) => {
                self.out_len += n;
                true
            }
            None => {
                self.out_reserved += released;
                false
            }
        }
    }

    /// Copy whole records out and compact. Answers the byte count written.
    ///
    /// Partial records are never emitted: a caller with a small buffer gets
    /// fewer records, not a truncated one, because the consumer decodes a
    /// byte FIFO and half a header is indistinguishable from corruption.
    pub fn drain_outcomes(&mut self, out: &mut [u8]) -> usize {
        let mut taken = 0usize;
        while taken < self.out_len {
            let rec = &self.t.outcomes[taken..self.out_len];
            let hdr = match Header::decode(rec) {
                Ok(Some(h)) => h,
                _ => break,
            };
            let total = hdr.total_len();
            if taken + total > self.out_len || out.len() - taken < total {
                break;
            }
            out[taken..taken + total].copy_from_slice(&self.t.outcomes[taken..taken + total]);
            taken += total;
        }
        if taken > 0 {
            self.t.outcomes.copy_within(taken..self.out_len, 0);
            self.out_len -= taken;
        }
        taken
    }

    /// Bytes of encoded outcome waiting to be drained.
    #[must_use]
    pub const fn pending_outcome_bytes(&self) -> usize {
        self.out_len
    }

    pub fn reject(&mut self, corr: u64, reason: u16, detail: u32) {
        self.stats.rejected += 1;
        self.stats.last_reason = reason;
        let mut payload = [0u8; 8];
        le::put_u16(&mut payload, 0, reason);
        le::put_u32(&mut payload, 4, detail);
        self.emit(OUT_REJECTED, corr, &payload, 0);
    }

    // ── Admission ───────────────────────────────────────────────────────

    /// Decode and admit one record from the front of `buf`.
    ///
    /// `owner` is the graph owner the channel context grants — supplied by
    /// the caller, never read from the record, because a record is a claim
    /// and the channel is the grant.
    pub fn admit(&mut self, owner: u16, buf: &[u8]) -> Admit {
        let hdr = match Header::decode(buf) {
            Ok(Some(h)) => h,
            Ok(None) => return Admit::NeedMore,
            Err(reason) => {
                if self.ring_free() < RESERVE_REJECT {
                    self.stats.output_stalls += 1;
                    return Admit::Backpressure;
                }
                // `corr` is unknown when framing failed — the header it would
                // have come from is the thing that did not parse.
                self.reject(0, reason, 0);
                return Admit::Fault { bytes: buf.len() };
            }
        };
        let total = hdr.total_len();
        if buf.len() < total {
            return Admit::NeedMore;
        }
        let payload = &buf[HEADER_LEN..total];

        // Reserve before anything can change. An op whose answers do not fit
        // is not admitted at all, and the caller is told to drain.
        let extra = match hdr.op {
            OP_QUERY_CAPS => HEADER_LEN + CAPS_LEN,
            OP_EXPORT_SURFACE => HEADER_LEN + video_scanout::FRAME_LEN + RESERVE_RETIRED,
            OP_QUERY_CATALOGUE => {
                let cursor = le::u32_at(payload, 4).unwrap_or(0);
                let max_bytes = le::u32_at(payload, 8).unwrap_or(0);
                HEADER_LEN + CATALOGUE_PAGE_HEAD + self.catalogue_page_bytes(cursor, max_bytes)
            }
            _ => 0,
        };
        let need = RESERVE_BASE + extra;
        if self.ring_free() < need {
            self.stats.output_stalls += 1;
            return Admit::Backpressure;
        }

        match self.dispatch(owner, &hdr, payload, need) {
            Ok(work) => Admit::Consumed { bytes: total, work },
            Err((reason, detail)) => {
                self.reject(hdr.corr, reason, detail);
                Admit::Consumed {
                    bytes: total,
                    work: Work::None,
                }
            }
        }
    }

    pub fn dispatch(
        &mut self,
        owner: u16,
        hdr: &Header,
        payload: &[u8],
        reserve: usize,
    ) -> Result<Work, (u16, u32)> {
        match hdr.op {
            OP_QUERY_CAPS => self.op_query_caps(owner, hdr, reserve),
            OP_CREATE_BUFFER => self.op_create_buffer(owner, hdr, payload, reserve),
            OP_CREATE_TEXTURE => self.op_create_texture(owner, hdr, payload, reserve),
            OP_CREATE_SAMPLER => self.op_create_sampler(owner, hdr, payload, reserve),
            OP_DESTROY_RESOURCE => self.op_destroy_resource(owner, hdr, payload, reserve),
            OP_CREATE_VIEW => self.op_create_view(owner, hdr, payload, reserve),
            OP_RELEASE_VIEW => self.op_release_view(owner, hdr, payload, reserve),
            OP_SEAL_RESOURCE => self.op_seal(owner, hdr, payload, reserve),
            OP_SET_RESIDENCY => self.op_set_residency(owner, hdr, payload, reserve),
            OP_LOAD_PROGRAM => self.op_load_program(owner, hdr, payload, reserve),
            OP_RELEASE_PROGRAM => self.op_release_program(owner, hdr, payload, reserve),
            OP_CREATE_PIPELINE => self.op_create_pipeline(owner, hdr, payload, reserve),
            OP_RELEASE_PIPELINE => self.op_release_pipeline(owner, hdr, payload, reserve),
            OP_UPLOAD => self.op_upload(owner, hdr, payload, reserve),
            OP_READBACK => self.op_readback(owner, hdr, payload, reserve),
            OP_SUBMIT => self.op_submit(owner, hdr, payload, reserve),
            OP_CREATE_ITEM_LIST => self.op_create_item_list(owner, hdr, payload, reserve),
            OP_RELEASE_ITEM_LIST => self.op_release_item_list(owner, hdr, payload, reserve),
            OP_CREATE_TEXTURE_VIEW => self.op_create_texture_view(owner, hdr, payload, reserve),
            OP_QUERY_CATALOGUE => self.op_query_catalogue(owner, hdr, payload, reserve),
            OP_POLL_FENCE => self.op_poll_fence(owner, hdr, payload),
            OP_RELEASE_FENCE => self.op_release_fence(owner, hdr, payload, reserve),
            OP_CANCEL => self.op_cancel(owner, hdr, payload, reserve),
            OP_DRAIN => self.op_drain(owner, hdr, reserve),
            OP_RESET => self.op_reset(owner, hdr, payload, reserve),
            OP_EXPORT_SURFACE => self.op_export_surface(owner, hdr, payload, reserve),
            OP_RELEASE_SURFACE => self.op_release_surface(owner, hdr, payload, reserve),
            _ => Err((REASON_UNKNOWN_OP, hdr.op as u32)),
        }
    }

    /// Emit `OUT_ACCEPTED` for a freshly allocated fence and record what the
    /// request still owes the ring.
    pub fn accept(&mut self, fence: u16, reserve: usize) -> u64 {
        self.stats.admitted += 1;
        // What it waits for may have ended before it came. What ends later is
        // noted by `finish`.
        for w in self.t.fences[fence as usize].waits {
            let other = self.t.fences.get(w as usize);
            let ended = other.filter(|f| f.state == FENCE_TERMINAL);
            if let Some(outcome) = ended.map(|f| f.outcome) {
                self.t.fences[fence as usize].wait_ended(w, outcome);
            }
        }
        let gen = self.t.fences[fence as usize].generation;
        let corr = self.t.fences[fence as usize].corr;
        let h = self.handle_for(KIND_FENCE, fence, gen);
        // The whole reservation transfers to the fence; each record written
        // for it draws that reservation down.
        self.out_reserved += reserve;
        self.t.fences[fence as usize].ring_reserved = reserve as u32;
        let mut p = [0u8; 8];
        le::put_u64(&mut p, 0, h);
        self.emit(OUT_ACCEPTED, corr, &p, RESERVE_ACCEPTED);
        self.t.fences[fence as usize].ring_reserved -= RESERVE_ACCEPTED as u32;
        h
    }

    pub fn emit_handle(&mut self, fence: u16, handle: u64) {
        let corr = self.t.fences[fence as usize].corr;
        let mut p = [0u8; 8];
        le::put_u64(&mut p, 0, handle);
        self.emit(OUT_HANDLE, corr, &p, RESERVE_HANDLE);
        let f = &mut self.t.fences[fence as usize];
        f.ring_reserved = f.ring_reserved.saturating_sub(RESERVE_HANDLE as u32);
    }

    /// Mark a fence complete without any backend round trip — the answer for
    /// every operation whose whole effect is bookkeeping this core already did.
    pub fn settle_now(&mut self, fence: u16) {
        self.finish(fence, OUT_COMPLETED, 0, 0, 0, 0);
    }

    // ── Operations ──────────────────────────────────────────────────────

    pub fn op_query_caps(
        &mut self,
        owner: u16,
        hdr: &Header,
        reserve: usize,
    ) -> Result<Work, (u16, u32)> {
        let fence = self
            .alloc_fence(owner, hdr.op, hdr.corr, QUEUE_COMPUTE)
            .ok_or((REASON_FENCE_EXHAUSTED, 0))?;
        self.accept(fence, reserve);
        let caps = self.encode_caps();
        self.emit(OUT_CAPS, hdr.corr, &caps, HEADER_LEN + CAPS_LEN);
        let f = &mut self.t.fences[fence as usize];
        f.ring_reserved = f
            .ring_reserved
            .saturating_sub((HEADER_LEN + CAPS_LEN) as u32);
        self.settle_now(fence);
        Ok(Work::None)
    }

    /// The capability record. Every number here is a fact this provider has
    /// been configured to stand behind — a union of what some backend might
    /// support would make the whole record worthless.
    #[must_use]
    pub fn encode_caps(&self) -> [u8; CAPS_LEN] {
        let mut c = [0u8; CAPS_LEN];
        le::put_u32(&mut c, CAPS_BACKEND, self.backend);
        le::put_u32(&mut c, CAPS_PROVIDER_EPOCH, self.provider_epoch);
        le::put_u32(&mut c, CAPS_DEVICE_EPOCH, self.epoch as u32);
        le::put_u32(&mut c, CAPS_FEATURES, self.limits.features);
        le::put_u32(&mut c, CAPS_ARITH_OPS, self.limits.arith_ops);
        le::put_u32(&mut c, CAPS_MAX_RESOURCES, self.t.resources.len() as u32);
        le::put_u32(&mut c, CAPS_MAX_VIEWS, self.t.views.len() as u32);
        le::put_u32(&mut c, CAPS_MAX_PROGRAMS, self.t.programs.len() as u32);
        le::put_u32(&mut c, CAPS_MAX_PIPELINES, self.t.pipelines.len() as u32);
        le::put_u32(&mut c, CAPS_MAX_FENCES, self.t.fences.len() as u32);
        le::put_u32(
            &mut c,
            CAPS_MAX_QUEUE_DEPTH,
            self.limits.max_queue_depth as u32,
        );
        le::put_u32(&mut c, CAPS_MAX_BINDINGS, self.limits.max_bindings);
        le::put_u32(&mut c, CAPS_MIN_ALIGN, self.limits.min_align);
        le::put_u32(&mut c, CAPS_MAX_WORKGROUP_X, self.limits.max_workgroup[0]);
        le::put_u32(&mut c, CAPS_MAX_WORKGROUP_Y, self.limits.max_workgroup[1]);
        le::put_u32(&mut c, CAPS_MAX_WORKGROUP_Z, self.limits.max_workgroup[2]);
        le::put_u32(
            &mut c,
            CAPS_MAX_WORKGROUP_INVOCATIONS,
            self.limits.max_workgroup_invocations,
        );
        le::put_u32(&mut c, CAPS_MAX_GRID_X, self.limits.max_grid[0]);
        le::put_u32(&mut c, CAPS_MAX_GRID_Y, self.limits.max_grid[1]);
        le::put_u32(&mut c, CAPS_MAX_GRID_Z, self.limits.max_grid[2]);
        le::put_u32(&mut c, CAPS_MAX_RECORD_PAYLOAD, MAX_PAYLOAD);
        le::put_u64(&mut c, CAPS_MAX_ALLOC_BYTES, self.limits.max_alloc_bytes);
        le::put_u64(
            &mut c,
            CAPS_MAX_RESIDENT_BYTES,
            self.limits.max_resident_bytes,
        );
        le::put_u64(
            &mut c,
            CAPS_MAX_STAGING_BYTES,
            self.limits.max_staging_bytes,
        );
        le::put_u64(
            &mut c,
            CAPS_MAX_SCRATCH_BYTES,
            self.limits.max_scratch_bytes,
        );
        for (i, t) in self.limits.targets.iter().enumerate() {
            le::put_u32(&mut c, CAPS_TARGETS + i * 4, *t);
        }
        c[CAPS_ARITH_TABLE..CAPS_ARITH_TABLE + ARITH_TYPE_COUNT]
            .copy_from_slice(&self.limits.arith_types);
        let l = &self.limits;
        le::put_u32(&mut c, CAPS_FEATURES2, l.features2);
        le::put_u32(
            &mut c,
            CAPS_MAX_SUBMISSION_RESOURCES,
            self.submission_ceiling() as u32,
        );
        let lists = if l.features & FEATURE_ITEM_LIST != 0 {
            self.t.lists.len() as u32
        } else {
            0
        };
        le::put_u32(
            &mut c,
            CAPS_MAX_ITEM_LIST_BYTES,
            if lists == 0 { 0 } else { l.max_item_list_bytes },
        );
        le::put_u32(&mut c, CAPS_MAX_ITEM_LISTS, lists);
        le::put_u32(&mut c, CAPS_MAX_VERTEX_BUFFERS, l.max_vertex_buffers);
        le::put_u32(&mut c, CAPS_MAX_VERTEX_ATTRS, l.max_vertex_attrs);
        le::put_u32(&mut c, CAPS_MAX_VERTEX_STRIDE, l.max_vertex_stride);
        le::put_u32(
            &mut c,
            CAPS_MAX_COLOUR_ATTACHMENTS,
            l.max_colour_attachments,
        );
        le::put_u32(&mut c, CAPS_MAX_INDIRECT_DRAWS, l.max_indirect_draws);
        le::put_u32(&mut c, CAPS_INDIRECT_ALIGN, INDIRECT_ALIGN);
        le::put_u32(
            &mut c,
            CAPS_STORAGE_BUFFERS_PER_STAGE,
            l.storage_buffers_per_stage,
        );
        le::put_u32(
            &mut c,
            CAPS_UNIFORM_BUFFERS_PER_STAGE,
            l.uniform_buffers_per_stage,
        );
        le::put_u32(
            &mut c,
            CAPS_STORAGE_TEXTURES_PER_STAGE,
            l.storage_textures_per_stage,
        );
        le::put_u32(
            &mut c,
            CAPS_SAMPLED_TEXTURES_PER_STAGE,
            l.sampled_textures_per_stage,
        );
        le::put_u32(&mut c, CAPS_SAMPLERS_PER_STAGE, l.samplers_per_stage);
        le::put_u32(&mut c, CAPS_STORAGE_ALIGN, l.storage_align);
        le::put_u32(&mut c, CAPS_UNIFORM_ALIGN, l.uniform_align);
        le::put_u32(&mut c, CAPS_WORKGROUP_MEMORY, l.workgroup_memory);
        le::put_u32(&mut c, CAPS_MAX_TEXTURE_2D, l.max_texture_2d);
        le::put_u32(&mut c, CAPS_MAX_TEXTURE_3D, l.max_texture_3d);
        le::put_u32(&mut c, CAPS_MAX_TEXTURE_LAYERS, l.max_texture_layers);
        le::put_u32(&mut c, CAPS_SAMPLE_COUNTS, l.sample_counts);
        le::put_u32(&mut c, CAPS_MAX_ANISOTROPY, l.max_anisotropy);
        le::put_u16(&mut c, CAPS_SUBGROUP_MIN, l.subgroup_min);
        le::put_u16(&mut c, CAPS_SUBGROUP_MAX, l.subgroup_max);
        le::put_u32(&mut c, CAPS_SUBGROUP_OPS, l.subgroup_ops);
        le::put_u32(&mut c, CAPS_ROW_PITCH_ALIGN, l.row_pitch_align);
        le::put_u64(&mut c, CAPS_MAX_STORAGE_BINDING, l.max_storage_binding);
        le::put_u64(&mut c, CAPS_MAX_UNIFORM_BINDING, l.max_uniform_binding);
        le::put_u32(&mut c, CAPS_CATALOGUE_GENERATION, l.catalogue_generation);
        c[CAPS_FORMAT_TABLE..CAPS_FORMAT_TABLE + FORMAT_COUNT].copy_from_slice(&l.formats);
        c
    }

    pub fn op_create_buffer(
        &mut self,
        owner: u16,
        hdr: &Header,
        p: &[u8],
        reserve: usize,
    ) -> Result<Work, (u16, u32)> {
        let size = le::u64_at(p, 0).ok_or((REASON_MALFORMED, 0))?;
        let usage = le::u32_at(p, 8).ok_or((REASON_MALFORMED, 0))?;
        let rights = le::u32_at(p, 12).ok_or((REASON_MALFORMED, 0))?;
        let residency = get_u8(p, 16).ok_or((REASON_MALFORMED, 0))?;
        self.validate_new_resource(size, usage, rights, residency)?;
        // Candidate storage that cannot be written could never be produced.
        // Being mappable or presentable is fine and expected — reading a
        // candidate is gated on publication, not on how it was created.
        if usage & USAGE_CANDIDATE != 0 && rights & RIGHT_WRITE == 0 {
            return Err((REASON_MALFORMED, USAGE_CANDIDATE));
        }
        self.reserve_resident(size)?;
        let fence = self
            .alloc_fence(owner, hdr.op, hdr.corr, QUEUE_TRANSFER)
            .ok_or((REASON_FENCE_EXHAUSTED, 0))?;
        let slot = match self.alloc_resource() {
            Some(s) => s,
            None => {
                self.release_fence_slot(fence);
                self.resident_bytes -= size;
                return Err((REASON_HANDLE_EXHAUSTED, 0));
            }
        };
        {
            let s = &mut self.t.resources[slot as usize];
            s.kind = KIND_BUFFER;
            s.residency = residency;
            s.usage = usage;
            s.rights = rights;
            s.owner = owner;
            s.size = size;
        }
        self.note_resource_peak();
        self.accept(fence, reserve);
        let handle = self.handle_for(
            KIND_BUFFER,
            slot,
            self.t.resources[slot as usize].generation,
        );
        self.emit_handle(fence, handle);
        Ok(Work::CreateBuffer { fence, slot })
    }

    pub fn validate_new_resource(
        &self,
        size: u64,
        usage: u32,
        rights: u32,
        residency: u8,
    ) -> Result<(), (u16, u32)> {
        if usage & !USAGE_ALL != 0 {
            return Err((REASON_MALFORMED, usage));
        }
        if rights & !RIGHT_ALL != 0 {
            return Err((REASON_MALFORMED, rights));
        }
        if usage == 0 || rights == 0 {
            return Err((REASON_MALFORMED, 0));
        }
        if !matches!(
            residency,
            RESIDENCY_RESIDENT | RESIDENCY_UPLOADING | RESIDENCY_EVICTABLE
        ) {
            return Err((REASON_MALFORMED, residency as u32));
        }
        if size == 0 || size > self.limits.max_alloc_bytes {
            return Err((REASON_OVERSIZE, 0));
        }
        Ok(())
    }

    pub fn reserve_resident(&mut self, size: u64) -> Result<(), (u16, u32)> {
        let next = self
            .resident_bytes
            .checked_add(size)
            .ok_or((REASON_RESOURCE_EXHAUSTED, 0))?;
        if next > self.limits.max_resident_bytes {
            return Err((REASON_RESOURCE_EXHAUSTED, 0));
        }
        self.resident_bytes = next;
        if next > self.stats.peak_resident_bytes {
            self.stats.peak_resident_bytes = next;
        }
        Ok(())
    }

    /// Give back bytes [`Self::reserve_resident`] counted for storage that is
    /// no resource of this device's. The end of an epoch gives back all that
    /// was counted, so such storage is counted again when it outlives one.
    pub fn release_resident(&mut self, size: u64) {
        self.resident_bytes = self.resident_bytes.saturating_sub(size);
    }

    pub fn note_resource_peak(&mut self) {
        let live = self.t.resources.iter().filter(|s| s.live).count() as u16;
        if live > self.stats.peak_resources {
            self.stats.peak_resources = live;
        }
    }

    pub fn op_destroy_resource(
        &mut self,
        owner: u16,
        hdr: &Header,
        p: &[u8],
        reserve: usize,
    ) -> Result<Work, (u16, u32)> {
        let h = le::u64_at(p, 0).ok_or((REASON_MALFORMED, 0))?;
        let idx = self.check_resource(h, owner).map_err(|r| (r, 0))?;
        if self.t.resources[idx as usize].rights & RIGHT_OWN == 0 {
            return Err((REASON_ACCESS_DENIED, 0));
        }
        let fence = self
            .alloc_fence(owner, hdr.op, hdr.corr, QUEUE_TRANSFER)
            .ok_or((REASON_FENCE_EXHAUSTED, 0))?;
        // Retire the handle immediately — every later use of it is a stale
        // handle, which is the point — but keep the storage until nothing in
        // flight can reach it.
        self.t.resources[idx as usize].retiring = true;
        self.t.resources[idx as usize].residency = RESIDENCY_RETIRED;
        self.accept(fence, reserve);
        if self.t.resources[idx as usize].in_flight == 0 {
            self.free_resource(idx);
        }
        // The backend completes the fence, once. Completing it here as well
        // would let the fence be released and its slot taken by another
        // request while the backend still holds this work, and the backend's
        // completion would then end that request instead.
        Ok(Work::DestroyResource { fence, slot: idx })
    }

    /// Take a resource's storage off the books and mark its slot for the
    /// backend to take.
    pub fn free_resource(&mut self, idx: u16) {
        let s = &mut self.t.resources[idx as usize];
        if !s.live {
            return;
        }
        let size = s.size;
        s.live = false;
        s.retiring = false;
        s.freed = true;
        s.residency = RESIDENCY_RETIRED;
        s.usage = 0;
        s.rights = 0;
        s.published = false;
        s.sealed = false;
        self.resident_bytes = self.resident_bytes.saturating_sub(size);
        // Any view onto it dies with it: a view outliving its resource would
        // be a handle whose bounds check has nothing to check against.
        for v in self.t.views.iter_mut() {
            if v.live && v.resource == idx {
                v.live = false;
            }
        }
    }

    /// Drop one in-flight reference on `res` taken at generation `gen`, and
    /// free it if a destroy was waiting on exactly this.
    pub fn release_ref(&mut self, res: u16, gen: u16) {
        let Some(r) = self.t.resources.get_mut(res as usize) else {
            return;
        };
        if r.generation == gen {
            r.in_flight = r.in_flight.saturating_sub(1);
        }
        if r.live && r.retiring && r.in_flight == 0 {
            self.free_resource(res);
        }
    }

    pub fn op_create_view(
        &mut self,
        owner: u16,
        hdr: &Header,
        p: &[u8],
        reserve: usize,
    ) -> Result<Work, (u16, u32)> {
        let rh = le::u64_at(p, 0).ok_or((REASON_MALFORMED, 0))?;
        let offset = le::u64_at(p, 8).ok_or((REASON_MALFORMED, 0))?;
        let length = le::u64_at(p, 16).ok_or((REASON_MALFORMED, 0))?;
        let usage = le::u32_at(p, 24).ok_or((REASON_MALFORMED, 0))?;
        let rights = le::u32_at(p, 28).ok_or((REASON_MALFORMED, 0))?;
        let idx = self.check_resource(rh, owner).map_err(|r| (r, 0))?;
        let res = self.t.resources[idx as usize];
        if length == 0 {
            return Err((REASON_MALFORMED, 0));
        }
        // Checked arithmetic, not `offset + length <= size`: the wrapping
        // form accepts an offset near u64::MAX with any length at all.
        let end = offset.checked_add(length).ok_or((REASON_BAD_RANGE, 0))?;
        if end > res.size {
            return Err((REASON_BAD_RANGE, 0));
        }
        // `max(1)` reads as "0 and 1 both mean unconstrained", and it is also
        // what keeps the remainder total: `restore` validates nothing, so the
        // check site is the only place a device with no stated alignment can
        // be made safe.
        if !offset.is_multiple_of(u64::from(self.limits.min_align.max(1))) {
            return Err((REASON_BAD_ALIGNMENT, self.limits.min_align));
        }
        // A view can only narrow: it may not add a usage the resource was
        // not created with, nor a right the parent handle does not hold.
        if usage & !res.usage != 0 {
            return Err((REASON_USAGE_DENIED, usage & !res.usage));
        }
        if rights & !res.rights != 0 {
            return Err((REASON_ACCESS_DENIED, rights & !res.rights));
        }
        if usage == 0 || rights == 0 {
            return Err((REASON_MALFORMED, 0));
        }
        if res.sealed && rights & RIGHT_WRITE != 0 {
            return Err((REASON_SEALED, 0));
        }
        let fence = self
            .alloc_fence(owner, hdr.op, hdr.corr, QUEUE_TRANSFER)
            .ok_or((REASON_FENCE_EXHAUSTED, 0))?;
        let vslot = match self.alloc_view() {
            Some(v) => v,
            None => {
                self.release_fence_slot(fence);
                return Err((REASON_HANDLE_EXHAUSTED, 0));
            }
        };
        {
            let v = &mut self.t.views[vslot as usize];
            v.resource = idx;
            v.resource_gen = res.generation;
            v.offset = offset;
            v.length = length;
            v.usage = usage;
            v.rights = rights;
            v.owner = owner;
            v.texture = false;
        }
        self.texture_whole_view(vslot);
        self.accept(fence, reserve);
        let handle = self.handle_for(KIND_VIEW, vslot, self.t.views[vslot as usize].generation);
        self.emit_handle(fence, handle);
        self.settle_now(fence);
        Ok(Work::None)
    }

    pub fn op_release_view(
        &mut self,
        owner: u16,
        hdr: &Header,
        p: &[u8],
        reserve: usize,
    ) -> Result<Work, (u16, u32)> {
        let h = le::u64_at(p, 0).ok_or((REASON_MALFORMED, 0))?;
        let idx = self.check_handle(h, KIND_VIEW, owner).map_err(|r| (r, 0))?;
        let fence = self
            .alloc_fence(owner, hdr.op, hdr.corr, QUEUE_TRANSFER)
            .ok_or((REASON_FENCE_EXHAUSTED, 0))?;
        self.t.views[idx as usize].live = false;
        self.accept(fence, reserve);
        self.settle_now(fence);
        Ok(Work::None)
    }

    pub fn op_seal(
        &mut self,
        owner: u16,
        hdr: &Header,
        p: &[u8],
        reserve: usize,
    ) -> Result<Work, (u16, u32)> {
        let h = le::u64_at(p, 0).ok_or((REASON_MALFORMED, 0))?;
        let idx = self.check_resource(h, owner).map_err(|r| (r, 0))?;
        if self.t.resources[idx as usize].rights & RIGHT_OWN == 0 {
            return Err((REASON_ACCESS_DENIED, 0));
        }
        if self.t.resources[idx as usize].in_flight != 0 {
            return Err((REASON_IN_FLIGHT, 0));
        }
        let fence = self
            .alloc_fence(owner, hdr.op, hdr.corr, QUEUE_TRANSFER)
            .ok_or((REASON_FENCE_EXHAUSTED, 0))?;
        self.t.resources[idx as usize].sealed = true;
        // Sealing is not a promise about one handle: every alias loses write
        // rights, or the seal would be defeated by a view made a moment
        // earlier.
        for v in self.t.views.iter_mut() {
            if v.live && v.resource == idx {
                v.rights &= !RIGHT_WRITE;
            }
        }
        self.accept(fence, reserve);
        self.settle_now(fence);
        Ok(Work::None)
    }

    pub fn op_set_residency(
        &mut self,
        owner: u16,
        hdr: &Header,
        p: &[u8],
        reserve: usize,
    ) -> Result<Work, (u16, u32)> {
        let h = le::u64_at(p, 0).ok_or((REASON_MALFORMED, 0))?;
        let state = get_u8(p, 8).ok_or((REASON_MALFORMED, 0))?;
        let idx = self.check_resource(h, owner).map_err(|r| (r, 0))?;
        if !matches!(
            state,
            RESIDENCY_RESIDENT | RESIDENCY_UPLOADING | RESIDENCY_EVICTABLE
        ) {
            return Err((REASON_MALFORMED, state as u32));
        }
        // Unpinning something the device may currently be reading is the one
        // transition that can corrupt a result rather than merely fail one.
        if state == RESIDENCY_EVICTABLE && self.t.resources[idx as usize].in_flight != 0 {
            return Err((REASON_IN_FLIGHT, 0));
        }
        let fence = self
            .alloc_fence(owner, hdr.op, hdr.corr, QUEUE_TRANSFER)
            .ok_or((REASON_FENCE_EXHAUSTED, 0))?;
        self.t.resources[idx as usize].residency = state;
        self.accept(fence, reserve);
        self.settle_now(fence);
        Ok(Work::None)
    }

    pub fn op_load_program(
        &mut self,
        owner: u16,
        hdr: &Header,
        p: &[u8],
        reserve: usize,
    ) -> Result<Work, (u16, u32)> {
        let program = le::u64_at(p, 0).ok_or((REASON_MALFORMED, 0))?;
        let chunk_offset = le::u32_at(p, 8).ok_or((REASON_MALFORMED, 0))?;
        let total_len = le::u32_at(p, 12).ok_or((REASON_MALFORMED, 0))?;
        let body = p.get(16..).ok_or((REASON_MALFORMED, 0))?;
        if body.is_empty() || total_len as usize > MAX_PACK_BYTES {
            return Err((REASON_OVERSIZE, total_len));
        }

        // Continuation of a load already in progress. The handle is what ties
        // the chunks together; a stream position is not an identity, and two
        // interleaved loads would otherwise silently splice into one pack.
        if program != HANDLE_NONE {
            let slot = self
                .check_handle(program, KIND_PROGRAM, owner)
                .map_err(|r| (r, 0))?;
            let s = self.t.programs[slot as usize];
            if s.ready {
                return Err((REASON_BAD_PROGRAM, PACK_MALFORMED as u32));
            }
            if total_len != s.declared || chunk_offset != s.received {
                return Err((REASON_BAD_RANGE, s.received));
            }
            let end = (chunk_offset as u64) + body.len() as u64;
            if end > s.declared as u64 {
                return Err((REASON_BAD_RANGE, s.declared));
            }
            let fence = self
                .alloc_fence(owner, hdr.op, hdr.corr, QUEUE_TRANSFER)
                .ok_or((REASON_FENCE_EXHAUSTED, 0))?;
            self.t.programs[slot as usize].received = end as u32;
            self.accept(fence, reserve);
            return Ok(Work::LoadProgram {
                fence,
                slot,
                chunk_offset,
                payload_offset: HEADER_LEN + 16,
                chunk_len: body.len(),
            });
        }

        // A new load. Nothing about the pack is validated here — not even the
        // magic — because the first chunk may be shorter than the header. The
        // single validation path is `finish_program`, run once the artifact is
        // whole, so a partial pack can never be reported as one that passed a
        // digest check.
        if chunk_offset != 0 || body.len() > total_len as usize {
            return Err((REASON_BAD_RANGE, 0));
        }
        let fence = self
            .alloc_fence(owner, hdr.op, hdr.corr, QUEUE_TRANSFER)
            .ok_or((REASON_FENCE_EXHAUSTED, 0))?;
        let slot = match self.alloc_program() {
            Some(s) => s,
            None => {
                self.release_fence_slot(fence);
                return Err((REASON_HANDLE_EXHAUSTED, 0));
            }
        };
        {
            let s = &mut self.t.programs[slot as usize];
            s.owner = owner;
            s.declared = total_len;
            s.received = body.len() as u32;
        }
        self.accept(fence, reserve);
        let handle = self.handle_for(
            KIND_PROGRAM,
            slot,
            self.t.programs[slot as usize].generation,
        );
        self.emit_handle(fence, handle);
        Ok(Work::LoadProgram {
            fence,
            slot,
            chunk_offset,
            payload_offset: HEADER_LEN + 16,
            chunk_len: body.len(),
        })
    }

    /// Validate an assembled pack and make its program usable.
    ///
    /// The backend calls this once it holds every declared byte — it owns the
    /// assembly buffer, because this core owns no storage. Validation is the
    /// same `decode_and_validate` a single-chunk load runs, so a chunked pack
    /// and a whole one are held to one standard.
    ///
    /// On failure the program slot is retired: a pack that did not validate
    /// leaves nothing behind for a later request to reach.
    pub fn finish_program(&mut self, slot: u16, assembled: &[u8]) -> Result<(), u16> {
        let limits = self.limits.pack_limits();
        let Some(s) = self.t.programs.get(slot as usize) else {
            return Err(PACK_MALFORMED);
        };
        if !s.live || s.ready {
            return Err(PACK_MALFORMED);
        }
        if s.received != s.declared || assembled.len() != s.declared as usize {
            self.t.programs[slot as usize].live = false;
            return Err(PACK_MALFORMED);
        }
        let pack = match decode_and_validate(assembled, &limits) {
            Ok(p) => p,
            Err(e) => {
                self.t.programs[slot as usize].live = false;
                return Err(e);
            }
        };
        if pack.binding_count > MAX_PROGRAM_BINDINGS {
            self.t.programs[slot as usize].live = false;
            return Err(PACK_BAD_BINDING);
        }
        // A catalogue pack names an operation the provider executes; it is
        // loadable only if its declarations match the published entry
        // exactly. There is no partial match.
        let catalogue = if pack.target_isa == TARGET_CATALOGUE {
            match self.match_catalogue(&pack) {
                Ok(max_grid) => pack.catalogue_ref().map(|(id, _)| (id, max_grid)),
                Err(e) => {
                    self.t.programs[slot as usize].live = false;
                    return Err(e);
                }
            }
        } else {
            None
        };
        let identity = pack.identity();
        let s = &mut self.t.programs[slot as usize];
        s.target_isa = pack.target_isa;
        s.target_rev = pack.target_rev;
        s.workgroup = pack.workgroup;
        s.binding_count = pack.binding_count as u8;
        for i in 0..pack.binding_count {
            if let Some(b) = pack.binding(i) {
                s.bindings[i] = b;
            }
        }
        s.identity = identity;
        s.artifact_len = pack.artifact().len() as u32;
        if let Some((id, max_grid)) = catalogue {
            s.catalogue_id = id;
            s.max_grid = max_grid;
        }
        s.ready = true;
        Ok(())
    }

    /// Bytes of a chunked pack still owed for `slot`.
    #[must_use]
    pub fn program_outstanding(&self, slot: u16) -> u32 {
        self.t
            .programs
            .get(slot as usize)
            .map_or(0, |s| s.declared.saturating_sub(s.received))
    }

    pub fn op_release_program(
        &mut self,
        owner: u16,
        hdr: &Header,
        p: &[u8],
        reserve: usize,
    ) -> Result<Work, (u16, u32)> {
        let h = le::u64_at(p, 0).ok_or((REASON_MALFORMED, 0))?;
        let idx = self
            .check_handle(h, KIND_PROGRAM, owner)
            .map_err(|r| (r, 0))?;
        // A pipeline built from it keeps it alive: releasing the program out
        // from under a live pipeline would leave the pipeline's binding
        // contract unverifiable.
        if self
            .t
            .pipelines
            .iter()
            .any(|pl| pl.live && pl.program == idx)
        {
            return Err((REASON_IN_FLIGHT, 0));
        }
        let fence = self
            .alloc_fence(owner, hdr.op, hdr.corr, QUEUE_TRANSFER)
            .ok_or((REASON_FENCE_EXHAUSTED, 0))?;
        self.t.programs[idx as usize].live = false;
        self.accept(fence, reserve);
        Ok(Work::ReleaseProgram { fence, slot: idx })
    }

    pub fn op_create_pipeline(
        &mut self,
        owner: u16,
        hdr: &Header,
        p: &[u8],
        reserve: usize,
    ) -> Result<Work, (u16, u32)> {
        let ph = le::u64_at(p, 0).ok_or((REASON_MALFORMED, 0))?;
        let kind = get_u8(p, 8).ok_or((REASON_MALFORMED, 0))?;
        let state_len = le::u32_at(p, 12).ok_or((REASON_MALFORMED, 0))?;
        if p.len() < 16 + state_len as usize {
            return Err((REASON_MALFORMED, 0));
        }
        let prog = self
            .check_handle(ph, KIND_PROGRAM, owner)
            .map_err(|r| (r, 0))?;
        if !self.t.programs[prog as usize].ready {
            return Err((REASON_NOT_READY, 0));
        }
        if !matches!(kind, QUEUE_COMPUTE | QUEUE_RASTER) {
            return Err((REASON_MALFORMED, kind as u32));
        }
        if kind == QUEUE_RASTER && self.limits.features & FEATURE_RASTER == 0 {
            return Err((REASON_UNSUPPORTED_FEATURE, FEATURE_RASTER));
        }
        // A catalogue program is the pipeline kind its entry says.
        let program = self.t.programs[prog as usize];
        if program.target_isa == TARGET_CATALOGUE {
            let entry_kind = self
                .catalogue_entry(program.catalogue_id)
                .and_then(|e| e.get(CATALOGUE_KIND).copied());
            if entry_kind != Some(kind) {
                return Err((REASON_BAD_KIND, kind as u32));
            }
        }
        // Everything a draw is later checked against is decided here, from
        // the same state the backend builds from.
        let mut facts = PipelineSlot::EMPTY;
        if kind == QUEUE_RASTER && program.target_isa != TARGET_CATALOGUE {
            let st = RasterState::decode(&p[16..16 + state_len as usize]).map_err(|r| (r, 0))?;
            self.admit_raster_state(&st, &mut facts)?;
        }
        let fence = self
            .alloc_fence(owner, hdr.op, hdr.corr, QUEUE_TRANSFER)
            .ok_or((REASON_FENCE_EXHAUSTED, 0))?;
        let slot = match self.alloc_pipeline() {
            Some(s) => s,
            None => {
                self.release_fence_slot(fence);
                return Err((REASON_HANDLE_EXHAUSTED, 0));
            }
        };
        {
            let s = &mut self.t.pipelines[slot as usize];
            s.vertex_buffers = facts.vertex_buffers;
            s.vb_stride = facts.vb_stride;
            s.vb_instance = facts.vb_instance;
            s.strip = facts.strip;
            s.strip_index = facts.strip_index;
            s.explicit = facts.explicit;
            s.colour_count = facts.colour_count;
            s.colour_formats = facts.colour_formats;
            s.depth_format = facts.depth_format;
            s.sample_count = facts.sample_count;
            s.owner = owner;
            s.program = prog;
            s.program_gen = self.t.programs[prog as usize].generation;
            s.kind = kind;
            // Not ready until the build fence completes. Everything about
            // readiness hangs off that one flag; nothing else may set it.
            s.ready = false;
            s.build_fence = fence;
        }
        self.accept(fence, reserve);
        let handle = self.handle_for(
            KIND_PIPELINE,
            slot,
            self.t.pipelines[slot as usize].generation,
        );
        self.emit_handle(fence, handle);
        Ok(Work::CreatePipeline {
            fence,
            slot,
            program: prog,
        })
    }

    pub fn op_release_pipeline(
        &mut self,
        owner: u16,
        hdr: &Header,
        p: &[u8],
        reserve: usize,
    ) -> Result<Work, (u16, u32)> {
        let h = le::u64_at(p, 0).ok_or((REASON_MALFORMED, 0))?;
        let idx = self
            .check_handle(h, KIND_PIPELINE, owner)
            .map_err(|r| (r, 0))?;
        let fence = self
            .alloc_fence(owner, hdr.op, hdr.corr, QUEUE_TRANSFER)
            .ok_or((REASON_FENCE_EXHAUSTED, 0))?;
        let order = self.t.fences[fence as usize].order;
        let s = &mut self.t.pipelines[idx as usize];
        s.live = false;
        s.retiring = true;
        s.released_at = order;
        self.accept(fence, reserve);
        Ok(Work::ReleasePipeline { fence, slot: idx })
    }

    pub fn op_upload(
        &mut self,
        owner: u16,
        hdr: &Header,
        p: &[u8],
        reserve: usize,
    ) -> Result<Work, (u16, u32)> {
        let vh = le::u64_at(p, 0).ok_or((REASON_MALFORMED, 0))?;
        let offset = le::u64_at(p, 8).ok_or((REASON_MALFORMED, 0))?;
        let byte_len = le::u32_at(p, 16).ok_or((REASON_MALFORMED, 0))?;
        let bytes = p.get(24..).ok_or((REASON_MALFORMED, 0))?;
        if bytes.len() != byte_len as usize || byte_len == 0 {
            return Err((REASON_MALFORMED, byte_len));
        }
        let (res_idx, abs_off) = self.resolve_write_range(vh, owner, offset, byte_len as u64)?;
        let res = &self.t.resources[res_idx as usize];
        if res.kind == KIND_TEXTURE {
            check_texture_upload(res, abs_off, u64::from(byte_len))?;
        } else {
            check_whole_words(&[abs_off, u64::from(byte_len)])?;
        }
        self.reserve_staging(byte_len as u64)?;
        let fence = match self.alloc_fence(owner, hdr.op, hdr.corr, QUEUE_TRANSFER) {
            Some(f) => f,
            None => {
                self.staging_bytes -= byte_len as u64;
                return Err((REASON_FENCE_EXHAUSTED, 0));
            }
        };
        self.t.fences[fence as usize].staging_bytes = byte_len as u64;
        self.retain(fence, res_idx);
        self.stats.upload_bytes += byte_len as u64;
        self.accept(fence, reserve);
        Ok(Work::Upload {
            fence,
            resource: res_idx,
            offset: abs_off,
            payload_offset: HEADER_LEN + 24,
            len: byte_len,
        })
    }

    pub fn op_readback(
        &mut self,
        owner: u16,
        hdr: &Header,
        p: &[u8],
        reserve: usize,
    ) -> Result<Work, (u16, u32)> {
        if self.limits.features & FEATURE_READBACK == 0 {
            return Err((REASON_UNSUPPORTED_FEATURE, FEATURE_READBACK));
        }
        let vh = le::u64_at(p, 0).ok_or((REASON_MALFORMED, 0))?;
        let offset = le::u64_at(p, 8).ok_or((REASON_MALFORMED, 0))?;
        let byte_len = le::u32_at(p, 16).ok_or((REASON_MALFORMED, 0))?;
        if byte_len == 0 {
            return Err((REASON_MALFORMED, 0));
        }
        let (res_idx, abs_off) = self.resolve_read_range(vh, owner, offset, byte_len as u64)?;
        // Reading uncommitted scratch back to the CPU is exactly the leak
        // this contract exists to prevent.
        if self.candidate_pending(res_idx) {
            return Err((REASON_NOT_READY, 0));
        }
        if self.t.views[handle_index(vh) as usize].rights & RIGHT_MAP == 0 {
            return Err((REASON_ACCESS_DENIED, RIGHT_MAP));
        }
        if self.t.resources[res_idx as usize].usage & USAGE_MAP_READ == 0 {
            return Err((REASON_USAGE_DENIED, USAGE_MAP_READ));
        }
        self.reserve_staging(byte_len as u64)?;
        let fence = match self.alloc_fence(owner, hdr.op, hdr.corr, QUEUE_TRANSFER) {
            Some(f) => f,
            None => {
                self.staging_bytes -= byte_len as u64;
                return Err((REASON_FENCE_EXHAUSTED, 0));
            }
        };
        {
            let f = &mut self.t.fences[fence as usize];
            f.staging_bytes = byte_len as u64;
            f.result_len = byte_len as u64;
        }
        self.retain(fence, res_idx);
        self.accept(fence, reserve);
        Ok(Work::Readback {
            fence,
            resource: res_idx,
            offset: abs_off,
            len: byte_len,
        })
    }

    /// Resolve a view + relative range for writing, answering the backing
    /// resource and the absolute offset within it.
    pub fn resolve_write_range(
        &self,
        vh: u64,
        owner: u16,
        offset: u64,
        len: u64,
    ) -> Result<(u16, u64), (u16, u32)> {
        let vidx = self
            .check_handle(vh, KIND_VIEW, owner)
            .map_err(|r| (r, 0))?;
        let v = self.t.views[vidx as usize];
        if v.rights & RIGHT_WRITE == 0 {
            return Err((REASON_ACCESS_DENIED, RIGHT_WRITE));
        }
        let res = &self.t.resources[v.resource as usize];
        if !res.live || res.generation != v.resource_gen {
            return Err((REASON_BAD_HANDLE, 0));
        }
        if res.sealed {
            return Err((REASON_SEALED, 0));
        }
        if res.residency != RESIDENCY_RESIDENT && res.residency != RESIDENCY_UPLOADING {
            return Err((REASON_RESIDENCY, res.residency as u32));
        }
        let end = offset.checked_add(len).ok_or((REASON_BAD_RANGE, 0))?;
        if end > v.length {
            return Err((REASON_BAD_RANGE, 0));
        }
        Ok((v.resource, v.offset + offset))
    }

    pub fn resolve_read_range(
        &self,
        vh: u64,
        owner: u16,
        offset: u64,
        len: u64,
    ) -> Result<(u16, u64), (u16, u32)> {
        let vidx = self
            .check_handle(vh, KIND_VIEW, owner)
            .map_err(|r| (r, 0))?;
        let v = self.t.views[vidx as usize];
        if v.rights & RIGHT_READ == 0 {
            return Err((REASON_ACCESS_DENIED, RIGHT_READ));
        }
        let res = &self.t.resources[v.resource as usize];
        if !res.live || res.generation != v.resource_gen {
            return Err((REASON_BAD_HANDLE, 0));
        }
        if res.residency != RESIDENCY_RESIDENT {
            return Err((REASON_RESIDENCY, res.residency as u32));
        }
        let end = offset.checked_add(len).ok_or((REASON_BAD_RANGE, 0))?;
        if end > v.length {
            return Err((REASON_BAD_RANGE, 0));
        }
        Ok((v.resource, v.offset + offset))
    }

    /// Whether `res` is private candidate storage whose contents have not been
    /// committed by a successful completion.
    ///
    /// The distinction the whole candidate mechanism turns on: an uncommitted
    /// candidate is unreadable *to the consumer* — no readback, no present, no
    /// unrelated submission. It is readable to work that explicitly waits on
    /// the fence which will publish it, because that wait is precisely how a
    /// two-stage pipeline is expressed. Collapsing those two cases would
    /// either leak uncommitted bytes or make dependent kernels impossible.
    pub fn candidate_pending(&self, res: u16) -> bool {
        self.t
            .resources
            .get(res as usize)
            .is_some_and(|r| r.usage & USAGE_CANDIDATE != 0 && !r.published)
    }

    /// Take `n` bytes of the staging budget. More than the whole of it is
    /// refused as a size no wait makes room for; more than is left of it as
    /// exhaustion, which ends when other transfers do.
    pub fn reserve_staging(&mut self, n: u64) -> Result<(), (u16, u32)> {
        if n > self.limits.max_staging_bytes {
            return Err((REASON_OVERSIZE, 0));
        }
        let next = self
            .staging_bytes
            .checked_add(n)
            .ok_or((REASON_RESOURCE_EXHAUSTED, 0))?;
        if next > self.limits.max_staging_bytes {
            return Err((REASON_RESOURCE_EXHAUSTED, 0));
        }
        self.staging_bytes = next;
        if next > self.stats.peak_staging_bytes {
            self.stats.peak_staging_bytes = next;
        }
        Ok(())
    }

    /// Width of one fence's stripe of `fence_refs`.
    #[must_use]
    pub fn fence_stripe(&self) -> usize {
        if self.t.fences.is_empty() {
            0
        } else {
            self.t.fence_refs.len() / self.t.fences.len()
        }
    }

    /// Distinct resources one submission may reference on this device — the
    /// number `CAPS_MAX_SUBMISSION_RESOURCES` publishes.
    #[must_use]
    pub fn submission_ceiling(&self) -> usize {
        self.t.refs_per_fence()
    }

    /// The references `fence` holds.
    #[must_use]
    pub fn fence_refs(&self, fence: u16) -> &[FenceRef] {
        let w = self.fence_stripe();
        let Some(f) = self.t.fences.get(fence as usize) else {
            return &[];
        };
        let at = fence as usize * w;
        &self.t.fence_refs[at..at + (f.ref_count as usize).min(w)]
    }

    /// Whether `fence` publishes `res` on success.
    #[must_use]
    pub fn fence_publishes(&self, fence: u16, res: u16) -> bool {
        self.fence_refs(fence)
            .iter()
            .any(|r| r.kind == REF_RESOURCE && r.candidate && r.res == res)
    }

    /// Hold `res` against destruction until `fence` terminates. Admission
    /// counted the references first, so the stripe always has room; a full
    /// stripe here is a defect and the reference is refused, not overwritten.
    pub fn retain(&mut self, fence: u16, res: u16) {
        self.retain_kind(fence, REF_RESOURCE, res);
    }

    /// Hold a resource ([`REF_RESOURCE`]) or a retained list
    /// ([`KIND_ITEM_LIST`]) until `fence` terminates.
    pub fn retain_kind(&mut self, fence: u16, kind: u8, slot: u16) {
        let w = self.fence_stripe();
        let at = fence as usize * w;
        let n = self.t.fences[fence as usize].ref_count as usize;
        if self.t.fence_refs[at..at + n]
            .iter()
            .any(|r| r.kind == kind && r.res == slot)
        {
            return;
        }
        if n >= self.submission_ceiling() {
            return;
        }
        let gen = if kind == KIND_ITEM_LIST {
            let l = &mut self.t.lists[slot as usize];
            l.in_flight += 1;
            l.generation
        } else {
            let r = &mut self.t.resources[slot as usize];
            r.in_flight += 1;
            r.generation
        };
        self.t.fence_refs[at + n] = FenceRef {
            kind,
            res: slot,
            gen,
            candidate: false,
        };
        self.t.fences[fence as usize].ref_count += 1;
    }

    /// Mark a retained resource as a candidate output of `fence`.
    pub fn note_candidate(&mut self, fence: u16, res: u16) {
        let w = self.fence_stripe();
        let at = fence as usize * w;
        let n = self.t.fences[fence as usize].ref_count as usize;
        if let Some(r) = self.t.fence_refs[at..at + n]
            .iter_mut()
            .find(|r| r.kind == REF_RESOURCE && r.res == res)
        {
            r.candidate = true;
        }
    }

    // ── Fence operations ────────────────────────────────────────────────

    pub fn op_poll_fence(
        &mut self,
        owner: u16,
        hdr: &Header,
        p: &[u8],
    ) -> Result<Work, (u16, u32)> {
        let h = le::u64_at(p, 0).ok_or((REASON_MALFORMED, 0))?;
        let idx = self
            .check_handle(h, KIND_FENCE, owner)
            .map_err(|r| (r, 0))?;
        let f = self.t.fences[idx as usize];
        if f.state != FENCE_TERMINAL {
            return Err((REASON_NOT_READY, 0));
        }
        // Re-emit the terminal record against THIS poll's correlation. The
        // fence's own record still stands against the original correlation;
        // polling is a read, not an acknowledgement.
        let corr = hdr.corr;
        self.emit_terminal_record(idx, corr);
        Ok(Work::None)
    }

    pub fn op_release_fence(
        &mut self,
        owner: u16,
        hdr: &Header,
        p: &[u8],
        _reserve: usize,
    ) -> Result<Work, (u16, u32)> {
        let h = le::u64_at(p, 0).ok_or((REASON_MALFORMED, 0))?;
        let idx = self
            .check_handle(h, KIND_FENCE, owner)
            .map_err(|r| (r, 0))?;
        let f = self.t.fences[idx as usize];
        if f.state != FENCE_TERMINAL {
            return Err((REASON_IN_FLIGHT, 0));
        }
        if !f.delivered {
            // The result has not left the ring yet; releasing now is exactly
            // the "drop bytes to make room" this contract refuses.
            return Err((REASON_NOT_READY, 0));
        }
        // The acknowledgement must terminate the retention chain. Creating a
        // fence here replaces the released slot with another retained result,
        // so even a consumer acknowledging every result eventually fills it.
        // Admission already checked ring room before any state could change.
        self.release_fence_slot(idx);
        let mut payload = [0u8; 24];
        le::put_u32(&mut payload, 8, COMPLETED_PUBLISHED);
        // Null fence: this correlated completion itself needs no release.
        self.emit(OUT_COMPLETED, hdr.corr, &payload, 0);
        Ok(Work::None)
    }

    pub fn op_cancel(
        &mut self,
        owner: u16,
        hdr: &Header,
        p: &[u8],
        reserve: usize,
    ) -> Result<Work, (u16, u32)> {
        let h = le::u64_at(p, 0).ok_or((REASON_MALFORMED, 0))?;
        let target = self
            .check_handle(h, KIND_FENCE, owner)
            .map_err(|r| (r, 0))?;
        let ack = self
            .alloc_fence(owner, hdr.op, hdr.corr, QUEUE_TRANSFER)
            .ok_or((REASON_FENCE_EXHAUSTED, 0))?;
        self.accept(ack, reserve);
        let state = self.t.fences[target as usize].state;
        match state {
            FENCE_WAITING | FENCE_READY => {
                // Not yet handed to the device: the reservation really can be
                // released and nothing ran.
                self.finish(target, OUT_CANCELLED, 0, 0, CANCEL_PRE_DISPATCH, 0);
                self.settle_now(ack);
                Ok(Work::None)
            }
            FENCE_RUNNING => {
                // The device has it. Publication is suppressed; the hardware
                // finishes on its own schedule. Saying otherwise would be a
                // promise no driver here can keep.
                self.t.fences[target as usize].cancel_requested = true;
                self.settle_now(ack);
                Ok(Work::Cancel { fence: ack, target })
            }
            _ => {
                self.settle_now(ack);
                Ok(Work::None)
            }
        }
    }

    pub fn op_drain(
        &mut self,
        owner: u16,
        hdr: &Header,
        reserve: usize,
    ) -> Result<Work, (u16, u32)> {
        let fence = self
            .alloc_fence(owner, hdr.op, hdr.corr, QUEUE_TRANSFER)
            .ok_or((REASON_FENCE_EXHAUSTED, 0))?;
        self.accept(fence, reserve);
        // Made runnable by `advance` once everything admitted before it has
        // ended, and completed by the backend only when the device is
        // physically quiescent, which is why this returns work rather than
        // settling here.
        Ok(Work::Drain { fence })
    }

    pub fn op_reset(
        &mut self,
        owner: u16,
        hdr: &Header,
        p: &[u8],
        reserve: usize,
    ) -> Result<Work, (u16, u32)> {
        let _scope = get_u8(p, 0).ok_or((REASON_MALFORMED, 0))?;
        if self.limits.features & FEATURE_DEVICE_RESET == 0 {
            return Err((REASON_UNSUPPORTED_FEATURE, FEATURE_DEVICE_RESET));
        }
        let fence = self
            .alloc_fence(owner, hdr.op, hdr.corr, QUEUE_TRANSFER)
            .ok_or((REASON_FENCE_EXHAUSTED, 0))?;
        self.accept(fence, reserve);
        let old = self.epoch;
        let new = self.bump_epoch(fence);
        Ok(Work::Reset {
            fence,
            old_epoch: old,
            new_epoch: new,
        })
    }

    pub fn op_export_surface(
        &mut self,
        owner: u16,
        hdr: &Header,
        p: &[u8],
        reserve: usize,
    ) -> Result<Work, (u16, u32)> {
        // Presentation is its own fact. A provider that can share a surface
        // with another owner has not thereby shown it can present one.
        if self.limits.features & FEATURE_PRESENT_HANDOFF == 0 {
            return Err((REASON_UNSUPPORTED_FEATURE, FEATURE_PRESENT_HANDOFF));
        }
        let set = p.get(EXPORT_SURFACE_LEN..).ok_or((REASON_MALFORMED, 0))?;
        if !video_scanout::placement_fits(set.len()) {
            return Err((REASON_MALFORMED, set.len() as u32));
        }
        let kept = self.t.surfaces.len() * video_scanout::PLACEMENT_MAX;
        if !set.is_empty() && self.surface_sets.len() < kept {
            return Err((REASON_UNSUPPORTED_FEATURE, 0));
        }
        let vh = le::u64_at(p, 0).ok_or((REASON_MALFORMED, 0))?;
        let width = le::u32_at(p, 8).ok_or((REASON_MALFORMED, 0))?;
        let height = le::u32_at(p, 12).ok_or((REASON_MALFORMED, 0))?;
        let format = le::u32_at(p, 16).ok_or((REASON_MALFORMED, 0))?;
        let colour = le::u32_at(p, 20).ok_or((REASON_MALFORMED, 0))?;
        let producer = le::u64_at(p, 24).ok_or((REASON_MALFORMED, 0))?;
        let sink_generation = le::u32_at(p, 32).ok_or((REASON_MALFORMED, 0))?;
        let reserved = le::u32_at(p, 36).ok_or((REASON_MALFORMED, 0))?;
        let damage = [
            le::u32_at(p, 40).ok_or((REASON_MALFORMED, 0))?,
            le::u32_at(p, 44).ok_or((REASON_MALFORMED, 0))?,
            le::u32_at(p, 48).ok_or((REASON_MALFORMED, 0))?,
            le::u32_at(p, 52).ok_or((REASON_MALFORMED, 0))?,
        ];
        let time = le::u64_at(p, 56).ok_or((REASON_MALFORMED, 0))?;
        if reserved != 0 || width == 0 || height == 0 {
            return Err((REASON_MALFORMED, 0));
        }
        if !video_scanout::damage_fits(damage, width, height) {
            return Err((REASON_BAD_RANGE, 0));
        }
        let vidx = self
            .check_handle(vh, KIND_VIEW, owner)
            .map_err(|r| (r, 0))?;
        let v = self.t.views[vidx as usize];
        // Usage follows the hand-off: direct scanout needs scanout
        // eligibility, a device-local copy needs only to be a copy source.
        // Requiring the first for the second would refuse exactly the path
        // most sinks can actually take.
        if v.usage & (USAGE_SCANOUT | USAGE_COPY_SRC) == 0 {
            return Err((REASON_USAGE_DENIED, USAGE_SCANOUT));
        }
        if v.rights & RIGHT_GRANT == 0 {
            return Err((REASON_ACCESS_DENIED, RIGHT_GRANT));
        }
        let res = self.t.resources[v.resource as usize];
        if !res.live || res.generation != v.resource_gen {
            return Err((REASON_BAD_HANDLE, 0));
        }
        // A sink reads this memory directly or copies from it on the device,
        // so it must actually be there.
        if res.residency != RESIDENCY_RESIDENT {
            return Err((REASON_RESIDENCY, res.residency as u32));
        }
        if v.texture && v.format != format {
            return Err((REASON_BAD_KIND, format));
        }
        // An uncommitted frame is presentable only behind the fence that
        // will publish it — which lets export and the sink's hand-off be
        // admitted before the render finishes, without CPU polling.
        let mut wait: Option<u16> = None;
        if producer != HANDLE_NONE {
            let fidx = self
                .check_handle(producer, KIND_FENCE, owner)
                .map_err(|r| (r, 0))?;
            let f = self.t.fences[fidx as usize];
            if f.state == FENCE_TERMINAL && f.outcome != OUT_COMPLETED {
                return Err((REASON_DEPENDENCY_FAILED, 0));
            }
            let pending = res.usage & USAGE_CANDIDATE != 0 && !res.published;
            if pending && !self.fence_publishes(fidx, v.resource) {
                return Err((REASON_NOT_READY, 0));
            }
            wait = Some(fidx);
        } else if res.usage & USAGE_CANDIDATE != 0 && !res.published {
            return Err((REASON_NOT_READY, 0));
        }
        // The whole span stays in `u64`. Narrowing the stride first would
        // put the overflow in the cast rather than the multiply, where no
        // `checked_` can see it.
        let texel = format_texel_bytes(format).ok_or((REASON_UNSUPPORTED_FEATURE, format))?;
        let stride = (width as u64)
            .checked_mul(texel as u64)
            .ok_or((REASON_BAD_RANGE, 0))?;
        let need = stride
            .checked_mul(height as u64)
            .ok_or((REASON_BAD_RANGE, 0))?;
        let stride_u32 = u32::try_from(stride).map_err(|_| (REASON_BAD_RANGE, 0))?;
        if need > v.length {
            return Err((REASON_BAD_RANGE, 0));
        }
        let fence = self
            .alloc_fence(owner, hdr.op, hdr.corr, QUEUE_RASTER)
            .ok_or((REASON_FENCE_EXHAUSTED, 0))?;
        let slot = match self.alloc_surface() {
            Some(s) => s,
            None => {
                self.release_fence_slot(fence);
                return Err((REASON_HANDLE_EXHAUSTED, 0));
            }
        };
        if let Some(w) = wait {
            let f = &mut self.t.fences[fence as usize];
            f.waits[0] = w;
            f.wait_count = 1;
        }
        self.surface_sequence = self.surface_sequence.wrapping_add(1);
        let sequence = self.surface_sequence;
        let fence_gen = self.t.fences[fence as usize].generation;
        {
            let s = &mut self.t.surfaces[slot as usize];
            s.owner = owner;
            s.view = vidx;
            s.view_gen = v.generation;
            s.fence = fence;
            s.fence_gen = fence_gen;
            s.resource = v.resource;
            s.resource_gen = v.resource_gen;
            s.offset = v.offset;
            s.source = FrameSource::of(&v, &res, width, height);
            s.corr = hdr.corr;
            s.width = width;
            s.height = height;
            s.stride = stride_u32;
            s.format = format;
            s.colour_space = colour;
            s.sink_generation = sink_generation;
            s.damage = damage;
            s.sequence = sequence;
            // What the provider has demonstrated, never what a sink might
            // later manage: the record is not rewritten once it is sent.
            s.transfer = self.limits.present_transfer;
            s.time = time;
            s.placement = set.len() as u32;
        }
        // As it came: what its records say is between the producer and the
        // sink, which checks them.
        let kept = self.surface_sets.iter_mut().skip(set_start(slot));
        for (to, from) in kept.zip(set) {
            *to = *from;
        }
        self.retain(fence, v.resource);
        self.accept(fence, reserve);
        // The retirement record outlives the fence, so its room moves from
        // the fence's reservation to the surface's.
        {
            let f = &mut self.t.fences[fence as usize];
            f.ring_reserved = f.ring_reserved.saturating_sub(RESERVE_RETIRED as u32);
        }
        self.t.surfaces[slot as usize].ring_reserved = RESERVE_RETIRED as u32;
        let handle = self.handle_for(
            KIND_SURFACE,
            slot,
            self.t.surfaces[slot as usize].generation,
        );
        self.emit_handle(fence, handle);
        let frame = self.encode_frame(slot);
        let len = HEADER_LEN + video_scanout::FRAME_LEN;
        self.emit(OUT_SURFACE, hdr.corr, &frame, len);
        let f = &mut self.t.fences[fence as usize];
        f.ring_reserved = f.ring_reserved.saturating_sub(len as u32);
        Ok(Work::ExportSurface { fence, slot })
    }

    /// The lease token a surface's frame carries: opaque to the sink, and of
    /// a kind no operation accepts.
    #[must_use]
    pub fn lease_for(&self, slot: u16) -> u64 {
        let g = self
            .t
            .surfaces
            .get(slot as usize)
            .map_or(0, |s| s.generation);
        self.handle_for(KIND_LEASE, slot, g)
    }

    /// The `video_scanout` frame record for a surface.
    #[must_use]
    pub fn encode_frame(&self, slot: u16) -> [u8; video_scanout::FRAME_LEN] {
        let s = self.t.surfaces[slot as usize];
        video_scanout::Frame {
            placement: s.placement,
            lease: self.lease_for(slot),
            provider_epoch: self.provider_epoch,
            device_epoch: self.epoch as u32,
            sink_generation: s.sink_generation,
            width: s.width,
            height: s.height,
            stride: s.stride,
            format: s.format,
            colour_space: s.colour_space,
            damage: s.damage,
            sequence: s.sequence,
            transfer: s.transfer,
            time: s.time,
        }
        .encode()
    }

    /// The set the frame of surface `slot` brings: the bytes that follow its
    /// frame record to the sink. Empty for a frame without one.
    #[must_use]
    pub fn surface_set(&self, slot: u16) -> &[u8] {
        let brought = self.t.surfaces.get(slot as usize).filter(|s| s.live);
        let len = brought.map_or(0, |s| s.placement as usize);
        let from = set_start(slot);
        self.surface_sets.get(from..from + len).unwrap_or(&[])
    }

    /// Hand an exported frame to the sink: the backend calls this once the
    /// export fence is `READY` — the producer's render has completed, and no
    /// export admitted before it waits for its own — and writes the answer to
    /// its `VideoScanout` port, with
    /// [`Self::surface_set`] behind it, then completes the fence. The
    /// resource stays retained until the sink's outcome arrives.
    ///
    /// `None` when `slot` is not an export waiting to be forwarded.
    pub fn forward_surface(&mut self, slot: u16) -> Option<[u8; video_scanout::FRAME_LEN]> {
        let s = *self.t.surfaces.get(slot as usize)?;
        if !s.live || s.state != SURFACE_EXPORTING {
            return None;
        }
        let r = self.t.resources.get_mut(s.resource as usize)?;
        if !r.live || r.generation != s.resource_gen {
            return None;
        }
        r.in_flight += 1;
        self.t.surfaces[slot as usize].state = SURFACE_AT_SINK;
        Some(self.encode_frame(slot))
    }

    /// The broker: take one `video_scanout` outcome from the sink, resolve
    /// its lease, return it to the producer as `OUT_SURFACE_RETIRED`, and let
    /// the storage go.
    ///
    /// Answers the surface slot, or `None` for an outcome that names no
    /// frame now at the sink — malformed, stale, of an ended device epoch, or
    /// never minted. Those are counted and otherwise ignored: the sink is
    /// not an owner of this device and cannot be answered on this channel.
    pub fn scanout_outcome(&mut self, rec: &[u8]) -> Option<u16> {
        let Some(slot) = self.resolve_outcome(rec) else {
            self.stats.stray_scanout_outcomes += 1;
            return None;
        };
        let s = self.t.surfaces[slot as usize];
        let mut p = [0u8; SURFACE_RETIRED_LEN];
        le::put_u64(&mut p, 0, self.handle_for(KIND_SURFACE, slot, s.generation));
        p[8..].copy_from_slice(&rec[..video_scanout::OUTCOME_LEN]);
        // Reserved at export, so the ring has the room.
        self.emit(OUT_SURFACE_RETIRED, s.corr, &p, RESERVE_RETIRED);
        self.t.surfaces[slot as usize].ring_reserved = 0;
        self.t.surfaces[slot as usize].state = SURFACE_RETIRED;
        self.release_ref(s.resource, s.resource_gen);
        if s.released {
            self.t.surfaces[slot as usize].live = false;
        }
        Some(slot)
    }

    fn resolve_outcome(&self, rec: &[u8]) -> Option<u16> {
        let o = video_scanout::Outcome::decode(rec)?;
        let h = o.lease;
        if !handle_reserved_clear(h)
            || handle_kind(h) != KIND_LEASE
            || handle_epoch(h) != self.epoch
        {
            return None;
        }
        let slot = handle_index(h);
        let s = self.t.surfaces.get(slot as usize)?;
        let current = s.live && s.generation == handle_generation(h) && s.state == SURFACE_AT_SINK;
        (current && s.sequence == o.sequence).then_some(slot)
    }

    /// Free a surface slot and whatever ring room it still held.
    fn free_surface(&mut self, slot: u16) {
        let s = &mut self.t.surfaces[slot as usize];
        let held = s.ring_reserved as usize;
        s.ring_reserved = 0;
        s.live = false;
        self.out_reserved = self.out_reserved.saturating_sub(held);
    }

    pub fn op_release_surface(
        &mut self,
        owner: u16,
        hdr: &Header,
        p: &[u8],
        reserve: usize,
    ) -> Result<Work, (u16, u32)> {
        let h = le::u64_at(p, 0).ok_or((REASON_MALFORMED, 0))?;
        let idx = self
            .check_handle(h, KIND_SURFACE, owner)
            .map_err(|r| (r, 0))?;
        let s = self.t.surfaces[idx as usize];
        if s.released {
            return Err((REASON_BAD_HANDLE, 0));
        }
        // An export not yet forwarded is the export fence's work in flight;
        // cancel the fence instead. Once it has ended without forwarding,
        // nothing is owed and the slot can go.
        let forwarding = s.state == SURFACE_EXPORTING
            && self.t.fences.get(s.fence as usize).is_some_and(|f| {
                f.generation == s.fence_gen
                    && matches!(f.state, FENCE_WAITING | FENCE_READY | FENCE_RUNNING)
            });
        if forwarding {
            return Err((REASON_IN_FLIGHT, 0));
        }
        let fence = self
            .alloc_fence(owner, hdr.op, hdr.corr, QUEUE_TRANSFER)
            .ok_or((REASON_FENCE_EXHAUSTED, 0))?;
        if s.state == SURFACE_AT_SINK {
            // The sink still holds the frame: the slot, the storage and the
            // retirement record wait for its outcome.
            self.t.surfaces[idx as usize].released = true;
        } else {
            self.free_surface(idx);
        }
        self.accept(fence, reserve);
        self.settle_now(fence);
        Ok(Work::None)
    }

    // ── Backend callbacks ───────────────────────────────────────────────

    /// The backend has handed `fence` to the device.
    pub fn mark_running(&mut self, fence: u16) {
        if let Some(f) = self.t.fences.get_mut(fence as usize) {
            if f.state == FENCE_READY || f.state == FENCE_WAITING {
                f.state = FENCE_RUNNING;
            }
        }
    }

    /// End `fence`, one of whose dependencies ended as `outcome` and did not
    /// complete.
    fn finish_dependent(&mut self, fence: u16, outcome: u16) {
        if outcome == OUT_CANCELLED {
            self.finish(fence, OUT_CANCELLED, 0, 0, CANCEL_DEPENDENCY, 0);
        } else {
            self.finish(fence, OUT_FAILED, REASON_DEPENDENCY_FAILED, 0, 0, 0);
        }
    }

    /// The backend finished `fence` successfully. If a request it waited for
    /// did not complete, neither does this one, and nothing is published.
    ///
    /// `gpu_nanos` is a real GPU timestamp or `0`. A CPU submit-to-poll
    /// interval is not one, and passing it here would make every latency
    /// number downstream wrong in a way nobody could see.
    pub fn complete(&mut self, fence: u16, gpu_nanos: u64) {
        let flags = if self.limits.features & FEATURE_TIMESTAMP != 0 && gpu_nanos != 0 {
            0
        } else {
            COMPLETED_QUEUE_TIMED
        };
        let f = self.t.fences.get(fence as usize);
        let (cancelled, waited) = f.map_or((false, 0), |f| (f.cancel_requested, f.wait_outcome));
        if cancelled {
            // The work ran; only its publication was suppressed. That is the
            // honest disposition, not "cancelled before it started".
            self.finish(fence, OUT_CANCELLED, 0, 0, CANCEL_SUPPRESSED, gpu_nanos);
        } else if waited != 0 {
            self.finish_dependent(fence, waited);
        } else {
            self.finish(fence, OUT_COMPLETED, 0, flags, 0, gpu_nanos);
        }
    }

    /// The backend failed `fence`. No candidate output is published. If a
    /// request it waited for did not complete, that is the reason reported.
    pub fn fail(&mut self, fence: u16, reason: u16, detail: u32) {
        let f = self.t.fences.get(fence as usize);
        match f.map_or(0, |f| f.wait_outcome) {
            0 => self.finish(fence, OUT_FAILED, reason, detail, 0, 0),
            waited => self.finish_dependent(fence, waited),
        }
    }

    /// Deliver readback bytes for `fence`.
    ///
    /// Answers false when the outcome ring is full: the bytes stay owed and
    /// the fence stays non-terminal. Retry after draining. Nothing is ever
    /// dropped, because a lost result and work that never ran look identical
    /// to a consumer.
    pub fn push_result(&mut self, fence: u16, offset: u64, bytes: &[u8]) -> bool {
        let Some(f) = self.t.fences.get(fence as usize) else {
            return false;
        };
        if f.state == FENCE_FREE || f.state == FENCE_TERMINAL {
            return false;
        }
        let corr = f.corr;
        let need = HEADER_LEN + RESULT_PREFIX + bytes.len();
        if bytes.len() > (MAX_PAYLOAD as usize - RESULT_PREFIX) {
            return false;
        }
        // Result bytes are unreserved, so they draw on free space only —
        // never on the room another fence is holding for its terminal record.
        // Spending that would trade a stall this caller retries for an
        // outcome some other request could never deliver.
        if self.ring_free() < need {
            self.stats.output_stalls += 1;
            return false;
        }
        let fh = self.handle_for(KIND_FENCE, fence, self.t.fences[fence as usize].generation);
        // Build the record in place: header, then the fixed fields, then the
        // bytes — no intermediate copy of a payload that may be 64 KiB.
        let start = self.out_len;
        let total = HEADER_LEN + RESULT_PREFIX + bytes.len();
        let out = &mut self.t.outcomes[start..start + total];
        out[..HEADER_LEN].copy_from_slice(
            &Header::new(OUT_RESULT, (RESULT_PREFIX + bytes.len()) as u32, corr).encode(),
        );
        let body = &mut out[HEADER_LEN..];
        le::put_u64(body, 0, fh);
        le::put_u64(body, 8, offset);
        le::put_u32(body, 16, bytes.len() as u32);
        body[24..].copy_from_slice(bytes);
        self.out_len += total;
        self.stats.readback_bytes += bytes.len() as u64;
        let f = &mut self.t.fences[fence as usize];
        f.result_sent = f.result_sent.saturating_add(bytes.len() as u64);
        true
    }

    /// The largest result payload [`Self::push_result`] would accept now.
    ///
    /// A backend sizes its chunk from this rather than from a constant. The
    /// ring's free space is the device's to know, and it moves: a fixed chunk
    /// is either smaller than the ring could have taken, or refused outright
    /// and re-offered at the same size next step, which is how a readback
    /// stops making progress rather than merely slowing down. Zero means the
    /// ring has no room at all right now; drain and ask again.
    #[must_use]
    pub fn max_result_chunk(&self) -> usize {
        self.ring_free()
            .saturating_sub(HEADER_LEN + RESULT_PREFIX)
            .min(MAX_PAYLOAD as usize - RESULT_PREFIX)
    }

    /// Whether `fence` still owes result bytes.
    #[must_use]
    pub fn result_outstanding(&self, fence: u16) -> u64 {
        self.t
            .fences
            .get(fence as usize)
            .map_or(0, |f| f.result_len.saturating_sub(f.result_sent))
    }

    /// The backend built a pipeline. Readiness is set here and only here.
    pub fn mark_pipeline_ready(&mut self, slot: u16, ok: bool) {
        let Some(p) = self.t.pipelines.get_mut(slot as usize) else {
            return;
        };
        p.ready = ok;
        if !ok {
            p.live = false;
        }
    }

    /// Take one slot whose storage nothing can reach any more. The backend
    /// destroys the object it keeps there; the slot can then be given out
    /// again. Each is named once.
    ///
    /// Storage goes with the last request that can reach it, which may end
    /// after the destroy was answered. So a backend takes until `None` when it
    /// carries out a destroy, and again when it has settled what finished,
    /// before it admits more. The end of an epoch leaves nothing to take: the
    /// backend's objects all end with it.
    #[must_use]
    pub fn take_freed(&mut self) -> Option<u16> {
        let mut slots = self.t.resources.iter_mut().enumerate();
        let (idx, s) = slots.find(|(_, s)| s.freed)?;
        s.freed = false;
        Some(idx as u16)
    }

    /// Take one slot whose released pipeline no request in flight can name.
    /// The backend frees the pipeline it keeps there; the slot can then be
    /// given out again. Each is named once.
    ///
    /// A submission names pipelines, its own and those of the lists it
    /// executes, and a build names the one it makes. A slot waits for every
    /// one of them accepted before the release, whichever pipeline it names.
    /// A backend takes these where it takes what [`Self::take_freed`] names.
    #[must_use]
    pub fn take_freed_pipeline(&mut self) -> Option<u16> {
        if !self.t.pipelines.iter().any(|s| s.retiring) {
            return None;
        }
        let names = |f: &&FenceSlot| {
            matches!(f.state, FENCE_WAITING | FENCE_READY | FENCE_RUNNING)
                && matches!(f.op, OP_SUBMIT | OP_CREATE_PIPELINE)
        };
        let users = self.t.fences.iter().filter(names);
        let oldest = users.map(|f| f.order).min().unwrap_or(u64::MAX);
        let mut slots = self.t.pipelines.iter_mut().enumerate();
        let (idx, s) = slots.find(|(_, s)| s.retiring && s.released_at < oldest)?;
        s.retiring = false;
        Some(idx as u16)
    }

    pub fn finish(
        &mut self,
        fence: u16,
        outcome: u16,
        reason: u16,
        detail: u32,
        disposition: u8,
        gpu_nanos: u64,
    ) {
        let Some(f) = self.t.fences.get(fence as usize) else {
            return;
        };
        if f.state == FENCE_TERMINAL || f.state == FENCE_FREE {
            // Exactly one terminal outcome per accepted request. A backend
            // that reports twice — a late callback, a double release — is
            // ignored rather than allowed to emit a second record.
            return;
        }
        // A readback that still owes bytes is not finished. Deliver the rest
        // first; the caller retries once the ring drains.
        if outcome == OUT_COMPLETED && f.result_len > f.result_sent {
            return;
        }
        let queue = f.queue as usize;
        let staging = f.staging_bytes;
        let ref_count = f.ref_count as usize;
        let op = f.op;

        {
            let f = &mut self.t.fences[fence as usize];
            f.state = FENCE_TERMINAL;
            f.outcome = outcome;
            f.reason = reason;
            f.detail = detail;
            f.disposition = disposition;
            f.gpu_nanos = gpu_nanos;
        }
        if op == OP_SUBMIT && queue < QUEUE_COUNT {
            self.queue_depth[queue] = self.queue_depth[queue].saturating_sub(1);
        }
        self.staging_bytes = self.staging_bytes.saturating_sub(staging);

        // What waits for this one ends as it did if it did not complete,
        // whether the backend has it or not. Those behind that follow when it
        // ends in its turn.
        for f in self.t.fences.iter_mut() {
            f.wait_ended(fence, outcome);
        }

        // Output commit. This is the ONLY place a candidate becomes readable,
        // and it happens only on success — a failed or cancelled request
        // leaves its scratch exactly as unreadable as before it ran.
        let at = fence as usize * self.fence_stripe();
        if outcome == OUT_COMPLETED {
            for i in 0..ref_count {
                let fr = self.t.fence_refs[at + i];
                if !fr.candidate || fr.kind != REF_RESOURCE {
                    continue;
                }
                if let Some(r) = self.t.resources.get_mut(fr.res as usize) {
                    if r.generation == fr.gen {
                        r.published = true;
                    }
                }
            }
        }

        // Release resource references, and free anything whose destroy was
        // waiting on exactly this.
        for i in 0..ref_count {
            let fr = self.t.fence_refs[at + i];
            self.t.fence_refs[at + i] = FenceRef::EMPTY;
            if fr.kind == KIND_ITEM_LIST {
                if let Some(l) = self.t.lists.get_mut(fr.res as usize) {
                    if l.generation == fr.gen {
                        l.in_flight = l.in_flight.saturating_sub(1);
                    }
                }
            } else {
                self.release_ref(fr.res, fr.gen);
            }
        }
        self.t.fences[fence as usize].ref_count = 0;

        match outcome {
            OUT_COMPLETED => self.stats.completed += 1,
            OUT_FAILED => self.stats.failed += 1,
            OUT_CANCELLED => self.stats.cancelled += 1,
            OUT_DEVICE_LOST => self.stats.device_losses += 1,
            _ => {}
        }

        let corr = self.t.fences[fence as usize].corr;
        self.emit_terminal_record(fence, corr);
    }

    /// Write the fence's terminal record against `corr`.
    ///
    /// The draw on the outcome ring is decided here rather than by the
    /// caller, because only one of the two callers is delivering: `finish`
    /// spends the reservation taken for this record at admission, while a
    /// poll re-reads an outcome already delivered and draws on the free
    /// space admission proved was there. A caller that passed the wrong one
    /// would either double-spend the reservation or strand it forever.
    pub fn emit_terminal_record(&mut self, fence: u16, corr: u64) {
        let f = self.t.fences[fence as usize];
        let fh = self.handle_for(KIND_FENCE, fence, f.generation);
        let mut payload = [0u8; 24];
        le::put_u64(&mut payload, 0, fh);
        let len = match f.outcome {
            OUT_COMPLETED => {
                le::put_u32(&mut payload, 8, COMPLETED_PUBLISHED | f.detail);
                le::put_u64(&mut payload, 16, f.gpu_nanos);
                24
            }
            OUT_FAILED => {
                le::put_u16(&mut payload, 8, f.reason);
                le::put_u32(&mut payload, 12, f.detail);
                16
            }
            OUT_CANCELLED => {
                payload[8] = f.disposition;
                16
            }
            OUT_DEVICE_LOST => {
                le::put_u16(&mut payload, 8, f.reason);
                le::put_u32(&mut payload, 12, f.detail);
                16
            }
            _ => return,
        };
        let from_reserved = if f.delivered {
            0
        } else {
            f.ring_reserved as usize
        };
        if self.emit(f.outcome, corr, &payload[..len], from_reserved) {
            self.t.fences[fence as usize].delivered = true;
            self.t.fences[fence as usize].ring_reserved = 0;
        }
    }

    pub fn release_fence_slot(&mut self, idx: u16) {
        let f = &mut self.t.fences[idx as usize];
        let reserved = f.ring_reserved as usize;
        // Cleared, not merely marked free. Every other field is still read by
        // passes that scan the whole table, and `op` in particular decides
        // whether a slot is treated as a drain — so a freed slot that kept its
        // last life's `op` would be picked up as live work it never was.
        // The generation survives: it is what makes a handle to the old fence
        // refusable rather than a handle to whatever lands here next. It also
        // tells a backend that work it keeps under this slot for later has
        // ended before its turn: a submission, an export or a drain that waits
        // ends at once when it is cancelled, the first two also when a
        // dependency did not complete.
        let generation = f.generation;
        *f = FenceSlot::EMPTY;
        f.generation = generation;
        self.out_reserved = self.out_reserved.saturating_sub(reserved);
        let w = self.fence_stripe();
        let at = idx as usize * w;
        self.t.fence_refs[at..at + w].fill(FenceRef::EMPTY);
    }

    // ── Scheduling ──────────────────────────────────────────────────────

    /// Advance dependency state. Call once per step, before asking for
    /// runnable work.
    ///
    /// Does three things and nothing else: propagates dependency outcomes,
    /// promotes satisfied waits to `READY`, those of exports in their turn,
    /// and promotes a drain once everything admitted before it has ended.
    pub fn advance(&mut self) {
        // A terminal record the ring could not take is owed, not lost. The
        // fence stays unreleasable until its outcome reaches the consumer, so
        // without a retry it would never be released at all — the slot, and
        // the reservation with it, would be gone for the life of the device.
        for idx in 0..self.t.fences.len() {
            let f = self.t.fences[idx];
            if f.state == FENCE_TERMINAL && !f.delivered {
                self.stats.terminal_retries += 1;
                let corr = f.corr;
                self.emit_terminal_record(idx as u16, corr);
            }
        }

        // Propagate failures and cancellations down the wait graph. Bounded:
        // one pass per call, and a chain of N fences resolves in N calls,
        // which keeps a step's work independent of graph depth.
        for idx in 0..self.t.fences.len() {
            let f = self.t.fences[idx];
            if f.state != FENCE_WAITING {
                continue;
            }
            // A drain declares no waits, so the general rule ("no unmet waits
            // means runnable") would promote it immediately and defeat the
            // quiescence pass below, which is the only thing that makes a
            // drain mean anything.
            if f.op == OP_DRAIN {
                continue;
            }
            if f.wait_outcome != 0 {
                self.finish_dependent(idx as u16, f.wait_outcome);
            } else if f.wait_count == 0 && f.op != OP_EXPORT_SURFACE {
                self.t.fences[idx].state = FENCE_READY;
            }
        }

        // A sink is sent the frames in the order they were asked for, so an
        // export has its turn when none admitted before it waits for its
        // drawing. One that has ended, however it did, keeps none back.
        while let Some(f) = self.first_waiting_export().filter(|f| f.wait_count == 0) {
            f.state = FENCE_READY;
        }

        // A drain completes only when nothing that was admitted before it, of
        // any owner, is still in flight, another drain included. What was
        // admitted after it does not count: that may wait for the drain itself,
        // and a client that never stops asking would hold it off for ever. No
        // two requests have one order, so of two drains only the later waits
        // for the other. Channel drainage does not prove a device is idle; the
        // end of those fences is the closest fact this core owns, and the
        // backend still gates on physical quiescence before calling
        // `complete`.
        for idx in 0..self.t.fences.len() {
            // `op` means nothing on a slot that holds no request, so state is
            // read first: a free slot is not a drain, whatever it last was. One
            // that the backend has taken is its own to end.
            let f = &self.t.fences[idx];
            if f.state != FENCE_WAITING || f.op != OP_DRAIN {
                continue;
            }
            let order = f.order;
            let mut fences = self.t.fences.iter();
            if !fences.any(|f| f.order < order && f.is_open()) {
                self.t.fences[idx].state = FENCE_READY;
            }
        }
    }

    /// Of the exports that are not runnable yet, the one admitted first.
    fn first_waiting_export(&mut self) -> Option<&mut FenceSlot> {
        let waits = |f: &&mut FenceSlot| f.state == FENCE_WAITING && f.op == OP_EXPORT_SURFACE;
        let fences = self.t.fences.iter_mut();
        fences.filter(waits).min_by_key(|f| f.order)
    }

    /// The next fence whose dependencies are met and that the backend has not
    /// been handed yet: of several, the one admitted first. Answers `None`
    /// when there is nothing to start.
    pub fn next_ready(&self) -> Option<u16> {
        self.ready_from(0)
    }

    /// The same among the fences of `order` and later ones, for a backend
    /// that passes over some.
    pub fn ready_from(&self, order: u64) -> Option<u16> {
        let ready = |f: &&(usize, &FenceSlot)| f.1.state == FENCE_READY && f.1.order >= order;
        let fences = self.t.fences.iter().enumerate();
        fences
            .filter(|f| ready(&f))
            .min_by_key(|f| f.1.order)
            .map(|(i, _)| i as u16)
    }

    /// Whether anything is still in flight.
    #[must_use]
    pub fn quiescent(&self) -> bool {
        !self
            .t
            .fences
            .iter()
            .any(|f| matches!(f.state, FENCE_WAITING | FENCE_READY | FENCE_RUNNING))
    }

    /// End the current device epoch, terminating everything outstanding.
    ///
    /// `keep` names a fence that survives — the reset request's own, which
    /// must still be able to report that the reset happened. Every other
    /// accepted request terminates with `OUT_DEVICE_LOST`, every handle of
    /// the old epoch stops resolving, and every resource is marked lost
    /// rather than silently reused: the consumer rebuilds derived state, and
    /// nothing it held before the reset can be mistaken for something valid
    /// after it.
    ///
    /// Answers the new epoch.
    pub fn bump_epoch(&mut self, keep: u16) -> u16 {
        let old = self.epoch;
        let mut blast = 0u32;
        for idx in 0..self.t.fences.len() {
            if idx as u16 == keep {
                continue;
            }
            if matches!(
                self.t.fences[idx].state,
                FENCE_WAITING | FENCE_READY | FENCE_RUNNING
            ) {
                blast += 1;
                self.finish(idx as u16, OUT_DEVICE_LOST, REASON_DEVICE_LOST, 0, 0, 0);
            }
        }
        // Every fence of the old epoch, including the ones that had already
        // finished and were being retained for their results. Retention
        // exists so a consumer can acknowledge a result rather than have it
        // dropped — but a fence from a dead epoch cannot be acknowledged,
        // because its handle no longer resolves. Left in place they are
        // pool slots nothing can ever free, so a device reset twice would
        // refuse all further work; a reset is supposed to reclaim, and this
        // is part of what it reclaims.
        for idx in 0..self.t.fences.len() {
            if idx as u16 != keep && self.t.fences[idx].state != FENCE_FREE {
                self.release_fence_slot(idx as u16);
            }
        }
        for r in self.t.resources.iter_mut() {
            // The backend ends every object of the epoch at once, those not
            // yet taken included.
            r.freed = false;
            if r.live {
                r.residency = RESIDENCY_LOST;
                r.live = false;
                r.retiring = false;
                r.published = false;
                r.in_flight = 0;
            }
        }
        for v in self.t.views.iter_mut() {
            v.live = false;
        }
        for p in self.t.programs.iter_mut() {
            p.live = false;
        }
        for p in self.t.pipelines.iter_mut() {
            p.live = false;
            p.ready = false;
            p.retiring = false;
        }
        // Every lease of the old epoch dies with it. A sink's late outcome
        // for one names an ended epoch and is ignored, so the retirement
        // record it would have produced is no longer owed.
        for slot in 0..self.t.surfaces.len() {
            if self.t.surfaces[slot].live {
                self.free_surface(slot as u16);
            }
        }
        // Retained lists belong to the epoch that admitted them: stale like
        // any other handle, rebuilt rather than replayed on the successor.
        for l in self.t.lists.iter_mut() {
            l.live = false;
            l.ready = false;
            l.in_flight = 0;
        }
        self.t.list_refs.fill(ListRef::EMPTY);
        self.t.fence_refs.fill(FenceRef::EMPTY);
        // The reset IS the verified quiescence, so the memory the old epoch
        // held is genuinely reclaimable now — which is exactly why a timeout
        // alone, with no reset, does not free anything.
        self.resident_bytes = 0;
        self.staging_bytes = 0;
        self.queue_depth = [0; QUEUE_COUNT];
        self.epoch = self.epoch.wrapping_add(1);
        if self.epoch == 0 {
            self.epoch = 1;
        }
        self.stats.device_losses += 1;
        self.announce_epoch(old, blast);
        self.epoch
    }

    /// Begin at `epoch` and announce it: `OUT_DEVICE_LOST` is the first
    /// outcome, its old epoch 0, which no device has. For a provider that may
    /// start again under a client which stays: only this tells the client that
    /// the handles it holds and the answers it waits for ended with the start
    /// before. Called on a new device, before its first request. An `epoch` of
    /// 0 begins at 1. No device was lost, and none is counted.
    pub fn begin(&mut self, epoch: u16) {
        self.epoch = epoch.max(1);
        self.announce_epoch(0, 0);
    }

    /// Announce once that the epoch follows `old`, and `blast` requests ended
    /// with that one, so a consumer that was not waiting on any fence still
    /// learns its handles are gone. `ring_free` keeps the room for it. Only
    /// behind an announcement still unread can it fail to fit, and then
    /// nothing was admitted since that one, which tells the consumer all it
    /// needs: to ask again.
    fn announce_epoch(&mut self, old: u16, blast: u32) {
        let mut p = [0u8; RESERVE_LOST - HEADER_LEN];
        le::put_u32(&mut p, 0, old as u32);
        le::put_u32(&mut p, 4, self.epoch as u32);
        le::put_u16(&mut p, 8, REASON_DEVICE_LOST);
        le::put_u32(&mut p, 12, blast);
        self.emit(OUT_DEVICE_LOST, 0, &p, 0);
    }

    /// Walk a validated submission's items. The backend uses this to execute
    /// what admission already proved safe, so there is one item decoder
    /// rather than a validating one and an executing one that can disagree.
    #[must_use]
    pub fn items<'p>(&self, payload: &'p [u8], offset: usize, len: usize) -> ItemWalk<'p> {
        let end = offset.saturating_add(len).min(payload.len());
        ItemWalk {
            bytes: &payload[offset.min(end)..end],
            off: 0,
        }
    }

    /// Resolve a handle the backend received in an item to its table slot.
    /// Answers `None` for a handle that no longer resolves — which, after a
    /// mid-walk epoch bump, is the correct answer rather than a panic.
    #[must_use]
    pub fn slot_of(&self, handle: u64, kind: u8, owner: u16) -> Option<u16> {
        self.check_handle(handle, kind, owner).ok()
    }

    /// The resource a view names, and the absolute byte range it covers.
    #[must_use]
    pub fn view_range(&self, view_slot: u16) -> Option<(u16, u64, u64)> {
        let v = self.t.views.get(view_slot as usize)?;
        if !v.live {
            return None;
        }
        Some((v.resource, v.offset, v.length))
    }

    /// Read-only access to a resource slot, for a backend that keeps its own
    /// parallel table of device objects.
    #[must_use]
    pub fn resource(&self, slot: u16) -> Option<&ResourceSlot> {
        self.t.resources.get(slot as usize)
    }

    #[must_use]
    pub fn program(&self, slot: u16) -> Option<&ProgramSlot> {
        self.t.programs.get(slot as usize)
    }

    #[must_use]
    pub fn pipeline(&self, slot: u16) -> Option<&PipelineSlot> {
        self.t.pipelines.get(slot as usize)
    }

    #[must_use]
    pub fn fence(&self, slot: u16) -> Option<&FenceSlot> {
        self.t.fences.get(slot as usize)
    }

    #[must_use]
    pub fn surface(&self, slot: u16) -> Option<&SurfaceSlot> {
        self.t.surfaces.get(slot as usize)
    }
}

/// Where the set of surface `slot` starts in `GpuDevice::surface_sets`.
const fn set_start(slot: u16) -> usize {
    slot as usize * video_scanout::PLACEMENT_MAX
}

/// Generations skip zero so a handle's generation field is never zero on a
/// live slot, which makes the all-zero handle unambiguously "none".
pub fn next_gen(g: u16) -> u16 {
    let n = g.wrapping_add(1);
    if n == 0 {
        1
    } else {
        n
    }
}

/// Check that offsets and lengths in a buffer are ones a device copies by,
/// which are whole words.
pub(super) fn check_whole_words(all: &[u64]) -> Result<(), (u16, u32)> {
    if all.iter().all(|n| n.is_multiple_of(u64::from(COPY_ALIGN))) {
        Ok(())
    } else {
        Err((REASON_BAD_ALIGNMENT, COPY_ALIGN))
    }
}

/// Check that a device can write `len` bytes at `start` of texture `res`:
/// whole rows of blocks, for writing a part of one would mean to read the rest
/// back first, and of a format whose bytes are laid out alike everywhere.
fn check_texture_upload(res: &ResourceSlot, start: u64, len: u64) -> Result<(), (u16, u32)> {
    let colour = format_info(res.format).filter(|i| i.aspect == ASPECT_COLOUR);
    let Some(info) = colour.filter(|_| res.sample_count == 1) else {
        return Err((REASON_UNSUPPORTED_FEATURE, res.format));
    };
    if res.usage & USAGE_COPY_DST == 0 {
        return Err((REASON_USAGE_DENIED, USAGE_COPY_DST));
    }
    let end = start.saturating_add(len);
    let mut level = 0u64;
    for mip in 0..u32::from(res.mip_levels) {
        let slices = if res.dimension == TEXTURE_DIM_3D {
            (res.depth_or_layers >> mip).max(1)
        } else {
            res.depth_or_layers
        };
        let row = u64::from(info.blocks_w((res.width >> mip).max(1))) * u64::from(info.block_bytes);
        let rows = u64::from(info.blocks_h((res.height >> mip).max(1))) * u64::from(slices);
        let next = level + row * rows;
        for edge in [start, end] {
            if edge > level && edge < next && !(edge - level).is_multiple_of(row) {
                return Err((REASON_BAD_ALIGNMENT, row as u32));
            }
        }
        level = next;
    }
    Ok(())
}
