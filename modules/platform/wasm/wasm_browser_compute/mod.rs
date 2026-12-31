//! wasm_browser_compute: the generic GPU contract on WebGPU.
//!
//! Same contract, same shared cores and same lifetime corpus as the
//! replay provider and the native process-host one; the only thing that differs
//! is which device objects sit behind the slot numbers.
//!
//! ## The split
//!
//! Validation, handles, views, sealing, residency, fences, dependency order,
//! candidate-output commit and epochs are
//! [`gpu_wire`](../../../crates/fluxor-abi/src/contracts/gpu.rs) and the cores beside it.
//! This file translates admitted work into the `host_gpu_service_*` imports and
//! polls their answers. The JavaScript on the other side validates nothing,
//! because everything it receives has already been proved — a backend that
//! re-checked the contract would be a second implementation of it, and the two
//! would disagree.
//!
//! ## Why the device is shared
//!
//! `host_gpu_service_*` draws from the page's one adapter and device — the same
//! one the raster shim uses. WebGPU resources belong to the device that made
//! them, so a second device would be a disjoint resource world and every
//! hand-off between compute and raster a CPU round trip. One device is what
//! makes the hand-off expressible; it does not merge the surfaces'
//! capabilities or oblige either to own a swapchain.
//!
//! A page may have several of these modules, one for each client. Each has
//! its own tables, ring and budgets (`resident_mb`, `staging_kb`), and the
//! page keeps the objects of each apart by the module that calls, so equal
//! slot numbers of two of them never meet. The device, its queue and its loss
//! are common to all.
//!
//! ## Presentation
//!
//! Wired to a `display.scanout` sink — `scanout` out, `scanout_outcomes` in —
//! the provider presents: an export's fence waits on the render and on the
//! exports before it, and once it is ready the frame record goes out on
//! `scanout`, with the set of layers the export brought behind it, and its
//! lease is lodged with the page device, where the sink resolves it to the
//! texture it copies from. The sink's outcome comes back on
//! `scanout_outcomes`; the core's broker returns it to the producer and only
//! then lets the storage go.
//! Unwired, nothing is advertised and an export is refused at admission.
//!
//! ## Asynchrony
//!
//! Nothing here blocks. Adapter acquisition, pipeline compilation, submission
//! completion and buffer mapping are all polled across steps, because a
//! cooperative step has no room to wait for a driver — and because a
//! synchronous pipeline create would stall the shared device's whole timeline
//! behind one compile.

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;
use fluxor_rt::*;

use fluxor_sdk::gpu as gw;

use abi::wire::gpu_exec_wire as exec;

mod encode;

// ── Sizing ──────────────────────────────────────────────────────────────
//
// R2 table widths for a browser provider: wide enough for a real consumer
// pipeline, narrow enough that the state block stays inside a wasm heap that
// also holds a page's worth of everything else.

const MAX_RESOURCES: usize = 64;
const MAX_VIEWS: usize = 128;
const MAX_PROGRAMS: usize = 16;
const MAX_PIPELINES: usize = 16;
const MAX_FENCES: usize = 64;
/// Frames on their way to the screen: as many as `wasm_browser_present` keeps
/// waiting for their refresh.
const MAX_SURFACES: usize = 4;
/// Bytes for the sets they bring.
const SET_BYTES: usize = MAX_SURFACES * gw::video_scanout::PLACEMENT_MAX;
const MAX_LISTS: usize = 8;
/// References one fence can hold: the submission ceiling this provider
/// publishes. Above the contract's floor because a browser renderer binds
/// more than sixteen things in a frame's submission.
const REFS_PER_FENCE: usize = 32;
/// References one retained list can hold. A list is validated against the
/// same ceiling a submission is, so it is as wide.
const REFS_PER_LIST: usize = REFS_PER_FENCE;
const FENCE_REFS: usize = MAX_FENCES * REFS_PER_FENCE;
const LIST_REFS: usize = MAX_LISTS * REFS_PER_LIST;
/// Bytes held for one retained list: the largest list this provider accepts.
const LIST_BYTES: usize = 16 * 1024;

const CMD_BUF: usize = gw::MAX_RECORD + 32 * 1024;
const RING_BYTES: usize = 256 * 1024;
const PACK_BUF: usize = 256 * 1024;
/// Bytes of one hand-off item list. A hand-off entry is wider than the
/// contract item it resolves, and a retained list is expanded where it runs,
/// so this is sized past one record; a submission whose encoding would still
/// not fit is refused rather than truncated.
const EXEC_BUF: usize = 96 * 1024;
/// Readback bytes staged from the backend at a time: what one outcome holds.
const RB_BUF: usize = gw::MAX_PAYLOAD as usize - gw::RESULT_PREFIX;

const OWNER: u16 = 0;

// Backend poll answers, mirroring `SVC_PENDING` / `SVC_DONE` in host_shims.js.
const BACKEND_PENDING: i32 = 0;
const BACKEND_DONE: i32 = 1;

extern "C" {
    fn host_gpu_service_init() -> i32;
    /// Write [`exec::FACT_LEN`] bytes of adapter facts. 0, or <0 with no device.
    fn host_gpu_service_facts(out_ptr: *mut u8) -> i32;
    fn host_gpu_service_create_buffer(slot: u32, size: u32, usage: u32) -> i32;
    /// Destroy the buffer, texture or sampler in `slot`.
    fn host_gpu_service_destroy(slot: u32) -> i32;
    fn host_gpu_service_upload(slot: u32, offset: u32, ptr: *const u8, len: u32) -> i32;
    fn host_gpu_service_program(
        slot: u32,
        src_ptr: *const u8,
        src_len: u32,
        entry_ptr: *const u8,
        entry_len: u32,
    ) -> i32;
    /// A texture of the full shape, as the contract's own `OP_CREATE_TEXTURE`
    /// payload ([`gw::TEXTURE_DESC_LEN`] bytes), which admission validated.
    fn host_gpu_service_create_texture(slot: u32, desc_ptr: *const u8, desc_len: u32) -> i32;
    /// A sampler, as the contract's own `OP_CREATE_SAMPLER` payload
    /// ([`gw::SAMPLER_DESC_LEN`] bytes), which admission validated.
    fn host_gpu_service_create_sampler(slot: u32, desc_ptr: *const u8, desc_len: u32) -> i32;
    fn host_gpu_service_pipeline(slot: u32, program_slot: u32) -> i32;
    /// A raster pipeline, built from the contract's own state descriptor.
    /// The blob is passed through unparsed: the wire decoded and validated it
    /// before it reached here, and a second decoder in JavaScript would be a
    /// second thing to get wrong.
    fn host_gpu_service_raster_pipeline(
        slot: u32,
        program_slot: u32,
        state_ptr: *const u8,
        state_len: u32,
    ) -> i32;
    fn host_gpu_service_poll_pipeline(slot: u32) -> i32;
    fn host_gpu_service_release_pipeline(slot: u32) -> i32;
    fn host_gpu_service_release_program(slot: u32) -> i32;
    fn host_gpu_service_submit(ticket: u32, list_ptr: *const u8, list_len: u32) -> i32;
    fn host_gpu_service_poll_submit(ticket: u32) -> i32;
    fn host_gpu_service_release_ticket(ticket: u32) -> i32;
    /// The first call for a ticket copies the `owed` bytes from `offset` of a
    /// resource, as they are then, and answers `RETRY`. Later ones give up to
    /// `len` of them from `offset` on, once the page has mapped the copy.
    fn host_gpu_service_readback(
        ticket: u32,
        slot: u32,
        offset: u32,
        out_ptr: *mut u8,
        len: u32,
        owed: u32,
    ) -> i32;
    fn host_gpu_service_drain(ticket: u32) -> i32;
    /// Destroy every object this module made on the page device, which stays,
    /// as does its epoch. 0, or <0 with no device.
    fn host_gpu_service_reset() -> i32;
    fn host_gpu_service_epoch() -> u32;
    /// Lodge a forwarded frame's lease with the page device: the sink
    /// resolves it to `resource`, a buffer from byte `offset` on, or the image
    /// of a texture at level `mip` and layer `layer`. For a resource there is
    /// none of, it refuses the frame.
    fn host_gpu_service_lease(
        lease_lo: u32,
        lease_hi: u32,
        resource: u32,
        offset: u32,
        mip: u32,
        layer: u32,
    ) -> i32;
    /// Forget a lease once its outcome has come back.
    fn host_gpu_service_lease_end(lease_lo: u32, lease_hi: u32) -> i32;
}

/// What a fence is waiting on in the backend.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Await {
    /// Nothing; the slot is free.
    Idle,
    /// A pipeline compile, identified by its pipeline slot.
    Pipeline(u16),
    /// A submission or drain ticket.
    Ticket,
    /// A readback: the resource, its offset and the byte count still owed.
    Readback(u16, u64, u32),
    /// A surface export, by surface slot: forwarded once its fence is ready.
    Export(u16),
}

#[repr(C)]
pub(crate) struct GpuComputeState {
    in_chan: i32,
    out_chan: i32,
    /// The sink's frames out and its outcomes back; `-1` when unwired.
    scan_out: i32,
    scan_in: i32,
    /// The frame being written to `scan_out`, its record and its set, how long
    /// it is, and how much of it has gone. One at a time: the next ready
    /// export waits for the channel.
    scan_frame: [u8; gw::video_scanout::FRAME_MAX],
    scan_len: u16,
    scan_sent: u16,
    scan_pending: bool,
    /// An outcome record arriving from `scan_in`, and its bytes so far.
    scan_outcome: [u8; gw::video_scanout::OUTCOME_LEN],
    scan_got: u8,
    /// When the device's metrics were last emitted.
    last_observe_ms: u64,
    live: bool,
    /// The page has no device to give: requests are refused meanwhile.
    unavailable: bool,
    /// One opened after requests were refused for want of any.
    returned: bool,
    /// When the device in use opened, when the page may be asked for another,
    /// and how long the wait after this one is.
    opened_ms: u64,
    retry_at_ms: u64,
    retry_ms: u32,
    /// The wait is for a device that could not be opened, so one that another
    /// module opens ends it. After a loss too soon it lasts its time.
    failed: bool,
    /// The backend's device epoch when this provider last looked. A change
    /// means every object behind every slot is gone.
    backend_epoch: u32,

    cmd: *mut u8,
    cmd_len: u32,
    ring: *mut u8,
    pack_buf: *mut u8,
    out_buf: *mut u8,
    exec_buf: *mut u8,
    rb_buf: *mut u8,
    /// Retained item lists' bytes, one [`LIST_BYTES`] stripe per list slot.
    list_buf: *mut u8,

    resources: *mut gw::ResourceSlot,
    views: *mut gw::ViewSlot,
    programs: *mut gw::ProgramSlot,
    pipelines: *mut gw::PipelineSlot,
    fences: *mut gw::FenceSlot,
    surfaces: *mut gw::SurfaceSlot,
    /// The sets of the frames in `surfaces`, [`SET_BYTES`].
    surface_sets: *mut u8,
    fence_refs: *mut gw::FenceRef,
    plan: *mut gw::PlanEntry,
    lists: *mut gw::ItemListSlot,
    list_refs: *mut gw::ListRef,
    /// The budgets, as the params state them.
    resident_mb: u32,
    staging_kb: u32,
    /// The provider the exported frames name: one more than this module's
    /// index, by which the page finds their leases, or 0 without an index.
    provider_number: u32,
    saved: gw::DeviceScalars,
    limits: gw::DeviceLimits,

    pack: gw::PackCursor,
    out: gw::OutCursor,
    faulted: bool,
    /// What each fence slot is waiting on in the backend. Parallel to the
    /// fence table because a fence's device-side state is the backend's, and
    /// the contract core has no place to keep it.
    awaiting: *mut Await,
}

/// Heap the module needs: its manifest's `HEAP_SEAT` holds it.
const fn heap_need() -> usize {
    core::mem::size_of::<GpuComputeState>()
        + CMD_BUF
        + RING_BYTES
        + PACK_BUF
        + gw::MAX_RECORD
        + EXEC_BUF
        + RB_BUF
        + MAX_LISTS * LIST_BYTES
        + MAX_RESOURCES * core::mem::size_of::<gw::ResourceSlot>()
        + MAX_VIEWS * core::mem::size_of::<gw::ViewSlot>()
        + MAX_PROGRAMS * core::mem::size_of::<gw::ProgramSlot>()
        + MAX_PIPELINES * core::mem::size_of::<gw::PipelineSlot>()
        + MAX_FENCES * core::mem::size_of::<gw::FenceSlot>()
        + MAX_SURFACES * core::mem::size_of::<gw::SurfaceSlot>()
        + SET_BYTES
        + FENCE_REFS * core::mem::size_of::<gw::FenceRef>()
        + REFS_PER_FENCE * core::mem::size_of::<gw::PlanEntry>()
        + MAX_LISTS * core::mem::size_of::<gw::ItemListSlot>()
        + LIST_REFS * core::mem::size_of::<gw::ListRef>()
        + MAX_FENCES * core::mem::size_of::<Await>()
        + 4096
}
/// The module's state: the provider, built on its heap.
#[repr(C)]
struct State {
    provider: *mut GpuComputeState,
}

/// The budgets of a graph that states none: MiB of resources, and KiB of
/// uploads and readbacks under way.
const RESIDENT_MB_DEFAULT: u32 = 128;
const STAGING_KB_DEFAULT: u32 = 8192;

mod params_def {
    use super::{p_u32, GpuComputeState, RESIDENT_MB_DEFAULT, STAGING_KB_DEFAULT};

    fluxor_rt::define_params! {
        GpuComputeState;

        10, resident_mb, u32, RESIDENT_MB_DEFAULT, range 1..=65536
            => |s, d, len| { s.resident_mb = p_u32(d, len, 0, RESIDENT_MB_DEFAULT); };

        11, staging_kb, u32, STAGING_KB_DEFAULT, range 64..=1048576
            => |s, d, len| { s.staging_kb = p_u32(d, len, 0, STAGING_KB_DEFAULT); };
    }
}

fluxor_rt::module_facts! { state: State, arena: heap_need() }

/// The syscall table the kernel handed `module_new`: one instance runs in
/// each wasm instance, which holds its own copy of this.
static mut SYSCALLS: *const SyscallTable = core::ptr::null();

/// The kernel's syscall table.
///
/// # Safety
/// After `module_new` set it.
unsafe fn sys() -> &'static SyscallTable {
    &*SYSCALLS
}

// The widths `GpuDevice::new` checks at runtime, asserted here instead: this
// provider builds its device with `restore`, and a compile-time constant is a
// better place to fail than a boot.
const _: () = assert!(MAX_RESOURCES < gw::NO_SLOT as usize);
const _: () = assert!(MAX_VIEWS < gw::NO_SLOT as usize);
const _: () = assert!(MAX_FENCES < gw::NO_SLOT as usize);
const _: () = assert!(MAX_LISTS < gw::NO_SLOT as usize);
// The published submission ceiling is the contract's floor or more, and the
// validation scratch is one stripe wide.
const _: () = assert!(REFS_PER_FENCE >= gw::MAX_SUBMISSION_RESOURCES);
const _: () = assert!(REFS_PER_LIST >= REFS_PER_FENCE);
const _: () = assert!(RING_BYTES >= gw::MIN_RING_BYTES);
const _: () = assert!(CMD_BUF >= gw::MAX_RECORD);

/// Allocate every buffer and table this provider borrows each step.
///
/// # Safety
/// Runs once, from the constructor, before any step.
unsafe fn alloc_state(
    in_chan: i32,
    out_chan: i32,
    scan_out: i32,
    scan_in: i32,
) -> *mut GpuComputeState {
    let table = sys();
    let raw =
        (table.heap_alloc)(core::mem::size_of::<GpuComputeState>() as u32) as *mut GpuComputeState;
    if raw.is_null() {
        return core::ptr::null_mut();
    }
    let alloc = |n: usize| (table.heap_alloc)(n as u32);
    let cmd = alloc(CMD_BUF);
    let ring = alloc(RING_BYTES);
    let pack_buf = alloc(PACK_BUF);
    let out_buf = alloc(gw::MAX_RECORD);
    let exec_buf = alloc(EXEC_BUF);
    let rb_buf = alloc(RB_BUF);
    let list_buf = alloc(MAX_LISTS * LIST_BYTES);
    let resources =
        alloc(MAX_RESOURCES * core::mem::size_of::<gw::ResourceSlot>()) as *mut gw::ResourceSlot;
    let views = alloc(MAX_VIEWS * core::mem::size_of::<gw::ViewSlot>()) as *mut gw::ViewSlot;
    let programs =
        alloc(MAX_PROGRAMS * core::mem::size_of::<gw::ProgramSlot>()) as *mut gw::ProgramSlot;
    let pipelines =
        alloc(MAX_PIPELINES * core::mem::size_of::<gw::PipelineSlot>()) as *mut gw::PipelineSlot;
    let fences = alloc(MAX_FENCES * core::mem::size_of::<gw::FenceSlot>()) as *mut gw::FenceSlot;
    let surfaces =
        alloc(MAX_SURFACES * core::mem::size_of::<gw::SurfaceSlot>()) as *mut gw::SurfaceSlot;
    let surface_sets = alloc(SET_BYTES);
    let fence_refs = alloc(FENCE_REFS * core::mem::size_of::<gw::FenceRef>()) as *mut gw::FenceRef;
    let plan = alloc(REFS_PER_FENCE * core::mem::size_of::<gw::PlanEntry>()) as *mut gw::PlanEntry;
    let lists =
        alloc(MAX_LISTS * core::mem::size_of::<gw::ItemListSlot>()) as *mut gw::ItemListSlot;
    let list_refs = alloc(LIST_REFS * core::mem::size_of::<gw::ListRef>()) as *mut gw::ListRef;
    let awaiting = alloc(MAX_FENCES * core::mem::size_of::<Await>()) as *mut Await;
    if cmd.is_null()
        || ring.is_null()
        || pack_buf.is_null()
        || out_buf.is_null()
        || exec_buf.is_null()
        || rb_buf.is_null()
        || list_buf.is_null()
        || resources.is_null()
        || views.is_null()
        || programs.is_null()
        || pipelines.is_null()
        || fences.is_null()
        || surfaces.is_null()
        || surface_sets.is_null()
        || fence_refs.is_null()
        || plan.is_null()
        || lists.is_null()
        || list_refs.is_null()
        || awaiting.is_null()
    {
        return core::ptr::null_mut();
    }

    for i in 0..MAX_RESOURCES {
        core::ptr::write(resources.add(i), gw::ResourceSlot::EMPTY);
    }
    for i in 0..MAX_VIEWS {
        core::ptr::write(views.add(i), gw::ViewSlot::EMPTY);
    }
    for i in 0..MAX_PROGRAMS {
        core::ptr::write(programs.add(i), gw::ProgramSlot::EMPTY);
    }
    for i in 0..MAX_PIPELINES {
        core::ptr::write(pipelines.add(i), gw::PipelineSlot::EMPTY);
    }
    for i in 0..MAX_FENCES {
        core::ptr::write(fences.add(i), gw::FenceSlot::EMPTY);
        core::ptr::write(awaiting.add(i), Await::Idle);
    }
    for i in 0..MAX_SURFACES {
        core::ptr::write(surfaces.add(i), gw::SurfaceSlot::EMPTY);
    }
    for i in 0..FENCE_REFS {
        core::ptr::write(fence_refs.add(i), gw::FenceRef::EMPTY);
    }
    for i in 0..REFS_PER_FENCE {
        core::ptr::write(plan.add(i), gw::PlanEntry::EMPTY);
    }
    for i in 0..MAX_LISTS {
        core::ptr::write(lists.add(i), gw::ItemListSlot::EMPTY);
    }
    for i in 0..LIST_REFS {
        core::ptr::write(list_refs.add(i), gw::ListRef::EMPTY);
    }

    core::ptr::write(
        raw,
        GpuComputeState {
            in_chan,
            out_chan,
            scan_out,
            scan_in,
            scan_frame: [0; gw::video_scanout::FRAME_MAX],
            scan_len: 0,
            scan_sent: 0,
            scan_pending: false,
            scan_outcome: [0; gw::video_scanout::OUTCOME_LEN],
            scan_got: 0,
            last_observe_ms: 0,
            live: false,
            unavailable: false,
            returned: false,
            opened_ms: 0,
            retry_at_ms: 0,
            retry_ms: RETRY_FIRST_MS,
            failed: false,
            backend_epoch: 0,
            cmd,
            cmd_len: 0,
            ring,
            pack_buf,
            out_buf,
            exec_buf,
            rb_buf,
            list_buf,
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
            resident_mb: 0,
            staging_kb: 0,
            provider_number: 0,
            saved: gw::DeviceScalars::initial(),
            // Replaced by the adapter's own facts the moment it opens.
            // Nothing is admitted before then.
            limits: gw::DeviceLimits::baseline(),
            pack: gw::PackCursor::idle(),
            out: gw::OutCursor::default(),
            faulted: false,
            awaiting,
        },
    );
    raw
}

#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
#[cfg_attr(not(feature = "host-test"), link_section = ".text.module_step")]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    // SAFETY: single-threaded module step; `state` holds the provider
    // `module_new` built, and every buffer below was allocated in
    // `alloc_state` at exactly the length it is reconstituted with.
    unsafe {
        let st = &mut *(*(state as *mut State)).provider;
        if st.in_chan < 0 {
            return StepReturn::Done;
        }
        if !st.live && !acquire(st) {
            // What the last device answered goes out first, to the end of a
            // record half sent.
            if flush(st) && st.unavailable {
                // Answered in the step that finds it so: what was asked
                // meanwhile is already in the channel, and wakes nothing.
                refuse(st);
            }
            // The page wakes it when a pending acquisition settles, and the
            // clock when it is to ask again.
            let left = st.retry_at_ms.saturating_sub(dev_millis(sys()));
            if left != 0 && st.retry_at_ms != NEVER_MS {
                dev_wake_in(sys(), (left as u32).saturating_mul(1000));
            }
            return StepReturn::Continue;
        }
        step(st);
        emit_telemetry(st);
        let sys = sys();
        if !st.live {
            // A loss or a reset stood the device down: the next pass
            // reacquires.
            dev_wake_self(sys);
        }
        // Commands, outcomes and room on its outputs wake it, and the page
        // wakes it when a submission, a mapping or a compile it polls
        // settles; the clock owes the next metrics.
        if dev_telemetry_enabled(sys) {
            let since = dev_millis(sys).wrapping_sub(st.last_observe_ms);
            let left = OBSERVE_INTERVAL_MS.saturating_sub(since).max(1);
            dev_wake_in(sys, (left as u32).saturating_mul(1000));
        }
        StepReturn::Continue
    }
}

/// How often the device's metrics are emitted.
const OBSERVE_INTERVAL_MS: u64 = 5_000;

/// Emit the device's metrics (`gw::GPU_METRICS`, in `[observability].metrics`
/// order) on a wall-clock cadence, when something is collecting.
///
/// # Safety
/// Called from the step.
unsafe fn emit_telemetry(st: &mut GpuComputeState) {
    let sys = sys();
    let now = dev_millis(sys);
    if now.wrapping_sub(st.last_observe_ms) < OBSERVE_INTERVAL_MS {
        return;
    }
    st.last_observe_ms = now;
    if !dev_telemetry_enabled(sys) {
        return;
    }
    let me = dev_self_index(sys);
    if me < 0 {
        return;
    }
    let t = dev_micros(sys);
    for (id, (kind, value)) in st.saved.metrics().into_iter().enumerate() {
        dev_telemetry_metric(sys, -1, me as u16, t, kind, id as u16, value);
    }
}

/// The contract's device over the tables and the ring, as the last step left
/// it.
///
/// # Safety
/// `st` is the live state; every pointer it holds was allocated in
/// `alloc_state` at the length reconstituted here, and nothing else borrows
/// them while the device lives.
unsafe fn device(st: &GpuComputeState) -> gw::GpuDevice<'static> {
    gw::GpuDevice::restore(
        gw::GpuTables {
            resources: core::slice::from_raw_parts_mut(st.resources, MAX_RESOURCES),
            views: core::slice::from_raw_parts_mut(st.views, MAX_VIEWS),
            programs: core::slice::from_raw_parts_mut(st.programs, MAX_PROGRAMS),
            pipelines: core::slice::from_raw_parts_mut(st.pipelines, MAX_PIPELINES),
            fences: core::slice::from_raw_parts_mut(st.fences, MAX_FENCES),
            surfaces: core::slice::from_raw_parts_mut(st.surfaces, MAX_SURFACES),
            outcomes: core::slice::from_raw_parts_mut(st.ring, RING_BYTES),
            fence_refs: core::slice::from_raw_parts_mut(st.fence_refs, FENCE_REFS),
            plan: core::slice::from_raw_parts_mut(st.plan, REFS_PER_FENCE),
            lists: core::slice::from_raw_parts_mut(st.lists, MAX_LISTS),
            list_refs: core::slice::from_raw_parts_mut(st.list_refs, LIST_REFS),
            catalogue: &[],
        },
        st.limits,
        gw::BACKEND_WEBGPU,
        st.provider_number,
        st.saved,
    )
    .with_surface_sets(core::slice::from_raw_parts_mut(st.surface_sets, SET_BYTES))
}

/// Send what `out_chan` takes of `bytes`: how many it took.
///
/// # Safety
/// Called only from the step.
unsafe fn give(out_chan: i32, bytes: &[u8]) -> i32 {
    if out_chan < 0 {
        return abi::answer::BAD_HANDLE;
    }
    dev_channel_write_part(sys(), out_chan, bytes)
}

/// Send the outcomes there are. Whether none is left.
///
/// # Safety
/// Called only from the step, with `st` valid.
unsafe fn flush(st: &mut GpuComputeState) -> bool {
    let mut dev = device(st);
    let out_buf = core::slice::from_raw_parts_mut(st.out_buf, gw::MAX_RECORD);
    let out_chan = st.out_chan;
    gw::flush_outcomes(&mut dev, out_buf, &mut st.out, |bytes| {
        give(out_chan, bytes)
    });
    st.saved = dev.save();
    st.out.pending == 0
}

/// Answer every request with a rejection, because the page has no device.
///
/// # Safety
/// Called only from the step, with `st` valid.
unsafe fn refuse(st: &mut GpuComputeState) {
    let cmd = core::slice::from_raw_parts_mut(st.cmd, CMD_BUF);
    while !st.faulted && (st.cmd_len as usize) < CMD_BUF {
        let room = CMD_BUF - st.cmd_len as usize;
        let n = (sys().channel_read)(st.in_chan, cmd.as_mut_ptr().add(st.cmd_len as usize), room);
        if n <= 0 {
            break;
        }
        st.cmd_len += n as u32;
    }
    let out_chan = st.out_chan;
    gw::refuse_records(
        cmd,
        &mut st.cmd_len,
        &mut st.faulted,
        gw::REASON_DEVICE_LOST,
        |bytes| {
            if out_chan < 0 {
                return abi::answer::BAD_HANDLE;
            }
            (sys().channel_write)(out_chan, bytes.as_ptr(), bytes.len())
        },
    );
}

/// The first wait before the page is asked for a device again, and the
/// longest: each doubles the one before.
const RETRY_FIRST_MS: u32 = 1_000;
const RETRY_MOST_MS: u32 = 60_000;
/// A device that lasted this long was no failure: the next is asked for at
/// once, and the waits start over.
const SETTLED_MS: u64 = 10_000;
/// No device is asked for again.
const NEVER_MS: u64 = u64::MAX;

/// Let the page be for a while, longer each time.
///
/// # Safety
/// Called only from the step.
unsafe fn hold_off(st: &mut GpuComputeState) {
    st.retry_at_ms = dev_millis(sys()) + u64::from(st.retry_ms);
    st.retry_ms = (st.retry_ms * 2).min(RETRY_MOST_MS);
}

/// Open the shared device and read its facts. Answers whether work can start.
///
/// # Safety
/// Called only from the step, with `st` valid.
unsafe fn acquire(st: &mut GpuComputeState) -> bool {
    let mut facts = [0u8; exec::FACT_LEN];
    if dev_millis(sys()) < st.retry_at_ms
        && !(st.failed && host_gpu_service_facts(facts.as_mut_ptr()) == 0)
    {
        return false;
    }
    // `init` starts acquisition when the page holds no device and answers its
    // progress while one is pending, so the same call opens the first device
    // and every replacement after a loss, a reset or a failure, which it
    // answers once.
    let status = host_gpu_service_init();
    if status < 0 {
        st.unavailable = true;
        if status == abi::answer::UNKNOWN_OP {
            // The browser has no WebGPU, and will have none later.
            st.retry_at_ms = NEVER_MS;
            st.failed = false;
        } else {
            hold_off(st);
            st.failed = true;
        }
        return false;
    }
    if status != 0 {
        // Still acquiring. `0` is the backend's READY; anything positive is
        // pending, matching the other browser shims' three-state init.
        st.backend_epoch = 1;
        return false;
    }
    if host_gpu_service_facts(facts.as_mut_ptr()) < 0 {
        st.backend_epoch = 1;
        return false;
    }
    st.limits = encode::limits_from(
        &facts,
        LIST_BYTES as u32,
        u64::from(st.resident_mb) * 1024 * 1024,
        u64::from(st.staging_kb) * 1024,
    );
    st.provider_number =
        u32::try_from(dev_self_index(sys())).map_or(0, |index| index.saturating_add(1));
    // Presenting is a fact of the composition, not of the adapter: only a
    // provider wired to a sink both ways can hand a frame on and take back
    // what became of it. The page's sink copies on the shared device.
    if st.scan_out >= 0 && st.scan_in >= 0 {
        st.limits.features |= gw::FEATURE_PRESENT_HANDOFF;
        st.limits.present_transfer = gw::video_scanout::TRANSFER_DEVICE_COPY;
    }
    st.backend_epoch = host_gpu_service_epoch();
    st.opened_ms = dev_millis(sys());
    // The wait is over, also where another module's device ended it early.
    st.retry_at_ms = 0;
    st.failed = false;
    st.returned = core::mem::take(&mut st.unavailable);
    st.live = true;
    true
}

/// One cooperative step.
///
/// # Safety
/// `st` is the live state; every pointer it holds was allocated in
/// `alloc_state` at the length reconstituted here, and nothing else borrows
/// them during a step.
unsafe fn step(st: &mut GpuComputeState) {
    let cmd = core::slice::from_raw_parts_mut(st.cmd, CMD_BUF);
    let pack_buf = core::slice::from_raw_parts_mut(st.pack_buf, PACK_BUF);
    let out_buf = core::slice::from_raw_parts_mut(st.out_buf, gw::MAX_RECORD);
    let exec_buf = core::slice::from_raw_parts_mut(st.exec_buf, EXEC_BUF);
    let rb_buf = core::slice::from_raw_parts_mut(st.rb_buf, RB_BUF);
    let list_buf = core::slice::from_raw_parts_mut(st.list_buf, MAX_LISTS * LIST_BYTES);
    let awaiting = core::slice::from_raw_parts_mut(st.awaiting, MAX_FENCES);

    let mut dev = device(st);

    if core::mem::take(&mut st.returned) {
        // Whoever was refused for want of a device learns of this one as of
        // any other that takes a lost one's place, and asks for its facts.
        dev.bump_epoch(gw::NO_SLOT);
    }

    // A device loss ends the epoch. Everything minted before it is gone, and
    // saying so is the whole recovery contract — a consumer rebuilds its
    // derived state rather than working against objects that no longer exist.
    let epoch = host_gpu_service_epoch();
    let mut device_lost = false;
    if epoch != st.backend_epoch {
        st.backend_epoch = epoch;
        dev.bump_epoch(gw::NO_SLOT);
        for a in awaiting.iter_mut() {
            *a = Await::Idle;
        }
        // The replacement device is a different device, and its limits are
        // its own. Standing down here sends the next step back through
        // `acquire`, which reads the new adapter's facts — continuing on the
        // old ones would advertise a workgroup size or an alignment this
        // device never claimed, which is the one thing a capability record
        // must never do.
        st.live = false;
        device_lost = true;
        if dev_millis(sys()).wrapping_sub(st.opened_ms) < SETTLED_MS {
            // None is asked for meanwhile, so requests are refused.
            st.unavailable = true;
            hold_off(st);
        } else {
            st.retry_ms = RETRY_FIRST_MS;
        }
    }

    let out_chan = st.out_chan;
    let mut write = |bytes: &[u8]| give(out_chan, bytes);

    let _ = poll_backend(&mut dev, awaiting, rb_buf);
    gw::flush_outcomes(&mut dev, out_buf, &mut st.out, &mut write);

    if device_lost {
        // Nothing may be admitted against the dead backend: that would create
        // contract handles for objects the host can no longer create.
        // Commands remain in the channel until `acquire` has opened the
        // replacement device, or are refused when there is none for now.
        st.saved = dev.save();
        return;
    }

    // One frame's requests can be many times `cmd`, and a page busy with a slow
    // module gives this one a single step a frame: take all that has arrived.
    let stop = loop {
        let before = st.cmd_len;
        while !st.faulted && (st.cmd_len as usize) < CMD_BUF {
            let at = cmd.as_mut_ptr().add(st.cmd_len as usize);
            let n = (sys().channel_read)(st.in_chan, at, CMD_BUF - st.cmd_len as usize);
            if n <= 0 {
                break;
            }
            st.cmd_len += n as u32;
        }
        let arrived = st.cmd_len > before;
        // What has ended since leaves its slots to what is admitted next.
        destroy_freed(&mut dev);
        let pack = &mut st.pack;
        let stop = gw::pump_admit(
            &mut dev,
            OWNER,
            cmd,
            &mut st.cmd_len,
            &mut st.faulted,
            |dev, record, work| {
                let bufs = Buffers {
                    pack_buf: &mut *pack_buf,
                    exec_buf: &mut *exec_buf,
                    list_buf: &mut *list_buf,
                };
                translate(dev, awaiting, pack, bufs, record, work)
            },
        );
        if !arrived || stop != gw::PumpStop::Drained {
            break stop;
        }
    };
    let short = (stop == gw::PumpStop::Backpressure).then(|| dev.ring_free());

    take_scanout_outcomes(st, &mut dev);
    flush_scanout(st);

    let ended = |dev: &gw::GpuDevice<'_>| {
        let s = &dev.stats;
        s.completed + s.failed + s.cancelled
    };
    let before = ended(&dev);
    dev.advance();
    // In the order they were admitted. An export is ready only when none before
    // it still waits, so the display is sent the frames in their order.
    let mut next = 0;
    while let Some(fence) = dev.ready_from(next) {
        next = dev.fence(fence).map_or(next, |f| f.order) + 1;
        if let Await::Export(slot) = awaiting[fence as usize] {
            // One frame in the channel at a time; this one stays ready until
            // the last has gone.
            if st.scan_pending {
                continue;
            }
            dev.mark_running(fence);
            awaiting[fence as usize] = Await::Idle;
            forward(st, &mut dev, fence, slot);
            continue;
        }
        dev.mark_running(fence);
        let op = dev.fence(fence).map_or(0, |f| f.op);
        if op == gw::OP_DRAIN {
            awaiting[fence as usize] = Await::Ticket;
            host_gpu_service_drain(fence as u32);
        } else if op == gw::OP_RESET {
            // Destroying this module's objects is the reset. The device stays,
            // and so does what others made on it. The core has already ended
            // this side's epoch, so the page's, whatever it is, is taken as
            // seen rather than reported as a second loss, and the next step
            // goes through `acquire`, which finds the device open.
            if host_gpu_service_reset() < 0 {
                dev.fail(fence, gw::REASON_DEVICE_LOST, 0);
            } else {
                dev.complete(fence, 0);
            }
            st.backend_epoch = host_gpu_service_epoch();
            for a in awaiting.iter_mut() {
                *a = Await::Idle;
            }
            st.live = false;
        } else {
            // Everything else was handed to the backend at admission; a fence
            // that reaches here with nothing pending has already done its work.
            dev.complete(fence, 0);
        }
    }

    flush_scanout(st);
    let more = poll_backend(&mut dev, awaiting, rb_buf);
    // What ended since, or came back from the display: a client that asks for
    // nothing more brings no other step to destroy it in.
    destroy_freed(&mut dev);
    gw::flush_outcomes(&mut dev, out_buf, &mut st.out, &mut write);
    // An export waits for its drawing to end, and a drain for all that was
    // admitted before it. What ended after `advance` looked, a frame that was
    // sent or a readback whose last bytes went, may be what one of them waits
    // for.
    let mut fences = (0..MAX_FENCES as u16).filter_map(|slot| dev.fence(slot));
    let behind = ended(&dev) != before && fences.any(|f| f.state == gw::FENCE_WAITING);
    if behind
        || more && dev.max_result_chunk() >= RB_BUF
        || short.is_some_and(|room| dev.ring_free() > room)
    {
        // One of those can go on, bytes the page has mapped are still to go,
        // or requests already read stopped for want of room for their answers
        // and have it now: nothing else will bring this module back to them.
        dev_wake_self(sys());
    }
    // Saved last: draining is what advances the ring's cursor, and a save
    // taken before it would roll that cursor back and re-emit every record.
    st.saved = dev.save();
}

/// Of the fences with something outstanding, the one admitted first behind
/// `last`: its order and its slot. A fence that is free already has order 0.
fn next_awaited(
    dev: &gw::GpuDevice<'_>,
    awaiting: &[Await],
    last: Option<(u64, u16)>,
) -> Option<(u64, u16)> {
    let entries = (0..MAX_FENCES as u16).zip(awaiting);
    entries
        .filter(|(_, entry)| **entry != Await::Idle)
        .map(|(slot, _)| (dev.fence(slot).map_or(0, |f| f.order), slot))
        .filter(|key| Some(*key) > last)
        .min()
}

/// Ask the backend about everything outstanding and settle what has finished,
/// in the order it was admitted: how one ends decides how those behind it do
/// that wait for it. Answers whether a readback has bytes to give that wait
/// for nothing but room.
///
/// # Safety
/// Called from the step with a live device and the backend acquired.
unsafe fn poll_backend(dev: &mut gw::GpuDevice<'_>, awaiting: &mut [Await], rb: &mut [u8]) -> bool {
    let mut more = false;
    let mut last = None;
    while let Some(key) = next_awaited(dev, awaiting, last) {
        last = Some(key);
        let slot = key.1;
        let Some(entry) = awaiting.get_mut(usize::from(slot)) else {
            break;
        };
        match *entry {
            Await::Idle => {}

            // Forwarded from the ready pass. A fence the core ended first —
            // its render failed, or the epoch ended — owes nothing more here.
            Await::Export(_) => {
                if dev
                    .fence(slot)
                    .is_none_or(|f| f.state == gw::FENCE_TERMINAL || f.state == gw::FENCE_FREE)
                {
                    *entry = Await::Idle;
                }
            }

            Await::Pipeline(pipe) => {
                let s = host_gpu_service_poll_pipeline(pipe as u32);
                if s == BACKEND_PENDING {
                    continue;
                }
                *entry = Await::Idle;
                if s == BACKEND_DONE {
                    dev.mark_pipeline_ready(pipe, true);
                    dev.complete(slot, 0);
                } else {
                    // A shader that will not compile is a graph-visible
                    // outcome. Never a dispatch quietly skipped and reported
                    // as successful compute.
                    dev.mark_pipeline_ready(pipe, false);
                    dev.fail(slot, gw::REASON_BAD_PROGRAM, (-s) as u32);
                }
            }

            Await::Ticket => {
                if dev.fence(slot).is_some_and(gw::FenceSlot::undecided) {
                    // The page may have done it, but whether it counts is not
                    // known before what it waits for has ended.
                    continue;
                }
                let s = host_gpu_service_poll_submit(u32::from(slot));
                if s == BACKEND_PENDING {
                    continue;
                }
                *entry = Await::Idle;
                host_gpu_service_release_ticket(u32::from(slot));
                if s == BACKEND_DONE {
                    // Conservative queue completion, not a per-submit GPU
                    // timestamp: `gpu_nanos` stays zero and the outcome flags
                    // itself queue-timed rather than passing off a CPU reading.
                    dev.complete(slot, 0);
                } else {
                    dev.fail(slot, gw::REASON_DEVICE_LOST, (-s) as u32);
                }
            }

            Await::Readback(resource, offset, remaining) => {
                let owed = dev.result_outstanding(slot);
                if owed == 0 {
                    *entry = Await::Idle;
                    dev.complete(slot, 0);
                    continue;
                }
                // A whole stage of them or none: a ring too full for one has
                // outcomes the channel has not taken, and the consumer's next
                // read brings this module back.
                let want = (remaining as usize).min(rb.len());
                if dev.max_result_chunk() < want {
                    more = true;
                    continue;
                }
                let sent = offset;
                let got = host_gpu_service_readback(
                    u32::from(slot),
                    resource as u32,
                    sent as u32,
                    rb.as_mut_ptr(),
                    want as u32,
                    remaining,
                );
                if got == abi::answer::RETRY {
                    // Still mapping. Nothing is lost by waiting a step.
                    continue;
                }
                if got < 0 {
                    *entry = Await::Idle;
                    dev.fail(slot, gw::REASON_TIMEOUT, 0);
                    continue;
                }
                let n = got as usize;
                if !dev.push_result(slot, sent, &rb[..n]) {
                    // The bytes stay owed; dropping them would be
                    // indistinguishable from work that never ran.
                    more = true;
                    continue;
                }
                let left = remaining - n as u32;
                if left == 0 {
                    *entry = Await::Idle;
                    dev.complete(slot, 0);
                } else {
                    *entry = Await::Readback(resource, sent + n as u64, left);
                    more = true;
                }
            }
        }
    }
    more
}

/// Destroy at the page every resource and pipeline the core has let go of: one
/// whose destroy or release found nothing using it, or whose last user has
/// ended since. The core gives its slot to no other until it is taken here, so
/// the page never has two objects in one slot.
///
/// # Safety
/// Called from the step with the backend acquired.
unsafe fn destroy_freed(dev: &mut gw::GpuDevice<'_>) {
    while let Some(slot) = dev.take_freed() {
        host_gpu_service_destroy(u32::from(slot));
    }
    while let Some(slot) = dev.take_freed_pipeline() {
        host_gpu_service_release_pipeline(u32::from(slot));
    }
}

/// The byte buffers a translation writes into, each borrowed for one record.
struct Buffers<'b> {
    pack_buf: &'b mut [u8],
    exec_buf: &'b mut [u8],
    list_buf: &'b mut [u8],
}

/// Hand one admitted request to the backend. Answers whether admission may
/// continue past this record.
///
/// # Safety
/// Called from the step; every slice borrows a live buffer.
unsafe fn translate(
    dev: &mut gw::GpuDevice<'_>,
    awaiting: &mut [Await],
    pack: &mut gw::PackCursor,
    bufs: Buffers<'_>,
    record: &[u8],
    work: gw::Work,
) -> bool {
    let Buffers {
        pack_buf,
        exec_buf,
        list_buf,
    } = bufs;
    // A fence slot is reused as soon as it is released. A frame cancelled
    // while its export waited for it leaves that wait under the slot, where
    // the next fence would be taken for the export.
    if let Some(a) = work
        .fence()
        .and_then(|fence| awaiting.get_mut(fence as usize))
    {
        *a = Await::Idle;
    }
    match work {
        gw::Work::None => true,

        gw::Work::CreateBuffer { fence, slot } | gw::Work::CreateTexture { fence, slot } => {
            // The kind comes from the slot the core filled, not from which arm
            // matched: a texture has to become a texture, because a buffer can
            // be neither a render attachment nor sampled.
            let Some(r) = dev.resource(slot) else {
                dev.fail(fence, gw::REASON_BAD_HANDLE, slot as u32);
                return true;
            };
            let (size, usage, kind) = (r.size, r.usage, r.kind);
            let desc = encode::texture_desc(r).encode();
            dev.mark_running(fence);
            let rc = if kind == gw::KIND_TEXTURE {
                host_gpu_service_create_texture(slot as u32, desc.as_ptr(), desc.len() as u32)
            } else {
                host_gpu_service_create_buffer(slot as u32, size as u32, usage)
            };
            if rc < 0 {
                dev.fail(fence, gw::REASON_RESOURCE_EXHAUSTED, size as u32);
            } else {
                dev.complete(fence, 0);
            }
            true
        }

        gw::Work::CreateSampler { fence, slot, desc } => {
            // A sampler is its descriptor; the backend materialises it now,
            // and its lifetime is the resource slot's like any other object.
            let bytes = desc.encode();
            dev.mark_running(fence);
            if host_gpu_service_create_sampler(slot as u32, bytes.as_ptr(), bytes.len() as u32) < 0
            {
                dev.fail(fence, gw::REASON_RESOURCE_EXHAUSTED, 0);
            } else {
                dev.complete(fence, 0);
            }
            true
        }

        gw::Work::LoadItemList {
            fence,
            slot,
            chunk_offset,
            payload_offset,
            chunk_len,
        } => {
            let Some(src) = record.get(payload_offset..payload_offset + chunk_len) else {
                dev.fail(fence, gw::REASON_MALFORMED, 0);
                return true;
            };
            // The list's bytes are this provider's to hold, exactly as a
            // program pack's are; the core holds what they reach.
            let start = chunk_offset as usize;
            let end = start + chunk_len;
            let base = slot as usize * LIST_BYTES;
            if slot as usize >= MAX_LISTS || end > LIST_BYTES {
                dev.fail(fence, gw::REASON_RESOURCE_EXHAUSTED, LIST_BYTES as u32);
                return true;
            }
            list_buf[base + start..base + end].copy_from_slice(src);
            dev.mark_running(fence);
            if dev.list_outstanding(slot) != 0 {
                dev.complete(fence, 0);
                return true;
            }
            // Every declared byte is in. Nothing is executable until the
            // core has validated the whole, and a list that fails is retired
            // with no prefix of it exposed.
            let declared = dev.list(slot).map_or(0, |l| l.declared) as usize;
            match dev.finish_item_list(slot, &list_buf[base..base + declared.min(LIST_BYTES)]) {
                Ok(()) => dev.complete(fence, 0),
                Err((reason, detail)) => dev.fail(fence, reason, detail),
            }
            true
        }

        gw::Work::ReleaseItemList { fence, .. } => {
            // A list is expanded where it executes, so the backend holds
            // nothing for it; the stripe is overwritten by the slot's next
            // occupant before that occupant can be executed. It may have been
            // the last user of a resource, whose slot the next request can
            // need.
            dev.mark_running(fence);
            destroy_freed(dev);
            dev.complete(fence, 0);
            true
        }

        gw::Work::DestroyResource { fence, .. } | gw::Work::ReleasePipeline { fence, .. } => {
            // Answered at once. A resource or pipeline that work under way
            // still uses goes at the page when the last of that work has
            // ended.
            dev.mark_running(fence);
            destroy_freed(dev);
            dev.complete(fence, 0);
            true
        }

        gw::Work::LoadProgram {
            fence,
            slot,
            chunk_offset,
            payload_offset,
            chunk_len,
        } => {
            let Some(bytes) = record.get(payload_offset..payload_offset + chunk_len) else {
                dev.fail(fence, gw::REASON_MALFORMED, 0);
                return true;
            };
            let declared = dev.program(slot).map_or(0, |p| p.declared) as usize;
            // Validated by the shared core before a byte of it reaches a
            // shader compiler.
            if gw::absorb_pack_chunk(dev, pack, pack_buf, fence, slot, chunk_offset, bytes)
                != gw::PackChunk::Loaded
            {
                return true;
            }
            let Ok(p) = gw::decode(&pack_buf[..declared.min(pack_buf.len())]) else {
                dev.fail(fence, gw::REASON_BAD_PROGRAM, 0);
                return true;
            };
            let art = p.artifact();
            let entry = p.entry();
            dev.mark_running(fence);
            if host_gpu_service_program(
                slot as u32,
                art.as_ptr(),
                art.len() as u32,
                entry.as_ptr(),
                entry.len() as u32,
            ) < 0
            {
                dev.fail(fence, gw::REASON_BAD_PROGRAM, 0);
            } else {
                dev.complete(fence, 0);
            }
            true
        }

        gw::Work::CreatePipeline {
            fence,
            slot,
            program,
        } => {
            dev.mark_running(fence);
            // The pipeline kind and its state blob are read back out of the
            // record. The core validated both and does not carry the state
            // forward, because only a backend has any use for it.
            let payload = &record[gw::HEADER_LEN..];
            let kind = gw::get_u8(payload, 8).unwrap_or(gw::QUEUE_COMPUTE);
            let rc = if kind == gw::QUEUE_RASTER {
                let len = abi::wire::le::u32_at(payload, 12).unwrap_or(0) as usize;
                let state = payload.get(16..16 + len).unwrap_or(&[]);
                host_gpu_service_raster_pipeline(
                    slot as u32,
                    program as u32,
                    state.as_ptr(),
                    state.len() as u32,
                )
            } else {
                host_gpu_service_pipeline(slot as u32, program as u32)
            };
            if rc < 0 {
                dev.mark_pipeline_ready(slot, false);
                dev.fail(fence, gw::REASON_BAD_HANDLE, program as u32);
            } else {
                // Compilation is asynchronous; the fence stays open until the
                // backend says which way it went.
                awaiting[fence as usize] = Await::Pipeline(slot);
            }
            true
        }

        gw::Work::ReleaseProgram { fence, slot } => {
            dev.mark_running(fence);
            host_gpu_service_release_program(slot as u32);
            dev.complete(fence, 0);
            true
        }

        gw::Work::Upload {
            fence,
            resource,
            offset,
            payload_offset,
            len,
        } => {
            let Some(bytes) = record.get(payload_offset..payload_offset + len as usize) else {
                dev.fail(fence, gw::REASON_MALFORMED, 0);
                return true;
            };
            dev.mark_running(fence);
            if host_gpu_service_upload(resource as u32, offset as u32, bytes.as_ptr(), len) < 0 {
                dev.fail(fence, gw::REASON_BAD_HANDLE, resource as u32);
            } else {
                dev.complete(fence, 0);
            }
            true
        }

        gw::Work::Readback {
            fence,
            resource,
            offset,
            len,
        } => {
            dev.mark_running(fence);
            // The page copies the bytes now, so they are those that every
            // request before this one left and none after it touched. They
            // are fetched once it has them.
            let begun = host_gpu_service_readback(
                fence as u32,
                resource as u32,
                offset as u32,
                core::ptr::null_mut(),
                0,
                len,
            );
            if begun == abi::answer::RETRY {
                awaiting[fence as usize] = Await::Readback(resource, offset, len);
            } else {
                dev.fail(fence, gw::REASON_DEVICE_LOST, 0);
            }
            true
        }

        gw::Work::Submit {
            fence,
            items_offset,
            items_len,
            ..
        } => {
            if dev.fence(fence).is_none_or(|f| f.wait_outcome != 0) {
                // What it waits for has ended and did not complete, so it is
                // not to run: `advance` ends it.
                return true;
            }
            // The page has it before what it waits for has ended: its one
            // queue keeps the order, and a wait for the answer would cost each
            // stage of a pipeline a round trip. `poll_backend` ends it after
            // those, and by how they ended.
            let end = items_offset.saturating_add(items_len).min(record.len());
            let items = &record[items_offset.min(end)..end];
            let encoder = encode::Encoder {
                dev: &*dev,
                owner: OWNER,
                lists: list_buf,
                list_stride: LIST_BYTES,
            };
            match encoder.encode(exec_buf, items) {
                Some(n) => {
                    dev.mark_running(fence);
                    if host_gpu_service_submit(fence as u32, exec_buf.as_ptr(), n as u32) < 0 {
                        dev.fail(fence, gw::REASON_DEVICE_LOST, 0);
                    } else {
                        awaiting[fence as usize] = Await::Ticket;
                    }
                }
                None => dev.fail(fence, gw::REASON_OVERSIZE, items_len as u32),
            }
            true
        }

        gw::Work::Drain { .. } => true,

        gw::Work::Cancel { fence, .. } => {
            // No preemption is advertised, so there is nothing to ask WebGPU
            // for. The disposition the core already reported is the truth.
            dev.mark_running(fence);
            dev.complete(fence, 0);
            true
        }

        gw::Work::Reset { .. } => {
            // The core has already terminated every other outstanding request
            // and retired every handle. The device itself is reset from the
            // ready loop, like a drain. Admission stops at this record:
            // anything after it belongs to the new epoch and must wait for
            // the replacement device rather than reach the one being reset.
            false
        }

        gw::Work::ExportSurface { fence, slot } => {
            // Forwarded from the ready pass once the render it waits on has
            // completed and the frames before it have gone or ended.
            awaiting[fence as usize] = Await::Export(slot);
            true
        }
    }
}

/// Hand one ready export to the sink: lodge its lease with the page device,
/// queue its frame record and its set for `scan_out`, and complete its fence.
///
/// # Safety
/// Called from the step with a live device.
unsafe fn forward(st: &mut GpuComputeState, dev: &mut gw::GpuDevice<'_>, fence: u16, slot: u16) {
    let Some(s) = dev.surface(slot).copied() else {
        dev.fail(fence, gw::REASON_BAD_HANDLE, 0);
        return;
    };
    let Ok(offset) = u32::try_from(s.offset) else {
        dev.fail(fence, gw::REASON_BAD_RANGE, 0);
        return;
    };
    let (resource, mip, layer) = match s.source {
        gw::FrameSource::Buffer => (s.resource, 0, 0),
        gw::FrameSource::Image { mip, layer } => (s.resource, u32::from(mip), layer),
        // The display judges every frame, so it is sent this one too.
        gw::FrameSource::TextureBytes | gw::FrameSource::LargerThanImage => (gw::NO_SLOT, 0, 0),
    };
    let Some(frame) = dev.forward_surface(slot) else {
        dev.fail(fence, gw::REASON_BAD_HANDLE, 0);
        return;
    };
    st.scan_len = 0;
    let bytes = frame.iter().chain(dev.surface_set(slot));
    for (to, from) in st.scan_frame.iter_mut().zip(bytes) {
        *to = *from;
        st.scan_len += 1;
    }
    st.scan_sent = 0;
    let lease = dev.lease_for(slot);
    if host_gpu_service_lease(
        lease as u32,
        (lease >> 32) as u32,
        u32::from(resource),
        offset,
        mip,
        layer,
    ) < 0
    {
        // Forwarded in the core's books already; the sink will find no lease
        // and answer dropped, which retires it the ordinary way.
        dev.fail(fence, gw::REASON_DEVICE_LOST, 0);
    } else {
        dev.complete(fence, 0);
    }
    st.scan_pending = true;
    flush_scanout(st);
}

/// Write what `scan_out` takes of what is left of the pending frame.
///
/// # Safety
/// Called from the step.
unsafe fn flush_scanout(st: &mut GpuComputeState) {
    if !st.scan_pending || st.scan_out < 0 {
        return;
    }
    let left = usize::from(st.scan_sent)..usize::from(st.scan_len);
    let n = give(st.scan_out, st.scan_frame.get(left).unwrap_or(&[]));
    if n > 0 {
        st.scan_sent = st.scan_sent.saturating_add(n as u16);
    }
    if st.scan_sent >= st.scan_len {
        st.scan_pending = false;
        st.scan_sent = 0;
    }
}

/// Take every whole outcome the sink has sent and hand it to the broker.
///
/// # Safety
/// Called from the step with a live device.
unsafe fn take_scanout_outcomes(st: &mut GpuComputeState, dev: &mut gw::GpuDevice<'_>) {
    if st.scan_in < 0 {
        return;
    }
    loop {
        let got = st.scan_got as usize;
        let room = gw::video_scanout::OUTCOME_LEN - got;
        let n = (sys().channel_read)(st.scan_in, st.scan_outcome.as_mut_ptr().add(got), room);
        if n <= 0 {
            return;
        }
        st.scan_got += n as u8;
        if (st.scan_got as usize) < gw::video_scanout::OUTCOME_LEN {
            continue;
        }
        st.scan_got = 0;
        // The page forgets a lease only once the broker has taken its
        // outcome: a stray answer names nothing the page should drop.
        if dev.scanout_outcome(&st.scan_outcome).is_some() {
            if let Some(o) = gw::video_scanout::Outcome::decode(&st.scan_outcome) {
                host_gpu_service_lease_end(o.lease as u32, (o.lease >> 32) as u32);
            }
        }
    }
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes, `syscalls` the kernel's syscall table, and `params`
/// the config TLV blob of `params_len` bytes (may be null when it is empty).
#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
#[cfg_attr(not(feature = "host-test"), link_section = ".text.module_new")]
pub unsafe extern "C" fn module_new(
    in_chan: i32,
    out_chan: i32,
    _ctrl_chan: i32,
    params: *const u8,
    params_len: usize,
    state: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    if state.is_null() || syscalls.is_null() {
        return abi::answer::INVALID;
    }
    if state_size < core::mem::size_of::<State>() {
        return abi::answer::NO_MEMORY;
    }
    // SAFETY: the caller's contract: `params` is `params_len` readable bytes
    // when it is not null. The provider is built on the heap the module's
    // arena sized, once, before any step.
    unsafe {
        SYSCALLS = syscalls as *const SyscallTable;
        let table = &*SYSCALLS;
        let provider = alloc_state(
            in_chan,
            out_chan,
            dev_channel_port(table, 1, 1),
            dev_channel_port(table, 0, 1),
        );
        if provider.is_null() {
            return abi::answer::NO_MEMORY;
        }
        let is_tlv =
            !params.is_null() && params_len >= 4 && *params == 0xFE && *params.add(1) == 0x01;
        if is_tlv {
            params_def::parse_tlv(&mut *provider, params, params_len);
        } else {
            params_def::set_defaults(&mut *provider);
        }
        core::ptr::write(state as *mut State, State { provider });
    }
    0
}

fluxor_rt::wasm_entry!();
