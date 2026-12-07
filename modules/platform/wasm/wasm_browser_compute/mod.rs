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
//! ## Asynchrony
//!
//! Nothing here blocks. Adapter acquisition, pipeline compilation, submission
//! completion and buffer mapping are all polled across steps, because a
//! cooperative step has no room to wait for a driver — and because a
//! synchronous pipeline create would stall the shared device's whole timeline
//! behind one compile.

#![no_std]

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
const MAX_SURFACES: usize = 2;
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
/// Readback bytes staged from the backend per step.
const RB_BUF: usize = 64 * 1024;

const OWNER: u16 = 0;

// Backend poll answers, mirroring `SVC_PENDING` / `SVC_DONE` in host_shims.js.
const BACKEND_PENDING: i32 = 0;
const BACKEND_DONE: i32 = 1;

extern "C" {
    fn host_gpu_service_init() -> i32;
    /// Write [`exec::FACT_LEN`] bytes of adapter facts. 0, or <0 with no device.
    fn host_gpu_service_facts(out_ptr: *mut u8) -> i32;
    fn host_gpu_service_create_buffer(slot: u32, size: u32, usage: u32) -> i32;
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
    fn host_gpu_service_readback(
        ticket: u32,
        slot: u32,
        offset: u32,
        out_ptr: *mut u8,
        len: u32,
    ) -> i32;
    fn host_gpu_service_drain(ticket: u32) -> i32;
    /// Destroy the page device and advance the epoch. 0, or <0 with no device.
    fn host_gpu_service_reset() -> i32;
    fn host_gpu_service_epoch() -> u32;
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
}

#[repr(C)]
pub(crate) struct GpuComputeState {
    in_chan: i32,
    out_chan: i32,
    live: bool,
    unavailable: bool,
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
    fence_refs: *mut gw::FenceRef,
    plan: *mut gw::PlanEntry,
    lists: *mut gw::ItemListSlot,
    list_refs: *mut gw::ListRef,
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
unsafe fn alloc_state(in_chan: i32, out_chan: i32) -> *mut GpuComputeState {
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
            live: false,
            unavailable: false,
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
            fence_refs,
            plan,
            lists,
            list_refs,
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

#[no_mangle]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    // SAFETY: single-threaded module step; `state` holds the provider
    // `module_new` built, and every buffer below was allocated in
    // `alloc_state` at exactly the length it is reconstituted with.
    unsafe {
        let st = &mut *(*(state as *mut State)).provider;
        if st.in_chan < 0 {
            return StepReturn::Continue;
        }
        if st.unavailable {
            refuse(st);
            return StepReturn::Continue;
        }
        if !st.live && !acquire(st) {
            return StepReturn::Continue;
        }
        step(st);
        StepReturn::Continue
    }
}

/// Answer every request with a rejection, because no device will open here.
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

/// Open the shared device and read its facts. Answers whether work can start.
///
/// # Safety
/// Called only from the step, with `st` valid.
unsafe fn acquire(st: &mut GpuComputeState) -> bool {
    // `init` starts acquisition when the page holds no device and answers its
    // progress while one is pending, so the same call opens the first device
    // and every replacement after a loss or a reset.
    let status = host_gpu_service_init();
    if status < 0 {
        st.unavailable = true;
        return false;
    }
    if status != 0 {
        // Still acquiring. `0` is the backend's READY; anything positive is
        // pending, matching the other browser shims' three-state init.
        st.backend_epoch = 1;
        return false;
    }
    let mut facts = [0u8; exec::FACT_LEN];
    if host_gpu_service_facts(facts.as_mut_ptr()) < 0 {
        st.backend_epoch = 1;
        return false;
    }
    st.limits = encode::limits_from(&facts, LIST_BYTES as u32);
    st.backend_epoch = host_gpu_service_epoch();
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
    let ring = core::slice::from_raw_parts_mut(st.ring, RING_BYTES);
    let pack_buf = core::slice::from_raw_parts_mut(st.pack_buf, PACK_BUF);
    let out_buf = core::slice::from_raw_parts_mut(st.out_buf, gw::MAX_RECORD);
    let exec_buf = core::slice::from_raw_parts_mut(st.exec_buf, EXEC_BUF);
    let rb_buf = core::slice::from_raw_parts_mut(st.rb_buf, RB_BUF);
    let list_buf = core::slice::from_raw_parts_mut(st.list_buf, MAX_LISTS * LIST_BYTES);
    let awaiting = core::slice::from_raw_parts_mut(st.awaiting, MAX_FENCES);

    let mut dev = gw::GpuDevice::restore(
        gw::GpuTables {
            resources: core::slice::from_raw_parts_mut(st.resources, MAX_RESOURCES),
            views: core::slice::from_raw_parts_mut(st.views, MAX_VIEWS),
            programs: core::slice::from_raw_parts_mut(st.programs, MAX_PROGRAMS),
            pipelines: core::slice::from_raw_parts_mut(st.pipelines, MAX_PIPELINES),
            fences: core::slice::from_raw_parts_mut(st.fences, MAX_FENCES),
            surfaces: core::slice::from_raw_parts_mut(st.surfaces, MAX_SURFACES),
            outcomes: ring,
            fence_refs: core::slice::from_raw_parts_mut(st.fence_refs, FENCE_REFS),
            plan: core::slice::from_raw_parts_mut(st.plan, REFS_PER_FENCE),
            lists: core::slice::from_raw_parts_mut(st.lists, MAX_LISTS),
            list_refs: core::slice::from_raw_parts_mut(st.list_refs, LIST_REFS),
            catalogue: &[],
        },
        st.limits,
        gw::BACKEND_WEBGPU,
        1,
        st.saved,
    );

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
    }

    let out_chan = st.out_chan;
    let mut write = |bytes: &[u8]| -> i32 {
        if out_chan < 0 {
            return abi::answer::BAD_HANDLE;
        }
        (sys().channel_write)(out_chan, bytes.as_ptr(), bytes.len())
    };

    poll_backend(&mut dev, awaiting, rb_buf);
    gw::flush_outcomes(&mut dev, out_buf, &mut st.out, &mut write);

    if device_lost {
        // Nothing may be admitted against the dead backend. Commands remain
        // in the channel until `acquire` has opened the replacement device;
        // accepting them here would create contract handles for objects the
        // host can no longer create.
        st.saved = dev.save();
        return;
    }

    while !st.faulted && (st.cmd_len as usize) < CMD_BUF {
        let room = CMD_BUF - st.cmd_len as usize;
        let n = (sys().channel_read)(st.in_chan, cmd.as_mut_ptr().add(st.cmd_len as usize), room);
        if n <= 0 {
            break;
        }
        st.cmd_len += n as u32;
    }

    let pack = &mut st.pack;
    let faulted = &mut st.faulted;
    gw::pump_admit(
        &mut dev,
        OWNER,
        cmd,
        &mut st.cmd_len,
        faulted,
        |dev, record, work| {
            let bufs = Buffers {
                pack_buf: &mut *pack_buf,
                exec_buf: &mut *exec_buf,
                list_buf: &mut *list_buf,
            };
            translate(dev, awaiting, pack, bufs, record, work)
        },
    );

    dev.advance();
    while let Some(fence) = dev.next_ready() {
        dev.mark_running(fence);
        let op = dev.fence(fence).map_or(0, |f| f.op);
        if op == gw::OP_DRAIN {
            awaiting[fence as usize] = Await::Ticket;
            host_gpu_service_drain(fence as u32);
        } else if op == gw::OP_RESET {
            // Destroying the page device is the reset: every object made from
            // it is gone, the host's epoch advances and every other consumer
            // of the device is told. The core has already ended this side's
            // epoch, so the host's advance is taken as seen rather than
            // reported as a second loss, and the next step reacquires.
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

    poll_backend(&mut dev, awaiting, rb_buf);
    gw::flush_outcomes(&mut dev, out_buf, &mut st.out, &mut write);
    // Saved last: draining is what advances the ring's cursor, and a save
    // taken before it would roll that cursor back and re-emit every record.
    st.saved = dev.save();
}

/// Ask the backend about everything outstanding and settle what has finished.
///
/// # Safety
/// Called from the step with a live device and the backend acquired.
unsafe fn poll_backend(dev: &mut gw::GpuDevice<'_>, awaiting: &mut [Await], rb: &mut [u8]) {
    for (slot, entry) in awaiting.iter_mut().enumerate() {
        match *entry {
            Await::Idle => {}

            Await::Pipeline(pipe) => {
                let s = host_gpu_service_poll_pipeline(pipe as u32);
                if s == BACKEND_PENDING {
                    continue;
                }
                *entry = Await::Idle;
                if s == BACKEND_DONE {
                    dev.mark_pipeline_ready(pipe, true);
                    dev.complete(slot as u16, 0);
                } else {
                    // A shader that will not compile is a graph-visible
                    // outcome. Never a dispatch quietly skipped and reported
                    // as successful compute.
                    dev.mark_pipeline_ready(pipe, false);
                    dev.fail(slot as u16, gw::REASON_BAD_PROGRAM, (-s) as u32);
                }
            }

            Await::Ticket => {
                let s = host_gpu_service_poll_submit(slot as u32);
                if s == BACKEND_PENDING {
                    continue;
                }
                *entry = Await::Idle;
                host_gpu_service_release_ticket(slot as u32);
                if s == BACKEND_DONE {
                    // Conservative queue completion, not a per-submit GPU
                    // timestamp: `gpu_nanos` stays zero and the outcome flags
                    // itself queue-timed rather than passing off a CPU reading.
                    dev.complete(slot as u16, 0);
                } else {
                    dev.fail(slot as u16, gw::REASON_DEVICE_LOST, (-s) as u32);
                }
            }

            Await::Readback(resource, offset, remaining) => {
                let owed = dev.result_outstanding(slot as u16);
                if owed == 0 {
                    *entry = Await::Idle;
                    dev.complete(slot as u16, 0);
                    continue;
                }
                // Sized to what the ring will take now: reading a window the
                // ring cannot hold would map the same bytes again next step
                // and never place them.
                let room = dev.max_result_chunk();
                if room == 0 {
                    continue;
                }
                let want = (remaining as usize).min(rb.len()).min(room);
                let sent = offset;
                let got = host_gpu_service_readback(
                    slot as u32,
                    resource as u32,
                    sent as u32,
                    rb.as_mut_ptr(),
                    want as u32,
                );
                if got == abi::answer::RETRY {
                    // Still mapping. Nothing is lost by waiting a step.
                    continue;
                }
                if got < 0 {
                    *entry = Await::Idle;
                    dev.fail(slot as u16, gw::REASON_TIMEOUT, 0);
                    continue;
                }
                let n = got as usize;
                if !dev.push_result(slot as u16, sent, &rb[..n]) {
                    // The outcome ring is full. The bytes stay owed and the
                    // same window is re-read next step; dropping them would be
                    // indistinguishable from work that never ran.
                    continue;
                }
                let left = remaining - n as u32;
                if left == 0 {
                    *entry = Await::Idle;
                    dev.complete(slot as u16, 0);
                } else {
                    *entry = Await::Readback(resource, sent + n as u64, left);
                }
            }
        }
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
            // occupant before that occupant can be executed.
            dev.mark_running(fence);
            dev.complete(fence, 0);
            true
        }

        gw::Work::DestroyResource { fence, slot } => {
            dev.mark_running(fence);
            if dev.resource_free_pending(slot) || dev.resource(slot).is_none_or(|r| !r.live) {
                host_gpu_service_destroy(slot as u32);
            }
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

        gw::Work::ReleasePipeline { fence, slot } => {
            dev.mark_running(fence);
            host_gpu_service_release_pipeline(slot as u32);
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
            awaiting[fence as usize] = Await::Readback(resource, offset, len);
            true
        }

        gw::Work::Submit {
            fence,
            items_offset,
            items_len,
            ..
        } => {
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

        gw::Work::ExportSurface { fence, .. } => {
            // Neither a shared surface nor the presentation hand-off is
            // advertised, so admission refuses an export before it gets
            // here; failing loudly beats a lease nothing can honour.
            dev.fail(
                fence,
                gw::REASON_UNSUPPORTED_FEATURE,
                gw::FEATURE_PRESENT_HANDOFF,
            );
            true
        }
    }
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes and `syscalls` the kernel's syscall table.
#[no_mangle]
#[link_section = ".text.module_new"]
pub unsafe extern "C" fn module_new(
    in_chan: i32,
    out_chan: i32,
    _ctrl_chan: i32,
    _params: *const u8,
    _params_len: usize,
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
    // SAFETY: the caller's contract; the provider is built on the heap the
    // module's arena sized, once, before any step.
    unsafe {
        SYSCALLS = syscalls as *const SyscallTable;
        let provider = alloc_state(in_chan, out_chan);
        if provider.is_null() {
            return abi::answer::NO_MEMORY;
        }
        core::ptr::write(state as *mut State, State { provider });
    }
    0
}

fluxor_rt::wasm_entry!();
