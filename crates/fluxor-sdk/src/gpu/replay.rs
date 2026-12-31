// gpu_replay_core — a GPU provider with no GPU.
//
// It executes the whole contract — admission, handles, views, sealing,
// residency, dependencies, fences, candidate commit, cancellation, epochs —
// against a plain byte arena, and it does not pretend to run shaders. That is
// the point twice over:
//
//   - **As an oracle.** Every backend is held to the same lifetime corpus.
//     Running that corpus somewhere with no driver, no adapter and no
//     asynchronous callbacks means a failure is a contract bug, not a
//     hardware one.
//   - **As a composition.** A graph wired to this provider builds and runs on
//     every target, including ones with no GPU at all, so a consumer can
//     develop and regression-test its request/result lifecycle before any
//     silicon exists.
//
// ## What a replay kernel computes
//
// A fixture transformation, declared as such: each dispatch adds a per-program
// constant — the first byte of the pack's identity digest — to every byte it
// copies from its read binding to its write binding.
//
// Chosen because it is the weakest thing that still proves the data path.
// It is deterministic, it is order-sensitive (two chained kernels give
// `input + k1 + k2`, so a dependency honoured out of order produces a
// different answer), and a CPU oracle for it is one line. What it is NOT is
// evidence that any GPU computed anything: `TARGET_REPLAY` artifacts run
// nowhere else, and computational evidence comes from native kernels on real
// devices.
//
// Pure logic over caller-owned storage: no allocation, no clock, no syscall.
// `no_std`.
//
// Mount alongside `sdk/wire/gpu_wire.rs`, `sdk/cores/gpu_pack.rs`,
// `sdk/cores/gpu_device.rs` and `sdk/crypto/sha256.rs`.

/// Arena granularity. A resource takes a contiguous run of whole blocks, so
/// the allocator is a bitmap first-fit rather than a bump pointer — a bump
/// arena cannot honour `destroy`, and a provider that never reclaims turns
/// every long-running graph into a leak.
use super::*;

pub const BLOCK_BYTES: usize = 4096;

/// Byte storage behind the device's resources.
///
/// Split from [`GpuDevice`] rather than folded into it because it is the one
/// part a real backend replaces: wgpu owns `wgpu::Buffer`s, WebGPU owns
/// `GPUBuffer`s, a direct driver owns arena offsets. Everything else in this
/// file is the same work those backends do around their own storage.
pub struct ReplayStore<'a> {
    pub bytes: &'a mut [u8],
    /// One entry per device resource slot: first block, or `NO_BLOCK`.
    pub first_block: &'a mut [u32],
    pub block_count: &'a mut [u32],
    /// One bit per block; `true` is allocated.
    pub used: &'a mut [bool],
    /// Retained item lists: one equal stripe per device list slot.
    pub list_bytes: &'a mut [u8],
    /// Bytes of each finished list; 0 while a list is unloaded or loading.
    pub list_len: &'a mut [u32],
}

/// "No allocation" for a resource slot.
pub const NO_BLOCK: u32 = u32::MAX;

impl<'a> ReplayStore<'a> {
    /// Build a store over caller-owned storage.
    ///
    /// `bytes` is truncated to a whole number of blocks; `used` must have one
    /// entry per block, and `first_block`/`block_count` one per resource slot.
    #[must_use]
    pub fn new(
        bytes: &'a mut [u8],
        first_block: &'a mut [u32],
        block_count: &'a mut [u32],
        used: &'a mut [bool],
    ) -> Option<Self> {
        if bytes.len() / BLOCK_BYTES != used.len() || first_block.len() != block_count.len() {
            return None;
        }
        first_block.fill(NO_BLOCK);
        block_count.fill(0);
        used.fill(false);
        Some(Self {
            bytes,
            first_block,
            block_count,
            used,
            list_bytes: &mut [],
            list_len: &mut [],
        })
    }

    /// Rebuild a store over bookkeeping that already describes live
    /// allocations — the counterpart to [`Self::new`] for a provider whose
    /// borrowed slices are reconstituted each step. Clears nothing.
    #[must_use]
    pub fn restore(
        bytes: &'a mut [u8],
        first_block: &'a mut [u32],
        block_count: &'a mut [u32],
        used: &'a mut [bool],
    ) -> Option<Self> {
        if bytes.len() / BLOCK_BYTES != used.len() || first_block.len() != block_count.len() {
            return None;
        }
        Some(Self {
            bytes,
            first_block,
            block_count,
            used,
            list_bytes: &mut [],
            list_len: &mut [],
        })
    }

    /// Give the store room for retained item lists: `lens` has one entry per
    /// device list slot, and `bytes` one equal stripe per slot. Clears
    /// nothing, so it serves a fresh store (zeroed `lens`) and a restored one
    /// alike.
    #[must_use]
    pub fn with_lists(mut self, bytes: &'a mut [u8], lens: &'a mut [u32]) -> Option<Self> {
        if lens.is_empty() || !bytes.len().is_multiple_of(lens.len()) {
            return None;
        }
        self.list_bytes = bytes;
        self.list_len = lens;
        Some(self)
    }

    /// Bytes one list may hold.
    #[must_use]
    pub fn list_stride(&self) -> usize {
        if self.list_len.is_empty() {
            return 0;
        }
        self.list_bytes
            .len()
            .checked_div(self.list_len.len())
            .unwrap_or(0)
    }

    /// Append one chunk of list `slot` at `offset`.
    pub fn list_write(&mut self, slot: u16, offset: u32, src: &[u8]) -> bool {
        let stride = self.list_stride();
        let idx = slot as usize;
        let end = offset as usize + src.len();
        if idx >= self.list_len.len() || end > stride {
            return false;
        }
        let base = idx * stride;
        self.list_bytes[base + offset as usize..base + end].copy_from_slice(src);
        true
    }

    /// The first `len` bytes of list `slot`, finished or not.
    #[must_use]
    pub fn list_raw(&self, slot: u16, len: usize) -> Option<&[u8]> {
        let stride = self.list_stride();
        if slot as usize >= self.list_len.len() || len > stride {
            return None;
        }
        let base = slot as usize * stride;
        self.list_bytes.get(base..base + len)
    }

    /// A finished list's bytes.
    #[must_use]
    pub fn list(&self, slot: u16) -> Option<&[u8]> {
        let len = *self.list_len.get(slot as usize)? as usize;
        if len == 0 {
            return None;
        }
        self.list_raw(slot, len)
    }

    /// Mark list `slot` finished at `len` bytes, or unloaded at 0.
    pub fn set_list_len(&mut self, slot: u16, len: u32) {
        if let Some(l) = self.list_len.get_mut(slot as usize) {
            *l = len;
        }
    }

    /// Total bytes the store can hold. A provider publishes this as its
    /// resident-memory fact so admission refuses before allocation can fail.
    #[must_use]
    pub fn capacity(&self) -> u64 {
        (self.used.len() * BLOCK_BYTES) as u64
    }

    /// Bytes currently committed.
    #[must_use]
    pub fn committed(&self) -> u64 {
        (self.used.iter().filter(|u| **u).count() * BLOCK_BYTES) as u64
    }

    /// Reserve contiguous storage for `slot`.
    ///
    /// Answers false when no run of blocks is long enough. That can happen
    /// with bytes still free — fragmentation is a real failure mode, and the
    /// provider reports it as a failed fence rather than hiding it, because a
    /// consumer that cannot fit needs to choose another profile.
    pub fn alloc(&mut self, slot: u16, size: u64) -> bool {
        let idx = slot as usize;
        if idx >= self.first_block.len() || self.first_block[idx] != NO_BLOCK {
            return false;
        }
        if size == 0 {
            // A zero-length allocation is legal to record and impossible to
            // address; keep it out of the arena entirely.
            self.first_block[idx] = NO_BLOCK;
            self.block_count[idx] = 0;
            return true;
        }
        let need = size.div_ceil(BLOCK_BYTES as u64) as usize;
        let total = self.used.len();
        if need > total {
            return false;
        }
        let mut start = 0usize;
        while start + need <= total {
            if let Some(busy) = (start..start + need).find(|b| self.used[*b]) {
                start = busy + 1;
                continue;
            }
            for b in start..start + need {
                self.used[b] = true;
            }
            // Zero on allocation: a fresh buffer must not expose whatever the
            // previous owner left behind.
            let base = start * BLOCK_BYTES;
            self.bytes[base..base + need * BLOCK_BYTES].fill(0);
            self.first_block[idx] = start as u32;
            self.block_count[idx] = need as u32;
            return true;
        }
        false
    }

    /// Release a slot's storage.
    pub fn free(&mut self, slot: u16) {
        let idx = slot as usize;
        if idx >= self.first_block.len() || self.first_block[idx] == NO_BLOCK {
            return;
        }
        let start = self.first_block[idx] as usize;
        for b in start..start + self.block_count[idx] as usize {
            self.used[b] = false;
        }
        self.first_block[idx] = NO_BLOCK;
        self.block_count[idx] = 0;
    }

    /// Release everything — what a device reset does, and the only moment at
    /// which wholesale reclamation is sound.
    pub fn reset(&mut self) {
        self.list_len.fill(0);
        self.first_block.fill(NO_BLOCK);
        self.block_count.fill(0);
        self.used.fill(false);
    }

    /// The byte range `[offset, offset + len)` of `slot`, if it is inside the
    /// slot's allocation.
    pub fn range(&self, slot: u16, offset: u64, len: u64) -> Option<(usize, usize)> {
        let idx = slot as usize;
        let first = *self.first_block.get(idx)?;
        if first == NO_BLOCK {
            return None;
        }
        let cap = self.block_count[idx] as u64 * BLOCK_BYTES as u64;
        let end = offset.checked_add(len)?;
        if end > cap {
            return None;
        }
        let base = first as usize * BLOCK_BYTES;
        Some((base + offset as usize, len as usize))
    }

    /// Read a slot's bytes.
    #[must_use]
    pub fn read(&self, slot: u16, offset: u64, len: u64) -> Option<&[u8]> {
        let (at, n) = self.range(slot, offset, len)?;
        self.bytes.get(at..at + n)
    }

    /// Write into a slot.
    pub fn write(&mut self, slot: u16, offset: u64, src: &[u8]) -> bool {
        let Some((at, n)) = self.range(slot, offset, src.len() as u64) else {
            return false;
        };
        self.bytes[at..at + n].copy_from_slice(src);
        true
    }

    /// The fixture transformation: `dst[i] = src[i] + k`, over ranges that may
    /// belong to the same allocation.
    ///
    /// Copies through a small stack window rather than borrowing both ranges,
    /// because Rust will not hand out two mutable views into one slice and the
    /// alternative — a second buffer sized to the transfer — would put a
    /// megabyte on a cooperative step's stack.
    pub fn transform(&mut self, src: (u16, u64), dst: (u16, u64), len: u64, k: u8) -> bool {
        let Some((sat, _)) = self.range(src.0, src.1, len) else {
            return false;
        };
        let Some((dat, _)) = self.range(dst.0, dst.1, len) else {
            return false;
        };
        let mut window = [0u8; 256];
        let mut done = 0usize;
        let n = len as usize;
        while done < n {
            let chunk = window.len().min(n - done);
            window[..chunk].copy_from_slice(&self.bytes[sat + done..sat + done + chunk]);
            for b in &mut window[..chunk] {
                *b = b.wrapping_add(k);
            }
            self.bytes[dat + done..dat + done + chunk].copy_from_slice(&window[..chunk]);
            done += chunk;
        }
        true
    }
}

// ── The replay provider's profile ───────────────────────────────────────
//
// Table widths and arena size of the provider built on this backend. They
// live beside the backend rather than only inside the module that mounts it
// because the offline packer validates a pack against the device a graph
// would actually get: one definition, so a pack the tooling accepts is a pack
// the provider accepts.
//
// Chosen for a conformance and development provider rather than a production
// device — wide enough to run the whole lifetime corpus and a two-stage
// consumer pipeline, narrow enough that the state fits a module slot on every
// target the provider names.

pub const REPLAY_MAX_RESOURCES: usize = 16;
pub const REPLAY_MAX_VIEWS: usize = 32;
pub const REPLAY_MAX_PROGRAMS: usize = 4;
pub const REPLAY_MAX_PIPELINES: usize = 8;
pub const REPLAY_MAX_FENCES: usize = 32;
pub const REPLAY_MAX_SURFACES: usize = 2;
/// References one fence holds: the contract's guaranteed minimum.
pub const REPLAY_REFS_PER_FENCE: usize = MAX_SUBMISSION_RESOURCES;
pub const REPLAY_MAX_ITEM_LISTS: usize = 4;
/// Bytes one retained list holds; published as `max_item_list_bytes`.
pub const REPLAY_ITEM_LIST_BYTES: usize = 4096;
/// References one retained list holds.
pub const REPLAY_REFS_PER_LIST: usize = MAX_SUBMISSION_RESOURCES;

/// The replay catalogue's generation.
pub const REPLAY_CATALOGUE_GENERATION: u32 = 1;
/// The one operation the replay catalogue publishes: the fixture
/// transformation with constant 1, reading binding 0 and writing binding 1
/// (64-byte storage windows, workgroup 64×1×1). A catalogue program's replay
/// constant is its catalogue id, so the oracle is
/// `replay_expected(input, &[REPLAY_CATALOGUE_ADD_ONE as u8])`.
pub const REPLAY_CATALOGUE_ADD_ONE: u32 = 1;

/// The replay provider's catalogue: whole entries.
pub const REPLAY_CATALOGUE: [u8; CATALOGUE_ENTRY_LEN] = replay_catalogue_entry();

const fn replay_catalogue_entry() -> [u8; CATALOGUE_ENTRY_LEN] {
    const fn put(e: &mut [u8; CATALOGUE_ENTRY_LEN], at: usize, v: u32) {
        let b = v.to_le_bytes();
        e[at] = b[0];
        e[at + 1] = b[1];
        e[at + 2] = b[2];
        e[at + 3] = b[3];
    }
    let mut e = [0u8; CATALOGUE_ENTRY_LEN];
    put(&mut e, CATALOGUE_ID, REPLAY_CATALOGUE_ADD_ONE);
    put(&mut e, CATALOGUE_TARGET, TARGET_CATALOGUE);
    // Kind 0: compute.
    put(&mut e, CATALOGUE_BINDING_COUNT, 2);
    put(&mut e, CATALOGUE_WORKGROUP, 64);
    put(&mut e, CATALOGUE_WORKGROUP + 4, 1);
    put(&mut e, CATALOGUE_WORKGROUP + 8, 1);
    put(&mut e, CATALOGUE_MAX_GRID, 65535);
    let mut i = 0;
    while i < 2 {
        let at = CATALOGUE_BINDINGS + i * CATALOGUE_BINDING_LEN;
        // [slot u16][kind u8][access u8][min_size u32][align u32]
        e[at] = i as u8;
        e[at + 2] = BIND_STORAGE;
        e[at + 3] = if i == 0 {
            BIND_ACCESS_READ
        } else {
            BIND_ACCESS_WRITE
        };
        put(&mut e, at + 4, 64);
        put(&mut e, at + 8, 64);
        i += 1;
    }
    e
}

/// Blocks in the byte arena behind resources. The provider's resident-memory
/// fact, so admission refuses before the block allocator can be asked for
/// bytes that do not exist.
pub const REPLAY_ARENA_BLOCKS: usize = 64;
/// Bytes in that arena.
pub const REPLAY_ARENA_BYTES: usize = REPLAY_ARENA_BLOCKS * BLOCK_BYTES;

/// The device facts a replay provider stands behind.
///
/// Compute and readback, no raster, no presentation, no timestamps — and it
/// says so, rather than advertising what some other backend could do. Reset
/// IS supported, because clearing a byte arena is a verified quiescence in a
/// way a real device reset has to earn.
#[must_use]
pub fn replay_limits(store_bytes: u64) -> DeviceLimits {
    let mut l = DeviceLimits::baseline();
    l.features = FEATURE_COMPUTE
        | FEATURE_READBACK
        | FEATURE_DEVICE_RESET
        | FEATURE_INDIRECT_DISPATCH
        | FEATURE_DYNAMIC_OFFSET
        | FEATURE_TEXTURE_COPY
        | FEATURE_ITEM_LIST
        | FEATURE_MIXED_SUBMIT
        | FEATURE_CATALOGUE;
    // Every uncompressed colour format copies, in the replay layout; nothing
    // samples, renders or stores, because nothing here executes a shader.
    for (id, facts) in l.formats.iter_mut().enumerate() {
        if format_info(id as u32)
            .is_some_and(|i| i.aspect == ASPECT_COLOUR && i.family == FAMILY_NONE)
        {
            *facts = FMT_COPY;
        }
    }
    l.max_item_list_bytes = REPLAY_ITEM_LIST_BYTES as u32;
    l.catalogue_generation = REPLAY_CATALOGUE_GENERATION;
    // The replay layout packs rows tight; any pitch that holds a row will do.
    l.row_pitch_align = 4;
    l.targets = [TARGET_REPLAY, TARGET_CATALOGUE, TARGET_NONE, TARGET_NONE];
    l.max_resident_bytes = store_bytes;
    l.max_alloc_bytes = store_bytes;
    l.max_staging_bytes = 256 * 1024;
    l.max_scratch_bytes = store_bytes;
    l
}

/// What executing one unit of work did.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Executed {
    /// Nothing to do, or the fence was already settled by the device.
    Idle,
    /// The work finished; its fence is terminal.
    Done,
    /// The work could not be carried out and its fence failed with `reason`.
    Failed(u16),
    /// The work is not finished — a readback with bytes still owed. Call
    /// again after draining outcomes.
    Pending,
}

/// Carry out one [`Work`] item against the store.
///
/// `record` is the whole request record the work came from, because upload
/// bytes and submission items live in it; this core copies out of it and
/// never retains it.
pub fn execute(
    dev: &mut GpuDevice<'_>,
    store: &mut ReplayStore<'_>,
    owner: u16,
    record: &[u8],
    work: Work,
) -> Executed {
    // Storage whose last user has ended goes first, so that this work finds
    // the room.
    while let Some(slot) = dev.take_freed() {
        store.free(slot);
    }
    // A pipeline has no storage here: its slot is all there is to give back.
    while dev.take_freed_pipeline().is_some() {}
    match work {
        Work::None => Executed::Idle,

        Work::CreateSampler { fence, .. } => {
            // A sampler is its descriptor, which the device already holds.
            dev.complete(fence, 0);
            Executed::Done
        }

        Work::LoadItemList {
            fence,
            slot,
            chunk_offset,
            payload_offset,
            chunk_len,
        } => load_list_chunk(
            dev,
            store,
            record,
            fence,
            slot,
            chunk_offset,
            payload_offset,
            chunk_len,
        ),

        Work::ReleaseItemList { fence, slot } => {
            store.set_list_len(slot, 0);
            dev.complete(fence, 0);
            Executed::Done
        }

        Work::CreateBuffer { fence, slot } | Work::CreateTexture { fence, slot } => {
            let size = dev.resource(slot).map_or(0, |r| r.size);
            if store.alloc(slot, size) {
                dev.complete(fence, 0);
                Executed::Done
            } else {
                // Fragmentation, not a budget overrun: the device admitted
                // this because the bytes were free, and the honest answer is
                // that they were not contiguous.
                dev.fail(fence, REASON_RESOURCE_EXHAUSTED, size as u32);
                Executed::Failed(REASON_RESOURCE_EXHAUSTED)
            }
        }

        Work::DestroyResource { fence, .. } => {
            // The handle is already retired. Its bytes went above, or go once
            // nothing in flight can still reach them.
            dev.complete(fence, 0);
            Executed::Done
        }

        Work::LoadProgram { fence, .. } => {
            // Chunk assembly belongs to the caller, which owns the buffer the
            // bytes accumulate in; it calls `finish_program` and settles this
            // fence. Reporting `Idle` keeps that responsibility visible
            // instead of quietly completing a load that has not validated.
            let _ = fence;
            Executed::Idle
        }

        Work::ReleaseProgram { fence, .. } | Work::ReleasePipeline { fence, .. } => {
            // Nothing to free — a replay program is its manifest — but the
            // fence still has to finish, or a release would never complete.
            dev.complete(fence, 0);
            Executed::Done
        }

        Work::CreatePipeline { fence, slot, .. } => {
            // Compilation is instantaneous here, but it still goes through the
            // readiness flag rather than around it, so the corpus exercises
            // the same path a real asynchronous compiler takes.
            dev.mark_pipeline_ready(slot, true);
            dev.complete(fence, 0);
            Executed::Done
        }

        Work::Upload {
            fence,
            resource,
            offset,
            payload_offset,
            len,
        } => {
            let Some(src) = record.get(payload_offset..payload_offset + len as usize) else {
                dev.fail(fence, REASON_MALFORMED, 0);
                return Executed::Failed(REASON_MALFORMED);
            };
            if store.write(resource, offset, src) {
                dev.complete(fence, 0);
                Executed::Done
            } else {
                dev.fail(fence, REASON_BAD_RANGE, 0);
                Executed::Failed(REASON_BAD_RANGE)
            }
        }

        Work::Readback {
            fence,
            resource,
            offset,
            len,
        } => push_readback(dev, store, fence, resource, offset, len),

        Work::Submit {
            fence,
            queue,
            items_offset,
            items_len,
        } => {
            let sub = Submission {
                fence,
                queue,
                items_offset,
                items_len,
            };
            run_submission(dev, store, owner, record, sub)
        }

        Work::Cancel { fence, .. } => {
            // The device already decided and reported the disposition; there
            // is no hardware here to hint at.
            let _ = fence;
            Executed::Idle
        }

        Work::Drain { fence } => {
            // For a provider whose work is synchronous the device is quiet once
            // the core says that everything before the drain has ended. A real
            // driver waits on the device too.
            if dev.fence(fence).is_some_and(|f| f.state == FENCE_READY) {
                dev.complete(fence, 0);
                Executed::Done
            } else {
                Executed::Pending
            }
        }

        Work::Reset { fence, .. } => {
            store.reset();
            dev.complete(fence, 0);
            Executed::Done
        }

        Work::ExportSurface { fence, .. } => {
            // No presentation hand-off is advertised, so admission never
            // reaches here; failing loudly beats a lease nothing can honour.
            dev.fail(fence, REASON_UNSUPPORTED_FEATURE, FEATURE_PRESENT_HANDOFF);
            Executed::Failed(REASON_UNSUPPORTED_FEATURE)
        }
    }
}

/// Absorb one chunk of a retained list and, once every declared byte is in,
/// have the device validate the whole and make it executable.
#[allow(
    clippy::too_many_arguments,
    reason = "one argument per field of the work item it carries out"
)]
fn load_list_chunk(
    dev: &mut GpuDevice<'_>,
    store: &mut ReplayStore<'_>,
    record: &[u8],
    fence: u16,
    slot: u16,
    chunk_offset: u32,
    payload_offset: usize,
    chunk_len: usize,
) -> Executed {
    let Some(src) = record.get(payload_offset..payload_offset + chunk_len) else {
        dev.fail(fence, REASON_MALFORMED, 0);
        return Executed::Failed(REASON_MALFORMED);
    };
    if !store.list_write(slot, chunk_offset, src) {
        dev.fail(fence, REASON_RESOURCE_EXHAUSTED, store.list_stride() as u32);
        return Executed::Failed(REASON_RESOURCE_EXHAUSTED);
    }
    if dev.list_outstanding(slot) != 0 {
        dev.complete(fence, 0);
        return Executed::Done;
    }
    let declared = dev.t.lists.get(slot as usize).map_or(0, |l| l.declared);
    let Some(bytes) = store.list_raw(slot, declared as usize) else {
        dev.fail(fence, REASON_RESOURCE_EXHAUSTED, declared);
        return Executed::Failed(REASON_RESOURCE_EXHAUSTED);
    };
    match dev.finish_item_list(slot, bytes) {
        Ok(()) => {
            store.set_list_len(slot, declared);
            dev.complete(fence, 0);
            Executed::Done
        }
        Err((reason, detail)) => {
            dev.fail(fence, reason, detail);
            Executed::Failed(reason)
        }
    }
}

/// Deliver as much of a readback as the outcome ring will take.
///
/// Answers `Pending` while bytes are still owed, so the caller drains and
/// calls again. Nothing is dropped to make room, which is the whole reason
/// this is a loop rather than one write.
pub fn push_readback(
    dev: &mut GpuDevice<'_>,
    store: &ReplayStore<'_>,
    fence: u16,
    resource: u16,
    offset: u64,
    len: u32,
) -> Executed {
    let mut sent = len as u64 - dev.result_outstanding(fence);
    while sent < len as u64 {
        let remaining = len as u64 - sent;
        // Sized to what the ring will take now. A chunk it cannot hold is
        // re-offered unchanged next step, so guessing here would stall the
        // readback rather than pace it.
        let room = dev.max_result_chunk();
        if room == 0 {
            return Executed::Pending;
        }
        let chunk = remaining.min(room as u64);
        let Some(bytes) = store.read(resource, offset + sent, chunk) else {
            dev.fail(fence, REASON_BAD_RANGE, 0);
            return Executed::Failed(REASON_BAD_RANGE);
        };
        // Copy through a window so the store is not borrowed across the
        // device's mutable call.
        let mut window = [0u8; 4096];
        let n = bytes.len().min(window.len());
        window[..n].copy_from_slice(&bytes[..n]);
        if !dev.push_result(fence, offset + sent, &window[..n]) {
            return Executed::Pending;
        }
        sent += n as u64;
    }
    dev.complete(fence, 0);
    Executed::Done
}

/// One validated submission, as [`Work::Submit`] names it: its fence, the
/// queue it runs on, and where its items lie in the record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Submission {
    pub fence: u16,
    pub queue: u8,
    pub items_offset: usize,
    pub items_len: usize,
}

/// Items one replay submission executes, retained lists expanded in place.
/// A submission planning past this fails `OVERSIZE` before any byte moves.
pub const REPLAY_MAX_ITEMS: usize = 64;

/// One linear run of block rows: a buffer's copy layout, or one subresource
/// of a texture in the replay layout (mip-major, then layer or depth slice,
/// rows of whole blocks packed tight).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Region {
    pub res: u16,
    pub offset: u64,
    pub row_pitch: u64,
    pub image_pitch: u64,
}

/// One executable step, resolved before any byte moves so a submission
/// either runs whole or fails untouched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlannedItem {
    /// `dst[i] = src[i] + k` over `len` bytes. An indirect dispatch carries
    /// `args`, its 12-byte grid record, read when the item runs: a zero
    /// dimension dispatches nothing.
    Transform {
        src: (u16, u64),
        dst: (u16, u64),
        len: u64,
        k: u8,
        args: Option<(u16, u64)>,
    },
    /// `images × rows` runs of `row_bytes` between two layouts.
    Rows {
        src: Region,
        dst: Region,
        row_bytes: u64,
        rows: u32,
        images: u32,
    },
}

pub fn run_submission(
    dev: &mut GpuDevice<'_>,
    store: &mut ReplayStore<'_>,
    owner: u16,
    record: &[u8],
    sub: Submission,
) -> Executed {
    let Submission {
        fence,
        queue,
        items_offset,
        items_len,
    } = sub;
    if queue == QUEUE_RASTER {
        dev.fail(fence, REASON_UNSUPPORTED_FEATURE, FEATURE_RASTER);
        return Executed::Failed(REASON_UNSUPPORTED_FEATURE);
    }
    // Offsets an item reports are relative to the item list, not to the
    // record it arrived in.
    let end = items_offset.saturating_add(items_len).min(record.len());
    let items = &record[items_offset.min(end)..end];
    let mut plan = [None::<PlannedItem>; REPLAY_MAX_ITEMS];
    let mut n = 0usize;
    if let Err((reason, detail)) = plan_items(dev, store, owner, items, &mut plan, &mut n, true) {
        dev.fail(fence, reason, detail);
        return Executed::Failed(reason);
    }
    for item in plan.iter().take(n).flatten() {
        if !run_item(store, item) {
            dev.fail(fence, REASON_BAD_RANGE, 0);
            return Executed::Failed(REASON_BAD_RANGE);
        }
    }
    dev.complete(fence, 0);
    Executed::Done
}

/// Resolve every item of `items` into `plan`, expanding an executed list's
/// items where it stands. Lists do not nest, so `top` is the only depth.
pub fn plan_items(
    dev: &GpuDevice<'_>,
    store: &ReplayStore<'_>,
    owner: u16,
    items: &[u8],
    plan: &mut [Option<PlannedItem>],
    n: &mut usize,
    top: bool,
) -> Result<(), (u16, u32)> {
    const BAD: (u16, u32) = (REASON_BAD_HANDLE, 0);
    for item in ItemWalk::over(items) {
        let planned = match item {
            SubmitItem::Dispatch {
                pipeline,
                binds_offset,
                bind_count,
                dyn_offset,
                dyn_count,
                ..
            } => {
                let b = BindRef {
                    pipeline,
                    binds_offset,
                    bind_count,
                    dyn_offset,
                    dyn_count,
                };
                plan_dispatch(dev, items, owner, &b, None).ok_or(BAD)?
            }
            SubmitItem::DispatchIndirect {
                pipeline,
                binds_offset,
                bind_count,
                dyn_offset,
                dyn_count,
                args,
                offset,
            } => {
                let (res, at) = view_target(dev, args, owner).ok_or(BAD)?;
                let b = BindRef {
                    pipeline,
                    binds_offset,
                    bind_count,
                    dyn_offset,
                    dyn_count,
                };
                let grid = (res, at.checked_add(offset).ok_or((REASON_BAD_RANGE, 0))?);
                plan_dispatch(dev, items, owner, &b, Some(grid)).ok_or(BAD)?
            }
            SubmitItem::Copy { src, dst, len } => PlannedItem::Transform {
                src: view_target(dev, src, owner).ok_or(BAD)?,
                dst: view_target(dev, dst, owner).ok_or(BAD)?,
                len,
                k: 0,
                args: None,
            },
            SubmitItem::CopyBufferTexture { src, dst, extent } => {
                let (d, fmt) = texture_region(dev, owner, &dst).ok_or(BAD)?;
                let s = buffer_region(dev, owner, &src).ok_or(BAD)?;
                rows_item(s, d, fmt, &extent).ok_or(BAD)?
            }
            SubmitItem::CopyTextureBuffer { src, dst, extent } => {
                let (s, fmt) = texture_region(dev, owner, &src).ok_or(BAD)?;
                let d = buffer_region(dev, owner, &dst).ok_or(BAD)?;
                rows_item(s, d, fmt, &extent).ok_or(BAD)?
            }
            SubmitItem::CopyTextureTexture { src, dst, extent } => {
                let (s, fmt) = texture_region(dev, owner, &src).ok_or(BAD)?;
                let (d, _) = texture_region(dev, owner, &dst).ok_or(BAD)?;
                rows_item(s, d, fmt, &extent).ok_or(BAD)?
            }
            SubmitItem::ExecuteList { list } if top => {
                let slot = dev.slot_of(list, KIND_ITEM_LIST, owner).ok_or(BAD)?;
                let bytes = store.list(slot).ok_or(BAD)?;
                plan_items(dev, store, owner, bytes, plan, n, false)?;
                continue;
            }
            // Raster items cannot reach here: replay advertises no raster, so
            // admission refused them.
            _ => return Err((REASON_UNSUPPORTED_FEATURE, FEATURE_RASTER)),
        };
        if *n == plan.len() {
            return Err((REASON_OVERSIZE, plan.len() as u32));
        }
        plan[*n] = Some(planned);
        *n += 1;
    }
    Ok(())
}

/// Carry out one planned step.
pub fn run_item(store: &mut ReplayStore<'_>, item: &PlannedItem) -> bool {
    match *item {
        PlannedItem::Transform {
            src,
            dst,
            len,
            k,
            args,
        } => {
            if let Some((res, at)) = args {
                let Some(g) = store.read(res, at, 12) else {
                    return false;
                };
                if g.chunks_exact(4).any(|d| d == [0, 0, 0, 0]) {
                    return true;
                }
            }
            store.transform(src, dst, len, k)
        }
        PlannedItem::Rows {
            src,
            dst,
            row_bytes,
            rows,
            images,
        } => {
            for img in 0..images as u64 {
                for row in 0..rows as u64 {
                    let s = src.offset + img * src.image_pitch + row * src.row_pitch;
                    let d = dst.offset + img * dst.image_pitch + row * dst.row_pitch;
                    if !store.transform((src.res, s), (dst.res, d), row_bytes, 0) {
                        return false;
                    }
                }
            }
            true
        }
    }
}

/// A bound item's binding header, as the walk reported it.
pub struct BindRef {
    pub pipeline: u64,
    pub binds_offset: usize,
    pub bind_count: usize,
    pub dyn_offset: usize,
    pub dyn_count: usize,
}

/// Resolve a dispatch to the byte move it stands for: the first binding the
/// program reads, the first it writes, and the program's replay constant —
/// the identity digest's first byte, or a catalogue program's id.
///
/// A dynamic binding's window is the declared `min_size` at the view's
/// offset plus the dynamic offset of its rank among the dynamic slots.
pub fn plan_dispatch(
    dev: &GpuDevice<'_>,
    items: &[u8],
    owner: u16,
    b: &BindRef,
    args: Option<(u16, u64)>,
) -> Option<PlannedItem> {
    let pslot = dev.slot_of(b.pipeline, KIND_PIPELINE, owner)?;
    let pipe = dev.pipeline(pslot)?;
    let prog = dev.program(pipe.program)?;
    let k = if prog.catalogue_id != 0 {
        prog.catalogue_id as u8
    } else {
        prog.identity[0]
    };
    let decls = &prog.bindings[..prog.binding_count as usize];

    let mut src = None;
    let mut dst = None;
    let mut len = u64::MAX;
    for i in 0..b.bind_count {
        let e = b.binds_offset + i * BIND_ENTRY_LEN;
        let slot = le::u16_at(items, e)?;
        let view = le::u64_at(items, e + 4)?;
        let decl = decls.iter().find(|d| d.slot == slot)?;
        let vslot = dev.slot_of(view, KIND_VIEW, owner)?;
        let (res, mut off, mut view_len) = dev.view_range(vslot)?;
        if decl.access & BIND_FLAG_DYNAMIC != 0 {
            let rank = decls
                .iter()
                .filter(|d| d.access & BIND_FLAG_DYNAMIC != 0 && d.slot < slot)
                .count();
            if rank >= b.dyn_count {
                return None;
            }
            off = off.checked_add(le::u32_at(items, b.dyn_offset + rank * 4)? as u64)?;
            view_len = decl.min_size as u64;
        }
        len = len.min(view_len);
        if decl.access & BIND_ACCESS_WRITE != 0 {
            dst = Some((res, off));
        } else if src.is_none() {
            src = Some((res, off));
        }
    }
    Some(PlannedItem::Transform {
        src: src?,
        dst: dst?,
        len: if len == u64::MAX { 0 } else { len },
        k,
        args,
    })
}

/// The resource slot and absolute offset a view names.
pub fn view_target(dev: &GpuDevice<'_>, view: u64, owner: u16) -> Option<(u16, u64)> {
    let vslot = dev.slot_of(view, KIND_VIEW, owner)?;
    let (res, offset, _) = dev.view_range(vslot)?;
    Some((res, offset))
}

/// The buffer side of a texture copy.
fn buffer_region(dev: &GpuDevice<'_>, owner: u16, bc: &BufferCopy) -> Option<Region> {
    let (res, base) = view_target(dev, bc.view, owner)?;
    Some(Region {
        res,
        offset: base.checked_add(bc.offset)?,
        row_pitch: bc.bytes_per_row as u64,
        image_pitch: bc.bytes_per_row as u64 * bc.rows_per_image as u64,
    })
}

/// Width, height and slice count of `level` of a texture.
fn level_dims(r: &ResourceSlot, level: u32) -> (u32, u32, u32) {
    let w = (r.width >> level).max(1);
    let h = (r.height >> level).max(1);
    let s = if r.dimension == TEXTURE_DIM_3D {
        (r.depth_or_layers >> level).max(1)
    } else {
        r.depth_or_layers
    };
    (w, h, s)
}

/// The texture side of a copy, located in the replay layout, and the
/// texture's format.
fn texture_region(dev: &GpuDevice<'_>, owner: u16, tc: &TextureCopy) -> Option<(Region, u32)> {
    let vslot = dev.slot_of(tc.view, KIND_VIEW, owner)?;
    let v = dev.t.views.get(vslot as usize)?;
    let r = dev.resource(v.resource)?;
    let info = format_info(r.format)?;
    let level = v.base_mip as u32 + tc.mip;
    let mut offset = 0u64;
    for m in 0..level {
        let (w, h, s) = level_dims(r, m);
        offset += format_image_bytes(r.format, w, h)? * s as u64 * r.sample_count as u64;
    }
    let (w, h, _) = level_dims(r, level);
    let block = info.block_bytes as u64;
    let row_pitch = info.blocks_w(w) as u64 * block;
    let image_pitch = format_image_bytes(r.format, w, h)?;
    let layer = if r.dimension == TEXTURE_DIM_3D {
        tc.z
    } else {
        v.base_layer + tc.z
    };
    offset += layer as u64 * image_pitch;
    offset += info.block_y(tc.y) as u64 * row_pitch;
    offset += info.block_x(tc.x) as u64 * block;
    Some((
        Region {
            res: v.resource,
            offset,
            row_pitch,
            image_pitch,
        },
        r.format,
    ))
}

/// The rows a copy of `extent` blocks of `format` moves.
fn rows_item(src: Region, dst: Region, format: u32, extent: &CopyExtent) -> Option<PlannedItem> {
    let info = format_info(format)?;
    Some(PlannedItem::Rows {
        src,
        dst,
        row_bytes: info.blocks_w(extent.width) as u64 * info.block_bytes as u64,
        rows: info.blocks_h(extent.height),
        images: extent.depth_or_layers,
    })
}

/// The CPU oracle for the fixture transformation.
///
/// One line, on purpose: a fixture whose expected answer needs a second
/// implementation to compute is a fixture that can agree with a bug.
#[must_use]
pub fn replay_expected(input: u8, constants: &[u8]) -> u8 {
    constants.iter().fold(input, |acc, k| acc.wrapping_add(*k))
}
