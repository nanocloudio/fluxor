// Submission admission — the items of `OP_SUBMIT` and of retained item lists.
//
// One validating walk decides everything a submission may touch. It runs over
// a caller-owned plan table, one stripe wide, so the submission ceiling the
// device publishes is exactly the number of distinct references its tables can
// hold for every accepted fence — never a fixed array baked into this core.
//
// The same walk validates a retained list once, at creation, under the list's
// queue class. Executing the list later re-checks only what can have changed
// since: the epoch, the liveness and generation of everything it reaches, the
// rights a seal can withdraw, and the ceiling of the submission that runs it.

use super::*;

// ── The plan ────────────────────────────────────────────────────────────

/// The entry was read by an item.
pub const PLAN_READ: u8 = 1 << 0;
/// The entry was written by an item.
pub const PLAN_WRITE: u8 = 1 << 1;
/// A candidate output the submission publishes on success.
pub const PLAN_CANDIDATE: u8 = 1 << 2;
/// An uncommitted candidate this work reads before writing it. Each must be
/// published by a fence the submission waits on.
pub const PLAN_PENDING: u8 = 1 << 3;

/// One distinct object a submission reaches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlanEntry {
    /// [`REF_RESOURCE`], `KIND_VIEW`, `KIND_PIPELINE` or `KIND_ITEM_LIST`.
    pub kind: u8,
    pub slot: u16,
    pub gen: u16,
    pub flags: u8,
    /// The last item that read / wrote it, for ordered aliasing.
    pub read_item: u16,
    pub write_item: u16,
}

impl PlanEntry {
    pub const EMPTY: Self = Self {
        kind: REF_RESOURCE,
        slot: NO_SLOT,
        gen: 0,
        flags: 0,
        read_item: u16::MAX,
        write_item: u16::MAX,
    };
}

/// What one submission (or one list) reaches, gathered by the validating walk.
pub struct Plan<'s> {
    pub e: &'s mut [PlanEntry],
    pub n: usize,
    /// Entries counted against the ceiling: resources and executed lists.
    pub counted: usize,
    pub ceiling: usize,
    /// Items execute in order with the provider ordering their accesses
    /// (`QUEUE_GENERAL`): a write in one item and a read in a later one is a
    /// dependency, not an alias.
    pub ordered: bool,
    /// Record views and pipelines too — a list keeps them to re-check.
    pub capture: bool,
    /// The item being validated.
    pub item: u16,
    /// Indirect draw records the work can issue.
    pub indirect_draws: u32,
}

impl<'s> Plan<'s> {
    pub fn new(e: &'s mut [PlanEntry], ceiling: usize, ordered: bool, capture: bool) -> Self {
        Self {
            e,
            n: 0,
            counted: 0,
            ceiling,
            ordered,
            capture,
            item: 0,
            indirect_draws: 0,
        }
    }

    /// The entries gathered.
    #[must_use]
    pub fn entries(&self) -> &[PlanEntry] {
        &self.e[..self.n]
    }

    fn entry(&mut self, kind: u8, slot: u16, gen: u16) -> Result<usize, (u16, u32)> {
        if let Some(i) = self.e[..self.n]
            .iter()
            .position(|p| p.kind == kind && p.slot == slot)
        {
            return Ok(i);
        }
        let counts = matches!(kind, REF_RESOURCE | KIND_ITEM_LIST);
        if counts && self.counted >= self.ceiling {
            return Err((REASON_OVERSIZE, self.ceiling as u32));
        }
        if self.n >= self.e.len() {
            return Err((REASON_OVERSIZE, self.ceiling as u32));
        }
        self.e[self.n] = PlanEntry {
            kind,
            slot,
            gen,
            ..PlanEntry::EMPTY
        };
        self.n += 1;
        if counts {
            self.counted += 1;
        }
        Ok(self.n - 1)
    }

    /// A resource this item reads. `pending` says it is an uncommitted
    /// candidate on the device right now.
    pub fn add_read(&mut self, res: u16, gen: u16, pending: bool) -> Result<(), (u16, u32)> {
        let i = self.entry(REF_RESOURCE, res, gen)?;
        let item = self.item;
        let p = &mut self.e[i];
        if self.ordered && p.flags & PLAN_WRITE != 0 && p.write_item == item {
            return Err((REASON_ALIASED_OUTPUT, res as u32));
        }
        // In ordered work a read after this submission's own write sees that
        // write, so the device's older candidate state is irrelevant.
        let produced_here = self.ordered && p.flags & PLAN_WRITE != 0;
        if pending && !produced_here {
            p.flags |= PLAN_PENDING;
        }
        p.flags |= PLAN_READ;
        p.read_item = item;
        Ok(())
    }

    /// A resource this item writes.
    pub fn add_write(&mut self, res: u16, gen: u16, candidate: bool) -> Result<(), (u16, u32)> {
        let i = self.entry(REF_RESOURCE, res, gen)?;
        let item = self.item;
        let p = &mut self.e[i];
        if self.ordered && p.flags & PLAN_READ != 0 && p.read_item == item {
            return Err((REASON_ALIASED_OUTPUT, res as u32));
        }
        p.flags |= PLAN_WRITE;
        if candidate {
            p.flags |= PLAN_CANDIDATE;
        }
        p.write_item = item;
        Ok(())
    }

    /// A view or pipeline the work names — recorded only when capturing.
    pub fn add_object(&mut self, kind: u8, slot: u16, gen: u16) -> Result<(), (u16, u32)> {
        if self.capture {
            self.entry(kind, slot, gen)?;
        }
        Ok(())
    }

    /// A retained list the submission executes. Counted and retained like a
    /// resource, so it cannot be released under the work.
    pub fn add_list(&mut self, slot: u16, gen: u16) -> Result<(), (u16, u32)> {
        self.entry(KIND_ITEM_LIST, slot, gen).map(|_| ())
    }

    /// The cross-item aliasing rule of an unordered queue: a resource written
    /// by this work may not also be read by it, because nothing orders the
    /// two. A binding declared read-write is one in-place access and was
    /// recorded as a write only.
    pub fn check_aliasing(&self) -> Result<(), (u16, u32)> {
        if self.ordered {
            return Ok(());
        }
        for p in self.entries() {
            if p.kind == REF_RESOURCE
                && p.flags & (PLAN_READ | PLAN_WRITE) == PLAN_READ | PLAN_WRITE
            {
                return Err((REASON_ALIASED_OUTPUT, p.slot as u32));
            }
        }
        Ok(())
    }
}

// ── Item classes ────────────────────────────────────────────────────────

/// An attachment view, its texture and the extent of the level it names.
type Attachment = (u16, ViewSlot, ResourceSlot, u32, u32);

/// A draw's streams: the offset after them, the index format, each vertex
/// buffer's view and the index view.
type Streams = (
    usize,
    u8,
    [Option<ViewSlot>; MAX_VERTEX_BUFFERS],
    Option<ViewSlot>,
);

/// The render pass the walk is inside, as far as draws need to know it.
#[derive(Clone, Copy)]
struct PassState {
    /// Opened by `ITEM_BEGIN_PASS_EXT`; draws must match its attachments.
    explicit: bool,
    /// A list's raster items run inside a pass the executor opens; nothing
    /// about its attachments is known here.
    unknown: bool,
    colour_count: u8,
    colour_formats: [u8; MAX_COLOUR_ATTACHMENTS],
    depth_format: u8,
    sample_count: u8,
}

const CLASS_COMPUTE: u8 = 1;
const CLASS_COPY: u8 = 2;
const CLASS_PASS: u8 = 3;
const CLASS_DRAW: u8 = 4;

/// One item's binding header, located and its pipeline resolved.
#[derive(Clone, Copy)]
pub struct Binds {
    pub pipeline: u16,
    /// Offsets relative to the item's first byte (the item code).
    pub start: usize,
    pub count: usize,
    pub dyn_at: usize,
    pub dyn_count: usize,
    pub next: usize,
}

impl GpuDevice<'_> {
    /// Whether `queue` admits items of `class`.
    fn queue_admits(queue: u8, class: u8) -> bool {
        match queue {
            QUEUE_COMPUTE => matches!(class, CLASS_COMPUTE | CLASS_COPY),
            QUEUE_RASTER => matches!(class, CLASS_PASS | CLASS_DRAW | CLASS_COPY),
            QUEUE_TRANSFER => class == CLASS_COPY,
            QUEUE_GENERAL => true,
            _ => false,
        }
    }

    fn need(&self, feature: u32) -> Result<(), (u16, u32)> {
        if self.limits.features & feature != feature {
            return Err((REASON_UNSUPPORTED_FEATURE, feature));
        }
        Ok(())
    }

    // ── OP_SUBMIT ───────────────────────────────────────────────────────

    pub fn op_submit(
        &mut self,
        owner: u16,
        hdr: &Header,
        p: &[u8],
        reserve: usize,
    ) -> Result<Work, (u16, u32)> {
        let queue = get_u8(p, 0).ok_or((REASON_MALFORMED, 0))?;
        let wait_count = get_u8(p, 1).ok_or((REASON_MALFORMED, 0))? as usize;
        let _flags = le::u16_at(p, 2).ok_or((REASON_MALFORMED, 0))?;
        let item_len = le::u32_at(p, 4).ok_or((REASON_MALFORMED, 0))? as usize;
        if queue as usize >= QUEUE_COUNT {
            return Err((REASON_MALFORMED, queue as u32));
        }
        if queue == QUEUE_RASTER {
            self.need(FEATURE_RASTER)?;
        }
        if queue == QUEUE_GENERAL {
            self.need(FEATURE_MIXED_SUBMIT)?;
        }
        if wait_count > MAX_WAITS {
            return Err((REASON_OVERSIZE, wait_count as u32));
        }
        let waits_off = 8;
        let items_off = waits_off + wait_count * 8;
        if p.len() < items_off + item_len {
            return Err((REASON_MALFORMED, 0));
        }
        if self.queue_depth[queue as usize] >= self.limits.max_queue_depth {
            return Err((REASON_QUEUE_FULL, queue as u32));
        }

        // Resolve waits first: every one must name a live fence of this
        // owner. A submission cannot wait on its own fence because that fence
        // does not exist until this validation passes — which is why the
        // wait graph is acyclic by construction.
        let mut waits = [NO_SLOT; MAX_WAITS];
        for (i, wait) in waits.iter_mut().enumerate().take(wait_count) {
            let h = le::u64_at(p, waits_off + i * 8).ok_or((REASON_MALFORMED, 0))?;
            *wait = self
                .check_handle(h, KIND_FENCE, owner)
                .map_err(|r| (r, 0))?;
        }

        // The plan scratch is the caller's, lent out of the tables for the
        // walk so the walk can read every other table beside it.
        let ceiling = self.submission_ceiling();
        let scratch = core::mem::take(&mut self.t.plan);
        let items = &p[items_off..items_off + item_len];
        let r = self.admit_items(
            owner,
            hdr,
            queue,
            items,
            &mut *scratch,
            ceiling,
            &waits[..wait_count],
            reserve,
        );
        self.t.plan = scratch;
        let fence = r?;
        Ok(Work::Submit {
            fence,
            queue,
            items_offset: HEADER_LEN + items_off,
            items_len: item_len,
        })
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "the walk needs the request, the lent scratch and its wait set together"
    )]
    fn admit_items(
        &mut self,
        owner: u16,
        hdr: &Header,
        queue: u8,
        items: &[u8],
        scratch: &mut [PlanEntry],
        ceiling: usize,
        waits: &[u16],
        reserve: usize,
    ) -> Result<u16, (u16, u32)> {
        // Walk the item list twice: once to validate everything, once (in the
        // caller's backend) to execute it. The validating walk is the only
        // one that decides anything, so an item the backend re-reads has
        // already been proven safe.
        let mut plan = Plan::new(scratch, ceiling, queue == QUEUE_GENERAL, false);
        self.validate_items(owner, queue, items, &mut plan, false)?;

        // Any uncommitted candidate this work reads must be published by a
        // fence it actually waits on. Without that check a submission could
        // read another's scratch mid-flight; with a blanket refusal instead,
        // a two-stage pipeline could never be admitted at all.
        for e in plan.entries() {
            if e.flags & PLAN_PENDING == 0 {
                continue;
            }
            if !waits.iter().any(|&w| self.fence_publishes(w, e.slot)) {
                return Err((REASON_NOT_READY, e.slot as u32));
            }
        }

        let fence = self
            .alloc_fence(owner, hdr.op, hdr.corr, queue)
            .ok_or((REASON_FENCE_EXHAUSTED, 0))?;
        {
            let f = &mut self.t.fences[fence as usize];
            f.waits[..waits.len()].copy_from_slice(waits);
            f.wait_count = waits.len() as u8;
        }
        for e in plan.entries() {
            match e.kind {
                REF_RESOURCE => {
                    self.retain(fence, e.slot);
                    if e.flags & PLAN_CANDIDATE != 0 {
                        self.note_candidate(fence, e.slot);
                    }
                }
                KIND_ITEM_LIST => self.retain_kind(fence, KIND_ITEM_LIST, e.slot),
                _ => {}
            }
        }
        self.queue_depth[queue as usize] += 1;
        if self.queue_depth[queue as usize] > self.stats.peak_queue_depth[queue as usize] {
            self.stats.peak_queue_depth[queue as usize] = self.queue_depth[queue as usize];
        }
        self.accept(fence, reserve);
        Ok(fence)
    }

    /// Validate an item list under `queue`'s rules, gathering what it reaches
    /// into `plan`. `in_list` applies the retained-list rules: no pass
    /// brackets and no nested lists, and a raster list's draws run inside a
    /// pass its executor opens.
    pub fn validate_items(
        &self,
        owner: u16,
        queue: u8,
        items: &[u8],
        plan: &mut Plan<'_>,
        in_list: bool,
    ) -> Result<(), (u16, u32)> {
        let mut pass: Option<PassState> = if in_list && queue == QUEUE_RASTER {
            Some(PassState {
                explicit: false,
                unknown: true,
                colour_count: 0,
                colour_formats: [0; MAX_COLOUR_ATTACHMENTS],
                depth_format: 0,
                sample_count: 1,
            })
        } else {
            None
        };
        let mut off = 0usize;
        let mut index = 0u16;
        while off < items.len() {
            plan.item = index;
            index = index.wrapping_add(1);
            let item = &items[off..];
            let op = item[0];
            let class = match op {
                ITEM_DISPATCH | ITEM_DISPATCH_INDIRECT => CLASS_COMPUTE,
                ITEM_COPY
                | ITEM_COPY_BUFFER_TEXTURE
                | ITEM_COPY_TEXTURE_BUFFER
                | ITEM_COPY_TEXTURE_TEXTURE => CLASS_COPY,
                ITEM_BEGIN_PASS | ITEM_BEGIN_PASS_EXT | ITEM_END_PASS => CLASS_PASS,
                ITEM_DRAW | ITEM_DRAW_EXT | ITEM_DRAW_INDIRECT => CLASS_DRAW,
                ITEM_EXECUTE_LIST => 0,
                _ => return Err((REASON_MALFORMED, op as u32)),
            };
            if class != 0 && !Self::queue_admits(queue, class) {
                return Err((REASON_MALFORMED, op as u32));
            }
            // Work outside a pass and draws inside one: the GPU APIs every
            // provider maps onto encode them in different scopes.
            match class {
                CLASS_COMPUTE | CLASS_COPY if pass.is_some() && !in_list => {
                    return Err((REASON_MALFORMED, op as u32));
                }
                CLASS_COMPUTE | CLASS_COPY if in_list && queue == QUEUE_RASTER => {
                    return Err((REASON_MALFORMED, op as u32));
                }
                CLASS_DRAW if pass.is_none() => return Err((REASON_MALFORMED, op as u32)),
                CLASS_PASS if in_list => return Err((REASON_MALFORMED, op as u32)),
                _ => {}
            }
            let used = match op {
                ITEM_DISPATCH => self.v_dispatch(item, owner, plan)?,
                ITEM_DISPATCH_INDIRECT => {
                    self.need(FEATURE_INDIRECT_DISPATCH)?;
                    self.v_dispatch_indirect(item, owner, plan)?
                }
                ITEM_COPY => self.v_copy(item, owner, plan)?,
                ITEM_COPY_BUFFER_TEXTURE | ITEM_COPY_TEXTURE_BUFFER | ITEM_COPY_TEXTURE_TEXTURE => {
                    self.need(FEATURE_TEXTURE_COPY)?;
                    self.v_texture_copy(item, owner, plan)?
                }
                ITEM_BEGIN_PASS => {
                    if pass.is_some() {
                        return Err((REASON_MALFORMED, op as u32));
                    }
                    let n = self.v_begin_pass(item, owner, plan)?;
                    pass = Some(PassState {
                        explicit: false,
                        unknown: false,
                        colour_count: 1,
                        colour_formats: [0; MAX_COLOUR_ATTACHMENTS],
                        depth_format: 0,
                        sample_count: 1,
                    });
                    n
                }
                ITEM_BEGIN_PASS_EXT => {
                    if pass.is_some() {
                        return Err((REASON_MALFORMED, op as u32));
                    }
                    self.need(FEATURE_EXPLICIT_ATTACHMENTS)?;
                    let (n, st) = self.v_begin_pass_ext(item, owner, plan)?;
                    pass = Some(st);
                    n
                }
                ITEM_END_PASS => {
                    if pass.is_none() {
                        return Err((REASON_MALFORMED, op as u32));
                    }
                    pass = None;
                    1
                }
                ITEM_DRAW => self.v_draw(item, owner, plan, pass)?,
                ITEM_DRAW_EXT => self.v_draw_ext(item, owner, plan, pass)?,
                ITEM_DRAW_INDIRECT => self.v_draw_indirect(item, owner, plan, pass)?,
                ITEM_EXECUTE_LIST => {
                    if in_list {
                        return Err((REASON_MALFORMED, op as u32));
                    }
                    self.need(FEATURE_ITEM_LIST)?;
                    self.v_execute_list(item, owner, queue, plan, pass)?
                }
                _ => return Err((REASON_MALFORMED, op as u32)),
            };
            off += used;
        }
        if pass.is_some() && !in_list {
            return Err((REASON_MALFORMED, ITEM_BEGIN_PASS as u32));
        }
        if plan.indirect_draws > self.limits.max_indirect_draws {
            return Err((REASON_OVERSIZE, self.limits.max_indirect_draws));
        }
        plan.check_aliasing()
    }

    // ── Binding headers ─────────────────────────────────────────────────

    /// Parse a bound item's header (the item code at `item[0]`) and resolve
    /// its pipeline, which must be a ready pipeline of `kind`.
    pub fn parse_binds(
        &self,
        item: &[u8],
        owner: u16,
        kind: u8,
        plan: &mut Plan<'_>,
    ) -> Result<Binds, (u16, u32)> {
        let ph = le::u64_at(item, 1).ok_or((REASON_MALFORMED, 0))?;
        let n = le::u16_at(item, 9).ok_or((REASON_MALFORMED, 0))? as usize;
        let d = le::u16_at(item, 11).ok_or((REASON_MALFORMED, 0))? as usize;
        if n > self.limits.max_bindings as usize {
            return Err((REASON_OVERSIZE, n as u32));
        }
        let start = 13;
        let dyn_at = start + n * BIND_ENTRY_LEN;
        let next = dyn_at + d * 4;
        if next > item.len() {
            return Err((REASON_MALFORMED, 0));
        }
        let pipe = self
            .check_handle(ph, KIND_PIPELINE, owner)
            .map_err(|r| (r, 0))?;
        let pl = &self.t.pipelines[pipe as usize];
        if !pl.ready {
            // Never "skip the dispatch and report success". The caller is
            // told the pipeline is still compiling and can retry.
            return Err((REASON_NOT_READY, 0));
        }
        if pl.kind != kind {
            return Err((REASON_BAD_KIND, pl.kind as u32));
        }
        plan.add_object(KIND_PIPELINE, pipe, pl.generation)?;
        Ok(Binds {
            pipeline: pipe,
            start,
            count: n,
            dyn_at,
            dyn_count: d,
            next,
        })
    }

    /// Check every binding against the program's declared layout, in both
    /// directions: no binding the program did not declare, and none of the
    /// program's declared bindings left unsupplied.
    pub fn check_bindings(
        &self,
        item: &[u8],
        binds: &Binds,
        owner: u16,
        plan: &mut Plan<'_>,
    ) -> Result<(), (u16, u32)> {
        let pl = self.t.pipelines[binds.pipeline as usize];
        let prog = &self.t.programs[pl.program as usize];
        if !prog.live || prog.generation != pl.program_gen {
            return Err((REASON_BAD_HANDLE, 0));
        }
        let decls = &prog.bindings[..prog.binding_count as usize];
        let dynamic = decls
            .iter()
            .filter(|b| b.access & BIND_FLAG_DYNAMIC != 0)
            .count();
        if binds.dyn_count != dynamic {
            return Err((REASON_MALFORMED, dynamic as u32));
        }
        if dynamic > 0 {
            self.need(FEATURE_DYNAMIC_OFFSET)?;
        }
        let mut supplied = 0usize;
        for i in 0..binds.count {
            let e = binds.start + i * BIND_ENTRY_LEN;
            let slot = le::u16_at(item, e).ok_or((REASON_MALFORMED, 0))?;
            if le::u16_at(item, e + 2) != Some(0) {
                return Err((REASON_MALFORMED, 0));
            }
            let h = le::u64_at(item, e + 4).ok_or((REASON_MALFORMED, 0))?;
            let decl = *decls
                .iter()
                .find(|b| b.slot == slot)
                .ok_or((REASON_MALFORMED, slot as u32))?;
            // A slot supplied twice would leave another declared one unbound
            // while the count still matched.
            if (0..i).any(|j| le::u16_at(item, binds.start + j * BIND_ENTRY_LEN) == Some(slot)) {
                return Err((REASON_MALFORMED, slot as u32));
            }
            match decl.kind {
                BIND_STORAGE | BIND_UNIFORM | BIND_VERTEX | BIND_INDEX => {
                    // Dynamic offsets are supplied in ascending slot order.
                    let dyn_off = if decl.access & BIND_FLAG_DYNAMIC != 0 {
                        let rank = decls
                            .iter()
                            .filter(|b| b.access & BIND_FLAG_DYNAMIC != 0 && b.slot < slot)
                            .count();
                        Some(
                            le::u32_at(item, binds.dyn_at + rank * 4)
                                .ok_or((REASON_MALFORMED, 0))?,
                        )
                    } else {
                        None
                    };
                    self.bind_buffer(h, &decl, dyn_off, owner, plan)?;
                }
                BIND_TEXTURE => self.bind_texture(h, &decl, owner, plan)?,
                BIND_STORAGE_TEXTURE => self.bind_storage_texture(h, &decl, owner, plan)?,
                BIND_SAMPLER => self.bind_sampler(h, &decl, owner, plan)?,
                _ => return Err((REASON_BAD_KIND, decl.kind as u32)),
            }
            supplied += 1;
        }
        // A program whose binding was left unbound would read whatever the
        // backend happened to leave in that slot.
        if supplied != decls.len() {
            return Err((REASON_MALFORMED, decls.len() as u32));
        }
        Ok(())
    }

    /// A live view of this owner over a live resource, with its slot.
    fn live_view(&self, h: u64, owner: u16) -> Result<(u16, ViewSlot, ResourceSlot), (u16, u32)> {
        let vidx = self.check_handle(h, KIND_VIEW, owner).map_err(|r| (r, 0))?;
        let v = self.t.views[vidx as usize];
        let res = self.t.resources[v.resource as usize];
        if !res.live || res.retiring || res.generation != v.resource_gen {
            return Err((REASON_BAD_HANDLE, 0));
        }
        if res.residency != RESIDENCY_RESIDENT {
            return Err((REASON_RESIDENCY, res.residency as u32));
        }
        Ok((vidx, v, res))
    }

    fn bind_buffer(
        &self,
        h: u64,
        decl: &PackBinding,
        dyn_off: Option<u32>,
        owner: u16,
        plan: &mut Plan<'_>,
    ) -> Result<(), (u16, u32)> {
        let (vidx, v, res) = self.live_view(h, owner)?;
        if res.kind != KIND_BUFFER {
            return Err((REASON_BAD_KIND, res.kind as u32));
        }
        if v.rights & RIGHT_BIND == 0 {
            return Err((REASON_ACCESS_DENIED, RIGHT_BIND));
        }
        // The usage the program's binding kind needs must be one the
        // resource was actually created with.
        let need_usage = match decl.kind {
            BIND_STORAGE => USAGE_STORAGE,
            BIND_UNIFORM => USAGE_UNIFORM,
            BIND_VERTEX => USAGE_VERTEX,
            _ => USAGE_INDEX,
        };
        if v.usage & need_usage == 0 {
            return Err((REASON_USAGE_DENIED, need_usage));
        }
        let (start, len) = match dyn_off {
            Some(d) => {
                // The program sees `min_size` bytes from the dynamic offset,
                // and the window must sit inside the view.
                let align = if decl.kind == BIND_UNIFORM {
                    self.limits.uniform_align
                } else {
                    self.limits.storage_align
                };
                if !d.is_multiple_of(align.max(1)) {
                    return Err((REASON_BAD_ALIGNMENT, align));
                }
                let end = (d as u64)
                    .checked_add(decl.min_size as u64)
                    .ok_or((REASON_BAD_RANGE, 0))?;
                if end > v.length {
                    return Err((REASON_BAD_RANGE, d));
                }
                (v.offset + d as u64, decl.min_size as u64)
            }
            None => (v.offset, v.length),
        };
        if len < decl.min_size as u64 {
            return Err((REASON_BAD_RANGE, decl.min_size));
        }
        if !start.is_multiple_of(u64::from(decl.align.max(1))) {
            return Err((REASON_BAD_ALIGNMENT, decl.align));
        }
        let ceiling = if decl.kind == BIND_UNIFORM {
            self.limits.max_uniform_binding
        } else {
            self.limits.max_storage_binding
        };
        if matches!(decl.kind, BIND_STORAGE | BIND_UNIFORM) && len > ceiling {
            return Err((REASON_OVERSIZE, 0));
        }
        self.bind_access(&v, &res, decl.access, plan)?;
        plan.add_object(KIND_VIEW, vidx, v.generation)
    }

    /// Rights for each access a binding declares, and its one role in the
    /// aliasing plan.
    fn bind_access(
        &self,
        v: &ViewSlot,
        res: &ResourceSlot,
        access: u8,
        plan: &mut Plan<'_>,
    ) -> Result<(), (u16, u32)> {
        if access & BIND_ACCESS_READ != 0 && v.rights & RIGHT_READ == 0 {
            return Err((REASON_ACCESS_DENIED, RIGHT_READ));
        }
        if access & BIND_ACCESS_WRITE != 0 {
            if v.rights & RIGHT_WRITE == 0 {
                return Err((REASON_ACCESS_DENIED, RIGHT_WRITE));
            }
            if res.sealed {
                return Err((REASON_SEALED, 0));
            }
            // One role per binding. A binding declared read-write is an
            // in-place update: one binding, one range, and the program's own
            // declaration that the input is the output. Recording it as both
            // would make every in-place kernel alias itself, while the
            // aliasing this exists for — two DIFFERENT bindings naming one
            // resource, one reading and one writing — is still caught.
            plan.add_write(v.resource, res.generation, res.usage & USAGE_CANDIDATE != 0)
        } else {
            plan.add_read(
                v.resource,
                res.generation,
                self.candidate_pending(v.resource),
            )
        }
    }

    fn bind_texture(
        &self,
        h: u64,
        decl: &PackBinding,
        owner: u16,
        plan: &mut Plan<'_>,
    ) -> Result<(), (u16, u32)> {
        let (vidx, v, res) = self.live_view(h, owner)?;
        if !v.texture || res.kind != KIND_TEXTURE {
            return Err((REASON_BAD_KIND, res.kind as u32));
        }
        if v.rights & (RIGHT_BIND | RIGHT_READ) != RIGHT_BIND | RIGHT_READ {
            return Err((REASON_ACCESS_DENIED, RIGHT_BIND | RIGHT_READ));
        }
        if v.usage & USAGE_TEXTURE_SAMPLE == 0 {
            return Err((REASON_USAGE_DENIED, USAGE_TEXTURE_SAMPLE));
        }
        let (dim, sample, ms) = texture_decl(decl);
        if v.dimension != dim || ms != (res.sample_count > 1) {
            return Err((REASON_BAD_KIND, dim as u32));
        }
        let facts = self.limits.format_facts(v.format);
        let info = format_info(v.format).ok_or((REASON_UNSUPPORTED_FEATURE, v.format))?;
        if facts & FMT_SAMPLE == 0 {
            return Err((REASON_UNSUPPORTED_FEATURE, v.format));
        }
        // One aspect is sampled, and it decides the sample type.
        let fmt_sample = if v.aspect == ASPECT_STENCIL {
            SAMPLE_UINT
        } else {
            info.sample
        };
        let ok = match sample {
            SAMPLE_FLOAT => {
                matches!(fmt_sample, SAMPLE_FLOAT | SAMPLE_UNFILTERABLE_FLOAT)
                    && facts & FMT_FILTER != 0
            }
            SAMPLE_UNFILTERABLE_FLOAT => matches!(
                fmt_sample,
                SAMPLE_FLOAT | SAMPLE_UNFILTERABLE_FLOAT | SAMPLE_DEPTH
            ),
            other => fmt_sample == other,
        };
        if !ok || v.aspect.count_ones() != 1 {
            return Err((REASON_BAD_KIND, v.format));
        }
        plan.add_read(
            v.resource,
            res.generation,
            self.candidate_pending(v.resource),
        )?;
        plan.add_object(KIND_VIEW, vidx, v.generation)
    }

    fn bind_storage_texture(
        &self,
        h: u64,
        decl: &PackBinding,
        owner: u16,
        plan: &mut Plan<'_>,
    ) -> Result<(), (u16, u32)> {
        let (vidx, v, res) = self.live_view(h, owner)?;
        if !v.texture || res.kind != KIND_TEXTURE {
            return Err((REASON_BAD_KIND, res.kind as u32));
        }
        if v.rights & RIGHT_BIND == 0 {
            return Err((REASON_ACCESS_DENIED, RIGHT_BIND));
        }
        if v.usage & USAGE_STORAGE == 0 {
            return Err((REASON_USAGE_DENIED, USAGE_STORAGE));
        }
        let (dim, _, _) = texture_decl(decl);
        if v.dimension != dim || v.format != decl.align || v.mip_count != 1 || res.sample_count != 1
        {
            return Err((REASON_BAD_KIND, v.format));
        }
        if self.limits.format_facts(v.format) & FMT_STORAGE == 0 {
            return Err((REASON_UNSUPPORTED_FEATURE, v.format));
        }
        self.bind_access(&v, &res, decl.access, plan)?;
        plan.add_object(KIND_VIEW, vidx, v.generation)
    }

    fn bind_sampler(
        &self,
        h: u64,
        decl: &PackBinding,
        owner: u16,
        plan: &mut Plan<'_>,
    ) -> Result<(), (u16, u32)> {
        let idx = self
            .check_handle(h, KIND_SAMPLER, owner)
            .map_err(|r| (r, 0))?;
        let s = self.t.resources[idx as usize];
        if s.rights & RIGHT_BIND == 0 {
            return Err((REASON_ACCESS_DENIED, RIGHT_BIND));
        }
        let want = decl.min_size.to_le_bytes()[0];
        let ok = match want {
            SAMPLER_BIND_COMPARISON => s.sampler & SAMPLER_COMPARISON != 0,
            SAMPLER_BIND_FILTERING => s.sampler & SAMPLER_COMPARISON == 0,
            _ => s.sampler == 0,
        };
        if !ok {
            return Err((REASON_BAD_KIND, s.sampler as u32));
        }
        plan.add_read(idx, s.generation, false)
    }

    /// A view a draw or an indirect item reads geometry or arguments from.
    pub fn check_geometry(
        &self,
        vh: u64,
        owner: u16,
        usage: u32,
        plan: &mut Plan<'_>,
    ) -> Result<ViewSlot, (u16, u32)> {
        let (vidx, v, res) = self.live_view(vh, owner)?;
        if res.kind != KIND_BUFFER {
            return Err((REASON_BAD_KIND, res.kind as u32));
        }
        if v.usage & usage == 0 {
            return Err((REASON_USAGE_DENIED, usage));
        }
        if v.rights & (RIGHT_READ | RIGHT_BIND) != (RIGHT_READ | RIGHT_BIND) {
            return Err((REASON_ACCESS_DENIED, RIGHT_READ | RIGHT_BIND));
        }
        // Geometry produced by a compute dispatch is read here directly — the
        // compute→CPU→raster detour this contract exists to remove.
        plan.add_read(
            v.resource,
            res.generation,
            self.candidate_pending(v.resource),
        )?;
        plan.add_object(KIND_VIEW, vidx, v.generation)?;
        Ok(v)
    }

    // ── Compute ─────────────────────────────────────────────────────────

    fn check_grid(&self, binds: &Binds, g: [u32; 3]) -> Result<(), (u16, u32)> {
        let pl = self.t.pipelines[binds.pipeline as usize];
        let catalogue_max = self.t.programs[pl.program as usize].max_grid;
        for (d, &n) in g.iter().enumerate() {
            if n > self.limits.max_grid[d] || (catalogue_max != 0 && n > catalogue_max) {
                return Err((REASON_OVERSIZE, n));
            }
        }
        Ok(())
    }

    fn v_dispatch(
        &self,
        item: &[u8],
        owner: u16,
        plan: &mut Plan<'_>,
    ) -> Result<usize, (u16, u32)> {
        let b = self.parse_binds(item, owner, QUEUE_COMPUTE, plan)?;
        let g = [
            le::u32_at(item, b.next).ok_or((REASON_MALFORMED, 0))?,
            le::u32_at(item, b.next + 4).ok_or((REASON_MALFORMED, 0))?,
            le::u32_at(item, b.next + 8).ok_or((REASON_MALFORMED, 0))?,
        ];
        if g.contains(&0) {
            return Err((REASON_MALFORMED, 0));
        }
        self.check_grid(&b, g)?;
        self.check_bindings(item, &b, owner, plan)?;
        Ok(b.next + 12)
    }

    /// Indirect arguments: aligned, in range, readable as indirect.
    fn check_args(
        &self,
        args: u64,
        offset: u64,
        span: u64,
        owner: u16,
        plan: &mut Plan<'_>,
    ) -> Result<(), (u16, u32)> {
        let v = self.check_geometry(args, owner, USAGE_INDIRECT, plan)?;
        if !offset.is_multiple_of(INDIRECT_ALIGN as u64) {
            return Err((REASON_BAD_ALIGNMENT, INDIRECT_ALIGN));
        }
        let end = offset.checked_add(span).ok_or((REASON_BAD_RANGE, 0))?;
        if end > v.length {
            return Err((REASON_BAD_RANGE, 0));
        }
        Ok(())
    }

    fn v_dispatch_indirect(
        &self,
        item: &[u8],
        owner: u16,
        plan: &mut Plan<'_>,
    ) -> Result<usize, (u16, u32)> {
        let b = self.parse_binds(item, owner, QUEUE_COMPUTE, plan)?;
        let args = le::u64_at(item, b.next).ok_or((REASON_MALFORMED, 0))?;
        let offset = le::u64_at(item, b.next + 8).ok_or((REASON_MALFORMED, 0))?;
        self.check_bindings(item, &b, owner, plan)?;
        self.check_args(args, offset, INDIRECT_DISPATCH_LEN as u64, owner, plan)?;
        Ok(b.next + 16)
    }

    // ── Copies ──────────────────────────────────────────────────────────

    fn v_copy(&self, item: &[u8], owner: u16, plan: &mut Plan<'_>) -> Result<usize, (u16, u32)> {
        let src = le::u64_at(item, 1).ok_or((REASON_MALFORMED, 0))?;
        let dst = le::u64_at(item, 9).ok_or((REASON_MALFORMED, 0))?;
        let len = le::u64_at(item, 17).ok_or((REASON_MALFORMED, 0))?;
        if len == 0 {
            return Err((REASON_MALFORMED, 0));
        }
        let (s_res, s_off) = self.resolve_read_range(src, owner, 0, len)?;
        let (d_res, d_off) = self.resolve_write_range(dst, owner, 0, len)?;
        check_whole_words(&[s_off, d_off, len])?;
        if s_res == d_res {
            return Err((REASON_ALIASED_OUTPUT, 0));
        }
        let s = self.t.resources[s_res as usize];
        let d = self.t.resources[d_res as usize];
        for (res, usage) in [(&s, USAGE_COPY_SRC), (&d, USAGE_COPY_DST)] {
            if res.kind != KIND_BUFFER {
                return Err((REASON_BAD_KIND, res.kind as u32));
            }
            if res.usage & usage == 0 {
                return Err((REASON_USAGE_DENIED, usage));
            }
        }
        plan.add_read(s_res, s.generation, self.candidate_pending(s_res))?;
        plan.add_write(d_res, d.generation, d.usage & USAGE_CANDIDATE != 0)?;
        plan.add_object(KIND_VIEW, handle_index(src), handle_generation(src))?;
        plan.add_object(KIND_VIEW, handle_index(dst), handle_generation(dst))?;
        Ok(25)
    }

    fn v_texture_copy(
        &self,
        item: &[u8],
        owner: u16,
        plan: &mut Plan<'_>,
    ) -> Result<usize, (u16, u32)> {
        let op = item[0];
        let (len, src_tex, dst_tex) = match op {
            ITEM_COPY_BUFFER_TEXTURE => (COPY_ITEM_LEN_BT, false, true),
            ITEM_COPY_TEXTURE_BUFFER => (COPY_ITEM_LEN_BT, true, false),
            _ => (COPY_ITEM_LEN_TT, true, true),
        };
        if item.len() < len {
            return Err((REASON_MALFORMED, 0));
        }
        let src_len = if src_tex {
            COPY_TEXTURE_LEN
        } else {
            COPY_BUFFER_LEN
        };
        let dst_len = if dst_tex {
            COPY_TEXTURE_LEN
        } else {
            COPY_BUFFER_LEN
        };
        let extent = CopyExtent::decode(item, 1 + src_len + dst_len).map_err(|r| (r, 0))?;
        // Resolve the texture side(s) first: the format and aspect they name
        // decide how the buffer side is laid out.
        let mut fmt = (FORMAT_NONE, 0u8);
        let mut src_res = NO_SLOT;
        if src_tex {
            let tc = TextureCopy::decode(item, 1).map_err(|r| (r, 0))?;
            let (res, f) = self.check_texture_copy(&tc, &extent, owner, false, plan)?;
            src_res = res;
            fmt = (f, tc.aspect);
        }
        if dst_tex {
            let tc = TextureCopy::decode(item, 1 + src_len).map_err(|r| (r, 0))?;
            let (res, f) = self.check_texture_copy(&tc, &extent, owner, true, plan)?;
            if src_tex {
                if res == src_res {
                    return Err((REASON_ALIASED_OUTPUT, 0));
                }
                if f != fmt.0 || tc.aspect != fmt.1 {
                    return Err((REASON_BAD_KIND, f));
                }
            }
            fmt = (f, tc.aspect);
        }
        if !src_tex {
            let bc = BufferCopy::decode(item, 1).map_err(|r| (r, 0))?;
            self.check_buffer_copy(&bc, fmt, &extent, owner, false, plan)?;
        }
        if !dst_tex {
            let bc = BufferCopy::decode(item, 1 + src_len).map_err(|r| (r, 0))?;
            self.check_buffer_copy(&bc, fmt, &extent, owner, true, plan)?;
        }
        Ok(len)
    }

    /// The texture side of a copy, answering its resource and format.
    fn check_texture_copy(
        &self,
        tc: &TextureCopy,
        extent: &CopyExtent,
        owner: u16,
        write: bool,
        plan: &mut Plan<'_>,
    ) -> Result<(u16, u32), (u16, u32)> {
        let (vidx, v, res) = self.live_view(tc.view, owner)?;
        if !v.texture || res.kind != KIND_TEXTURE || res.sample_count != 1 {
            return Err((REASON_BAD_KIND, res.kind as u32));
        }
        let (usage, right) = if write {
            (USAGE_COPY_DST, RIGHT_WRITE)
        } else {
            (USAGE_COPY_SRC, RIGHT_READ)
        };
        if v.usage & usage == 0 {
            return Err((REASON_USAGE_DENIED, usage));
        }
        if v.rights & right == 0 {
            return Err((REASON_ACCESS_DENIED, right));
        }
        if write && res.sealed {
            return Err((REASON_SEALED, 0));
        }
        if self.limits.format_facts(v.format) & FMT_COPY == 0 {
            return Err((REASON_UNSUPPORTED_FEATURE, v.format));
        }
        let info = format_info(v.format).ok_or((REASON_UNSUPPORTED_FEATURE, v.format))?;
        // One aspect per copy, and one the format has.
        if tc.aspect.count_ones() != 1 || info.aspect & tc.aspect == 0 {
            return Err((REASON_MALFORMED, tc.aspect as u32));
        }
        copy_block_bytes(v.format, tc.aspect).ok_or((REASON_UNSUPPORTED_FEATURE, v.format))?;
        if tc.mip >= v.mip_count as u32 {
            return Err((REASON_BAD_RANGE, tc.mip));
        }
        let level = v.base_mip as u32 + tc.mip;
        let lw = (res.width >> level).max(1);
        let lh = (res.height >> level).max(1);
        let (bw, bh) = (info.block_w as u32, info.block_h as u32);
        // Block-aligned origins and extents; an extent may stop short of a
        // block only where it meets the edge of the level.
        let x_end =
            tc.x.checked_add(extent.width)
                .ok_or((REASON_BAD_RANGE, 0))?;
        let y_end =
            tc.y.checked_add(extent.height)
                .ok_or((REASON_BAD_RANGE, 0))?;
        if !tc.x.is_multiple_of(bw)
            || !tc.y.is_multiple_of(bh)
            || !(extent.width.is_multiple_of(bw) || x_end == lw)
            || !(extent.height.is_multiple_of(bh) || y_end == lh)
        {
            return Err((REASON_BAD_ALIGNMENT, bw));
        }
        // Compressed levels are stored in whole blocks: an edge level smaller
        // than a block still occupies one.
        let pw = info.blocks_w(lw) * bw;
        let ph = info.blocks_h(lh) * bh;
        if x_end > pw || y_end > ph {
            return Err((REASON_BAD_RANGE, 0));
        }
        let z_end =
            tc.z.checked_add(extent.depth_or_layers)
                .ok_or((REASON_BAD_RANGE, 0))?;
        let z_cap = if res.dimension == TEXTURE_DIM_3D {
            (res.depth_or_layers >> level).max(1)
        } else {
            v.layer_count
        };
        if z_end > z_cap {
            return Err((REASON_BAD_RANGE, 0));
        }
        if write {
            plan.add_write(v.resource, res.generation, res.usage & USAGE_CANDIDATE != 0)?;
        } else {
            plan.add_read(
                v.resource,
                res.generation,
                self.candidate_pending(v.resource),
            )?;
        }
        plan.add_object(KIND_VIEW, vidx, v.generation)?;
        Ok((v.resource, v.format))
    }

    /// The buffer side of a texture copy, laid out for `fmt`.
    fn check_buffer_copy(
        &self,
        bc: &BufferCopy,
        (format, aspect): (u32, u8),
        extent: &CopyExtent,
        owner: u16,
        write: bool,
        plan: &mut Plan<'_>,
    ) -> Result<(), (u16, u32)> {
        let (vidx, v, res) = self.live_view(bc.view, owner)?;
        if res.kind != KIND_BUFFER {
            return Err((REASON_BAD_KIND, res.kind as u32));
        }
        let (usage, right) = if write {
            (USAGE_COPY_DST, RIGHT_WRITE)
        } else {
            (USAGE_COPY_SRC, RIGHT_READ)
        };
        if v.usage & usage == 0 {
            return Err((REASON_USAGE_DENIED, usage));
        }
        if v.rights & right == 0 {
            return Err((REASON_ACCESS_DENIED, right));
        }
        if write && res.sealed {
            return Err((REASON_SEALED, 0));
        }
        // Laid out from the buffer's start, which is where a device counts from.
        let in_buffer = BufferCopy {
            offset: v
                .offset
                .checked_add(bc.offset)
                .ok_or((REASON_BAD_RANGE, 0))?,
            ..*bc
        };
        let align = self.limits.row_pitch_align;
        let span =
            copy_buffer_span(format, aspect, &in_buffer, extent, align).map_err(|r| (r, 0))?;
        let end = bc.offset.checked_add(span).ok_or((REASON_BAD_RANGE, 0))?;
        if end > v.length {
            return Err((REASON_BAD_RANGE, 0));
        }
        if write {
            plan.add_write(v.resource, res.generation, res.usage & USAGE_CANDIDATE != 0)?;
        } else {
            plan.add_read(
                v.resource,
                res.generation,
                self.candidate_pending(v.resource),
            )?;
        }
        plan.add_object(KIND_VIEW, vidx, v.generation)
    }

    // ── Passes ──────────────────────────────────────────────────────────

    fn v_begin_pass(
        &self,
        item: &[u8],
        owner: u16,
        plan: &mut Plan<'_>,
    ) -> Result<usize, (u16, u32)> {
        let target = le::u64_at(item, 1).ok_or((REASON_MALFORMED, 0))?;
        let _flags = le::u32_at(item, 9).ok_or((REASON_MALFORMED, 0))?;
        let _clear = le::u32_at(item, 13).ok_or((REASON_MALFORMED, 0))?;
        let tidx = self.check_resource(target, owner).map_err(|r| (r, 0))?;
        let t = self.t.resources[tidx as usize];
        if t.usage & USAGE_RENDER_TARGET == 0 {
            return Err((REASON_USAGE_DENIED, USAGE_RENDER_TARGET));
        }
        plan.add_write(tidx, t.generation, t.usage & USAGE_CANDIDATE != 0)?;
        Ok(17)
    }

    /// One attachment view: a single-mip, single-layer 2D texture view the
    /// pass renders into. Answers its view, texture and extent.
    fn attachment(&self, h: u64, owner: u16) -> Result<Attachment, (u16, u32)> {
        let (vidx, v, res) = self.live_view(h, owner)?;
        if !v.texture || res.kind != KIND_TEXTURE {
            return Err((REASON_BAD_KIND, res.kind as u32));
        }
        if v.usage & USAGE_RENDER_TARGET == 0 {
            return Err((REASON_USAGE_DENIED, USAGE_RENDER_TARGET));
        }
        if v.rights & RIGHT_WRITE == 0 {
            return Err((REASON_ACCESS_DENIED, RIGHT_WRITE));
        }
        if res.sealed {
            return Err((REASON_SEALED, 0));
        }
        if v.mip_count != 1
            || v.layer_count != 1
            || !matches!(v.dimension, TEXTURE_DIM_2D | TEXTURE_DIM_2D_ARRAY)
        {
            return Err((REASON_BAD_KIND, v.dimension as u32));
        }
        if self.limits.format_facts(v.format) & FMT_RENDER == 0 {
            return Err((REASON_UNSUPPORTED_FEATURE, v.format));
        }
        let w = (res.width >> v.base_mip).max(1);
        let h = (res.height >> v.base_mip).max(1);
        Ok((vidx, v, res, w, h))
    }

    fn v_begin_pass_ext(
        &self,
        item: &[u8],
        owner: u16,
        plan: &mut Plan<'_>,
    ) -> Result<(usize, PassState), (u16, u32)> {
        let colour_count = get_u8(item, 1).ok_or((REASON_MALFORMED, 0))? as usize;
        let flags = get_u8(item, 2).ok_or((REASON_MALFORMED, 0))?;
        let samples = get_u8(item, 3).ok_or((REASON_MALFORMED, 0))?;
        if get_u8(item, 4) != Some(0) || flags & !(PASS_EXT_VIEWPORT | PASS_EXT_SCISSOR) != 0 {
            return Err((REASON_MALFORMED, 0));
        }
        if colour_count > MAX_COLOUR_ATTACHMENTS
            || colour_count as u32 > self.limits.max_colour_attachments
        {
            return Err((REASON_OVERSIZE, colour_count as u32));
        }
        if !self.limits.sample_count_ok(samples) {
            return Err((REASON_UNSUPPORTED_FEATURE, samples as u32));
        }
        if samples > 1 {
            self.need(FEATURE_MULTISAMPLE)?;
        }
        let len =
            5 + colour_count * COLOUR_ATTACHMENT_LEN + DEPTH_ATTACHMENT_LEN + PASS_EXT_TAIL_LEN;
        if item.len() < len {
            return Err((REASON_MALFORMED, 0));
        }
        let mut st = PassState {
            explicit: true,
            unknown: false,
            colour_count: colour_count as u8,
            colour_formats: [0; MAX_COLOUR_ATTACHMENTS],
            depth_format: 0,
            sample_count: samples,
        };
        let mut extent: Option<(u32, u32)> = None;
        let mut same_extent = |w: u32, h: u32| -> Result<(), (u16, u32)> {
            match extent {
                None => {
                    extent = Some((w, h));
                    Ok(())
                }
                Some(e) if e == (w, h) => Ok(()),
                Some(_) => Err((REASON_BAD_RANGE, w)),
            }
        };
        for i in 0..colour_count {
            let a = ColourAttachment::decode(item, 5 + i * COLOUR_ATTACHMENT_LEN)
                .map_err(|r| (r, 0))?;
            if a.load > LOAD_CLEAR || a.store > STORE_DISCARD {
                return Err((REASON_MALFORMED, 0));
            }
            if a.clear.iter().any(|c| !fbits::is_finite(*c)) {
                return Err((REASON_MALFORMED, 0));
            }
            let (vidx, v, res, w, h) = self.attachment(a.view, owner)?;
            if !format_is_colour(v.format) || res.sample_count != samples {
                return Err((REASON_BAD_KIND, v.format));
            }
            same_extent(w, h)?;
            st.colour_formats[i] = v.format as u8;
            plan.add_write(v.resource, res.generation, res.usage & USAGE_CANDIDATE != 0)?;
            plan.add_object(KIND_VIEW, vidx, v.generation)?;
            if a.resolve != HANDLE_NONE {
                if samples == 1 {
                    return Err((REASON_MALFORMED, 0));
                }
                let (ridx, rv, rres, rw, rh) = self.attachment(a.resolve, owner)?;
                if rv.format != v.format
                    || rres.sample_count != 1
                    || (rw, rh) != (w, h)
                    || self.limits.format_facts(rv.format) & FMT_RESOLVE == 0
                {
                    return Err((REASON_BAD_KIND, rv.format));
                }
                if rv.resource == v.resource {
                    return Err((REASON_ALIASED_OUTPUT, 0));
                }
                plan.add_write(
                    rv.resource,
                    rres.generation,
                    rres.usage & USAGE_CANDIDATE != 0,
                )?;
                plan.add_object(KIND_VIEW, ridx, rv.generation)?;
            }
        }
        let dat = 5 + colour_count * COLOUR_ATTACHMENT_LEN;
        let d = DepthAttachment::decode(item, dat).map_err(|r| (r, 0))?;
        if d.view != HANDLE_NONE {
            if d.depth_load > LOAD_CLEAR
                || d.depth_store > STORE_DISCARD
                || d.stencil_load > LOAD_CLEAR
                || d.stencil_store > STORE_DISCARD
            {
                return Err((REASON_MALFORMED, 0));
            }
            if !fbits::in_unit(d.depth_clear) {
                return Err((REASON_MALFORMED, 0));
            }
            let (vidx, v, res, w, h) = self.attachment(d.view, owner)?;
            if !format_is_depth(v.format) || res.sample_count != samples {
                return Err((REASON_BAD_KIND, v.format));
            }
            same_extent(w, h)?;
            st.depth_format = v.format as u8;
            plan.add_write(v.resource, res.generation, res.usage & USAGE_CANDIDATE != 0)?;
            plan.add_object(KIND_VIEW, vidx, v.generation)?;
        } else if colour_count == 0 {
            // Nothing to render into.
            return Err((REASON_MALFORMED, 0));
        }
        let (ew, eh) = extent.unwrap_or((0, 0));
        let tail = dat + DEPTH_ATTACHMENT_LEN;
        if flags & PASS_EXT_VIEWPORT != 0 {
            // The values as bits, checked in integers (`fbits`).
            let f = |i: usize| -> Result<u32, (u16, u32)> {
                le::u32_at(item, tail + i * 4).ok_or((REASON_MALFORMED, 0))
            };
            let (x, y, w, h, zmin, zmax) = (f(0)?, f(1)?, f(2)?, f(3)?, f(4)?, f(5)?);
            if ![x, y, w, h].iter().all(|v| fbits::is_finite(*v))
                || !fbits::lt(0, w)
                || !fbits::lt(0, h)
                || !fbits::in_unit(zmin)
                || !fbits::in_unit(zmax)
                || fbits::lt(zmax, zmin)
            {
                return Err((REASON_MALFORMED, 0));
            }
        }
        if flags & PASS_EXT_SCISSOR != 0 {
            let at = tail + 24;
            let u = |i: usize| le::u32_at(item, at + i * 4).ok_or((REASON_MALFORMED, 0));
            let (x, y, w, h) = (u(0)?, u(1)?, u(2)?, u(3)?);
            if x.checked_add(w).is_none_or(|e| e > ew) || y.checked_add(h).is_none_or(|e| e > eh) {
                return Err((REASON_BAD_RANGE, 0));
            }
        }
        Ok((len, st))
    }

    /// A draw's pipeline must render exactly the pass's attachments.
    fn check_pass_compat(&self, pipe: u16, pass: Option<PassState>) -> Result<(), (u16, u32)> {
        let pl = &self.t.pipelines[pipe as usize];
        let Some(st) = pass else {
            return Err((REASON_MALFORMED, 0));
        };
        if st.unknown {
            return Ok(());
        }
        if pl.explicit != st.explicit {
            return Err((REASON_BAD_KIND, 0));
        }
        if st.explicit
            && (pl.colour_count != st.colour_count
                || pl.colour_formats[..pl.colour_count as usize]
                    != st.colour_formats[..st.colour_count as usize]
                || pl.depth_format != st.depth_format
                || pl.sample_count != st.sample_count)
        {
            return Err((REASON_BAD_KIND, 0));
        }
        Ok(())
    }

    // ── Draws ───────────────────────────────────────────────────────────

    fn v_draw(
        &self,
        item: &[u8],
        owner: u16,
        plan: &mut Plan<'_>,
        pass: Option<PassState>,
    ) -> Result<usize, (u16, u32)> {
        let b = self.parse_binds(item, owner, QUEUE_RASTER, plan)?;
        self.check_pass_compat(b.pipeline, pass)?;
        let n = b.next;
        let vertex = le::u64_at(item, n).ok_or((REASON_MALFORMED, 0))?;
        let index = le::u64_at(item, n + 8).ok_or((REASON_MALFORMED, 0))?;
        let _first = le::u32_at(item, n + 16).ok_or((REASON_MALFORMED, 0))?;
        let count = le::u32_at(item, n + 20).ok_or((REASON_MALFORMED, 0))?;
        let instances = le::u32_at(item, n + 24).ok_or((REASON_MALFORMED, 0))?;
        if count == 0 || instances == 0 {
            return Err((REASON_MALFORMED, 0));
        }
        if self.t.pipelines[b.pipeline as usize].vertex_buffers > 1 {
            return Err((REASON_MALFORMED, 0));
        }
        self.check_bindings(item, &b, owner, plan)?;
        self.check_geometry(vertex, owner, USAGE_VERTEX, plan)?;
        if index != HANDLE_NONE {
            self.check_geometry(index, owner, USAGE_INDEX, plan)?;
        }
        Ok(n + 28)
    }

    /// The streams of an extended or indirect draw:
    /// `[index_format u8][vb_count u8][pad u16][vertex u64 × n][index u64]`.
    /// Answers the offset after them and the views, for range checks.
    fn draw_streams(
        &self,
        item: &[u8],
        at: usize,
        pipe: u16,
        owner: u16,
        plan: &mut Plan<'_>,
    ) -> Result<Streams, (u16, u32)> {
        let pl = self.t.pipelines[pipe as usize];
        let fmt = get_u8(item, at).ok_or((REASON_MALFORMED, 0))?;
        let n = get_u8(item, at + 1).ok_or((REASON_MALFORMED, 0))? as usize;
        if le::u16_at(item, at + 2) != Some(0) || !matches!(fmt, INDEX_NONE | INDEX_U16 | INDEX_U32)
        {
            return Err((REASON_MALFORMED, 0));
        }
        if n != pl.vertex_buffers as usize {
            return Err((REASON_MALFORMED, pl.vertex_buffers as u32));
        }
        let mut vbs = [None; MAX_VERTEX_BUFFERS];
        for (i, slot) in vbs.iter_mut().enumerate().take(n) {
            let h = le::u64_at(item, at + 4 + i * 8).ok_or((REASON_MALFORMED, 0))?;
            *slot = Some(self.check_geometry(h, owner, USAGE_VERTEX, plan)?);
        }
        let ih = le::u64_at(item, at + 4 + n * 8).ok_or((REASON_MALFORMED, 0))?;
        let index = if fmt == INDEX_NONE {
            if ih != HANDLE_NONE {
                return Err((REASON_MALFORMED, 0));
            }
            None
        } else {
            let v = self.check_geometry(ih, owner, USAGE_INDEX, plan)?;
            let size = if fmt == INDEX_U16 { 2 } else { 4 };
            if !v.offset.is_multiple_of(size) {
                return Err((REASON_BAD_ALIGNMENT, size as u32));
            }
            // A strip restarts on the all-ones index of the width its
            // pipeline was built for, so a strip draw uses that width.
            if pl.strip && pl.strip_index != fmt {
                return Err((REASON_BAD_KIND, fmt as u32));
            }
            Some(v)
        };
        Ok((at + 4 + n * 8 + 8, fmt, vbs, index))
    }

    fn v_draw_ext(
        &self,
        item: &[u8],
        owner: u16,
        plan: &mut Plan<'_>,
        pass: Option<PassState>,
    ) -> Result<usize, (u16, u32)> {
        let b = self.parse_binds(item, owner, QUEUE_RASTER, plan)?;
        self.check_pass_compat(b.pipeline, pass)?;
        self.check_bindings(item, &b, owner, plan)?;
        let (at, fmt, vbs, index) = self.draw_streams(item, b.next, b.pipeline, owner, plan)?;
        let u = |o: usize| le::u32_at(item, at + o).ok_or((REASON_MALFORMED, 0));
        let (first, count, base_vertex, first_instance, instances) =
            (u(0)?, u(4)?, u(8)? as i32, u(12)?, u(16)?);
        if first_instance != 0 {
            self.need(FEATURE_FIRST_INSTANCE)?;
        }
        if fmt == INDEX_NONE && base_vertex != 0 {
            return Err((REASON_MALFORMED, 0));
        }
        // Checked ranges, for the reads the item itself determines. Indexed
        // vertex reads are data-dependent and bounded by the device.
        let pl = self.t.pipelines[b.pipeline as usize];
        let within = |v: &ViewSlot, n: u64, stride: u64| -> Result<(), (u16, u32)> {
            if n == 0 {
                return Ok(());
            }
            let need = n.checked_mul(stride).ok_or((REASON_BAD_RANGE, 0))?;
            if need > v.length {
                return Err((REASON_BAD_RANGE, 0));
            }
            Ok(())
        };
        if count != 0 && instances != 0 {
            let vend = (first as u64)
                .checked_add(count as u64)
                .ok_or((REASON_BAD_RANGE, 0))?;
            let iend = (first_instance as u64)
                .checked_add(instances as u64)
                .ok_or((REASON_BAD_RANGE, 0))?;
            for (i, v) in vbs.iter().enumerate().take(pl.vertex_buffers as usize) {
                let Some(v) = v else { continue };
                let stride = pl.vb_stride[i] as u64;
                if pl.vb_instance[i] {
                    within(v, iend, stride)?;
                } else if fmt == INDEX_NONE {
                    within(v, vend, stride)?;
                }
            }
            if let Some(iv) = index {
                within(&iv, vend, if fmt == INDEX_U16 { 2 } else { 4 })?;
            }
        }
        Ok(at + 20)
    }

    fn v_draw_indirect(
        &self,
        item: &[u8],
        owner: u16,
        plan: &mut Plan<'_>,
        pass: Option<PassState>,
    ) -> Result<usize, (u16, u32)> {
        let b = self.parse_binds(item, owner, QUEUE_RASTER, plan)?;
        self.check_pass_compat(b.pipeline, pass)?;
        self.check_bindings(item, &b, owner, plan)?;
        let (at, fmt, _, _) = self.draw_streams(item, b.next, b.pipeline, owner, plan)?;
        self.need(if fmt == INDEX_NONE {
            FEATURE_INDIRECT_DRAW
        } else {
            FEATURE_INDIRECT_DRAW_INDEXED
        })?;
        let args = le::u64_at(item, at).ok_or((REASON_MALFORMED, 0))?;
        let offset = le::u64_at(item, at + 8).ok_or((REASON_MALFORMED, 0))?;
        let count = le::u32_at(item, at + 16).ok_or((REASON_MALFORMED, 0))?;
        let stride = le::u32_at(item, at + 20).ok_or((REASON_MALFORMED, 0))?;
        let rec = if fmt == INDEX_NONE {
            INDIRECT_DRAW_LEN
        } else {
            INDIRECT_DRAW_INDEXED_LEN
        } as u64;
        if !stride.is_multiple_of(INDIRECT_ALIGN) || (stride as u64) < rec {
            return Err((REASON_BAD_ALIGNMENT, stride));
        }
        if count > self.limits.max_indirect_draws {
            return Err((REASON_OVERSIZE, self.limits.max_indirect_draws));
        }
        plan.indirect_draws = plan.indirect_draws.saturating_add(count);
        // Admission reserves against the declared count; a device-written
        // record can change what a draw does, never how many there are.
        let span = if count == 0 {
            0
        } else {
            (stride as u64)
                .checked_mul(count as u64 - 1)
                .and_then(|v| v.checked_add(rec))
                .ok_or((REASON_BAD_RANGE, 0))?
        };
        self.check_args(args, offset, span, owner, plan)?;
        Ok(at + 24)
    }

    // ── Retained lists ──────────────────────────────────────────────────

    fn v_execute_list(
        &self,
        item: &[u8],
        owner: u16,
        queue: u8,
        plan: &mut Plan<'_>,
        pass: Option<PassState>,
    ) -> Result<usize, (u16, u32)> {
        let h = le::u64_at(item, 1).ok_or((REASON_MALFORMED, 0))?;
        let idx = self
            .check_handle(h, KIND_ITEM_LIST, owner)
            .map_err(|r| (r, 0))?;
        let l = self.t.lists[idx as usize];
        if !l.ready {
            return Err((REASON_NOT_READY, 0));
        }
        // A list runs only where its items would have been admitted inline:
        // on its own queue class or a general one, and a raster list inside
        // the pass it draws into.
        if l.queue != queue && queue != QUEUE_GENERAL {
            return Err((REASON_BAD_KIND, l.queue as u32));
        }
        if (l.queue == QUEUE_RASTER) != pass.is_some() {
            return Err((REASON_MALFORMED, l.queue as u32));
        }
        plan.add_list(idx, l.generation)?;
        plan.indirect_draws = plan.indirect_draws.saturating_add(l.indirect_draws);
        let w = self.t.refs_per_list();
        let at = idx as usize * w;
        for r in &self.t.list_refs[at..at + l.ref_count as usize] {
            match r.kind {
                REF_RESOURCE => {
                    let res = self.t.resources[r.slot as usize];
                    if !res.live || res.retiring || res.generation != r.gen {
                        return Err((REASON_BAD_HANDLE, r.slot as u32));
                    }
                    if res.residency != RESIDENCY_RESIDENT {
                        return Err((REASON_RESIDENCY, res.residency as u32));
                    }
                    if r.role & PLAN_WRITE != 0 {
                        if res.sealed {
                            return Err((REASON_SEALED, r.slot as u32));
                        }
                        plan.add_write(r.slot, r.gen, r.role & PLAN_CANDIDATE != 0)?;
                    }
                    if r.role & PLAN_READ != 0 {
                        plan.add_read(r.slot, r.gen, self.candidate_pending(r.slot))?;
                    }
                }
                KIND_VIEW => {
                    let v = self.t.views[r.slot as usize];
                    if !v.live || v.generation != r.gen {
                        return Err((REASON_BAD_HANDLE, r.slot as u32));
                    }
                }
                KIND_PIPELINE => {
                    let p = self.t.pipelines[r.slot as usize];
                    if !p.live || !p.ready || p.generation != r.gen {
                        return Err((REASON_BAD_HANDLE, r.slot as u32));
                    }
                    if p.kind == QUEUE_RASTER {
                        self.check_pass_compat(r.slot, pass)?;
                    }
                }
                _ => return Err((REASON_MALFORMED, 0)),
            }
        }
        Ok(9)
    }

    pub fn op_create_item_list(
        &mut self,
        owner: u16,
        hdr: &Header,
        p: &[u8],
        reserve: usize,
    ) -> Result<Work, (u16, u32)> {
        self.need(FEATURE_ITEM_LIST)?;
        let list = le::u64_at(p, 0).ok_or((REASON_MALFORMED, 0))?;
        let queue = get_u8(p, 8).ok_or((REASON_MALFORMED, 0))?;
        let chunk_offset = le::u32_at(p, 12).ok_or((REASON_MALFORMED, 0))?;
        let total_len = le::u32_at(p, 16).ok_or((REASON_MALFORMED, 0))?;
        let digest: [u8; 32] = p
            .get(20..52)
            .and_then(|d| d.try_into().ok())
            .ok_or((REASON_MALFORMED, 0))?;
        let body = p.get(ITEM_LIST_HEAD..).ok_or((REASON_MALFORMED, 0))?;
        if p[9..12] != [0, 0, 0] || queue as usize >= QUEUE_COUNT {
            return Err((REASON_MALFORMED, 0));
        }
        if queue == QUEUE_RASTER {
            self.need(FEATURE_RASTER)?;
        }
        if queue == QUEUE_GENERAL {
            self.need(FEATURE_MIXED_SUBMIT)?;
        }
        if body.is_empty() || total_len == 0 || total_len > self.limits.max_item_list_bytes {
            return Err((REASON_OVERSIZE, total_len));
        }

        // Continuation: the handle ties the chunks together, exactly as for a
        // program pack.
        if list != HANDLE_NONE {
            let slot = self
                .check_handle(list, KIND_ITEM_LIST, owner)
                .map_err(|r| (r, 0))?;
            let s = self.t.lists[slot as usize];
            if s.ready || s.queue != queue || s.digest != digest {
                return Err((REASON_MALFORMED, 0));
            }
            if total_len != s.declared || chunk_offset != s.received {
                return Err((REASON_BAD_RANGE, s.received));
            }
            let end = chunk_offset as u64 + body.len() as u64;
            if end > s.declared as u64 {
                return Err((REASON_BAD_RANGE, s.declared));
            }
            let fence = self
                .alloc_fence(owner, hdr.op, hdr.corr, QUEUE_TRANSFER)
                .ok_or((REASON_FENCE_EXHAUSTED, 0))?;
            self.t.lists[slot as usize].received = end as u32;
            self.accept(fence, reserve);
            return Ok(Work::LoadItemList {
                fence,
                slot,
                chunk_offset,
                payload_offset: HEADER_LEN + ITEM_LIST_HEAD,
                chunk_len: body.len(),
            });
        }

        if chunk_offset != 0 || body.len() > total_len as usize {
            return Err((REASON_BAD_RANGE, 0));
        }
        let fence = self
            .alloc_fence(owner, hdr.op, hdr.corr, QUEUE_TRANSFER)
            .ok_or((REASON_FENCE_EXHAUSTED, 0))?;
        let Some(slot) = self.t.lists.iter().position(|l| !l.live).map(|i| i as u16) else {
            self.release_fence_slot(fence);
            return Err((REASON_HANDLE_EXHAUSTED, 0));
        };
        {
            let l = &mut self.t.lists[slot as usize];
            let g = next_gen(l.generation);
            *l = ItemListSlot::EMPTY;
            l.generation = g;
            l.live = true;
            l.owner = owner;
            l.queue = queue;
            l.declared = total_len;
            l.received = body.len() as u32;
            l.digest = digest;
        }
        self.accept(fence, reserve);
        let handle = self.handle_for(KIND_ITEM_LIST, slot, self.t.lists[slot as usize].generation);
        self.emit_handle(fence, handle);
        Ok(Work::LoadItemList {
            fence,
            slot,
            chunk_offset,
            payload_offset: HEADER_LEN + ITEM_LIST_HEAD,
            chunk_len: body.len(),
        })
    }

    /// Bytes of a chunked list still owed for `slot`.
    #[must_use]
    pub fn list_outstanding(&self, slot: u16) -> u32 {
        self.t
            .lists
            .get(slot as usize)
            .map_or(0, |l| l.declared.saturating_sub(l.received))
    }

    /// Validate an assembled list and make it executable.
    ///
    /// The backend calls this once it holds every declared byte. Nothing is
    /// executable before then, and a list that fails here is retired: no
    /// prefix of it is ever exposed.
    pub fn finish_item_list(&mut self, slot: u16, assembled: &[u8]) -> Result<(), (u16, u32)> {
        let Some(l) = self.t.lists.get(slot as usize).copied() else {
            return Err((REASON_BAD_HANDLE, 0));
        };
        if !l.live || l.ready {
            return Err((REASON_BAD_HANDLE, 0));
        }
        let retire = |d: &mut Self, e: (u16, u32)| {
            d.t.lists[slot as usize].live = false;
            Err(e)
        };
        if l.received != l.declared || assembled.len() != l.declared as usize {
            return retire(self, (REASON_BAD_RANGE, l.received));
        }
        if sha256(assembled) != l.digest {
            return retire(self, (REASON_BAD_PROGRAM, 0));
        }
        let ceiling = self.submission_ceiling();
        let scratch = core::mem::take(&mut self.t.plan);
        let r = {
            let mut plan = Plan::new(&mut *scratch, ceiling, l.queue == QUEUE_GENERAL, true);
            self.validate_items(l.owner, l.queue, assembled, &mut plan, true)
                .and_then(|()| self.store_list_refs(slot, &plan))
        };
        self.t.plan = scratch;
        if let Err(e) = r {
            return retire(self, e);
        }
        self.t.lists[slot as usize].ready = true;
        Ok(())
    }

    fn store_list_refs(&mut self, slot: u16, plan: &Plan<'_>) -> Result<(), (u16, u32)> {
        let w = self.t.refs_per_list();
        if plan.n > w {
            return Err((REASON_OVERSIZE, w as u32));
        }
        let at = slot as usize * w;
        let mut resources = 0u16;
        for (i, e) in plan.entries().iter().enumerate() {
            self.t.list_refs[at + i] = ListRef {
                kind: e.kind,
                role: e.flags & (PLAN_READ | PLAN_WRITE | PLAN_CANDIDATE),
                slot: e.slot,
                gen: e.gen,
            };
            if e.kind == REF_RESOURCE {
                // The list holds its resources against destruction, as a
                // fence does, until it is released.
                self.t.resources[e.slot as usize].in_flight += 1;
                resources += 1;
            }
        }
        let l = &mut self.t.lists[slot as usize];
        l.ref_count = plan.n as u16;
        l.resource_count = resources;
        l.indirect_draws = plan.indirect_draws;
        Ok(())
    }

    pub fn op_release_item_list(
        &mut self,
        owner: u16,
        hdr: &Header,
        p: &[u8],
        reserve: usize,
    ) -> Result<Work, (u16, u32)> {
        let h = le::u64_at(p, 0).ok_or((REASON_MALFORMED, 0))?;
        let idx = self
            .check_handle(h, KIND_ITEM_LIST, owner)
            .map_err(|r| (r, 0))?;
        // Work that executes the list is still to run, and the backend
        // encodes the list's bytes when it does.
        if self.t.lists[idx as usize].in_flight != 0 {
            return Err((REASON_IN_FLIGHT, 0));
        }
        let fence = self
            .alloc_fence(owner, hdr.op, hdr.corr, QUEUE_TRANSFER)
            .ok_or((REASON_FENCE_EXHAUSTED, 0))?;
        let w = self.t.refs_per_list();
        let at = idx as usize * w;
        let n = self.t.lists[idx as usize].ref_count as usize;
        for i in 0..n {
            let r = self.t.list_refs[at + i];
            self.t.list_refs[at + i] = ListRef::EMPTY;
            if r.kind == REF_RESOURCE {
                self.release_ref(r.slot, r.gen);
            }
        }
        {
            let l = &mut self.t.lists[idx as usize];
            l.live = false;
            l.ready = false;
            l.ref_count = 0;
        }
        self.accept(fence, reserve);
        Ok(Work::ReleaseItemList { fence, slot: idx })
    }

    /// Read-only access to a list slot.
    #[must_use]
    pub fn list(&self, slot: u16) -> Option<&ItemListSlot> {
        self.t.lists.get(slot as usize)
    }
}

/// Bytes one block of `format`'s `aspect` occupies in a buffer, or `None`
/// when that aspect has no portable buffer layout.
#[must_use]
pub const fn copy_block_bytes(format: u32, aspect: u8) -> Option<u32> {
    match (format, aspect) {
        (FORMAT_DEPTH16_UNORM, ASPECT_DEPTH) => Some(2),
        (FORMAT_DEPTH32_FLOAT | FORMAT_DEPTH32_FLOAT_STENCIL8, ASPECT_DEPTH) => Some(4),
        (FORMAT_DEPTH24_PLUS_STENCIL8 | FORMAT_DEPTH32_FLOAT_STENCIL8, ASPECT_STENCIL) => Some(1),
        (FORMAT_DEPTH24_PLUS | FORMAT_DEPTH24_PLUS_STENCIL8, ASPECT_DEPTH) => None,
        (_, ASPECT_COLOUR) => match format_info(format) {
            Some(i) if i.aspect == ASPECT_COLOUR => Some(i.block_bytes as u32),
            _ => None,
        },
        _ => None,
    }
}

/// Bytes the buffer side of a texture copy spans from its offset, after
/// checking its layout: offset block-aligned, `bytes_per_row` a multiple of
/// `row_align` and wide enough, `rows_per_image` tall enough. Either may be 0,
/// for none, where only one row or one image is copied; one that is stated
/// holds for that too.
pub fn copy_buffer_span(
    format: u32,
    aspect: u8,
    bc: &BufferCopy,
    extent: &CopyExtent,
    row_align: u32,
) -> Result<u64, u16> {
    let info = format_info(format).ok_or(REASON_UNSUPPORTED_FEATURE)?;
    let block = copy_block_bytes(format, aspect).ok_or(REASON_UNSUPPORTED_FEATURE)? as u64;
    // A colour copy starts on a block; a depth or stencil copy on four bytes.
    let offset_align = if aspect == ASPECT_COLOUR { block } else { 4 };
    if !bc.offset.is_multiple_of(offset_align) {
        return Err(REASON_BAD_ALIGNMENT);
    }
    if !bc.bytes_per_row.is_multiple_of(row_align.max(1)) {
        return Err(REASON_BAD_ALIGNMENT);
    }
    let blocks_w = info.blocks_w(extent.width) as u64;
    let rows = info.blocks_h(extent.height) as u64;
    let depth = extent.depth_or_layers as u64;
    if blocks_w == 0 || rows == 0 || depth == 0 {
        return Ok(0);
    }
    let row_bytes = blocks_w * block;
    let bpr = bc.bytes_per_row as u64;
    if (rows > 1 || depth > 1 || bpr != 0) && bpr < row_bytes {
        return Err(REASON_BAD_RANGE);
    }
    let rpi = bc.rows_per_image as u64;
    if (depth > 1 || rpi != 0) && rpi < rows {
        return Err(REASON_BAD_RANGE);
    }
    let image = bpr.checked_mul(rpi).ok_or(REASON_BAD_RANGE)?;
    image
        .checked_mul(depth - 1)
        .and_then(|v| v.checked_add(bpr.checked_mul(rows - 1)?))
        .and_then(|v| v.checked_add(row_bytes))
        .ok_or(REASON_BAD_RANGE)
}

// ── The executing walk ──────────────────────────────────────────────────

/// One item of a validated submission, as the backend sees it. Binding and
/// stream offsets are relative to the walked slice; read them through
/// [`ItemWalk`]'s accessors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubmitItem {
    Dispatch {
        pipeline: u64,
        binds_offset: usize,
        bind_count: usize,
        dyn_offset: usize,
        dyn_count: usize,
        groups: [u32; 3],
    },
    DispatchIndirect {
        pipeline: u64,
        binds_offset: usize,
        bind_count: usize,
        dyn_offset: usize,
        dyn_count: usize,
        args: u64,
        offset: u64,
    },
    Copy {
        src: u64,
        dst: u64,
        len: u64,
    },
    BeginPass {
        target: u64,
        flags: u32,
        clear: u32,
    },
    /// Attachments are read with [`ItemWalk::pass_colour`],
    /// [`ItemWalk::pass_depth`], [`ItemWalk::pass_viewport`] and
    /// [`ItemWalk::pass_scissor`] at `at`, the item's own offset.
    BeginPassExt {
        at: usize,
        colour_count: usize,
        flags: u8,
        sample_count: u8,
    },
    Draw {
        pipeline: u64,
        binds_offset: usize,
        bind_count: usize,
        dyn_offset: usize,
        dyn_count: usize,
        vertex: u64,
        index: u64,
        first: u32,
        count: u32,
        instances: u32,
    },
    DrawExt {
        pipeline: u64,
        binds_offset: usize,
        bind_count: usize,
        dyn_offset: usize,
        dyn_count: usize,
        index_format: u8,
        vb_offset: usize,
        vb_count: usize,
        index: u64,
        first: u32,
        count: u32,
        base_vertex: i32,
        first_instance: u32,
        instances: u32,
    },
    DrawIndirect {
        pipeline: u64,
        binds_offset: usize,
        bind_count: usize,
        dyn_offset: usize,
        dyn_count: usize,
        index_format: u8,
        vb_offset: usize,
        vb_count: usize,
        index: u64,
        args: u64,
        offset: u64,
        draw_count: u32,
        stride: u32,
    },
    CopyBufferTexture {
        src: BufferCopy,
        dst: TextureCopy,
        extent: CopyExtent,
    },
    CopyTextureBuffer {
        src: TextureCopy,
        dst: BufferCopy,
        extent: CopyExtent,
    },
    CopyTextureTexture {
        src: TextureCopy,
        dst: TextureCopy,
        extent: CopyExtent,
    },
    /// Execute the retained list in place: walk its bytes with the same walk.
    ExecuteList {
        list: u64,
    },
    EndPass,
}

/// Iterator over a validated item list. Offsets in the yielded items are
/// relative to the slice this walk was built from.
pub struct ItemWalk<'p> {
    pub bytes: &'p [u8],
    pub off: usize,
}

impl<'p> ItemWalk<'p> {
    /// A walk over a whole item list — a retained list's bytes, say.
    #[must_use]
    pub const fn over(bytes: &'p [u8]) -> Self {
        Self { bytes, off: 0 }
    }

    /// The bytes being walked, so a caller can read binding entries at the
    /// offsets an item reports.
    #[must_use]
    pub const fn bytes(&self) -> &'p [u8] {
        self.bytes
    }

    /// Read binding entry `i` of an item that reported `binds_offset`.
    #[must_use]
    pub fn binding(&self, binds_offset: usize, i: usize) -> Option<(u16, u64)> {
        let e = binds_offset + i * BIND_ENTRY_LEN;
        Some((le::u16_at(self.bytes, e)?, le::u64_at(self.bytes, e + 4)?))
    }

    /// Dynamic offset `i` of an item that reported `dyn_offset`. Offsets are
    /// in ascending order of the program's dynamic binding slots.
    #[must_use]
    pub fn dynamic(&self, dyn_offset: usize, i: usize) -> Option<u32> {
        le::u32_at(self.bytes, dyn_offset + i * 4)
    }

    /// Vertex view `i` of a draw that reported `vb_offset`.
    #[must_use]
    pub fn vertex_view(&self, vb_offset: usize, i: usize) -> Option<u64> {
        le::u64_at(self.bytes, vb_offset + i * 8)
    }

    /// Colour attachment `i` of a `BeginPassExt` at `at`.
    #[must_use]
    pub fn pass_colour(&self, at: usize, i: usize) -> Option<ColourAttachment> {
        ColourAttachment::decode(self.bytes, at + 5 + i * COLOUR_ATTACHMENT_LEN).ok()
    }

    /// The depth attachment of a `BeginPassExt` at `at` with `n` colours.
    #[must_use]
    pub fn pass_depth(&self, at: usize, n: usize) -> Option<DepthAttachment> {
        DepthAttachment::decode(self.bytes, at + 5 + n * COLOUR_ATTACHMENT_LEN).ok()
    }

    /// The viewport (`f32` x, y, w, h, min depth, max depth).
    #[must_use]
    pub fn pass_viewport(&self, at: usize, n: usize) -> Option<[f32; 6]> {
        let base = at + 5 + n * COLOUR_ATTACHMENT_LEN + DEPTH_ATTACHMENT_LEN;
        let mut v = [0f32; 6];
        for (i, x) in v.iter_mut().enumerate() {
            *x = f32::from_bits(le::u32_at(self.bytes, base + i * 4)?);
        }
        Some(v)
    }

    /// The scissor (x, y, w, h).
    #[must_use]
    pub fn pass_scissor(&self, at: usize, n: usize) -> Option<[u32; 4]> {
        let base = at + 5 + n * COLOUR_ATTACHMENT_LEN + DEPTH_ATTACHMENT_LEN + 24;
        let mut v = [0u32; 4];
        for (i, x) in v.iter_mut().enumerate() {
            *x = le::u32_at(self.bytes, base + i * 4)?;
        }
        Some(v)
    }
}

/// The binding header of the bound item whose code is at `o - 1`.
fn bound_header(b: &[u8], o: usize) -> Option<(u64, usize, usize, usize, usize, usize)> {
    let pipeline = le::u64_at(b, o)?;
    let n = le::u16_at(b, o + 8)? as usize;
    let d = le::u16_at(b, o + 10)? as usize;
    let binds_offset = o + 12;
    let dyn_offset = binds_offset + n * BIND_ENTRY_LEN;
    Some((pipeline, binds_offset, n, dyn_offset, d, dyn_offset + d * 4))
}

impl Iterator for ItemWalk<'_> {
    type Item = SubmitItem;

    fn next(&mut self) -> Option<SubmitItem> {
        if self.off >= self.bytes.len() {
            return None;
        }
        let b = self.bytes;
        let op = b[self.off];
        let o = self.off + 1;
        let item = match op {
            ITEM_DISPATCH => {
                let (pipeline, binds_offset, bind_count, dyn_offset, dyn_count, next) =
                    bound_header(b, o)?;
                let groups = [
                    le::u32_at(b, next)?,
                    le::u32_at(b, next + 4)?,
                    le::u32_at(b, next + 8)?,
                ];
                self.off = next + 12;
                SubmitItem::Dispatch {
                    pipeline,
                    binds_offset,
                    bind_count,
                    dyn_offset,
                    dyn_count,
                    groups,
                }
            }
            ITEM_DISPATCH_INDIRECT => {
                let (pipeline, binds_offset, bind_count, dyn_offset, dyn_count, next) =
                    bound_header(b, o)?;
                let item = SubmitItem::DispatchIndirect {
                    pipeline,
                    binds_offset,
                    bind_count,
                    dyn_offset,
                    dyn_count,
                    args: le::u64_at(b, next)?,
                    offset: le::u64_at(b, next + 8)?,
                };
                self.off = next + 16;
                item
            }
            ITEM_COPY => {
                let item = SubmitItem::Copy {
                    src: le::u64_at(b, o)?,
                    dst: le::u64_at(b, o + 8)?,
                    len: le::u64_at(b, o + 16)?,
                };
                self.off = o + 24;
                item
            }
            ITEM_BEGIN_PASS => {
                let item = SubmitItem::BeginPass {
                    target: le::u64_at(b, o)?,
                    flags: le::u32_at(b, o + 8)?,
                    clear: le::u32_at(b, o + 12)?,
                };
                self.off = o + 16;
                item
            }
            ITEM_BEGIN_PASS_EXT => {
                let colour_count = *b.get(o)? as usize;
                let item = SubmitItem::BeginPassExt {
                    at: self.off,
                    colour_count,
                    flags: *b.get(o + 1)?,
                    sample_count: *b.get(o + 2)?,
                };
                self.off += 5
                    + colour_count * COLOUR_ATTACHMENT_LEN
                    + DEPTH_ATTACHMENT_LEN
                    + PASS_EXT_TAIL_LEN;
                item
            }
            ITEM_DRAW => {
                let (pipeline, binds_offset, bind_count, dyn_offset, dyn_count, next) =
                    bound_header(b, o)?;
                let item = SubmitItem::Draw {
                    pipeline,
                    binds_offset,
                    bind_count,
                    dyn_offset,
                    dyn_count,
                    vertex: le::u64_at(b, next)?,
                    index: le::u64_at(b, next + 8)?,
                    first: le::u32_at(b, next + 16)?,
                    count: le::u32_at(b, next + 20)?,
                    instances: le::u32_at(b, next + 24)?,
                };
                self.off = next + 28;
                item
            }
            ITEM_DRAW_EXT | ITEM_DRAW_INDIRECT => {
                let (pipeline, binds_offset, bind_count, dyn_offset, dyn_count, next) =
                    bound_header(b, o)?;
                let index_format = *b.get(next)?;
                let vb_count = *b.get(next + 1)? as usize;
                let vb_offset = next + 4;
                let index = le::u64_at(b, vb_offset + vb_count * 8)?;
                let t = vb_offset + vb_count * 8 + 8;
                if op == ITEM_DRAW_EXT {
                    self.off = t + 20;
                    SubmitItem::DrawExt {
                        pipeline,
                        binds_offset,
                        bind_count,
                        dyn_offset,
                        dyn_count,
                        index_format,
                        vb_offset,
                        vb_count,
                        index,
                        first: le::u32_at(b, t)?,
                        count: le::u32_at(b, t + 4)?,
                        base_vertex: le::u32_at(b, t + 8)? as i32,
                        first_instance: le::u32_at(b, t + 12)?,
                        instances: le::u32_at(b, t + 16)?,
                    }
                } else {
                    self.off = t + 24;
                    SubmitItem::DrawIndirect {
                        pipeline,
                        binds_offset,
                        bind_count,
                        dyn_offset,
                        dyn_count,
                        index_format,
                        vb_offset,
                        vb_count,
                        index,
                        args: le::u64_at(b, t)?,
                        offset: le::u64_at(b, t + 8)?,
                        draw_count: le::u32_at(b, t + 16)?,
                        stride: le::u32_at(b, t + 20)?,
                    }
                }
            }
            ITEM_COPY_BUFFER_TEXTURE => {
                let item = SubmitItem::CopyBufferTexture {
                    src: BufferCopy::decode(b, o).ok()?,
                    dst: TextureCopy::decode(b, o + COPY_BUFFER_LEN).ok()?,
                    extent: CopyExtent::decode(b, o + COPY_BUFFER_LEN + COPY_TEXTURE_LEN).ok()?,
                };
                self.off += COPY_ITEM_LEN_BT;
                item
            }
            ITEM_COPY_TEXTURE_BUFFER => {
                let item = SubmitItem::CopyTextureBuffer {
                    src: TextureCopy::decode(b, o).ok()?,
                    dst: BufferCopy::decode(b, o + COPY_TEXTURE_LEN).ok()?,
                    extent: CopyExtent::decode(b, o + COPY_TEXTURE_LEN + COPY_BUFFER_LEN).ok()?,
                };
                self.off += COPY_ITEM_LEN_BT;
                item
            }
            ITEM_COPY_TEXTURE_TEXTURE => {
                let item = SubmitItem::CopyTextureTexture {
                    src: TextureCopy::decode(b, o).ok()?,
                    dst: TextureCopy::decode(b, o + COPY_TEXTURE_LEN).ok()?,
                    extent: CopyExtent::decode(b, o + 2 * COPY_TEXTURE_LEN).ok()?,
                };
                self.off += COPY_ITEM_LEN_TT;
                item
            }
            ITEM_EXECUTE_LIST => {
                let item = SubmitItem::ExecuteList {
                    list: le::u64_at(b, o)?,
                };
                self.off = o + 8;
                item
            }
            ITEM_END_PASS => {
                self.off = o;
                SubmitItem::EndPass
            }
            _ => return None,
        };
        Some(item)
    }
}
