//! Admitted work, translated into the backend hand-off.
//!
//! Two translations live here, both pure functions of the device's tables:
//! the adapter's facts into the capability record this provider publishes,
//! and a validated item list into [`gpu_exec_wire`](fluxor_abi::wire::gpu_exec_wire)
//! bytes the JavaScript backend records into one command encoder.
//!
//! Admission already proved every handle, range, alignment, usage and right,
//! so nothing here decides anything; it resolves. A view becomes its resource
//! slot and absolute range, or for a texture view its slot and subresource
//! shape. A dynamic offset is folded into the binding it applies to, so the
//! backend binds a plain range. A copy's mip and layer are made absolute. A
//! retained item list is expanded where it is executed, from the bytes the
//! provider holds for it, so the backend never sees a list at all.
//!
//! Kept apart from the module's step so a host test can drive a real device
//! through admission and check the bytes this produces.

use fluxor_abi::wire::gpu_exec_wire as exec;
use fluxor_sdk::gpu as gw;

/// Fact bits this provider executes for a format. Multisampling and resolve
/// are not executed here, so their bits are dropped from whatever the
/// backend reports rather than passed on as a claim nothing honours.
pub const EXECUTED_FORMAT_FACTS: u8 = gw::FMT_SAMPLE
    | gw::FMT_FILTER
    | gw::FMT_RENDER
    | gw::FMT_BLEND
    | gw::FMT_STORAGE
    | gw::FMT_COPY;

/// Build the contract's device facts from the adapter's reported limits.
///
/// Only what the adapter says. f16 in particular is advertised only where the
/// device reports it: there is no emulation path here, so the honest answer
/// where it is missing is "unsupported", not "supported, slowly".
///
/// `list_bytes` is the bytes the provider holds for one retained list, which
/// is the largest list it can accept.
///
/// `resident_bytes` and `staging_bytes` are the provider's own budgets. A
/// resource larger than the first could never be held, so the largest one
/// stated is no larger. That tells a request that can never be met from one
/// that only has no room beside what is held.
#[must_use]
pub fn limits_from(
    facts: &[u8; exec::FACT_LEN],
    list_bytes: u32,
    resident_bytes: u64,
    staging_bytes: u64,
) -> gw::DeviceLimits {
    let u32_at = |off: usize| -> u32 {
        u32::from_le_bytes([facts[off], facts[off + 1], facts[off + 2], facts[off + 3]])
    };
    let mut l = gw::DeviceLimits::baseline();
    let native = gw::ARITH_STORAGE | gw::ARITH_COMPUTE | gw::ARITH_ACCUM | gw::ARITH_NATIVE;
    let mut arith = [0u8; gw::ARITH_TYPE_COUNT];
    arith[gw::ARITH_I32] = native;
    arith[gw::ARITH_U32] = native;
    arith[gw::ARITH_F32] = native;
    // Storable, not computable: a packed byte tensor is bytes.
    arith[gw::ARITH_I8] = gw::ARITH_STORAGE;
    arith[gw::ARITH_U8] = gw::ARITH_STORAGE;
    arith[gw::ARITH_I16] = gw::ARITH_STORAGE;
    arith[gw::ARITH_U16] = gw::ARITH_STORAGE;
    let flags = u32_at(exec::FACT_FLAGS);
    if flags & exec::FACT_HAS_F16 != 0 {
        arith[gw::ARITH_F16] = native;
    }
    l.arith_types = arith;
    l.arith_ops = gw::AOP_FMA_F32 | gw::AOP_ATOMIC_I32;

    // Every bit below is an operation the backend executes on the page's
    // WebGPU device; dynamic offsets, retained lists, typed bindings and
    // absolute copies are resolved here, before the hand-off, so the
    // backend sees only absolute, typed commands.
    //
    // `COMPUTE_TO_RASTER` and the mixed queue rest on one fact: one page
    // device owns every resource, so a buffer created with storage, vertex
    // and indirect usage is one WebGPU buffer with all three, and one command
    // encoder orders a dispatch that writes it before the draw that reads it.
    // Indirect execution reads the device buffer itself; nothing is mapped to
    // inspect the records.
    let mut features = gw::FEATURE_COMPUTE
        | gw::FEATURE_RASTER
        | gw::FEATURE_COMPUTE_TO_RASTER
        | gw::FEATURE_READBACK
        | gw::FEATURE_DEVICE_RESET
        | gw::FEATURE_INDIRECT_DISPATCH
        | gw::FEATURE_INDIRECT_DRAW
        | gw::FEATURE_INDIRECT_DRAW_INDEXED
        | gw::FEATURE_MIXED_SUBMIT
        | gw::FEATURE_ITEM_LIST
        | gw::FEATURE_DYNAMIC_OFFSET
        | gw::FEATURE_VERTEX_STREAMS
        | gw::FEATURE_TEXTURE_BINDING
        | gw::FEATURE_TEXTURE_COPY
        | gw::FEATURE_EXPLICIT_ATTACHMENTS
        | gw::FEATURE_STORAGE_TEXTURE
        | gw::FEATURE_STENCIL
        | gw::FEATURE_RASTER_EXT;
    // A non-zero first instance is honoured directly everywhere, but in an
    // indirect record only on a device opened with that feature; without it
    // such a record silently draws nothing, so the fact follows the device.
    if flags & exec::FACT_HAS_INDIRECT_FIRST_INSTANCE != 0 {
        features |= gw::FEATURE_FIRST_INSTANCE;
    }
    // Not claimed, because not executed here: shared surfaces and the
    // presentation hand-off, subgroups, preemption, timestamps, read-write
    // storage textures, multisampling, depth clamp, asynchronous compute,
    // staging leases, shared grants and the catalogue. The host may report
    // a timestamp capability, but this provider places no query and every
    // completion reports `gpu_nanos` of zero — advertising what the host
    // could manage rather than what this provider does would make the record
    // worthless to the consumer.
    l.features = features;
    l.features2 = 0;
    l.targets = [
        gw::TARGET_WGSL,
        gw::TARGET_NONE,
        gw::TARGET_NONE,
        gw::TARGET_NONE,
    ];

    l.min_align = u32_at(exec::FACT_MIN_ALIGN).max(1);
    l.max_bindings = (gw::MAX_PROGRAM_BINDINGS as u32).min(u32_at(exec::FACT_MAX_BINDINGS));
    l.max_workgroup = [
        u32_at(exec::FACT_MAX_WORKGROUP_X),
        u32_at(exec::FACT_MAX_WORKGROUP_Y),
        u32_at(exec::FACT_MAX_WORKGROUP_Z),
    ];
    l.max_workgroup_invocations = u32_at(exec::FACT_MAX_INVOCATIONS);
    let grid = u32_at(exec::FACT_MAX_GRID);
    l.max_grid = [grid, grid, grid];
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&facts[exec::FACT_MAX_BUFFER_BYTES..exec::FACT_MAX_BUFFER_BYTES + 8]);
    let largest = u64::from_le_bytes(buf);
    // The page's functions take a buffer's size and offsets as 32 bits.
    l.max_alloc_bytes = largest.min(resident_bytes).min(u64::from(u32::MAX));
    l.max_storage_binding = largest;
    l.max_uniform_binding = u64::from(u32_at(exec::FACT_MAX_UNIFORM_BINDING));
    l.storage_align = u32_at(exec::FACT_STORAGE_ALIGN).max(1);
    l.uniform_align = u32_at(exec::FACT_UNIFORM_ALIGN).max(1);
    l.workgroup_memory = u32_at(exec::FACT_WORKGROUP_MEMORY);
    l.max_texture_2d = u32_at(exec::FACT_MAX_TEXTURE_2D);
    l.max_texture_3d = u32_at(exec::FACT_MAX_TEXTURE_3D);
    l.max_texture_layers = u32_at(exec::FACT_MAX_TEXTURE_LAYERS);
    l.max_vertex_buffers =
        (gw::MAX_VERTEX_BUFFERS as u32).min(u32_at(exec::FACT_MAX_VERTEX_BUFFERS));
    l.max_vertex_attrs = (gw::MAX_VERTEX_ATTRS as u32).min(u32_at(exec::FACT_MAX_VERTEX_ATTRS));
    l.max_vertex_stride = u32_at(exec::FACT_MAX_VERTEX_STRIDE);
    l.max_colour_attachments =
        (gw::MAX_COLOUR_ATTACHMENTS as u32).min(u32_at(exec::FACT_MAX_COLOUR_ATTACHMENTS));
    l.storage_buffers_per_stage = u32_at(exec::FACT_STORAGE_BUFFERS_PER_STAGE);
    l.uniform_buffers_per_stage = u32_at(exec::FACT_UNIFORM_BUFFERS_PER_STAGE);
    l.storage_textures_per_stage = u32_at(exec::FACT_STORAGE_TEXTURES_PER_STAGE);
    l.sampled_textures_per_stage = u32_at(exec::FACT_SAMPLED_TEXTURES_PER_STAGE);
    l.samplers_per_stage = u32_at(exec::FACT_SAMPLERS_PER_STAGE);
    // WebGPU's own copy rule: `bytesPerRow` is a multiple of 256.
    l.row_pitch_align = 256;
    // One sample per pixel, and no anisotropic filtering, are what is
    // executed; the adapter's wider support is not this provider's claim.
    l.sample_counts = 1;
    l.max_anisotropy = 1;
    for (i, f) in l.formats.iter_mut().enumerate() {
        *f = facts[exec::FACT_FORMATS + i] & EXECUTED_FORMAT_FACTS;
    }
    l.max_item_list_bytes = list_bytes;

    // A browser tab's memory is not the page's to spend without limit. These
    // are the provider's declared ceilings, not the adapter's.
    l.max_resident_bytes = resident_bytes;
    l.max_staging_bytes = staging_bytes;
    l.max_scratch_bytes = resident_bytes;
    l.max_queue_depth = 32;
    l
}

/// The full shape of a texture slot, in the contract's own encoding, which
/// is what the backend decodes to create it.
#[must_use]
pub fn texture_desc(r: &gw::ResourceSlot) -> gw::TextureDesc {
    gw::TextureDesc {
        width: r.width,
        height: r.height,
        depth_or_layers: r.depth_or_layers,
        format: r.format,
        usage: r.usage,
        rights: r.rights,
        dimension: r.dimension,
        mip_levels: r.mip_levels,
        sample_count: r.sample_count,
    }
}

/// A texture view's shape, as the backend builds it.
fn exec_view(v: &gw::ViewSlot) -> exec::ExecView {
    exec::ExecView {
        base_mip: v.base_mip,
        mip_count: v.mip_count,
        dimension: v.dimension,
        aspect: v.aspect,
        base_layer: v.base_layer,
        layer_count: v.layer_count,
        format: v.format,
    }
}

/// A bound item's binding header, as the walk reported it.
#[derive(Clone, Copy)]
struct Bound {
    pipeline: u64,
    binds_offset: usize,
    bind_count: usize,
    dyn_offset: usize,
    dyn_count: usize,
}

/// Translates validated item lists for one owner.
pub struct Encoder<'d, 'a> {
    pub dev: &'d gw::GpuDevice<'a>,
    pub owner: u16,
    /// Every retained list's bytes, one stripe of `list_stride` per list slot.
    pub lists: &'d [u8],
    pub list_stride: usize,
}

impl Encoder<'_, '_> {
    /// Encode a validated item list into `out`, answering the bytes written.
    ///
    /// `None` means the encoding would not fit `out`, or a handle no longer
    /// resolves; either is a refusal of the whole submission rather than a
    /// truncation of it.
    #[must_use]
    pub fn encode(&self, out: &mut [u8], items: &[u8]) -> Option<usize> {
        let mut at = 0usize;
        self.walk(out, &mut at, items, true)?;
        Some(at)
    }

    fn walk(&self, out: &mut [u8], at: &mut usize, items: &[u8], top: bool) -> Option<()> {
        let walk = gw::ItemWalk::over(items);
        for item in gw::ItemWalk::over(items) {
            match item {
                gw::SubmitItem::Dispatch {
                    pipeline,
                    binds_offset,
                    bind_count,
                    dyn_offset,
                    dyn_count,
                    groups,
                } => {
                    let b = Bound {
                        pipeline,
                        binds_offset,
                        bind_count,
                        dyn_offset,
                        dyn_count,
                    };
                    let pslot = self.pipeline(b.pipeline)?;
                    let off = *at + exec::exec_put_dispatch(&mut out[*at..], pslot, bind_count)?;
                    let off = self.bindings(&walk, out, off, pslot, &b)?;
                    exec::exec_put_groups(out, off, groups);
                    *at = off + exec::EXEC_DISPATCH_GROUPS;
                }
                gw::SubmitItem::DispatchIndirect {
                    pipeline,
                    binds_offset,
                    bind_count,
                    dyn_offset,
                    dyn_count,
                    args,
                    offset,
                } => {
                    let b = Bound {
                        pipeline,
                        binds_offset,
                        bind_count,
                        dyn_offset,
                        dyn_count,
                    };
                    let pslot = self.pipeline(b.pipeline)?;
                    let off = *at
                        + exec::exec_put_bound(
                            &mut out[*at..],
                            exec::EXEC_DISPATCH_INDIRECT,
                            pslot,
                            bind_count,
                            exec::EXEC_INDIRECT_ARGS_LEN,
                        )?;
                    let off = self.bindings(&walk, out, off, pslot, &b)?;
                    let s = self.stream(args)?;
                    exec::exec_put_args(out, off, s.slot, s.offset.checked_add(offset)?);
                    *at = off + exec::EXEC_INDIRECT_ARGS_LEN;
                }
                gw::SubmitItem::Copy { src, dst, len } => {
                    let s = self.stream(src)?;
                    let d = self.stream(dst)?;
                    *at += exec::exec_put_copy(
                        &mut out[*at..],
                        s.slot,
                        d.slot,
                        s.offset,
                        d.offset,
                        len,
                    )?;
                }
                gw::SubmitItem::CopyBufferTexture { src, dst, extent } => {
                    let s = self.buffer_side(&src)?;
                    let d = self.texture_side(&dst)?;
                    *at +=
                        exec::exec_put_texture_copy(&mut out[*at..], &s, &d, extent_of(&extent))?;
                }
                gw::SubmitItem::CopyTextureBuffer { src, dst, extent } => {
                    let s = self.texture_side(&src)?;
                    let d = self.buffer_side(&dst)?;
                    *at +=
                        exec::exec_put_texture_copy(&mut out[*at..], &s, &d, extent_of(&extent))?;
                }
                gw::SubmitItem::CopyTextureTexture { src, dst, extent } => {
                    let s = self.texture_side(&src)?;
                    let d = self.texture_side(&dst)?;
                    *at +=
                        exec::exec_put_texture_copy(&mut out[*at..], &s, &d, extent_of(&extent))?;
                }
                gw::SubmitItem::BeginPass {
                    target,
                    flags,
                    clear,
                } => {
                    // The pass target is a resource handle, not a view: a
                    // baseline attachment is the whole texture.
                    let slot = self.dev.slot_of(target, gw::KIND_TEXTURE, self.owner)?;
                    *at += exec::exec_put_begin_pass(&mut out[*at..], slot, flags, clear)?;
                }
                gw::SubmitItem::BeginPassExt {
                    at: item_at,
                    colour_count,
                    flags,
                    sample_count,
                } => {
                    *at = self.begin_pass_ext(
                        &walk,
                        out,
                        *at,
                        item_at,
                        colour_count,
                        flags,
                        sample_count,
                    )?;
                }
                gw::SubmitItem::Draw {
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
                } => {
                    let b = Bound {
                        pipeline,
                        binds_offset,
                        bind_count,
                        dyn_offset,
                        dyn_count,
                    };
                    let pslot = self.pipeline(b.pipeline)?;
                    let off = *at + exec::exec_put_draw(&mut out[*at..], pslot, bind_count)?;
                    let off = self.bindings(&walk, out, off, pslot, &b)?;
                    let v = self.stream(vertex)?;
                    // A draw with no index buffer names the null handle,
                    // which is not a handle that failed to resolve.
                    let i = self.stream(index)?;
                    exec::exec_put_geometry(
                        out,
                        off,
                        &exec::ExecGeometry {
                            vertex: v.slot,
                            vertex_offset: v.offset,
                            vertex_len: v.size,
                            index: i.slot,
                            index_offset: i.offset,
                            index_len: i.size,
                            first,
                            count,
                            instances,
                        },
                    );
                    *at = off + exec::EXEC_DRAW_TAIL;
                }
                gw::SubmitItem::DrawExt {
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
                } => {
                    let b = Bound {
                        pipeline,
                        binds_offset,
                        bind_count,
                        dyn_offset,
                        dyn_count,
                    };
                    let pslot = self.pipeline(b.pipeline)?;
                    let tail = exec::exec_streams_len(vb_count) + exec::EXEC_DRAW_RANGE_LEN;
                    let off = *at
                        + exec::exec_put_bound(
                            &mut out[*at..],
                            exec::EXEC_DRAW_EXT,
                            pslot,
                            bind_count,
                            tail,
                        )?;
                    let off = self.bindings(&walk, out, off, pslot, &b)?;
                    let off =
                        self.streams(&walk, out, off, index_format, vb_offset, vb_count, index)?;
                    exec::exec_put_draw_range(
                        out,
                        off,
                        &exec::ExecDrawRange {
                            first,
                            count,
                            base_vertex,
                            first_instance,
                            instances,
                        },
                    );
                    *at = off + exec::EXEC_DRAW_RANGE_LEN;
                }
                gw::SubmitItem::DrawIndirect {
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
                } => {
                    let b = Bound {
                        pipeline,
                        binds_offset,
                        bind_count,
                        dyn_offset,
                        dyn_count,
                    };
                    let pslot = self.pipeline(b.pipeline)?;
                    let tail = exec::exec_streams_len(vb_count) + exec::EXEC_DRAW_INDIRECT_TAIL;
                    let off = *at
                        + exec::exec_put_bound(
                            &mut out[*at..],
                            exec::EXEC_DRAW_INDIRECT,
                            pslot,
                            bind_count,
                            tail,
                        )?;
                    let off = self.bindings(&walk, out, off, pslot, &b)?;
                    let off =
                        self.streams(&walk, out, off, index_format, vb_offset, vb_count, index)?;
                    let a = self.stream(args)?;
                    exec::exec_put_draw_indirect(
                        out,
                        off,
                        a.slot,
                        a.offset.checked_add(offset)?,
                        draw_count,
                        stride,
                    );
                    *at = off + exec::EXEC_DRAW_INDIRECT_TAIL;
                }
                gw::SubmitItem::EndPass => {
                    *at += exec::exec_put_end_pass(&mut out[*at..])?;
                }
                gw::SubmitItem::ExecuteList { list } => {
                    // Lists do not nest; admission refused one inside another.
                    if !top {
                        return None;
                    }
                    let slot = self.dev.slot_of(list, gw::KIND_ITEM_LIST, self.owner)?;
                    let l = self.dev.list(slot)?;
                    if !l.ready {
                        return None;
                    }
                    let start = slot as usize * self.list_stride;
                    let bytes = self.lists.get(start..start + l.declared as usize)?;
                    // The retained bytes are walked exactly as inline items
                    // would be, so a list executes as its items do.
                    self.walk(out, at, bytes, false)?;
                }
            }
        }
        Some(())
    }

    /// A pipeline handle's slot.
    fn pipeline(&self, h: u64) -> Option<u16> {
        self.dev.slot_of(h, gw::KIND_PIPELINE, self.owner)
    }

    /// Write every binding of a bound item from `off`, answering the offset
    /// after them. Each binding is typed by the program's own declaration of
    /// its slot.
    fn bindings(
        &self,
        walk: &gw::ItemWalk<'_>,
        out: &mut [u8],
        mut off: usize,
        pipeline: u16,
        b: &Bound,
    ) -> Option<usize> {
        let pipe = self.dev.pipeline(pipeline)?;
        let prog = self.dev.program(pipe.program)?;
        let decls = &prog.bindings[..prog.binding_count as usize];
        for i in 0..b.bind_count {
            let (slot, h) = walk.binding(b.binds_offset, i)?;
            let decl = decls.iter().find(|d| d.slot == slot)?;
            // The pack's binding slot IS the shader's `@binding` index: one
            // number, declared once and used unchanged.
            let binding = u32::from(slot);
            match decl.kind {
                gw::BIND_SAMPLER => {
                    let s = self.dev.slot_of(h, gw::KIND_SAMPLER, self.owner)?;
                    exec::exec_put_bind_sampler(out, off, binding, s);
                }
                gw::BIND_TEXTURE | gw::BIND_STORAGE_TEXTURE => {
                    let vslot = self.dev.slot_of(h, gw::KIND_VIEW, self.owner)?;
                    let v = self.dev.t.views.get(vslot as usize)?;
                    let kind = if decl.kind == gw::BIND_TEXTURE {
                        exec::EXEC_BIND_TEXTURE
                    } else {
                        exec::EXEC_BIND_STORAGE_TEXTURE
                    };
                    exec::exec_put_bind_texture(out, off, binding, v.resource, kind, &exec_view(v));
                }
                _ => {
                    let vslot = self.dev.slot_of(h, gw::KIND_VIEW, self.owner)?;
                    let (res, mut offset, mut size) = self.dev.view_range(vslot)?;
                    if decl.access & gw::BIND_FLAG_DYNAMIC != 0 {
                        // Offsets arrive in ascending order of the program's
                        // dynamic slots; this binding's is the one at its
                        // rank. The program sees `min_size` bytes from it.
                        let rank = decls
                            .iter()
                            .filter(|d| d.access & gw::BIND_FLAG_DYNAMIC != 0 && d.slot < slot)
                            .count();
                        if rank >= b.dyn_count {
                            return None;
                        }
                        offset =
                            offset.checked_add(u64::from(walk.dynamic(b.dyn_offset, rank)?))?;
                        size = u64::from(decl.min_size);
                    }
                    exec::exec_put_bind(out, off, binding, res, offset, size);
                }
            }
            off += exec::EXEC_BIND_LEN;
        }
        Some(off)
    }

    /// A buffer view's slot and absolute range; the null handle is the
    /// absent stream.
    fn stream(&self, h: u64) -> Option<exec::ExecStream> {
        if h == gw::HANDLE_NONE {
            return Some(exec::ExecStream {
                slot: exec::EXEC_NO_SLOT,
                offset: 0,
                size: 0,
            });
        }
        let v = self.dev.slot_of(h, gw::KIND_VIEW, self.owner)?;
        let (slot, offset, size) = self.dev.view_range(v)?;
        Some(exec::ExecStream { slot, offset, size })
    }

    /// Write a draw's streams from `off`, answering the offset after them.
    #[allow(
        clippy::too_many_arguments,
        reason = "the draw item's index format, vertex-buffer range and index view, decoded once by the caller"
    )]
    fn streams(
        &self,
        walk: &gw::ItemWalk<'_>,
        out: &mut [u8],
        off: usize,
        index_format: u8,
        vb_offset: usize,
        vb_count: usize,
        index: u64,
    ) -> Option<usize> {
        exec::exec_put_streams_head(out, off, index_format, u8::try_from(vb_count).ok()?);
        let mut cell = off + 4;
        for i in 0..vb_count {
            let s = self.stream(walk.vertex_view(vb_offset, i)?)?;
            exec::exec_put_stream(out, cell, &s);
            cell += exec::EXEC_STREAM_LEN;
        }
        let s = self.stream(if index_format == gw::INDEX_NONE {
            gw::HANDLE_NONE
        } else {
            index
        })?;
        exec::exec_put_stream(out, cell, &s);
        Some(cell + exec::EXEC_STREAM_LEN)
    }

    /// The buffer side of a texture copy, its offset made absolute.
    fn buffer_side(&self, bc: &gw::BufferCopy) -> Option<exec::ExecCopySide> {
        let s = self.stream(bc.view)?;
        Some(exec::ExecCopySide::Buffer {
            buffer: s.slot,
            offset: s.offset.checked_add(bc.offset)?,
            bytes_per_row: bc.bytes_per_row,
            rows_per_image: bc.rows_per_image,
        })
    }

    /// The texture side of a copy, its mip and layer made absolute.
    fn texture_side(&self, tc: &gw::TextureCopy) -> Option<exec::ExecCopySide> {
        let vslot = self.dev.slot_of(tc.view, gw::KIND_VIEW, self.owner)?;
        let v = self.dev.t.views.get(vslot as usize)?;
        let r = self.dev.resource(v.resource)?;
        // A 3D texture's `z` is a depth slice, not a layer of the view.
        let z = if r.dimension == gw::TEXTURE_DIM_3D {
            tc.z
        } else {
            v.base_layer.checked_add(tc.z)?
        };
        Some(exec::ExecCopySide::Texture {
            texture: v.resource,
            aspect: tc.aspect,
            mip: u32::from(v.base_mip).checked_add(tc.mip)?,
            origin: [tc.x, tc.y, z],
        })
    }

    /// An attachment view's texture slot and shape.
    fn attachment(&self, h: u64) -> Option<(u16, exec::ExecView)> {
        let vslot = self.dev.slot_of(h, gw::KIND_VIEW, self.owner)?;
        let v = self.dev.t.views.get(vslot as usize)?;
        Some((v.resource, exec_view(v)))
    }

    /// Write a begin-pass-ext item at `at` from the item at `item_at` of
    /// `walk`, answering the offset after it.
    #[allow(
        clippy::too_many_arguments,
        reason = "the pass item's colour count, flags and sample count, decoded once by the caller"
    )]
    fn begin_pass_ext(
        &self,
        walk: &gw::ItemWalk<'_>,
        out: &mut [u8],
        at: usize,
        item_at: usize,
        colour_count: usize,
        flags: u8,
        sample_count: u8,
    ) -> Option<usize> {
        let n = u8::try_from(colour_count).ok()?;
        let mut off = at + exec::exec_put_begin_pass_ext(&mut out[at..], n, flags, sample_count)?;
        for i in 0..colour_count {
            let a = walk.pass_colour(item_at, i)?;
            let (texture, view) = self.attachment(a.view)?;
            let (resolve, resolve_view) = if a.resolve == gw::HANDLE_NONE {
                (exec::EXEC_NO_SLOT, exec::ExecView::default())
            } else {
                self.attachment(a.resolve)?
            };
            exec::exec_put_colour(
                out,
                off,
                &exec::ExecColour {
                    texture,
                    view,
                    resolve,
                    resolve_view,
                    load: a.load,
                    store: a.store,
                    clear: a.clear,
                },
            );
            off += exec::EXEC_COLOUR_LEN;
        }
        let d = walk.pass_depth(item_at, colour_count)?;
        let depth = if d.view == gw::HANDLE_NONE {
            exec::ExecDepth {
                texture: exec::EXEC_NO_SLOT,
                ..exec::ExecDepth::default()
            }
        } else {
            let (texture, view) = self.attachment(d.view)?;
            exec::ExecDepth {
                texture,
                view,
                depth_load: d.depth_load,
                depth_store: d.depth_store,
                stencil_load: d.stencil_load,
                stencil_store: d.stencil_store,
                depth_clear: d.depth_clear,
                stencil_clear: d.stencil_clear,
            }
        };
        exec::exec_put_depth(out, off, &depth);
        off += exec::EXEC_DEPTH_LEN;
        let viewport = walk.pass_viewport(item_at, colour_count)?.map(f32::to_bits);
        let scissor = walk.pass_scissor(item_at, colour_count)?;
        exec::exec_put_pass_tail(out, off, viewport, scissor);
        Some(off + exec::EXEC_PASS_TAIL_LEN)
    }
}

fn extent_of(e: &gw::CopyExtent) -> [u32; 3] {
    [e.width, e.height, e.depth_or_layers]
}
