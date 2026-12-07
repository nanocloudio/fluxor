// Textures, samplers, texture views, the program catalogue and raster
// pipeline facts — the admission half of the grown resource model.
//
// Every number reserved here is the format table's exact figure: every mip,
// layer or depth slice and sample, in whole blocks. A provider may
// over-reserve as policy; this core never under-reserves.

use super::*;

impl GpuDevice<'_> {
    pub fn op_create_texture(
        &mut self,
        owner: u16,
        hdr: &Header,
        p: &[u8],
        reserve: usize,
    ) -> Result<Work, (u16, u32)> {
        let d = TextureDesc::decode(p).map_err(|r| (r, 0))?;
        let size = self.check_texture_desc(&d)?;
        self.validate_new_resource(size, d.usage, d.rights, RESIDENCY_RESIDENT)?;
        self.reserve_resident(size)?;
        let fence = match self.alloc_fence(owner, hdr.op, hdr.corr, QUEUE_TRANSFER) {
            Some(f) => f,
            None => {
                self.resident_bytes -= size;
                return Err((REASON_FENCE_EXHAUSTED, 0));
            }
        };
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
            s.kind = KIND_TEXTURE;
            s.residency = RESIDENCY_RESIDENT;
            s.usage = d.usage;
            s.rights = d.rights;
            s.owner = owner;
            s.size = size;
            s.width = d.width;
            s.height = d.height;
            s.format = d.format;
            s.depth_or_layers = d.depth_or_layers;
            s.dimension = d.dimension;
            s.mip_levels = d.mip_levels;
            s.sample_count = d.sample_count;
        }
        self.note_resource_peak();
        self.accept(fence, reserve);
        let handle = self.handle_for(
            KIND_TEXTURE,
            slot,
            self.t.resources[slot as usize].generation,
        );
        self.emit_handle(fence, handle);
        Ok(Work::CreateTexture { fence, slot })
    }

    /// Check a texture shape against the contract and this device's facts,
    /// answering its exact bytes.
    pub fn check_texture_desc(&self, d: &TextureDesc) -> Result<u64, (u16, u32)> {
        let info = format_info(d.format).ok_or((REASON_UNSUPPORTED_FEATURE, d.format))?;
        let facts = self.limits.format_facts(d.format);
        if facts == 0 {
            return Err((REASON_UNSUPPORTED_FEATURE, d.format));
        }
        let family_feature = match info.family {
            FAMILY_BC => FEATURE2_COMPRESSED_BC,
            FAMILY_ETC2 => FEATURE2_COMPRESSED_ETC2,
            FAMILY_ASTC => FEATURE2_COMPRESSED_ASTC,
            _ => 0,
        };
        if self.limits.features2 & family_feature != family_feature {
            return Err((REASON_UNSUPPORTED_FEATURE, family_feature));
        }
        if d.width == 0 || d.height == 0 || d.depth_or_layers == 0 || d.mip_levels == 0 {
            return Err((REASON_MALFORMED, 0));
        }
        let max2 = self.limits.max_texture_2d;
        let (w, h, n) = (d.width, d.height, d.depth_or_layers);
        let shape_ok = match d.dimension {
            TEXTURE_DIM_2D => n == 1 && w <= max2 && h <= max2,
            TEXTURE_DIM_2D_ARRAY => n <= self.limits.max_texture_layers && w <= max2 && h <= max2,
            TEXTURE_DIM_CUBE => n == 6 && w == h && w <= max2,
            TEXTURE_DIM_CUBE_ARRAY => {
                n.is_multiple_of(6) && n <= self.limits.max_texture_layers && w == h && w <= max2
            }
            TEXTURE_DIM_3D => {
                let m = self.limits.max_texture_3d;
                w <= m
                    && h <= m
                    && n <= m
                    && info.family == FAMILY_NONE
                    && info.aspect == ASPECT_COLOUR
            }
            _ => false,
        };
        if !shape_ok {
            return Err((REASON_OVERSIZE, d.dimension as u32));
        }
        // A full chain ends at 1×1(×1); asking for more mips than that names
        // levels that do not exist.
        let extent = if d.dimension == TEXTURE_DIM_3D {
            w.max(h).max(n)
        } else {
            w.max(h)
        };
        if d.mip_levels as u32 > 32 - extent.leading_zeros() {
            return Err((REASON_MALFORMED, d.mip_levels as u32));
        }
        if !w.is_multiple_of(info.block_w as u32) || !h.is_multiple_of(info.block_h as u32) {
            return Err((REASON_BAD_ALIGNMENT, info.block_w as u32));
        }
        if !self.limits.sample_count_ok(d.sample_count) {
            return Err((REASON_UNSUPPORTED_FEATURE, d.sample_count as u32));
        }
        if d.sample_count > 1 {
            self.need_feature(FEATURE_MULTISAMPLE)?;
            if d.dimension != TEXTURE_DIM_2D
                || d.mip_levels != 1
                || facts & FMT_MSAA == 0
                || d.usage & USAGE_RENDER_TARGET == 0
                || d.usage & USAGE_STORAGE != 0
            {
                return Err((REASON_MALFORMED, d.sample_count as u32));
            }
        }
        // A texture is not a buffer: it cannot be bound as one.
        if d.usage & (USAGE_UNIFORM | USAGE_VERTEX | USAGE_INDEX | USAGE_INDIRECT) != 0 {
            return Err((REASON_MALFORMED, d.usage));
        }
        // Each usage asks a question of the format table.
        let asks = [
            (USAGE_RENDER_TARGET, FMT_RENDER),
            (USAGE_STORAGE, FMT_STORAGE),
            (USAGE_TEXTURE_SAMPLE, FMT_SAMPLE),
            (USAGE_COPY_SRC, FMT_COPY),
            (USAGE_COPY_DST, FMT_COPY),
        ];
        for (usage, fact) in asks {
            if d.usage & usage != 0 && facts & fact == 0 {
                return Err((REASON_UNSUPPORTED_FEATURE, d.format));
            }
        }
        if d.usage & USAGE_RENDER_TARGET != 0 {
            self.need_feature(FEATURE_RASTER)?;
        }
        d.bytes().ok_or((REASON_BAD_RANGE, 0))
    }

    fn need_feature(&self, feature: u32) -> Result<(), (u16, u32)> {
        if self.limits.features & feature != feature {
            return Err((REASON_UNSUPPORTED_FEATURE, feature));
        }
        Ok(())
    }

    pub fn op_create_texture_view(
        &mut self,
        owner: u16,
        hdr: &Header,
        p: &[u8],
        reserve: usize,
    ) -> Result<Work, (u16, u32)> {
        let d = TextureViewDesc::decode(p).map_err(|r| (r, 0))?;
        let idx = self
            .check_handle(d.texture, KIND_TEXTURE, owner)
            .map_err(|r| (r, 0))?;
        let res = self.t.resources[idx as usize];
        let layers = if res.dimension == TEXTURE_DIM_3D {
            1
        } else {
            res.depth_or_layers
        };
        let mip_end = d.base_mip as u32 + d.mip_count as u32;
        let layer_end = (d.base_layer as u64) + d.layer_count as u64;
        if d.mip_count == 0 || mip_end > res.mip_levels as u32 {
            return Err((REASON_BAD_RANGE, mip_end));
        }
        if d.layer_count == 0 || layer_end > layers as u64 {
            return Err((REASON_BAD_RANGE, d.layer_count));
        }
        let dim_ok = view_dimension_fits(res.dimension, d.dimension)
            && match d.dimension {
                TEXTURE_DIM_2D | TEXTURE_DIM_3D => d.layer_count == 1,
                TEXTURE_DIM_CUBE => d.layer_count == 6,
                TEXTURE_DIM_CUBE_ARRAY => d.layer_count.is_multiple_of(6),
                _ => true,
            }
            && !(matches!(d.dimension, TEXTURE_DIM_CUBE | TEXTURE_DIM_CUBE_ARRAY)
                && res.width != res.height);
        if !dim_ok {
            return Err((REASON_BAD_KIND, d.dimension as u32));
        }
        // No reinterpreting views: the texture's own format, and a non-empty
        // subset of the aspects it has.
        let info = format_info(res.format).ok_or((REASON_MALFORMED, 0))?;
        if d.format != res.format || d.aspect == 0 || d.aspect & !info.aspect != 0 {
            return Err((REASON_BAD_KIND, d.format));
        }
        if d.usage == 0 || d.rights == 0 {
            return Err((REASON_MALFORMED, 0));
        }
        if d.usage & !res.usage != 0 {
            return Err((REASON_USAGE_DENIED, d.usage & !res.usage));
        }
        if d.rights & !res.rights != 0 {
            return Err((REASON_ACCESS_DENIED, d.rights & !res.rights));
        }
        if res.sealed && d.rights & RIGHT_WRITE != 0 {
            return Err((REASON_SEALED, 0));
        }
        let fence = self
            .alloc_fence(owner, hdr.op, hdr.corr, QUEUE_TRANSFER)
            .ok_or((REASON_FENCE_EXHAUSTED, 0))?;
        let Some(vslot) = self.alloc_view() else {
            self.release_fence_slot(fence);
            return Err((REASON_HANDLE_EXHAUSTED, 0));
        };
        {
            let v = &mut self.t.views[vslot as usize];
            v.resource = idx;
            v.resource_gen = res.generation;
            v.offset = 0;
            v.length = res.size;
            v.usage = d.usage;
            v.rights = d.rights;
            v.owner = owner;
            v.texture = true;
            v.base_mip = d.base_mip;
            v.mip_count = d.mip_count;
            v.dimension = d.dimension;
            v.aspect = d.aspect;
            v.base_layer = d.base_layer;
            v.layer_count = d.layer_count;
            v.format = d.format;
        }
        self.accept(fence, reserve);
        let handle = self.handle_for(KIND_VIEW, vslot, self.t.views[vslot as usize].generation);
        self.emit_handle(fence, handle);
        self.settle_now(fence);
        Ok(Work::None)
    }

    /// Give a byte view that spans a whole texture the texture's own shape,
    /// so the view a producer mints by default is also the one it binds.
    pub fn texture_whole_view(&mut self, vslot: u16) {
        let v = self.t.views[vslot as usize];
        let res = self.t.resources[v.resource as usize];
        if res.kind != KIND_TEXTURE || v.offset != 0 || v.length != res.size {
            return;
        }
        let aspect = format_info(res.format).map_or(0, |i| i.aspect);
        let v = &mut self.t.views[vslot as usize];
        v.texture = true;
        v.base_mip = 0;
        v.mip_count = res.mip_levels;
        v.dimension = res.dimension;
        v.aspect = aspect;
        v.base_layer = 0;
        v.layer_count = if res.dimension == TEXTURE_DIM_3D {
            1
        } else {
            res.depth_or_layers
        };
        v.format = res.format;
    }

    pub fn op_create_sampler(
        &mut self,
        owner: u16,
        hdr: &Header,
        p: &[u8],
        reserve: usize,
    ) -> Result<Work, (u16, u32)> {
        let d = SamplerDesc::decode(p).map_err(|r| (r, 0))?;
        if d.rights & !RIGHT_ALL != 0 || d.rights == 0 {
            return Err((REASON_MALFORMED, d.rights));
        }
        if d.max_anisotropy as u32 > self.limits.max_anisotropy.max(1) {
            return Err((REASON_UNSUPPORTED_FEATURE, d.max_anisotropy as u32));
        }
        let fence = self
            .alloc_fence(owner, hdr.op, hdr.corr, QUEUE_TRANSFER)
            .ok_or((REASON_FENCE_EXHAUSTED, 0))?;
        let Some(slot) = self.alloc_resource() else {
            self.release_fence_slot(fence);
            return Err((REASON_HANDLE_EXHAUSTED, 0));
        };
        {
            let s = &mut self.t.resources[slot as usize];
            s.kind = KIND_SAMPLER;
            s.residency = RESIDENCY_RESIDENT;
            s.usage = USAGE_TEXTURE_SAMPLE;
            s.rights = d.rights;
            s.owner = owner;
            s.size = 0;
            s.sampler = (if d.filtering() { SAMPLER_FILTERING } else { 0 })
                | (if d.compare != COMPARE_NONE {
                    SAMPLER_COMPARISON
                } else {
                    0
                });
        }
        self.note_resource_peak();
        self.accept(fence, reserve);
        let handle = self.handle_for(
            KIND_SAMPLER,
            slot,
            self.t.resources[slot as usize].generation,
        );
        self.emit_handle(fence, handle);
        // The descriptor is the whole sampler; the backend materialises it
        // from the payload, which it reads beside this answer.
        Ok(Work::CreateSampler {
            fence,
            slot,
            desc: d,
        })
    }

    // ── Catalogue ───────────────────────────────────────────────────────

    /// Entries in the provider's catalogue.
    #[must_use]
    pub fn catalogue_len(&self) -> usize {
        self.t.catalogue.len() / CATALOGUE_ENTRY_LEN
    }

    /// The catalogue entry whose identity is `id`.
    #[must_use]
    pub fn catalogue_entry(&self, id: u32) -> Option<&[u8]> {
        self.t
            .catalogue
            .chunks_exact(CATALOGUE_ENTRY_LEN)
            .find(|e| le::u32_at(e, CATALOGUE_ID) == Some(id))
    }

    /// Bytes of entries one catalogue page starting at `cursor` carries
    /// under `max_bytes`.
    #[must_use]
    pub fn catalogue_page_bytes(&self, cursor: u32, max_bytes: u32) -> usize {
        let left = self.catalogue_len().saturating_sub(cursor as usize);
        let fit = (max_bytes as usize).min(MAX_PAYLOAD as usize - CATALOGUE_PAGE_HEAD)
            / CATALOGUE_ENTRY_LEN;
        left.min(fit) * CATALOGUE_ENTRY_LEN
    }

    pub fn op_query_catalogue(
        &mut self,
        owner: u16,
        hdr: &Header,
        p: &[u8],
        reserve: usize,
    ) -> Result<Work, (u16, u32)> {
        self.need_feature(FEATURE_CATALOGUE)?;
        let generation = le::u32_at(p, 0).ok_or((REASON_MALFORMED, 0))?;
        let cursor = le::u32_at(p, 4).ok_or((REASON_MALFORMED, 0))?;
        let max_bytes = le::u32_at(p, 8).ok_or((REASON_MALFORMED, 0))?;
        if le::u32_at(p, 12) != Some(0) {
            return Err((REASON_MALFORMED, 0));
        }
        // An identity only means something against the generation it was
        // read from; a stale reader starts over.
        if generation != self.limits.catalogue_generation {
            return Err((REASON_BAD_HANDLE, self.limits.catalogue_generation));
        }
        let total = self.catalogue_len();
        if cursor as usize > total {
            return Err((REASON_BAD_RANGE, cursor));
        }
        let bytes = self.catalogue_page_bytes(cursor, max_bytes);
        if bytes == 0 && (cursor as usize) < total {
            return Err((REASON_OVERSIZE, CATALOGUE_ENTRY_LEN as u32));
        }
        let count = bytes / CATALOGUE_ENTRY_LEN;
        let end = cursor as usize + count;
        let next = if end < total { end as u32 } else { 0 };
        let fence = self
            .alloc_fence(owner, hdr.op, hdr.corr, QUEUE_TRANSFER)
            .ok_or((REASON_FENCE_EXHAUSTED, 0))?;
        self.accept(fence, reserve);
        // Built in place: a page may be most of a record.
        let need = HEADER_LEN + CATALOGUE_PAGE_HEAD + bytes;
        let start = self.out_len;
        let from = cursor as usize * CATALOGUE_ENTRY_LEN;
        let released = need.min(self.out_reserved);
        self.out_reserved -= released;
        {
            let out = &mut self.t.outcomes[start..start + need];
            out[..HEADER_LEN].copy_from_slice(
                &Header::new(
                    OUT_CATALOGUE,
                    (CATALOGUE_PAGE_HEAD + bytes) as u32,
                    hdr.corr,
                )
                .encode(),
            );
            let body = &mut out[HEADER_LEN..];
            le::put_u32(body, 0, generation);
            le::put_u32(body, 4, next);
            le::put_u32(body, 8, count as u32);
            le::put_u32(body, 12, 0);
            body[CATALOGUE_PAGE_HEAD..].copy_from_slice(&self.t.catalogue[from..from + bytes]);
        }
        self.out_len += need;
        let f = &mut self.t.fences[fence as usize];
        f.ring_reserved = f.ring_reserved.saturating_sub(need as u32);
        self.settle_now(fence);
        Ok(Work::None)
    }

    /// Match a decoded catalogue pack against the entry it names: identity,
    /// generation, bindings and workgroup exactly. Answers the entry's grid
    /// ceiling.
    pub fn match_catalogue(&self, pack: &Pack<'_>) -> Result<u32, u16> {
        let (id, generation) = pack.catalogue_ref().ok_or(PACK_BAD_TARGET)?;
        if generation != self.limits.catalogue_generation {
            return Err(PACK_BAD_TARGET);
        }
        let e = self.catalogue_entry(id).ok_or(PACK_BAD_TARGET)?;
        if le::u32_at(e, CATALOGUE_TARGET) != Some(TARGET_CATALOGUE) {
            return Err(PACK_BAD_TARGET);
        }
        let n = le::u32_at(e, CATALOGUE_BINDING_COUNT).ok_or(PACK_MALFORMED)? as usize;
        if n != pack.binding_count || n > CATALOGUE_MAX_BINDINGS {
            return Err(PACK_BAD_BINDING);
        }
        let bindings = &pack.bytes[pack.binding_off..pack.binding_off + n * PACK_BINDING_LEN];
        let declared = &e[CATALOGUE_BINDINGS..CATALOGUE_BINDINGS + n * CATALOGUE_BINDING_LEN];
        if bindings != declared {
            return Err(PACK_BAD_BINDING);
        }
        for d in 0..3 {
            if le::u32_at(e, CATALOGUE_WORKGROUP + d * 4) != Some(pack.workgroup[d]) {
                return Err(PACK_BAD_BINDING);
            }
        }
        le::u32_at(e, CATALOGUE_MAX_GRID).ok_or(PACK_MALFORMED)
    }

    // ── Raster pipeline facts ───────────────────────────────────────────

    /// Check a raster pipeline's state against this device and record what
    /// draws and passes are later checked against.
    pub fn admit_raster_state(
        &self,
        st: &RasterState,
        pl: &mut PipelineSlot,
    ) -> Result<(), (u16, u32)> {
        let missing = st.features() & !self.limits.features;
        if missing != 0 {
            return Err((REASON_UNSUPPORTED_FEATURE, missing));
        }
        if st.attrs().len() as u32 > self.limits.max_vertex_attrs {
            return Err((REASON_OVERSIZE, st.attrs().len() as u32));
        }
        let mut vbs = 0usize;
        for (i, (stride, step)) in st.vertex_buffers().enumerate() {
            if stride > self.limits.max_vertex_stride {
                return Err((REASON_OVERSIZE, stride));
            }
            if i >= MAX_VERTEX_BUFFERS {
                return Err((REASON_OVERSIZE, i as u32));
            }
            pl.vb_stride[i] = stride;
            pl.vb_instance[i] = step == STEP_INSTANCE;
            vbs += 1;
        }
        if vbs as u32 > self.limits.max_vertex_buffers {
            return Err((REASON_OVERSIZE, vbs as u32));
        }
        pl.vertex_buffers = vbs as u8;
        let samples = if st.ext.present {
            st.ext.sample_count
        } else {
            1
        };
        if !self.limits.sample_count_ok(samples) {
            return Err((REASON_UNSUPPORTED_FEATURE, samples as u32));
        }
        pl.sample_count = samples;
        let mut n = 0usize;
        for f in st.colour_formats() {
            if n >= MAX_COLOUR_ATTACHMENTS || n as u32 >= self.limits.max_colour_attachments {
                return Err((REASON_OVERSIZE, n as u32 + 1));
            }
            if self.limits.format_facts(f) & FMT_RENDER == 0 {
                return Err((REASON_UNSUPPORTED_FEATURE, f));
            }
            pl.colour_formats[n] = f as u8;
            n += 1;
        }
        let blends = if st.ext.present {
            st.ext.targets().iter().any(|t| t.blend_enable)
        } else {
            st.blend != BLEND_REPLACE
        };
        if blends {
            for f in st.colour_formats() {
                if self.limits.format_facts(f) & FMT_BLEND == 0 {
                    return Err((REASON_UNSUPPORTED_FEATURE, f));
                }
            }
        }
        if st.depth_format != FORMAT_NONE
            && self.limits.format_facts(st.depth_format) & FMT_RENDER == 0
        {
            return Err((REASON_UNSUPPORTED_FEATURE, st.depth_format));
        }
        pl.colour_count = n as u8;
        pl.depth_format = st.depth_format as u8;
        pl.explicit = st.ext.present;
        pl.strip = matches!(st.topology, TOPOLOGY_TRIANGLE_STRIP | TOPOLOGY_LINE_STRIP);
        pl.strip_index = if !pl.strip {
            INDEX_NONE
        } else if st.ext.present {
            st.ext.strip_index_format
        } else {
            // The baseline draw's indices are u32.
            INDEX_U32
        };
        Ok(())
    }
}
