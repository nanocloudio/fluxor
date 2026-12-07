// GPU backend hand-off encoding — validated work, in table slots.
//
// The contract (`gpu_wire.rs`) is what a producer speaks. This is what a
// provider hands its backend once admission has already proved every handle,
// range, alignment, usage and right: the same work with the handles resolved
// to slot numbers and nothing left to check.
//
// It exists because one backend lives behind a foreign-function boundary. The
// native provider passes an owned Rust enum across a thread; the browser
// backend is JavaScript, which cannot hold a Rust value, so its work has to be
// bytes. Rather than inventing a second private layout inside the wasm
// native module, the layout lives here — path-mounted by the Rust side, with
// the JS literals held equal to these numbers, so a number cannot move on one
// side and not the other.
//
// Deliberately NOT part of the producer contract. Nothing outside a provider
// and its own backend ever encodes or decodes these bytes, and a consumer that
// tried would be naming table slots it has no business knowing.
//
// Everything a backend needs is resolved before it is written: a view becomes
// its resource slot and absolute range (or, for a texture view, its slot and
// subresource shape), a dynamic offset is folded into the binding it applies
// to, a copy's mip and layer are absolute, and a retained item list is
// expanded in place. The backend therefore has no table of views, no notion
// of a dynamic binding and no list store.
//
// Little-endian throughout. `no_std`, zero-alloc.

use crate::contracts::gpu::FORMAT_COUNT;

/// `[0x01][pipeline u16][bind_count u16][bindings…][gx u32][gy u32][gz u32]`.
pub const EXEC_DISPATCH: u8 = 0x01;
/// `[0x02][src u16][dst u16][src_offset u64][dst_offset u64][len u64]`.
pub const EXEC_COPY: u8 = 0x02;

// ── Bindings ────────────────────────────────────────────────────────────
//
// One 24-byte entry per binding, typed by its third field:
//
// ```text
//   [binding u32][slot u16][kind u8][pad u8][body 16]
//   EXEC_BIND_BUFFER           body = [offset u64][size u64]
//   EXEC_BIND_TEXTURE          body = view (EXEC_VIEW_LEN)
//   EXEC_BIND_STORAGE_TEXTURE  body = view (EXEC_VIEW_LEN)
//   EXEC_BIND_SAMPLER          body = zero
// ```
//
// `binding` is the pack's binding slot, which is the shader's `@binding`
// index. A buffer binding's range is final: a dynamic offset has already been
// added to it and its size narrowed to the program's declared window.

/// A buffer range: `slot` is a buffer, the body its absolute range.
pub const EXEC_BIND_BUFFER: u8 = 0;
/// A sampled texture view: `slot` is a texture, the body the view's shape.
pub const EXEC_BIND_TEXTURE: u8 = 1;
/// A storage texture view: `slot` is a texture, the body the view's shape.
pub const EXEC_BIND_STORAGE_TEXTURE: u8 = 2;
/// A sampler: `slot` is a sampler, the body unused.
pub const EXEC_BIND_SAMPLER: u8 = 3;

/// Bytes of one binding entry.
pub const EXEC_BIND_LEN: usize = 24;
/// Bytes of a dispatch header, before its bindings.
pub const EXEC_DISPATCH_HEADER: usize = 5;
/// Bytes of a dispatch's trailing workgroup counts.
pub const EXEC_DISPATCH_GROUPS: usize = 12;
/// Bytes of a whole copy item.
pub const EXEC_COPY_LEN: usize = 29;

/// Bytes of a texture view's shape:
/// `[base_mip u8][mip_count u8][dimension u8][aspect u8][base_layer u32]`
/// `[layer_count u32][format u32]`. `dimension` is `TEXTURE_DIM_*`, `aspect`
/// `ASPECT_*` and `format` `FORMAT_*`, the contract's own numbers.
pub const EXEC_VIEW_LEN: usize = 16;

/// The shape of a texture view, as a backend builds it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExecView {
    pub base_mip: u8,
    pub mip_count: u8,
    pub dimension: u8,
    pub aspect: u8,
    pub base_layer: u32,
    pub layer_count: u32,
    pub format: u32,
}

/// Write a view's shape at `off`.
pub fn exec_put_view(out: &mut [u8], off: usize, v: &ExecView) {
    out[off] = v.base_mip;
    out[off + 1] = v.mip_count;
    out[off + 2] = v.dimension;
    out[off + 3] = v.aspect;
    out[off + 4..off + 8].copy_from_slice(&v.base_layer.to_le_bytes());
    out[off + 8..off + 12].copy_from_slice(&v.layer_count.to_le_bytes());
    out[off + 12..off + 16].copy_from_slice(&v.format.to_le_bytes());
}

/// Bytes a dispatch item occupies with `n` bindings.
#[must_use]
pub const fn exec_dispatch_len(n: usize) -> usize {
    EXEC_DISPATCH_HEADER + n * EXEC_BIND_LEN + EXEC_DISPATCH_GROUPS
}

/// Write the header every bound item opens with — `[op][pipeline u16]`
/// `[bind_count u16]` — answering the offset the first binding goes at.
/// `None` when `out` cannot hold the header, `n` bindings and `tail` more
/// bytes, or when `bind_count` does not fit the u16 the header carries it in.
#[must_use]
pub fn exec_put_bound(
    out: &mut [u8],
    op: u8,
    pipeline: u16,
    bind_count: usize,
    tail: usize,
) -> Option<usize> {
    if bind_count > u16::MAX as usize
        || out.len() < EXEC_DISPATCH_HEADER + bind_count * EXEC_BIND_LEN + tail
    {
        return None;
    }
    out[0] = op;
    out[1..3].copy_from_slice(&pipeline.to_le_bytes());
    out[3..5].copy_from_slice(&(bind_count as u16).to_le_bytes());
    Some(EXEC_DISPATCH_HEADER)
}

/// Write a dispatch header, answering the offset the first binding goes at.
/// `None` when `out` cannot hold the whole item, or when `bind_count` does
/// not fit the u16 the header carries it in.
#[must_use]
pub fn exec_put_dispatch(out: &mut [u8], pipeline: u16, bind_count: usize) -> Option<usize> {
    exec_put_bound(
        out,
        EXEC_DISPATCH,
        pipeline,
        bind_count,
        EXEC_DISPATCH_GROUPS,
    )
}

fn put_bind_head(out: &mut [u8], off: usize, binding: u32, slot: u16, kind: u8) {
    out[off..off + 4].copy_from_slice(&binding.to_le_bytes());
    out[off + 4..off + 6].copy_from_slice(&slot.to_le_bytes());
    out[off + 6] = kind;
    out[off + 7] = 0;
}

/// Write one buffer binding entry at `off`.
pub fn exec_put_bind(
    out: &mut [u8],
    off: usize,
    binding: u32,
    buffer: u16,
    offset: u64,
    size: u64,
) {
    put_bind_head(out, off, binding, buffer, EXEC_BIND_BUFFER);
    out[off + 8..off + 16].copy_from_slice(&offset.to_le_bytes());
    out[off + 16..off + 24].copy_from_slice(&size.to_le_bytes());
}

/// Write one texture binding entry at `off`: `kind` is
/// [`EXEC_BIND_TEXTURE`] or [`EXEC_BIND_STORAGE_TEXTURE`].
pub fn exec_put_bind_texture(
    out: &mut [u8],
    off: usize,
    binding: u32,
    texture: u16,
    kind: u8,
    view: &ExecView,
) {
    put_bind_head(out, off, binding, texture, kind);
    exec_put_view(out, off + 8, view);
}

/// Write one sampler binding entry at `off`.
pub fn exec_put_bind_sampler(out: &mut [u8], off: usize, binding: u32, sampler: u16) {
    put_bind_head(out, off, binding, sampler, EXEC_BIND_SAMPLER);
    out[off + 8..off + 24].fill(0);
}

/// Write the workgroup counts that close a dispatch item at `off`.
pub fn exec_put_groups(out: &mut [u8], off: usize, groups: [u32; 3]) {
    out[off..off + 4].copy_from_slice(&groups[0].to_le_bytes());
    out[off + 4..off + 8].copy_from_slice(&groups[1].to_le_bytes());
    out[off + 8..off + 12].copy_from_slice(&groups[2].to_le_bytes());
}

/// Write a whole copy item. `None` when `out` is too small.
#[must_use]
pub fn exec_put_copy(
    out: &mut [u8],
    src: u16,
    dst: u16,
    src_offset: u64,
    dst_offset: u64,
    len: u64,
) -> Option<usize> {
    if out.len() < EXEC_COPY_LEN {
        return None;
    }
    out[0] = EXEC_COPY;
    out[1..3].copy_from_slice(&src.to_le_bytes());
    out[3..5].copy_from_slice(&dst.to_le_bytes());
    out[5..13].copy_from_slice(&src_offset.to_le_bytes());
    out[13..21].copy_from_slice(&dst_offset.to_le_bytes());
    out[21..29].copy_from_slice(&len.to_le_bytes());
    Some(EXEC_COPY_LEN)
}

// ── Adapter facts ───────────────────────────────────────────────────────
//
// What a backend reports about the device it opened, in a flat record the
// provider reads into its `DeviceLimits`. Fixed offsets rather than a
// self-describing form: the fields are the contract between one provider and
// one backend, and a reader that cannot find one has a build mismatch.

pub const FACT_MIN_ALIGN: usize = 0; // u32
pub const FACT_MAX_BINDINGS: usize = 4; // u32
pub const FACT_MAX_WORKGROUP_X: usize = 8; // u32
pub const FACT_MAX_WORKGROUP_Y: usize = 12; // u32
pub const FACT_MAX_WORKGROUP_Z: usize = 16; // u32
pub const FACT_MAX_INVOCATIONS: usize = 20; // u32
pub const FACT_MAX_GRID: usize = 24; // u32
/// Backend capability bits — [`FACT_HAS_F16`] and friends below.
pub const FACT_FLAGS: usize = 28; // u32
pub const FACT_MAX_BUFFER_BYTES: usize = 32; // u64
pub const FACT_MAX_TEXTURE_2D: usize = 40; // u32
pub const FACT_MAX_TEXTURE_3D: usize = 44; // u32
pub const FACT_MAX_TEXTURE_LAYERS: usize = 48; // u32
pub const FACT_MAX_VERTEX_BUFFERS: usize = 52; // u32
pub const FACT_MAX_VERTEX_ATTRS: usize = 56; // u32
pub const FACT_MAX_VERTEX_STRIDE: usize = 60; // u32
pub const FACT_MAX_COLOUR_ATTACHMENTS: usize = 64; // u32
pub const FACT_STORAGE_BUFFERS_PER_STAGE: usize = 68; // u32
pub const FACT_UNIFORM_BUFFERS_PER_STAGE: usize = 72; // u32
pub const FACT_STORAGE_TEXTURES_PER_STAGE: usize = 76; // u32
pub const FACT_SAMPLED_TEXTURES_PER_STAGE: usize = 80; // u32
pub const FACT_SAMPLERS_PER_STAGE: usize = 84; // u32
pub const FACT_WORKGROUP_MEMORY: usize = 88; // u32
/// Offset alignment of a storage-buffer binding.
pub const FACT_STORAGE_ALIGN: usize = 92; // u32
/// Offset alignment of a uniform-buffer binding.
pub const FACT_UNIFORM_ALIGN: usize = 96; // u32
pub const FACT_MAX_UNIFORM_BINDING: usize = 100; // u32
/// One `FMT_*` byte per `FORMAT_*` id: what the device does with the format.
/// Zero is "absent".
pub const FACT_FORMATS: usize = 104; // u8 × FORMAT_COUNT
pub const FACT_LEN: usize = (FACT_FORMATS + FORMAT_COUNT).next_multiple_of(8);

/// The adapter reports native f16 arithmetic. Absent, the provider declares
/// f16 unsupported rather than emulated — there is no emulation path here.
pub const FACT_HAS_F16: u32 = 1 << 0;
// Bit 1 is unassigned. No provider here implements timestamp queries, so
// every completion is queue-timed and says so; a fact with no reader is a
// fact nothing keeps honest, and this record carries none.
/// The device was opened with a non-zero first instance honoured in indirect
/// draw records. Absent, such a record draws nothing, so a provider cannot
/// claim first-instance support.
pub const FACT_HAS_INDIRECT_FIRST_INSTANCE: u32 = 1 << 2;

// ── Raster ──────────────────────────────────────────────────────────────
//
// The same hand-off, for work that draws. A pass opens against a texture
// slot, draws read geometry from buffer slots, and the pass closes. Bindings
// reuse the dispatch entry layout, because a draw binds exactly what a
// dispatch does and a second encoding for the same thing is a second thing to
// get wrong.

/// `[0x03][target u16][flags u32][clear u32]` — open a render pass.
pub const EXEC_BEGIN_PASS: u8 = 0x03;
/// `[0x04][pipeline u16][bind_count u16][bindings…]`
/// `[vertex u16][vertex_offset u64][vertex_len u64]`
/// `[index u16][index_offset u64][index_len u64]`
/// `[first u32][count u32][instances u32]`, where `index` of
/// [`EXEC_NO_SLOT`] means a non-indexed draw. Each slot field is followed by
/// two bytes of padding, giving it the same four-byte cell a binding entry
/// gives its buffer slot. The stream is byte-packed and nothing in it is
/// naturally aligned; both sides read every field at a fixed offset.
pub const EXEC_DRAW: u8 = 0x04;
/// `[0x05]` — close the open render pass.
pub const EXEC_END_PASS: u8 = 0x05;

/// Slot value meaning "no resource", for a draw with no index buffer and an
/// attachment that is absent.
pub const EXEC_NO_SLOT: u16 = u16::MAX;

/// Bytes of a whole begin-pass item.
pub const EXEC_BEGIN_PASS_LEN: usize = 11;
/// Bytes of a draw header, before its bindings.
pub const EXEC_DRAW_HEADER: usize = 5;
/// Bytes of a draw's geometry and counts, after its bindings.
pub const EXEC_DRAW_TAIL: usize = 52;
/// Bytes of a whole end-pass item.
pub const EXEC_END_PASS_LEN: usize = 1;

/// Bytes a draw item occupies with `n` bindings.
#[must_use]
pub const fn exec_draw_len(n: usize) -> usize {
    EXEC_DRAW_HEADER + n * EXEC_BIND_LEN + EXEC_DRAW_TAIL
}

/// Write a begin-pass item. `None` when `out` cannot hold it.
#[must_use]
pub fn exec_put_begin_pass(out: &mut [u8], target: u16, flags: u32, clear: u32) -> Option<usize> {
    if out.len() < EXEC_BEGIN_PASS_LEN {
        return None;
    }
    out[0] = EXEC_BEGIN_PASS;
    out[1..3].copy_from_slice(&target.to_le_bytes());
    out[3..7].copy_from_slice(&flags.to_le_bytes());
    out[7..11].copy_from_slice(&clear.to_le_bytes());
    Some(EXEC_BEGIN_PASS_LEN)
}

/// Write a draw header, answering the offset the first binding goes at.
/// `None` when `out` cannot hold the whole item, or when `bind_count` does
/// not fit the u16 the header carries it in.
#[must_use]
pub fn exec_put_draw(out: &mut [u8], pipeline: u16, bind_count: usize) -> Option<usize> {
    exec_put_bound(out, EXEC_DRAW, pipeline, bind_count, EXEC_DRAW_TAIL)
}

/// One draw's geometry and counts, written after its bindings.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExecGeometry {
    pub vertex: u16,
    pub vertex_offset: u64,
    pub vertex_len: u64,
    /// [`EXEC_NO_SLOT`] for a non-indexed draw.
    pub index: u16,
    pub index_offset: u64,
    pub index_len: u64,
    pub first: u32,
    pub count: u32,
    pub instances: u32,
}

/// Write a draw's geometry and counts at `off`.
pub fn exec_put_geometry(out: &mut [u8], off: usize, g: &ExecGeometry) {
    exec_put_stream(
        out,
        off,
        &ExecStream {
            slot: g.vertex,
            offset: g.vertex_offset,
            size: g.vertex_len,
        },
    );
    exec_put_stream(
        out,
        off + EXEC_STREAM_LEN,
        &ExecStream {
            slot: g.index,
            offset: g.index_offset,
            size: g.index_len,
        },
    );
    out[off + 40..off + 44].copy_from_slice(&g.first.to_le_bytes());
    out[off + 44..off + 48].copy_from_slice(&g.count.to_le_bytes());
    out[off + 48..off + 52].copy_from_slice(&g.instances.to_le_bytes());
}

/// Write an end-pass item. `None` when `out` is empty.
#[must_use]
pub fn exec_put_end_pass(out: &mut [u8]) -> Option<usize> {
    if out.is_empty() {
        return None;
    }
    out[0] = EXEC_END_PASS;
    Some(EXEC_END_PASS_LEN)
}

// ── Texture copies ──────────────────────────────────────────────────────
//
// `[op][src side 20][dst side 20][extent 12]`, the op naming which side is
// which:
//
// ```text
//   buffer side   [buffer u16][pad u16][offset u64][bytes_per_row u32]
//                 [rows_per_image u32]
//   texture side  [texture u16][aspect u8][pad u8][mip u32][x u32][y u32]
//                 [z u32]
//   extent        [width u32][height u32][depth_or_layers u32]
// ```
//
// The buffer offset is absolute in the buffer, and the texture side's `mip`
// and `z` are absolute in the texture: the view they were named through has
// already been applied.

/// Buffer → texture.
pub const EXEC_COPY_BUFFER_TEXTURE: u8 = 0x06;
/// Texture → buffer.
pub const EXEC_COPY_TEXTURE_BUFFER: u8 = 0x07;
/// Texture → texture.
pub const EXEC_COPY_TEXTURE_TEXTURE: u8 = 0x08;

/// Bytes of either side of a texture copy.
pub const EXEC_COPY_SIDE_LEN: usize = 20;
/// Bytes of a copy extent.
pub const EXEC_EXTENT_LEN: usize = 12;
/// Bytes of a whole texture copy item, whichever its sides.
pub const EXEC_TEXTURE_COPY_LEN: usize = 1 + 2 * EXEC_COPY_SIDE_LEN + EXEC_EXTENT_LEN;

/// One side of a texture copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecCopySide {
    Buffer {
        buffer: u16,
        offset: u64,
        bytes_per_row: u32,
        rows_per_image: u32,
    },
    Texture {
        texture: u16,
        aspect: u8,
        mip: u32,
        origin: [u32; 3],
    },
}

impl ExecCopySide {
    fn put(&self, out: &mut [u8], off: usize) {
        match *self {
            ExecCopySide::Buffer {
                buffer,
                offset,
                bytes_per_row,
                rows_per_image,
            } => {
                out[off..off + 2].copy_from_slice(&buffer.to_le_bytes());
                out[off + 2..off + 4].fill(0);
                out[off + 4..off + 12].copy_from_slice(&offset.to_le_bytes());
                out[off + 12..off + 16].copy_from_slice(&bytes_per_row.to_le_bytes());
                out[off + 16..off + 20].copy_from_slice(&rows_per_image.to_le_bytes());
            }
            ExecCopySide::Texture {
                texture,
                aspect,
                mip,
                origin,
            } => {
                out[off..off + 2].copy_from_slice(&texture.to_le_bytes());
                out[off + 2] = aspect;
                out[off + 3] = 0;
                out[off + 4..off + 8].copy_from_slice(&mip.to_le_bytes());
                out[off + 8..off + 12].copy_from_slice(&origin[0].to_le_bytes());
                out[off + 12..off + 16].copy_from_slice(&origin[1].to_le_bytes());
                out[off + 16..off + 20].copy_from_slice(&origin[2].to_le_bytes());
            }
        }
    }
}

/// Write a whole texture copy item. `None` when `out` is too small, or for a
/// buffer-to-buffer pair, which is [`EXEC_COPY`]'s.
#[must_use]
pub fn exec_put_texture_copy(
    out: &mut [u8],
    src: &ExecCopySide,
    dst: &ExecCopySide,
    extent: [u32; 3],
) -> Option<usize> {
    let op = match (src, dst) {
        (ExecCopySide::Buffer { .. }, ExecCopySide::Texture { .. }) => EXEC_COPY_BUFFER_TEXTURE,
        (ExecCopySide::Texture { .. }, ExecCopySide::Buffer { .. }) => EXEC_COPY_TEXTURE_BUFFER,
        (ExecCopySide::Texture { .. }, ExecCopySide::Texture { .. }) => EXEC_COPY_TEXTURE_TEXTURE,
        _ => return None,
    };
    if out.len() < EXEC_TEXTURE_COPY_LEN {
        return None;
    }
    out[0] = op;
    src.put(out, 1);
    dst.put(out, 1 + EXEC_COPY_SIDE_LEN);
    let e = 1 + 2 * EXEC_COPY_SIDE_LEN;
    out[e..e + 4].copy_from_slice(&extent[0].to_le_bytes());
    out[e + 4..e + 8].copy_from_slice(&extent[1].to_le_bytes());
    out[e + 8..e + 12].copy_from_slice(&extent[2].to_le_bytes());
    Some(EXEC_TEXTURE_COPY_LEN)
}

// ── Indirect and extended work ──────────────────────────────────────────
//
// ```text
//   dispatch indirect  [0x09][pipeline u16][bind_count u16][bindings…]
//                      [args u16][pad u16][args_offset u64]
//   draw ext           [0x0A][pipeline u16][bind_count u16][bindings…]
//                      [streams][first u32][count u32][base_vertex i32]
//                      [first_instance u32][instances u32]
//   draw indirect      [0x0B][pipeline u16][bind_count u16][bindings…]
//                      [streams][args u16][pad u16][args_offset u64]
//                      [draw_count u32][stride u32]
//   streams            [index_format u8][vb_count u8][pad u16]
//                      [vertex stream × vb_count][index stream]
//   stream             [slot u16][pad u16][offset u64][size u64]
// ```
//
// Vertex stream `i` binds at vertex-buffer slot `i`. `index_format` is the
// contract's `INDEX_*`; with `INDEX_NONE` the index stream's slot is
// [`EXEC_NO_SLOT`]. An indirect draw issues `draw_count` records at `stride`
// from `args_offset`, which is absolute in the args buffer; zero issues
// nothing.

/// Workgroup counts read from a device buffer.
pub const EXEC_DISPATCH_INDIRECT: u8 = 0x09;
/// A draw with its full direct range: streams, base vertex, first instance.
pub const EXEC_DRAW_EXT: u8 = 0x0A;
/// Draws whose ranges are read from a device buffer.
pub const EXEC_DRAW_INDIRECT: u8 = 0x0B;

/// Bytes of one stream cell.
pub const EXEC_STREAM_LEN: usize = 20;
/// Bytes of a dispatch-indirect tail: args slot, pad, offset.
pub const EXEC_INDIRECT_ARGS_LEN: usize = 12;
/// Bytes of a draw-ext range, after its streams.
pub const EXEC_DRAW_RANGE_LEN: usize = 20;
/// Bytes of a draw-indirect tail, after its streams.
pub const EXEC_DRAW_INDIRECT_TAIL: usize = 20;

/// One geometry stream: a buffer slot and the absolute range bound.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExecStream {
    pub slot: u16,
    pub offset: u64,
    pub size: u64,
}

/// Bytes of a draw's streams with `vb_count` vertex streams.
#[must_use]
pub const fn exec_streams_len(vb_count: usize) -> usize {
    4 + (vb_count + 1) * EXEC_STREAM_LEN
}

/// Bytes a dispatch-indirect item occupies with `n` bindings.
#[must_use]
pub const fn exec_dispatch_indirect_len(n: usize) -> usize {
    EXEC_DISPATCH_HEADER + n * EXEC_BIND_LEN + EXEC_INDIRECT_ARGS_LEN
}

/// Bytes a draw-ext or draw-indirect item occupies with `n` bindings and
/// `vb_count` vertex streams (their tails are the same length).
#[must_use]
pub const fn exec_draw_ext_len(n: usize, vb_count: usize) -> usize {
    EXEC_DISPATCH_HEADER + n * EXEC_BIND_LEN + exec_streams_len(vb_count) + EXEC_DRAW_RANGE_LEN
}

/// Write one stream cell at `off`.
pub fn exec_put_stream(out: &mut [u8], off: usize, s: &ExecStream) {
    out[off..off + 2].copy_from_slice(&s.slot.to_le_bytes());
    out[off + 2..off + 4].fill(0);
    out[off + 4..off + 12].copy_from_slice(&s.offset.to_le_bytes());
    out[off + 12..off + 20].copy_from_slice(&s.size.to_le_bytes());
}

/// Write the head of a draw's streams at `off`; the cells follow it.
pub fn exec_put_streams_head(out: &mut [u8], off: usize, index_format: u8, vb_count: u8) {
    out[off] = index_format;
    out[off + 1] = vb_count;
    out[off + 2..off + 4].fill(0);
}

/// Write an indirect argument reference — `[args u16][pad u16][offset u64]`
/// — at `off`.
pub fn exec_put_args(out: &mut [u8], off: usize, args: u16, offset: u64) {
    out[off..off + 2].copy_from_slice(&args.to_le_bytes());
    out[off + 2..off + 4].fill(0);
    out[off + 4..off + 12].copy_from_slice(&offset.to_le_bytes());
}

/// A direct draw's full range.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExecDrawRange {
    pub first: u32,
    pub count: u32,
    pub base_vertex: i32,
    pub first_instance: u32,
    pub instances: u32,
}

/// Write a draw-ext range at `off`.
pub fn exec_put_draw_range(out: &mut [u8], off: usize, r: &ExecDrawRange) {
    out[off..off + 4].copy_from_slice(&r.first.to_le_bytes());
    out[off + 4..off + 8].copy_from_slice(&r.count.to_le_bytes());
    out[off + 8..off + 12].copy_from_slice(&r.base_vertex.to_le_bytes());
    out[off + 12..off + 16].copy_from_slice(&r.first_instance.to_le_bytes());
    out[off + 16..off + 20].copy_from_slice(&r.instances.to_le_bytes());
}

/// Write a draw-indirect tail at `off`.
pub fn exec_put_draw_indirect(
    out: &mut [u8],
    off: usize,
    args: u16,
    offset: u64,
    draw_count: u32,
    stride: u32,
) {
    exec_put_args(out, off, args, offset);
    out[off + 12..off + 16].copy_from_slice(&draw_count.to_le_bytes());
    out[off + 16..off + 20].copy_from_slice(&stride.to_le_bytes());
}

// ── Explicit attachments ────────────────────────────────────────────────
//
// ```text
//   [0x0C][colour_count u8][flags u8][sample_count u8][pad u8]
//   colour_count × [texture u16][pad u16][view 16][resolve u16][pad u16]
//                  [resolve view 16][load u8][store u8][pad u16]
//                  [clear f32 × 4]
//   depth          [texture u16][pad u16][view 16][depth_load u8]
//                  [depth_store u8][stencil_load u8][stencil_store u8]
//                  [depth_clear f32][stencil_clear u32]
//   [viewport f32 × 6][scissor u32 × 4]
// ```
//
// `flags` is the contract's `PASS_EXT_*`; viewport and scissor are applied
// only where it says so. An absent resolve target or depth attachment names
// [`EXEC_NO_SLOT`]. Load and store are the contract's `LOAD_*` / `STORE_*`.

/// Open a render pass over caller-owned attachments.
pub const EXEC_BEGIN_PASS_EXT: u8 = 0x0C;

/// Bytes of the begin-pass-ext head.
pub const EXEC_PASS_EXT_HEAD: usize = 5;
/// Bytes of one colour attachment.
pub const EXEC_COLOUR_LEN: usize = 60;
/// Bytes of the depth attachment.
pub const EXEC_DEPTH_LEN: usize = 32;
/// Bytes of the viewport and scissor tail.
pub const EXEC_PASS_TAIL_LEN: usize = 40;

/// Bytes a begin-pass-ext item occupies with `colour_count` attachments.
#[must_use]
pub const fn exec_begin_pass_ext_len(colour_count: usize) -> usize {
    EXEC_PASS_EXT_HEAD + colour_count * EXEC_COLOUR_LEN + EXEC_DEPTH_LEN + EXEC_PASS_TAIL_LEN
}

/// One colour attachment.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExecColour {
    pub texture: u16,
    pub view: ExecView,
    /// [`EXEC_NO_SLOT`] for none.
    pub resolve: u16,
    pub resolve_view: ExecView,
    pub load: u8,
    pub store: u8,
    /// `f32` bits, RGBA.
    pub clear: [u32; 4],
}

/// The depth attachment; `texture` of [`EXEC_NO_SLOT`] for none.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExecDepth {
    pub texture: u16,
    pub view: ExecView,
    pub depth_load: u8,
    pub depth_store: u8,
    pub stencil_load: u8,
    pub stencil_store: u8,
    /// `f32` bits.
    pub depth_clear: u32,
    pub stencil_clear: u32,
}

/// Write a begin-pass-ext head, answering the offset the first colour
/// attachment goes at. `None` when `out` cannot hold the whole item.
#[must_use]
pub fn exec_put_begin_pass_ext(
    out: &mut [u8],
    colour_count: u8,
    flags: u8,
    sample_count: u8,
) -> Option<usize> {
    if out.len() < exec_begin_pass_ext_len(colour_count as usize) {
        return None;
    }
    out[0] = EXEC_BEGIN_PASS_EXT;
    out[1] = colour_count;
    out[2] = flags;
    out[3] = sample_count;
    out[4] = 0;
    Some(EXEC_PASS_EXT_HEAD)
}

/// Write one colour attachment at `off`.
pub fn exec_put_colour(out: &mut [u8], off: usize, c: &ExecColour) {
    out[off..off + 2].copy_from_slice(&c.texture.to_le_bytes());
    out[off + 2..off + 4].fill(0);
    exec_put_view(out, off + 4, &c.view);
    out[off + 20..off + 22].copy_from_slice(&c.resolve.to_le_bytes());
    out[off + 22..off + 24].fill(0);
    exec_put_view(out, off + 24, &c.resolve_view);
    out[off + 40] = c.load;
    out[off + 41] = c.store;
    out[off + 42..off + 44].fill(0);
    for (i, v) in c.clear.iter().enumerate() {
        let at = off + 44 + i * 4;
        out[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }
}

/// Write the depth attachment at `off`.
pub fn exec_put_depth(out: &mut [u8], off: usize, d: &ExecDepth) {
    out[off..off + 2].copy_from_slice(&d.texture.to_le_bytes());
    out[off + 2..off + 4].fill(0);
    exec_put_view(out, off + 4, &d.view);
    out[off + 20] = d.depth_load;
    out[off + 21] = d.depth_store;
    out[off + 22] = d.stencil_load;
    out[off + 23] = d.stencil_store;
    out[off + 24..off + 28].copy_from_slice(&d.depth_clear.to_le_bytes());
    out[off + 28..off + 32].copy_from_slice(&d.stencil_clear.to_le_bytes());
}

/// Write the viewport (`f32` bits) and scissor that close the item at `off`.
pub fn exec_put_pass_tail(out: &mut [u8], off: usize, viewport: [u32; 6], scissor: [u32; 4]) {
    for (i, v) in viewport.iter().chain(scissor.iter()).enumerate() {
        let at = off + i * 4;
        out[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }
}
