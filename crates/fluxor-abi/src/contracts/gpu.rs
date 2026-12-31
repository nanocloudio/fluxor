// Generic GPU wire contract — the ONE definition of the request envelope,
// operation numbers, opaque handles, outcome records, capability facts and
// reject reasons that a GPU producer, the driver that decodes the stream, and
// every backend (WebGPU, native wgpu/Vulkan, the replay provider) must agree
// on.
//
// There is one contract and it is this one. No version field, no negotiation,
// no compatibility layer: a stream that does not decode here is not this
// contract, and the answer is a framing fault rather than a fallback.
//
// Every Rust side links it from `fluxor_abi`, so the numbers cannot drift.
// The JS backend cannot, so its literals in `host_shims.js` are checked
// against these constants.
//
// ## What this contract is not
//
// It carries no application meaning. Tensor shapes, model operators,
// quantisation, pixel semantics, scene graphs and numerical tolerance belong
// to the consumer. This file frames *generic executable work over generic
// resources*: a program pack, buffers and views, a dependency-ordered
// submission, a fence, and a structured outcome.
//
// ## Where the provider lives
//
// This file is the contract alone. The portable half of a provider —
// admission, handles, fences, budgets, the pack, the pump and replay — is a
// library, `fluxor_sdk::gpu`, which re-exports these numbers and which the
// process-host and wasm GPU providers link.
//
// ## Envelope
//
// Every record — request and outcome alike — is a 16-byte header followed by
// `len` payload bytes, little-endian throughout:
//
// ```text
//   [0..2]   magic   u16  = MAGIC
//   [2..4]   op      u16  request op (< 0x8000) or outcome kind (>= 0x8000)
//   [4..8]   len     u32  payload byte length, <= MAX_PAYLOAD
//   [8..16]  corr    u64  caller-chosen correlation, echoed on every outcome
// ```
//
// `magic` is a framing check, not a version and not a sniffing mechanism: a
// port carries this contract because the graph typed it `GpuCommand`, and a
// header that fails the check is a framing fault. The decoder rejects with
// [`REASON_MALFORMED`] and the caller must resynchronise by reconnecting,
// because a byte FIFO cannot be resynced by searching for the next plausible
// header.
//
// There is deliberately **no owner field**. Authority comes from the granted
// channel/provider context the record arrived on. A caller-supplied owner
// number would be a claim, not a grant.
//
// ## Correlation and outcomes
//
// `corr` is opaque to the provider and echoed on every outcome for the
// request. Exactly one of these is emitted per request:
//
// - [`OUT_REJECTED`] — terminal. Nothing was admitted; **no caller-visible
//   output changed**, no fence was allocated, no resource was mutated.
// - [`OUT_ACCEPTED`] — the request was admitted and a fence allocated. Every
//   admitted work request, including ones that finish at admission, gets a fence,
//   so there is one completion rule rather than a fast path and a slow path.
//
// An accepted request then reaches exactly one terminal fence outcome inside
// the live device epoch: [`OUT_COMPLETED`], [`OUT_FAILED`], [`OUT_CANCELLED`]
// or [`OUT_DEVICE_LOST`]. That is a per-epoch guarantee over one channel, not
// a distributed exactly-once claim: a device epoch bump terminates every
// outstanding fence with `OUT_DEVICE_LOST` and invalidates all handles.
//
// Terminal outcomes are **retained** until the consumer acknowledges them
// with [`OP_RELEASE_FENCE`]. When the fence/result pool fills, new work is
// refused at admission ([`REASON_FENCE_EXHAUSTED`]) — results are never
// dropped to make room, because a dropped result is indistinguishable from
// work that never ran.
//
// `OP_RELEASE_FENCE` is the acknowledgement exception: success emits only
// `OUT_COMPLETED` with the request correlation and a null fence. It allocates
// no new fence and requires no further acknowledgement. Admission reserves
// output capacity before releasing anything; invalid releases are rejected.
//
// ## Bulk data
//
// `MAX_PAYLOAD` bounds one record at 64 KiB. Larger transfers are a run of
// [`OP_UPLOAD`] / [`OP_READBACK`] chunks against explicit offsets, which is
// what makes a step's work bounded. It is a chunked bulk path, not a
// per-element call.

// ── Envelope ────────────────────────────────────────────────────────────

/// First two bytes of every record, little-endian.
///
/// A framing check, not a version. A stream that does not start with these
/// bytes is not this contract, and there is no other contract to fall back to.
use crate::wire::le;

use super::video_scanout;

pub const MAGIC: u16 = 0x47F9;
/// Bytes before the payload.
pub const HEADER_LEN: usize = 16;
/// Largest payload one record may carry. An R2 width ceiling, published as a
/// capability fact so a producer sizes its chunking against the contract
/// rather than against a backend's incidental buffer size.
pub const MAX_PAYLOAD: u32 = 64 * 1024;
/// Largest whole record: header plus a maximal payload.
pub const MAX_RECORD: usize = HEADER_LEN + MAX_PAYLOAD as usize;

/// A decoded record header. Produced only by [`Header::decode`], which
/// validates the magic and the payload length before it exists, so holding one
/// is evidence the framing was sound.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Header {
    pub op: u16,
    pub len: u32,
    pub corr: u64,
}

impl Header {
    #[must_use]
    pub const fn new(op: u16, len: u32, corr: u64) -> Self {
        Self { op, len, corr }
    }

    /// Encode into a 16-byte header.
    #[must_use]
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut buf = [0u8; HEADER_LEN];
        buf[0..2].copy_from_slice(&MAGIC.to_le_bytes());
        buf[2..4].copy_from_slice(&self.op.to_le_bytes());
        buf[4..8].copy_from_slice(&self.len.to_le_bytes());
        buf[8..16].copy_from_slice(&self.corr.to_le_bytes());
        buf
    }

    /// Decode a header from the front of `bytes`.
    ///
    /// `Err` carries the reject reason to answer with. `Ok(None)` means the
    /// 16 header bytes have not all arrived yet — the caller keeps buffering.
    /// A short *payload* is likewise not an error; [`Self::total_len`] says
    /// how many bytes the whole record needs.
    pub fn decode(bytes: &[u8]) -> Result<Option<Header>, u16> {
        let magic = MAGIC.to_le_bytes();
        if bytes.len() < HEADER_LEN {
            // A wrong leading byte is detectable before the rest arrives, and
            // saying so immediately beats buffering 15 more bytes of garbage.
            if bytes.first().is_some_and(|b| *b != magic[0])
                || bytes.get(1).is_some_and(|b| *b != magic[1])
            {
                return Err(REASON_MALFORMED);
            }
            return Ok(None);
        }
        if bytes[0] != magic[0] || bytes[1] != magic[1] {
            return Err(REASON_MALFORMED);
        }
        let op = u16::from_le_bytes([bytes[2], bytes[3]]);
        let len = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        if len > MAX_PAYLOAD {
            return Err(REASON_OVERSIZE);
        }
        let corr = u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        Ok(Some(Header { op, len, corr }))
    }

    /// Whole-record byte length. Cannot overflow: `len <= MAX_PAYLOAD`.
    #[must_use]
    pub const fn total_len(&self) -> usize {
        HEADER_LEN + self.len as usize
    }
}

// ── Request operations (op < 0x8000) ────────────────────────────────────
//
// Grouped by family, one family per high nibble of the low byte, so a reader
// can tell a resource op from a submission op at a glance and an unallocated
// number in a family is visibly free.

/// Ask the provider for its capability record. Answered with [`OUT_CAPS`].
/// Payload: empty.
pub const OP_QUERY_CAPS: u16 = 0x0001;
/// Page through the provider's program catalogue (see [`TARGET_CATALOGUE`]).
/// Payload: `[generation u32][cursor u32][max_bytes u32][pad u32]`.
/// `generation` is the catalogue generation the caller read from the
/// capability record; a stale one is refused with [`REASON_BAD_HANDLE`].
/// Answered with one [`OUT_CATALOGUE`] page of whole entries.
pub const OP_QUERY_CATALOGUE: u16 = 0x0002;

/// Create a buffer. Payload:
/// `[size u64][usage u32][rights u32][residency u8][pad u8×3]`.
pub const OP_CREATE_BUFFER: u16 = 0x0010;
/// Create a texture. Payload ([`TEXTURE_DESC_LEN`] bytes):
/// `[width u32][height u32][depth_or_layers u32][format u32][usage u32]`
/// `[rights u32][dimension u8][mip_levels u8][sample_count u8][pad u8]`
/// `[reserved u32]`. `dimension` is `TEXTURE_DIM_*`; a 2D texture with one
/// mip and one sample is what [`TextureSpec`] describes.
pub const OP_CREATE_TEXTURE: u16 = 0x0011;
/// Retire a resource handle. Payload: `[handle u64]`. The handle is invalid
/// immediately; storage is freed only once nothing in flight references it.
pub const OP_DESTROY_RESOURCE: u16 = 0x0012;
/// Create a bounded aligned view over a resource subrange. Payload:
/// `[resource u64][offset u64][length u64][usage u32][rights u32]`.
pub const OP_CREATE_VIEW: u16 = 0x0013;
/// Release a view handle. Payload: `[handle u64]`.
pub const OP_RELEASE_VIEW: u16 = 0x0014;
/// Seal a buffer: no further writes through this handle or any alias.
/// Payload: `[handle u64]`.
pub const OP_SEAL_RESOURCE: u16 = 0x0015;
/// Move a resource between residency states. Payload: `[handle u64][state u8]`.
/// An in-flight resource is never evicted; the request is refused instead.
pub const OP_SET_RESIDENCY: u16 = 0x0016;
/// Create a sampler. Payload ([`SAMPLER_DESC_LEN`] bytes):
/// `[min u8][mag u8][mip u8][compare u8][address_u u8][address_v u8]`
/// `[address_w u8][max_anisotropy u8][lod_min f32][lod_max f32][rights u32]`.
pub const OP_CREATE_SAMPLER: u16 = 0x0017;
/// Create a texture view: a mip range, a layer range, a view dimension and
/// an aspect over a texture. Payload ([`TEXTURE_VIEW_LEN`] bytes):
/// `[texture u64][base_mip u8][mip_count u8][dimension u8][aspect u8]`
/// `[base_layer u32][layer_count u32][format u32][usage u32][rights u32]`.
/// `format` is the texture's own format (no reinterpreting views). A
/// texture view is a `KIND_VIEW` handle, bound and copied like a buffer view.
pub const OP_CREATE_TEXTURE_VIEW: u16 = 0x0018;

/// Load a program pack (see `gpu_pack.rs` for the manifest layout). Payload:
/// `[program u64][chunk_offset u32][total_len u32][pack bytes…]`.
///
/// Chunked, because a pack is routinely larger than [`MAX_PAYLOAD`].
/// `program` is [`HANDLE_NONE`] on the first chunk and the handle the
/// provider answered with on every later one — the handle is what ties the
/// chunks together, so two interleaved loads cannot splice into one artifact.
/// `chunk_offset` must equal the bytes already received. Identity is checked
/// once the artifact is whole: no partial pack is ever reported as having
/// passed a digest check.
pub const OP_LOAD_PROGRAM: u16 = 0x0020;
/// Release a program handle. Payload: `[handle u64]`.
pub const OP_RELEASE_PROGRAM: u16 = 0x0021;
/// Create a pipeline from a loaded program. Payload:
/// `[program u64][kind u8][pad u8×3][state_len u32][backend state…]`.
/// Compilation is asynchronous: the fence completes when the pipeline is
/// ready, or fails with the compiler's structured error. Work dispatched
/// against a pipeline whose fence has not completed is refused with
/// [`REASON_NOT_READY`] — never silently skipped.
pub const OP_CREATE_PIPELINE: u16 = 0x0022;
/// Release a pipeline handle. Payload: `[handle u64]`.
pub const OP_RELEASE_PIPELINE: u16 = 0x0023;

/// Write CPU bytes into a resource. Payload:
/// `[view u64][offset u64][byte_len u32][pad u32][bytes…]`.
pub const OP_UPLOAD: u16 = 0x0030;
/// Read resource bytes back to the CPU. Payload:
/// `[view u64][offset u64][byte_len u32][pad u32]`. The bytes arrive as one
/// or more [`OUT_RESULT`] records before the fence's terminal outcome.
pub const OP_READBACK: u16 = 0x0031;

/// Distinct resources one submission may reference.
///
/// A fence remembers every resource its submission touched — to hold them
/// against destruction while the work is in flight, to know which candidate
/// outputs it publishes, and to refuse a read of something still uncommitted.
/// That table is fixed, so the count is bounded, and a submission that
/// exceeds it is refused with [`REASON_OVERSIZE`] and this number as its
/// detail.
///
/// Published here because it is a **producer's** constraint, not only a
/// provider's: a consumer with more resident geometry than this has to draw
/// it in several submissions, and it cannot work out how to batch without
/// knowing the ceiling. Bindings, vertex and index buffers, pass targets and
/// copy endpoints all count, and each distinct resource counts once however
/// many times it appears.
pub const MAX_SUBMISSION_RESOURCES: usize = 16;

/// Submit dependency-ordered work. Payload:
/// `[queue u8][wait_count u8][flags u16][item_len u32]`
/// `[wait fences u64 × wait_count][items…]`.
/// Items are the `ITEM_*` sub-records below.
pub const OP_SUBMIT: u16 = 0x0040;
/// Admit a retained item list, in chunks. Payload:
/// `[list u64][queue u8][pad u8×3][chunk_offset u32][total_len u32]`
/// `[digest u8×32][item bytes…]`. `list` is [`HANDLE_NONE`] on the first
/// chunk and the handle the provider answered with on every later one;
/// `digest` is SHA-256 over all `total_len` item bytes and is the same on
/// every chunk. The list is validated as a submission on `queue` would be
/// once it is whole and its digest matches; until then it is not
/// executable and no prefix is ever exposed.
pub const OP_CREATE_ITEM_LIST: u16 = 0x0041;
/// Release an item list. Payload: `[list u64]`. Work already admitted that
/// executes the list keeps it alive until that work retires.
pub const OP_RELEASE_ITEM_LIST: u16 = 0x0042;

/// Poll a fence without blocking. Payload: `[fence u64]`. Answered with the
/// fence's current terminal outcome, or [`REASON_NOT_READY`] if it has none
/// yet. Polling is optional — outcomes are pushed as they occur.
pub const OP_POLL_FENCE: u16 = 0x0050;
/// Acknowledge and release a fence and its retained result. Payload:
/// `[fence u64]`. This is the ack that bounds result retention.
pub const OP_RELEASE_FENCE: u16 = 0x0051;

/// Ask to cancel accepted work. Payload: `[fence u64]`. Before dispatch this
/// releases the reservation; after dispatch it can only suppress publication
/// until the device finishes. The disposition says which happened.
pub const OP_CANCEL: u16 = 0x0060;
/// Wait for the end of everything accepted before this request, whoever
/// asked for it. Payload: empty. The fence completes only when the device
/// has actually finished that work — channel drainage alone does not prove a
/// GPU is idle. What is accepted later does not hold it back.
pub const OP_DRAIN: u16 = 0x0061;
/// Reset the device. Payload: `[scope u8][pad u8×3]`. Terminates every
/// affected accepted request, bumps the device epoch and invalidates all
/// handles, fences, surfaces and pipeline-cache references.
pub const OP_RESET: u16 = 0x0062;

/// Hand a published view to the provider's `display.scanout` sink. Payload
/// [`EXPORT_SURFACE_LEN`] bytes:
/// `[view u64][width u32][height u32][format u32][colour_space u32]`
/// `[producer_fence u64][sink_generation u32][0 u32]`
/// `[damage_x u32][damage_y u32][damage_w u32][damage_h u32][time u64]`,
/// and behind them nothing, or the set of `video_placement` records that says
/// where the surfaces under the picture show. The set goes to the sink with
/// the frame (`video_scanout`, THE SET). One that does not measure is refused
/// with [`REASON_MALFORMED`], and any by a provider that keeps none with
/// [`REASON_UNSUPPORTED_FEATURE`].
///
/// `producer_fence` names the live fence whose completion publishes the
/// view, so an export can be admitted before the render finishes;
/// [`HANDLE_NONE`] requires the view to be published already. The export's
/// own fence waits on it and completes when the frame has been forwarded to
/// the sink: the export-completion fence and the render fence stay two
/// fences. Answered with [`OUT_HANDLE`] (the surface) and [`OUT_SURFACE`]
/// (the `video_scanout` frame record the sink is sent, without the set);
/// later, once, with
/// [`OUT_SURFACE_RETIRED`] carrying the sink's outcome.
pub const OP_EXPORT_SURFACE: u16 = 0x0070;
/// Release a surface. Payload: `[surface u64]`. Refused with
/// [`REASON_IN_FLIGHT`] while the export has not been forwarded; once it
/// has, the release is accepted and the slot, with the storage it retains,
/// is reclaimed when the sink's outcome arrives.
pub const OP_RELEASE_SURFACE: u16 = 0x0071;
/// Payload bytes of [`OP_EXPORT_SURFACE`] ahead of its set.
pub const EXPORT_SURFACE_LEN: usize = 64;

// ── Submission items (u8 sub-opcode inside OP_SUBMIT) ───────────────────

// Every item that binds resources starts with the same binding header:
//
// ```text
//   [pipeline u64][bind_count u16][dyn_count u16]
//   [(slot u16, pad u16, view u64) × bind_count]
//   [dynamic offset u32 × dyn_count]
// ```
//
// `dyn_count` supplies one byte offset per binding the program declares
// dynamic, in ascending slot order, and must equal that number exactly. It is
// zero for a program with no dynamic bindings, which is every program a
// producer built before dynamic offsets existed.

/// Binding header, then `[groups_x u32][groups_y u32][groups_z u32]`.
pub const ITEM_DISPATCH: u8 = 0x01;
/// `[src view u64][dst view u64][length u64]` — device-to-device copy.
pub const ITEM_COPY: u8 = 0x02;
/// `[target u64][flags u32][clear_rgba u32]` — begin a render pass.
/// `flags` is the `PASS_*` mask below; `clear_rgba` is one texel of the
/// target's format, used only when `PASS_CLEAR_COLOUR` is set.
pub const ITEM_BEGIN_PASS: u8 = 0x03;
// ── Render pass flags ───────────────────────────────────────────────────
//
// The `flags` word of `ITEM_BEGIN_PASS`.

/// Clear the colour attachment to the item's `clear_rgba` before drawing.
/// Without it the pass loads what the target already held.
pub const PASS_CLEAR_COLOUR: u32 = 1 << 0;
/// The pass has a depth attachment, in the format the pipeline declared.
///
/// A depth attachment is pass-local: no consumer names it, binds it, copies
/// it or reads it back, so it is the provider's to allocate against the
/// target's extent rather than a resource the handle table carries. A
/// provider that allocates one reports its bytes; one that cannot refuses the
/// flag rather than drawing without a depth test.
pub const PASS_DEPTH: u32 = 1 << 1;
/// Clear that depth attachment to its far value before drawing. Requires
/// [`PASS_DEPTH`].
pub const PASS_CLEAR_DEPTH: u32 = 1 << 2;

/// Every pass flag this contract allocates.
pub const PASS_ALL: u32 = PASS_CLEAR_COLOUR | PASS_DEPTH | PASS_CLEAR_DEPTH;

/// Binding header, then `[vertex u64][index u64][first u32][count u32]`
/// `[instances u32]`. Indices are u32. Counts must be non-zero; the
/// extended form below carries every portable range field.
pub const ITEM_DRAW: u8 = 0x04;
/// No payload — end the open render pass.
pub const ITEM_END_PASS: u8 = 0x05;
/// Binding header, then the full portable draw range:
/// `[index_format u8][vb_count u8][pad u16][vertex view u64 × vb_count]`
/// `[index u64][first u32][count u32][base_vertex i32][first_instance u32]`
/// `[instances u32]`. `first` is the first vertex, or the first index of an
/// indexed draw (`index_format` not [`INDEX_NONE`], `index` a view).
/// `base_vertex` must be zero for a non-indexed draw. Zero `count` or
/// `instances` is valid and draws nothing.
pub const ITEM_DRAW_EXT: u8 = 0x06;
/// Binding header, then `[args view u64][offset u64]` — one
/// [`INDIRECT_DISPATCH_LEN`]-byte record of workgroup counts.
pub const ITEM_DISPATCH_INDIRECT: u8 = 0x07;
/// Binding header, then `[index_format u8][vb_count u8][pad u16]`
/// `[vertex view u64 × vb_count][index u64][args view u64][offset u64]`
/// `[draw_count u32][stride u32]`: `draw_count` consecutive draw records at
/// `stride` bytes, starting at `offset`. Records are
/// [`INDIRECT_DRAW_LEN`] bytes, or [`INDIRECT_DRAW_INDEXED_LEN`] when indexed.
pub const ITEM_DRAW_INDIRECT: u8 = 0x08;
/// `[buffer copy][texture copy][extent]` — buffer bytes into a texture.
pub const ITEM_COPY_BUFFER_TEXTURE: u8 = 0x09;
/// `[texture copy][buffer copy][extent]` — texels into a buffer.
pub const ITEM_COPY_TEXTURE_BUFFER: u8 = 0x0A;
/// `[texture copy][texture copy][extent]` — texels between textures of one
/// format.
pub const ITEM_COPY_TEXTURE_TEXTURE: u8 = 0x0B;
/// `[list u64]` — execute a retained item list in place.
pub const ITEM_EXECUTE_LIST: u8 = 0x0C;
/// Begin a render pass over caller-owned attachments:
/// `[colour_count u8][flags u8][sample_count u8][pad u8]`
/// `[colour attachment × colour_count][depth attachment]`
/// `[viewport f32×6][scissor u32×4]`, where a colour attachment is
/// [`COLOUR_ATTACHMENT_LEN`] bytes —
/// `[view u64][resolve view u64][load u8][store u8][pad u16][clear f32×4]` —
/// and the depth attachment is [`DEPTH_ATTACHMENT_LEN`] bytes —
/// `[view u64][depth_load u8][depth_store u8][stencil_load u8]`
/// `[stencil_store u8][depth_clear f32][stencil_clear u32]`, with a
/// [`HANDLE_NONE`] view for no depth. Viewport and scissor apply only when
/// `flags` sets [`PASS_EXT_VIEWPORT`] / [`PASS_EXT_SCISSOR`].
pub const ITEM_BEGIN_PASS_EXT: u8 = 0x0D;

/// Bytes of a buffer-side copy location:
/// `[view u64][offset u64][bytes_per_row u32][rows_per_image u32]`.
pub const COPY_BUFFER_LEN: usize = 24;
/// Bytes of a texture-side copy location:
/// `[texture view u64][mip u32][x u32][y u32][z u32][aspect u8][pad u8×3]`.
/// `mip` is relative to the view's base mip; `z` is the layer or depth slice.
pub const COPY_TEXTURE_LEN: usize = 32;
/// Bytes of a copy extent: `[width u32][height u32][depth_or_layers u32]`.
pub const COPY_EXTENT_LEN: usize = 12;

/// `index_format` values.
pub const INDEX_NONE: u8 = 0;
pub const INDEX_U16: u8 = 1;
pub const INDEX_U32: u8 = 2;

/// Canonical indirect records, compatible in meaning with WebGPU.
/// `[x u32][y u32][z u32]`.
pub const INDIRECT_DISPATCH_LEN: usize = 12;
/// `[vertex_count u32][instance_count u32][first_vertex u32][first_instance u32]`.
pub const INDIRECT_DRAW_LEN: usize = 16;
/// `[index_count u32][instance_count u32][first_index u32][base_vertex i32]`
/// `[first_instance u32]`.
pub const INDIRECT_DRAW_INDEXED_LEN: usize = 20;
/// Alignment every indirect offset and stride meets on every provider.
pub const INDIRECT_ALIGN: u32 = 4;

/// Bytes of one colour attachment in [`ITEM_BEGIN_PASS_EXT`].
pub const COLOUR_ATTACHMENT_LEN: usize = 36;
/// Bytes of the depth attachment in [`ITEM_BEGIN_PASS_EXT`].
pub const DEPTH_ATTACHMENT_LEN: usize = 20;
/// Bytes of the trailing viewport and scissor in [`ITEM_BEGIN_PASS_EXT`].
pub const PASS_EXT_TAIL_LEN: usize = 40;
/// Most colour attachments one pass may name.
pub const MAX_COLOUR_ATTACHMENTS: usize = 8;
/// [`ITEM_BEGIN_PASS_EXT`] flags.
pub const PASS_EXT_VIEWPORT: u8 = 1 << 0;
pub const PASS_EXT_SCISSOR: u8 = 1 << 1;
/// Attachment load operations.
pub const LOAD_LOAD: u8 = 0;
pub const LOAD_CLEAR: u8 = 1;
/// Attachment store operations.
pub const STORE_STORE: u8 = 0;
pub const STORE_DISCARD: u8 = 1;

/// Byte length of one binding entry inside a DISPATCH/DRAW item.
pub const BIND_ENTRY_LEN: usize = 12;

// ── Outcome records (op >= 0x8000) ──────────────────────────────────────

/// Discriminator bit separating outcome kinds from request ops, so a record
/// captured off either direction of a channel is unambiguous.
pub const OUTCOME_BIT: u16 = 0x8000;

/// Terminal. Nothing was admitted. Payload: `[reason u16][pad u16][detail u32]`.
/// `detail` is reason-specific and diagnostic only — never a second contract.
pub const OUT_REJECTED: u16 = 0x8001;
/// Admitted; a fence was allocated. Payload: `[fence u64]`.
pub const OUT_ACCEPTED: u16 = 0x8002;
/// The fence's work finished successfully and any candidate output is now
/// published. Payload: `[fence u64][flags u32][pad u32][gpu_nanos u64]`.
/// `gpu_nanos` is `0` unless [`FEATURE_TIMESTAMP`] is advertised — a CPU
/// submit/poll reading is never reported in this field.
pub const OUT_COMPLETED: u16 = 0x8003;
/// The fence's work failed. No candidate output is published. Payload:
/// `[fence u64][reason u16][pad u16][detail u32]`.
pub const OUT_FAILED: u16 = 0x8004;
/// The fence's work was cancelled. Payload: `[fence u64][disposition u8][pad u8×7]`.
pub const OUT_CANCELLED: u16 = 0x8005;
/// The device epoch was lost or reset; every outstanding fence terminates
/// here and every handle of the old epoch is invalid. Payload:
/// `[old_epoch u32][new_epoch u32][reason u16][pad u16][blast u32]`. An
/// `old_epoch` of 0, which no device has, says that the provider has started.
pub const OUT_DEVICE_LOST: u16 = 0x8006;
/// Capability record — see [`CAPS_LEN`] and the `caps_*` offsets below.
pub const OUT_CAPS: u16 = 0x8007;
/// One chunk of readback bytes. Payload:
/// `[fence u64][offset u64][byte_len u32][pad u32][bytes…]`. Emitted before
/// the fence's terminal outcome; a fence whose result bytes could not all be
/// written to the output channel stays retained rather than losing bytes.
pub const OUT_RESULT: u16 = 0x8008;
/// A handle was issued. Payload: `[handle u64]`. Follows [`OUT_ACCEPTED`] for
/// every create/load op, so the caller never has to guess a handle value.
pub const OUT_HANDLE: u16 = 0x8009;
/// The frame record a surface export sends its sink: a `video_scanout`
/// frame, [`video_scanout::FRAME_LEN`] bytes. Carries the opaque lease, never
/// the producer's view or fence handles, and the length of the set the sink
/// is sent behind it, not the set.
pub const OUT_SURFACE: u16 = 0x800A;
/// One page of the program catalogue. Payload:
/// `[generation u32][next_cursor u32][entry_count u32][pad u32][entries…]`,
/// each entry [`CATALOGUE_ENTRY_LEN`] bytes (see `catalogue_*` offsets).
/// `next_cursor` is `0` on the last page.
pub const OUT_CATALOGUE: u16 = 0x800B;
/// The sink's outcome for an exported surface, returned to the producer.
/// Payload: `[surface u64]` and the sink's `video_scanout` outcome record,
/// [`video_scanout::OUTCOME_LEN`] bytes. Answers the export's correlation
/// id; at most one per export, and none for an export whose device epoch
/// ended first.
pub const OUT_SURFACE_RETIRED: u16 = 0x800C;
/// Payload bytes of [`OUT_SURFACE_RETIRED`].
pub const SURFACE_RETIRED_LEN: usize = 8 + video_scanout::OUTCOME_LEN;

/// `OUT_COMPLETED` flags.
/// The candidate output was published to its public resource.
pub const COMPLETED_PUBLISHED: u32 = 1 << 0;
/// Timing came from conservative queue completion, not a per-submit GPU
/// timestamp. Set whenever `gpu_nanos` is absent or approximate.
pub const COMPLETED_QUEUE_TIMED: u32 = 1 << 1;

/// `OUT_CANCELLED` dispositions — what cancellation actually achieved.
/// Cancelled before dispatch; reservations released, nothing ran.
pub const CANCEL_PRE_DISPATCH: u8 = 1;
/// The device had already started; the work ran to completion and only its
/// publication was suppressed. Cancellation cannot un-run a dispatch.
pub const CANCEL_SUPPRESSED: u8 = 2;
/// A dependency of this work was cancelled, so nothing it made is
/// published.
pub const CANCEL_DEPENDENCY: u8 = 3;

// ── Reject / failure reasons ────────────────────────────────────────────

/// Framing fault: bad magic, truncated fixed field, or a payload whose
/// declared shape does not fit its length.
pub const REASON_MALFORMED: u16 = 1;
/// Operation number is not allocated in this contract.
pub const REASON_UNKNOWN_OP: u16 = 2;
/// Declared length exceeds [`MAX_PAYLOAD`] or an advertised limit.
pub const REASON_OVERSIZE: u16 = 3;
/// Handle is unknown, retired, of a stale generation, or from a dead epoch.
pub const REASON_BAD_HANDLE: u16 = 4;
/// Handle names the wrong kind of object for this operation.
pub const REASON_BAD_KIND: u16 = 5;
/// `offset + length` overflows or leaves the resource's bounds.
pub const REASON_BAD_RANGE: u16 = 6;
/// Offset, length or a binding does not meet the device's alignment fact.
pub const REASON_BAD_ALIGNMENT: u16 = 7;
/// The resource was not created with the usage this operation needs.
pub const REASON_USAGE_DENIED: u16 = 8;
/// The granted rights on this handle do not permit the operation, or the
/// handle belongs to another owner and no lease was granted.
pub const REASON_ACCESS_DENIED: u16 = 9;
/// The buffer is sealed; writes through it or any alias are refused.
pub const REASON_SEALED: u16 = 10;
/// A pipeline is still compiling, or a dependency has not completed within
/// the admitted budget. Retry; nothing was skipped.
pub const REASON_NOT_READY: u16 = 11;
/// R1: device memory or staging bytes exhausted.
pub const REASON_RESOURCE_EXHAUSTED: u16 = 12;
/// R2: a handle table is full.
pub const REASON_HANDLE_EXHAUSTED: u16 = 13;
/// Fence/result pool full — retained results must be released first. Refused
/// at admission, before any dispatch.
pub const REASON_FENCE_EXHAUSTED: u16 = 14;
/// Queue depth reached.
pub const REASON_QUEUE_FULL: u16 = 15;
/// A fence this work waited on failed or was cancelled.
pub const REASON_DEPENDENCY_FAILED: u16 = 16;
/// The object is referenced by in-flight work and cannot be mutated or
/// evicted now.
pub const REASON_IN_FLIGHT: u16 = 17;
/// The device epoch ended.
pub const REASON_DEVICE_LOST: u16 = 18;
/// The request needs a feature, format or arithmetic fact this device does
/// not advertise. Refused with the fact, never emulated silently.
pub const REASON_UNSUPPORTED_FEATURE: u16 = 19;
/// Program-pack identity, target, toolchain or binding layout is not
/// acceptable to this provider.
pub const REASON_BAD_PROGRAM: u16 = 20;
/// A candidate output would alias a public or input resource. Refused until
/// aliasing is supported safely.
pub const REASON_ALIASED_OUTPUT: u16 = 21;
/// The resource is not resident (or is still uploading) and this provider
/// does not page it in transparently.
pub const REASON_RESIDENCY: u16 = 22;
/// The device timed out waiting for this work; the memory it could reach is
/// retained until a verified reset, not reused.
pub const REASON_TIMEOUT: u16 = 23;

/// Human-readable name for a reason code. Diagnostics only — the number is
/// the contract.
#[must_use]
pub const fn reason_name(reason: u16) -> &'static str {
    match reason {
        REASON_MALFORMED => "malformed",
        REASON_UNKNOWN_OP => "unknown-op",
        REASON_OVERSIZE => "oversize",
        REASON_BAD_HANDLE => "bad-handle",
        REASON_BAD_KIND => "bad-kind",
        REASON_BAD_RANGE => "bad-range",
        REASON_BAD_ALIGNMENT => "bad-alignment",
        REASON_USAGE_DENIED => "usage-denied",
        REASON_ACCESS_DENIED => "access-denied",
        REASON_SEALED => "sealed",
        REASON_NOT_READY => "not-ready",
        REASON_RESOURCE_EXHAUSTED => "resource-exhausted",
        REASON_HANDLE_EXHAUSTED => "handle-exhausted",
        REASON_FENCE_EXHAUSTED => "fence-exhausted",
        REASON_QUEUE_FULL => "queue-full",
        REASON_DEPENDENCY_FAILED => "dependency-failed",
        REASON_IN_FLIGHT => "in-flight",
        REASON_DEVICE_LOST => "device-lost",
        REASON_UNSUPPORTED_FEATURE => "unsupported-feature",
        REASON_BAD_PROGRAM => "bad-program",
        REASON_ALIASED_OUTPUT => "aliased-output",
        REASON_RESIDENCY => "residency",
        REASON_TIMEOUT => "timeout",
        _ => "unknown",
    }
}

// ── Handles ─────────────────────────────────────────────────────────────
//
// A handle is opaque to the caller and meaningful only to the provider that
// issued it. It is scoped to a device epoch, carries a generation so a retired
// slot cannot be reached by a stale copy, and names a kind so a buffer handle
// cannot be passed where a pipeline is expected. Copying the number to another
// process, worker or host is not access: the receiving side has no grant.
//
//   bits  0..16  index      (u16) — slot in the provider's table
//   bits 16..32  generation (u16) — bumped on retirement; never 0 when live
//   bits 32..40  kind       (u8)  — KIND_* below
//   bits 40..56  epoch      (u16) — device epoch the handle belongs to
//   bits 56..64  reserved   (u8)  — must be zero

/// The null handle. Never issued; every field zero, so a zeroed struct is
/// unambiguously "no handle" rather than "slot 0, generation 0".
pub const HANDLE_NONE: u64 = 0;

pub const KIND_BUFFER: u8 = 1;
pub const KIND_TEXTURE: u8 = 2;
pub const KIND_SAMPLER: u8 = 3;
pub const KIND_VIEW: u8 = 4;
pub const KIND_PROGRAM: u8 = 5;
pub const KIND_PIPELINE: u8 = 6;
pub const KIND_FENCE: u8 = 7;
pub const KIND_SURFACE: u8 = 8;
pub const KIND_ITEM_LIST: u8 = 9;
/// The kind field of a `video_scanout` lease token. A lease is minted for a
/// sink, not for an owner of this channel, so no operation accepts one.
pub const KIND_LEASE: u8 = 10;

/// Pack a handle. `generation` must be non-zero for a live handle.
#[must_use]
pub const fn handle_pack(index: u16, generation: u16, kind: u8, epoch: u16) -> u64 {
    (index as u64) | ((generation as u64) << 16) | ((kind as u64) << 32) | ((epoch as u64) << 40)
}

#[must_use]
pub const fn handle_index(h: u64) -> u16 {
    (h & 0xFFFF) as u16
}
#[must_use]
pub const fn handle_generation(h: u64) -> u16 {
    ((h >> 16) & 0xFFFF) as u16
}
#[must_use]
pub const fn handle_kind(h: u64) -> u8 {
    ((h >> 32) & 0xFF) as u8
}
#[must_use]
pub const fn handle_epoch(h: u64) -> u16 {
    ((h >> 40) & 0xFFFF) as u16
}
/// Whether the reserved high byte is clear. A handle with reserved bits set
/// was fabricated or corrupted, never issued.
#[must_use]
pub const fn handle_reserved_clear(h: u64) -> bool {
    (h >> 56) == 0
}

// ── Resource usage and access rights ────────────────────────────────────
//
// Two independent masks, because they answer different questions.
//
// `usage` is a property of the RESOURCE, fixed at creation: what the device
// was told to make it capable of. Widening it later would mean reallocating.
//
// `rights` is a property of the HANDLE: what this holder may do with a
// resource that is already capable. A lease to another owner is a handle with
// narrower rights over the same resource — which is why merging the two masks
// into one would be wrong.

pub const USAGE_STORAGE: u32 = 1 << 0;
pub const USAGE_UNIFORM: u32 = 1 << 1;
pub const USAGE_VERTEX: u32 = 1 << 2;
pub const USAGE_INDEX: u32 = 1 << 3;
pub const USAGE_INDIRECT: u32 = 1 << 4;
pub const USAGE_COPY_SRC: u32 = 1 << 5;
pub const USAGE_COPY_DST: u32 = 1 << 6;
pub const USAGE_MAP_READ: u32 = 1 << 7;
pub const USAGE_TEXTURE_SAMPLE: u32 = 1 << 8;
pub const USAGE_RENDER_TARGET: u32 = 1 << 9;
/// Eligible to back a presentable surface lease.
pub const USAGE_SCANOUT: u32 = 1 << 10;
/// Private candidate storage for an accepted request's output. Exclusive:
/// a candidate resource may not alias public or input data.
pub const USAGE_CANDIDATE: u32 = 1 << 11;

/// Every usage bit this contract allocates. A request naming a bit outside
/// this mask is malformed rather than merely unsupported.
pub const USAGE_ALL: u32 = USAGE_STORAGE
    | USAGE_UNIFORM
    | USAGE_VERTEX
    | USAGE_INDEX
    | USAGE_INDIRECT
    | USAGE_COPY_SRC
    | USAGE_COPY_DST
    | USAGE_MAP_READ
    | USAGE_TEXTURE_SAMPLE
    | USAGE_RENDER_TARGET
    | USAGE_SCANOUT
    | USAGE_CANDIDATE;

/// May be read by the device or copied from.
pub const RIGHT_READ: u32 = 1 << 0;
/// May be written by the device, uploaded into, or copied to.
pub const RIGHT_WRITE: u32 = 1 << 1;
/// May be named in a submission's bindings.
pub const RIGHT_BIND: u32 = 1 << 2;
/// May be read back to the CPU.
pub const RIGHT_MAP: u32 = 1 << 3;
/// May be granted onward to another owner as a narrower lease.
pub const RIGHT_GRANT: u32 = 1 << 4;
/// May be destroyed or sealed by this holder.
pub const RIGHT_OWN: u32 = 1 << 5;

pub const RIGHT_ALL: u32 =
    RIGHT_READ | RIGHT_WRITE | RIGHT_BIND | RIGHT_MAP | RIGHT_GRANT | RIGHT_OWN;

// ── Texture formats ─────────────────────────────────────────────────────
//
// `format` on a texture, a view and a surface descriptor is one enumeration,
// allocated here rather than left to each backend. It would otherwise be an
// opaque u32 that a native provider and a browser provider each numbered for
// themselves, and a consumer targeting both would have to know which one
// answered — which is exactly the portability this contract exists to give.
//
// The set is the portable WebGPU set. Allocation is not support: what a
// provider can do with each format is one fact byte per format id in the
// capability record (`CAPS_FORMAT_TABLE`, `FMT_*` bits), and a byte of zero
// means absent. A request naming an absent format is refused with the fact.

/// No format. A buffer has none, and a zeroed descriptor is unambiguous.
pub const FORMAT_NONE: u32 = 0;
/// Eight bits per channel, RGBA order, unsigned normalised.
pub const FORMAT_RGBA8_UNORM: u32 = 1;
/// The same, sampled and blended as sRGB.
pub const FORMAT_RGBA8_UNORM_SRGB: u32 = 2;
/// Eight bits per channel, BGRA order — what most swapchains want.
pub const FORMAT_BGRA8_UNORM: u32 = 3;
/// The same, sRGB.
pub const FORMAT_BGRA8_UNORM_SRGB: u32 = 4;
/// 32-bit float depth, no stencil.
pub const FORMAT_DEPTH32_FLOAT: u32 = 5;
/// One unsigned 32-bit integer per texel.
pub const FORMAT_R32_UINT: u32 = 6;
pub const FORMAT_R8_UNORM: u32 = 7;
pub const FORMAT_R8_SNORM: u32 = 8;
pub const FORMAT_R8_UINT: u32 = 9;
pub const FORMAT_R8_SINT: u32 = 10;
pub const FORMAT_R16_UINT: u32 = 11;
pub const FORMAT_R16_SINT: u32 = 12;
pub const FORMAT_R16_FLOAT: u32 = 13;
pub const FORMAT_RG8_UNORM: u32 = 14;
pub const FORMAT_RG8_SNORM: u32 = 15;
pub const FORMAT_RG8_UINT: u32 = 16;
pub const FORMAT_RG8_SINT: u32 = 17;
pub const FORMAT_R32_SINT: u32 = 18;
pub const FORMAT_R32_FLOAT: u32 = 19;
pub const FORMAT_RG16_UINT: u32 = 20;
pub const FORMAT_RG16_SINT: u32 = 21;
pub const FORMAT_RG16_FLOAT: u32 = 22;
pub const FORMAT_RGBA8_SNORM: u32 = 23;
pub const FORMAT_RGBA8_UINT: u32 = 24;
pub const FORMAT_RGBA8_SINT: u32 = 25;
pub const FORMAT_RGB10A2_UNORM: u32 = 26;
pub const FORMAT_RG11B10_UFLOAT: u32 = 27;
pub const FORMAT_RG32_UINT: u32 = 28;
pub const FORMAT_RG32_SINT: u32 = 29;
pub const FORMAT_RG32_FLOAT: u32 = 30;
pub const FORMAT_RGBA16_UINT: u32 = 31;
pub const FORMAT_RGBA16_SINT: u32 = 32;
pub const FORMAT_RGBA16_FLOAT: u32 = 33;
pub const FORMAT_RGBA32_UINT: u32 = 34;
pub const FORMAT_RGBA32_SINT: u32 = 35;
pub const FORMAT_RGBA32_FLOAT: u32 = 36;
pub const FORMAT_DEPTH16_UNORM: u32 = 37;
/// Depth of at least 24 bits; its layout is the provider's, so it is never copied or read back.
pub const FORMAT_DEPTH24_PLUS: u32 = 38;
pub const FORMAT_DEPTH24_PLUS_STENCIL8: u32 = 39;
pub const FORMAT_DEPTH32_FLOAT_STENCIL8: u32 = 40;
pub const FORMAT_STENCIL8: u32 = 41;
pub const FORMAT_BC1_RGBA_UNORM: u32 = 42;
pub const FORMAT_BC1_RGBA_UNORM_SRGB: u32 = 43;
pub const FORMAT_BC2_RGBA_UNORM: u32 = 44;
pub const FORMAT_BC2_RGBA_UNORM_SRGB: u32 = 45;
pub const FORMAT_BC3_RGBA_UNORM: u32 = 46;
pub const FORMAT_BC3_RGBA_UNORM_SRGB: u32 = 47;
pub const FORMAT_BC4_R_UNORM: u32 = 48;
pub const FORMAT_BC4_R_SNORM: u32 = 49;
pub const FORMAT_BC5_RG_UNORM: u32 = 50;
pub const FORMAT_BC5_RG_SNORM: u32 = 51;
pub const FORMAT_BC6H_RGB_UFLOAT: u32 = 52;
pub const FORMAT_BC6H_RGB_FLOAT: u32 = 53;
pub const FORMAT_BC7_RGBA_UNORM: u32 = 54;
pub const FORMAT_BC7_RGBA_UNORM_SRGB: u32 = 55;
pub const FORMAT_ETC2_RGB8_UNORM: u32 = 56;
pub const FORMAT_ETC2_RGB8_UNORM_SRGB: u32 = 57;
pub const FORMAT_ETC2_RGB8A1_UNORM: u32 = 58;
pub const FORMAT_ETC2_RGB8A1_UNORM_SRGB: u32 = 59;
pub const FORMAT_ETC2_RGBA8_UNORM: u32 = 60;
pub const FORMAT_ETC2_RGBA8_UNORM_SRGB: u32 = 61;
pub const FORMAT_EAC_R11_UNORM: u32 = 62;
pub const FORMAT_EAC_R11_SNORM: u32 = 63;
pub const FORMAT_EAC_RG11_UNORM: u32 = 64;
pub const FORMAT_EAC_RG11_SNORM: u32 = 65;
pub const FORMAT_ASTC_4X4_UNORM: u32 = 66;
pub const FORMAT_ASTC_4X4_UNORM_SRGB: u32 = 67;
pub const FORMAT_ASTC_5X4_UNORM: u32 = 68;
pub const FORMAT_ASTC_5X4_UNORM_SRGB: u32 = 69;
pub const FORMAT_ASTC_5X5_UNORM: u32 = 70;
pub const FORMAT_ASTC_5X5_UNORM_SRGB: u32 = 71;
pub const FORMAT_ASTC_6X5_UNORM: u32 = 72;
pub const FORMAT_ASTC_6X5_UNORM_SRGB: u32 = 73;
pub const FORMAT_ASTC_6X6_UNORM: u32 = 74;
pub const FORMAT_ASTC_6X6_UNORM_SRGB: u32 = 75;
pub const FORMAT_ASTC_8X5_UNORM: u32 = 76;
pub const FORMAT_ASTC_8X5_UNORM_SRGB: u32 = 77;
pub const FORMAT_ASTC_8X6_UNORM: u32 = 78;
pub const FORMAT_ASTC_8X6_UNORM_SRGB: u32 = 79;
pub const FORMAT_ASTC_8X8_UNORM: u32 = 80;
pub const FORMAT_ASTC_8X8_UNORM_SRGB: u32 = 81;
pub const FORMAT_ASTC_10X5_UNORM: u32 = 82;
pub const FORMAT_ASTC_10X5_UNORM_SRGB: u32 = 83;
pub const FORMAT_ASTC_10X6_UNORM: u32 = 84;
pub const FORMAT_ASTC_10X6_UNORM_SRGB: u32 = 85;
pub const FORMAT_ASTC_10X8_UNORM: u32 = 86;
pub const FORMAT_ASTC_10X8_UNORM_SRGB: u32 = 87;
pub const FORMAT_ASTC_10X10_UNORM: u32 = 88;
pub const FORMAT_ASTC_10X10_UNORM_SRGB: u32 = 89;
pub const FORMAT_ASTC_12X10_UNORM: u32 = 90;
pub const FORMAT_ASTC_12X10_UNORM_SRGB: u32 = 91;
pub const FORMAT_ASTC_12X12_UNORM: u32 = 92;
pub const FORMAT_ASTC_12X12_UNORM_SRGB: u32 = 93;

/// Highest format id this contract allocates.
pub const FORMAT_MAX: u32 = FORMAT_ASTC_12X12_UNORM_SRGB;
/// Entries in the per-format fact table: one per id, `FORMAT_NONE` included.
pub const FORMAT_COUNT: usize = FORMAT_MAX as usize + 1;

/// Which planes a format carries. A mask, so a combined depth-stencil format
/// is both.
pub const ASPECT_COLOUR: u8 = 1 << 0;
pub const ASPECT_DEPTH: u8 = 1 << 1;
pub const ASPECT_STENCIL: u8 = 1 << 2;

/// What a shader reads from a sampled texture of the format.
pub const SAMPLE_FLOAT: u8 = 1;
/// Float, but not filterable unless the provider says otherwise
/// ([`FEATURE2_FLOAT32_FILTERABLE`]).
pub const SAMPLE_UNFILTERABLE_FLOAT: u8 = 2;
pub const SAMPLE_UINT: u8 = 3;
pub const SAMPLE_SINT: u8 = 4;
pub const SAMPLE_DEPTH: u8 = 5;

/// Block-compressed family, each independently advertised.
pub const FAMILY_NONE: u8 = 0;
pub const FAMILY_BC: u8 = 1;
pub const FAMILY_ETC2: u8 = 2;
pub const FAMILY_ASTC: u8 = 3;

/// The static facts of an allocated format: block shape and bytes (one texel
/// is a 1×1 block), which planes it has, what a shader samples from it and
/// which compressed family it belongs to. What a provider can *do* with it is
/// the capability record's per-format byte, not this.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FormatInfo {
    pub block_w: u8,
    pub block_h: u8,
    /// Bytes per block. For depth formats whose layout is the provider's
    /// (`DEPTH24_PLUS*`), the bytes reserved for accounting, which never
    /// under-reserve.
    pub block_bytes: u8,
    pub aspect: u8,
    pub sample: u8,
    pub family: u8,
}

/// The `f32` values the wire carries, checked in integers: the order of
/// IEEE 754 values from their bits (`-0` equal to `+0`, NaN unordered),
/// so a check costs no soft-float helper on a core without an FPU.
pub mod fbits {
    /// `1.0`.
    pub const ONE: u32 = 0x3f80_0000;

    /// An order-preserving key of the value `bits` holds; `None` for NaN.
    #[must_use]
    pub const fn key(bits: u32) -> Option<i32> {
        let magnitude = bits & 0x7fff_ffff;
        if magnitude > 0x7f80_0000 {
            return None;
        }
        Some(if bits & 0x8000_0000 != 0 {
            -(magnitude as i32)
        } else {
            magnitude as i32
        })
    }

    /// Whether `bits` holds a finite value.
    #[must_use]
    pub const fn is_finite(bits: u32) -> bool {
        bits & 0x7f80_0000 != 0x7f80_0000
    }

    /// `a <= b`, false when either is NaN.
    #[must_use]
    pub const fn le(a: u32, b: u32) -> bool {
        match (key(a), key(b)) {
            (Some(x), Some(y)) => x <= y,
            _ => false,
        }
    }

    /// `a < b`, false when either is NaN.
    #[must_use]
    pub const fn lt(a: u32, b: u32) -> bool {
        match (key(a), key(b)) {
            (Some(x), Some(y)) => x < y,
            _ => false,
        }
    }

    /// `0 <= v <= 1`.
    #[must_use]
    pub const fn in_unit(bits: u32) -> bool {
        le(0, bits) && le(bits, ONE)
    }
}

impl FormatInfo {
    /// Blocks across `w` texels, a partial block counting whole. A block is
    /// never 0 texels; the division is checked so the helper carries no
    /// panic path (0 for a 0 block).
    #[must_use]
    pub const fn blocks_w(&self, w: u32) -> u32 {
        ceil_blocks(w, self.block_w as u32)
    }

    /// Block rows down `h` texels, a partial block counting whole.
    #[must_use]
    pub const fn blocks_h(&self, h: u32) -> u32 {
        ceil_blocks(h, self.block_h as u32)
    }

    /// The block column texel `x` lies in.
    #[must_use]
    pub const fn block_x(&self, x: u32) -> u32 {
        match x.checked_div(self.block_w as u32) {
            Some(b) => b,
            None => 0,
        }
    }

    /// The block row texel row `y` lies in.
    #[must_use]
    pub const fn block_y(&self, y: u32) -> u32 {
        match y.checked_div(self.block_h as u32) {
            Some(b) => b,
            None => 0,
        }
    }
}

const fn ceil_blocks(n: u32, block: u32) -> u32 {
    if block == 0 {
        0
    } else {
        n.div_ceil(block)
    }
}

/// Facts of `format`, or `None` for an unallocated id.
#[must_use]
pub const fn format_info(format: u32) -> Option<FormatInfo> {
    let (bw, bh, bb, aspect, sample, family) = match format {
        FORMAT_RGBA8_UNORM => (1, 1, 4, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_NONE),
        FORMAT_RGBA8_UNORM_SRGB => (1, 1, 4, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_NONE),
        FORMAT_BGRA8_UNORM => (1, 1, 4, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_NONE),
        FORMAT_BGRA8_UNORM_SRGB => (1, 1, 4, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_NONE),
        FORMAT_DEPTH32_FLOAT => (1, 1, 4, ASPECT_DEPTH, SAMPLE_DEPTH, FAMILY_NONE),
        FORMAT_R32_UINT => (1, 1, 4, ASPECT_COLOUR, SAMPLE_UINT, FAMILY_NONE),
        FORMAT_R8_UNORM => (1, 1, 1, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_NONE),
        FORMAT_R8_SNORM => (1, 1, 1, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_NONE),
        FORMAT_R8_UINT => (1, 1, 1, ASPECT_COLOUR, SAMPLE_UINT, FAMILY_NONE),
        FORMAT_R8_SINT => (1, 1, 1, ASPECT_COLOUR, SAMPLE_SINT, FAMILY_NONE),
        FORMAT_R16_UINT => (1, 1, 2, ASPECT_COLOUR, SAMPLE_UINT, FAMILY_NONE),
        FORMAT_R16_SINT => (1, 1, 2, ASPECT_COLOUR, SAMPLE_SINT, FAMILY_NONE),
        FORMAT_R16_FLOAT => (1, 1, 2, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_NONE),
        FORMAT_RG8_UNORM => (1, 1, 2, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_NONE),
        FORMAT_RG8_SNORM => (1, 1, 2, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_NONE),
        FORMAT_RG8_UINT => (1, 1, 2, ASPECT_COLOUR, SAMPLE_UINT, FAMILY_NONE),
        FORMAT_RG8_SINT => (1, 1, 2, ASPECT_COLOUR, SAMPLE_SINT, FAMILY_NONE),
        FORMAT_R32_SINT => (1, 1, 4, ASPECT_COLOUR, SAMPLE_SINT, FAMILY_NONE),
        FORMAT_R32_FLOAT => (
            1,
            1,
            4,
            ASPECT_COLOUR,
            SAMPLE_UNFILTERABLE_FLOAT,
            FAMILY_NONE,
        ),
        FORMAT_RG16_UINT => (1, 1, 4, ASPECT_COLOUR, SAMPLE_UINT, FAMILY_NONE),
        FORMAT_RG16_SINT => (1, 1, 4, ASPECT_COLOUR, SAMPLE_SINT, FAMILY_NONE),
        FORMAT_RG16_FLOAT => (1, 1, 4, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_NONE),
        FORMAT_RGBA8_SNORM => (1, 1, 4, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_NONE),
        FORMAT_RGBA8_UINT => (1, 1, 4, ASPECT_COLOUR, SAMPLE_UINT, FAMILY_NONE),
        FORMAT_RGBA8_SINT => (1, 1, 4, ASPECT_COLOUR, SAMPLE_SINT, FAMILY_NONE),
        FORMAT_RGB10A2_UNORM => (1, 1, 4, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_NONE),
        FORMAT_RG11B10_UFLOAT => (1, 1, 4, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_NONE),
        FORMAT_RG32_UINT => (1, 1, 8, ASPECT_COLOUR, SAMPLE_UINT, FAMILY_NONE),
        FORMAT_RG32_SINT => (1, 1, 8, ASPECT_COLOUR, SAMPLE_SINT, FAMILY_NONE),
        FORMAT_RG32_FLOAT => (
            1,
            1,
            8,
            ASPECT_COLOUR,
            SAMPLE_UNFILTERABLE_FLOAT,
            FAMILY_NONE,
        ),
        FORMAT_RGBA16_UINT => (1, 1, 8, ASPECT_COLOUR, SAMPLE_UINT, FAMILY_NONE),
        FORMAT_RGBA16_SINT => (1, 1, 8, ASPECT_COLOUR, SAMPLE_SINT, FAMILY_NONE),
        FORMAT_RGBA16_FLOAT => (1, 1, 8, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_NONE),
        FORMAT_RGBA32_UINT => (1, 1, 16, ASPECT_COLOUR, SAMPLE_UINT, FAMILY_NONE),
        FORMAT_RGBA32_SINT => (1, 1, 16, ASPECT_COLOUR, SAMPLE_SINT, FAMILY_NONE),
        FORMAT_RGBA32_FLOAT => (
            1,
            1,
            16,
            ASPECT_COLOUR,
            SAMPLE_UNFILTERABLE_FLOAT,
            FAMILY_NONE,
        ),
        FORMAT_DEPTH16_UNORM => (1, 1, 2, ASPECT_DEPTH, SAMPLE_DEPTH, FAMILY_NONE),
        FORMAT_DEPTH24_PLUS => (1, 1, 4, ASPECT_DEPTH, SAMPLE_DEPTH, FAMILY_NONE),
        FORMAT_DEPTH24_PLUS_STENCIL8 => (
            1,
            1,
            8,
            ASPECT_DEPTH | ASPECT_STENCIL,
            SAMPLE_DEPTH,
            FAMILY_NONE,
        ),
        FORMAT_DEPTH32_FLOAT_STENCIL8 => (
            1,
            1,
            8,
            ASPECT_DEPTH | ASPECT_STENCIL,
            SAMPLE_DEPTH,
            FAMILY_NONE,
        ),
        FORMAT_STENCIL8 => (1, 1, 1, ASPECT_STENCIL, SAMPLE_UINT, FAMILY_NONE),
        FORMAT_BC1_RGBA_UNORM => (4, 4, 8, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_BC),
        FORMAT_BC1_RGBA_UNORM_SRGB => (4, 4, 8, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_BC),
        FORMAT_BC2_RGBA_UNORM => (4, 4, 16, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_BC),
        FORMAT_BC2_RGBA_UNORM_SRGB => (4, 4, 16, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_BC),
        FORMAT_BC3_RGBA_UNORM => (4, 4, 16, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_BC),
        FORMAT_BC3_RGBA_UNORM_SRGB => (4, 4, 16, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_BC),
        FORMAT_BC4_R_UNORM => (4, 4, 8, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_BC),
        FORMAT_BC4_R_SNORM => (4, 4, 8, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_BC),
        FORMAT_BC5_RG_UNORM => (4, 4, 16, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_BC),
        FORMAT_BC5_RG_SNORM => (4, 4, 16, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_BC),
        FORMAT_BC6H_RGB_UFLOAT => (4, 4, 16, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_BC),
        FORMAT_BC6H_RGB_FLOAT => (4, 4, 16, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_BC),
        FORMAT_BC7_RGBA_UNORM => (4, 4, 16, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_BC),
        FORMAT_BC7_RGBA_UNORM_SRGB => (4, 4, 16, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_BC),
        FORMAT_ETC2_RGB8_UNORM => (4, 4, 8, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_ETC2),
        FORMAT_ETC2_RGB8_UNORM_SRGB => (4, 4, 8, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_ETC2),
        FORMAT_ETC2_RGB8A1_UNORM => (4, 4, 8, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_ETC2),
        FORMAT_ETC2_RGB8A1_UNORM_SRGB => (4, 4, 8, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_ETC2),
        FORMAT_ETC2_RGBA8_UNORM => (4, 4, 16, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_ETC2),
        FORMAT_ETC2_RGBA8_UNORM_SRGB => (4, 4, 16, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_ETC2),
        FORMAT_EAC_R11_UNORM => (4, 4, 8, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_ETC2),
        FORMAT_EAC_R11_SNORM => (4, 4, 8, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_ETC2),
        FORMAT_EAC_RG11_UNORM => (4, 4, 16, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_ETC2),
        FORMAT_EAC_RG11_SNORM => (4, 4, 16, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_ETC2),
        FORMAT_ASTC_4X4_UNORM => (4, 4, 16, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_ASTC),
        FORMAT_ASTC_4X4_UNORM_SRGB => (4, 4, 16, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_ASTC),
        FORMAT_ASTC_5X4_UNORM => (5, 4, 16, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_ASTC),
        FORMAT_ASTC_5X4_UNORM_SRGB => (5, 4, 16, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_ASTC),
        FORMAT_ASTC_5X5_UNORM => (5, 5, 16, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_ASTC),
        FORMAT_ASTC_5X5_UNORM_SRGB => (5, 5, 16, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_ASTC),
        FORMAT_ASTC_6X5_UNORM => (6, 5, 16, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_ASTC),
        FORMAT_ASTC_6X5_UNORM_SRGB => (6, 5, 16, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_ASTC),
        FORMAT_ASTC_6X6_UNORM => (6, 6, 16, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_ASTC),
        FORMAT_ASTC_6X6_UNORM_SRGB => (6, 6, 16, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_ASTC),
        FORMAT_ASTC_8X5_UNORM => (8, 5, 16, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_ASTC),
        FORMAT_ASTC_8X5_UNORM_SRGB => (8, 5, 16, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_ASTC),
        FORMAT_ASTC_8X6_UNORM => (8, 6, 16, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_ASTC),
        FORMAT_ASTC_8X6_UNORM_SRGB => (8, 6, 16, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_ASTC),
        FORMAT_ASTC_8X8_UNORM => (8, 8, 16, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_ASTC),
        FORMAT_ASTC_8X8_UNORM_SRGB => (8, 8, 16, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_ASTC),
        FORMAT_ASTC_10X5_UNORM => (10, 5, 16, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_ASTC),
        FORMAT_ASTC_10X5_UNORM_SRGB => (10, 5, 16, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_ASTC),
        FORMAT_ASTC_10X6_UNORM => (10, 6, 16, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_ASTC),
        FORMAT_ASTC_10X6_UNORM_SRGB => (10, 6, 16, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_ASTC),
        FORMAT_ASTC_10X8_UNORM => (10, 8, 16, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_ASTC),
        FORMAT_ASTC_10X8_UNORM_SRGB => (10, 8, 16, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_ASTC),
        FORMAT_ASTC_10X10_UNORM => (10, 10, 16, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_ASTC),
        FORMAT_ASTC_10X10_UNORM_SRGB => (10, 10, 16, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_ASTC),
        FORMAT_ASTC_12X10_UNORM => (12, 10, 16, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_ASTC),
        FORMAT_ASTC_12X10_UNORM_SRGB => (12, 10, 16, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_ASTC),
        FORMAT_ASTC_12X12_UNORM => (12, 12, 16, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_ASTC),
        FORMAT_ASTC_12X12_UNORM_SRGB => (12, 12, 16, ASPECT_COLOUR, SAMPLE_FLOAT, FAMILY_ASTC),
        _ => return None,
    };
    Some(FormatInfo {
        block_w: bw,
        block_h: bh,
        block_bytes: bb,
        aspect,
        sample,
        family,
    })
}

/// Bytes one texel of an uncompressed `format` occupies, or `None` for an
/// unallocated or block-compressed id.
#[must_use]
pub const fn format_texel_bytes(format: u32) -> Option<u32> {
    match format_info(format) {
        Some(i) if i.block_w == 1 && i.block_h == 1 => Some(i.block_bytes as u32),
        _ => None,
    }
}

/// Whether `format` has a depth plane, and so belongs on a pass's depth
/// attachment rather than a colour attachment.
#[must_use]
pub const fn format_is_depth(format: u32) -> bool {
    match format_info(format) {
        Some(i) => i.aspect & ASPECT_DEPTH != 0,
        None => false,
    }
}

/// Whether `format` has a stencil plane.
#[must_use]
pub const fn format_has_stencil(format: u32) -> bool {
    match format_info(format) {
        Some(i) => i.aspect & ASPECT_STENCIL != 0,
        None => false,
    }
}

/// Whether `format` is a colour format.
#[must_use]
pub const fn format_is_colour(format: u32) -> bool {
    match format_info(format) {
        Some(i) => i.aspect & ASPECT_COLOUR != 0,
        None => false,
    }
}

/// Bytes one `width × height` image of `format` occupies tightly packed, in
/// whole blocks, or `None` on overflow or an unallocated id.
#[must_use]
pub const fn format_image_bytes(format: u32, width: u32, height: u32) -> Option<u64> {
    let Some(i) = format_info(format) else {
        return None;
    };
    let bw = i.blocks_w(width) as u64;
    let bh = i.blocks_h(height) as u64;
    match bw.checked_mul(bh) {
        Some(blocks) => blocks.checked_mul(i.block_bytes as u64),
        None => None,
    }
}

// Per-format capability facts: one byte per format id in the capability
// record, one question per bit. A byte of zero is an absent format.

/// Can be sampled.
pub const FMT_SAMPLE: u8 = 1 << 0;
/// Can be sampled with linear filtering.
pub const FMT_FILTER: u8 = 1 << 1;
/// Can be a colour or depth attachment.
pub const FMT_RENDER: u8 = 1 << 2;
/// Can be blended as a colour attachment.
pub const FMT_BLEND: u8 = 1 << 3;
/// Can be written by a program as a storage texture.
pub const FMT_STORAGE: u8 = 1 << 4;
/// Can be multisampled.
pub const FMT_MSAA: u8 = 1 << 5;
/// Can be a resolve target.
pub const FMT_RESOLVE: u8 = 1 << 6;
/// Can be the source or destination of a texture copy.
pub const FMT_COPY: u8 = 1 << 7;

// ── Texture shape ───────────────────────────────────────────────────────

/// `dimension` of a texture or a texture view.
pub const TEXTURE_DIM_2D: u8 = 0;
pub const TEXTURE_DIM_2D_ARRAY: u8 = 1;
pub const TEXTURE_DIM_CUBE: u8 = 2;
pub const TEXTURE_DIM_CUBE_ARRAY: u8 = 3;
pub const TEXTURE_DIM_3D: u8 = 4;

/// Whether a view of `view_dim` can be made over a texture of `tex_dim`.
#[must_use]
pub const fn view_dimension_fits(tex_dim: u8, view_dim: u8) -> bool {
    match tex_dim {
        TEXTURE_DIM_3D => view_dim == TEXTURE_DIM_3D,
        TEXTURE_DIM_2D | TEXTURE_DIM_2D_ARRAY | TEXTURE_DIM_CUBE | TEXTURE_DIM_CUBE_ARRAY => {
            matches!(
                view_dim,
                TEXTURE_DIM_2D | TEXTURE_DIM_2D_ARRAY | TEXTURE_DIM_CUBE | TEXTURE_DIM_CUBE_ARRAY
            )
        }
        _ => false,
    }
}

/// Bytes a whole texture occupies: every mip of every layer or depth slice,
/// times its sample count, in whole blocks. `None` on overflow, an
/// unallocated format or an impossible shape. This is the R1 figure
/// admission reserves.
#[must_use]
pub const fn texture_bytes(
    format: u32,
    dimension: u8,
    width: u32,
    height: u32,
    depth_or_layers: u32,
    mip_levels: u8,
    sample_count: u8,
) -> Option<u64> {
    if width == 0
        || height == 0
        || depth_or_layers == 0
        || mip_levels == 0
        || mip_levels > 32
        || sample_count == 0
    {
        return None;
    }
    let mut total: u64 = 0;
    let mut m = 0u8;
    while m < mip_levels {
        let w = if width >> m == 0 { 1 } else { width >> m };
        let h = if height >> m == 0 { 1 } else { height >> m };
        let slices = if dimension == TEXTURE_DIM_3D {
            if depth_or_layers >> m == 0 {
                1
            } else {
                depth_or_layers >> m
            }
        } else {
            depth_or_layers
        };
        let Some(img) = format_image_bytes(format, w, h) else {
            return None;
        };
        let Some(level) = img.checked_mul(slices as u64) else {
            return None;
        };
        let Some(level) = level.checked_mul(sample_count as u64) else {
            return None;
        };
        total = match total.checked_add(level) {
            Some(t) => t,
            None => return None,
        };
        m += 1;
    }
    Some(total)
}

// ── Residency ───────────────────────────────────────────────────────────
//
// Explicit, five states, no transparent paging. A workload that does not fit
// is refused so the consumer can choose another declared program or profile —
// silently evicting an in-flight weight would turn a memory shortfall into a
// wrong answer.

/// Backing storage is committed and the device may reach it.
pub const RESIDENCY_RESIDENT: u8 = 1;
/// An upload is in progress; the contents are not yet defined.
pub const RESIDENCY_UPLOADING: u8 = 2;
/// Committed but unpinned: the provider may reclaim its storage when nothing
/// in flight references it. Never while in flight.
pub const RESIDENCY_EVICTABLE: u8 = 3;
/// The handle is retired. Storage may still be held until quiescence.
pub const RESIDENCY_RETIRED: u8 = 4;
/// Contents were lost with the device epoch. Recreate, do not reuse.
pub const RESIDENCY_LOST: u8 = 5;

// ── Queues ──────────────────────────────────────────────────────────────

/// Compute queue. Every provider that advertises [`FEATURE_COMPUTE`] has one.
pub const QUEUE_COMPUTE: u8 = 0;
/// Raster queue. Present only with [`FEATURE_RASTER`]; may be the same
/// hardware queue, which is why cross-queue visibility is a declared fact
/// rather than an assumption.
pub const QUEUE_RASTER: u8 = 1;
/// Transfer queue for uploads, copies and readbacks.
pub const QUEUE_TRANSFER: u8 = 2;
/// General queue: compute, copy and raster items in one ordered submission
/// with one fence and one output-commit boundary. Present only with
/// [`FEATURE_MIXED_SUBMIT`]. The single-class queues keep their item rules;
/// this is a separate queue, not a relaxation of theirs.
pub const QUEUE_GENERAL: u8 = 3;
/// Number of queue ids this contract allocates.
pub const QUEUE_COUNT: usize = 4;

// ── Backends ────────────────────────────────────────────────────────────
//
// Which implementation answered. Reported, never requested: a consumer that
// needs a property asks for the property, and provider selection is explicit
// graph composition.

pub const BACKEND_REPLAY: u32 = 1;
pub const BACKEND_WEBGPU: u32 = 2;
pub const BACKEND_WGPU_NATIVE: u32 = 3;

// ── Capability features ─────────────────────────────────────────────────
//
// Independently composed: a compute image advertises COMPUTE and nothing
// about presentation, and the omission is checked in the built artifact, not
// merely disabled at runtime.

pub const FEATURE_COMPUTE: u32 = 1 << 0;
pub const FEATURE_RASTER: u32 = 1 << 1;
pub const FEATURE_READBACK: u32 = 1 << 2;
/// Can hand a device-resident resource to a sink without a CPU round trip.
pub const FEATURE_SHARED_SURFACE: u32 = 1 << 3;
/// Reports true GPU timestamps, distinct from CPU submit/poll readings.
pub const FEATURE_TIMESTAMP: u32 = 1 << 4;
/// [`ITEM_DISPATCH_INDIRECT`] executes, reading its workgroup counts from a
/// device buffer, including one a compute item wrote earlier in the same
/// ordered submission or a waited-on fence published.
pub const FEATURE_INDIRECT_DISPATCH: u32 = 1 << 5;
/// Subgroup operations are available in compute programs, with the size
/// range and operation classes published in the capability record.
pub const FEATURE_SUBGROUP: u32 = 1 << 6;
/// A compute output can be bound as raster geometry without a CPU detour.
pub const FEATURE_COMPUTE_TO_RASTER: u32 = 1 << 7;
/// A device reset has been demonstrated to reach verified quiescence, so
/// recovery is advertised rather than hoped for.
pub const FEATURE_DEVICE_RESET: u32 = 1 << 8;
/// Work can be preempted. An advertised fact, not a promise made on behalf
/// of a driver that has not demonstrated it.
pub const FEATURE_PREEMPTION: u32 = 1 << 9;
/// Non-indexed [`ITEM_DRAW_INDIRECT`] executes.
pub const FEATURE_INDIRECT_DRAW: u32 = 1 << 10;
/// Indexed [`ITEM_DRAW_INDIRECT`] executes.
pub const FEATURE_INDIRECT_DRAW_INDEXED: u32 = 1 << 11;
/// A non-zero `first_instance` is honoured, directly and indirectly.
pub const FEATURE_FIRST_INSTANCE: u32 = 1 << 12;
/// [`QUEUE_GENERAL`] submissions execute in item order on one fence.
pub const FEATURE_MIXED_SUBMIT: u32 = 1 << 13;
/// Retained item lists ([`OP_CREATE_ITEM_LIST`], [`ITEM_EXECUTE_LIST`]).
pub const FEATURE_ITEM_LIST: u32 = 1 << 14;
/// Dynamic offsets on bindings a pack declares dynamic.
pub const FEATURE_DYNAMIC_OFFSET: u32 = 1 << 15;
/// More than one vertex buffer and per-instance stepping.
pub const FEATURE_VERTEX_STREAMS: u32 = 1 << 16;
/// Sampled-texture and sampler bindings execute (typed bind groups).
pub const FEATURE_TEXTURE_BINDING: u32 = 1 << 17;
/// Buffer↔texture and texture→texture copy items execute.
pub const FEATURE_TEXTURE_COPY: u32 = 1 << 18;
/// [`ITEM_BEGIN_PASS_EXT`]: caller-owned colour and depth attachments.
pub const FEATURE_EXPLICIT_ATTACHMENTS: u32 = 1 << 19;
/// Write-only storage-texture bindings.
pub const FEATURE_STORAGE_TEXTURE: u32 = 1 << 20;
/// Read-write storage-texture bindings.
pub const FEATURE_STORAGE_TEXTURE_RW: u32 = 1 << 21;
/// The compute and raster queues execute concurrently. Absent, they are
/// serialised; cross-queue order is only ever what fence waits state.
pub const FEATURE_ASYNC_COMPUTE: u32 = 1 << 22;
/// A published view can be handed to a `display.scanout` sink on the same
/// device ([`OP_EXPORT_SURFACE`] with a producer dependency).
pub const FEATURE_PRESENT_HANDOFF: u32 = 1 << 23;
/// Write-only staging leases backed by a transport-authorised mapping.
pub const FEATURE_STAGING_LEASE: u32 = 1 << 24;
/// Authorised read-only grants of sealed resources to other owners.
pub const FEATURE_SHARED_GRANT: u32 = 1 << 25;
/// The provider executes [`TARGET_CATALOGUE`] programs.
pub const FEATURE_CATALOGUE: u32 = 1 << 26;
/// The counted indirect form (device-written draw count). Allocated so it
/// can be declared absent; no item is allocated until a provider and a
/// named workload exist.
pub const FEATURE_INDIRECT_COUNT: u32 = 1 << 27;
/// Depth clamp in the raster extension.
pub const FEATURE_DEPTH_CLAMP: u32 = 1 << 28;
/// Stencil test and stencil formats.
pub const FEATURE_STENCIL: u32 = 1 << 29;
/// Sample counts above one and resolve targets.
pub const FEATURE_MULTISAMPLE: u32 = 1 << 30;
/// The raster extension block: per-target blend factors and write masks,
/// depth bias, the full comparison set and the extended vertex formats.
pub const FEATURE_RASTER_EXT: u32 = 1 << 31;

/// Second feature word (`CAPS_FEATURES2`).
/// BC block-compressed formats can be sampled.
pub const FEATURE2_COMPRESSED_BC: u32 = 1 << 0;
/// ETC2/EAC block-compressed formats can be sampled.
pub const FEATURE2_COMPRESSED_ETC2: u32 = 1 << 1;
/// ASTC LDR block-compressed formats can be sampled.
pub const FEATURE2_COMPRESSED_ASTC: u32 = 1 << 2;
/// 32-bit float textures can be sampled with linear filtering.
pub const FEATURE2_FLOAT32_FILTERABLE: u32 = 1 << 3;

/// Feature words a capability record and a pack carry.
pub const FEATURE_WORDS: usize = 2;

// ── Arithmetic and storage facts ────────────────────────────────────────
//
// Four independent questions about a numeric type, because conflating them is
// the specific mistake this table exists to prevent: a u8-packed buffer says
// nothing about whether the device can do i8 arithmetic, and "supported" says
// nothing about whether the support is silicon or a shader emulating it.

/// The type can be stored in and loaded from a buffer.
pub const ARITH_STORAGE: u8 = 1 << 0;
/// Arithmetic on the type is available in a program.
pub const ARITH_COMPUTE: u8 = 1 << 1;
/// The type can serve as an accumulator without a widening detour.
pub const ARITH_ACCUM: u8 = 1 << 2;
/// Execution is native. Clear means an explicitly implemented emulation
/// path — never "unknown", and never a way to answer a request the device
/// cannot actually serve.
pub const ARITH_NATIVE: u8 = 1 << 3;

/// Index of each numeric type in the capability record's arithmetic table.
/// A type with a zero byte is unsupported: not stored, not computed, not
/// emulated. BF16, INT4 and ternary are listed so they can be *declared
/// absent* — which is the honest answer until a path exists.
pub const ARITH_I8: usize = 0;
pub const ARITH_U8: usize = 1;
pub const ARITH_I16: usize = 2;
pub const ARITH_U16: usize = 3;
pub const ARITH_I32: usize = 4;
pub const ARITH_U32: usize = 5;
pub const ARITH_F16: usize = 6;
pub const ARITH_F32: usize = 7;
pub const ARITH_BF16: usize = 8;
pub const ARITH_I4: usize = 9;
pub const ARITH_U4: usize = 10;
pub const ARITH_TERNARY: usize = 11;
pub const ARITH_F64: usize = 12;
/// Entries in the arithmetic table.
pub const ARITH_TYPE_COUNT: usize = 13;

/// Composite operations, separate from per-type facts because a device can
/// have F16 arithmetic without a packed F16 multiply.
pub const AOP_DOT4_I8: u32 = 1 << 0;
pub const AOP_DOT2_I16: u32 = 1 << 1;
pub const AOP_PACKED_MUL_F16: u32 = 1 << 2;
pub const AOP_FMA_F32: u32 = 1 << 3;
pub const AOP_ATOMIC_I32: u32 = 1 << 4;
pub const AOP_ATOMIC_F32: u32 = 1 << 5;

// ── Capability record (OUT_CAPS payload) ────────────────────────────────
//
// A flat fixed record with named offsets rather than a self-describing TLV:
// the fields are the contract, so a reader that cannot find one has a version
// problem, not a parsing problem.

/// Reserved head word; zero. Not a version — there is one contract.
pub const CAPS_RESERVED: usize = 0; // u32
pub const CAPS_BACKEND: usize = 4; // u32
pub const CAPS_PROVIDER_EPOCH: usize = 8; // u32
pub const CAPS_DEVICE_EPOCH: usize = 12; // u32
pub const CAPS_FEATURES: usize = 16; // u32
pub const CAPS_ARITH_OPS: usize = 20; // u32
pub const CAPS_MAX_RESOURCES: usize = 24; // u32  R2
pub const CAPS_MAX_VIEWS: usize = 28; // u32  R2
pub const CAPS_MAX_PROGRAMS: usize = 32; // u32  R2
pub const CAPS_MAX_PIPELINES: usize = 36; // u32  R2
pub const CAPS_MAX_FENCES: usize = 40; // u32  R2
pub const CAPS_MAX_QUEUE_DEPTH: usize = 44; // u32  R2
pub const CAPS_MAX_BINDINGS: usize = 48; // u32  R3
pub const CAPS_MIN_ALIGN: usize = 52; // u32  R3
pub const CAPS_MAX_WORKGROUP_X: usize = 56; // u32  R3
pub const CAPS_MAX_WORKGROUP_Y: usize = 60; // u32  R3
pub const CAPS_MAX_WORKGROUP_Z: usize = 64; // u32  R3
pub const CAPS_MAX_WORKGROUP_INVOCATIONS: usize = 68; // u32  R3
pub const CAPS_MAX_GRID_X: usize = 72; // u32  R3
pub const CAPS_MAX_GRID_Y: usize = 76; // u32  R3
pub const CAPS_MAX_GRID_Z: usize = 80; // u32  R3
pub const CAPS_MAX_RECORD_PAYLOAD: usize = 84; // u32  R2 (== MAX_PAYLOAD)
pub const CAPS_MAX_ALLOC_BYTES: usize = 88; // u64  R3
pub const CAPS_MAX_RESIDENT_BYTES: usize = 96; // u64  R1
pub const CAPS_MAX_STAGING_BYTES: usize = 104; // u64  R1
pub const CAPS_MAX_SCRATCH_BYTES: usize = 112; // u64  R1
/// Accepted program-pack target ISAs, one `u32` each, `TARGET_NONE`-padded.
pub const CAPS_TARGETS: usize = 120; // u32 × CAPS_TARGET_SLOTS
pub const CAPS_TARGET_SLOTS: usize = 4;
/// Per-type arithmetic facts, `ARITH_TYPE_COUNT` bytes.
pub const CAPS_ARITH_TABLE: usize = 136;
// 149..152 pad.
/// Second feature word (`FEATURE2_*`).
pub const CAPS_FEATURES2: usize = 152; // u32
/// Distinct resources one submission may reference on this provider. Never
/// below [`MAX_SUBMISSION_RESOURCES`], which is the contract's guaranteed
/// minimum, and never above what every fence can actually retain.
pub const CAPS_MAX_SUBMISSION_RESOURCES: usize = 156; // u32 R2
/// Largest retained item list, in item bytes.
pub const CAPS_MAX_ITEM_LIST_BYTES: usize = 160; // u32 R2
/// Live retained item lists.
pub const CAPS_MAX_ITEM_LISTS: usize = 164; // u32 R2
pub const CAPS_MAX_VERTEX_BUFFERS: usize = 168; // u32 R2
pub const CAPS_MAX_VERTEX_ATTRS: usize = 172; // u32 R2
pub const CAPS_MAX_VERTEX_STRIDE: usize = 176; // u32 R3
pub const CAPS_MAX_COLOUR_ATTACHMENTS: usize = 180; // u32 R2
/// Most draw records one [`ITEM_DRAW_INDIRECT`] may name.
pub const CAPS_MAX_INDIRECT_DRAWS: usize = 184; // u32 R2
/// Alignment of indirect offsets and strides (at least [`INDIRECT_ALIGN`]).
pub const CAPS_INDIRECT_ALIGN: usize = 188; // u32 R3
pub const CAPS_STORAGE_BUFFERS_PER_STAGE: usize = 192; // u32 R3
pub const CAPS_UNIFORM_BUFFERS_PER_STAGE: usize = 196; // u32 R3
pub const CAPS_STORAGE_TEXTURES_PER_STAGE: usize = 200; // u32 R3
pub const CAPS_SAMPLED_TEXTURES_PER_STAGE: usize = 204; // u32 R3
pub const CAPS_SAMPLERS_PER_STAGE: usize = 208; // u32 R3
/// Offset alignment of storage bindings, including dynamic offsets.
pub const CAPS_STORAGE_ALIGN: usize = 212; // u32 R3
/// Offset alignment of uniform bindings, including dynamic offsets.
pub const CAPS_UNIFORM_ALIGN: usize = 216; // u32 R3
/// Workgroup (shared) memory bytes per workgroup.
pub const CAPS_WORKGROUP_MEMORY: usize = 220; // u32 R3
pub const CAPS_MAX_TEXTURE_2D: usize = 224; // u32 R3
pub const CAPS_MAX_TEXTURE_3D: usize = 228; // u32 R3
pub const CAPS_MAX_TEXTURE_LAYERS: usize = 232; // u32 R3
/// Supported sample counts as a mask: bit `n` set means `n` samples.
pub const CAPS_SAMPLE_COUNTS: usize = 236; // u32 R3
pub const CAPS_MAX_ANISOTROPY: usize = 240; // u32 R3
pub const CAPS_SUBGROUP_MIN: usize = 244; // u16 R3
pub const CAPS_SUBGROUP_MAX: usize = 246; // u16 R3
/// `SUBGROUP_OP_*` classes available.
pub const CAPS_SUBGROUP_OPS: usize = 248; // u32 R3
/// Alignment of `bytes_per_row` in texture copies.
pub const CAPS_ROW_PITCH_ALIGN: usize = 252; // u32 R3
pub const CAPS_MAX_STORAGE_BINDING: usize = 256; // u64 R3
pub const CAPS_MAX_UNIFORM_BINDING: usize = 264; // u64 R3
/// Generation of the program catalogue, or 0 with no catalogue.
pub const CAPS_CATALOGUE_GENERATION: usize = 272; // u32
/// Reserved; zero.
pub const CAPS_RESERVED2: usize = 276; // u32
/// One `FMT_*` fact byte per format id, [`FORMAT_COUNT`] bytes.
pub const CAPS_FORMAT_TABLE: usize = 280;
/// Total capability-record length, padded to 8.
pub const CAPS_LEN: usize = (CAPS_FORMAT_TABLE + FORMAT_COUNT).next_multiple_of(8);

/// Subgroup operation classes.
pub const SUBGROUP_OP_BASIC: u32 = 1 << 0;
pub const SUBGROUP_OP_VOTE: u32 = 1 << 1;
pub const SUBGROUP_OP_BALLOT: u32 = 1 << 2;
pub const SUBGROUP_OP_ARITHMETIC: u32 = 1 << 3;
pub const SUBGROUP_OP_SHUFFLE: u32 = 1 << 4;

const _: () = assert!(CAPS_ARITH_TABLE + ARITH_TYPE_COUNT <= CAPS_LEN);
const _: () = assert!(CAPS_TARGETS + CAPS_TARGET_SLOTS * 4 == CAPS_ARITH_TABLE);

// ── Program-pack target ISAs ────────────────────────────────────────────
//
// Named here (not in `gpu_pack.rs`) because a provider advertises the set it
// accepts in its capability record, and the pack declares one of the same
// numbers. WGSL is the portable browser and process-host source path; direct V3D accepts
// only a precompiled kernel pack and never shader text.

pub const TARGET_NONE: u32 = 0;
pub const TARGET_WGSL: u32 = 1;
pub const TARGET_SPIRV: u32 = 2;
pub const TARGET_V3D_QPU: u32 = 3;
/// A fixture artifact the replay provider interprets. Deterministic and
/// hardware-free; it is a validation oracle, not evidence any GPU ran.
pub const TARGET_REPLAY: u32 = 4;
/// A program the provider executes from its own catalogue: fixed-function or
/// bitstream execution with no artifact to load. The pack's artifact is
/// [`CATALOGUE_ARTIFACT_LEN`] bytes — `[catalogue_id u32][generation u32]`
/// `[zero u8×8]` — naming an entry of the catalogue generation it was built
/// against. Fluxor gives catalogue identities no meaning; their publisher
/// documents what each computes.
pub const TARGET_CATALOGUE: u32 = 5;
/// Bytes of a catalogue pack's artifact.
pub const CATALOGUE_ARTIFACT_LEN: usize = 16;

// One catalogue entry in an `OUT_CATALOGUE` page.
pub const CATALOGUE_ID: usize = 0; // u32
/// The pack target this entry answers to (always `TARGET_CATALOGUE`).
pub const CATALOGUE_TARGET: usize = 4; // u32
/// Pipeline kind: 0 compute, 1 raster.
pub const CATALOGUE_KIND: usize = 8; // u8
                                     // 9..12 pad.
/// Bindings the entry requires; each must be declared identically by a pack.
pub const CATALOGUE_BINDING_COUNT: usize = 12; // u32
pub const CATALOGUE_WORKGROUP: usize = 16; // u32 × 3
/// Most workgroups per dimension this entry accepts.
pub const CATALOGUE_MAX_GRID: usize = 28; // u32
/// Up to [`CATALOGUE_MAX_BINDINGS`] binding declarations, each
/// `[slot u16][kind u8][access u8][arg0 u32][arg1 u32]` as in a pack.
pub const CATALOGUE_BINDINGS: usize = 32;
pub const CATALOGUE_MAX_BINDINGS: usize = 8;
pub const CATALOGUE_BINDING_LEN: usize = 12;
pub const CATALOGUE_ENTRY_LEN: usize =
    CATALOGUE_BINDINGS + CATALOGUE_MAX_BINDINGS * CATALOGUE_BINDING_LEN;
/// Bytes of an `OUT_CATALOGUE` page head.
pub const CATALOGUE_PAGE_HEAD: usize = 16;

// ── Encoding helpers ────────────────────────────────────────────────────
//
// Checked readers over a caller-owned payload slice. Every one answers
// `Option`, so a truncated or mis-shaped payload becomes a rejection at the
// decode site instead of a panic or a silently zero field.

#[must_use]
pub fn get_u8(p: &[u8], off: usize) -> Option<u8> {
    p.get(off).copied()
}

/// Write a whole record (header + payload) into `out`, answering its length.
/// `None` when `out` is too small or `payload` exceeds [`MAX_PAYLOAD`] — a
/// caller that cannot fit a record must apply backpressure, never truncate.
#[must_use]
pub fn encode_record(out: &mut [u8], op: u16, corr: u64, payload: &[u8]) -> Option<usize> {
    if payload.len() > MAX_PAYLOAD as usize {
        return None;
    }
    let total = HEADER_LEN + payload.len();
    if out.len() < total {
        return None;
    }
    out[..HEADER_LEN].copy_from_slice(&Header::new(op, payload.len() as u32, corr).encode());
    out[HEADER_LEN..total].copy_from_slice(payload);
    Some(total)
}

/// Payload bytes of an [`OUT_REJECTED`] record: `[reason u16][_ u16][detail
/// u32]`. Named so a caller can size a stack buffer for the one outcome it
/// must always be able to emit.
pub const REJECT_PAYLOAD_LEN: usize = 8;

/// Encode an [`OUT_REJECTED`] record. The one outcome every decoder must be
/// able to emit, including from a state where nothing else is known.
#[must_use]
pub fn encode_reject(out: &mut [u8], corr: u64, reason: u16, detail: u32) -> Option<usize> {
    let mut payload = [0u8; REJECT_PAYLOAD_LEN];
    le::put_u16(&mut payload, 0, reason);
    le::put_u32(&mut payload, 4, detail);
    encode_record(out, OUT_REJECTED, corr, &payload)
}

/// Whether `op` is an allocated request operation.
#[must_use]
pub const fn is_known_op(op: u16) -> bool {
    matches!(
        op,
        OP_QUERY_CAPS
            | OP_QUERY_CATALOGUE
            | OP_CREATE_BUFFER
            | OP_CREATE_TEXTURE
            | OP_DESTROY_RESOURCE
            | OP_CREATE_VIEW
            | OP_RELEASE_VIEW
            | OP_SEAL_RESOURCE
            | OP_SET_RESIDENCY
            | OP_CREATE_SAMPLER
            | OP_CREATE_TEXTURE_VIEW
            | OP_LOAD_PROGRAM
            | OP_RELEASE_PROGRAM
            | OP_CREATE_PIPELINE
            | OP_RELEASE_PIPELINE
            | OP_UPLOAD
            | OP_READBACK
            | OP_SUBMIT
            | OP_CREATE_ITEM_LIST
            | OP_RELEASE_ITEM_LIST
            | OP_POLL_FENCE
            | OP_RELEASE_FENCE
            | OP_CANCEL
            | OP_DRAIN
            | OP_RESET
            | OP_EXPORT_SURFACE
            | OP_RELEASE_SURFACE
    )
}

/// Whether `kind` is an allocated outcome record.
#[must_use]
pub const fn is_known_outcome(kind: u16) -> bool {
    matches!(
        kind,
        OUT_REJECTED
            | OUT_ACCEPTED
            | OUT_COMPLETED
            | OUT_FAILED
            | OUT_CANCELLED
            | OUT_DEVICE_LOST
            | OUT_CAPS
            | OUT_RESULT
            | OUT_HANDLE
            | OUT_SURFACE
            | OUT_CATALOGUE
            | OUT_SURFACE_RETIRED
    )
}

/// Whether an outcome kind ends a request's life. `OUT_ACCEPTED`,
/// `OUT_HANDLE`, `OUT_RESULT`, `OUT_CAPS` and `OUT_SURFACE` are progress
/// records; exactly one terminal outcome follows them. `OUT_SURFACE_RETIRED`
/// is neither: it reports on a surface after its export fence ended.
#[must_use]
pub const fn is_terminal_outcome(kind: u16) -> bool {
    matches!(
        kind,
        OUT_REJECTED | OUT_COMPLETED | OUT_FAILED | OUT_CANCELLED | OUT_DEVICE_LOST
    )
}

// ── Request encoders ────────────────────────────────────────────────────
//
// The producer half of the contract. A consumer that had to lay these bytes
// out by hand would be reimplementing the payload layouts once per repo, and
// the first field anyone got wrong would look like a provider bug. They live
// here, beside the offsets the decoder reads, so the two cannot drift.
//
// Each answers the record length written, or `None` when `out` is too small —
// never a truncated record.

/// Scratch large enough for any fixed-shape request. Requests carrying bulk
/// bytes (upload, program chunks, submissions) are sized by their caller.
pub const MAX_FIXED_REQUEST: usize = HEADER_LEN + 64;

/// `OP_QUERY_CAPS` — no payload.
pub fn req_query_caps(out: &mut [u8], corr: u64) -> Option<usize> {
    encode_record(out, OP_QUERY_CAPS, corr, &[])
}

/// `OP_CREATE_BUFFER` — `[size u64][usage u32][rights u32][residency u8][pad u8×3]`.
pub fn req_create_buffer(
    out: &mut [u8],
    corr: u64,
    size: u64,
    usage: u32,
    rights: u32,
    residency: u8,
) -> Option<usize> {
    let mut p = [0u8; 20];
    le::put_u64(&mut p, 0, size);
    le::put_u32(&mut p, 8, usage);
    le::put_u32(&mut p, 12, rights);
    p[16] = residency;
    encode_record(out, OP_CREATE_BUFFER, corr, &p)
}

/// The six fields of the simple (single-mip, single-sample 2D) texture.
/// [`TextureDesc`] is the full shape; this converts into it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TextureSpec {
    pub width: u32,
    pub height: u32,
    pub layers: u32,
    pub format: u32,
    pub usage: u32,
    pub rights: u32,
}

/// Bytes of an `OP_CREATE_TEXTURE` payload.
pub const TEXTURE_DESC_LEN: usize = 32;

/// Every field of an `OP_CREATE_TEXTURE` payload, in payload order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TextureDesc {
    pub width: u32,
    pub height: u32,
    /// Array layers (cube faces count as layers), or the depth of a 3D texture.
    pub depth_or_layers: u32,
    pub format: u32,
    pub usage: u32,
    pub rights: u32,
    /// `TEXTURE_DIM_*`.
    pub dimension: u8,
    pub mip_levels: u8,
    pub sample_count: u8,
}

impl Default for TextureDesc {
    fn default() -> Self {
        Self {
            width: 0,
            height: 0,
            depth_or_layers: 1,
            format: FORMAT_RGBA8_UNORM,
            usage: 0,
            rights: 0,
            dimension: TEXTURE_DIM_2D,
            mip_levels: 1,
            sample_count: 1,
        }
    }
}

impl From<TextureSpec> for TextureDesc {
    fn from(s: TextureSpec) -> Self {
        Self {
            width: s.width,
            height: s.height,
            depth_or_layers: s.layers,
            format: s.format,
            usage: s.usage,
            rights: s.rights,
            dimension: if s.layers > 1 {
                TEXTURE_DIM_2D_ARRAY
            } else {
                TEXTURE_DIM_2D
            },
            mip_levels: 1,
            sample_count: 1,
        }
    }
}

impl TextureDesc {
    /// Encode into a [`TEXTURE_DESC_LEN`]-byte payload.
    #[must_use]
    pub fn encode(&self) -> [u8; TEXTURE_DESC_LEN] {
        let mut p = [0u8; TEXTURE_DESC_LEN];
        le::put_u32(&mut p, 0, self.width);
        le::put_u32(&mut p, 4, self.height);
        le::put_u32(&mut p, 8, self.depth_or_layers);
        le::put_u32(&mut p, 12, self.format);
        le::put_u32(&mut p, 16, self.usage);
        le::put_u32(&mut p, 20, self.rights);
        p[24] = self.dimension;
        p[25] = self.mip_levels;
        p[26] = self.sample_count;
        p
    }

    /// Decode a payload, checking only its shape; admission checks meaning.
    pub fn decode(p: &[u8]) -> Result<Self, u16> {
        if p.len() != TEXTURE_DESC_LEN || p[27] != 0 || le::u32_at(p, 28) != Some(0) {
            return Err(REASON_MALFORMED);
        }
        Ok(Self {
            width: le::u32_at(p, 0).ok_or(REASON_MALFORMED)?,
            height: le::u32_at(p, 4).ok_or(REASON_MALFORMED)?,
            depth_or_layers: le::u32_at(p, 8).ok_or(REASON_MALFORMED)?,
            format: le::u32_at(p, 12).ok_or(REASON_MALFORMED)?,
            usage: le::u32_at(p, 16).ok_or(REASON_MALFORMED)?,
            rights: le::u32_at(p, 20).ok_or(REASON_MALFORMED)?,
            dimension: p[24],
            mip_levels: p[25],
            sample_count: p[26],
        })
    }

    /// Exact bytes of every subresource, or `None` for a shape the format
    /// table cannot size.
    #[must_use]
    pub fn bytes(&self) -> Option<u64> {
        texture_bytes(
            self.format,
            self.dimension,
            self.width,
            self.height,
            self.depth_or_layers,
            self.mip_levels,
            self.sample_count,
        )
    }
}

/// `OP_CREATE_TEXTURE` — the simple 2D shape.
pub fn req_create_texture(out: &mut [u8], corr: u64, spec: &TextureSpec) -> Option<usize> {
    req_create_texture_desc(out, corr, &TextureDesc::from(*spec))
}

/// `OP_CREATE_TEXTURE` — any shape.
pub fn req_create_texture_desc(out: &mut [u8], corr: u64, desc: &TextureDesc) -> Option<usize> {
    encode_record(out, OP_CREATE_TEXTURE, corr, &desc.encode())
}

/// Bytes of an `OP_CREATE_TEXTURE_VIEW` payload.
pub const TEXTURE_VIEW_LEN: usize = 32;

/// Every field of an `OP_CREATE_TEXTURE_VIEW` payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TextureViewDesc {
    pub texture: u64,
    pub base_mip: u8,
    pub mip_count: u8,
    /// `TEXTURE_DIM_*` of the view.
    pub dimension: u8,
    /// `ASPECT_*`.
    pub aspect: u8,
    pub base_layer: u32,
    pub layer_count: u32,
    pub format: u32,
    pub usage: u32,
    pub rights: u32,
}

impl TextureViewDesc {
    /// Encode into a [`TEXTURE_VIEW_LEN`]-byte payload.
    #[must_use]
    pub fn encode(&self) -> [u8; TEXTURE_VIEW_LEN] {
        let mut p = [0u8; TEXTURE_VIEW_LEN];
        le::put_u64(&mut p, 0, self.texture);
        p[8] = self.base_mip;
        p[9] = self.mip_count;
        p[10] = self.dimension;
        p[11] = self.aspect;
        le::put_u32(&mut p, 12, self.base_layer);
        le::put_u32(&mut p, 16, self.layer_count);
        le::put_u32(&mut p, 20, self.format);
        le::put_u32(&mut p, 24, self.usage);
        le::put_u32(&mut p, 28, self.rights);
        p
    }

    /// Decode a payload, checking only its shape.
    pub fn decode(p: &[u8]) -> Result<Self, u16> {
        if p.len() != TEXTURE_VIEW_LEN {
            return Err(REASON_MALFORMED);
        }
        Ok(Self {
            texture: le::u64_at(p, 0).ok_or(REASON_MALFORMED)?,
            base_mip: p[8],
            mip_count: p[9],
            dimension: p[10],
            aspect: p[11],
            base_layer: le::u32_at(p, 12).ok_or(REASON_MALFORMED)?,
            layer_count: le::u32_at(p, 16).ok_or(REASON_MALFORMED)?,
            format: le::u32_at(p, 20).ok_or(REASON_MALFORMED)?,
            usage: le::u32_at(p, 24).ok_or(REASON_MALFORMED)?,
            rights: le::u32_at(p, 28).ok_or(REASON_MALFORMED)?,
        })
    }
}

/// `OP_CREATE_TEXTURE_VIEW`.
pub fn req_create_texture_view(out: &mut [u8], corr: u64, desc: &TextureViewDesc) -> Option<usize> {
    encode_record(out, OP_CREATE_TEXTURE_VIEW, corr, &desc.encode())
}

/// Sampler filters.
pub const FILTER_NEAREST: u8 = 0;
pub const FILTER_LINEAR: u8 = 1;
/// Sampler address modes.
pub const ADDRESS_CLAMP_TO_EDGE: u8 = 0;
pub const ADDRESS_REPEAT: u8 = 1;
pub const ADDRESS_MIRROR_REPEAT: u8 = 2;

/// Bytes of an `OP_CREATE_SAMPLER` payload.
pub const SAMPLER_DESC_LEN: usize = 20;

/// Every field of an `OP_CREATE_SAMPLER` payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SamplerDesc {
    pub min_filter: u8,
    pub mag_filter: u8,
    pub mip_filter: u8,
    /// `COMPARE_*`, or [`COMPARE_NONE`] for an ordinary sampler.
    pub compare: u8,
    pub address_u: u8,
    pub address_v: u8,
    pub address_w: u8,
    /// 1 for none; clamped by the provider's published maximum.
    pub max_anisotropy: u8,
    /// `f32` bits.
    pub lod_min_bits: u32,
    /// `f32` bits.
    pub lod_max_bits: u32,
    pub rights: u32,
}

impl Default for SamplerDesc {
    fn default() -> Self {
        Self {
            min_filter: FILTER_NEAREST,
            mag_filter: FILTER_NEAREST,
            mip_filter: FILTER_NEAREST,
            compare: COMPARE_NONE,
            address_u: ADDRESS_CLAMP_TO_EDGE,
            address_v: ADDRESS_CLAMP_TO_EDGE,
            address_w: ADDRESS_CLAMP_TO_EDGE,
            max_anisotropy: 1,
            lod_min_bits: 0f32.to_bits(),
            lod_max_bits: 32f32.to_bits(),
            rights: 0,
        }
    }
}

impl SamplerDesc {
    /// Whether this is a filtering sampler (any linear filter).
    #[must_use]
    pub const fn filtering(&self) -> bool {
        self.min_filter == FILTER_LINEAR
            || self.mag_filter == FILTER_LINEAR
            || self.mip_filter == FILTER_LINEAR
    }

    /// Encode into a [`SAMPLER_DESC_LEN`]-byte payload.
    #[must_use]
    pub fn encode(&self) -> [u8; SAMPLER_DESC_LEN] {
        let mut p = [0u8; SAMPLER_DESC_LEN];
        p[0] = self.min_filter;
        p[1] = self.mag_filter;
        p[2] = self.mip_filter;
        p[3] = self.compare;
        p[4] = self.address_u;
        p[5] = self.address_v;
        p[6] = self.address_w;
        p[7] = self.max_anisotropy;
        le::put_u32(&mut p, 8, self.lod_min_bits);
        le::put_u32(&mut p, 12, self.lod_max_bits);
        le::put_u32(&mut p, 16, self.rights);
        p
    }

    /// Decode and validate a payload against what the contract allocates.
    pub fn decode(p: &[u8]) -> Result<Self, u16> {
        if p.len() != SAMPLER_DESC_LEN {
            return Err(REASON_MALFORMED);
        }
        let d = Self {
            min_filter: p[0],
            mag_filter: p[1],
            mip_filter: p[2],
            compare: p[3],
            address_u: p[4],
            address_v: p[5],
            address_w: p[6],
            max_anisotropy: p[7],
            lod_min_bits: le::u32_at(p, 8).ok_or(REASON_MALFORMED)?,
            lod_max_bits: le::u32_at(p, 12).ok_or(REASON_MALFORMED)?,
            rights: le::u32_at(p, 16).ok_or(REASON_MALFORMED)?,
        };
        let (lo, hi) = (d.lod_min_bits, d.lod_max_bits);
        if [d.min_filter, d.mag_filter, d.mip_filter]
            .iter()
            .any(|f| *f > FILTER_LINEAR)
            || [d.address_u, d.address_v, d.address_w]
                .iter()
                .any(|a| *a > ADDRESS_MIRROR_REPEAT)
            || !(d.compare == COMPARE_NONE || compare_valid(d.compare))
            || d.max_anisotropy == 0
            || !(fbits::le(0, lo) && fbits::le(lo, hi) && fbits::is_finite(hi))
        {
            return Err(REASON_MALFORMED);
        }
        // WebGPU's rule, adopted so a portable sampler means one thing:
        // anisotropy requires every filter linear.
        if d.max_anisotropy > 1
            && !(d.min_filter == FILTER_LINEAR
                && d.mag_filter == FILTER_LINEAR
                && d.mip_filter == FILTER_LINEAR)
        {
            return Err(REASON_MALFORMED);
        }
        Ok(d)
    }
}

/// `OP_CREATE_SAMPLER`.
pub fn req_create_sampler(out: &mut [u8], corr: u64, desc: &SamplerDesc) -> Option<usize> {
    encode_record(out, OP_CREATE_SAMPLER, corr, &desc.encode())
}

/// `OP_QUERY_CATALOGUE` — `[generation u32][cursor u32][max_bytes u32][pad u32]`.
pub fn req_query_catalogue(
    out: &mut [u8],
    corr: u64,
    generation: u32,
    cursor: u32,
    max_bytes: u32,
) -> Option<usize> {
    let mut p = [0u8; 16];
    le::put_u32(&mut p, 0, generation);
    le::put_u32(&mut p, 4, cursor);
    le::put_u32(&mut p, 8, max_bytes);
    encode_record(out, OP_QUERY_CATALOGUE, corr, &p)
}

/// Bytes of the fixed head of an `OP_CREATE_ITEM_LIST` chunk.
pub const ITEM_LIST_HEAD: usize = 52;

/// `OP_CREATE_ITEM_LIST` — one chunk. `digest` is SHA-256 over the whole
/// list; pass [`HANDLE_NONE`] as `list` for the first chunk.
#[allow(
    clippy::too_many_arguments,
    reason = "one argument per field of the chunk head; a struct would only rename them"
)]
pub fn req_create_item_list(
    out: &mut [u8],
    corr: u64,
    list: u64,
    queue: u8,
    chunk_offset: u32,
    total_len: u32,
    digest: &[u8; 32],
    bytes: &[u8],
) -> Option<usize> {
    let body = ITEM_LIST_HEAD + bytes.len();
    let n = HEADER_LEN + body;
    if out.len() < n || body > MAX_PAYLOAD as usize {
        return None;
    }
    out[..HEADER_LEN]
        .copy_from_slice(&Header::new(OP_CREATE_ITEM_LIST, body as u32, corr).encode());
    let p = &mut out[HEADER_LEN..n];
    le::put_u64(p, 0, list);
    p[8] = queue;
    p[9..12].fill(0);
    le::put_u32(p, 12, chunk_offset);
    le::put_u32(p, 16, total_len);
    p[20..52].copy_from_slice(digest);
    p[ITEM_LIST_HEAD..].copy_from_slice(bytes);
    Some(n)
}

/// `OP_CREATE_VIEW` —
/// `[resource u64][offset u64][length u64][usage u32][rights u32]`.
pub fn req_create_view(
    out: &mut [u8],
    corr: u64,
    resource: u64,
    offset: u64,
    length: u64,
    usage: u32,
    rights: u32,
) -> Option<usize> {
    let mut p = [0u8; 32];
    le::put_u64(&mut p, 0, resource);
    le::put_u64(&mut p, 8, offset);
    le::put_u64(&mut p, 16, length);
    le::put_u32(&mut p, 24, usage);
    le::put_u32(&mut p, 28, rights);
    encode_record(out, OP_CREATE_VIEW, corr, &p)
}

/// Any op whose whole payload is one handle: destroy, release, seal, poll,
/// cancel. One encoder, because one shape.
pub fn req_handle_op(out: &mut [u8], corr: u64, op: u16, handle: u64) -> Option<usize> {
    let mut p = [0u8; 8];
    le::put_u64(&mut p, 0, handle);
    encode_record(out, op, corr, &p)
}

/// `OP_SET_RESIDENCY` — `[handle u64][state u8]`.
pub fn req_set_residency(out: &mut [u8], corr: u64, handle: u64, state: u8) -> Option<usize> {
    let mut p = [0u8; 12];
    le::put_u64(&mut p, 0, handle);
    p[8] = state;
    encode_record(out, OP_SET_RESIDENCY, corr, &p)
}

/// `OP_LOAD_PROGRAM` — `[program u64][chunk_offset u32][total_len u32][bytes…]`.
/// Pass [`HANDLE_NONE`] as `program` for the first chunk.
pub fn req_load_program(
    out: &mut [u8],
    corr: u64,
    program: u64,
    chunk_offset: u32,
    total_len: u32,
    bytes: &[u8],
) -> Option<usize> {
    let n = HEADER_LEN + 16 + bytes.len();
    if out.len() < n || 16 + bytes.len() > MAX_PAYLOAD as usize {
        return None;
    }
    out[..HEADER_LEN]
        .copy_from_slice(&Header::new(OP_LOAD_PROGRAM, (16 + bytes.len()) as u32, corr).encode());
    let p = &mut out[HEADER_LEN..n];
    le::put_u64(p, 0, program);
    le::put_u32(p, 8, chunk_offset);
    le::put_u32(p, 12, total_len);
    p[16..].copy_from_slice(bytes);
    Some(n)
}

// ── Raster pipeline state ───────────────────────────────────────────────
//
// The `[backend state…]` tail of `OP_CREATE_PIPELINE` for a `QUEUE_RASTER`
// pipeline. A compute pipeline carries no state and its tail is empty.
//
// Allocated here, in the contract, for the same reason the formats above are:
// state that each backend defined for itself would make the raster half
// unportable, and a consumer would need one encoding per provider to draw the
// same scene twice. Everything a draw needs that is not in the program pack
// or the submission is here, and nothing else is.
//
// ```text
//   [0..4]   colour_format  u32  FORMAT_* of the pass's colour attachment
//   [4..8]   depth_format   u32  FORMAT_* of its depth attachment, or NONE
//   [8..12]  vertex_stride  u32  bytes between consecutive vertices
//   [12]     topology       u8   TOPOLOGY_*
//   [13]     cull           u8   CULL_*
//   [14]     front_face     u8   FRONT_FACE_*
//   [15]     blend          u8   BLEND_*
//   [16]     depth_compare  u8   DEPTH_*
//   [17]     depth_write    u8   0 or 1
//   [18..20] attr_count     u16  vertex attributes that follow
//   [20..24] ext_len        u32  bytes of the extension block, or 0
//   then attr_count × [location u16][format u16][offset u32]
//   then ext_len bytes of extension block
// ```
//
// With `ext_len` zero the state means exactly what it always has: one colour
// target in `colour_format` blended by `blend`, one vertex stream of
// `vertex_stride`, every attribute in it.
//
// The extension block ([`FEATURE_RASTER_EXT`]) replaces those three with
// explicit lists, so `colour_format` must be `FORMAT_NONE`, `blend` must be
// `BLEND_REPLACE`, and — when the block declares vertex buffers —
// `vertex_stride` must be zero. A depth-only pipeline is an extension block
// with no colour targets.
//
// ```text
//   [0]      colour_count        u8   colour targets that follow (0..=8)
//   [1]      vb_count            u8   vertex buffers that follow (0 = one
//                                     stream of `vertex_stride`)
//   [2]      strip_index_format  u8   INDEX_* a strip pipeline's draws use,
//                                     or INDEX_NONE
//   [3]      sample_count        u8   1, or more with FEATURE_MULTISAMPLE
//   [4]      flags               u8   RASTER_EXT_*
//   [5]      stencil_read_mask   u8
//   [6]      stencil_write_mask  u8
//   [7]      stencil_reference   u8
//   [8..12]  depth_bias          i32
//   [12..16] depth_bias_slope    f32
//   [16..20] depth_bias_clamp    f32
//   [20..24] stencil front       compare, fail, depth_fail, pass (u8 each)
//   [24..28] stencil back        the same
//   [28..32] reserved            u32  zero
//   then colour_count × [format u32][blend_enable u8][write_mask u8]
//                       [pad u16][colour src u8][colour dst u8][colour op u8]
//                       [pad u8][alpha src u8][alpha dst u8][alpha op u8]
//                       [pad u8]
//   then vb_count × [stride u32][step u8][attr_count u8][pad u16]
// ```
//
// Vertex buffers own the head's attributes in order: the first buffer's
// `attr_count` attributes come first, and the counts sum to the head's
// `attr_count`. A draw binds one view per declared buffer, in buffer order.

/// Bytes of the fixed head of a raster pipeline state blob.
pub const RASTER_STATE_HEAD: usize = 24;
/// Bytes of one vertex attribute entry.
pub const RASTER_ATTR_LEN: usize = 8;
/// Bytes of the extension block's fixed head.
pub const RASTER_EXT_HEAD: usize = 32;
/// Bytes of one colour target in the extension block.
pub const RASTER_TARGET_LEN: usize = 16;
/// Bytes of one vertex-buffer layout in the extension block.
pub const RASTER_VB_LEN: usize = 8;

/// Most vertex attributes one pipeline may declare.
pub const MAX_VERTEX_ATTRS: usize = 16;
/// Most vertex buffers one pipeline may declare.
pub const MAX_VERTEX_BUFFERS: usize = 8;

pub const TOPOLOGY_TRIANGLE_LIST: u8 = 1;
pub const TOPOLOGY_TRIANGLE_STRIP: u8 = 2;
pub const TOPOLOGY_LINE_LIST: u8 = 3;
pub const TOPOLOGY_POINT_LIST: u8 = 4;
/// Line strip. Like the triangle strip, restarted by the all-ones index.
pub const TOPOLOGY_LINE_STRIP: u8 = 5;

pub const CULL_NONE: u8 = 0;
pub const CULL_BACK: u8 = 1;
pub const CULL_FRONT: u8 = 2;

/// Counter-clockwise winding seen from outside is the front face.
pub const FRONT_FACE_CCW: u8 = 0;
pub const FRONT_FACE_CW: u8 = 1;

/// Source replaces destination; no blending.
pub const BLEND_REPLACE: u8 = 0;
/// Straight (non-premultiplied) source-alpha over destination.
pub const BLEND_ALPHA: u8 = 1;

/// Blend factors of the extension block.
pub const BLEND_FACTOR_ZERO: u8 = 0;
pub const BLEND_FACTOR_ONE: u8 = 1;
pub const BLEND_FACTOR_SRC: u8 = 2;
pub const BLEND_FACTOR_ONE_MINUS_SRC: u8 = 3;
pub const BLEND_FACTOR_SRC_ALPHA: u8 = 4;
pub const BLEND_FACTOR_ONE_MINUS_SRC_ALPHA: u8 = 5;
pub const BLEND_FACTOR_DST: u8 = 6;
pub const BLEND_FACTOR_ONE_MINUS_DST: u8 = 7;
pub const BLEND_FACTOR_DST_ALPHA: u8 = 8;
pub const BLEND_FACTOR_ONE_MINUS_DST_ALPHA: u8 = 9;
pub const BLEND_FACTOR_SRC_ALPHA_SATURATED: u8 = 10;
/// Blend operations of the extension block.
pub const BLEND_OP_ADD: u8 = 0;
pub const BLEND_OP_SUBTRACT: u8 = 1;
pub const BLEND_OP_REVERSE_SUBTRACT: u8 = 2;
pub const BLEND_OP_MIN: u8 = 3;
pub const BLEND_OP_MAX: u8 = 4;
/// Colour write mask bits.
pub const WRITE_RED: u8 = 1 << 0;
pub const WRITE_GREEN: u8 = 1 << 1;
pub const WRITE_BLUE: u8 = 1 << 2;
pub const WRITE_ALPHA: u8 = 1 << 3;
pub const WRITE_ALL: u8 = 0x0F;

/// Vertex-buffer step modes.
pub const STEP_VERTEX: u8 = 0;
pub const STEP_INSTANCE: u8 = 1;

/// Stencil operations.
pub const STENCIL_KEEP: u8 = 0;
pub const STENCIL_ZERO: u8 = 1;
pub const STENCIL_REPLACE: u8 = 2;
pub const STENCIL_INVERT: u8 = 3;
pub const STENCIL_INCREMENT_CLAMP: u8 = 4;
pub const STENCIL_DECREMENT_CLAMP: u8 = 5;
pub const STENCIL_INCREMENT_WRAP: u8 = 6;
pub const STENCIL_DECREMENT_WRAP: u8 = 7;

/// Extension-block flags.
/// Clamp depth instead of clipping against the depth planes
/// ([`FEATURE_DEPTH_CLAMP`]).
pub const RASTER_EXT_DEPTH_CLAMP: u8 = 1 << 0;
/// The stencil test is enabled ([`FEATURE_STENCIL`]).
pub const RASTER_EXT_STENCIL: u8 = 1 << 1;
/// Alpha-to-coverage, meaningful only above one sample.
pub const RASTER_EXT_ALPHA_TO_COVERAGE: u8 = 1 << 2;
const RASTER_EXT_FLAGS_ALL: u8 =
    RASTER_EXT_DEPTH_CLAMP | RASTER_EXT_STENCIL | RASTER_EXT_ALPHA_TO_COVERAGE;

/// Depth test always passes. With `depth_write` clear this is "no depth".
pub const DEPTH_ALWAYS: u8 = 0;
pub const DEPTH_LESS: u8 = 1;
pub const DEPTH_LESS_EQUAL: u8 = 2;
pub const DEPTH_GREATER: u8 = 3;
/// The rest of the comparison set. Valid as a depth comparison only in a
/// state with an extension block; valid for samplers and stencil throughout.
pub const DEPTH_GREATER_EQUAL: u8 = 4;
pub const DEPTH_EQUAL: u8 = 5;
pub const DEPTH_NOT_EQUAL: u8 = 6;
pub const DEPTH_NEVER: u8 = 7;
/// Comparison functions share one numbering wherever they appear (depth,
/// stencil, comparison samplers). `COMPARE_NONE` is "no comparison" for a
/// sampler and is never a depth or stencil function.
pub const COMPARE_ALWAYS: u8 = DEPTH_ALWAYS;
pub const COMPARE_LESS: u8 = DEPTH_LESS;
pub const COMPARE_LESS_EQUAL: u8 = DEPTH_LESS_EQUAL;
pub const COMPARE_GREATER: u8 = DEPTH_GREATER;
pub const COMPARE_GREATER_EQUAL: u8 = DEPTH_GREATER_EQUAL;
pub const COMPARE_EQUAL: u8 = DEPTH_EQUAL;
pub const COMPARE_NOT_EQUAL: u8 = DEPTH_NOT_EQUAL;
pub const COMPARE_NEVER: u8 = DEPTH_NEVER;
pub const COMPARE_NONE: u8 = 0xFF;

/// Whether `c` is an allocated comparison function.
#[must_use]
pub const fn compare_valid(c: u8) -> bool {
    c <= DEPTH_NEVER
}

/// Vertex attribute component formats.
pub const VATTR_F32: u16 = 1;
pub const VATTR_F32X2: u16 = 2;
pub const VATTR_F32X3: u16 = 3;
pub const VATTR_F32X4: u16 = 4;
pub const VATTR_U32: u16 = 5;
pub const VATTR_U32X2: u16 = 6;
pub const VATTR_U32X4: u16 = 7;
/// Four unsigned bytes, normalised to 0.0..=1.0.
pub const VATTR_U8X4_UNORM: u16 = 8;
// The portable remainder. Valid in a state with an extension block.
pub const VATTR_U32X3: u16 = 9;
pub const VATTR_S32: u16 = 10;
pub const VATTR_S32X2: u16 = 11;
pub const VATTR_S32X3: u16 = 12;
pub const VATTR_S32X4: u16 = 13;
pub const VATTR_U8X2: u16 = 14;
pub const VATTR_U8X4: u16 = 15;
pub const VATTR_S8X2: u16 = 16;
pub const VATTR_S8X4: u16 = 17;
pub const VATTR_U8X2_UNORM: u16 = 18;
pub const VATTR_S8X2_SNORM: u16 = 19;
pub const VATTR_S8X4_SNORM: u16 = 20;
pub const VATTR_U16X2: u16 = 21;
pub const VATTR_U16X4: u16 = 22;
pub const VATTR_S16X2: u16 = 23;
pub const VATTR_S16X4: u16 = 24;
pub const VATTR_U16X2_UNORM: u16 = 25;
pub const VATTR_U16X4_UNORM: u16 = 26;
pub const VATTR_S16X2_SNORM: u16 = 27;
pub const VATTR_S16X4_SNORM: u16 = 28;
pub const VATTR_F16X2: u16 = 29;
pub const VATTR_F16X4: u16 = 30;
/// Packed 10:10:10:2 unsigned normalised.
pub const VATTR_UNORM10_10_10_2: u16 = 31;

/// Bytes one attribute of `format` occupies, or `None` for an unallocated id.
#[must_use]
pub const fn vattr_bytes(format: u16) -> Option<u32> {
    match format {
        VATTR_U8X2 | VATTR_S8X2 | VATTR_U8X2_UNORM | VATTR_S8X2_SNORM => Some(2),
        VATTR_F32
        | VATTR_U32
        | VATTR_S32
        | VATTR_U8X4_UNORM
        | VATTR_U8X4
        | VATTR_S8X4
        | VATTR_S8X4_SNORM
        | VATTR_U16X2
        | VATTR_S16X2
        | VATTR_U16X2_UNORM
        | VATTR_S16X2_SNORM
        | VATTR_F16X2
        | VATTR_UNORM10_10_10_2 => Some(4),
        VATTR_F32X2 | VATTR_U32X2 | VATTR_S32X2 | VATTR_U16X4 | VATTR_S16X4 | VATTR_U16X4_UNORM
        | VATTR_S16X4_SNORM | VATTR_F16X4 => Some(8),
        VATTR_F32X3 | VATTR_U32X3 | VATTR_S32X3 => Some(12),
        VATTR_F32X4 | VATTR_U32X4 | VATTR_S32X4 => Some(16),
        _ => None,
    }
}

/// Whether `format` was allocated before the extension block existed, and is
/// therefore valid in a state without one.
#[must_use]
pub const fn vattr_is_base(format: u16) -> bool {
    format >= VATTR_F32 && format <= VATTR_U8X4_UNORM
}

/// One vertex attribute: where the shader reads it, how it is encoded, and
/// where it sits inside a vertex.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VertexAttr {
    /// The shader's `@location`.
    pub location: u16,
    /// `VATTR_*`.
    pub format: u16,
    /// Byte offset from the start of the vertex.
    pub offset: u32,
}

/// One colour target of the extension block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ColourTarget {
    pub format: u32,
    pub blend_enable: bool,
    /// `WRITE_*` mask.
    pub write_mask: u8,
    pub colour_src: u8,
    pub colour_dst: u8,
    pub colour_op: u8,
    pub alpha_src: u8,
    pub alpha_dst: u8,
    pub alpha_op: u8,
}

impl Default for ColourTarget {
    fn default() -> Self {
        Self {
            format: FORMAT_NONE,
            blend_enable: false,
            write_mask: WRITE_ALL,
            colour_src: BLEND_FACTOR_ONE,
            colour_dst: BLEND_FACTOR_ZERO,
            colour_op: BLEND_OP_ADD,
            alpha_src: BLEND_FACTOR_ONE,
            alpha_dst: BLEND_FACTOR_ZERO,
            alpha_op: BLEND_OP_ADD,
        }
    }
}

/// One vertex-buffer layout of the extension block.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VertexBufferLayout {
    pub stride: u32,
    /// `STEP_*`.
    pub step: u8,
    /// How many of the head's attributes, in order, this buffer owns.
    pub attr_count: u8,
}

/// One face's stencil state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StencilFace {
    pub compare: u8,
    pub fail: u8,
    pub depth_fail: u8,
    pub pass: u8,
}

impl Default for StencilFace {
    fn default() -> Self {
        Self {
            compare: COMPARE_ALWAYS,
            fail: STENCIL_KEEP,
            depth_fail: STENCIL_KEEP,
            pass: STENCIL_KEEP,
        }
    }
}

/// The raster extension block. `present == false` is a state without one,
/// whose meaning is exactly the head's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RasterExt {
    pub present: bool,
    pub colour_count: u8,
    pub targets: [ColourTarget; MAX_COLOUR_ATTACHMENTS],
    pub vb_count: u8,
    pub buffers: [VertexBufferLayout; MAX_VERTEX_BUFFERS],
    pub strip_index_format: u8,
    pub sample_count: u8,
    /// `RASTER_EXT_*`.
    pub flags: u8,
    pub stencil_read_mask: u8,
    pub stencil_write_mask: u8,
    pub stencil_reference: u8,
    pub depth_bias: i32,
    /// `f32` bits, so the state stays comparable.
    pub depth_bias_slope_bits: u32,
    /// `f32` bits.
    pub depth_bias_clamp_bits: u32,
    pub stencil_front: StencilFace,
    pub stencil_back: StencilFace,
}

impl Default for RasterExt {
    fn default() -> Self {
        Self {
            present: false,
            colour_count: 0,
            targets: [ColourTarget::default(); MAX_COLOUR_ATTACHMENTS],
            vb_count: 0,
            buffers: [VertexBufferLayout::default(); MAX_VERTEX_BUFFERS],
            strip_index_format: INDEX_NONE,
            sample_count: 1,
            flags: 0,
            stencil_read_mask: 0xFF,
            stencil_write_mask: 0xFF,
            stencil_reference: 0,
            depth_bias: 0,
            depth_bias_slope_bits: 0,
            depth_bias_clamp_bits: 0,
            stencil_front: StencilFace::default(),
            stencil_back: StencilFace::default(),
        }
    }
}

impl RasterExt {
    /// The colour targets actually declared.
    #[must_use]
    pub fn targets(&self) -> &[ColourTarget] {
        &self.targets[..(self.colour_count as usize).min(MAX_COLOUR_ATTACHMENTS)]
    }

    /// The vertex buffers actually declared.
    #[must_use]
    pub fn buffers(&self) -> &[VertexBufferLayout] {
        &self.buffers[..(self.vb_count as usize).min(MAX_VERTEX_BUFFERS)]
    }

    /// Encoded length of the block, or 0 when absent.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        if !self.present {
            return 0;
        }
        RASTER_EXT_HEAD
            + self.targets().len() * RASTER_TARGET_LEN
            + self.buffers().len() * RASTER_VB_LEN
    }

    /// The `FEATURE_*` bits a pipeline with this block needs.
    #[must_use]
    pub fn features(&self) -> u32 {
        if !self.present {
            return 0;
        }
        let mut f = FEATURE_RASTER_EXT;
        if self.flags & RASTER_EXT_DEPTH_CLAMP != 0 {
            f |= FEATURE_DEPTH_CLAMP;
        }
        if self.flags & RASTER_EXT_STENCIL != 0 {
            f |= FEATURE_STENCIL;
        }
        if self.sample_count > 1 {
            f |= FEATURE_MULTISAMPLE;
        }
        if self.colour_count > 1 {
            f |= FEATURE_EXPLICIT_ATTACHMENTS;
        }
        if self.vb_count > 1 || self.buffers().iter().any(|b| b.step == STEP_INSTANCE) {
            f |= FEATURE_VERTEX_STREAMS;
        }
        f
    }

    fn encode(&self, p: &mut [u8]) {
        p[0] = self.colour_count;
        p[1] = self.vb_count;
        p[2] = self.strip_index_format;
        p[3] = self.sample_count;
        p[4] = self.flags;
        p[5] = self.stencil_read_mask;
        p[6] = self.stencil_write_mask;
        p[7] = self.stencil_reference;
        le::put_u32(p, 8, self.depth_bias as u32);
        le::put_u32(p, 12, self.depth_bias_slope_bits);
        le::put_u32(p, 16, self.depth_bias_clamp_bits);
        for (k, f) in [self.stencil_front, self.stencil_back].iter().enumerate() {
            let at = 20 + k * 4;
            p[at] = f.compare;
            p[at + 1] = f.fail;
            p[at + 2] = f.depth_fail;
            p[at + 3] = f.pass;
        }
        le::put_u32(p, 28, 0);
        let mut at = RASTER_EXT_HEAD;
        for t in self.targets() {
            le::put_u32(p, at, t.format);
            p[at + 4] = u8::from(t.blend_enable);
            p[at + 5] = t.write_mask;
            le::put_u16(p, at + 6, 0);
            p[at + 8] = t.colour_src;
            p[at + 9] = t.colour_dst;
            p[at + 10] = t.colour_op;
            p[at + 11] = 0;
            p[at + 12] = t.alpha_src;
            p[at + 13] = t.alpha_dst;
            p[at + 14] = t.alpha_op;
            p[at + 15] = 0;
            at += RASTER_TARGET_LEN;
        }
        for b in self.buffers() {
            le::put_u32(p, at, b.stride);
            p[at + 4] = b.step;
            p[at + 5] = b.attr_count;
            le::put_u16(p, at + 6, 0);
            at += RASTER_VB_LEN;
        }
    }

    fn decode(p: &[u8]) -> Result<Self, u16> {
        if p.len() < RASTER_EXT_HEAD {
            return Err(REASON_MALFORMED);
        }
        let colour_count = p[0];
        let vb_count = p[1];
        if colour_count as usize > MAX_COLOUR_ATTACHMENTS || vb_count as usize > MAX_VERTEX_BUFFERS
        {
            return Err(REASON_OVERSIZE);
        }
        let want = RASTER_EXT_HEAD
            + colour_count as usize * RASTER_TARGET_LEN
            + vb_count as usize * RASTER_VB_LEN;
        if p.len() != want || le::u32_at(p, 28) != Some(0) {
            return Err(REASON_MALFORMED);
        }
        let face = |at: usize| StencilFace {
            compare: p[at],
            fail: p[at + 1],
            depth_fail: p[at + 2],
            pass: p[at + 3],
        };
        let mut e = Self {
            present: true,
            colour_count,
            vb_count,
            strip_index_format: p[2],
            sample_count: p[3],
            flags: p[4],
            stencil_read_mask: p[5],
            stencil_write_mask: p[6],
            stencil_reference: p[7],
            depth_bias: le::u32_at(p, 8).ok_or(REASON_MALFORMED)? as i32,
            depth_bias_slope_bits: le::u32_at(p, 12).ok_or(REASON_MALFORMED)?,
            depth_bias_clamp_bits: le::u32_at(p, 16).ok_or(REASON_MALFORMED)?,
            stencil_front: face(20),
            stencil_back: face(24),
            ..Self::default()
        };
        if !matches!(e.strip_index_format, INDEX_NONE | INDEX_U16 | INDEX_U32)
            || e.flags & !RASTER_EXT_FLAGS_ALL != 0
            || e.sample_count == 0
            || !e.sample_count.is_power_of_two()
            || e.sample_count > 32
        {
            return Err(REASON_MALFORMED);
        }
        for f in [e.stencil_front, e.stencil_back] {
            if !compare_valid(f.compare)
                || f.fail > STENCIL_DECREMENT_WRAP
                || f.depth_fail > STENCIL_DECREMENT_WRAP
                || f.pass > STENCIL_DECREMENT_WRAP
            {
                return Err(REASON_MALFORMED);
            }
        }
        let mut at = RASTER_EXT_HEAD;
        for i in 0..colour_count as usize {
            let t = ColourTarget {
                format: le::u32_at(p, at).ok_or(REASON_MALFORMED)?,
                blend_enable: match p[at + 4] {
                    0 => false,
                    1 => true,
                    _ => return Err(REASON_MALFORMED),
                },
                write_mask: p[at + 5],
                colour_src: p[at + 8],
                colour_dst: p[at + 9],
                colour_op: p[at + 10],
                alpha_src: p[at + 12],
                alpha_dst: p[at + 13],
                alpha_op: p[at + 14],
            };
            if !format_is_colour(t.format) {
                return Err(REASON_UNSUPPORTED_FEATURE);
            }
            if t.write_mask & !WRITE_ALL != 0
                || [t.colour_src, t.colour_dst, t.alpha_src, t.alpha_dst]
                    .iter()
                    .any(|f| *f > BLEND_FACTOR_SRC_ALPHA_SATURATED)
                || t.colour_op > BLEND_OP_MAX
                || t.alpha_op > BLEND_OP_MAX
                || le::u16_at(p, at + 6) != Some(0)
                || p[at + 11] != 0
                || p[at + 15] != 0
            {
                return Err(REASON_MALFORMED);
            }
            e.targets[i] = t;
            at += RASTER_TARGET_LEN;
        }
        for i in 0..vb_count as usize {
            let b = VertexBufferLayout {
                stride: le::u32_at(p, at).ok_or(REASON_MALFORMED)?,
                step: p[at + 4],
                attr_count: p[at + 5],
            };
            if b.step > STEP_INSTANCE || le::u16_at(p, at + 6) != Some(0) {
                return Err(REASON_MALFORMED);
            }
            e.buffers[i] = b;
            at += RASTER_VB_LEN;
        }
        Ok(e)
    }
}

/// Everything a raster pipeline needs that the program pack and the
/// submission do not carry.
#[derive(Clone, Copy, Debug)]
pub struct RasterState {
    /// `FORMAT_NONE` with an extension block, which lists its targets.
    pub colour_format: u32,
    /// `FORMAT_NONE` for a pass with no depth attachment.
    pub depth_format: u32,
    /// The one stream's stride. Zero with an extension block that declares
    /// vertex buffers.
    pub vertex_stride: u32,
    pub topology: u8,
    pub cull: u8,
    pub front_face: u8,
    pub blend: u8,
    pub depth_compare: u8,
    pub depth_write: bool,
    pub attr_count: u16,
    pub attrs: [VertexAttr; MAX_VERTEX_ATTRS],
    /// The extension block; `ext.present == false` for none.
    pub ext: RasterExt,
}

impl Default for RasterState {
    fn default() -> Self {
        Self {
            colour_format: FORMAT_RGBA8_UNORM,
            depth_format: FORMAT_NONE,
            vertex_stride: 0,
            topology: TOPOLOGY_TRIANGLE_LIST,
            cull: CULL_NONE,
            front_face: FRONT_FACE_CCW,
            blend: BLEND_REPLACE,
            depth_compare: DEPTH_ALWAYS,
            depth_write: false,
            attr_count: 0,
            attrs: [VertexAttr {
                location: 0,
                format: 0,
                offset: 0,
            }; MAX_VERTEX_ATTRS],
            ext: RasterExt::default(),
        }
    }
}

impl RasterState {
    /// The attributes actually declared.
    #[must_use]
    pub fn attrs(&self) -> &[VertexAttr] {
        &self.attrs[..(self.attr_count as usize).min(MAX_VERTEX_ATTRS)]
    }

    /// Encoded length of this state.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        RASTER_STATE_HEAD + self.attrs().len() * RASTER_ATTR_LEN + self.ext.encoded_len()
    }

    /// The vertex buffers a draw against this pipeline binds, as
    /// `(stride, step)` in buffer order. A state without vertex-buffer
    /// layouts has one stream of `vertex_stride` when it declares any
    /// attribute, and none otherwise.
    pub fn vertex_buffers(&self) -> impl Iterator<Item = (u32, u8)> + '_ {
        let explicit = self.ext.present && self.ext.vb_count > 0;
        let implicit = !explicit && self.attr_count > 0;
        self.ext
            .buffers()
            .iter()
            .filter(move |_| explicit)
            .map(|b| (b.stride, b.step))
            .chain(implicit.then_some((self.vertex_stride, STEP_VERTEX)))
    }

    /// How many vertex buffers a draw against this pipeline binds.
    #[must_use]
    pub fn vertex_buffer_count(&self) -> usize {
        self.vertex_buffers().count()
    }

    /// The colour formats the pipeline renders, in attachment order.
    pub fn colour_formats(&self) -> impl Iterator<Item = u32> + '_ {
        let legacy = (!self.ext.present).then_some(self.colour_format);
        legacy
            .into_iter()
            .chain(self.ext.targets().iter().map(|t| t.format))
    }

    /// The `FEATURE_*` bits a pipeline with this state needs.
    #[must_use]
    pub fn features(&self) -> u32 {
        self.ext.features()
    }

    /// Write the state into `out`, answering its length, or `None` when `out`
    /// is too small — never a truncated blob.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let n = self.encoded_len();
        if out.len() < n {
            return None;
        }
        let p = &mut out[..n];
        p.fill(0);
        le::put_u32(p, 0, self.colour_format);
        le::put_u32(p, 4, self.depth_format);
        le::put_u32(p, 8, self.vertex_stride);
        p[12] = self.topology;
        p[13] = self.cull;
        p[14] = self.front_face;
        p[15] = self.blend;
        p[16] = self.depth_compare;
        p[17] = u8::from(self.depth_write);
        le::put_u16(p, 18, self.attrs().len() as u16);
        le::put_u32(p, 20, self.ext.encoded_len() as u32);
        for (i, a) in self.attrs().iter().enumerate() {
            let at = RASTER_STATE_HEAD + i * RASTER_ATTR_LEN;
            le::put_u16(p, at, a.location);
            le::put_u16(p, at + 2, a.format);
            le::put_u32(p, at + 4, a.offset);
        }
        if self.ext.present {
            let at = RASTER_STATE_HEAD + self.attrs().len() * RASTER_ATTR_LEN;
            self.ext.encode(&mut p[at..]);
        }
        Some(n)
    }

    /// Decode a state blob, validating every field against what this contract
    /// allocates.
    ///
    /// A provider that decoded leniently would accept a pipeline it cannot
    /// build and fail later at draw time, where the caller has already been
    /// told its pipeline is ready. Everything checkable is checked here.
    pub fn decode(p: &[u8]) -> Result<Self, u16> {
        if p.len() < RASTER_STATE_HEAD {
            return Err(REASON_MALFORMED);
        }
        let colour_format = le::u32_at(p, 0).ok_or(REASON_MALFORMED)?;
        let depth_format = le::u32_at(p, 4).ok_or(REASON_MALFORMED)?;
        let vertex_stride = le::u32_at(p, 8).ok_or(REASON_MALFORMED)?;
        let topology = p[12];
        let cull = p[13];
        let front_face = p[14];
        let blend = p[15];
        let depth_compare = p[16];
        let depth_write = p[17];
        let attr_count = le::u16_at(p, 18).ok_or(REASON_MALFORMED)?;
        let ext_len = le::u32_at(p, 20).ok_or(REASON_MALFORMED)? as usize;
        if attr_count as usize > MAX_VERTEX_ATTRS {
            return Err(REASON_OVERSIZE);
        }
        let attrs_end = RASTER_STATE_HEAD + attr_count as usize * RASTER_ATTR_LEN;
        if p.len() != attrs_end + ext_len {
            return Err(REASON_MALFORMED);
        }
        let ext = if ext_len == 0 {
            RasterExt::default()
        } else {
            RasterExt::decode(&p[attrs_end..])?
        };
        if ext.present {
            if colour_format != FORMAT_NONE || blend != BLEND_REPLACE {
                return Err(REASON_MALFORMED);
            }
            if ext.vb_count > 0 && vertex_stride != 0 {
                return Err(REASON_MALFORMED);
            }
            if !compare_valid(depth_compare) {
                return Err(REASON_MALFORMED);
            }
        } else {
            if !format_is_colour(colour_format) {
                return Err(REASON_UNSUPPORTED_FEATURE);
            }
            if !matches!(blend, BLEND_REPLACE | BLEND_ALPHA) || depth_compare > DEPTH_GREATER {
                return Err(REASON_MALFORMED);
            }
        }
        if depth_format != FORMAT_NONE && !format_is_depth(depth_format) {
            return Err(REASON_UNSUPPORTED_FEATURE);
        }
        if !matches!(
            topology,
            TOPOLOGY_TRIANGLE_LIST
                | TOPOLOGY_TRIANGLE_STRIP
                | TOPOLOGY_LINE_LIST
                | TOPOLOGY_POINT_LIST
                | TOPOLOGY_LINE_STRIP
        ) || (!ext.present && topology == TOPOLOGY_LINE_STRIP)
            || !matches!(cull, CULL_NONE | CULL_BACK | CULL_FRONT)
            || !matches!(front_face, FRONT_FACE_CCW | FRONT_FACE_CW)
            || depth_write > 1
        {
            return Err(REASON_MALFORMED);
        }
        // A strip format belongs to strip pipelines only.
        let strip = matches!(topology, TOPOLOGY_TRIANGLE_STRIP | TOPOLOGY_LINE_STRIP);
        if !strip && ext.strip_index_format != INDEX_NONE {
            return Err(REASON_MALFORMED);
        }
        // Depth state that names no attachment cannot be honoured, and a
        // pipeline whose depth test silently did nothing is worse than one
        // that was refused.
        if depth_format == FORMAT_NONE
            && (depth_write == 1
                || depth_compare != DEPTH_ALWAYS
                || ext.flags & (RASTER_EXT_STENCIL | RASTER_EXT_DEPTH_CLAMP) != 0
                || ext.depth_bias != 0)
        {
            return Err(REASON_MALFORMED);
        }
        if ext.flags & RASTER_EXT_STENCIL != 0 && !format_has_stencil(depth_format) {
            return Err(REASON_MALFORMED);
        }
        if ext.present && ext.colour_count == 0 && depth_format == FORMAT_NONE {
            // Nothing to render into.
            return Err(REASON_MALFORMED);
        }
        let mut st = Self {
            colour_format,
            depth_format,
            vertex_stride,
            topology,
            cull,
            front_face,
            blend,
            depth_compare,
            depth_write: depth_write == 1,
            attr_count,
            ext,
            ..Self::default()
        };
        // Which buffer, and so which stride, each attribute belongs to.
        let mut owners = [0usize; MAX_VERTEX_ATTRS];
        if ext.present && ext.vb_count > 0 {
            let mut k = 0usize;
            for (b, layout) in ext.buffers().iter().enumerate() {
                for _ in 0..layout.attr_count {
                    if k >= attr_count as usize {
                        return Err(REASON_MALFORMED);
                    }
                    owners[k] = b;
                    k += 1;
                }
            }
            if k != attr_count as usize {
                return Err(REASON_MALFORMED);
            }
        }
        for (i, &owner) in owners.iter().enumerate().take(attr_count as usize) {
            let at = RASTER_STATE_HEAD + i * RASTER_ATTR_LEN;
            let location = le::u16_at(p, at).ok_or(REASON_MALFORMED)?;
            let format = le::u16_at(p, at + 2).ok_or(REASON_MALFORMED)?;
            let offset = le::u32_at(p, at + 4).ok_or(REASON_MALFORMED)?;
            let width = vattr_bytes(format).ok_or(REASON_UNSUPPORTED_FEATURE)?;
            if !ext.present && !vattr_is_base(format) {
                return Err(REASON_UNSUPPORTED_FEATURE);
            }
            let stride = if ext.present && ext.vb_count > 0 {
                ext.buffers[owner].stride
            } else {
                vertex_stride
            };
            // An attribute that runs past the stride reads the next vertex.
            // The device would not fault; it would draw the wrong thing.
            if offset.checked_add(width).is_none_or(|end| end > stride) {
                return Err(REASON_BAD_RANGE);
            }
            if st.attrs()[..i].iter().any(|a| a.location == location) {
                return Err(REASON_MALFORMED);
            }
            st.attrs[i] = VertexAttr {
                location,
                format,
                offset,
            };
        }
        Ok(st)
    }
}

/// `OP_CREATE_PIPELINE` —
/// `[program u64][kind u8][pad u8×3][state_len u32][backend state…]`.
pub fn req_create_pipeline(
    out: &mut [u8],
    corr: u64,
    program: u64,
    kind: u8,
    state: &[u8],
) -> Option<usize> {
    let n = HEADER_LEN + 16 + state.len();
    if out.len() < n || 16 + state.len() > MAX_PAYLOAD as usize {
        return None;
    }
    out[..HEADER_LEN].copy_from_slice(
        &Header::new(OP_CREATE_PIPELINE, (16 + state.len()) as u32, corr).encode(),
    );
    let p = &mut out[HEADER_LEN..n];
    le::put_u64(p, 0, program);
    p[8] = kind;
    // Padding is written, not left as whatever the caller's buffer held. The
    // same request must encode to the same bytes every time, or a record can
    // neither be compared nor attested.
    p[9..12].fill(0);
    le::put_u32(p, 12, state.len() as u32);
    p[16..].copy_from_slice(state);
    Some(n)
}

/// `OP_UPLOAD` — `[view u64][offset u64][byte_len u32][pad u32][bytes…]`.
pub fn req_upload(
    out: &mut [u8],
    corr: u64,
    view: u64,
    offset: u64,
    bytes: &[u8],
) -> Option<usize> {
    let n = HEADER_LEN + 24 + bytes.len();
    if out.len() < n || 24 + bytes.len() > MAX_PAYLOAD as usize {
        return None;
    }
    out[..HEADER_LEN]
        .copy_from_slice(&Header::new(OP_UPLOAD, (24 + bytes.len()) as u32, corr).encode());
    let p = &mut out[HEADER_LEN..n];
    le::put_u64(p, 0, view);
    le::put_u64(p, 8, offset);
    le::put_u32(p, 16, bytes.len() as u32);
    // As above: the declared padding is part of the record, so it is written.
    p[20..24].fill(0);
    p[24..].copy_from_slice(bytes);
    Some(n)
}

/// `OP_READBACK` — `[view u64][offset u64][byte_len u32][pad u32]`.
pub fn req_readback(
    out: &mut [u8],
    corr: u64,
    view: u64,
    offset: u64,
    byte_len: u32,
) -> Option<usize> {
    let mut p = [0u8; 24];
    le::put_u64(&mut p, 0, view);
    le::put_u64(&mut p, 8, offset);
    le::put_u32(&mut p, 16, byte_len);
    encode_record(out, OP_READBACK, corr, &p)
}

/// `OP_SUBMIT` —
/// `[queue u8][wait_count u8][flags u16][item_len u32][waits u64×n][items…]`.
pub fn req_submit(
    out: &mut [u8],
    corr: u64,
    queue: u8,
    waits: &[u64],
    items: &[u8],
) -> Option<usize> {
    let body = 8 + waits.len() * 8 + items.len();
    let n = HEADER_LEN + body;
    if out.len() < n || body > MAX_PAYLOAD as usize || waits.len() > u8::MAX as usize {
        return None;
    }
    out[..HEADER_LEN].copy_from_slice(&Header::new(OP_SUBMIT, body as u32, corr).encode());
    let p = &mut out[HEADER_LEN..n];
    // Every byte of the fixed head is written, reserved fields included.
    // `out` is the caller's buffer and is routinely reused, so a field left
    // alone is not zero — it is the previous request's bytes, put on the
    // wire and read as meaning by the first reader that consults it.
    p[0] = queue;
    p[1] = waits.len() as u8;
    le::put_u16(p, 2, 0);
    le::put_u32(p, 4, items.len() as u32);
    for (i, w) in waits.iter().enumerate() {
        le::put_u64(p, 8 + i * 8, *w);
    }
    p[8 + waits.len() * 8..].copy_from_slice(items);
    Some(n)
}

/// `OP_DRAIN` — no payload.
pub fn req_drain(out: &mut [u8], corr: u64) -> Option<usize> {
    encode_record(out, OP_DRAIN, corr, &[])
}

/// `OP_RESET` — `[scope u8][pad u8×3]`.
pub fn req_reset(out: &mut [u8], corr: u64, scope: u8) -> Option<usize> {
    let mut p = [0u8; 4];
    p[0] = scope;
    encode_record(out, OP_RESET, corr, &p)
}

/// What [`req_export_surface`] sends: one field per payload field.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SurfaceExport {
    pub view: u64,
    pub width: u32,
    pub height: u32,
    pub format: u32,
    pub colour_space: u32,
    /// The fence that publishes the view, or [`HANDLE_NONE`] for a view
    /// already published.
    pub producer_fence: u64,
    /// The sink configuration the frame targets (`video_scanout`).
    pub sink_generation: u32,
    /// `[x, y, w, h]`, non-empty and inside the extent.
    pub damage: [u32; 4],
    /// Presentation-group time in the sink clock's units, or 0.
    pub time: u64,
}

impl SurfaceExport {
    /// A whole-frame export of a published view with no timing intent.
    #[must_use]
    pub const fn whole(view: u64, width: u32, height: u32, format: u32) -> Self {
        Self {
            view,
            width,
            height,
            format,
            colour_space: 0,
            producer_fence: HANDLE_NONE,
            sink_generation: 0,
            damage: [0, 0, width, height],
            time: 0,
        }
    }
}

/// The fields of an `OP_EXPORT_SURFACE` payload.
fn export_fields(e: &SurfaceExport) -> [u8; EXPORT_SURFACE_LEN] {
    let mut p = [0u8; EXPORT_SURFACE_LEN];
    le::put_u64(&mut p, 0, e.view);
    le::put_u32(&mut p, 8, e.width);
    le::put_u32(&mut p, 12, e.height);
    le::put_u32(&mut p, 16, e.format);
    le::put_u32(&mut p, 20, e.colour_space);
    le::put_u64(&mut p, 24, e.producer_fence);
    le::put_u32(&mut p, 32, e.sink_generation);
    le::put_u32(&mut p, 40, e.damage[0]);
    le::put_u32(&mut p, 44, e.damage[1]);
    le::put_u32(&mut p, 48, e.damage[2]);
    le::put_u32(&mut p, 52, e.damage[3]);
    le::put_u64(&mut p, 56, e.time);
    p
}

/// `OP_EXPORT_SURFACE` — see [`OP_EXPORT_SURFACE`] for the layout.
pub fn req_export_surface(out: &mut [u8], corr: u64, e: &SurfaceExport) -> Option<usize> {
    encode_record(out, OP_EXPORT_SURFACE, corr, &export_fields(e))
}

/// [`req_export_surface`] of a picture with surfaces under it. `set` is one
/// whole set of `video_placement` records, which says where they show, or
/// that none does; empty, the request is the one that says nothing of them.
pub fn req_export_surface_over(
    out: &mut [u8],
    corr: u64,
    e: &SurfaceExport,
    set: &[u8],
) -> Option<usize> {
    let body = EXPORT_SURFACE_LEN.checked_add(set.len())?;
    if body > MAX_PAYLOAD as usize {
        return None;
    }
    let record = out.get_mut(..HEADER_LEN + body)?;
    let (head, payload) = record.split_first_chunk_mut::<HEADER_LEN>()?;
    let (fields, behind) = payload.split_first_chunk_mut::<EXPORT_SURFACE_LEN>()?;
    *head = Header::new(OP_EXPORT_SURFACE, body as u32, corr).encode();
    *fields = export_fields(e);
    for (to, from) in behind.iter_mut().zip(set) {
        *to = *from;
    }
    Some(HEADER_LEN + body)
}

// ── Submission item encoders ────────────────────────────────────────────
//
// Items are appended to a caller-owned list buffer, so a frame with many
// primitives is one submission carrying data rather than many calls. Each
// answers the bytes written.

/// `[slot u16][pad u16][view u64]`.
pub fn item_binding(out: &mut [u8], slot: u16, view: u64) -> Option<usize> {
    if out.len() < BIND_ENTRY_LEN {
        return None;
    }
    le::put_u16(out, 0, slot);
    le::put_u16(out, 2, 0);
    le::put_u64(out, 4, view);
    Some(BIND_ENTRY_LEN)
}

/// `[0x01][pipeline u64][bind_count u16][pad u16][bindings…][gx][gy][gz]`.
pub fn item_dispatch(
    out: &mut [u8],
    pipeline: u64,
    bindings: &[(u16, u64)],
    groups: [u32; 3],
) -> Option<usize> {
    let n = 13 + bindings.len() * BIND_ENTRY_LEN + 12;
    if out.len() < n || bindings.len() > u16::MAX as usize {
        return None;
    }
    out[0] = ITEM_DISPATCH;
    le::put_u64(out, 1, pipeline);
    le::put_u16(out, 9, bindings.len() as u16);
    le::put_u16(out, 11, 0);
    let mut off = 13;
    for (slot, view) in bindings {
        item_binding(&mut out[off..], *slot, *view)?;
        off += BIND_ENTRY_LEN;
    }
    le::put_u32(out, off, groups[0]);
    le::put_u32(out, off + 4, groups[1]);
    le::put_u32(out, off + 8, groups[2]);
    Some(n)
}

/// `[0x02][src u64][dst u64][len u64]`.
pub fn item_copy(out: &mut [u8], src: u64, dst: u64, len: u64) -> Option<usize> {
    if out.len() < 25 {
        return None;
    }
    out[0] = ITEM_COPY;
    le::put_u64(out, 1, src);
    le::put_u64(out, 9, dst);
    le::put_u64(out, 17, len);
    Some(25)
}

/// `[0x03][target u64][flags u32][clear u32]`.
pub fn item_begin_pass(out: &mut [u8], target: u64, flags: u32, clear: u32) -> Option<usize> {
    if out.len() < 17 {
        return None;
    }
    out[0] = ITEM_BEGIN_PASS;
    le::put_u64(out, 1, target);
    le::put_u32(out, 9, flags);
    le::put_u32(out, 13, clear);
    Some(17)
}

/// The geometry one draw reads: vertex and index views, the element range,
/// and the instance count. `index` is `HANDLE_NONE` for a non-indexed draw.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DrawGeometry {
    pub vertex: u64,
    pub index: u64,
    pub first: u32,
    pub count: u32,
    pub instances: u32,
}

/// `[0x04][pipeline u64][bind_count u16][pad u16][bindings…]`
/// `[vertex u64][index u64][first u32][count u32][instances u32]`.
pub fn item_draw(
    out: &mut [u8],
    pipeline: u64,
    bindings: &[(u16, u64)],
    geometry: &DrawGeometry,
) -> Option<usize> {
    let n = 13 + bindings.len() * BIND_ENTRY_LEN + 28;
    if out.len() < n || bindings.len() > u16::MAX as usize {
        return None;
    }
    out[0] = ITEM_DRAW;
    le::put_u64(out, 1, pipeline);
    le::put_u16(out, 9, bindings.len() as u16);
    le::put_u16(out, 11, 0);
    let mut off = 13;
    for (slot, view) in bindings {
        item_binding(&mut out[off..], *slot, *view)?;
        off += BIND_ENTRY_LEN;
    }
    le::put_u64(out, off, geometry.vertex);
    le::put_u64(out, off + 8, geometry.index);
    le::put_u32(out, off + 16, geometry.first);
    le::put_u32(out, off + 20, geometry.count);
    le::put_u32(out, off + 24, geometry.instances);
    Some(n)
}

/// `[0x05]` — end the open render pass.
pub fn item_end_pass(out: &mut [u8]) -> Option<usize> {
    if out.is_empty() {
        return None;
    }
    out[0] = ITEM_END_PASS;
    Some(1)
}

/// One bound item's resources: the pipeline, its `(slot, view)` bindings,
/// and one dynamic offset per binding the program declares dynamic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BindSet<'a> {
    pub pipeline: u64,
    pub bindings: &'a [(u16, u64)],
    pub dynamic: &'a [u32],
}

impl BindSet<'_> {
    /// Bytes of the binding header after the item byte.
    #[must_use]
    pub const fn encoded_len(&self) -> usize {
        12 + self.bindings.len() * BIND_ENTRY_LEN + self.dynamic.len() * 4
    }

    /// Write `[item][binding header]`, answering the offset after it.
    fn put(&self, out: &mut [u8], item: u8) -> Option<usize> {
        if out.len() < 1 + self.encoded_len()
            || self.bindings.len() > u16::MAX as usize
            || self.dynamic.len() > u16::MAX as usize
        {
            return None;
        }
        out[0] = item;
        le::put_u64(out, 1, self.pipeline);
        le::put_u16(out, 9, self.bindings.len() as u16);
        le::put_u16(out, 11, self.dynamic.len() as u16);
        let mut off = 13;
        for (slot, view) in self.bindings {
            item_binding(&mut out[off..], *slot, *view)?;
            off += BIND_ENTRY_LEN;
        }
        for d in self.dynamic {
            le::put_u32(out, off, *d);
            off += 4;
        }
        Some(off)
    }
}

/// The parsed binding header of a bound item.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BindHeader {
    pub pipeline: u64,
    pub bind_count: u16,
    pub dyn_count: u16,
    /// Offset of the first binding entry, relative to the item byte.
    pub bindings_at: usize,
    /// Offset of the first dynamic offset.
    pub dynamic_at: usize,
    /// Offset of the item's tail.
    pub tail_at: usize,
}

impl BindHeader {
    /// Parse the header of the item starting at `item[0]`.
    pub fn parse(item: &[u8]) -> Result<Self, u16> {
        let pipeline = le::u64_at(item, 1).ok_or(REASON_MALFORMED)?;
        let bind_count = le::u16_at(item, 9).ok_or(REASON_MALFORMED)?;
        let dyn_count = le::u16_at(item, 11).ok_or(REASON_MALFORMED)?;
        let bindings_at = 13;
        let dynamic_at = bindings_at + bind_count as usize * BIND_ENTRY_LEN;
        let tail_at = dynamic_at + dyn_count as usize * 4;
        if item.len() < tail_at {
            return Err(REASON_MALFORMED);
        }
        Ok(Self {
            pipeline,
            bind_count,
            dyn_count,
            bindings_at,
            dynamic_at,
            tail_at,
        })
    }

    /// Binding `i` as `(slot, view)`.
    #[must_use]
    pub fn binding(&self, item: &[u8], i: usize) -> Option<(u16, u64)> {
        let at = self.bindings_at + i * BIND_ENTRY_LEN;
        Some((le::u16_at(item, at)?, le::u64_at(item, at + 4)?))
    }

    /// Dynamic offset `i`.
    #[must_use]
    pub fn dynamic(&self, item: &[u8], i: usize) -> Option<u32> {
        le::u32_at(item, self.dynamic_at + i * 4)
    }
}

/// Binding header, then `[gx][gy][gz]`, with dynamic offsets.
pub fn item_dispatch_bound(out: &mut [u8], set: &BindSet<'_>, groups: [u32; 3]) -> Option<usize> {
    let off = set.put(out, ITEM_DISPATCH)?;
    if out.len() < off + 12 {
        return None;
    }
    le::put_u32(out, off, groups[0]);
    le::put_u32(out, off + 4, groups[1]);
    le::put_u32(out, off + 8, groups[2]);
    Some(off + 12)
}

/// The full portable range of one extended draw.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DrawRange<'a> {
    /// `INDEX_*`.
    pub index_format: u8,
    /// One view per vertex buffer the pipeline declares, in buffer order.
    pub vertex: &'a [u64],
    /// The index view, or `HANDLE_NONE` with `INDEX_NONE`.
    pub index: u64,
    pub first: u32,
    pub count: u32,
    pub base_vertex: i32,
    pub first_instance: u32,
    pub instances: u32,
}

fn put_streams(
    out: &mut [u8],
    off: usize,
    index_format: u8,
    vertex: &[u64],
    index: u64,
) -> Option<usize> {
    if vertex.len() > MAX_VERTEX_BUFFERS || out.len() < off + 4 + vertex.len() * 8 + 8 {
        return None;
    }
    out[off] = index_format;
    out[off + 1] = vertex.len() as u8;
    le::put_u16(out, off + 2, 0);
    let mut at = off + 4;
    for v in vertex {
        le::put_u64(out, at, *v);
        at += 8;
    }
    le::put_u64(out, at, index);
    Some(at + 8)
}

/// [`ITEM_DRAW_EXT`].
pub fn item_draw_ext(out: &mut [u8], set: &BindSet<'_>, range: &DrawRange<'_>) -> Option<usize> {
    let off = set.put(out, ITEM_DRAW_EXT)?;
    let at = put_streams(out, off, range.index_format, range.vertex, range.index)?;
    if out.len() < at + 20 {
        return None;
    }
    le::put_u32(out, at, range.first);
    le::put_u32(out, at + 4, range.count);
    le::put_u32(out, at + 8, range.base_vertex as u32);
    le::put_u32(out, at + 12, range.first_instance);
    le::put_u32(out, at + 16, range.instances);
    Some(at + 20)
}

/// [`ITEM_DISPATCH_INDIRECT`].
pub fn item_dispatch_indirect(
    out: &mut [u8],
    set: &BindSet<'_>,
    args: u64,
    offset: u64,
) -> Option<usize> {
    let off = set.put(out, ITEM_DISPATCH_INDIRECT)?;
    if out.len() < off + 16 {
        return None;
    }
    le::put_u64(out, off, args);
    le::put_u64(out, off + 8, offset);
    Some(off + 16)
}

/// The indirect half of [`ITEM_DRAW_INDIRECT`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DrawIndirect<'a> {
    pub index_format: u8,
    pub vertex: &'a [u64],
    pub index: u64,
    /// The view holding the draw records.
    pub args: u64,
    pub offset: u64,
    pub draw_count: u32,
    pub stride: u32,
}

/// [`ITEM_DRAW_INDIRECT`].
pub fn item_draw_indirect(
    out: &mut [u8],
    set: &BindSet<'_>,
    draw: &DrawIndirect<'_>,
) -> Option<usize> {
    let off = set.put(out, ITEM_DRAW_INDIRECT)?;
    let at = put_streams(out, off, draw.index_format, draw.vertex, draw.index)?;
    if out.len() < at + 24 {
        return None;
    }
    le::put_u64(out, at, draw.args);
    le::put_u64(out, at + 8, draw.offset);
    le::put_u32(out, at + 16, draw.draw_count);
    le::put_u32(out, at + 20, draw.stride);
    Some(at + 24)
}

/// A buffer-side copy location.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BufferCopy {
    pub view: u64,
    pub offset: u64,
    pub bytes_per_row: u32,
    pub rows_per_image: u32,
}

impl BufferCopy {
    fn put(&self, out: &mut [u8], at: usize) {
        le::put_u64(out, at, self.view);
        le::put_u64(out, at + 8, self.offset);
        le::put_u32(out, at + 16, self.bytes_per_row);
        le::put_u32(out, at + 20, self.rows_per_image);
    }

    /// Decode the [`COPY_BUFFER_LEN`] bytes at `at`.
    pub fn decode(p: &[u8], at: usize) -> Result<Self, u16> {
        Ok(Self {
            view: le::u64_at(p, at).ok_or(REASON_MALFORMED)?,
            offset: le::u64_at(p, at + 8).ok_or(REASON_MALFORMED)?,
            bytes_per_row: le::u32_at(p, at + 16).ok_or(REASON_MALFORMED)?,
            rows_per_image: le::u32_at(p, at + 20).ok_or(REASON_MALFORMED)?,
        })
    }
}

/// A texture-side copy location.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TextureCopy {
    /// A texture view; `mip` is relative to its base mip.
    pub view: u64,
    pub mip: u32,
    pub x: u32,
    pub y: u32,
    /// Layer (relative to the view's base layer) or depth slice.
    pub z: u32,
    /// `ASPECT_*`.
    pub aspect: u8,
}

impl TextureCopy {
    fn put(&self, out: &mut [u8], at: usize) {
        le::put_u64(out, at, self.view);
        le::put_u32(out, at + 8, self.mip);
        le::put_u32(out, at + 12, self.x);
        le::put_u32(out, at + 16, self.y);
        le::put_u32(out, at + 20, self.z);
        out[at + 24] = self.aspect;
        out[at + 25..at + 32].fill(0);
    }

    /// Decode the [`COPY_TEXTURE_LEN`] bytes at `at`.
    pub fn decode(p: &[u8], at: usize) -> Result<Self, u16> {
        let pad = p.get(at + 25..at + 32).ok_or(REASON_MALFORMED)?;
        if pad.iter().any(|b| *b != 0) {
            return Err(REASON_MALFORMED);
        }
        Ok(Self {
            view: le::u64_at(p, at).ok_or(REASON_MALFORMED)?,
            mip: le::u32_at(p, at + 8).ok_or(REASON_MALFORMED)?,
            x: le::u32_at(p, at + 12).ok_or(REASON_MALFORMED)?,
            y: le::u32_at(p, at + 16).ok_or(REASON_MALFORMED)?,
            z: le::u32_at(p, at + 20).ok_or(REASON_MALFORMED)?,
            aspect: p[at + 24],
        })
    }
}

/// A copy extent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CopyExtent {
    pub width: u32,
    pub height: u32,
    pub depth_or_layers: u32,
}

impl CopyExtent {
    fn put(&self, out: &mut [u8], at: usize) {
        le::put_u32(out, at, self.width);
        le::put_u32(out, at + 4, self.height);
        le::put_u32(out, at + 8, self.depth_or_layers);
    }

    /// Decode the [`COPY_EXTENT_LEN`] bytes at `at`.
    pub fn decode(p: &[u8], at: usize) -> Result<Self, u16> {
        Ok(Self {
            width: le::u32_at(p, at).ok_or(REASON_MALFORMED)?,
            height: le::u32_at(p, at + 4).ok_or(REASON_MALFORMED)?,
            depth_or_layers: le::u32_at(p, at + 8).ok_or(REASON_MALFORMED)?,
        })
    }
}

/// Bytes of every texture copy item, item byte included.
pub const COPY_ITEM_LEN_BT: usize = 1 + COPY_BUFFER_LEN + COPY_TEXTURE_LEN + COPY_EXTENT_LEN;
pub const COPY_ITEM_LEN_TT: usize = 1 + 2 * COPY_TEXTURE_LEN + COPY_EXTENT_LEN;

/// [`ITEM_COPY_BUFFER_TEXTURE`].
pub fn item_copy_buffer_texture(
    out: &mut [u8],
    src: &BufferCopy,
    dst: &TextureCopy,
    extent: &CopyExtent,
) -> Option<usize> {
    if out.len() < COPY_ITEM_LEN_BT {
        return None;
    }
    out[0] = ITEM_COPY_BUFFER_TEXTURE;
    src.put(out, 1);
    dst.put(out, 1 + COPY_BUFFER_LEN);
    extent.put(out, 1 + COPY_BUFFER_LEN + COPY_TEXTURE_LEN);
    Some(COPY_ITEM_LEN_BT)
}

/// [`ITEM_COPY_TEXTURE_BUFFER`].
pub fn item_copy_texture_buffer(
    out: &mut [u8],
    src: &TextureCopy,
    dst: &BufferCopy,
    extent: &CopyExtent,
) -> Option<usize> {
    if out.len() < COPY_ITEM_LEN_BT {
        return None;
    }
    out[0] = ITEM_COPY_TEXTURE_BUFFER;
    src.put(out, 1);
    dst.put(out, 1 + COPY_TEXTURE_LEN);
    extent.put(out, 1 + COPY_TEXTURE_LEN + COPY_BUFFER_LEN);
    Some(COPY_ITEM_LEN_BT)
}

/// [`ITEM_COPY_TEXTURE_TEXTURE`].
pub fn item_copy_texture_texture(
    out: &mut [u8],
    src: &TextureCopy,
    dst: &TextureCopy,
    extent: &CopyExtent,
) -> Option<usize> {
    if out.len() < COPY_ITEM_LEN_TT {
        return None;
    }
    out[0] = ITEM_COPY_TEXTURE_TEXTURE;
    src.put(out, 1);
    dst.put(out, 1 + COPY_TEXTURE_LEN);
    extent.put(out, 1 + 2 * COPY_TEXTURE_LEN);
    Some(COPY_ITEM_LEN_TT)
}

/// [`ITEM_EXECUTE_LIST`].
pub fn item_execute_list(out: &mut [u8], list: u64) -> Option<usize> {
    if out.len() < 9 {
        return None;
    }
    out[0] = ITEM_EXECUTE_LIST;
    le::put_u64(out, 1, list);
    Some(9)
}

/// One colour attachment of [`ITEM_BEGIN_PASS_EXT`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ColourAttachment {
    pub view: u64,
    /// Resolve target of a multisampled attachment, or `HANDLE_NONE`.
    pub resolve: u64,
    pub load: u8,
    pub store: u8,
    /// `f32` bits of the clear colour, RGBA.
    pub clear: [u32; 4],
}

impl ColourAttachment {
    fn put(&self, out: &mut [u8], at: usize) {
        le::put_u64(out, at, self.view);
        le::put_u64(out, at + 8, self.resolve);
        out[at + 16] = self.load;
        out[at + 17] = self.store;
        le::put_u16(out, at + 18, 0);
        for (i, c) in self.clear.iter().enumerate() {
            le::put_u32(out, at + 20 + i * 4, *c);
        }
    }

    /// Decode the [`COLOUR_ATTACHMENT_LEN`] bytes at `at`.
    pub fn decode(p: &[u8], at: usize) -> Result<Self, u16> {
        if le::u16_at(p, at + 18) != Some(0) {
            return Err(REASON_MALFORMED);
        }
        let mut clear = [0u32; 4];
        for (i, c) in clear.iter_mut().enumerate() {
            *c = le::u32_at(p, at + 20 + i * 4).ok_or(REASON_MALFORMED)?;
        }
        Ok(Self {
            view: le::u64_at(p, at).ok_or(REASON_MALFORMED)?,
            resolve: le::u64_at(p, at + 8).ok_or(REASON_MALFORMED)?,
            load: get_u8(p, at + 16).ok_or(REASON_MALFORMED)?,
            store: get_u8(p, at + 17).ok_or(REASON_MALFORMED)?,
            clear,
        })
    }
}

/// The depth attachment of [`ITEM_BEGIN_PASS_EXT`]; `view == HANDLE_NONE`
/// for none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DepthAttachment {
    pub view: u64,
    pub depth_load: u8,
    pub depth_store: u8,
    pub stencil_load: u8,
    pub stencil_store: u8,
    /// `f32` bits.
    pub depth_clear: u32,
    pub stencil_clear: u32,
}

impl Default for DepthAttachment {
    fn default() -> Self {
        Self {
            view: HANDLE_NONE,
            depth_load: LOAD_CLEAR,
            depth_store: STORE_DISCARD,
            stencil_load: LOAD_CLEAR,
            stencil_store: STORE_DISCARD,
            depth_clear: 1f32.to_bits(),
            stencil_clear: 0,
        }
    }
}

impl DepthAttachment {
    fn put(&self, out: &mut [u8], at: usize) {
        le::put_u64(out, at, self.view);
        out[at + 8] = self.depth_load;
        out[at + 9] = self.depth_store;
        out[at + 10] = self.stencil_load;
        out[at + 11] = self.stencil_store;
        le::put_u32(out, at + 12, self.depth_clear);
        le::put_u32(out, at + 16, self.stencil_clear);
    }

    /// Decode the [`DEPTH_ATTACHMENT_LEN`] bytes at `at`.
    pub fn decode(p: &[u8], at: usize) -> Result<Self, u16> {
        Ok(Self {
            view: le::u64_at(p, at).ok_or(REASON_MALFORMED)?,
            depth_load: get_u8(p, at + 8).ok_or(REASON_MALFORMED)?,
            depth_store: get_u8(p, at + 9).ok_or(REASON_MALFORMED)?,
            stencil_load: get_u8(p, at + 10).ok_or(REASON_MALFORMED)?,
            stencil_store: get_u8(p, at + 11).ok_or(REASON_MALFORMED)?,
            depth_clear: le::u32_at(p, at + 12).ok_or(REASON_MALFORMED)?,
            stencil_clear: le::u32_at(p, at + 16).ok_or(REASON_MALFORMED)?,
        })
    }
}

/// Everything [`ITEM_BEGIN_PASS_EXT`] carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PassExt<'a> {
    /// `PASS_EXT_*`.
    pub flags: u8,
    pub sample_count: u8,
    pub colour: &'a [ColourAttachment],
    pub depth: DepthAttachment,
    /// `f32` bits: x, y, width, height, min_depth, max_depth.
    pub viewport: [u32; 6],
    /// x, y, width, height.
    pub scissor: [u32; 4],
}

impl PassExt<'_> {
    /// Encoded item length, item byte included.
    #[must_use]
    pub const fn encoded_len(&self) -> usize {
        5 + self.colour.len() * COLOUR_ATTACHMENT_LEN + DEPTH_ATTACHMENT_LEN + PASS_EXT_TAIL_LEN
    }
}

/// [`ITEM_BEGIN_PASS_EXT`].
pub fn item_begin_pass_ext(out: &mut [u8], pass: &PassExt<'_>) -> Option<usize> {
    let n = pass.encoded_len();
    if out.len() < n || pass.colour.len() > MAX_COLOUR_ATTACHMENTS {
        return None;
    }
    out[0] = ITEM_BEGIN_PASS_EXT;
    out[1] = pass.colour.len() as u8;
    out[2] = pass.flags;
    out[3] = pass.sample_count;
    out[4] = 0;
    let mut at = 5;
    for c in pass.colour {
        c.put(out, at);
        at += COLOUR_ATTACHMENT_LEN;
    }
    pass.depth.put(out, at);
    at += DEPTH_ATTACHMENT_LEN;
    for v in pass.viewport {
        le::put_u32(out, at, v);
        at += 4;
    }
    for v in pass.scissor {
        le::put_u32(out, at, v);
        at += 4;
    }
    Some(at)
}

// ── Outcome decoding ────────────────────────────────────────────────────

/// A decoded outcome record, as a consumer sees it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Outcome<'a> {
    Rejected {
        corr: u64,
        reason: u16,
        detail: u32,
    },
    Accepted {
        corr: u64,
        fence: u64,
    },
    Handle {
        corr: u64,
        handle: u64,
    },
    Completed {
        corr: u64,
        fence: u64,
        flags: u32,
        gpu_nanos: u64,
    },
    Failed {
        corr: u64,
        fence: u64,
        reason: u16,
        detail: u32,
    },
    Cancelled {
        corr: u64,
        fence: u64,
        disposition: u8,
    },
    DeviceLost {
        corr: u64,
        old_epoch: u32,
        new_epoch: u32,
        reason: u16,
        blast: u32,
    },
    Caps {
        corr: u64,
        caps: &'a [u8],
    },
    Result {
        corr: u64,
        fence: u64,
        offset: u64,
        bytes: &'a [u8],
    },
    Surface {
        corr: u64,
        frame: video_scanout::Frame,
    },
    /// The sink's outcome for an exported surface.
    SurfaceRetired {
        corr: u64,
        surface: u64,
        outcome: video_scanout::Outcome,
    },
    /// One page of catalogue entries, [`CATALOGUE_ENTRY_LEN`] bytes each.
    Catalogue {
        corr: u64,
        generation: u32,
        next_cursor: u32,
        entries: &'a [u8],
    },
}

/// Decode one outcome record from the front of `bytes`.
///
/// `Ok(None)` means the record has not fully arrived. `Err` carries the
/// reason a consumer should treat the stream as broken.
pub fn decode_outcome(bytes: &[u8]) -> Result<Option<(Outcome<'_>, usize)>, u16> {
    let Some(h) = Header::decode(bytes)? else {
        return Ok(None);
    };
    let total = h.total_len();
    if bytes.len() < total {
        return Ok(None);
    }
    let p = &bytes[HEADER_LEN..total];
    let corr = h.corr;
    let out = match h.op {
        OUT_REJECTED => Outcome::Rejected {
            corr,
            reason: le::u16_at(p, 0).ok_or(REASON_MALFORMED)?,
            detail: le::u32_at(p, 4).ok_or(REASON_MALFORMED)?,
        },
        OUT_ACCEPTED => Outcome::Accepted {
            corr,
            fence: le::u64_at(p, 0).ok_or(REASON_MALFORMED)?,
        },
        OUT_HANDLE => Outcome::Handle {
            corr,
            handle: le::u64_at(p, 0).ok_or(REASON_MALFORMED)?,
        },
        OUT_COMPLETED => Outcome::Completed {
            corr,
            fence: le::u64_at(p, 0).ok_or(REASON_MALFORMED)?,
            flags: le::u32_at(p, 8).ok_or(REASON_MALFORMED)?,
            gpu_nanos: le::u64_at(p, 16).ok_or(REASON_MALFORMED)?,
        },
        OUT_FAILED => Outcome::Failed {
            corr,
            fence: le::u64_at(p, 0).ok_or(REASON_MALFORMED)?,
            reason: le::u16_at(p, 8).ok_or(REASON_MALFORMED)?,
            detail: le::u32_at(p, 12).ok_or(REASON_MALFORMED)?,
        },
        OUT_CANCELLED => Outcome::Cancelled {
            corr,
            fence: le::u64_at(p, 0).ok_or(REASON_MALFORMED)?,
            disposition: get_u8(p, 8).ok_or(REASON_MALFORMED)?,
        },
        OUT_DEVICE_LOST => Outcome::DeviceLost {
            corr,
            old_epoch: le::u32_at(p, 0).ok_or(REASON_MALFORMED)?,
            new_epoch: le::u32_at(p, 4).ok_or(REASON_MALFORMED)?,
            reason: le::u16_at(p, 8).ok_or(REASON_MALFORMED)?,
            blast: le::u32_at(p, 12).ok_or(REASON_MALFORMED)?,
        },
        OUT_CAPS => {
            if p.len() < CAPS_LEN {
                return Err(REASON_MALFORMED);
            }
            Outcome::Caps { corr, caps: p }
        }
        OUT_SURFACE => Outcome::Surface {
            corr,
            frame: video_scanout::Frame::decode(p).ok_or(REASON_MALFORMED)?,
        },
        OUT_SURFACE_RETIRED => Outcome::SurfaceRetired {
            corr,
            surface: le::u64_at(p, 0).ok_or(REASON_MALFORMED)?,
            outcome: p
                .get(8..)
                .and_then(video_scanout::Outcome::decode)
                .ok_or(REASON_MALFORMED)?,
        },
        OUT_CATALOGUE => {
            let count = le::u32_at(p, 8).ok_or(REASON_MALFORMED)? as usize;
            let len = count
                .checked_mul(CATALOGUE_ENTRY_LEN)
                .ok_or(REASON_MALFORMED)?;
            let entries = p
                .get(CATALOGUE_PAGE_HEAD..CATALOGUE_PAGE_HEAD + len)
                .ok_or(REASON_MALFORMED)?;
            Outcome::Catalogue {
                corr,
                generation: le::u32_at(p, 0).ok_or(REASON_MALFORMED)?,
                next_cursor: le::u32_at(p, 4).ok_or(REASON_MALFORMED)?,
                entries,
            }
        }
        OUT_RESULT => {
            let len = le::u32_at(p, 16).ok_or(REASON_MALFORMED)? as usize;
            let bytes = p.get(24..24 + len).ok_or(REASON_MALFORMED)?;
            Outcome::Result {
                corr,
                fence: le::u64_at(p, 0).ok_or(REASON_MALFORMED)?,
                offset: le::u64_at(p, 8).ok_or(REASON_MALFORMED)?,
                bytes,
            }
        }
        _ => return Err(REASON_UNKNOWN_OP),
    };
    Ok(Some((out, total)))
}
