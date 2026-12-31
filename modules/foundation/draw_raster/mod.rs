//! draw_raster — a draw list in, pixels out.
//!
//! The reference rasteriser (`fluxor_sdk::video::raster`) behind two ports:
//! `draw` takes a `VideoDraw` stream, `pixels` sends the frames it draws as
//! `VideoRaster` regions. The module retains the last committed frame's
//! records and draws them a band at a time into one band buffer, so its
//! memory is a few kilobytes of records and one band whatever the surface.
//! The `gpu` build has two ports more, `commands` and `outcomes`, and holds
//! the buffers its params size besides (`gpu`).
//!
//! With `placed` set the display shows the raster inputs itself, on layers
//! under the picture: the picture is transparent where nothing is drawn, a
//! SURFACE record clears its box, and `placement` tells the display, ahead
//! of each frame of `pixels`, where every input goes. A frame a GPU shows
//! itself takes that with it. No input is wired here, and none of their
//! pixels is drawn, copied or waited for.
//!
//! A step reads what the raster inputs hold, then either moves the frame
//! being sent forward by at most one band, or takes records from `draw`
//! until a frame commits. Nothing waits: a full output or an empty input
//! ends the step.
//!
//! Each operation past the first contract is a feature of its own
//! (`transform`, `alpha`, `gradient_linear`, `gradient_radial`,
//! `gradient_sweep`, `pattern`, `dash`, `shadow`, `arc_band`, `border_sides`, `palette`,
//! `filter_area`, `layer`, `mask`, `clip_path`, `filter`), and the painter
//! is built for exactly the operations the build's features name
//! (`Painter<OPS>`): a build carries no code for an operation it does not
//! admit. The builds (`[[variant]]`): the default, `full`, has every
//! feature and draws groups, masks and clip paths through band-sized
//! buffers its `layer_depth`, `mask_depth` and `clip_paths` params take
//! from the heap, and filter groups once `filter_results` is above 0, the
//! band then held to the widest stream's rows and every buffer widened by
//! `filter_reach`, paid from `filter_bytes`, and draws over placed
//! surfaces (`placed`); `gpu` the same operations, drawn by the GPU behind
//! `commands` where there is one (`gpu`); `panel` every operation that
//! needs no buffer, with none of those params; `basic` the operations of
//! the first contract alone.

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;

use abi::contracts::storage::fs;
use abi::contracts::video_draw as vd;
#[cfg(feature = "placed")]
use abi::contracts::video_placement::{self as vp, Placement};
use abi::contracts::video_raster::{self as vr, FLAG_DAMAGE, FLAG_LAST};
use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::asset::{self, Asset};
use fluxor_rt::*;
#[cfg(feature = "placed")]
use fluxor_sdk::video::raster::Layers;
use fluxor_sdk::video::raster::{
    self, Band, Entry, Event, Held, Index, Ingest, Input, Origin, Painter, Shape, Short, Slot,
    Store, Surfaces, Texels, BAND_BPP, GROUP_BPP,
};

/// What the start of the `gpu` build draws to check the GPU by.
#[cfg(feature = "gpu")]
mod check;
/// The `gpu` build: frames drawn by the GPU behind `commands`.
#[cfg(feature = "gpu")]
mod gpu;

/// The deepest SAVE nesting and the most live rounded clips
/// (`max_depth` on the `draw` port).
const MAX_DEPTH: usize = 8;
/// Resource ids an instance leaves `max_resources` unset with.
const MAX_RESOURCES_DEFAULT: u16 = 16;
/// Raster inputs at most: `surface0` to `surface14`, ports 1 to 15.
const INPUTS_MAX: usize = 15;
/// Byte strings the instance holds for RES_REF records: the `pack0` to
/// `pack7` params.
const PACKS: usize = 8;
/// Bytes of a `pack` param kept: a program reference, `asset://<name>` or
/// a path, up to what one TLV string carries.
const PACK_PARAM: usize = 255;
/// Bytes of a pack read from a program or a file in one step.
const PACK_BYTES_PER_STEP: usize = 4096;
/// Records of a retained frame whose rows are indexed; a frame with more
/// is drawn by walking the rest record by record.
const INDEX_RECORDS: usize = 256;
/// Bytes of the held byte strings hashed in one step.
const HASH_BYTES_PER_STEP: usize = 4096;
/// The heap besides what the params size: the block header and the padding
/// between the parts (`heap_per_param.base`).
#[cfg(not(feature = "gpu"))]
const ARENA_BASE: u32 = 192;
#[cfg(feature = "gpu")]
const ARENA_BASE: u32 = 192 + (gpu::HEAP + PATH_BYTES_MORE) as u32;
/// Heap bytes each raster input takes besides its buffers, and each
/// resource id takes: the `surfaces` and `max_resources` terms of
/// `heap_per_param` (`bytes_each`), which the tables carved below fit.
const INPUT_HEAP_EACH: usize = 144;
const RESOURCE_HEAP_EACH: usize = 80;
const _: () = assert!(core::mem::size_of::<Input>() <= INPUT_HEAP_EACH);
const _: () = assert!(
    core::mem::size_of::<vd::Resource>() + core::mem::size_of::<Slot>() <= RESOURCE_HEAP_EACH
);
/// Bytes of a raster input read in one step.
const INPUT_BYTES_PER_STEP: usize = 16 * 1024;
/// The most commands, and flattened segments, of a path drawn
/// (`path_commands` and `path_edges` on the `draw` port).
const PATH_COMMANDS: u32 = 4096;
/// The operations this consumer draws: every one the `ops` fact of the
/// build's manifest lists (the default variant's `[ports.facts]`, another
/// variant's `[variant.ports.draw.facts]`), the first contract's and each
/// one whose feature the build has. A record of any other kind is refused
/// at `ops` by the sequence, and the painter has no code for it.
const OPS: u64 = OPS_PLAIN | OPS_FEATURES;
/// The operations of the first contract.
const OPS_PLAIN: u64 = vd::OP_FILL_RECT
    | vd::OP_FILL_RRECT
    | vd::OP_BORDER
    | vd::OP_PIXMAP
    | vd::OP_GLYPHS
    | vd::OP_CLIP_RECT
    | vd::OP_CLIP_RRECT
    | vd::OP_TRANSLATE
    | vd::OP_SURFACE
    | vd::OP_RES_REF
    | vd::OP_FILL_PATH
    | vd::OP_STROKE_PATH
    | vd::OP_CURRENT_COLOR
    | vd::OP_PICTURE;
/// The bit of `op` when the build has its feature.
const fn op_if(feature: bool, op: u64) -> u64 {
    if feature {
        op
    } else {
        0
    }
}
/// The Amendment C operations the build's features name.
const OPS_FEATURES: u64 = op_if(cfg!(feature = "transform"), vd::OP_TRANSFORM)
    | op_if(cfg!(feature = "alpha"), vd::OP_ALPHA)
    | op_if(cfg!(feature = "gradient_linear"), vd::OP_GRADIENT_LINEAR)
    | op_if(cfg!(feature = "gradient_radial"), vd::OP_GRADIENT_RADIAL)
    | op_if(cfg!(feature = "gradient_sweep"), vd::OP_GRADIENT_SWEEP)
    | op_if(cfg!(feature = "pattern"), vd::OP_PATTERN)
    | op_if(cfg!(feature = "dash"), vd::OP_DASH)
    | op_if(cfg!(feature = "shadow"), vd::OP_SHADOW)
    | op_if(cfg!(feature = "arc_band"), vd::OP_ARC_BAND)
    | op_if(cfg!(feature = "border_sides"), vd::OP_BORDER_SIDES)
    | op_if(cfg!(feature = "palette"), vd::OP_PALETTE)
    | op_if(cfg!(feature = "filter_area"), vd::OP_FILTER_AREA)
    | op_if(cfg!(feature = "layer"), vd::OP_LAYER)
    | op_if(cfg!(feature = "mask"), vd::OP_MASK)
    | op_if(cfg!(feature = "clip_path"), vd::OP_CLIP_PATH)
    | op_if(cfg!(feature = "filter"), vd::OP_FILTER);
/// The paint operations: what a PAINT record may set.
const OPS_PAINTS: u64 =
    vd::OP_GRADIENT_LINEAR | vd::OP_GRADIENT_RADIAL | vd::OP_GRADIENT_SWEEP | vd::OP_PATTERN;

/// The most stops of one gradient (`gradient_stops` on the `draw` port):
/// each PAINT slot holds that many.
#[cfg(any(feature = "layer", feature = "mask", feature = "clip_path"))]
const GRADIENT_STOPS: u8 = 32;
#[cfg(not(any(feature = "layer", feature = "mask", feature = "clip_path")))]
const GRADIENT_STOPS: u8 = if OPS & OPS_PAINTS != 0 { 16 } else { 0 };
/// The most groups open at once a `layer_depth` param may ask for: the
/// SAVE stack and the PAINT slots hold that many levels beyond
/// `MAX_DEPTH` (a picture's groups stack on the stream's levels).
#[cfg(any(feature = "layer", feature = "mask", feature = "clip_path"))]
const LAYER_DEPTH_MAX: usize = 8;
#[cfg(not(any(feature = "layer", feature = "mask", feature = "clip_path")))]
const LAYER_DEPTH_MAX: usize = 0;
/// SAVE levels the painter keeps: `Painter::stack_levels` at the most
/// groups, and beside a GPU the one of `Painter::with_parts`.
const STACK_LEVELS: usize = MAX_DEPTH + LAYER_DEPTH_MAX + cfg!(feature = "gpu") as usize;
/// PAINT slots: the live paint and one a level, `Painter::paint_bytes`
/// at the most groups; none in a build without a paint operation.
const PAINT_BYTES: usize = if OPS & OPS_PAINTS != 0 {
    (1 + STACK_LEVELS) * Painter::paint_slot(GRADIENT_STOPS)
} else {
    0
};
/// Pixels of a band one level of the group, mask and clip-path buffers
/// holds: the band of the default `band_bytes` (23,040 / 3 = 7,680:
/// sixteen rows of 480). Each `layer_depth`, `mask_depth` and `clip_paths`
/// term of the variant's `heap_per_param` pays one level of this; an
/// instance drawing a larger band with any of them non-zero is refused.
///
/// Beside a GPU the processor draws what the GPU's frames are short of, at a
/// display's width: a level is then thirty-two rows of 1,920.
#[cfg(any(feature = "layer", feature = "mask", feature = "clip_path"))]
const BUFFER_PIXELS: usize = if cfg!(feature = "gpu") {
    1920 * 32
} else {
    BAND_BYTES_DEFAULT as usize / BAND_BPP
};
#[cfg(any(feature = "layer", feature = "mask", feature = "clip_path"))]
const LAYER_DEPTH_DEFAULT: u8 = 4;
#[cfg(any(feature = "layer", feature = "mask", feature = "clip_path"))]
const MASK_DEPTH_DEFAULT: u8 = 2;
#[cfg(any(feature = "layer", feature = "mask", feature = "clip_path"))]
const CLIP_PATHS_DEFAULT: u8 = 8;
/// The farthest a `filter_reach` param may let a filter program read,
/// whole pixels.
#[cfg(feature = "filter")]
const FILTER_REACH_MAX: u16 = 1024;

const PATH_EDGES: u32 = 16_384;

const WIDTH_DEFAULT: u16 = 480;
const HEIGHT_DEFAULT: u16 = 480;
const BAND_BYTES_DEFAULT: u32 = 23_040;
const FRAME_BYTES_DEFAULT: u32 = 8192;
const RESOURCE_BYTES_DEFAULT: u32 = 16_384;
const RECORD_BYTES_DEFAULT: u32 = 2048;
const PATH_BYTES_DEFAULT: u32 = 7680;
/// Bytes of path cells beside those of `path_bytes`. A GPU's frames take a
/// path sixteen rows at a time, the height of a square of them: as many of
/// 1,920 cells.
const PATH_BYTES_MORE: usize = if cfg!(feature = "gpu") {
    1920 * 16 * 4
} else {
    0
};

// A build that draws over placed surfaces has the params of the default
// build, `placed` among them.
const _: () = assert!(!cfg!(feature = "placed") || cfg!(feature = "filter"));
// The build that draws on a GPU draws over them too.
const _: () = assert!(!cfg!(feature = "gpu") || cfg!(feature = "placed"));

/// Nothing of the band has been sent.
const SEND_NONE: u8 = 0;
/// The band's header is next.
const SEND_HEADER: u8 = 1;
/// Rows of the band are being sent.
const SEND_ROWS: u8 = 2;
/// The frame's set of layers goes out ahead of its first band.
#[cfg(feature = "placed")]
const SEND_LAYERS: u8 = 3;

/// Where a `pack` param's bytes are.
/// The param is unset.
const PACK_NONE: u8 = 0;
/// A program the kernel maps: read where the node image keeps it.
const PACK_IN_PLACE: u8 = 1;
/// A program with no address: read through `PROGRAM_READ` into the heap.
const PACK_PROGRAM: u8 = 2;
/// A path or `asset://<name>`: read through `fs` into the heap.
const PACK_FS: u8 = 3;

/// One `pack` param: its value, and the bytes it names once they are held.
struct Pack {
    param: [u8; PACK_PARAM],
    len: u8,
    /// `PACK_*`.
    source: u8,
    /// The program slot of a `PACK_PROGRAM` pack.
    slot: u8,
    /// A param longer than `PACK_PARAM`: refused, never clipped.
    bad: bool,
    /// The bytes held: in the node image, or in the heap once read.
    ptr: *const u8,
    bytes: u32,
    /// Bytes read so far of a pack read into the heap.
    read: u32,
}

/// A frame on its way out: a region of the surface, drawn and sent a band
/// at a time.
struct Job {
    active: bool,
    /// Send black: no frame is retained.
    black: bool,
    surface: (u16, u16),
    region: vd::PRect,
    /// The band being sent, or the next to draw.
    band: vd::PRect,
    send: u8,
    /// Rows of the band sent.
    row: u16,
    /// Bytes of the row in the row buffer, and how many are sent.
    row_len: usize,
    row_sent: usize,
    /// Records of the frame's set of layers sent.
    #[cfg(feature = "placed")]
    placed: u8,
}

#[repr(C)]
pub struct State {
    syscalls: *const SyscallTable,
    draw: i32,
    pixels: i32,
    width: u16,
    height: u16,
    format: u8,
    surfaces: u8,
    max_resources: u16,
    band_bytes: u32,
    frame_bytes: u32,
    resource_bytes: u32,
    record_bytes: u32,
    path_bytes: u32,
    pack_bytes: u32,
    /// Groups open at once, masks live at once and clip paths live at
    /// once: the `layer_depth`, `mask_depth` and `clip_paths` facts. Zero
    /// in a build without groups, masks and clip paths, which has no such
    /// params.
    layer_depth: u8,
    mask_depth: u8,
    clip_paths: u8,
    /// The `filter_reach` and `filter_results` facts, and the heap a
    /// filter takes beyond the group, mask and clip-path levels. Zero in a
    /// build without filters, and in an instance that admits none.
    filter_reach: u16,
    filter_results: u8,
    filter_bytes: u32,
    /// Pixels a level of the group, mask and clip-path buffers holds:
    /// `BUFFER_PIXELS`, or the widened band when larger.
    level_pixels: u32,
    /// Rows a band holds at most while filters are admitted: the band of
    /// the widest stream; 0 for as many as `band_bytes` fits.
    filter_rows: u16,
    /// 1: RGB565 output is ordered-dithered (`Band::set_dither`).
    dither: u8,
    /// 1: a frame's damage may be a box, which is all of it that is drawn.
    damage: u8,
    /// A frame of the open stream has been drawn, over which a box can be.
    begun: bool,
    /// 1: the display shows the raster inputs on layers under the picture.
    /// 0 in a build without `placed`.
    placed: u8,
    /// The `placement` output; negative when it is not wired.
    #[cfg(feature = "placed")]
    placement: i32,
    /// The layers under the frame the job sends.
    #[cfg(feature = "placed")]
    under: Layers,
    /// The inputs last logged as named where no layer can stand for them.
    #[cfg(feature = "placed")]
    unplaced: u32,
    /// The largest surface each raster input holds: `surface_bytes` for
    /// inputs 0 and 1, `surface<N>_bytes` for the rest.
    input_bytes: [u32; INPUTS_MAX],
    packs: [Pack; PACKS],
    held: [Held<'static>; PACKS],
    saves: [vd::Saved; MAX_DEPTH],
    index: [Entry; INDEX_RECORDS],
    stack: [raster::Saved; STACK_LEVELS],
    clips: [Shape; MAX_DEPTH],
    paints: [u8; PAINT_BYTES],
    /// Built once every pack is held: until then no stream is taken.
    ingest: Option<Ingest<'static, OPS>>,
    painter: Option<Painter<'static, OPS>>,
    // The parts of the heap block.
    resources: *mut vd::Resource,
    slots: *mut Slot,
    inputs: *mut Input,
    carry: *mut u8,
    frames: [*mut u8; 2],
    arena: *mut u8,
    band: *mut u8,
    row: *mut u8,
    cells: *mut i32,
    /// The group buffers (`layer_depth` levels), the mask buffers
    /// (`mask_depth`) and the clip-path masks (`clip_paths`), each level
    /// `BUFFER_PIXELS` of the band; empty in a build without groups, masks and clip paths.
    layers: *mut u8,
    masks: *mut u8,
    clip_masks: *mut u8,
    /// A FILTER's program and the filter images (`Painter::filter_bytes`);
    /// empty while filters are not admitted.
    filters: *mut u8,
    /// `pack_bytes` of heap the packs read from programs and files fill.
    pack_heap: *mut u8,
    pack_used: u32,
    /// The pack being read into the heap; `PACKS` once every pack is held.
    loading: u8,
    /// The `fs` handle of the pack being read, or negative.
    fs_handle: i32,
    /// Inputs that committed a frame the retained frame has not been drawn
    /// with: bit `i` for input `i`.
    stale: u32,
    /// The surface the consumer of `pixels` was last sent.
    shown: Option<(u16, u16)>,
    job: Job,
    /// The params of the `gpu` build.
    #[cfg(feature = "gpu")]
    gpu_params: gpu::Params,
    #[cfg(feature = "gpu")]
    gpu: Option<gpu::Gpu>,
}

/// The params schema: every build's params, then `$extra`, the params of
/// the default build's buffers.
macro_rules! params_with {
    ($($extra:tt)*) => {
    fluxor_rt::define_params! {
        State;
        1, width, u16, WIDTH_DEFAULT => |s, d, len| { s.width = p_u16(d, len, 0, WIDTH_DEFAULT); };
        2, height, u16, HEIGHT_DEFAULT => |s, d, len| { s.height = p_u16(d, len, 0, HEIGHT_DEFAULT); };
        3, format, u8, 0, enum { rgb565 = 0, rgba8 = 1 }
            => |s, d, len| { s.format = p_u8(d, len, 0, 0); };
        4, band_bytes, u32, BAND_BYTES_DEFAULT
            => |s, d, len| { s.band_bytes = p_u32(d, len, 0, BAND_BYTES_DEFAULT); };
        5, frame_bytes, u32, FRAME_BYTES_DEFAULT
            => |s, d, len| { s.frame_bytes = p_u32(d, len, 0, FRAME_BYTES_DEFAULT); };
        6, resource_bytes, u32, RESOURCE_BYTES_DEFAULT
            => |s, d, len| { s.resource_bytes = p_u32(d, len, 0, RESOURCE_BYTES_DEFAULT); };
        7, record_bytes, u32, RECORD_BYTES_DEFAULT
            => |s, d, len| { s.record_bytes = p_u32(d, len, 0, RECORD_BYTES_DEFAULT); };
        8, surface_bytes, u32, 0 => |s, d, len| {
            let n = p_u32(d, len, 0, 0);
            s.input_bytes[0] = n;
            s.input_bytes[1] = n;
        };
        9, pack0, str, 0, max PACK_PARAM => |s, d, len| { keep_pack(s, 0, d, len); };
        10, pack1, str, 0, max PACK_PARAM => |s, d, len| { keep_pack(s, 1, d, len); };
        11, pack2, str, 0, max PACK_PARAM => |s, d, len| { keep_pack(s, 2, d, len); };
        12, pack3, str, 0, max PACK_PARAM => |s, d, len| { keep_pack(s, 3, d, len); };
        13, path_bytes, u32, PATH_BYTES_DEFAULT
            => |s, d, len| { s.path_bytes = p_u32(d, len, 0, PATH_BYTES_DEFAULT); };
        14, surfaces, u8, 0, max INPUTS_MAX => |s, d, len| { s.surfaces = p_u8(d, len, 0, 0); };
        15, max_resources, u16, MAX_RESOURCES_DEFAULT
            => |s, d, len| { s.max_resources = p_u16(d, len, 0, MAX_RESOURCES_DEFAULT); };
        16, pack_bytes, u32, 0 => |s, d, len| { s.pack_bytes = p_u32(d, len, 0, 0); };
        17, pack4, str, 0, max PACK_PARAM => |s, d, len| { keep_pack(s, 4, d, len); };
        18, pack5, str, 0, max PACK_PARAM => |s, d, len| { keep_pack(s, 5, d, len); };
        19, pack6, str, 0, max PACK_PARAM => |s, d, len| { keep_pack(s, 6, d, len); };
        20, pack7, str, 0, max PACK_PARAM => |s, d, len| { keep_pack(s, 7, d, len); };
        21, surface2_bytes, u32, 0 => |s, d, len| { s.input_bytes[2] = p_u32(d, len, 0, 0); };
        22, surface3_bytes, u32, 0 => |s, d, len| { s.input_bytes[3] = p_u32(d, len, 0, 0); };
        23, surface4_bytes, u32, 0 => |s, d, len| { s.input_bytes[4] = p_u32(d, len, 0, 0); };
        24, surface5_bytes, u32, 0 => |s, d, len| { s.input_bytes[5] = p_u32(d, len, 0, 0); };
        25, surface6_bytes, u32, 0 => |s, d, len| { s.input_bytes[6] = p_u32(d, len, 0, 0); };
        26, surface7_bytes, u32, 0 => |s, d, len| { s.input_bytes[7] = p_u32(d, len, 0, 0); };
        27, surface8_bytes, u32, 0 => |s, d, len| { s.input_bytes[8] = p_u32(d, len, 0, 0); };
        28, surface9_bytes, u32, 0 => |s, d, len| { s.input_bytes[9] = p_u32(d, len, 0, 0); };
        29, surface10_bytes, u32, 0 => |s, d, len| { s.input_bytes[10] = p_u32(d, len, 0, 0); };
        30, surface11_bytes, u32, 0 => |s, d, len| { s.input_bytes[11] = p_u32(d, len, 0, 0); };
        31, surface12_bytes, u32, 0 => |s, d, len| { s.input_bytes[12] = p_u32(d, len, 0, 0); };
        32, surface13_bytes, u32, 0 => |s, d, len| { s.input_bytes[13] = p_u32(d, len, 0, 0); };
        33, surface14_bytes, u32, 0 => |s, d, len| { s.input_bytes[14] = p_u32(d, len, 0, 0); };
        37, dither, u8, 0, max 1 => |s, d, len| { s.dither = p_u8(d, len, 0, 0); };
        42, damage, u8, 0, enum { full = 0, partial = 1 }
            => |s, d, len| { s.damage = p_u8(d, len, 0, 0); };
        $($extra)*
    }
    };
}

/// `params_with` the params of a build that filters, then `$extra`.
#[cfg(feature = "filter")]
macro_rules! filter_params_with {
    ($($extra:tt)*) => {
    params_with! {
        34, layer_depth, u8, LAYER_DEPTH_DEFAULT, max LAYER_DEPTH_MAX
            => |s, d, len| { s.layer_depth = p_u8(d, len, 0, LAYER_DEPTH_DEFAULT); };
        35, mask_depth, u8, MASK_DEPTH_DEFAULT
            => |s, d, len| { s.mask_depth = p_u8(d, len, 0, MASK_DEPTH_DEFAULT); };
        36, clip_paths, u8, CLIP_PATHS_DEFAULT
            => |s, d, len| { s.clip_paths = p_u8(d, len, 0, CLIP_PATHS_DEFAULT); };
        38, filter_reach, u16, 0, max FILTER_REACH_MAX
            => |s, d, len| { s.filter_reach = p_u16(d, len, 0, 0); };
        39, filter_results, u8, 0, max vd::filter::RESULTS_MAX
            => |s, d, len| { s.filter_results = p_u8(d, len, 0, 0); };
        40, filter_bytes, u32, 0
            => |s, d, len| { s.filter_bytes = p_u32(d, len, 0, 0); };
        41, placed, u8, 0, max 1 => |s, d, len| { s.placed = p_u8(d, len, 0, 0); };
        $($extra)*
    }
    };
}

mod params_def {
    use super::*;
    #[cfg(all(feature = "filter", not(feature = "gpu")))]
    filter_params_with! {}
    #[cfg(feature = "gpu")]
    filter_params_with! {
        43, records_kb, u16, gpu::RECORDS_KB_DEFAULT
            => |s, d, len| { s.gpu_params.records_kb = p_u16(d, len, 0, gpu::RECORDS_KB_DEFAULT); };
        44, lists_kb, u16, gpu::LISTS_KB_DEFAULT
            => |s, d, len| { s.gpu_params.lists_kb = p_u16(d, len, 0, gpu::LISTS_KB_DEFAULT); };
        45, upload_kb, u16, gpu::UPLOAD_KB_DEFAULT
            => |s, d, len| { s.gpu_params.upload_kb = p_u16(d, len, 0, gpu::UPLOAD_KB_DEFAULT); };
        46, pictures, u16, gpu::PICTURES_DEFAULT
            => |s, d, len| { s.gpu_params.pictures = p_u16(d, len, 0, gpu::PICTURES_DEFAULT); };
        47, texel_layers, u8, gpu::TEXEL_LAYERS_DEFAULT
            => |s, d, len| { s.gpu_params.texel_layers = p_u8(d, len, 0, gpu::TEXEL_LAYERS_DEFAULT); };
        48, mark_layers, u8, gpu::MARK_LAYERS_DEFAULT
            => |s, d, len| { s.gpu_params.mark_layers = p_u8(d, len, 0, gpu::MARK_LAYERS_DEFAULT); };
    }
    #[cfg(all(
        any(feature = "layer", feature = "mask", feature = "clip_path"),
        not(feature = "filter")
    ))]
    params_with! {
        34, layer_depth, u8, LAYER_DEPTH_DEFAULT, max LAYER_DEPTH_MAX
            => |s, d, len| { s.layer_depth = p_u8(d, len, 0, LAYER_DEPTH_DEFAULT); };
        35, mask_depth, u8, MASK_DEPTH_DEFAULT
            => |s, d, len| { s.mask_depth = p_u8(d, len, 0, MASK_DEPTH_DEFAULT); };
        36, clip_paths, u8, CLIP_PATHS_DEFAULT
            => |s, d, len| { s.clip_paths = p_u8(d, len, 0, CLIP_PATHS_DEFAULT); };
    }
    #[cfg(not(any(feature = "layer", feature = "mask", feature = "clip_path")))]
    params_with! {}
}

/// Keep the value of `pack<i>`. One too long for its field is marked,
/// never clipped: `module_new` refuses it.
unsafe fn keep_pack(s: &mut State, i: usize, d: *const u8, len: usize) {
    let pack = &mut s.packs[i];
    if len > PACK_PARAM {
        pack.bad = true;
        return;
    }
    let mut k = 0;
    while k < len {
        pack.param[k] = *d.add(k);
        k += 1;
    }
    pack.len = len as u8;
}

fluxor_rt::module_facts! { state: State, arena: ARENA_BASE }

/// The raster inputs, as SURFACE records read them.
struct Rasters<'a> {
    inputs: &'a [Input],
    /// The display shows them itself.
    placed: bool,
}

impl Surfaces for Rasters<'_> {
    fn surface(&self, input: u8) -> Option<Texels<'_>> {
        let from = self.inputs.get(usize::from(input))?;
        let commit = from.commits();
        Some(
            from.texels()?
                .from_origin(Origin::Surface { input, commit }),
        )
    }

    fn placed(&self) -> bool {
        cfg!(feature = "placed") && self.placed
    }
}

/// Whether the display shows the raster inputs itself.
fn placed(s: &State) -> bool {
    cfg!(feature = "placed") && s.placed == 1
}

/// Bytes a pixel of the band takes: four, premultiplied, where the picture
/// may be transparent.
fn band_bpp(s: &State) -> usize {
    if placed(s) {
        GROUP_BPP
    } else {
        BAND_BPP
    }
}

/// The band over `region`, in the front of `pixels`.
fn band_over(pixels: &mut [u8], region: vd::PRect, bpp: usize) -> Option<Band<'_>> {
    if bpp == GROUP_BPP {
        Band::group(pixels, region)
    } else {
        Band::new(pixels, region)
    }
}

/// Raster inputs this instance holds: `surfaces`, or none when the display
/// shows them.
fn held_inputs(s: &State) -> usize {
    if placed(s) {
        0
    } else {
        usize::from(s.surfaces)
    }
}

/// The raster inputs held, in the heap block.
///
/// # Safety
/// `module_new` carved the table and wrote every entry.
unsafe fn inputs<'a>(s: &State) -> &'a mut [Input] {
    core::slice::from_raw_parts_mut(s.inputs, held_inputs(s))
}

/// The log's levels: what stops the module, what costs it something, and what
/// it does.
const ERROR: u8 = 1;
#[cfg(feature = "gpu")]
const WARN: u8 = 2;
#[cfg(feature = "gpu")]
const INFO: u8 = 3;

unsafe fn log(sys: &SyscallTable, level: u8, msg: &[u8]) {
    dev_log(sys, level, msg.as_ptr(), msg.len());
}

/// One diagnostic line, built from parts.
struct Line {
    buf: [u8; 128],
    n: usize,
}

impl Line {
    const fn new() -> Self {
        Line {
            buf: [0; 128],
            n: 0,
        }
    }

    fn put(&mut self, bytes: &[u8]) -> &mut Self {
        for &b in bytes {
            if self.n < self.buf.len() {
                self.buf[self.n] = b;
                self.n += 1;
            }
        }
        self
    }

    fn dec(&mut self, n: u32) -> &mut Self {
        let mut digits = [0u8; 10];
        // SAFETY: ten bytes hold any u32.
        let len = unsafe { fmt_u32_raw(digits.as_mut_ptr(), n) };
        self.put(&digits[..len.min(digits.len())])
    }

    unsafe fn log(&self, sys: &SyscallTable, level: u8) {
        dev_log(sys, level, self.buf.as_ptr(), self.n);
    }
}

/// What a painter lacks for the operations its limits admit, as a
/// refusal names it: the memory and the param or band that sizes it.
fn short_text(short: Short) -> &'static [u8] {
    // A chain of comparisons, not a `match`: a table of slices would be
    // addresses in `.rodata`, which no PIC image may hold.
    if short == Short::Layers {
        b"the group buffers: layer_depth above 0 holds the band to the pixels a level has"
    } else if short == Short::Masks {
        b"the mask buffers: mask_depth above 0 holds the band to the pixels a level has"
    } else if short == Short::ClipPaths {
        b"the clip-path masks: clip_paths above 0 holds the band to the pixels a level has"
    } else if short == Short::Paints {
        b"the paint slots: one of gradient_stops stops a SAVE level"
    } else if short == Short::Stack {
        b"the SAVE stack: max_depth levels and layer_depth more"
    } else if short == Short::Filters {
        b"the filter images: filter_bytes"
    } else if short == Short::Ops {
        b"the operations: the limits admit one this build does not draw"
    } else {
        b"the rounded-clip list: max_depth"
    }
}

/// The widest stream drawn: `width`, or as much of it as a band one row
/// high holds.
fn widest(s: &State) -> u16 {
    (s.band_bytes / band_bpp(s) as u32).min(u32::from(s.width)) as u16
}

/// The limits the stream is held to: the manifest's facts for this build
/// and the instance's params.
fn limits(s: &State) -> vd::Limits {
    let widest = widest(s);
    // An instance with no filter result slot admits no filter.
    let ops = if s.filter_results == 0 {
        OPS & !vd::OP_FILTER
    } else {
        OPS
    };
    vd::Limits {
        ops,
        pixmap_formats: (1 << vd::PIXMAP_RGBA8) | (1 << vd::PIXMAP_RGB565),
        glyph_formats: (1 << vd::GLYPH_A1)
            | (1 << vd::GLYPH_A8)
            | (1 << vd::GLYPH_PICTURE)
            | (1 << vd::GLYPH_RGBA8),
        max_width: widest,
        max_height: s.height,
        max_depth: MAX_DEPTH as u8,
        max_resources: s.max_resources,
        resource_bytes: s.resource_bytes,
        frame_bytes: s.frame_bytes,
        band_rows: 0,
        damage_full: s.damage == 0,
        surfaces: s.surfaces,
        path_commands: PATH_COMMANDS,
        path_edges: PATH_EDGES,
        layer_depth: s.layer_depth,
        mask_depth: s.mask_depth,
        clip_paths: s.clip_paths,
        gradient_stops: GRADIENT_STOPS,
        filter_reach: s.filter_reach,
        filter_results: s.filter_results,
    }
}

/// One diagnostic for a refused stream: the fault and where it was.
unsafe fn log_fault(sys: &SyscallTable, fault: vd::Fault, offset: u64) {
    Line::new()
        .put(b"[draw_raster] stream refused: ")
        .put(raster::fault_text(fault))
        .put(b" at byte ")
        .dec(offset.min(u64::from(u32::MAX)) as u32)
        .log(sys, ERROR);
}

/// `n` rounded up to the alignment every part of the heap block starts on.
const fn aligned(n: usize) -> usize {
    (n + 7) & !7
}

/// The parts of the heap block, carved in one order: with a null block
/// the carve measures, with the real one it places.
struct Carve {
    block: *mut u8,
    at: usize,
}

impl Carve {
    /// The next `len` bytes, at an eight-byte boundary.
    unsafe fn take(&mut self, len: usize) -> *mut u8 {
        let p = if self.block.is_null() {
            core::ptr::null_mut()
        } else {
            self.block.add(self.at)
        };
        self.at += aligned(len);
        p
    }
}

/// Carve the heap block the params size out of `block`: the tables first,
/// then the byte buffers. With a null `block`, measures it. The two buffers
/// of each raster input are left in `bufs`.
unsafe fn carve(s: &mut State, block: *mut u8, bufs: &mut [[*mut u8; 2]; INPUTS_MAX]) -> usize {
    let mut c = Carve { block, at: 0 };
    let ids = usize::from(s.max_resources);
    s.inputs = c
        .take(held_inputs(s) * core::mem::size_of::<Input>())
        .cast();
    s.resources = c.take(ids * core::mem::size_of::<vd::Resource>()).cast();
    s.slots = c.take(ids * core::mem::size_of::<Slot>()).cast();
    s.cells = c.take(s.path_bytes as usize + PATH_BYTES_MORE).cast();
    s.carry = c.take(s.record_bytes as usize);
    s.frames = [
        c.take(s.frame_bytes as usize),
        c.take(s.frame_bytes as usize),
    ];
    s.arena = c.take(s.resource_bytes as usize);
    s.band = c.take(s.band_bytes as usize);
    s.row = c.take(usize::from(s.width) * 4);
    carve_buffers(s, &mut c);
    for (i, pair) in bufs.iter_mut().enumerate().take(held_inputs(s)) {
        let cap = s.input_bytes[i] as usize;
        *pair = [c.take(cap), c.take(cap)];
    }
    s.pack_heap = c.take(s.pack_bytes as usize);
    #[cfg(feature = "gpu")]
    gpu::carve(s, &mut c);
    c.at
}

/// The group, mask and clip-path buffers: `level_pixels` of the band a
/// level, `BUFFER_PIXELS` of it what each term of the variant's
/// `heap_per_param` pays and the rest `filter_bytes`; then the filter's
/// program and images.
#[cfg(any(feature = "layer", feature = "mask", feature = "clip_path"))]
unsafe fn carve_buffers(s: &mut State, c: &mut Carve) {
    let level = s.level_pixels as usize;
    s.layers = c.take(usize::from(s.layer_depth) * level * GROUP_BPP);
    s.masks = c.take(usize::from(s.mask_depth) * level);
    s.clip_masks = c.take(usize::from(s.clip_paths) * level);
    s.filters = c.take(filter_part(s));
}

/// The band a filtering instance draws: the widest stream's width, and
/// the rows of it `band_bytes` holds.
fn filter_band(s: &State) -> (u16, u16) {
    let widest = widest(s);
    let rows = (s.band_bytes as usize / band_bpp(s))
        .checked_div(usize::from(widest))
        .unwrap_or(0)
        .min(usize::from(u16::MAX)) as u16;
    (widest, rows)
}

/// Pixels of the filtering band widened by `filter_reach` on every side.
#[cfg(any(feature = "layer", feature = "mask", feature = "clip_path"))]
fn widened_pixels(s: &State) -> usize {
    let (w, rows) = filter_band(s);
    let grow = 2 * usize::from(s.filter_reach);
    (usize::from(w) + grow) * (usize::from(rows) + grow)
}

/// Bytes of the filter's program and images; none while filters are not
/// admitted.
#[cfg(any(feature = "layer", feature = "mask", feature = "clip_path"))]
fn filter_part(s: &State) -> usize {
    let (w, rows) = filter_band(s);
    Painter::filter_bytes(&limits(s), w, rows)
}

/// The heap a filtering instance needs beyond its levels of
/// `BUFFER_PIXELS`: each level's widening, the program and the images.
#[cfg(any(feature = "layer", feature = "mask", feature = "clip_path"))]
fn filter_needs(s: &State) -> usize {
    let filters = filter_part(s);
    if filters == 0 {
        return 0;
    }
    let per_pixel = usize::from(s.layer_depth) * GROUP_BPP
        + usize::from(s.mask_depth)
        + usize::from(s.clip_paths);
    let wider = (s.level_pixels as usize).saturating_sub(BUFFER_PIXELS);
    per_pixel * wider + filters
}

#[cfg(not(any(feature = "layer", feature = "mask", feature = "clip_path")))]
fn filter_needs(_s: &State) -> usize {
    0
}

/// The size of a buffer level, and the band rows while filters are
/// admitted.
#[cfg(any(feature = "layer", feature = "mask", feature = "clip_path"))]
fn set_levels(s: &mut State) {
    s.level_pixels = BUFFER_PIXELS as u32;
    s.filter_rows = 0;
    if limits(s).ops & vd::OP_FILTER != 0 {
        s.filter_rows = filter_band(s).1;
        let wide = u32::try_from(widened_pixels(s)).unwrap_or(u32::MAX);
        s.level_pixels = s.level_pixels.max(wide);
    }
}

#[cfg(not(any(feature = "layer", feature = "mask", feature = "clip_path")))]
fn set_levels(_s: &mut State) {}

/// A build without groups, masks and clip paths lends the painter no buffer.
#[cfg(not(any(feature = "layer", feature = "mask", feature = "clip_path")))]
unsafe fn carve_buffers(_s: &mut State, _c: &mut Carve) {}

/// The painter over the instance's SAVE stack, rounded clips and PAINT
/// slots, the path cells and (in the default build) the band buffers,
/// admitted against `limits` for a band of `band_bytes`: or what it lacks.
///
/// # Safety
/// `carve` placed the heap parts; they and the state live, unmoved, as
/// long as the instance.
unsafe fn painter(s: &mut State, limits: &vd::Limits) -> Result<Painter<'static, OPS>, Short> {
    let me = s as *mut State;
    // Every band drawn is `band_bytes` over the bytes of a pixel or fewer,
    // whatever its width: admitted as one row of that many.
    // While filters are admitted the band is held to the widest stream's
    // rows (`filter_band`), so its widening is bounded.
    let band_pixels = (s.band_bytes as usize / band_bpp(s)).min(usize::from(u16::MAX)) as u16;
    let (w, rows) = if s.filter_rows != 0 {
        filter_band(s)
    } else {
        (band_pixels, 1)
    };
    let painter = Painter::admitting(&mut (*me).stack, &mut (*me).clips)
        .with_paths(core::slice::from_raw_parts_mut(
            s.cells,
            (s.path_bytes as usize + PATH_BYTES_MORE) / 4,
        ))
        .with_paints(&mut (*me).paints);
    let painter = lend_buffers(s, painter).admit(limits, w, rows)?;
    #[cfg(feature = "gpu")]
    let painter = painter.with_parts(limits)?;
    Ok(painter)
}

/// The painter lent the band buffers `carve_buffers` placed.
#[cfg(any(feature = "layer", feature = "mask", feature = "clip_path"))]
unsafe fn lend_buffers(s: &State, painter: Painter<'static, OPS>) -> Painter<'static, OPS> {
    let part = |p: *mut u8, levels: u8, each: usize| -> &'static mut [u8] {
        if levels == 0 {
            &mut []
        } else {
            core::slice::from_raw_parts_mut(p, usize::from(levels) * each)
        }
    };
    let level = s.level_pixels as usize;
    let filters = filter_part(s);
    painter
        .with_layers(part(s.layers, s.layer_depth, level * GROUP_BPP))
        .with_masks(part(s.masks, s.mask_depth, level))
        .with_clip_paths(part(s.clip_masks, s.clip_paths, level))
        .with_filters(part(s.filters, 1, filters))
}

#[cfg(not(any(feature = "layer", feature = "mask", feature = "clip_path")))]
unsafe fn lend_buffers(_s: &State, painter: Painter<'static, OPS>) -> Painter<'static, OPS> {
    painter
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes, `syscalls` the kernel's syscall table, and `params`
/// the config TLV blob of `params_len` bytes (may be null when it is empty).
#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
#[link_section = ".text.module_new"]
pub unsafe extern "C" fn module_new(
    in_chan: i32,
    out_chan: i32,
    ctrl_chan: i32,
    params: *const u8,
    params_len: usize,
    state: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    if syscalls.is_null() || state.is_null() {
        return abi::answer::INVALID;
    }
    if state_size < core::mem::size_of::<State>() {
        return abi::answer::NO_MEMORY;
    }
    core::ptr::write_bytes(state, 0, core::mem::size_of::<State>());
    let me = state as *mut State;
    let s = &mut *me;
    // Zeroed bytes are not `None` for an option whose niche is a flag.
    core::ptr::write(&raw mut s.ingest, None);
    core::ptr::write(&raw mut s.painter, None);
    #[cfg(feature = "gpu")]
    core::ptr::write(&raw mut s.gpu, None);
    s.syscalls = syscalls as *const SyscallTable;
    let sys = &*s.syscalls;
    if !params.is_null() && params_len > 0 {
        params_def::parse_tlv(s, params, params_len);
    } else {
        params_def::set_defaults(s);
    }
    s.draw = in_chan;
    s.pixels = out_chan;
    s.fs_handle = -1;
    // A band is at least one row of the widest stream.
    let widest = widest(s);
    let refuse: Option<&[u8]> = if s.draw < 0 || s.pixels < 0 {
        Some(b"[draw_raster] refusing to construct: `draw` and `pixels` must be wired")
    } else if s.format >= vr::FORMAT_COUNT {
        Some(b"[draw_raster] refusing to construct: format is rgb565 or rgba8")
    } else if widest == 0 || s.height == 0 {
        Some(b"[draw_raster] refusing to construct: width, height and band_bytes must be non-zero")
    } else if s.frame_bytes == 0 || (s.record_bytes as usize) < vd::HEADER + vd::BORDER_LEN {
        Some(b"[draw_raster] refusing to construct: frame_bytes must be non-zero and record_bytes at least 84")
    } else if (s.path_bytes as usize) < 4 * usize::from(widest).max(Painter::STROKE_CELLS) {
        Some(b"[draw_raster] refusing to construct: path_bytes must hold a row and 129 cells, four bytes a pixel")
    } else if usize::from(s.surfaces) > INPUTS_MAX {
        Some(b"[draw_raster] refusing to construct: surfaces is at most 15")
    } else if s.max_resources == 0 {
        Some(b"[draw_raster] refusing to construct: max_resources must be non-zero")
    } else if s.packs.iter().any(|p| p.bad) {
        Some(b"[draw_raster] refusing to construct: a pack param is longer than 255 bytes")
    } else if usize::from(s.layer_depth) > LAYER_DEPTH_MAX || s.mask_depth > s.layer_depth {
        Some(b"[draw_raster] refusing to construct: layer_depth is at most 8 and mask_depth at most layer_depth")
    } else if s.dither > 1 {
        Some(b"[draw_raster] refusing to construct: dither is 0 or 1")
    } else if s.filter_results > vd::filter::RESULTS_MAX
        || (s.filter_results != 0 && s.layer_depth == 0)
    {
        Some(b"[draw_raster] refusing to construct: filter_results is at most 8, and a filter needs a layer_depth")
    } else if s.damage > 1 || (s.damage == 1 && held_inputs(s) != 0) {
        // An input's commit draws the box around its SURFACE records again
        // from the retained frame, which then has to be all of the picture.
        Some(b"[draw_raster] refusing to construct: damage is full or partial, and partial takes no surfaces but placed ones")
    } else {
        placed_refusal(s, sys).or(gpu_refusal(s, sys, ctrl_chan))
    };
    if let Some(m) = refuse {
        log(sys, ERROR, m);
        return abi::answer::INVALID;
    }
    set_levels(s);
    let needs = filter_needs(s);
    if needs > s.filter_bytes as usize {
        Line::new()
            .put(b"[draw_raster] refusing to construct: filter_bytes must be at least ")
            .dec(u32::try_from(needs).unwrap_or(u32::MAX))
            .log(sys, ERROR);
        return abi::answer::INVALID;
    }
    // Every input below `surfaces` holds a surface; none above it is wired.
    // With `placed`, no input is held or wired.
    for i in 0..INPUTS_MAX {
        let below = i < held_inputs(s);
        let wired = dev_channel_port(sys, 0, 1 + i as u8) >= 0;
        if placed(s) && (wired || s.input_bytes[i] != 0) {
            Line::new()
                .put(b"[draw_raster] refusing to construct: surface")
                .dec(i as u32)
                .put(if wired {
                    b" is wired but placed is 1: wire its producer to the display".as_slice()
                } else {
                    b"_bytes is set but placed is 1: the display holds the surfaces".as_slice()
                })
                .log(sys, ERROR);
            return abi::answer::INVALID;
        }
        if below && s.input_bytes[i] == 0 {
            Line::new()
                .put(b"[draw_raster] refusing to construct: surface")
                .dec(i as u32)
                .put(b"_bytes is 0 but surfaces is ")
                .dec(u32::from(s.surfaces))
                .log(sys, ERROR);
            return abi::answer::INVALID;
        }
        if !below && wired {
            Line::new()
                .put(b"[draw_raster] refusing to construct: surface")
                .dec(i as u32)
                .put(b" is wired but surfaces is ")
                .dec(u32::from(s.surfaces))
                .log(sys, ERROR);
            return abi::answer::INVALID;
        }
    }
    // The byte strings RES_REF records resolve against: each `pack` param
    // names an asset of this instance, read in place where the node image
    // keeps it readable, else read once into `pack_bytes` of the heap.
    let mut from_heap: u32 = 0;
    for i in 0..PACKS {
        let pack = &mut s.packs[i];
        let len = usize::from(pack.len);
        if len == 0 {
            continue;
        }
        let param = pack.param;
        let open = asset::open(sys, &param[..len]);
        let source = match open {
            Ok(Asset::InPlace(bytes)) => {
                pack.ptr = bytes.as_ptr();
                pack.bytes = bytes.len() as u32;
                PACK_IN_PLACE
            }
            Ok(Asset::Program(slot)) => {
                pack.slot = slot;
                pack.bytes = asset::size(sys, slot).unwrap_or(u32::MAX);
                from_heap = from_heap.saturating_add(pack.bytes);
                PACK_PROGRAM
            }
            Ok(Asset::Fs(_)) => PACK_FS,
            Err(_) => PACK_NONE,
        };
        pack.source = source;
        if source == PACK_NONE || (source == PACK_FS && s.pack_bytes == 0) {
            Line::new()
                .put(b"[draw_raster] refusing to construct: pack")
                .dec(i as u32)
                .put(if source == PACK_NONE {
                    b" names no asset of the instance".as_slice()
                } else {
                    b" is a file: pack_bytes must hold the packs read from programs and files"
                        .as_slice()
                })
                .log(sys, ERROR);
            return abi::answer::INVALID;
        }
    }
    if from_heap > s.pack_bytes {
        Line::new()
            .put(b"[draw_raster] refusing to construct: the packs read from programs take ")
            .dec(from_heap)
            .put(b" bytes, more than pack_bytes")
            .log(sys, ERROR);
        return abi::answer::INVALID;
    }
    let mut bufs = [[core::ptr::null_mut(); 2]; INPUTS_MAX];
    let total = carve(s, core::ptr::null_mut(), &mut bufs);
    let Ok(total32) = u32::try_from(total) else {
        return abi::answer::NO_MEMORY;
    };
    let block = (sys.heap_alloc)(total32);
    if block.is_null() {
        log(
            sys,
            ERROR,
            b"[draw_raster] refusing to construct: the heap cannot hold the buffers the params size \
              (heap.arena_bytes below what heap_per_param sizes)",
        );
        return abi::answer::NO_MEMORY;
    }
    core::ptr::write_bytes(block, 0, total);
    carve(s, block, &mut bufs);
    // The painter, held to every operation the build admits at the
    // instance's facts: a buffer the params leave short is refused here,
    // never met by a record.
    let limits = limits(s);
    match painter(s, &limits) {
        Ok(p) => core::ptr::write(&raw mut s.painter, Some(p)),
        Err(short) => {
            Line::new()
                .put(b"[draw_raster] refusing to construct: short of ")
                .put(short_text(short))
                .log(sys, ERROR);
            return abi::answer::INVALID;
        }
    }
    for (i, buffers) in bufs.iter().enumerate().take(held_inputs(s)) {
        let chan = dev_channel_port(sys, 0, 1 + i as u8);
        core::ptr::write(
            s.inputs.add(i),
            Input::new(chan, *buffers, s.input_bytes[i] as usize),
        );
    }
    #[cfg(feature = "gpu")]
    if !gpu::build(s, ctrl_chan) {
        log(
            sys,
            ERROR,
            b"[draw_raster] refusing to construct: the GPU's tables cannot be made",
        );
        return abi::answer::INVALID;
    }
    // Every pack read from a program or a file arrives over the first
    // steps; a pack held in place is ready now.
    s.loading = 0;
    if s.packs.iter().all(|p| p.source < PACK_PROGRAM) {
        s.loading = PACKS as u8;
        build(s);
    }
    0
}

/// Read the packs the target does not keep in place into the heap, a slice
/// a step: whether every pack is held. A pack that cannot be read, or that
/// does not fit `pack_bytes`, is the answer.
unsafe fn load(s: &mut State) -> Result<bool, i32> {
    let sys = &*s.syscalls;
    let mut budget = PACK_BYTES_PER_STEP;
    while usize::from(s.loading) < PACKS {
        let i = usize::from(s.loading);
        let source = s.packs[i].source;
        if source < PACK_PROGRAM {
            s.loading += 1;
            continue;
        }
        if budget == 0 {
            // This step's slice is read: the next follows next pass.
            dev_wake_self(sys);
            return Ok(false);
        }
        let room = (s.pack_bytes - s.pack_used) as usize;
        let at = s.pack_heap.add(s.pack_used as usize);
        let pack = &mut s.packs[i];
        let got = if source == PACK_PROGRAM {
            if pack.read >= pack.bytes {
                0
            } else {
                let want = ((pack.bytes - pack.read) as usize).min(budget).min(room);
                if want == 0 {
                    return Err(abi::answer::NO_MEMORY);
                }
                let out = core::slice::from_raw_parts_mut(at, want);
                let n = asset::read(sys, pack.slot, pack.read, out);
                if n <= 0 {
                    // Short of the size the kernel stated.
                    return Err(if n < 0 { n } else { abi::answer::IO_FAILED });
                }
                n as usize
            }
        } else {
            if s.fs_handle < 0 {
                let mut path = pack.param;
                let rc = (sys.provider_call)(
                    -1,
                    fs::OPEN,
                    path.as_mut_ptr(),
                    usize::from(pack.len),
                    core::ptr::null_mut(),
                    0,
                );
                if rc == abi::answer::RETRY || rc == abi::answer::IN_PROGRESS {
                    return Ok(false);
                }
                if rc < 0 {
                    return Err(rc);
                }
                s.fs_handle = rc;
            }
            // With no room left one byte is asked for: a file that ends
            // here fits, one that goes on does not.
            let mut probe = 0u8;
            let want = budget.min(room);
            let (out, out_len) = if want == 0 {
                (&raw mut probe, 1)
            } else {
                (at, want)
            };
            let r = (sys.provider_call)(
                s.fs_handle,
                fs::READ,
                core::ptr::null_mut(),
                0,
                out,
                out_len,
            );
            if r == abi::answer::RETRY {
                return Ok(false);
            }
            if r < 0 || r as usize > out_len {
                return Err(if r < 0 { r } else { abi::answer::INVALID });
            }
            if r == 0 {
                let _ = (sys.provider_call)(
                    s.fs_handle,
                    fs::CLOSE,
                    core::ptr::null_mut(),
                    0,
                    core::ptr::null_mut(),
                    0,
                );
                s.fs_handle = -1;
                pack.bytes = pack.read;
            } else if want == 0 {
                return Err(abi::answer::NO_MEMORY);
            }
            r as usize
        };
        if got == 0 {
            // The pack is whole: its bytes are the last `read` of the heap.
            pack.ptr = s.pack_heap.add((s.pack_used - pack.read) as usize);
            s.loading += 1;
            continue;
        }
        pack.read += got as u32;
        s.pack_used += got as u32;
        budget -= got;
    }
    Ok(true)
}

/// Build the reader over the carved heap, with every pack held: from here
/// the instance takes its stream.
unsafe fn build(s: &mut State) {
    let me = s as *mut State;
    let held_table = (&raw mut s.held).cast::<Held<'static>>();
    let mut held = 0usize;
    for pack in s.packs.iter() {
        if pack.source == PACK_NONE {
            continue;
        }
        let bytes = core::slice::from_raw_parts(pack.ptr, pack.bytes as usize);
        core::ptr::write(held_table.add(held), Held::new(bytes));
        held += 1;
    }
    let limits = limits(s);
    let ids = usize::from(s.max_resources);
    // SAFETY: each slice is a distinct part of this instance's state or
    // heap block, both of which live, unmoved, as long as the instance; the
    // state was zeroed at construction, and each table is filled before it
    // is read. The held byte strings are in the node image or in the heap.
    let sequence = vd::Sequence::with_ops(
        limits,
        core::slice::from_raw_parts_mut(s.resources, ids),
        &mut (*me).saves,
    );
    let store = Store::new(
        core::slice::from_raw_parts_mut(s.slots, ids),
        core::slice::from_raw_parts_mut(s.arena, s.resource_bytes as usize),
        core::slice::from_raw_parts_mut(held_table, held),
    );
    core::ptr::write(
        &raw mut s.ingest,
        Some(Ingest::new(
            sequence,
            store,
            core::slice::from_raw_parts_mut(s.carry, s.record_bytes as usize),
            [
                core::slice::from_raw_parts_mut(s.frames[0], s.frame_bytes as usize),
                core::slice::from_raw_parts_mut(s.frames[1], s.frame_bytes as usize),
            ],
            Index::new(&mut (*me).index),
        )),
    );
}

/// Why `placed` and the `placement` port do not go together as the graph
/// has them, when they do not. Finds the port.
#[cfg(feature = "placed")]
unsafe fn placed_refusal(s: &mut State, sys: &SyscallTable) -> Option<&'static [u8]> {
    s.placement = dev_channel_port(sys, 1, 1);
    s.under = Layers::NONE;
    if s.placed > 1 {
        Some(b"[draw_raster] refusing to construct: placed is 0 or 1")
    } else if s.placed == 0 {
        if s.placement >= 0 {
            Some(b"[draw_raster] refusing to construct: `placement` is wired but placed is 0")
        } else {
            None
        }
    } else if s.format != vr::FORMAT_RGBA8 {
        Some(b"[draw_raster] refusing to construct: placed needs format rgba8, whose alpha the display shows its layers through")
    } else if s.surfaces != 0 && s.placement < 0 {
        Some(b"[draw_raster] refusing to construct: placed with surfaces needs `placement` wired to the display")
    } else {
        None
    }
}

#[cfg(not(feature = "placed"))]
unsafe fn placed_refusal(_s: &mut State, _sys: &SyscallTable) -> Option<&'static [u8]> {
    None
}

/// Why the `gpu` build does not take the graph as it is, when it does not.
#[cfg(feature = "gpu")]
unsafe fn gpu_refusal(s: &State, sys: &SyscallTable, outcomes: i32) -> Option<&'static [u8]> {
    if outcomes < 0 || dev_channel_port(sys, 1, gpu::COMMANDS_PORT) < 0 {
        Some(b"[draw_raster] refusing to construct: `commands` and `outcomes` must be wired to a GPU provider")
    } else if s.format != vr::FORMAT_RGBA8 {
        Some(b"[draw_raster] refusing to construct: the gpu build draws format rgba8")
    } else if s.damage != 0 {
        Some(b"[draw_raster] refusing to construct: the gpu build takes damage full")
    } else {
        s.gpu_params.refusal()
    }
}

#[cfg(not(feature = "gpu"))]
unsafe fn gpu_refusal(_s: &State, _sys: &SyscallTable, _ctrl: i32) -> Option<&'static [u8]> {
    None
}

/// The layers under the retained frame on a picture of `surface`, or none for
/// a picture with nothing on it. An input named where no layer can stand for
/// it is logged.
#[cfg(feature = "placed")]
unsafe fn under(s: &mut State, (w, h): (u16, u16), black: bool) -> Layers {
    let layers = match (s.ingest.as_ref(), s.painter.as_mut(), black) {
        (Some(ingest), Some(painter), false) => {
            ingest.frame().map_or(Layers::NONE, |(frame, _)| {
                raster::layers(frame, painter, w, h)
            })
        }
        _ => Layers::NONE,
    };
    if layers.unplaced & !s.unplaced != 0 {
        let sys = &*s.syscalls;
        Line::new()
            .put(b"[draw_raster] surface")
            .dec(layers.unplaced.trailing_zeros())
            .put(b" is not shown: no layer stands inside a group or under a turned matrix")
            .log(sys, ERROR);
    }
    s.unplaced = layers.unplaced;
    layers
}

/// Take the layers under the frame the job is about to send. Its set goes out
/// ahead of its first band.
#[cfg(feature = "placed")]
unsafe fn place(s: &mut State, black: bool) {
    if s.placement < 0 {
        return;
    }
    let surface = s.job.surface;
    s.under = under(s, surface, black);
    s.job.send = SEND_LAYERS;
}

#[cfg(not(feature = "placed"))]
unsafe fn place(_s: &mut State, _black: bool) {}

/// Records of the set that says `layers`: one that places nothing has one too.
#[cfg(feature = "placed")]
fn set_len(layers: &Layers) -> usize {
    layers.as_slice().len().max(1)
}

/// Record `at` of the set that says `layers` lie under a picture of `surface`.
#[cfg(feature = "placed")]
fn set_record(
    (surface_w, surface_h): (u16, u16),
    layers: &Layers,
    at: usize,
) -> [u8; vp::RECORD_SIZE] {
    vp::encode(&Placement {
        surface_w,
        surface_h,
        last: at + 1 >= set_len(layers),
        layer: layers.as_slice().get(at).copied(),
    })
}

/// Send what is left of the frame's set of layers: whether all of it is
/// out.
#[cfg(feature = "placed")]
unsafe fn send_layers(s: &mut State) -> bool {
    let sys = &*s.syscalls;
    loop {
        let at = usize::from(s.job.placed);
        if at >= set_len(&s.under) {
            return true;
        }
        let record = set_record(s.job.surface, &s.under, at);
        if (sys.channel_write)(s.placement, record.as_ptr(), record.len()) != record.len() as i32 {
            return false;
        }
        s.job.placed += 1;
    }
}

/// Begin sending `region` of a `surface`-sized picture.
fn start(job: &mut Job, surface: (u16, u16), region: vd::PRect, black: bool) {
    *job = Job {
        active: true,
        black,
        surface,
        region,
        band: vd::PRect {
            x: region.x,
            y: region.y,
            w: region.w,
            h: 0,
        },
        send: SEND_NONE,
        row: 0,
        row_len: 0,
        row_sent: 0,
        #[cfg(feature = "placed")]
        placed: 0,
    };
}

/// Have `region` of a `surface`-sized picture shown: of the retained frame,
/// or black.
#[cfg(not(feature = "gpu"))]
unsafe fn show(s: &mut State, surface: (u16, u16), region: vd::PRect, black: bool) {
    start(&mut s.job, surface, region, black);
    place(s, black);
}

#[cfg(feature = "gpu")]
unsafe fn show(s: &mut State, surface: (u16, u16), region: vd::PRect, black: bool) {
    gpu::want(s, surface, region, black);
}

/// Move the frame being sent forward: finish sending the band in hand,
/// then draw the next. At most one band is drawn. Whether anything moved.
unsafe fn run_job(s: &mut State) -> bool {
    let sys = &*s.syscalls;
    let bpp = band_bpp(s);
    let rasters = Rasters {
        inputs: inputs(s),
        placed: placed(s),
    };
    let filter_rows = s.filter_rows;
    let mut moved = false;
    let mut drawn = false;
    #[cfg(feature = "placed")]
    if s.job.send == SEND_LAYERS {
        if !send_layers(s) {
            return false;
        }
        s.job.send = SEND_NONE;
        moved = true;
    }
    loop {
        let job = &mut s.job;
        let region_end = u32::from(job.region.y) + u32::from(job.region.h);
        match job.send {
            SEND_NONE => {
                let y = u32::from(job.band.y) + u32::from(job.band.h);
                if y >= region_end {
                    job.active = false;
                    s.shown = Some(job.surface);
                    return true;
                }
                if drawn {
                    return moved;
                }
                let fit = (s.band_bytes as usize)
                    .checked_div(usize::from(job.region.w) * bpp)
                    .unwrap_or(0);
                let mut rows = (fit as u32).min(region_end - y);
                if filter_rows != 0 {
                    rows = rows.min(u32::from(filter_rows));
                }
                if rows == 0 {
                    // No band of this width fits: nothing can be sent.
                    job.active = false;
                    return true;
                }
                job.band = vd::PRect {
                    x: job.region.x,
                    y: y as u16,
                    w: job.region.w,
                    h: rows as u16,
                };
                let pixels = core::slice::from_raw_parts_mut(s.band, s.band_bytes as usize);
                let Some(mut band) = band_over(pixels, job.band, bpp) else {
                    job.active = false;
                    return true;
                };
                let retained = match (s.ingest.as_ref(), job.black) {
                    (Some(ingest), false) => ingest.frame().map(|f| (f, ingest.store())),
                    _ => None,
                };
                // A band the frame's first operation paints whole needs no
                // black under it.
                let painted = retained.is_some_and(|((_, index), _)| {
                    index
                        .backdrop()
                        .is_some_and(|d| raster::intersect(d, job.band) == Some(job.band))
                });
                if !painted {
                    band.clear();
                }
                if let (Some(((frame, index), store)), Some(painter)) =
                    (retained, s.painter.as_mut())
                {
                    raster::replay(frame, index, painter, &mut band, store, &rasters);
                }
                job.send = SEND_HEADER;
                job.row = 0;
                drawn = true;
                moved = true;
            }
            SEND_HEADER => {
                let last = u32::from(job.band.y) + u32::from(job.band.h) >= region_end;
                let header = vr::Header {
                    surface_w: job.surface.0,
                    surface_h: job.surface.1,
                    format: s.format,
                    flags: FLAG_DAMAGE | if last { FLAG_LAST } else { 0 },
                    x: job.band.x,
                    y: job.band.y,
                    w: job.band.w,
                    h: job.band.h,
                };
                let Ok(bytes) = header.encode() else {
                    job.active = false;
                    return true;
                };
                if (sys.channel_write)(s.pixels, bytes.as_ptr(), bytes.len()) != bytes.len() as i32
                {
                    return moved;
                }
                job.send = SEND_ROWS;
                job.row_len = 0;
                moved = true;
            }
            _ => {
                if job.row_len == 0 {
                    if job.row >= job.band.h {
                        job.send = SEND_NONE;
                        continue;
                    }
                    let pixels = core::slice::from_raw_parts_mut(s.band, s.band_bytes as usize);
                    let out = core::slice::from_raw_parts_mut(s.row, usize::from(s.width) * 4);
                    let py = i32::from(job.band.y) + i32::from(job.row);
                    let len = band_over(pixels, job.band, bpp).and_then(|mut band| {
                        band.set_dither(s.dither == 1);
                        if s.format == vr::FORMAT_RGBA8 {
                            band.row_rgba8(py, out)
                        } else {
                            band.row_rgb565(py, out)
                        }
                    });
                    let Some(len) = len else {
                        job.active = false;
                        return true;
                    };
                    job.row_len = len;
                    job.row_sent = 0;
                }
                let room = dev_channel_writable(sys, s.pixels);
                if room <= 0 {
                    return moved;
                }
                let n = (job.row_len - job.row_sent).min(room as usize);
                if (sys.channel_write)(s.pixels, s.row.add(job.row_sent), n) != n as i32 {
                    return moved;
                }
                job.row_sent += n;
                moved = true;
                if job.row_sent == job.row_len {
                    job.row_len = 0;
                    job.row += 1;
                }
            }
        }
    }
}

/// The box `frame`'s first record says it repaints.
fn damage(frame: &[u8]) -> Option<vd::PRect> {
    match vd::parse_for::<OPS>(frame, frame.len()) {
        vd::Parse::Record {
            record: vd::Record::Frame { damage, .. },
            ..
        } => Some(damage),
        _ => None,
    }
}

/// With nothing being sent: show the raster frames that are ready, redraw
/// what they changed, or take records from `draw` until a frame commits.
/// Whether a frame was started.
unsafe fn idle(s: &mut State) -> bool {
    let sys = &*s.syscalls;
    for (i, input) in inputs(s).iter_mut().enumerate() {
        if input.ready {
            input.commit();
            s.stale |= 1 << i;
        }
    }
    let (Some(ingest), Some(painter)) = (s.ingest.as_mut(), s.painter.as_mut()) else {
        return false;
    };
    // No stream is taken until every held byte string has its digest.
    if !ingest.prepare(HASH_BYTES_PER_STEP) {
        dev_wake_self(sys);
        return false;
    }
    if s.stale != 0 {
        let stale = core::mem::take(&mut s.stale);
        let (width, height) = ingest.extent();
        if let Some((frame, _)) = ingest.frame() {
            if let Some(region) = raster::surface_reach(frame, painter, stale, width, height) {
                show(s, (width, height), region, false);
                return true;
            }
        }
    }
    let space = ingest.space();
    if !space.is_empty() {
        let n = (sys.channel_read)(s.draw, space.as_mut_ptr(), space.len());
        if n > 0 {
            ingest.filled(n as usize);
        }
    }
    loop {
        match ingest.advance() {
            Event::NeedMore => return false,
            Event::Ended => {}
            Event::Faulted { fault, offset } => log_fault(sys, fault, offset),
            Event::Opened => {
                s.begun = false;
                // The retained frame is gone: what was shown goes black,
                // or transparent over no layer.
                if let Some((w, h)) = s.shown.take() {
                    let whole = vd::PRect { x: 0, y: 0, w, h };
                    show(s, (w, h), whole, true);
                    return true;
                }
            }
            Event::Committed => {
                ingest.present(painter);
                s.stale = 0;
                let (w, h) = ingest.extent();
                let whole = vd::PRect { x: 0, y: 0, w, h };
                // A box is drawn over what the consumer holds: the frame
                // before it, of the same stream.
                let region = match ingest.frame() {
                    Some((frame, _)) if s.begun => damage(frame).unwrap_or(whole),
                    _ => whole,
                };
                s.begun = true;
                show(s, (w, h), region, false);
                return true;
            }
        }
    }
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the instance block this module's
/// `module_new` initialised, live and exclusively this module's for the call.
#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
#[link_section = ".text.module_step"]
pub unsafe extern "C" fn module_step(state: *mut c_void) -> StepReturn {
    let s = &mut *(state as *mut State);
    let sys = &*s.syscalls;
    for input in inputs(s).iter_mut() {
        input.pump(sys, INPUT_BYTES_PER_STEP);
    }
    if s.ingest.is_none() {
        match load(s) {
            Ok(true) => build(s),
            Ok(false) => return StepReturn::Continue,
            Err(rc) => {
                Line::new()
                    .put(b"[draw_raster] pack")
                    .dec(u32::from(s.loading))
                    .put(b" cannot be read (answer ")
                    .dec(rc.unsigned_abs())
                    .put(b"): no stream is taken")
                    .log(sys, ERROR);
                return StepReturn::error(rc);
            }
        }
    }
    #[cfg(feature = "gpu")]
    let moved = gpu::step(s);
    #[cfg(not(feature = "gpu"))]
    let moved = if s.job.active { run_job(s) } else { idle(s) };
    if moved {
        StepReturn::Burst
    } else {
        StepReturn::Continue
    }
}

fluxor_rt::wasm_entry!();
