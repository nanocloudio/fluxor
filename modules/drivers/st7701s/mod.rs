//! st7701s — an ST7701S RGB-parallel panel scanned out a band at a time.
//!
//! The driver takes a `VideoDraw` stream on `draw`, retains the last
//! committed frame's records, and draws them again every refresh with the
//! reference rasteriser (`fluxor_sdk::video::raster`), a band of rows at a
//! time, into a ring of band slots the panel is scanned out from. The draw
//! list is its frame memory: a few kilobytes of records stand in for a
//! framebuffer, and a new frame takes effect whole, at the first band of
//! the first refresh after its COMMIT. `surface0` is a raster input a
//! SURFACE record places; with no `draw` edge the driver shows `surface0`
//! scaled to the panel.
//!
//! # Timing
//!
//! Four PIO state machines on two PIO blocks make the panel's timing and
//! never stop: HSYNC with the pixel clock and VSYNC on the sync block, DE
//! and the 16 data pins on the data block. The data state machine takes one
//! word a pixel from its TX FIFO, which a DMA scan list fills
//! (`platform_dma_handle` `LIST_START`): one entry a band, every entry the same
//! number of pixels, sent from a ring slot when the driver armed it and as
//! the fill colour when it did not. No software sits between the list and
//! the panel, so a band drawn late shows as fill for one refresh and is
//! counted; sync, porches and the pixel clock never move.
//!
//! The sync divider comes from the system clock and `refresh_mhz`: a line
//! is `2 × (10 + 8 + 10 + width) + 5` sync cycles (two a pixel clock, five
//! single cycles of the HSYNC program), a frame `height + 8 + 3 + 18`
//! lines.
//!
//! # A step
//!
//! A step does pieces of work in turn until there is none, or until it has
//! run for [`STEP_US`]. One piece reads how far the scan has run, then
//! draws the next bands into the scratch, converts each into a free ring
//! slot and arms its entry, starting none past [`DRAW_US`]; the next reads
//! what the inputs hold, `surface0` for [`INPUT_US`] at most. So drawing
//! and input take turns however long either has work, a step ends within one
//! piece of its time, and nothing waits inside it.
//!
//! A picture shown for more than one refresh is kept: from its second
//! refresh each band the driver draws is also encoded into the band cache
//! (`cache_bytes`) while it fits, and from then on a cached band is copied
//! into its ring slot instead of being drawn. The cache holds the RGB565 bytes the panel was
//! sent, so a cached refresh is byte for byte a drawn one. A COMMIT, or a
//! new raster on `surface0`, drops it: the first refresh of a picture is
//! always drawn.
//!
//! The panel starts over several steps, a few kernel calls each: no step
//! of the start does more than a fraction of the work, and none draws. The
//! next steps draw the first bands until the ring is full, and only then do
//! the sync machines start, so the scan never begins behind the renderer.
//!
//! A band can be armed while the scan is two or more entries short of it.
//! The renderer works ahead of the scan by up to the ring; when the scan
//! catches it, it does not chase: it resumes at the first band it can
//! still finish, and the bands between show as fill.
//!
//! # Builds
//!
//! Each Amendment C operation is a feature of its own (`transform`,
//! `alpha`, `gradient_linear`, `gradient_radial`, `gradient_sweep`,
//! `pattern`, `dash`, `shadow`, `arc_band`, `border_sides`, `palette`, `filter_area`, `layer`, `mask`,
//! `clip_path`, `filter`), and the painter is built for exactly the
//! operations the build's features name (`Painter<OPS>`): a build carries
//! no code for an operation it does not admit. Three builds
//! (`[[variant]]`): the default, `panel`, draws every operation that needs
//! no buffer of the band; `full` also draws groups, masks and clip paths,
//! through band-sized buffers its `layer_depth`, `mask_depth` and
//! `clip_paths` params take from the heap, and filter groups once
//! `filter_results` is above 0, through the band widened by `filter_reach`
//! on every side, paid from `filter_bytes`; `basic` draws the operations of
//! the first contract alone.
//!
//! The kernel answers from where the scan is, not from where the driver
//! last read it: an arm it refuses as busy is a band the scan took while
//! its slot was being filled, and goes out as fill. Around a flash write
//! the kernel returns every armed entry to fill; the driver does nothing
//! about it, since the slots it holds come free as the scan passes their
//! bands, armed or not, and the next band it draws is armed as any other.
//! The scan's position is the list's control pointer, so it counts bands
//! modulo the list across a span the kernel's interrupt was held for:
//! every band count here is used as a difference or modulo `bands`.

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;

use abi::contracts::video_draw as vd;
use abi::platform::rp::dma_raw::{self, handle as dma_handle};
use abi::SyscallTable;
use fluxor_abi as abi;

pub mod init_seq;
mod pio_programs;
mod rows;

use fluxor_rt::asset::{self, Asset};
use fluxor_rt::*;
#[cfg(any(feature = "layer", feature = "mask", feature = "clip_path"))]
use fluxor_sdk::video::raster::GROUP_BPP;
use fluxor_sdk::video::raster::{
    self, Band, BandCache, Direct, Entry, Event, Held, Index, Ingest, Input, Painter, Picture,
    Rows, Shape, Short, Slot, Store, Surfaces, TexelFormat, Texels, BAND_BPP,
};

// ============================================================================
// Limits and geometry
// ============================================================================

/// The deepest SAVE nesting and the most live rounded clips
/// (`max_depth` on the `draw` port).
const MAX_DEPTH: usize = 8;
/// Resource ids (`max_resources` on the `draw` port).
const MAX_RESOURCES: usize = 16;
/// Byte strings the instance holds in place for RES_REF records: the
/// `pack0` to `pack3` params.
const PACKS: usize = 4;
/// Bytes of a `pack` param kept: a program reference.
const PACK_PARAM: usize = 16;
/// Records of a retained frame whose rows are indexed; a frame with more
/// is drawn by walking the rest record by record.
const INDEX_RECORDS: usize = 256;
/// The widest panel: the heap figures of the manifest are per row of this.
const MAX_WIDTH: u16 = 480;
/// The most ring slots.
const MAX_SLOTS: usize = 32;
/// The fewest ring slots, and the fewest bands: one being sent, one the
/// scan may load at any moment, one to draw into.
const MIN_SLOTS: usize = 3;
// A list of the fewest bands is one the kernel starts.
const _: () = assert!(MIN_SLOTS as u16 >= dma_raw::list_start::MIN_ENTRIES);
/// The heap besides what the params size: the block header and the padding
/// between the parts (`heap_per_param.base`).
const ARENA_BASE: u32 = 128;
/// Bytes of the held byte strings hashed in one step.
const HASH_BYTES_PER_STEP: usize = 2048;
/// The slowest system clock the scan runs at: the manifest's `clock`. The
/// pixel clock is divided from it and the bands are drawn on it.
const MIN_SYS_HZ: u32 = 150_000_000;
/// How long the start waits for that clock once it holds a block that needs
/// it, in looks a millisecond apart.
const CLOCK_WAITS: u16 = 1000;
/// The time after which a step starts no further piece of work, µs. A step
/// costs the kernel hundreds of microseconds of code fetched from flash
/// around the module's own, so one that did a single piece would spend most
/// of a band period between steps; a step's deadline still has room for the
/// longest piece past it.
const STEP_US: u64 = 500;
/// The time one piece reads `surface0` for, µs: well inside a band period,
/// and a step's deadline, whatever a read costs. It is looked at between
/// reads of [`INPUT_CHUNK`] bytes.
const INPUT_US: u64 = 200;
/// Bytes of `surface0` read between two looks at the time.
const INPUT_CHUNK: usize = 512;
/// Pieces of drawing that may follow each other before input has its turn,
/// while the scan is close behind the renderer.
const DRAWS_PER_INPUT: u8 = 4;
/// The time after which a piece of drawing starts no further band, µs: a
/// band that is copied costs a fraction of it, so a few go out in a row
/// from code the first left in the flash's cache, and one that takes longer
/// than this to draw is a piece of its own.
const DRAW_US: u64 = 400;
/// Refreshes of one picture after which a drawn band is cached whether or
/// not the ring has the time to spare.
const CACHE_PATIENCE: u8 = 30;
/// Bands the driver keeps the cost of: the most the kernel's scan-list table
/// holds.
const ENTRIES_MAX: usize = 64;
/// The unit a band's cost is kept in, µs.
const COST_US: u32 = 32;
/// No band.
const NO_ENTRY: u8 = u8::MAX;
/// The frame the driver draws when `draw` is not wired: FRAME, one SURFACE
/// and COMMIT.
const OWN_FRAME_BYTES: usize = 3 * vd::HEADER + vd::FRAME_LEN + vd::SURFACE_LEN + vd::COMMIT_LEN;

/// Sync cycles a line spends outside the active pixels: two for each of
/// the 10 + 8 + 10 porch and pulse clocks, and five single cycles.
const LINE_BLANK_CYCLES: u32 = 2 * (10 + 8 + 10) + 5;
/// Lines of a frame outside the active rows: front porch, pulse, back
/// porch.
const FRAME_BLANK_LINES: u32 = 8 + 3 + 18;
/// System cycles the data state machine needs a pixel: its five-instruction
/// loop and two cycles of input synchronisation, with a cycle to spare.
const DATA_CYCLES_PER_PIXEL: u32 = 8;

/// A band can be armed while the scan is this many entries short of it:
/// the entry being sent and the one after it are the scan's.
const ARM_LEAD: i32 = 2;
/// Entries of the first refresh no renderer can arm: the list starts on
/// entry 0 with entry 1 next.
const UNARMABLE_AT_START: u32 = ARM_LEAD as u32;

/// Cookie of the ring's lend on the DMA handle.
const RING_LEND: u32 = 1;

const NO_PIN: u8 = 255;

const WIDTH_DEFAULT: u16 = 480;
const HEIGHT_DEFAULT: u16 = 480;
const REFRESH_MHZ_DEFAULT: u32 = 60_000;
const PCLK_MAX_KHZ_DEFAULT: u32 = 18_000;
const BAND_ROWS_DEFAULT: u16 = 16;
const RING_ROWS_DEFAULT: u16 = 48;
const FRAME_BYTES_DEFAULT: u32 = 8192;
const RESOURCE_BYTES_DEFAULT: u32 = 16_384;
const RECORD_BYTES_DEFAULT: u32 = 1024;
const PATH_BYTES_DEFAULT: u32 = 7680;
/// `surface_fit`: with no `draw` edge, `surface0` stretched over the panel,
/// or centred at the largest whole-number scale the panel holds.
const FIT_STRETCH: u8 = 0;
const FIT_WHOLE: u8 = 1;
/// The most commands, and flattened segments, of a path drawn
/// (`path_commands` and `path_edges` on the `draw` port).
const PATH_COMMANDS: u32 = 1024;
/// The operations this consumer draws: every one the `ops` fact of the
/// build's manifest lists (`[ports.facts]` for the default build, another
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
/// each PAINT slot holds that many; none in a build without a paint
/// operation.
const GRADIENT_STOPS: u8 = if OPS & OPS_PAINTS != 0 { 16 } else { 0 };
/// The most groups open at once a `layer_depth` param may ask for: the
/// SAVE stack and the PAINT slots hold that many levels beyond
/// `MAX_DEPTH`. Deeper than the default 1 is for a board with the memory.
#[cfg(any(feature = "layer", feature = "mask", feature = "clip_path"))]
const LAYER_DEPTH_MAX: usize = 4;
#[cfg(not(any(feature = "layer", feature = "mask", feature = "clip_path")))]
const LAYER_DEPTH_MAX: usize = 0;
/// SAVE levels the painter keeps: `Painter::stack_levels` at the most
/// groups.
const STACK_LEVELS: usize = MAX_DEPTH + LAYER_DEPTH_MAX;
/// PAINT slots: the live paint and one a level, `Painter::paint_bytes`
/// at the most groups; none in a build without a paint operation.
const PAINT_BYTES: usize = if OPS & OPS_PAINTS != 0 {
    (1 + STACK_LEVELS) * Painter::paint_slot(GRADIENT_STOPS)
} else {
    0
};
/// Pixels of a band one level of the group, mask and clip-path buffers
/// holds: the default band, 16 rows of 480. Each `layer_depth`,
/// `mask_depth` and `clip_paths` term of the `full` variant's
/// `heap_per_param` pays one level of this (the `ring_rows × 960` shape);
/// an instance whose `band_rows × width` is larger with any of them
/// non-zero is refused.
#[cfg(any(feature = "layer", feature = "mask", feature = "clip_path"))]
const BUFFER_PIXELS: usize = BAND_ROWS_DEFAULT as usize * MAX_WIDTH as usize;
#[cfg(any(feature = "layer", feature = "mask", feature = "clip_path"))]
const LAYER_DEPTH_DEFAULT: u8 = 1;
/// The farthest a `filter_reach` param may let a filter program read,
/// whole pixels.
#[cfg(feature = "filter")]
const FILTER_REACH_MAX: u16 = 1024;
#[cfg(any(feature = "layer", feature = "mask", feature = "clip_path"))]
const MASK_DEPTH_DEFAULT: u8 = 1;
#[cfg(any(feature = "layer", feature = "mask", feature = "clip_path"))]
const CLIP_PATHS_DEFAULT: u8 = 1;

const PATH_EDGES: u32 = 8192;

// PIO state machine register indices (`rp_raw::PIO_SM_WRITE_REG`).
const REG_CLKDIV: u8 = 0;
const REG_EXECCTRL: u8 = 1;
const REG_SHIFTCTRL: u8 = 2;
const REG_PINCTRL: u8 = 3;

/// `SHIFTCTRL` with the TX FIFO joined to eight words and every other
/// field at reset.
const SHIFTCTRL_JOIN_TX: u32 = 1 << 30;
/// A divider of one: `CLKDIV` holds 16 integer bits above 8 fraction bits
/// above 8 reserved.
const CLKDIV_ONE: u32 = 1 << 16;

/// `set pindirs, <mask>`.
const fn set_pindirs(mask: u8) -> u16 {
    0xE080 | mask as u16
}

// ============================================================================
// State
// ============================================================================

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// The panel's reset line high, then low, then released: 20 ms, 20 ms
    /// and 200 ms.
    ResetHigh,
    ResetLow,
    ResetRelease,
    /// The register program, a word a step (`State::spi9`).
    Registers,
    /// SLEEP_OUT has been sent; its 120 ms run.
    SleepOut,
    /// DISPLAY_ON has been sent; its 120 ms run.
    DisplayOn,
    /// Configure the state machines and the scan list, one part a step
    /// (`State::start_part`).
    Start,
    /// Draw into the ring until it is full, then start the sync machines.
    Fill,
    Run,
    Failed,
}

/// The parts of the start, a step each: none makes more than 50 of the
/// start's 265 kernel calls.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum Part {
    /// The sync block's base and the HSYNC program.
    HsyncProgram,
    /// The VSYNC program.
    VsyncProgram,
    /// The sync machines and their pins.
    SyncMachines,
    /// The data block's base and the DE program.
    DeProgram,
    /// The pixel program.
    PixelProgram,
    /// The DE and pixel machines and DE's output.
    DataMachines,
    /// The 16 data pins.
    DataPins,
    /// The machines' first words.
    Words,
    /// The data machines running, the scan list's handle and its ring.
    Ring,
    /// The scan list, which waits for the sync machines.
    List,
    /// The line that says what is scanning.
    Report,
}

impl Part {
    fn next(self) -> Option<Part> {
        match self {
            Part::HsyncProgram => Some(Part::VsyncProgram),
            Part::VsyncProgram => Some(Part::SyncMachines),
            Part::SyncMachines => Some(Part::DeProgram),
            Part::DeProgram => Some(Part::PixelProgram),
            Part::PixelProgram => Some(Part::DataMachines),
            Part::DataMachines => Some(Part::DataPins),
            Part::DataPins => Some(Part::Words),
            Part::Words => Some(Part::Ring),
            Part::Ring => Some(Part::List),
            Part::List => Some(Part::Report),
            Part::Report => None,
        }
    }
}

#[repr(C)]
pub struct State {
    syscalls: *const SyscallTable,
    draw: i32,
    timer_handle: i32,
    bl_handle: i32,
    dma_handle: i32,
    /// The sync and data blocks' raw claims, each claimed once by
    /// [`claim_block`]; negative until then.
    pio_handles: [i32; 2],
    phase: Phase,
    start_part: Part,
    /// Looks at the clock the start has made (`clock_ready`).
    clock_waits: u16,
    spi9: Spi9,
    /// The loops that write a copied band's rows.
    rows: rows::RamRows,
    /// Program origins: HSYNC, VSYNC, DE, pixels.
    origins: [u8; 4],

    // Params.
    cs_pin: u8,
    sck_pin: u8,
    sda_pin: u8,
    rst_pin: u8,
    bl_pin: u8,
    de_pin: u8,
    hsync_pin: u8,
    vsync_pin: u8,
    pclk_pin: u8,
    data0_pin: u8,
    pio_sync: u8,
    pio_data: u8,
    mirror_x: u8,
    status_s: u8,
    width: u16,
    height: u16,
    band_rows: u16,
    ring_rows: u16,
    underrun_rgb565: u16,
    refresh_mhz: u32,
    pclk_max_khz: u32,
    frame_bytes: u32,
    resource_bytes: u32,
    record_bytes: u32,
    surface_bytes: u32,
    cache_bytes: u32,
    path_bytes: u32,
    /// Groups open at once, masks live at once and clip paths live at
    /// once: the `full` build's `layer_depth`, `mask_depth` and
    /// `clip_paths` facts; zero in the default build, which has no such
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
    /// 1: bands are ordered-dithered at the RGB565 conversion.
    dither: u8,
    /// How `surface0` is shown when `draw` is not wired: a `FIT_*`.
    surface_fit: u8,
    pack_params: [[u8; PACK_PARAM]; PACKS],
    pack_lens: [u8; PACKS],

    // What the params come to.
    /// 0 or 16: the first GPIO of the 32-pin window the PIO blocks drive.
    gpio_base: u8,
    /// Entries of the scan list: bands of a refresh.
    bands: u16,
    /// Ring slots.
    slots: u16,
    /// Bytes of one slot.
    slot_bytes: u32,
    /// The sync divider, in 1/256.
    divider_256: u32,
    /// The refresh rate the divider gives, mHz.
    achieved_mhz: u32,
    /// The time the scan takes over one band, µs.
    band_us: u32,

    // The rasteriser.
    resources: [vd::Resource; MAX_RESOURCES],
    saves: [vd::Saved; MAX_DEPTH],
    store_slots: [Slot; MAX_RESOURCES],
    held: [Held<'static>; PACKS],
    index: [Entry; INDEX_RECORDS],
    stack: [raster::Saved; STACK_LEVELS],
    clips: [Shape; MAX_DEPTH],
    paints: [u8; PAINT_BYTES],
    ingest: Option<Ingest<'static, OPS>>,
    painter: Option<Painter<'static, OPS>>,
    surface: Option<Input>,
    own_frame: [u8; OWN_FRAME_BYTES],
    own_frame_len: usize,
    /// The bands of the picture shown that are copied from `surface0`
    /// undrawn, and the extent and format of the surface it was planned for.
    direct: Option<Direct>,
    planned: Option<(u16, u16, TexelFormat)>,
    scratch: *mut u8,
    scratch_bytes: usize,
    ring: *mut u8,
    /// The bands of the picture shown, as they were sent.
    cache: Option<BandCache<'static>>,
    /// Refreshes the picture shown has begun, up to 255.
    picture_refreshes: u8,
    /// The scan caught the renderer in the refresh being drawn, and in the
    /// one before it.
    late: bool,
    was_late: bool,
    /// The band of the picture shown each slot was last filled with, while
    /// it is not cached; [`NO_ENTRY`] for none.
    slot_entry: [u8; MAX_SLOTS],
    /// What each band last cost to draw and convert, in units of
    /// [`COST_US`], and the most a band of the picture has cost to encode,
    /// µs.
    entry_cost: [u8; ENTRIES_MAX],
    encode_us: u32,

    // The scan, as `LIST_STATUS` last answered. Band counts wrap.
    /// Bands sent since the list started.
    sent: u32,
    /// `sent` within its refresh.
    sent_entry: u16,
    refreshes: u32,
    list_underruns: u32,
    /// The scan has passed the entries no renderer could arm.
    past_start: bool,

    // The renderer.
    /// The band being drawn, counted like `sent`.
    next: u32,
    /// `next` within its refresh: the list entry it is armed as.
    next_entry: u16,
    /// The ring slot the next armed band goes into.
    slot_cursor: u16,
    /// For each slot, the band count at which the band armed in it has
    /// been sent.
    slot_free_at: [u32; MAX_SLOTS],
    slot_armed: u32,
    /// The next piece reads the inputs; otherwise it draws.
    input_turn: bool,
    /// Pieces of drawing since input's last turn that took its place.
    draws_in_a_row: u8,
    /// The last piece of drawing left another to do.
    drawing: bool,
    /// The scratch holds band `next`, drawn and waiting for a slot.
    drawn: bool,
    /// Band `next` is black: nothing is retained to draw.
    black: bool,
    /// Band `next` is in the cache, not drawn.
    cached: bool,
    /// Band `next` is copied from `surface0` when its slot is filled.
    copied: bool,
    /// Band `next` is the first drawn of its refresh.
    first_of_refresh: bool,
    /// A frame committed and waits for the next refresh.
    frame_waiting: bool,
    /// `next` when that frame committed.
    committed_at: u32,
    late_frames: u32,
    /// µs spent on band `next` so far.
    band_cost_us: u32,
    /// µs the last finished band took.
    last_band_us: u32,
    refresh_cost_us: u32,
    refresh_bands: u32,
    render_us_per_band: u32,

    // Reporting.
    metrics_at_ms: u64,
    status_at_us: u64,
    status_sent: u32,
}

/// The params schema: every build's params, then `$extra`, the params of
/// the `full` build's buffers.
macro_rules! params_with {
    ($($extra:tt)*) => {
    fluxor_rt::define_params! {
        State;
        1, cs_pin, u8, 18 => |s, d, len| { s.cs_pin = p_u8(d, len, 0, 18); };
        2, sck_pin, u8, 2 => |s, d, len| { s.sck_pin = p_u8(d, len, 0, 2); };
        3, sda_pin, u8, 3 => |s, d, len| { s.sda_pin = p_u8(d, len, 0, 3); };
        4, rst_pin, u8, 19 => |s, d, len| { s.rst_pin = p_u8(d, len, 0, 19); };
        5, bl_pin, u8, 40 => |s, d, len| { s.bl_pin = p_u8(d, len, 0, 40); };
        6, de_pin, u8, 20 => |s, d, len| { s.de_pin = p_u8(d, len, 0, 20); };
        7, hsync_pin, u8, 22 => |s, d, len| { s.hsync_pin = p_u8(d, len, 0, 22); };
        8, vsync_pin, u8, 21 => |s, d, len| { s.vsync_pin = p_u8(d, len, 0, 21); };
        9, pclk_pin, u8, 23 => |s, d, len| { s.pclk_pin = p_u8(d, len, 0, 23); };
        10, data0_pin, u8, 24 => |s, d, len| { s.data0_pin = p_u8(d, len, 0, 24); };
        11, width, u16, WIDTH_DEFAULT
            => |s, d, len| { s.width = p_u16(d, len, 0, WIDTH_DEFAULT); };
        12, height, u16, HEIGHT_DEFAULT
            => |s, d, len| { s.height = p_u16(d, len, 0, HEIGHT_DEFAULT); };
        13, pio_sync, u8, 1 => |s, d, len| { s.pio_sync = p_u8(d, len, 0, 1); };
        14, pio_data, u8, 2 => |s, d, len| { s.pio_data = p_u8(d, len, 0, 2); };
        15, mirror_x, u8, 1 => |s, d, len| { s.mirror_x = p_u8(d, len, 0, 1); };
        16, refresh_mhz, u32, REFRESH_MHZ_DEFAULT
            => |s, d, len| { s.refresh_mhz = p_u32(d, len, 0, REFRESH_MHZ_DEFAULT); };
        17, pclk_max_khz, u32, PCLK_MAX_KHZ_DEFAULT
            => |s, d, len| { s.pclk_max_khz = p_u32(d, len, 0, PCLK_MAX_KHZ_DEFAULT); };
        18, band_rows, u16, BAND_ROWS_DEFAULT
            => |s, d, len| { s.band_rows = p_u16(d, len, 0, BAND_ROWS_DEFAULT); };
        19, ring_rows, u16, RING_ROWS_DEFAULT
            => |s, d, len| { s.ring_rows = p_u16(d, len, 0, RING_ROWS_DEFAULT); };
        20, frame_bytes, u32, FRAME_BYTES_DEFAULT
            => |s, d, len| { s.frame_bytes = p_u32(d, len, 0, FRAME_BYTES_DEFAULT); };
        21, resource_bytes, u32, RESOURCE_BYTES_DEFAULT
            => |s, d, len| { s.resource_bytes = p_u32(d, len, 0, RESOURCE_BYTES_DEFAULT); };
        22, record_bytes, u32, RECORD_BYTES_DEFAULT
            => |s, d, len| { s.record_bytes = p_u32(d, len, 0, RECORD_BYTES_DEFAULT); };
        23, surface_bytes, u32, 0 => |s, d, len| { s.surface_bytes = p_u32(d, len, 0, 0); };
        24, underrun_rgb565, u16, 0 => |s, d, len| { s.underrun_rgb565 = p_u16(d, len, 0, 0); };
        25, status_s, u8, 0 => |s, d, len| { s.status_s = p_u8(d, len, 0, 0); };
        26, pack0, str, 0 => |s, d, len| { keep_pack(s, 0, d, len); };
        27, pack1, str, 0 => |s, d, len| { keep_pack(s, 1, d, len); };
        28, pack2, str, 0 => |s, d, len| { keep_pack(s, 2, d, len); };
        29, pack3, str, 0 => |s, d, len| { keep_pack(s, 3, d, len); };
        30, cache_bytes, u32, 0 => |s, d, len| { s.cache_bytes = p_u32(d, len, 0, 0); };
        31, path_bytes, u32, PATH_BYTES_DEFAULT
            => |s, d, len| { s.path_bytes = p_u32(d, len, 0, PATH_BYTES_DEFAULT); };
        35, dither, u8, 0, max 1 => |s, d, len| { s.dither = p_u8(d, len, 0, 0); };
        39, surface_fit, u8, 0, enum { stretch = 0, whole = 1 }
            => |s, d, len| { s.surface_fit = p_u8(d, len, 0, FIT_STRETCH); };
        $($extra)*
    }
    };
}

mod params_def {
    use super::*;
    #[cfg(feature = "filter")]
    params_with! {
        32, layer_depth, u8, LAYER_DEPTH_DEFAULT, max LAYER_DEPTH_MAX
            => |s, d, len| { s.layer_depth = p_u8(d, len, 0, LAYER_DEPTH_DEFAULT); };
        33, mask_depth, u8, MASK_DEPTH_DEFAULT
            => |s, d, len| { s.mask_depth = p_u8(d, len, 0, MASK_DEPTH_DEFAULT); };
        34, clip_paths, u8, CLIP_PATHS_DEFAULT
            => |s, d, len| { s.clip_paths = p_u8(d, len, 0, CLIP_PATHS_DEFAULT); };
        36, filter_reach, u16, 0, max FILTER_REACH_MAX
            => |s, d, len| { s.filter_reach = p_u16(d, len, 0, 0); };
        37, filter_results, u8, 0, max vd::filter::RESULTS_MAX
            => |s, d, len| { s.filter_results = p_u8(d, len, 0, 0); };
        38, filter_bytes, u32, 0
            => |s, d, len| { s.filter_bytes = p_u32(d, len, 0, 0); };
    }
    #[cfg(all(
        any(feature = "layer", feature = "mask", feature = "clip_path"),
        not(feature = "filter")
    ))]
    params_with! {
        32, layer_depth, u8, LAYER_DEPTH_DEFAULT, max LAYER_DEPTH_MAX
            => |s, d, len| { s.layer_depth = p_u8(d, len, 0, LAYER_DEPTH_DEFAULT); };
        33, mask_depth, u8, MASK_DEPTH_DEFAULT
            => |s, d, len| { s.mask_depth = p_u8(d, len, 0, MASK_DEPTH_DEFAULT); };
        34, clip_paths, u8, CLIP_PATHS_DEFAULT
            => |s, d, len| { s.clip_paths = p_u8(d, len, 0, CLIP_PATHS_DEFAULT); };
    }
    #[cfg(not(any(feature = "layer", feature = "mask", feature = "clip_path")))]
    params_with! {}
}

fluxor_rt::module_facts! { state: State, arena: ARENA_BASE }

/// Keep the value of `pack<i>`. One too long to be a program reference is
/// kept as its first bytes, which `asset::open` then answers as a path:
/// `module_new` refuses it.
unsafe fn keep_pack(s: &mut State, i: usize, d: *const u8, len: usize) {
    let n = len.min(PACK_PARAM);
    let mut k = 0;
    while k < n {
        s.pack_params[i][k] = *d.add(k);
        k += 1;
    }
    s.pack_lens[i] = n as u8;
}

/// `surface0`, as SURFACE records read it.
struct Rasters<'a>(Option<&'a Input>);

impl Surfaces for Rasters<'_> {
    fn surface(&self, input: u8) -> Option<Texels<'_>> {
        if input != 0 {
            return None;
        }
        self.0?.texels()
    }
}

// ============================================================================
// Log lines
// ============================================================================

/// One log line under construction.
struct Line {
    bytes: [u8; 160],
    len: usize,
}

impl Line {
    fn new(start: &[u8]) -> Line {
        let mut line = Line {
            bytes: [0; 160],
            len: 0,
        };
        line.text(start);
        line
    }

    fn text(&mut self, text: &[u8]) -> &mut Self {
        for &b in text {
            if let Some(slot) = self.bytes.get_mut(self.len) {
                *slot = b;
                self.len += 1;
            }
        }
        self
    }

    fn number(&mut self, value: u32) -> &mut Self {
        let mut digits = [0u8; 10];
        // SAFETY: `fmt_u32_raw` writes at most ten digits.
        let n = unsafe { fmt_u32_raw(digits.as_mut_ptr(), value) };
        let n = n.min(digits.len());
        self.text(&digits[..n])
    }

    unsafe fn send(&self, sys: &SyscallTable, level: u8) {
        dev_log(sys, level, self.bytes.as_ptr(), self.len);
    }
}

/// What a painter lacks for the operations its limits admit, as a
/// refusal names it: the memory and the params that size it.
fn short_text(short: Short) -> &'static [u8] {
    // A chain of comparisons, not a `match`: a table of slices would be
    // addresses in `.rodata`, which no PIC image may hold.
    if short == Short::Layers {
        b"the group buffers: layer_depth levels of band_rows x width (at most 7680 pixels)"
    } else if short == Short::Masks {
        b"the mask buffers: mask_depth levels of band_rows x width (at most 7680 pixels)"
    } else if short == Short::ClipPaths {
        b"the clip-path masks: clip_paths levels of band_rows x width (at most 7680 pixels)"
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

/// The band buffers lent to the painter: `level_pixels` a level each of
/// the group buffers, the mask buffers and the clip-path masks, then the
/// filter's program and images.
#[cfg(any(feature = "layer", feature = "mask", feature = "clip_path"))]
unsafe fn lend_buffers(
    s: &State,
    painter: Painter<'static, OPS>,
    buffers: [*mut u8; 4],
) -> Painter<'static, OPS> {
    let part = |p: *mut u8, levels: u8, each: usize| -> &'static mut [u8] {
        if levels == 0 || each == 0 {
            &mut []
        } else {
            core::slice::from_raw_parts_mut(p, usize::from(levels) * each)
        }
    };
    let level = level_pixels(s);
    painter
        .with_layers(part(buffers[0], s.layer_depth, level * GROUP_BPP))
        .with_masks(part(buffers[1], s.mask_depth, level))
        .with_clip_paths(part(buffers[2], s.clip_paths, level))
        .with_filters(part(buffers[3], 1, filter_part(s)))
}

/// The default build lends the painter no buffer.
#[cfg(not(any(feature = "layer", feature = "mask", feature = "clip_path")))]
unsafe fn lend_buffers(
    _s: &State,
    painter: Painter<'static, OPS>,
    _buffers: [*mut u8; 4],
) -> Painter<'static, OPS> {
    painter
}

/// Pixels of a level of the band buffers: `BUFFER_PIXELS`, what each term
/// of the `full` variant's `heap_per_param` pays, or the band widened by
/// `filter_reach` on every side while filters are admitted, if larger.
#[cfg(any(feature = "layer", feature = "mask", feature = "clip_path"))]
fn level_pixels(s: &State) -> usize {
    let limits = limits(s);
    if limits.ops & vd::OP_FILTER == 0 {
        return BUFFER_PIXELS;
    }
    BUFFER_PIXELS.max(Painter::band_pixels(&limits, s.width, s.band_rows))
}

/// Bytes of the filter's program and images; none while filters are not
/// admitted.
#[cfg(any(feature = "layer", feature = "mask", feature = "clip_path"))]
fn filter_part(s: &State) -> usize {
    Painter::filter_bytes(&limits(s), s.width, s.band_rows)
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
    per_pixel * level_pixels(s).saturating_sub(BUFFER_PIXELS) + filters
}

#[cfg(not(any(feature = "layer", feature = "mask", feature = "clip_path")))]
fn filter_needs(_s: &State) -> usize {
    0
}

/// Heap bytes of the band buffers and the filter's part.
#[cfg(any(feature = "layer", feature = "mask", feature = "clip_path"))]
fn buffer_bytes(s: &State) -> [usize; 4] {
    let level = level_pixels(s);
    [
        usize::from(s.layer_depth) * level * GROUP_BPP,
        usize::from(s.mask_depth) * level,
        usize::from(s.clip_paths) * level,
        filter_part(s),
    ]
}

#[cfg(not(any(feature = "layer", feature = "mask", feature = "clip_path")))]
fn buffer_bytes(_s: &State) -> [usize; 4] {
    [0; 4]
}

/// The limits the stream is held to: the manifest's facts for this build
/// and the instance's params.
fn limits(s: &State) -> vd::Limits {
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
        max_width: s.width,
        max_height: s.height,
        max_depth: MAX_DEPTH as u8,
        max_resources: MAX_RESOURCES as u16,
        resource_bytes: s.resource_bytes,
        frame_bytes: s.frame_bytes,
        band_rows: 0,
        damage_full: true,
        surfaces: 1,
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

unsafe fn refuse(sys: &SyscallTable, why: &[u8]) -> i32 {
    Line::new(b"[st7701s] refusing to construct: ")
        .text(why)
        .send(sys, 1);
    abi::answer::INVALID
}

// ============================================================================
// Timing
// ============================================================================

/// The sync divider and what it gives.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Timing {
    /// The divider in 1/256, as the PIO's fractional divider steps.
    pub divider_256: u32,
    /// The refresh rate, mHz.
    pub achieved_mhz: u32,
    /// The pixel clock, Hz.
    pub pclk_hz: u32,
    /// The time the scan takes over `band_rows` lines, µs.
    pub band_us: u32,
}

/// Sync cycles of one frame of `width × height` active pixels.
pub const fn frame_cycles(width: u16, height: u16) -> u64 {
    (2 * width as u64 + LINE_BLANK_CYCLES as u64) * (height as u64 + FRAME_BLANK_LINES as u64)
}

/// The divider that brings a `sys_hz` system clock nearest `refresh_mhz`
/// for a `width × height` panel, rounded to the 1/256 step. `None` when
/// the rate is zero or the divider leaves what the PIO holds (1 to 65,535
/// and 255/256).
pub fn timing(
    sys_hz: u32,
    refresh_mhz: u32,
    width: u16,
    height: u16,
    band_rows: u16,
) -> Option<Timing> {
    let cycles = frame_cycles(width, height);
    let wanted = u64::from(refresh_mhz).checked_mul(cycles)?;
    let scaled = u64::from(sys_hz) * 256_000;
    let divider = scaled.checked_add(wanted / 2)?.checked_div(wanted)?;
    if !(256..1 << 24).contains(&divider) {
        return None;
    }
    let achieved = (scaled + divider * cycles / 2).checked_div(divider * cycles)?;
    // Two sync cycles a pixel clock.
    let pclk = (u64::from(sys_hz) * 128).checked_div(divider)?;
    let line_cycles = 2 * u64::from(width) + u64::from(LINE_BLANK_CYCLES);
    let per_us = u64::from(sys_hz) * 256;
    let band = (line_cycles * u64::from(band_rows) * divider * 1_000_000 + per_us / 2)
        .checked_div(per_us)?;
    Some(Timing {
        divider_256: divider as u32,
        achieved_mhz: achieved as u32,
        pclk_hz: pclk as u32,
        band_us: (band as u32).max(1),
    })
}

/// The first GPIO of the 32-pin window that holds the 16 data pins from
/// `data0` and the four control pins from `de`: 0 when every pin is below
/// 32, 16 when every pin is in 16 to 47. `None` when no window holds them.
pub fn gpio_window(data0: u8, de: u8) -> Option<u8> {
    let lowest = data0.min(de);
    let highest = data0.checked_add(15)?.max(de.checked_add(3)?);
    if highest < 32 {
        Some(0)
    } else if lowest >= 16 && highest < 48 {
        Some(16)
    } else {
        None
    }
}

// ============================================================================
// Panel registers: 9-bit SPI on four GPIO claims
// ============================================================================
//
// A word is nine bits, MSB first, the ninth (bit 8) 0 for a command and 1
// for data; the panel samples on the clock's rising edge, the clock idles
// low and chip select frames a command with its data. Every level is a
// kernel call of its own, so each half period lasts at least a call, far
// above the panel's serial timing minimums, and the program runs a word a
// step: nothing waits.

/// The register interface's GPIO claims and how far the register program
/// has gone: the command under way (`INIT_SEQ`, then `MIRROR_SEQ` when the
/// scan is mirrored) and its next word (0 the command, then its data).
#[repr(C)]
struct Spi9 {
    cs: i32,
    sck: i32,
    sda: i32,
    rst: i32,
    command: u8,
    word: u8,
}

/// Claim the register interface's pins, idle: chip select high, clock and
/// data low, reset high. A claimed output starts high, so chip select is
/// claimed first and no clock edge of the setup falls inside a frame.
unsafe fn spi9_claim(s: &mut State) -> Result<(), i32> {
    let sys = &*s.syscalls;
    let claim = |pin: u8| {
        let h = gpio_output(sys, pin);
        if h < 0 {
            Err(h)
        } else {
            Ok(h)
        }
    };
    s.spi9.cs = claim(s.cs_pin)?;
    s.spi9.rst = claim(s.rst_pin)?;
    s.spi9.sck = claim(s.sck_pin)?;
    gpio_set(sys, s.spi9.sck, 0);
    s.spi9.sda = claim(s.sda_pin)?;
    gpio_set(sys, s.spi9.sda, 0);
    Ok(())
}

/// Clock one 9-bit word out.
unsafe fn spi9_word(sys: &SyscallTable, p: &Spi9, word: u16) {
    let mut bit = 9;
    while bit > 0 {
        bit -= 1;
        gpio_set(sys, p.sda, ((word >> bit) & 1) as u8);
        gpio_set(sys, p.sck, 1);
        gpio_set(sys, p.sck, 0);
    }
}

/// Send a command with no data and leave chip select low, as the panel
/// wants across the delay that follows SLEEP_OUT and DISPLAY_ON.
unsafe fn spi9_command_held(s: &State, cmd: u8) {
    let sys = &*s.syscalls;
    gpio_set(sys, s.spi9.cs, 0);
    spi9_word(sys, &s.spi9, u16::from(cmd));
}

/// Send the register program's next word. `false` once every command has
/// gone, with nothing sent.
unsafe fn spi9_program_word(s: &mut State) -> bool {
    let commands = init_seq::INIT_SEQ_LEN
        + if s.mirror_x != 0 {
            init_seq::MIRROR_SEQ_LEN
        } else {
            0
        };
    let i = usize::from(s.spi9.command);
    if i >= commands {
        return false;
    }
    // SAFETY: `i` is inside the table it names.
    let c = if i < init_seq::INIT_SEQ_LEN {
        &*init_seq::INIT_SEQ.as_ptr().add(i)
    } else {
        &*init_seq::MIRROR_SEQ
            .as_ptr()
            .add(i - init_seq::INIT_SEQ_LEN)
    };
    let sys = &*s.syscalls;
    let w = usize::from(s.spi9.word);
    if w == 0 {
        gpio_set(sys, s.spi9.cs, 0);
        spi9_word(sys, &s.spi9, u16::from(c.cmd));
    } else {
        let data = c.data.get(w - 1).copied().unwrap_or(0);
        spi9_word(sys, &s.spi9, 0x100 | u16::from(data));
    }
    if w >= usize::from(c.len) {
        gpio_set(sys, s.spi9.cs, 1);
        s.spi9.command += 1;
        s.spi9.word = 0;
    } else {
        s.spi9.word += 1;
    }
    true
}

// ============================================================================
// GPIO and timer
// ============================================================================

unsafe fn gpio_output(sys: &SyscallTable, pin: u8) -> i32 {
    let mut arg = [pin];
    (sys.provider_open)(
        abi::registry::gpio::ID as u32,
        abi::registry::gpio::SET_OUTPUT,
        arg.as_mut_ptr(),
        1,
    )
}

unsafe fn gpio_set(sys: &SyscallTable, handle: i32, level: u8) {
    let mut arg = [level];
    (sys.provider_call)(
        handle,
        abi::registry::gpio::SET_LEVEL,
        arg.as_mut_ptr(),
        1,
        core::ptr::null_mut(),
        0,
    );
}

unsafe fn timer_set(sys: &SyscallTable, timer_handle: i32, delay_ms: u32) {
    let mut ms = delay_ms.to_le_bytes();
    (sys.provider_call)(
        timer_handle,
        abi::registry::timer::SET,
        ms.as_mut_ptr(),
        4,
        core::ptr::null_mut(),
        0,
    );
}

unsafe fn timer_expired(sys: &SyscallTable, timer_handle: i32) -> bool {
    dev_handle_poll(sys, timer_handle, POLL_IN) & (POLL_IN as i32) != 0
}

// ============================================================================
// PIO
// ============================================================================

/// A PIO block and the driver's claim of it.
#[derive(Clone, Copy)]
struct Pio {
    h: i32,
    num: u8,
}

/// The sync block (`SYNC`) or the data block (`DATA`), with its claim.
const SYNC: usize = 0;
const DATA: usize = 1;

fn pio_of(s: &State, which: usize) -> Pio {
    Pio {
        h: s.pio_handles[which],
        num: if which == SYNC {
            s.pio_sync
        } else {
            s.pio_data
        },
    }
}

/// One call on a PIO block through the driver's claim of it.
unsafe fn pio_call(sys: &SyscallTable, pio: Pio, op: u32, arg: &mut [u8]) -> i32 {
    (sys.provider_call)(
        pio.h,
        op,
        arg.as_mut_ptr(),
        arg.len(),
        core::ptr::null_mut(),
        0,
    )
}

unsafe fn pio_write_reg(sys: &SyscallTable, pio: Pio, sm: u8, reg: u8, value: u32) {
    let v = value.to_le_bytes();
    let mut arg = [pio.num, sm, reg, v[0], v[1], v[2], v[3]];
    pio_call(sys, pio, abi::registry::rp_raw::PIO_SM_WRITE_REG, &mut arg);
}

unsafe fn pio_enable(sys: &SyscallTable, pio: Pio, mask: u8, enable: bool) {
    let mut arg = [pio.num, mask, enable as u8];
    pio_call(sys, pio, abi::registry::rp_raw::PIO_SM_ENABLE, &mut arg);
}

unsafe fn pio_restart(sys: &SyscallTable, pio: Pio, mask: u8) {
    let mut arg = [pio.num, mask];
    pio_call(sys, pio, abi::registry::rp_raw::PIO_SM_RESTART, &mut arg);
}

unsafe fn pio_exec(sys: &SyscallTable, pio: Pio, sm: u8, instr: u16) {
    let i = instr.to_le_bytes();
    let mut arg = [pio.num, sm, i[0], i[1]];
    pio_call(sys, pio, abi::registry::rp_raw::PIO_SM_EXEC, &mut arg);
}

unsafe fn pio_push(sys: &SyscallTable, pio: Pio, sm: u8, value: u32) {
    let v = value.to_le_bytes();
    let mut arg = [pio.num, sm, v[0], v[1], v[2], v[3]];
    pio_call(sys, pio, abi::registry::rp_raw::PIO_TXF_WRITE, &mut arg);
}

unsafe fn pio_pin(sys: &SyscallTable, pin: u8, pio: Pio, pull: u8) {
    let mut arg = [pin, pio.num, pull];
    pio_call(sys, pio, abi::registry::rp_raw::PIO_PIN_SETUP, &mut arg);
}

/// Load `program` into block `pio`: its origin, or the kernel's answer. A
/// JMP's target (the low five bits of an instruction whose top three are
/// zero) is moved by the origin.
unsafe fn pio_load(sys: &SyscallTable, pio: Pio, program: &[u16]) -> i32 {
    let mut arg = [pio.num, program.len() as u8, 0, 0, 0, 0];
    let origin = pio_call(sys, pio, abi::registry::rp_raw::PIO_INSTR_ALLOC, &mut arg);
    if origin < 0 {
        return origin;
    }
    for (i, instr) in program.iter().enumerate() {
        let placed = if instr >> 13 == 0 {
            (instr & !0x1F) | ((instr & 0x1F) + origin as u16) & 0x1F
        } else {
            *instr
        };
        let b = placed.to_le_bytes();
        let mut arg = [pio.num, origin as u8 + i as u8, b[0], b[1]];
        pio_call(sys, pio, abi::registry::rp_raw::PIO_INSTR_WRITE, &mut arg);
    }
    origin
}

/// `EXECCTRL`: the wrap addresses, with the optional side-set enable the
/// sync and DE programs use.
const fn execctrl(wrap_bottom: u8, wrap_top: u8, side_enable: bool) -> u32 {
    ((wrap_bottom as u32 & 0x1F) << 7)
        | ((wrap_top as u32 & 0x1F) << 12)
        | ((side_enable as u32) << 30)
}

/// The `PINCTRL` fields one state machine is configured with. Pins are
/// counted from the block's GPIO base.
#[derive(Clone, Copy)]
struct Pins {
    out_base: u8,
    out_count: u8,
    set_base: u8,
    set_count: u8,
    side_base: u8,
    side_count: u8,
    in_base: u8,
}

impl Pins {
    const NONE: Pins = Pins {
        out_base: 0,
        out_count: 0,
        set_base: 0,
        set_count: 0,
        side_base: 0,
        side_count: 0,
        in_base: 0,
    };

    const fn word(self) -> u32 {
        (self.out_base as u32 & 0x1F)
            | ((self.set_base as u32 & 0x1F) << 5)
            | ((self.side_base as u32 & 0x1F) << 10)
            | ((self.in_base as u32 & 0x1F) << 15)
            | ((self.out_count as u32 & 0x3F) << 20)
            | ((self.set_count as u32 & 0x07) << 26)
            | ((self.side_count as u32 & 0x07) << 29)
    }
}

/// Make `count` pins from `base` outputs of state machine `sm`, five at a
/// time (what one `set` reaches), then leave the machine with `pins`.
unsafe fn pio_outputs(sys: &SyscallTable, pio: Pio, sm: u8, base: u8, count: u8, pins: Pins) {
    let mut done = 0u8;
    while done < count {
        let n = (count - done).min(5);
        let set = Pins {
            set_base: base + done,
            set_count: n,
            ..pins
        };
        pio_write_reg(sys, pio, sm, REG_PINCTRL, set.word());
        pio_exec(sys, pio, sm, set_pindirs((1u8 << n) - 1));
        done += n;
    }
    pio_write_reg(sys, pio, sm, REG_PINCTRL, pins.word());
}

/// A program as loaded into instruction memory: where it starts, its wrap
/// bounds relative to that, and whether its side-set is optional.
#[derive(Clone, Copy)]
struct LoadedProgram {
    origin: u8,
    wrap: (u8, u8),
    side_enable: bool,
}

/// Configure one state machine: its program's wrap, its pins, its divider.
unsafe fn pio_machine(
    sys: &SyscallTable,
    pio: Pio,
    sm: u8,
    program: LoadedProgram,
    pins: Pins,
    clkdiv: u32,
) {
    let LoadedProgram {
        origin,
        wrap,
        side_enable,
    } = program;
    pio_write_reg(
        sys,
        pio,
        sm,
        REG_EXECCTRL,
        execctrl(origin + wrap.0, origin + wrap.1, side_enable),
    );
    pio_write_reg(sys, pio, sm, REG_PINCTRL, pins.word());
    pio_write_reg(sys, pio, sm, REG_CLKDIV, clkdiv);
    pio_write_reg(sys, pio, sm, REG_SHIFTCTRL, SHIFTCTRL_JOIN_TX);
}

// ============================================================================
// Construction
// ============================================================================

/// `n` rounded up to the alignment every part of the heap block starts on.
const fn aligned(n: usize) -> usize {
    (n + 7) & !7
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes, `syscalls` the kernel's syscall table, and `params`
/// the config TLV blob of `params_len` bytes (may be null when it is empty).
#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
#[link_section = ".text.module_new"]
pub unsafe extern "C" fn module_new(
    in_chan: i32,
    _out_chan: i32,
    _ctrl_chan: i32,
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
    // The tables the rasteriser borrows are reached through `me`: they live
    // as long as the instance, not as long as this call's `s`.
    let me = state as *mut State;
    let s = &mut *me;
    s.syscalls = syscalls as *const SyscallTable;
    let sys = &*s.syscalls;
    if !params.is_null() && params_len > 0 {
        params_def::parse_tlv(s, params, params_len);
    } else {
        params_def::set_defaults(s);
    }
    s.draw = in_chan;
    s.timer_handle = -1;
    s.bl_handle = -1;
    s.spi9 = Spi9 {
        cs: -1,
        sck: -1,
        sda: -1,
        rst: -1,
        command: 0,
        word: 0,
    };
    s.dma_handle = -1;
    s.pio_handles = [-1; 2];

    // Geometry.
    if s.width == 0 || s.width > MAX_WIDTH || s.height == 0 {
        return refuse(sys, b"width is 1 to 480 and height at least 1");
    }
    let bands = u32::from(s.height)
        .checked_div(u32::from(s.band_rows))
        .unwrap_or(0);
    if s.band_rows == 0
        || bands * u32::from(s.band_rows) != u32::from(s.height)
        || bands < MIN_SLOTS as u32
    {
        return refuse(
            sys,
            b"band_rows must divide height into three or more bands",
        );
    }
    let slots = u32::from(s.ring_rows)
        .checked_div(u32::from(s.band_rows))
        .unwrap_or(0);
    if slots * u32::from(s.band_rows) != u32::from(s.ring_rows)
        || slots < MIN_SLOTS as u32
        || slots > MAX_SLOTS as u32
        || slots > bands
    {
        return refuse(
            sys,
            b"ring_rows must be 3 to 32 bands of band_rows, and no more than height",
        );
    }
    if s.cache_bytes != 0 && (s.cache_bytes as usize) < BandCache::table_bytes(bands as u16) {
        return refuse(
            sys,
            b"cache_bytes must be 0 or hold four bytes for each band",
        );
    }
    if s.frame_bytes == 0 || (s.record_bytes as usize) < vd::HEADER + vd::BORDER_LEN {
        return refuse(
            sys,
            b"frame_bytes must be non-zero and record_bytes at least 84",
        );
    }
    if (s.path_bytes as usize) < 4 * usize::from(s.width).max(Painter::STROKE_CELLS) {
        return refuse(
            sys,
            b"path_bytes must hold a row and 129 cells, four bytes a pixel",
        );
    }
    if usize::from(s.layer_depth) > LAYER_DEPTH_MAX || s.mask_depth > s.layer_depth {
        return refuse(
            sys,
            b"layer_depth is at most 4 and mask_depth at most layer_depth",
        );
    }
    if s.dither > 1 {
        return refuse(sys, b"dither is 0 or 1");
    }
    if s.surface_fit > FIT_WHOLE {
        return refuse(sys, b"surface_fit is stretch or whole");
    }
    if s.filter_results > vd::filter::RESULTS_MAX || (s.filter_results != 0 && s.layer_depth == 0) {
        return refuse(
            sys,
            b"filter_results is at most 8, and a filter needs a layer_depth",
        );
    }
    let needs = filter_needs(s);
    if needs > s.filter_bytes as usize {
        Line::new(b"[st7701s] refusing to construct: filter_bytes must be at least ")
            .number(u32::try_from(needs).unwrap_or(u32::MAX))
            .send(sys, 1);
        return abi::answer::INVALID;
    }
    s.bands = bands as u16;
    s.slots = slots as u16;
    s.slot_bytes = u32::from(s.band_rows) * u32::from(s.width) * 2;

    // Pins: 16 data pins in a row, then DE, VSYNC, HSYNC and PCLK in a
    // row, in that order, all inside one 32-pin window.
    if s.vsync_pin != s.de_pin.wrapping_add(1)
        || s.hsync_pin != s.de_pin.wrapping_add(2)
        || s.pclk_pin != s.de_pin.wrapping_add(3)
    {
        return refuse(
            sys,
            b"de_pin, vsync_pin, hsync_pin and pclk_pin must be consecutive, in that order",
        );
    }
    let Some(gpio_base) = gpio_window(s.data0_pin, s.de_pin) else {
        return refuse(
            sys,
            b"the 16 data pins and the four control pins must all lie in GPIO 0-31 or all in 16-47",
        );
    };
    let data_end = u32::from(s.data0_pin) + 16;
    if u32::from(s.de_pin) < data_end && u32::from(s.de_pin) + 4 > u32::from(s.data0_pin) {
        return refuse(sys, b"the control pins overlap the data pins");
    }
    if s.pio_sync > 2 || s.pio_data > 2 || s.pio_sync == s.pio_data {
        return refuse(
            sys,
            b"pio_sync and pio_data must be two different PIO blocks",
        );
    }
    s.gpio_base = gpio_base;

    // Timing.
    let sys_hz = dev_sys_clock_hz(sys).max(MIN_SYS_HZ);
    let Some(t) = timing(sys_hz, s.refresh_mhz, s.width, s.height, s.band_rows) else {
        return refuse(sys, b"refresh_mhz is outside what the sync divider reaches");
    };
    if u64::from(t.pclk_hz) > u64::from(s.pclk_max_khz) * 1000
        || t.pclk_hz > sys_hz / DATA_CYCLES_PER_PIXEL
    {
        Line::new(b"[st7701s] refusing to construct: refresh_mhz ")
            .number(s.refresh_mhz)
            .text(b" needs a pixel clock of ")
            .number(t.pclk_hz / 1000)
            .text(b" kHz, above pclk_max_khz ")
            .number(s.pclk_max_khz)
            .text(b" or an eighth of the system clock ")
            .number(sys_hz / DATA_CYCLES_PER_PIXEL / 1000)
            .text(b" kHz")
            .send(sys, 1);
        return abi::answer::INVALID;
    }
    set_timing(s, &t);

    // The byte strings RES_REF records resolve against: each `pack` param
    // names a program of this instance, read where the node image holds it.
    let mut held = 0usize;
    for i in 0..PACKS {
        let len = usize::from(s.pack_lens[i]);
        if len == 0 {
            continue;
        }
        let param = s.pack_params[i];
        let Ok(Asset::InPlace(bytes)) = asset::open(sys, &param[..len]) else {
            return refuse(
                sys,
                b"a `pack` param must name an asset the node image keeps readable in place",
            );
        };
        core::ptr::write(
            (&raw mut s.held).cast::<Held<'static>>().add(held),
            Held::new(bytes),
        );
        held += 1;
    }

    // One block from the heap: the read buffer, two retained frames, the
    // resource arena, the scratch band, the ring, two buffers for
    // `surface0`, the band cache, the path cells and the band buffers.
    let scratch_bytes = usize::from(s.band_rows) * usize::from(s.width) * BAND_BPP;
    let ring_bytes = s.slot_bytes as usize * slots as usize;
    let [layer_bytes, mask_bytes, clip_bytes, filter_bytes] = buffer_bytes(s);
    let parts = [
        s.record_bytes as usize,
        s.frame_bytes as usize,
        s.frame_bytes as usize,
        s.resource_bytes as usize,
        scratch_bytes,
        ring_bytes,
        s.surface_bytes as usize,
        s.surface_bytes as usize,
        s.cache_bytes as usize,
        s.path_bytes as usize,
        layer_bytes,
        mask_bytes,
        clip_bytes,
        filter_bytes,
    ];
    let mut total = 0usize;
    for part in parts {
        total = total.saturating_add(aligned(part));
    }
    let Ok(total32) = u32::try_from(total) else {
        return abi::answer::NO_MEMORY;
    };
    let block = (sys.heap_alloc)(total32);
    if block.is_null() {
        Line::new(b"[st7701s] refusing to construct: the heap cannot hold the ")
            .number(total32)
            .text(b" bytes the params size (heap.arena_bytes below what heap_per_param sizes)")
            .send(sys, 1);
        return abi::answer::NO_MEMORY;
    }
    core::ptr::write_bytes(block, 0, total);
    let mut at = 0usize;
    let mut carve = |len: usize| {
        let p = block.add(at);
        at += aligned(len);
        p
    };
    let carry = carve(parts[0]);
    let frame_a = carve(parts[1]);
    let frame_b = carve(parts[2]);
    let arena = carve(parts[3]);
    s.scratch = carve(parts[4]);
    s.scratch_bytes = scratch_bytes;
    s.ring = carve(parts[5]);
    let surface_chan = dev_channel_port(sys, 0, 1);
    let cap = s.surface_bytes as usize;
    let buffers = if cap == 0 {
        [core::ptr::null_mut(); 2]
    } else {
        [carve(cap), carve(cap)]
    };
    core::ptr::write(
        &raw mut s.surface,
        Some(Input::new(surface_chan, buffers, cap)),
    );
    let cache = if s.cache_bytes == 0 {
        None
    } else {
        let memory = core::slice::from_raw_parts_mut(carve(parts[8]), parts[8]);
        BandCache::new(memory, s.bands)
    };
    core::ptr::write(&raw mut s.cache, cache);
    // Carved at an eight-byte boundary: a slice of `i32`.
    let cells = carve(parts[9]).cast::<i32>();
    let buffers = [
        carve(parts[10]),
        carve(parts[11]),
        carve(parts[12]),
        carve(parts[13]),
    ];

    let limits = limits(s);
    // The painter, held to every operation the build admits at the
    // instance's facts and band: a buffer the params leave short is
    // refused here, never met by a record.
    let painter = Painter::admitting(&mut (*me).stack, &mut (*me).clips)
        .with_paths(core::slice::from_raw_parts_mut(cells, parts[9] / 4))
        .with_paints(&mut (*me).paints);
    let painter = match lend_buffers(s, painter, buffers).admit(&limits, s.width, s.band_rows) {
        Ok(p) => p,
        Err(short) => {
            Line::new(b"[st7701s] refusing to construct: short of ")
                .text(short_text(short))
                .send(sys, 1);
            return abi::answer::INVALID;
        }
    };
    // SAFETY: each slice is a distinct part of this instance's state or
    // heap block, both of which live, unmoved, as long as the instance; the
    // state was zeroed above, and each table is filled before it is read.
    let sequence = vd::Sequence::with_ops(limits, &mut (*me).resources, &mut (*me).saves);
    let store = Store::new(
        &mut (*me).store_slots,
        core::slice::from_raw_parts_mut(arena, parts[3]),
        core::slice::from_raw_parts_mut((&raw mut s.held).cast::<Held<'static>>(), held),
    );
    core::ptr::write(
        &raw mut s.ingest,
        Some(Ingest::new(
            sequence,
            store,
            core::slice::from_raw_parts_mut(carry, parts[0]),
            [
                core::slice::from_raw_parts_mut(frame_a, parts[1]),
                core::slice::from_raw_parts_mut(frame_b, parts[2]),
            ],
            Index::new(&mut (*me).index),
        )),
    );
    core::ptr::write(&raw mut s.painter, Some(painter));
    // Zeroed state is not `None` for every option.
    core::ptr::write(&raw mut s.direct, None);
    core::ptr::write(&raw mut s.planned, None);
    if s.draw < 0 {
        write_own_frame(s, None);
    }

    // The panel: its timer and backlight, then its register interface; the
    // reset pulse, the registers and SLEEP_OUT run in the steps.
    s.timer_handle = (sys.provider_open)(
        abi::registry::timer::ID as u32,
        abi::registry::timer::CREATE,
        core::ptr::null_mut(),
        0,
    );
    if s.timer_handle < 0 {
        return s.timer_handle;
    }
    if s.bl_pin != NO_PIN {
        s.bl_handle = gpio_output(sys, s.bl_pin);
        if s.bl_handle < 0 {
            return s.bl_handle;
        }
        // The backlight is active low: dark until the scan runs.
        gpio_set(sys, s.bl_handle, 1);
    }
    if let Err(rc) = spi9_claim(s) {
        return rc;
    }
    timer_set(sys, s.timer_handle, 20);
    s.rows.load();
    s.phase = Phase::ResetHigh;
    0
}

/// The whole-number scale and first pixel of `extent` texels centred on
/// `panel` pixels at `scale`; a surface larger than the panel is cut evenly
/// at both edges, the odd pixel off the first.
fn centred(extent: u16, panel: u16, scale: i32) -> (i32, i32) {
    let size = i32::from(extent) * scale;
    ((i32::from(panel) - size) >> 1, size)
}

/// The frame drawn when `draw` is not wired: `surface0`, whole. Stretched,
/// it covers the panel: a source reaching past the surface is cut to it, so
/// the largest source there is names whatever the surface's extent turns
/// out to be. Under `FIT_WHOLE` a surface of `extent` is centred at the
/// largest whole-number scale the panel holds, at least 1, over black.
fn write_own_frame(s: &mut State, extent: Option<(u16, u16)>) {
    let mut dst = vd::Rect {
        x: 0,
        y: 0,
        w: i32::from(s.width) * vd::FX_ONE,
        h: i32::from(s.height) * vd::FX_ONE,
    };
    if let Some((w, h)) = extent.filter(|_| s.surface_fit == FIT_WHOLE) {
        let across = s.width.checked_div(w).unwrap_or(0);
        let down = s.height.checked_div(h).unwrap_or(0);
        let scale = i32::from(across.min(down).max(1));
        let ((x, w), (y, h)) = (centred(w, s.width, scale), centred(h, s.height, scale));
        dst = vd::Rect {
            x: x * vd::FX_ONE,
            y: y * vd::FX_ONE,
            w: w * vd::FX_ONE,
            h: h * vd::FX_ONE,
        };
    }
    let panel = vd::PRect {
        x: 0,
        y: 0,
        w: s.width,
        h: s.height,
    };
    let records = [
        vd::Record::Frame {
            generation: 0,
            revision: 1,
            damage: panel,
        },
        vd::Record::Surface {
            input: 0,
            filter: vd::FILTER_NEAREST,
            src: vd::PRect {
                x: 0,
                y: 0,
                w: u16::MAX,
                h: u16::MAX,
            },
            dst,
        },
        vd::Record::Commit { revision: 1 },
    ];
    let mut len = 0usize;
    for record in &records {
        let Some(room) = s.own_frame.get_mut(len..) else {
            break;
        };
        if let Some(n) = vd::write(room, record) {
            len += n;
        }
    }
    s.own_frame_len = len;
}

// ============================================================================
// Starting the scan
// ============================================================================

/// The pins the state machines are configured with, counted from the
/// block's GPIO base: HSYNC, VSYNC, DE and the sync machines', then the
/// DE and pixel machines'.
struct Layout {
    hsync: Pins,
    vsync: Pins,
    de: Pins,
    rgb: Pins,
}

fn layout(s: &State) -> Layout {
    let rel = |pin: u8| pin - s.gpio_base;
    // The data programs wait on input pins 4 to 7 for DE, VSYNC, HSYNC and
    // PCLK: the input base sits four pins below DE, around the window.
    let in_base = (rel(s.de_pin) + 32 - 4) % 32;
    Layout {
        hsync: Pins {
            side_base: rel(s.hsync_pin),
            side_count: 3,
            ..Pins::NONE
        },
        vsync: Pins {
            side_base: rel(s.vsync_pin),
            side_count: 2,
            ..Pins::NONE
        },
        de: Pins {
            side_base: rel(s.de_pin),
            side_count: 2,
            in_base,
            ..Pins::NONE
        },
        rgb: Pins {
            out_base: rel(s.data0_pin),
            out_count: 16,
            in_base,
            ..Pins::NONE
        },
    }
}

/// Claim block `which` (once: the claim is kept in the state for every
/// later call) and put it on the window's GPIO base with its machines
/// stopped. The kernel's answer when the claim is refused.
unsafe fn claim_block(s: &mut State, which: usize) -> Result<(), i32> {
    let sys = &*s.syscalls;
    if s.pio_handles[which] < 0 {
        let num = pio_of(s, which).num;
        let h = dev_raw_claim(sys, abi::platform::rp::raw_claim::family::PIO, num);
        if h < 0 {
            return Err(h);
        }
        s.pio_handles[which] = h;
    }
    let pio = pio_of(s, which);
    let mut base = [pio.num, (s.gpio_base == 16) as u8];
    pio_call(sys, pio, abi::registry::rp_raw::PIO_GPIOBASE, &mut base);
    pio_enable(sys, pio, 0x0F, false);
    Ok(())
}

/// Load `program` into block `pio` as program `which` of `origins`.
unsafe fn load_into(s: &mut State, pio: Pio, which: usize, program: &[u16]) -> Result<(), i32> {
    let origin = pio_load(&*s.syscalls, pio, program);
    if origin < 0 {
        return Err(origin);
    }
    if let Some(o) = s.origins.get_mut(which) {
        *o = origin as u8;
    }
    Ok(())
}

/// Take `t` as the scan's timing.
fn set_timing(s: &mut State, t: &Timing) {
    s.divider_256 = t.divider_256;
    s.achieved_mhz = t.achieved_mhz;
    s.band_us = t.band_us;
}

/// Whether the system clock is the one the scan needs (a measurement of it
/// may read a little low): the timing is then taken from it.
unsafe fn clock_ready(s: &mut State) -> bool {
    let sys_hz = dev_sys_clock_hz(&*s.syscalls);
    if sys_hz < MIN_SYS_HZ - MIN_SYS_HZ / 100 {
        return false;
    }
    let sys_hz = sys_hz.max(MIN_SYS_HZ);
    if let Some(t) = timing(sys_hz, s.refresh_mhz, s.width, s.height, s.band_rows) {
        set_timing(s, &t);
    }
    true
}

/// One part of the start: whether it was the last. The kernel's answer
/// when a call fails.
unsafe fn start_part(s: &mut State, part: Part) -> Result<bool, i32> {
    let sys = &*s.syscalls;
    let (sync, data) = (pio_of(s, SYNC), pio_of(s, DATA));
    let pins = layout(s);
    match part {
        // Sync block: machine 0 makes HSYNC and, one pin up, the pixel
        // clock; machine 1 makes VSYNC, counting machine 0's lines.
        Part::HsyncProgram => {
            claim_block(s, SYNC)?;
            load_into(s, pio_of(s, SYNC), 0, &pio_programs::HSYNC_PROGRAM)?;
        }
        Part::VsyncProgram => load_into(s, sync, 1, &pio_programs::VSYNC_PROGRAM)?,
        Part::SyncMachines => {
            pio_machine(
                sys,
                sync,
                0,
                LoadedProgram {
                    origin: s.origins[0],
                    wrap: (pio_programs::HSYNC_WRAP_TARGET, pio_programs::HSYNC_WRAP),
                    side_enable: pio_programs::HSYNC_SIDESET_OPT,
                },
                pins.hsync,
                s.divider_256 << 8,
            );
            pio_machine(
                sys,
                sync,
                1,
                LoadedProgram {
                    origin: s.origins[1],
                    wrap: (pio_programs::VSYNC_WRAP_TARGET, pio_programs::VSYNC_WRAP),
                    side_enable: pio_programs::VSYNC_SIDESET_OPT,
                },
                pins.vsync,
                CLKDIV_ONE,
            );
            pio_pin(sys, s.hsync_pin, sync, 0);
            pio_pin(sys, s.pclk_pin, sync, 0);
            pio_pin(sys, s.vsync_pin, sync, 0);
            pio_outputs(sys, sync, 0, pins.hsync.side_base, 2, pins.hsync);
            pio_outputs(sys, sync, 1, pins.vsync.side_base, 1, pins.vsync);
        }
        // Data block: machine 0 makes DE from the sync pins; machine 1
        // puts a pixel on the 16 data pins each pixel clock DE is high.
        Part::DeProgram => {
            claim_block(s, DATA)?;
            load_into(s, pio_of(s, DATA), 2, &pio_programs::RGB_DE_PROGRAM)?;
        }
        Part::PixelProgram => load_into(s, data, 3, &pio_programs::RGB_PROGRAM)?,
        Part::DataMachines => {
            pio_machine(
                sys,
                data,
                0,
                LoadedProgram {
                    origin: s.origins[2],
                    wrap: (pio_programs::RGB_DE_WRAP_TARGET, pio_programs::RGB_DE_WRAP),
                    side_enable: pio_programs::RGB_DE_SIDESET_OPT,
                },
                pins.de,
                CLKDIV_ONE,
            );
            pio_machine(
                sys,
                data,
                1,
                LoadedProgram {
                    origin: s.origins[3],
                    wrap: (pio_programs::RGB_WRAP_TARGET, pio_programs::RGB_WRAP),
                    side_enable: false,
                },
                pins.rgb,
                CLKDIV_ONE,
            );
            pio_pin(sys, s.de_pin, data, 0);
            pio_outputs(sys, data, 0, pins.de.side_base, 1, pins.de);
        }
        Part::DataPins => {
            for i in 0..16 {
                pio_pin(sys, s.data0_pin + i, data, 2);
            }
            pio_outputs(sys, data, 1, pins.rgb.out_base, 16, pins.rgb);
        }
        Part::Words => first_words(s),
        Part::Ring => lend_ring(s)?,
        Part::List => start_list(s)?,
        Part::Report => {
            say_scanning(s);
            return Ok(true);
        }
    }
    Ok(false)
}

/// Give each machine its first word.
unsafe fn first_words(s: &mut State) {
    let sys = &*s.syscalls;
    let (sync, data) = (pio_of(s, SYNC), pio_of(s, DATA));
    let [hsync_origin, vsync_origin, de_origin, rgb_origin] = s.origins;
    // Each program begins by pulling one word: the HSYNC and pixel
    // machines the width less one, the VSYNC and DE machines the height
    // less one.
    for (pio, origins) in [
        (sync, [hsync_origin, vsync_origin]),
        (data, [de_origin, rgb_origin]),
    ] {
        pio_restart(sys, pio, 0x03);
        pio_exec(sys, pio, 0, u16::from(origins[0]));
        pio_exec(sys, pio, 1, u16::from(origins[1]));
    }
    pio_push(sys, sync, 0, u32::from(s.width) - 1);
    pio_push(sys, sync, 1, u32::from(s.height) - 1);
    pio_push(sys, data, 0, u32::from(s.height) - 1);
    pio_push(sys, data, 1, u32::from(s.width) - 1);
}

/// Start the data machines, open the scan list and lend it the ring. The
/// kernel's answer when a call fails.
///
/// The data machines run first and take their words, so the FIFO the list
/// fills holds pixels only.
unsafe fn lend_ring(s: &mut State) -> Result<(), i32> {
    let sys = &*s.syscalls;
    pio_enable(sys, pio_of(s, DATA), 0x03, true);
    let handle = (sys.provider_open)(
        abi::registry::platform_dma_handle::ID as u32,
        dma_handle::CREATE,
        core::ptr::null(),
        0,
    );
    if handle < 0 {
        return Err(handle);
    }
    s.dma_handle = handle;
    let ring_bytes = s.slot_bytes as usize * usize::from(s.slots);
    let lent = dev_lend_open(sys, handle, LEND_IN, RING_LEND, s.ring, ring_bytes);
    if lent < 0 {
        return Err(lent);
    }
    Ok(())
}

/// Start the scan list, every entry fill. It fills the pixel machine's
/// FIFO and waits there: nothing moves until the sync machines run. The
/// kernel's answer when a call fails.
unsafe fn start_list(s: &mut State) -> Result<(), i32> {
    let sys = &*s.syscalls;
    let data = pio_of(s, DATA);
    // The pixel machine's TX FIFO: machine 1 of the data block.
    let dreq = data.num * 8 + 1;
    let mut arg = dma_raw::list_start::encode(
        RING_LEND,
        s.bands,
        dreq,
        dma_raw::flags::SIZE_HALF,
        u32::from(s.underrun_rgb565),
        s.slot_bytes / 2,
    );
    let rc = (sys.provider_call)(
        s.dma_handle,
        dma_handle::LIST_START,
        arg.as_mut_ptr(),
        arg.len(),
        core::ptr::null_mut(),
        0,
    );
    if rc < 0 {
        return Err(rc);
    }
    s.next = UNARMABLE_AT_START;
    s.next_entry = UNARMABLE_AT_START as u16;
    s.first_of_refresh = true;
    Ok(())
}

/// Start the sync machines, whose first frame the list is waiting for, and
/// light the panel.
unsafe fn start_sync(s: &mut State) {
    let sys = &*s.syscalls;
    pio_enable(sys, pio_of(s, SYNC), 0x03, true);
    if s.bl_handle >= 0 {
        gpio_set(sys, s.bl_handle, 0);
    }
    s.status_at_us = dev_micros(sys);
}

/// Say what is scanning.
unsafe fn say_scanning(s: &mut State) {
    let sys = &*s.syscalls;
    Line::new(b"[st7701s] scanning ")
        .number(u32::from(s.width))
        .text(b"x")
        .number(u32::from(s.height))
        .text(b" refresh_mhz=")
        .number(s.achieved_mhz)
        .text(b" divider=")
        .number(s.divider_256 >> 8)
        .text(b"+")
        .number(s.divider_256 & 0xFF)
        .text(b"/256 bands=")
        .number(u32::from(s.bands))
        .text(b" band_us=")
        .number(s.band_us)
        .text(b" ring=")
        .number(u32::from(s.slots))
        .text(b" gpio_base=")
        .number(u32::from(s.gpio_base))
        .send(sys, 3);
}

// ============================================================================
// Running
// ============================================================================

/// Read how far the scan has run.
unsafe fn read_scan(s: &mut State) {
    let sys = &*s.syscalls;
    let mut status = [0u8; dma_raw::list_status::LEN];
    let rc = (sys.provider_call)(
        s.dma_handle,
        dma_handle::LIST_STATUS,
        status.as_mut_ptr(),
        status.len(),
        core::ptr::null_mut(),
        0,
    );
    let Some((position, underruns)) = (rc >= 0)
        .then(|| dma_raw::list_status::decode(&status))
        .flatten()
    else {
        return;
    };
    let passed = position.wrapping_sub(s.sent);
    s.sent = position;
    s.list_underruns = underruns;
    if !s.past_start && s.sent >= UNARMABLE_AT_START {
        s.past_start = true;
    }
    let bands = u32::from(s.bands);
    let entry = u32::from(s.sent_entry) + passed % bands.max(1);
    s.refreshes = s
        .refreshes
        .wrapping_add(passed.checked_div(bands).unwrap_or(0))
        .wrapping_add((entry >= bands) as u32);
    s.sent_entry = (if entry >= bands { entry - bands } else { entry }) as u16;
}

/// Bands that went out as fill after a renderer could have armed them: a
/// wrapping count, as the list's is.
fn underruns(s: &State) -> u32 {
    let unarmable = if s.past_start {
        UNARMABLE_AT_START
    } else {
        s.sent.min(UNARMABLE_AT_START).min(s.list_underruns)
    };
    s.list_underruns.wrapping_sub(unarmable)
}

/// Read `surface0` until it has nothing more, its picture is complete, or
/// the step's time for it is spent: whether it may hold more.
unsafe fn read_surface(s: &mut State) -> bool {
    let sys = &*s.syscalls;
    let Some(surface) = s.surface.as_mut() else {
        return false;
    };
    let began = dev_micros(sys);
    while surface.pump(sys, INPUT_CHUNK) {
        if dev_micros(sys).wrapping_sub(began) >= INPUT_US {
            return true;
        }
    }
    false
}

/// Take records from `draw` until the buffered bytes end or a frame
/// commits.
unsafe fn read_draw(s: &mut State) {
    let sys = &*s.syscalls;
    let Some(ingest) = s.ingest.as_mut() else {
        return;
    };
    // No stream is taken until every held byte string has its digest.
    if s.draw < 0 || !ingest.prepare(HASH_BYTES_PER_STEP) {
        return;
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
            Event::NeedMore => return,
            Event::Ended | Event::Opened => {}
            Event::Faulted { fault, offset } => {
                Line::new(b"[st7701s] stream refused: ")
                    .text(raster::fault_text(fault))
                    .text(b" at byte ")
                    .number(offset.min(u64::from(u32::MAX)) as u32)
                    .send(sys, 1);
            }
            Event::Committed => {
                if !s.frame_waiting {
                    s.frame_waiting = true;
                    s.committed_at = s.next;
                }
                return;
            }
        }
    }
}

/// Move the renderer `count` bands on.
fn advance(s: &mut State, count: u32) {
    let bands = u32::from(s.bands).max(1);
    s.next = s.next.wrapping_add(count);
    let entry = u32::from(s.next_entry) + count % bands;
    if entry >= bands || count >= bands {
        s.first_of_refresh = true;
    }
    s.next_entry = (if entry >= bands { entry - bands } else { entry }) as u16;
    s.band_cost_us = 0;
}

/// What the first band of a refresh starts with: the mean cost of the
/// refresh before, the frame that committed, the raster frame that is
/// ready. A refresh shows one picture; a new frame or a new raster is a new
/// picture, whose cached bands are those of the one before and are
/// dropped.
unsafe fn begin_refresh(s: &mut State) {
    if let Some(mean) = s.refresh_cost_us.checked_div(s.refresh_bands) {
        s.render_us_per_band = mean;
    }
    s.refresh_cost_us = 0;
    s.refresh_bands = 0;
    s.was_late = core::mem::take(&mut s.late);
    let mut changed = false;
    let mut framed = false;
    if s.frame_waiting {
        s.frame_waiting = false;
        changed = true;
        framed = true;
        if s.next.wrapping_sub(s.committed_at) > u32::from(s.bands) {
            s.late_frames = s.late_frames.wrapping_add(1);
        }
        if let (Some(ingest), Some(painter)) = (s.ingest.as_mut(), s.painter.as_mut()) {
            ingest.present(painter);
        }
    }
    if let Some(surface) = s.surface.as_mut() {
        changed |= surface.commit();
    }
    if changed {
        plan_copies(s, framed);
        s.picture_refreshes = 0;
        s.slot_entry = [NO_ENTRY; MAX_SLOTS];
        s.encode_us = 0;
        if let Some(cache) = s.cache.as_mut() {
            cache.clear();
        }
    }
    s.picture_refreshes = s.picture_refreshes.saturating_add(1);
}

/// Find the bands of the picture shown that `surface0` is copied into,
/// when its frame is new (`framed`) or the surface has another extent or
/// format than the last plan was made for.
fn plan_copies(s: &mut State, framed: bool) {
    let surfaces = Rasters(s.surface.as_ref());
    let shown = surfaces
        .surface(0)
        .map(|t| (t.width(), t.height(), t.format()));
    if !framed && shown == s.planned {
        return;
    }
    s.planned = shown;
    s.direct = None;
    let Some((w, h, _)) = shown else {
        return;
    };
    if s.draw < 0 {
        write_own_frame(s, Some((w, h)));
    }
    if s.dither == 1 {
        // The dither is the conversion's, which a copied band never meets.
        return;
    }
    let surfaces = Rasters(s.surface.as_ref());
    let (Some(ingest), Some(painter)) = (s.ingest.as_ref(), s.painter.as_mut()) else {
        return;
    };
    let frame = if s.draw < 0 {
        s.own_frame.get(..s.own_frame_len)
    } else {
        ingest.frame().map(|(frame, _)| frame)
    };
    s.direct = frame.and_then(|frame| {
        Direct::plan(
            frame,
            painter,
            ingest.store(),
            &surfaces,
            (s.width, s.height),
            s.band_rows,
        )
    });
}

/// Draw band `next` into the scratch.
unsafe fn draw_band(s: &mut State) {
    let region = vd::PRect {
        x: 0,
        y: s.next_entry * s.band_rows,
        w: s.width,
        h: s.band_rows,
    };
    let own = Index::new(&mut []);
    let (Some(ingest), Some(painter)) = (s.ingest.as_ref(), s.painter.as_mut()) else {
        s.black = true;
        return;
    };
    let surfaces = Rasters(s.surface.as_ref());
    let retained = if s.draw < 0 {
        // Nothing to show before the surface has a frame.
        surfaces
            .surface(0)
            .and(s.own_frame.get(..s.own_frame_len))
            .map(|frame| (frame, &own))
    } else {
        ingest.frame()
    };
    let Some((frame, index)) = retained else {
        s.black = true;
        return;
    };
    s.black = false;
    let pixels = core::slice::from_raw_parts_mut(s.scratch, s.scratch_bytes);
    let Some(mut band) = Band::new(pixels, region) else {
        s.black = true;
        return;
    };
    // A band the frame's first operation paints whole needs no black
    // under it.
    let painted = index
        .backdrop()
        .is_some_and(|d| raster::intersect(d, region) == Some(region));
    if !painted {
        band.clear();
    }
    raster::replay(frame, index, painter, &mut band, ingest.store(), &surfaces);
}

/// Whether the band in hand is cached as it is converted, whatever that
/// costs: a picture that is late anyway, since that is what brings it back in
/// time, and one the ring has given no time to for [`CACHE_PATIENCE`]
/// refreshes. Any other band is cached by [`cache_a_slot`].
fn cache_at_once(s: &State) -> bool {
    s.picture_refreshes >= 2 && (s.was_late || s.picture_refreshes > CACHE_PATIENCE)
}

/// With no slot free to draw into, cache a band a slot still holds, if there
/// is one and the time for it: whether one was. Encoding a band costs about
/// what drawing it did, so what the ring is ahead by, less the band part
/// sent, has to cover it and the next band after it.
unsafe fn cache_a_slot(s: &mut State) -> bool {
    let sys = &*s.syscalls;
    let Some(cache) = s.cache.as_mut() else {
        return false;
    };
    if s.picture_refreshes < 2 {
        return false;
    }
    let cost_of = |entry: u16| {
        s.entry_cost
            .get(usize::from(entry))
            .map_or(s.band_us, |cost| (u32::from(*cost) + 1) * COST_US)
    };
    let next_us = if cache.holds(s.next_entry) {
        s.band_us / 2
    } else {
        cost_of(s.next_entry)
    };
    let ahead = (s.next.wrapping_sub(s.sent) as i32 - ARM_LEAD - 1).max(0) as u32;
    let spare = ahead.saturating_mul(s.band_us).saturating_sub(next_us);
    let found = s.slot_entry.iter().position(|&entry| {
        entry != NO_ENTRY
            && !cache.holds(u16::from(entry))
            && s.encode_us.max(cost_of(u16::from(entry))) <= spare
    });
    let Some(slot) = found else {
        return false;
    };
    let entry = core::mem::replace(&mut s.slot_entry[slot], NO_ENTRY);
    let bytes = s.slot_bytes as usize;
    let sent = core::slice::from_raw_parts(s.ring.add(slot * bytes), bytes);
    let began = dev_micros(sys);
    cache.encode(u16::from(entry), sent);
    let cost = dev_micros(sys).wrapping_sub(began) as u32;
    s.encode_us = s.encode_us.max(cost);
    true
}

/// Write band `next` into ring slot `slot`: black, from the cache, copied
/// from `surface0`, or converted from the scratch. A copied band is not
/// cached: keeping it would cost more than the copy. A converted band of a
/// picture past its first refresh is cached while the cache has room, from
/// its slot when there is time ([`cache_a_slot`]).
unsafe fn fill_slot(s: &mut State, slot: usize) {
    let bytes = s.slot_bytes as usize;
    let out = core::slice::from_raw_parts_mut(s.ring.add(slot * bytes), bytes);
    s.slot_entry[slot % MAX_SLOTS] = NO_ENTRY;
    if s.black {
        let rows = usize::from(s.band_rows);
        let black = Picture {
            stride: usize::from(s.width) * 2,
            from_stride: 0,
            left: usize::from(s.width),
            texels: 0,
            right: 0,
            kx: 1,
            ky: rows,
            first: rows,
            count: rows,
            border: 0,
        };
        if !s.rows.picture(&black, &[], out) {
            out.fill(0);
        }
        return;
    }
    if s.cached {
        if let Some(cache) = s.cache.as_ref() {
            cache.decode(s.next_entry, out);
        }
        return;
    }
    if s.copied {
        let surfaces = Rasters(s.surface.as_ref());
        let done = s.direct.as_ref().is_some_and(|direct| {
            surfaces.surface(direct.input()).is_some_and(|texels| {
                direct.band_rgb565(&texels, s.width, s.next_entry * s.band_rows, out, &s.rows)
            })
        });
        if !done {
            // Unreachable: the plan is made for the surface shown.
            out.fill(0);
        }
        return;
    }
    let region = vd::PRect {
        x: 0,
        y: s.next_entry * s.band_rows,
        w: s.width,
        h: s.band_rows,
    };
    let began = dev_micros(&*s.syscalls);
    let pixels = core::slice::from_raw_parts_mut(s.scratch, s.scratch_bytes);
    let Some(mut band) = Band::new(pixels, region) else {
        out.fill(0);
        return;
    };
    band.set_dither(s.dither == 1);
    let row_bytes = usize::from(s.width) * 2;
    for i in 0..usize::from(s.band_rows) {
        if let Some(row) = out.get_mut(i * row_bytes..(i + 1) * row_bytes) {
            band.row_rgb565(i32::from(region.y) + i as i32, row);
        }
    }
    let cost = s
        .band_cost_us
        .saturating_add(dev_micros(&*s.syscalls).wrapping_sub(began) as u32);
    if let Some(held) = s.entry_cost.get_mut(usize::from(s.next_entry)) {
        *held = (cost / COST_US).min(u32::from(u8::MAX)) as u8;
    }
    let at_once = cache_at_once(s);
    if let Some(cache) = s.cache.as_mut() {
        if at_once {
            cache.encode(s.next_entry, out);
        } else {
            s.slot_entry[slot % MAX_SLOTS] = u8::try_from(s.next_entry).unwrap_or(NO_ENTRY);
        }
    }
}

/// One piece of drawing: whether there may be another to do at once.
unsafe fn render(s: &mut State) -> Result<bool, i32> {
    let sys = &*s.syscalls;
    let ahead = s.next.wrapping_sub(s.sent) as i32;
    if !s.drawn {
        if ahead < ARM_LEAD {
            // The scan has caught the renderer. It does not chase: it
            // resumes at the first band it can still finish, one past the
            // nearest it could arm for each band period a band has been
            // costing.
            let lead = 1 + s.last_band_us / s.band_us.max(1);
            let lead = lead.min(u32::from(s.bands)) as i32;
            s.late = true;
            advance(s, (ARM_LEAD + lead - ahead) as u32);
        }
        let began_refresh = s.first_of_refresh;
        if s.first_of_refresh {
            s.first_of_refresh = false;
            begin_refresh(s);
        }
        s.cached = s.cache.as_ref().is_some_and(|c| c.holds(s.next_entry));
        s.copied = s.direct.as_ref().is_some_and(|d| d.takes(s.next_entry));
        s.band_cost_us = 0;
        if s.cached || s.copied {
            s.black = false;
        } else {
            let began = dev_micros(sys);
            draw_band(s);
            s.band_cost_us = dev_micros(sys).wrapping_sub(began) as u32;
        }
        s.drawn = true;
        // A band that is copied needs no drawing: it goes into its slot in
        // this piece, unless the piece began a refresh.
        if began_refresh || !(s.cached || s.copied) {
            return Ok(true);
        }
    }
    if ahead < ARM_LEAD {
        // Drawn too late to arm: it goes out as fill.
        s.late = true;
        s.last_band_us = s.band_cost_us.max(s.band_us);
        s.drawn = false;
        return Ok(true);
    }
    let slot = usize::from(s.slot_cursor);
    let busy =
        s.slot_armed & (1 << slot) != 0 && (s.sent.wrapping_sub(s.slot_free_at[slot]) as i32) < 0;
    // Its entry still belongs to the band a refresh earlier until the scan
    // has sent that one.
    if busy || ahead >= i32::from(s.bands) {
        return Ok(false);
    }
    let began = dev_micros(sys);
    fill_slot(s, slot);
    let mut arg = dma_raw::list_arm::encode(s.next_entry, slot as u32 * s.slot_bytes);
    let rc = (sys.provider_call)(
        s.dma_handle,
        dma_handle::LIST_ARM,
        arg.as_mut_ptr(),
        arg.len(),
        core::ptr::null_mut(),
        0,
    );
    let cost = s
        .band_cost_us
        .wrapping_add(dev_micros(sys).wrapping_sub(began) as u32);
    if rc >= 0 {
        s.slot_armed |= 1 << slot;
        s.slot_free_at[slot] = s.next.wrapping_add(1);
        s.slot_cursor = if slot + 1 >= usize::from(s.slots) {
            0
        } else {
            slot as u16 + 1
        };
    } else if rc != abi::answer::BUSY {
        return Err(rc);
    }
    // Refused as busy, the scan took the entry while the slot was being
    // filled: it goes out as fill, and the slot stays free.
    s.last_band_us = cost;
    s.refresh_cost_us = s.refresh_cost_us.wrapping_add(cost);
    s.refresh_bands += 1;
    s.drawn = false;
    advance(s, 1);
    Ok(true)
}

/// One piece of drawing: read how far the scan has run, then draw and arm
/// bands until no slot is free or [`DRAW_US`] has passed. Whether there may
/// be more to draw.
unsafe fn draw(s: &mut State) -> Result<bool, i32> {
    let sys = &*s.syscalls;
    read_scan(s);
    let began = dev_micros(sys);
    while render(s)? {
        if dev_micros(sys).wrapping_sub(began) >= DRAW_US {
            return Ok(true);
        }
    }
    Ok(cache_a_slot(s))
}

/// Whether, after a piece of drawing, the next is another rather than
/// input's: less than half the ring is ahead of the scan, and the bands it
/// would lose to input show as fill while input can wait. At most
/// [`DRAWS_PER_INPUT`] pieces follow each other so, so a renderer that never
/// gains on the scan still takes input.
fn draws_again(s: &mut State) -> bool {
    let ahead = s.next.wrapping_sub(s.sent) as i32 - ARM_LEAD;
    let short = ahead < i32::from(s.slots) / 2;
    if s.drawing && short && s.draws_in_a_row + 1 < DRAWS_PER_INPUT {
        s.draws_in_a_row += 1;
        return true;
    }
    s.draws_in_a_row = 0;
    false
}

/// Ask for the step that finds the next free slot. The list raises no event
/// the step can wait on: the scan frees a ring slot each band period, so
/// look again within an eighth of what the full ring can spare. The rest is
/// for the wake itself, which takes as long as the wait where the other core
/// has the flash cache, and for a stretch of bands that take longer than the
/// scan does.
unsafe fn look_again(s: &State) {
    let spare = u32::from(s.slots).saturating_sub(ARM_LEAD as u32).max(1);
    let within = (s.band_us.max(1) * spare / 8).max(1);
    dev_wake_at(&*s.syscalls, within / 2, within);
}

/// Emit the counters once a second, and the status line every `status_s`.
unsafe fn report(s: &mut State) {
    let sys = &*s.syscalls;
    let now_ms = dev_millis(sys);
    if now_ms.wrapping_sub(s.metrics_at_ms) >= 1000 {
        s.metrics_at_ms = now_ms;
        if dev_telemetry_enabled(sys) {
            let me = dev_self_index(sys);
            if me >= 0 {
                let (me, t) = (me as u16, dev_micros(sys));
                let counter = abi::contracts::telemetry::METRIC_COUNTER;
                let level = abi::contracts::telemetry::METRIC_UPDOWN;
                dev_telemetry_metric(sys, -1, me, t, counter, 0, u64::from(s.refreshes));
                dev_telemetry_metric(sys, -1, me, t, counter, 1, u64::from(underruns(s)));
                dev_telemetry_metric(sys, -1, me, t, counter, 2, u64::from(s.late_frames));
                dev_telemetry_metric(sys, -1, me, t, level, 3, u64::from(s.render_us_per_band));
                dev_telemetry_metric(sys, -1, me, t, level, 4, u64::from(s.achieved_mhz));
            }
        }
    }
    if s.status_s == 0 {
        return;
    }
    let now = dev_micros(sys);
    let elapsed = now.wrapping_sub(s.status_at_us);
    if elapsed < u64::from(s.status_s) * 1_000_000 {
        return;
    }
    // The rate the scan ran at since the last line, from bands sent.
    let bands = u64::from(s.sent.wrapping_sub(s.status_sent));
    let measured = (bands * 1_000_000_000)
        .checked_div(u64::from(s.bands) * elapsed)
        .unwrap_or(0);
    s.status_at_us = now;
    s.status_sent = s.sent;
    Line::new(b"[st7701s] measured_mhz=")
        .number(measured.min(u64::from(u32::MAX)) as u32)
        .text(b" refreshes=")
        .number(s.refreshes)
        .text(b" underruns=")
        .number(underruns(s))
        .text(b" cached_bands=")
        .number(u32::from(s.cache.as_ref().map_or(0, |c| c.cached())))
        .text(b" cache_used=")
        .number(s.cache.as_ref().map_or(0, |c| c.used()) as u32)
        .text(b" late_frames=")
        .number(s.late_frames)
        .text(b" render_us_per_band=")
        .number(s.render_us_per_band)
        .text(b" band_us=")
        .number(s.band_us)
        .send(sys, 3);
}

unsafe fn fail(s: &mut State, what: &[u8], rc: i32) -> StepReturn {
    Line::new(b"[st7701s] ")
        .text(what)
        .text(b" failed: answer ")
        .number(rc.unsigned_abs())
        .send(&*s.syscalls, 1);
    s.phase = Phase::Failed;
    StepReturn::error(rc)
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the instance block this module's
/// `module_new` initialised, live and exclusively this module's for the call.
#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
#[link_section = ".text.module_step"]
pub unsafe extern "C" fn module_step(state: *mut c_void) -> StepReturn {
    let s = &mut *(state as *mut State);
    let sys = &*s.syscalls;
    // The block the start claims first says what clock the scan needs, and
    // the chip may have been running slower until then.
    let clock_settled =
        s.phase != Phase::Start || s.start_part != Part::VsyncProgram || clock_ready(s);
    match s.phase {
        Phase::ResetHigh => {
            if timer_expired(sys, s.timer_handle) {
                gpio_set(sys, s.spi9.rst, 0);
                timer_set(sys, s.timer_handle, 20);
                s.phase = Phase::ResetLow;
            }
            StepReturn::Continue
        }
        Phase::ResetLow => {
            if timer_expired(sys, s.timer_handle) {
                gpio_set(sys, s.spi9.rst, 1);
                timer_set(sys, s.timer_handle, 200);
                s.phase = Phase::ResetRelease;
            }
            StepReturn::Continue
        }
        Phase::ResetRelease => {
            if timer_expired(sys, s.timer_handle) {
                s.phase = Phase::Registers;
                // No timer runs into the next phase: ask for its step.
                dev_wake_self(sys);
            }
            StepReturn::Continue
        }
        Phase::Registers => {
            if !spi9_program_word(s) {
                spi9_command_held(s, init_seq::CMD_SLEEP_OUT);
                timer_set(sys, s.timer_handle, 120);
                s.phase = Phase::SleepOut;
            } else {
                // One register word a step.
                dev_wake_self(sys);
            }
            StepReturn::Continue
        }
        Phase::SleepOut => {
            if timer_expired(sys, s.timer_handle) {
                gpio_set(sys, s.spi9.cs, 1);
                spi9_command_held(s, init_seq::CMD_DISPLAY_ON);
                timer_set(sys, s.timer_handle, 120);
                s.phase = Phase::DisplayOn;
            }
            StepReturn::Continue
        }
        Phase::DisplayOn => {
            if timer_expired(sys, s.timer_handle) {
                gpio_set(sys, s.spi9.cs, 1);
                s.phase = Phase::Start;
                s.start_part = Part::HsyncProgram;
                dev_wake_self(sys);
            }
            StepReturn::Continue
        }
        // One part a step, each step its own: no burst carries the start
        // into the next part or into the first band.
        Phase::Start if !clock_settled => {
            s.clock_waits += 1;
            if s.clock_waits > CLOCK_WAITS {
                return fail(
                    s,
                    b"starting the scan (the system clock stays below 150 MHz: another module holds it)",
                    abi::answer::IO_FAILED,
                );
            }
            dev_wake_in(sys, 1000);
            StepReturn::Continue
        }
        Phase::Start => match start_part(s, s.start_part) {
            Ok(last) => {
                match s.start_part.next() {
                    Some(next) if !last => s.start_part = next,
                    _ => s.phase = Phase::Fill,
                }
                // The next part, or the first bands, in the next step.
                dev_wake_self(sys);
                StepReturn::Continue
            }
            Err(rc) if rc == abi::answer::NO_MEMORY => fail(
                s,
                b"starting the scan (no DMA channel is free, or the kernel's list table has no room for this many bands)",
                rc,
            ),
            Err(rc) => fail(s, b"starting the scan", rc),
        },
        // The ring full before the first frame leaves: the scan starts with
        // every slot ahead of it, not chasing the first band.
        Phase::Fill => match draw(s) {
            Ok(more) => {
                if more {
                    dev_wake_self(sys);
                } else {
                    start_sync(s);
                    s.phase = Phase::Run;
                    // The scan runs from here: the next step is due by the
                    // ring, not at the domain's next pass.
                    look_again(s);
                }
                StepReturn::Continue
            }
            Err(rc) => fail(s, b"arming a band", rc),
        },
        Phase::Run => {
            let began = dev_micros(sys);
            loop {
                let more = if s.input_turn {
                    read_draw(s);
                    read_surface(s) || s.drawing
                } else {
                    s.drawing = match draw(s) {
                        Ok(drawing) => drawing,
                        Err(rc) => return fail(s, b"arming a band", rc),
                    };
                    true
                };
                s.input_turn = !s.input_turn && !draws_again(s);
                if !more {
                    break;
                }
                if dev_micros(sys).wrapping_sub(began) >= STEP_US {
                    report(s);
                    return StepReturn::Burst;
                }
            }
            report(s);
            look_again(s);
            StepReturn::Continue
        }
        Phase::Failed => StepReturn::error(abi::answer::IO_FAILED),
    }
}

fluxor_rt::wasm_entry!();
