//! The `gpu` build: the retained frame drawn by the GPU behind `commands`,
//! and shown by it, with the processor ready to draw every frame instead.
//!
//! One painter resolves the records either way. For the GPU it paints a
//! `Scene`, whose records and lists this file uploads with the pictures they
//! name; the shader, translated from the pixel rules the processor compiles,
//! gives every pixel the byte a `Band` would have. So which of the two drew a
//! frame shows nowhere but in the time it took, and the module chooses by
//! frame:
//!
//! - until the device has answered, both forms of its shader have compiled and
//!   the picture of `check` has come back as the processor draws it, the
//!   processor draws;
//! - a frame that needs more bytes of its own than the stage holds is the
//!   processor's, and its pictures go up a stage at a time meanwhile;
//! - so is a frame the scene has no record for, and every frame once the
//!   device is lost or refuses something, or its display does not show its
//!   frames, until a device answers again.
//!
//! # Showing
//!
//! With a display on the GPU's side (`FEATURE_PRESENT_HANDOFF`) a finished
//! frame is exported to it and no pixel comes back; `pixels` then carries the
//! processor's frames alone, and the page or the display shows whichever came
//! last. The two never overlap: the processor's frame waits for the exported
//! ones to be answered, and the GPU's for `pixels` to be read empty. Without
//! one the changed rows are read back and sent on `pixels`.
//!
//! What each holder of the picture lacks is kept as a box: each target of the
//! GPU's, and the consumer of `pixels`. A frame draws the box of the one it
//! goes to and adds its own to the others.
//!
//! # Over layers
//!
//! With `placed` the picture is transparent where a layer shows. An exported
//! frame is premultiplied, as a canvas or a display over another takes it, and
//! its set of layers goes in the request that exports it. One read back is
//! straight, as the processor's are, and its set goes out on `placement` just
//! ahead of the region it shows with: `placement` has one set for each frame
//! that shows on `pixels`, whoever drew it, and none for any other.

use super::*;
use abi::contracts::telemetry::METRIC_COUNTER;
use abi::wire::le;
use fluxor_sdk::gpu::{
    self as gw, item_begin_pass_ext, item_copy_buffer_texture, item_draw_ext, item_end_pass,
    BindSet, BufferCopy, ClientEvent, ClientProgram, ClientResource, ColourAttachment, CopyExtent,
    DepthAttachment, DrawRange, GpuClient, Outcome, PackBinding, PackSpec, PassExt, Pending,
    RasterExt, RasterState, SurfaceExport, TextureCopy, TextureDesc, PEND_WORK,
};
use fluxor_sdk::video::raster::atlas::{Copy as Staged, Lack, Picture, Shelf, Shelves, Textures};
use fluxor_sdk::video::raster::layout::CORNERS_AT;
use fluxor_sdk::video::raster::scene::{self, Cause, Clear, Extent, Scene, Square};
use gw::video_scanout as vs;

/// The rasteriser's shader, which the build translates from
/// `fluxor_sdk::video::raster::rules`: what its two forms share, and what each
/// has behind that.
const SHARED: &[u8] = include_bytes!(concat!(env!("FLUXOR_GENERATED"), "/raster_shared.wgsl"));
const FULL: &[u8] = include_bytes!(concat!(env!("FLUXOR_GENERATED"), "/raster_scene.wgsl"));
const LIGHT: &[u8] = include_bytes!(concat!(env!("FLUXOR_GENERATED"), "/raster_plain.wgsl"));

/// Frames on the GPU at once, each with buffers of its own, so that none is
/// filled again while the GPU reads it.
const SETS: usize = 2;
/// Pictures the GPU draws into by turns: one a display holds, one it draws,
/// and one to go on with.
const TARGETS: usize = 3;
/// Side of the textures. A place in one is packed in twelve bits each way.
const SIDE: u16 = 2048;
const _: () = assert!(SIDE as u32 <= CORNERS_AT + 1);
/// Rows of pictures each texture may be cut into.
const SHELVES: usize = 256;
/// Pictures staged at a time.
const COPIES: usize = 192;
/// Copies in one submission.
const COPIES_EACH: usize = 48;

// The names of what the client asks for.
const RECORDS: u32 = 1;
const LISTS: u32 = RECORDS + SETS as u32;
const STAGE: u32 = LISTS + SETS as u32;
const TEXELS: u32 = STAGE + SETS as u32;
const MARKS: u32 = TEXELS + 1;
const CHECK: u32 = MARKS + 1;
const TARGET: u32 = CHECK + 1;
const NAMES_END: u32 = TARGET + TARGETS as u32;
const RESOURCES: usize = NAMES_END as usize;
// And of its programs, the shader's two forms: the full one, and the light one,
// which draws the plain squares.
const FULL_FORM: u32 = 1;
const LIGHT_FORM: u32 = FULL_FORM + 1;
const FORMS_END: u32 = LIGHT_FORM + 1;
const FORMS: usize = (FORMS_END - FULL_FORM) as usize;
/// Requests whose answers have not come.
const PENDING: usize = 64;
/// Those kept for what the answers ask for in turn: of each export, the
/// fences of it and of its drawing and its surface, one of which takes the
/// place of the export itself.
const SPARE: usize = 2 * TARGETS + 2;

// What a request is for, in the high byte of its tag. The client's own tags,
// the names above, are for nothing here.
const FOR: u32 = 0xFF << 24;
const FOR_NOTHING: u32 = 0;
/// The rest is the target.
const FOR_EXPORT: u32 = 1 << 24;
const FOR_READ: u32 = 2 << 24;
/// The rest is how many bytes.
const FOR_UPLOAD: u32 = 3 << 24;

/// Bytes of one outcome record.
const INBOUND: usize = gw::MAX_RECORD;
/// Bytes of a request that is not an upload or the program.
const REQUEST: usize = 256 + COPIES_EACH * gw::COPY_ITEM_LEN_BT;
/// Bytes of the short requests that answer outcomes.
const ACKS: usize = 2048;
/// Bytes of those that one outcome asks for, at most: of a failed export its
/// two fences and its surface, and the fences of the drawings then dropped.
const ACK: usize = (3 + TARGETS) * (gw::HEADER_LEN + 8);
/// Bytes ahead of an upload's own.
const UPLOAD_HEAD: usize = gw::HEADER_LEN + 24;
/// Bytes one upload carries.
const UPLOAD: usize = gw::MAX_PAYLOAD as usize - 24;
/// Room for a form's text, and as much again for its pack: what goes ahead of
/// the text, and the last line of the light form's.
const PACK: usize = SHARED.len()
    + if FULL.len() > LIGHT.len() {
        FULL.len()
    } else {
        LIGHT.len()
    }
    + 1024;
/// `1.0`, as the contract carries a clear value.
const ONE: u32 = 0x3F80_0000;
/// Frames the processor draws after one the textures had no room for, at
/// first and at most.
const REST: u32 = 30;
const REST_MOST: u32 = 1920;
/// Frames between two emissions of the metrics.
const FRAMES_PER_METRICS: u32 = 64;

/// The smallest stage: a program goes up through it, its text, its pack and the
/// request that carries it side by side.
const STAGE_LEAST: usize = 128 * 1024;
const _: () = assert!(3 * PACK + 1024 <= STAGE_LEAST);
/// Bytes of the largest set of layers, which an export carries.
const SET: usize = vs::PLACEMENT_MAX;
const _: () = assert!(gw::HEADER_LEN + gw::EXPORT_SURFACE_LEN + SET <= REQUEST);
/// The least the picture of `check` is written in: a build that cannot hold
/// it would never draw on the GPU.
const RECORDS_KB_LEAST: u16 = 4;
const PICTURES_LEAST: u16 = 16;

/// The heap this build takes besides what its params size, the padding
/// between its parts included.
pub const HEAP: usize = 128
    + INBOUND
    + REQUEST
    + scene::BENCH
    + 2 * SHELVES * core::mem::size_of::<Shelf>()
    + COPIES * core::mem::size_of::<Staged>()
    + RESOURCES * core::mem::size_of::<ClientResource>()
    + FORMS * core::mem::size_of::<ClientProgram>()
    + PENDING * core::mem::size_of::<Pending>();
/// Heap bytes of each unit of `lists_kb`, the lists and a square for every
/// four words of them, and of each of `pictures`, one in either texture: the
/// terms of the variant's `heap_per_param`.
const LISTS_HEAP_EACH: usize = 1536;
const PICTURE_HEAP_EACH: usize = 80;
const _: () = assert!(1024 + 1024 / 16 * core::mem::size_of::<Square>() <= LISTS_HEAP_EACH);
const _: () = assert!(2 * core::mem::size_of::<Picture>() <= PICTURE_HEAP_EACH);

/// The output `commands`, among the module's.
pub const COMMANDS_PORT: u8 = 2;

pub const RECORDS_KB_DEFAULT: u16 = 256;
pub const LISTS_KB_DEFAULT: u16 = 384;
pub const UPLOAD_KB_DEFAULT: u16 = 512;
pub const PICTURES_DEFAULT: u16 = 2048;
pub const TEXEL_LAYERS_DEFAULT: u8 = 2;
pub const MARK_LAYERS_DEFAULT: u8 = 1;

/// The params of this build, and the parts of the heap they size.
pub struct Params {
    pub records_kb: u16,
    pub lists_kb: u16,
    pub upload_kb: u16,
    pub pictures: u16,
    pub texel_layers: u8,
    pub mark_layers: u8,
    parts: Parts,
}

/// The parts of the heap block this build carves.
#[derive(Clone, Copy)]
struct Parts {
    records: *mut u32,
    lists: *mut u32,
    squares: *mut Square,
    stage: *mut u8,
    pictures: [*mut Picture; 2],
    shelves: [*mut Shelf; 2],
    copies: *mut Staged,
    inbound: *mut u8,
    request: *mut u8,
    bench: *mut u8,
    resources: *mut ClientResource,
    programs: *mut ClientProgram,
    pending: *mut Pending,
}

impl Params {
    /// Why the params do not stand, if they do not.
    pub fn refusal(&self) -> Option<&'static [u8]> {
        if self.stage() < STAGE_LEAST {
            Some(b"[draw_raster] refusing to construct: upload_kb must be at least 128")
        } else if self.records_kb < RECORDS_KB_LEAST
            || self.lists_kb == 0
            || self.pictures < PICTURES_LEAST
        {
            Some(b"[draw_raster] refusing to construct: records_kb must be at least 4, pictures at least 16 and lists_kb non-zero")
        } else if self.texel_layers == 0 || self.mark_layers == 0 {
            Some(b"[draw_raster] refusing to construct: texel_layers and mark_layers must be non-zero")
        } else {
            None
        }
    }

    fn squares(&self) -> usize {
        usize::from(self.lists_kb) * 1024 / 16
    }

    /// Bytes of the stage.
    fn stage(&self) -> usize {
        usize::from(self.upload_kb) * 1024
    }

    /// Carve the parts out of the heap block.
    unsafe fn carve(&mut self, c: &mut Carve) {
        let pictures = usize::from(self.pictures);
        let mut take = |n: usize| c.take(n);
        self.parts = Parts {
            records: take(usize::from(self.records_kb) * 1024).cast(),
            lists: take(usize::from(self.lists_kb) * 1024).cast(),
            squares: take(self.squares() * core::mem::size_of::<Square>()).cast(),
            stage: take(self.stage()),
            pictures: [
                take(pictures * core::mem::size_of::<Picture>()).cast(),
                take(pictures * core::mem::size_of::<Picture>()).cast(),
            ],
            shelves: [
                take(SHELVES * core::mem::size_of::<Shelf>()).cast(),
                take(SHELVES * core::mem::size_of::<Shelf>()).cast(),
            ],
            copies: take(COPIES * core::mem::size_of::<Staged>()).cast(),
            inbound: take(INBOUND),
            request: take(REQUEST),
            bench: take(scene::BENCH),
            resources: take(RESOURCES * core::mem::size_of::<ClientResource>()).cast(),
            programs: take(FORMS * core::mem::size_of::<ClientProgram>()).cast(),
            pending: take(PENDING * core::mem::size_of::<Pending>()).cast(),
        };
    }
}

/// Carve what this build takes out of the instance's heap block.
///
/// # Safety
/// As `super::carve`.
pub unsafe fn carve(s: &mut State, c: &mut Carve) {
    s.gpu_params.carve(c);
}

/// Make the GPU half of the instance. Whether its tables could be.
///
/// # Safety
/// `super::carve` has placed the parts of the heap block.
pub unsafe fn build(s: &mut State, outcomes: i32) -> bool {
    let sys = &*s.syscalls;
    let commands = dev_channel_port(sys, 1, COMMANDS_PORT);
    let ports = (commands, outcomes, s.pixels, s.placement);
    let gpu = Gpu::new(sys, ports, placed(s), &s.gpu_params);
    let made = gpu.is_some();
    core::ptr::write(&raw mut s.gpu, gpu);
    made
}

/// `n` entries at `at`, each written as `value`.
///
/// # Safety
/// `at` is room for them, this instance's alone and as long as it lives.
unsafe fn table<T: Copy>(at: *mut T, n: usize, value: T) -> &'static mut [T] {
    for i in 0..n {
        core::ptr::write(at.add(i), value);
    }
    core::slice::from_raw_parts_mut(at, n)
}

/// Where the device is on its way to drawing frames.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Its facts are asked for, or are to be.
    Asking,
    /// Its buffers, textures and programs are being made.
    Building,
    /// It is drawing the picture of `check`.
    Checking,
    /// It draws frames.
    Drawing,
    /// It draws nothing more; what it holds is given back.
    Off,
}

/// What of the frame in hand goes out next. Its uploads go one after another,
/// ahead of all that reads them, so that a provider can hand them to the GPU
/// together.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Part {
    /// Nothing is in hand: the records, the lists and the stage are free.
    None,
    /// The staged bytes, from this one on.
    Stage(usize),
    Records(usize),
    Lists(usize),
    /// The copies out of the stage, from this one on.
    Copies(usize),
    Draw,
    /// The export or the readback.
    Show,
}

/// The frame in hand.
#[derive(Clone, Copy)]
struct Frame {
    /// The scene, or `None` when only its pictures go up.
    scene: Option<Extent>,
    set: usize,
    /// The target it is drawn into, or `TARGETS` for the picture of `check`.
    target: usize,
    /// Every pixel of the target is drawn.
    clear: bool,
}

/// A picture the GPU draws into.
#[derive(Clone, Copy)]
struct Kept {
    /// Drawn and not yet shown.
    busy: bool,
    /// The display was given it and has not answered.
    out: bool,
    /// What the frame on its way in it changed.
    region: Option<vd::PRect>,
    /// What it lacks of the picture.
    stale: Option<vd::PRect>,
    /// The fence of the drawing its export names, until the export has ended.
    fence: u64,
    /// That drawing is done.
    drawn: bool,
    /// The surface it was exported as; `HANDLE_NONE` for none.
    surface: u64,
    /// The frame in it, counted from 1.
    serial: u32,
    /// It was exported a second time.
    again: bool,
}

impl Kept {
    const NONE: Kept = Kept {
        busy: false,
        out: false,
        region: None,
        stale: None,
        fence: gw::HANDLE_NONE,
        drawn: false,
        surface: gw::HANDLE_NONE,
        serial: 0,
        again: false,
    };
}

/// What is to be shown next.
#[derive(Clone, Copy)]
struct Want {
    surface: (u16, u16),
    region: vd::PRect,
    black: bool,
    /// It is the processor's to draw.
    here: bool,
}

/// The request on its way to `commands`.
struct Out {
    head: *const u8,
    head_len: usize,
    body: *const u8,
    body_len: usize,
    sent: usize,
}

impl Out {
    const NONE: Out = Out {
        head: core::ptr::null(),
        head_len: 0,
        body: core::ptr::null(),
        body_len: 0,
        sent: 0,
    };
}

/// The rows of a frame on their way to `pixels`.
#[derive(Clone, Copy)]
struct Rows {
    /// Bytes of the frame passed on.
    passed: usize,
    /// Bytes the region whose header went out last still lacks.
    open: usize,
}

/// What the module counts, in the order of `[observability] metrics`.
#[derive(Clone, Copy)]
struct Counts {
    frames: [u32; 2],
    pixels: [u64; 2],
    uploaded: u64,
    losses: u32,
}

pub struct Gpu {
    commands: i32,
    outcomes: i32,
    /// The picture is shown over layers.
    placed: bool,
    /// The output that says where they lie under the frames of `pixels`;
    /// negative when there are none to say.
    placement: i32,
    client: GpuClient<'static>,
    textures: Textures<'static>,
    records: &'static mut [u32],
    lists: &'static mut [u32],
    squares: &'static mut [Square],
    /// Where a scene works its pictures out.
    bench: &'static mut [u8],
    /// The stage again, for the program and for the rows of `check`: no
    /// picture is staged while either is in hand.
    spare: *mut u8,
    /// Bytes of the stage.
    stage: usize,
    inbound: &'static mut [u8],
    held: usize,
    request: &'static mut [u8],
    acks: [u8; ACKS],
    acks_len: usize,
    out: Out,
    phase: Phase,
    asked: bool,
    /// Finished frames go to a display on the GPU's side.
    exports: bool,
    /// Bytes of uploads and readbacks the device holds at a time: a request
    /// past that is refused. 0 where it states no such limit.
    staging: u64,
    /// The configuration of that display.
    generation: u32,
    /// Frames one after another it could not take as they are.
    unfit: usize,
    part: Part,
    frame: Frame,
    /// The target to export a second time.
    resend: Option<usize>,
    /// The last submission that reads each set, by its correlation; 0 once it
    /// has been answered.
    sets: [u64; SETS],
    /// The set of the next frame.
    set: usize,
    /// The extent of the targets.
    extent: (u16, u16),
    targets: [Kept; TARGETS],
    /// The layers under the frame drawn last in each target.
    under: [Layers; TARGETS],
    serial: u32,
    /// The target being read back.
    reading: Option<usize>,
    /// The next part of it is to be asked for.
    read_on: bool,
    rows: Rows,
    /// The region begun last lost its frame: it is ended with black.
    torn: bool,
    want: Option<Want>,
    /// What the consumer of `pixels` lacks of the picture.
    pixels_stale: Option<vd::PRect>,
    /// The processor drew the last frame.
    here: bool,
    /// What `pixels` takes when it is empty.
    pixels_room: i32,
    /// Pictures of the retained frame are still to go up.
    warm: bool,
    /// Frames left to the processor for want of room in the textures, and how
    /// many the next time.
    rest: u32,
    rest_next: u32,
    counts: Counts,
    /// Layers of the textures: the texels' and the marks'.
    layers: (u8, u8),
}

/// The box around `a` and `b`.
fn join(a: Option<vd::PRect>, b: vd::PRect) -> vd::PRect {
    let Some(a) = a else {
        return b;
    };
    let (x, y) = (a.x.min(b.x), a.y.min(b.y));
    let far = |p: u16, q: u16| u32::from(p) + u32::from(q);
    vd::PRect {
        x,
        y,
        w: (far(a.x, a.w).max(far(b.x, b.w)) - u32::from(x)) as u16,
        h: (far(a.y, a.h).max(far(b.y, b.h)) - u32::from(y)) as u16,
    }
}

fn whole((w, h): (u16, u16)) -> vd::PRect {
    vd::PRect { x: 0, y: 0, w, h }
}

/// Put `part` behind the `len` bytes of text in `out`: how many there are then.
fn append(out: &mut [u8], len: usize, part: &[u8]) -> Option<usize> {
    let end = len.checked_add(part.len())?;
    for (to, b) in out.get_mut(len..end)?.iter_mut().zip(part) {
        *to = *b;
    }
    Some(end)
}

/// `scene`, its pixels as `given` says: opaque with `None`.
fn begun<'a>(
    scene: Scene<'a, Textures<'static>>,
    given: Option<Clear>,
) -> Scene<'a, Textures<'static>> {
    match given {
        Some(answers) => scene.clear(answers),
        None => scene,
    }
}

/// The set that says `layers` lie under a picture of `extent`, in the front of
/// `out`.
fn set_of<'b>(layers: &Layers, extent: (u16, u16), out: &'b mut [u8; SET]) -> &'b [u8] {
    let n = set_len(layers);
    for (at, to) in out.chunks_exact_mut(vp::RECORD_SIZE).take(n).enumerate() {
        for (to, b) in to.iter_mut().zip(set_record(extent, layers, at)) {
            *to = b;
        }
    }
    out.get(..n * vp::RECORD_SIZE).unwrap_or(&[])
}

impl Gpu {
    /// The GPU half over its carved parts. Nothing is asked of the GPU yet.
    ///
    /// # Safety
    /// The parts of `params` were carved from a block that lives, unmoved,
    /// as long as the instance.
    unsafe fn new(
        sys: &SyscallTable,
        (commands, outcomes, pixels, placement): (i32, i32, i32, i32),
        placed: bool,
        params: &Params,
    ) -> Option<Gpu> {
        let parts = params.parts;
        let pictures = usize::from(params.pictures);
        let [texels, marks] = parts.pictures;
        let [texel_shelves, mark_shelves] = parts.shelves;
        let shelves = |pictures_at: *mut Picture, shelves_at: *mut Shelf, layers: u8| {
            Shelves::new(
                SIDE,
                layers,
                table(pictures_at, pictures, Picture::EMPTY),
                table(shelves_at, SHELVES, Shelf::EMPTY),
            )
        };
        let textures = Textures::new(
            shelves(texels, texel_shelves, params.texel_layers)?,
            shelves(marks, mark_shelves, params.mark_layers)?,
            table(parts.stage, params.stage(), 0),
            table(parts.copies, COPIES, Staged::EMPTY),
        );
        Some(Gpu {
            commands,
            outcomes,
            placed,
            placement,
            client: GpuClient::new(
                table(parts.resources, RESOURCES, ClientResource::EMPTY),
                table(parts.programs, FORMS, ClientProgram::EMPTY),
                table(parts.pending, PENDING, Pending::EMPTY),
            ),
            textures,
            records: table(parts.records, usize::from(params.records_kb) * 256, 0),
            lists: table(parts.lists, usize::from(params.lists_kb) * 256, 0),
            squares: table(parts.squares, params.squares(), Square::EMPTY),
            bench: table(parts.bench, scene::BENCH, 0),
            spare: parts.stage,
            stage: params.stage(),
            inbound: table(parts.inbound, INBOUND, 0),
            held: 0,
            request: table(parts.request, REQUEST, 0),
            acks: [0; ACKS],
            acks_len: 0,
            out: Out::NONE,
            phase: Phase::Asking,
            asked: false,
            exports: false,
            staging: 0,
            unfit: 0,
            generation: 0,
            part: Part::None,
            frame: Frame {
                scene: None,
                set: 0,
                target: 0,
                clear: false,
            },
            resend: None,
            sets: [0; SETS],
            set: 0,
            extent: (0, 0),
            targets: [Kept::NONE; TARGETS],
            under: [Layers::NONE; TARGETS],
            serial: 0,
            reading: None,
            read_on: false,
            rows: Rows { passed: 0, open: 0 },
            torn: false,
            want: None,
            pixels_stale: None,
            here: true,
            pixels_room: dev_channel_writable(sys, pixels),
            warm: false,
            rest: 0,
            rest_next: REST,
            counts: Counts {
                frames: [0; 2],
                pixels: [0; 2],
                uploaded: 0,
                losses: 0,
            },
            layers: (params.texel_layers, params.mark_layers),
        })
    }

    // ── Requests ────────────────────────────────────────────────────────

    /// Whether a request may be made: none is on its way.
    fn idle(&self) -> bool {
        self.out.head_len == 0
    }

    /// Send the first `n` bytes of `request`. `false` when there are none:
    /// the client has no room for another request now.
    fn send(&mut self, n: Option<usize>) -> bool {
        let Some(n) = n.filter(|n| *n != 0) else {
            return false;
        };
        self.out = Out {
            head: self.request.as_ptr(),
            head_len: n,
            ..Out::NONE
        };
        true
    }

    /// Bytes the uploads on their way may hold of the device's, and as many
    /// again a readback: together what it holds at a time.
    fn share(&self) -> u64 {
        match self.staging {
            0 => u64::MAX,
            n => n / 2,
        }
    }

    /// Bytes one upload carries: whole words.
    fn piece(&self) -> usize {
        (self.share().min(UPLOAD as u64) as usize & !3).max(4)
    }

    /// Send the `len` bytes at `from` to byte `offset` of the resource
    /// `name`. They stay as they are until the request has gone out.
    fn upload(&mut self, name: u32, offset: usize, from: *const u8, len: usize) -> bool {
        let Some(view) = self.client.view(name) else {
            return false;
        };
        let on_the_way = self.client.pending.iter();
        let on_the_way: u64 = on_the_way
            .filter(|p| p.kind == PEND_WORK && p.tag & FOR == FOR_UPLOAD)
            .map(|p| u64::from(p.tag & !FOR))
            .sum();
        if on_the_way != 0 && on_the_way + len as u64 > self.share() {
            return false;
        }
        let Some(corr) = self.client.reserve_upload(FOR_UPLOAD | len as u32) else {
            return false;
        };
        // The head of `req_upload`; the bytes follow from where they are.
        let head = gw::Header::new(gw::OP_UPLOAD, (24 + len) as u32, corr).encode();
        let mut rest = [0u8; 24];
        le::put_u64(&mut rest, 0, view);
        le::put_u64(&mut rest, 8, offset as u64);
        le::put_u32(&mut rest, 16, len as u32);
        for (to, b) in self.request.iter_mut().zip(head.iter().chain(&rest)) {
            *to = *b;
        }
        self.send(Some(UPLOAD_HEAD));
        self.out.body = from;
        self.out.body_len = len;
        self.counts.uploaded += len as u64;
        true
    }

    /// Queue a short request, written by `write`.
    fn ack(&mut self, write: impl FnOnce(&mut GpuClient<'static>, &mut [u8]) -> Option<usize>) {
        if let Some(room) = self.acks.get_mut(self.acks_len..) {
            self.acks_len += write(&mut self.client, room).unwrap_or(0);
        }
    }

    /// Give a fence back.
    fn release(&mut self, fence: u64) {
        if fence != gw::HANDLE_NONE {
            self.ack(|client, out| client.release_fence(out, fence));
        }
    }

    /// Give an exported surface back.
    fn release_surface(&mut self, surface: u64) {
        if surface != gw::HANDLE_NONE {
            self.ack(|client, out| {
                let corr = client.reserve_upload(FOR_NOTHING)?;
                gw::req_handle_op(out, corr, gw::OP_RELEASE_SURFACE, surface)
            });
        }
    }

    /// Write what `commands` takes. Whether anything moved.
    unsafe fn flush(&mut self, sys: &SyscallTable) -> bool {
        let mut moved = false;
        loop {
            // A request begun is finished first; short ones go between.
            let o = &self.out;
            let acks = o.sent == 0 && self.acks_len != 0;
            let (from, left) = if acks {
                (self.acks.as_ptr(), self.acks_len)
            } else if o.sent < o.head_len {
                (o.head.add(o.sent), o.head_len - o.sent)
            } else {
                let at = o.sent - o.head_len;
                (o.body.wrapping_add(at), o.body_len - at)
            };
            if left == 0 {
                self.out = Out::NONE;
                return moved;
            }
            // SAFETY: either buffer holds `left` bytes from `from` on, and
            // only this module writes them.
            let rest = core::slice::from_raw_parts(from, left);
            let n = dev_channel_write_part(sys, self.commands, rest);
            if n <= 0 {
                return moved;
            }
            moved = true;
            let n = (n as usize).min(left);
            if acks {
                self.acks.copy_within(n..self.acks_len, 0);
                self.acks_len -= n;
            } else {
                self.out.sent += n;
            }
        }
    }

    /// Make and send requests until there is none to make, or `commands` is
    /// full. Whether anything moved.
    unsafe fn drive(&mut self, sys: &SyscallTable, painter: &mut Painter<'static, OPS>) -> bool {
        let mut moved = false;
        loop {
            moved |= self.flush(sys);
            let room = self.client.in_flight() + SPARE < PENDING;
            if !self.idle() || !room {
                return moved;
            }
            let made = self.hand_over() || self.go_on() || self.advance();
            if !made && !self.prepare(sys, painter) {
                return moved;
            }
            moved = true;
        }
    }

    // ── Making the device ready ─────────────────────────────────────────

    /// Make the next request that brings the device nearer to drawing, or
    /// that gives back what it holds. Whether there was one.
    unsafe fn prepare(&mut self, sys: &SyscallTable, painter: &mut Painter<'static, OPS>) -> bool {
        match self.phase {
            Phase::Asking => {
                if self.asked {
                    return false;
                }
                let n = self.client.ask_capabilities(self.request);
                self.asked = self.send(n);
                self.asked
            }
            Phase::Building => {
                if let Some(name) = (RECORDS..TARGET).find(|n| !self.client.claimed(*n)) {
                    return self.create(name);
                }
                let forms = FULL_FORM..FORMS_END;
                if let Some(form) = forms.clone().find(|n| !self.client.program_claimed(*n)) {
                    // Asked for already, when the name is taken.
                    let asked = |p: &ClientProgram| p.live && p.name == form;
                    return !self.client.programs.iter().any(asked) && self.load(form);
                }
                // Both are asked for before the first is there: a page may
                // compile them beside one another. Elsewhere the device's one
                // thread does so one after the other.
                for form in forms {
                    if self.client.pipeline(form).is_none() && self.pipeline(form) {
                        return true;
                    }
                }
                if (FULL_FORM..FORMS_END).any(|n| self.client.pipeline(n).is_none()) {
                    return false;
                }
                if (RECORDS..TARGET).any(|n| self.client.view(n).is_none()) {
                    return false;
                }
                if !self.check(painter) {
                    self.give_up(sys, b"the scene does not take the picture it checks", 0);
                }
                true
            }
            Phase::Checking => false,
            Phase::Drawing => {
                if self.extent == (0, 0) {
                    return false;
                }
                let missing = (TARGET..NAMES_END).find(|n| !self.client.claimed(*n));
                missing.is_some_and(|name| self.create(name))
            }
            Phase::Off => {
                // The display still reads the pictures it has not answered.
                let end = if self.showing() { TARGET } else { NAMES_END };
                self.give_back(RECORDS, end) || self.unload()
            }
        }
    }

    /// Destroy the first of the resources `from..to` there is.
    fn give_back(&mut self, from: u32, to: u32) -> bool {
        while let Some(name) = (from..to).find(|n| self.client.claimed(*n)) {
            match self.client.destroy(self.request, name) {
                // It had no handle: its name is free, and nothing is sent.
                Some(0) => {}
                n => return self.send(n),
            }
        }
        false
    }

    /// Release the next program there is, each once.
    fn unload(&mut self) -> bool {
        (FULL_FORM..FORMS_END).any(|form| {
            let asked = |p: &ClientProgram| p.retiring && p.name == form;
            if self.client.programs.iter().any(asked) {
                return false;
            }
            let n = self.client.release_program(self.request, form);
            self.send(n)
        })
    }

    /// Ask for the resource `name`.
    fn create(&mut self, name: u32) -> bool {
        let layered = |layers: u8, format: u32| TextureDesc {
            width: SIDE.into(),
            height: SIDE.into(),
            depth_or_layers: layers.into(),
            format,
            usage: gw::USAGE_TEXTURE_SAMPLE | gw::USAGE_COPY_DST,
            rights: gw::RIGHT_ALL,
            dimension: gw::TEXTURE_DIM_2D_ARRAY,
            ..TextureDesc::default()
        };
        let target = |(w, h): (u16, u16)| TextureDesc {
            width: w.into(),
            height: h.into(),
            format: gw::FORMAT_RGBA8_UNORM,
            usage: gw::USAGE_RENDER_TARGET | gw::USAGE_COPY_SRC | gw::USAGE_MAP_READ,
            rights: gw::RIGHT_ALL,
            ..TextureDesc::default()
        };
        let out = &mut *self.request;
        let n = if name < TEXELS {
            let (size, usage) = if name < LISTS {
                (self.records.len() * 4, gw::USAGE_STORAGE)
            } else if name < STAGE {
                (self.lists.len() * 4, gw::USAGE_STORAGE)
            } else {
                (self.stage, gw::USAGE_COPY_SRC)
            };
            let usage = usage | gw::USAGE_COPY_DST;
            self.client
                .create_buffer(out, name, size as u64, usage, gw::RIGHT_ALL)
        } else {
            let desc = if name == TEXELS {
                layered(self.layers.0, gw::FORMAT_RGBA8_UINT)
            } else if name == MARKS {
                layered(self.layers.1, gw::FORMAT_R8_UINT)
            } else if name == CHECK {
                target(check::SIZE)
            } else {
                target(self.extent)
            };
            self.client.create_texture_desc(out, name, &desc)
        };
        self.send(n)
    }

    /// The stage, while no picture is in it.
    ///
    /// # Safety
    /// The caller drops it before anything is staged again.
    unsafe fn spare(&mut self) -> &'static mut [u8] {
        core::slice::from_raw_parts_mut(self.spare, self.stage)
    }

    /// The text of the shader's `form`, put together in `out`.
    fn text<'b>(&self, form: u32, out: &'b mut [u8]) -> Option<&'b [u8]> {
        let mut len = append(out, 0, SHARED)?;
        if form == FULL_FORM {
            len = append(out, len, FULL)?;
        } else {
            // What the lists will say of every pixel is known before there are
            // any: the compiler leaves out the rest.
            let given = self.given();
            len = append(out, len, LIGHT)?;
            len = append(out, len, b"const GIVEN: u32 = 0u")?;
            if given.is_some() {
                len = append(out, len, b" | LISTS_CLEAR")?;
            }
            if given == Some(Clear::Straight) {
                len = append(out, len, b" | LISTS_STRAIGHT")?;
            }
            len = append(out, len, b";\n")?;
        }
        out.get(..len)
    }

    /// Load the shader's `form`. Its text is put together in the first part of
    /// the stage, its pack is made in the second, and the request in the rest.
    fn load(&mut self, form: u32) -> bool {
        let align = self.client.min_align;
        let layered = gw::texture_binding_arg(gw::TEXTURE_DIM_2D_ARRAY, gw::SAMPLE_UINT, false);
        let binding = |slot: u16, kind: u8, min_size: u32, align: u32| PackBinding {
            slot,
            kind,
            access: gw::BIND_ACCESS_READ,
            min_size,
            align,
        };
        let bindings = [
            binding(0, gw::BIND_STORAGE, 16, align),
            binding(1, gw::BIND_STORAGE, 16, align),
            binding(2, gw::BIND_TEXTURE, layered, 0),
            binding(3, gw::BIND_TEXTURE, layered, 0),
        ];
        let spec = PackSpec {
            workgroup: [1; 3],
            min_align: align,
            ..PackSpec::wgsl()
        };
        // SAFETY: nothing is staged before the device draws.
        let spare = unsafe { self.spare() };
        let Some((text, rest)) = spare.split_at_mut_checked(PACK) else {
            return false;
        };
        let Some((pack, record)) = rest.split_at_mut_checked(PACK) else {
            return false;
        };
        let Some(text) = self.text(form, text) else {
            return false;
        };
        let Some(pack) =
            gw::encode(pack, &spec, "main", &bindings, text).and_then(|n| pack.get(..n))
        else {
            return false;
        };
        let n = self
            .client
            .load_program(record, form, pack.len() as u32, 0, pack);
        let sent = self.send(n);
        self.out.head = record.as_ptr();
        sent
    }

    /// Build the pipeline of the shader's `form`. `false` while its program is
    /// on its way, or the pipeline is.
    fn pipeline(&mut self, form: u32) -> bool {
        let mut ext = RasterExt {
            present: true,
            colour_count: 1,
            ..RasterExt::default()
        };
        if let Some(first) = ext.targets.first_mut() {
            first.format = gw::FORMAT_RGBA8_UNORM;
        }
        let state = RasterState {
            colour_format: gw::FORMAT_NONE,
            topology: gw::TOPOLOGY_TRIANGLE_STRIP,
            ext,
            ..RasterState::default()
        };
        let n = self
            .client
            .create_raster_pipeline(self.request, form, &state);
        self.send(n)
    }

    /// How a picture over layers is given: as it is drawn to a display on the
    /// GPU's side, and straight where it is read back for `pixels`. `None` for
    /// an opaque one.
    fn given(&self) -> Option<Clear> {
        self.placed.then_some(if self.exports {
            Clear::Premultiplied
        } else {
            Clear::Straight
        })
    }

    /// Have the picture of `check` drawn. Whether the scene took it.
    fn check(&mut self, painter: &mut Painter<'static, OPS>) -> bool {
        let (placed, given) = (self.placed, self.given());
        self.textures.clear();
        let scene = Scene::new(
            check::SIZE,
            whole(check::SIZE),
            self.records,
            self.squares,
            self.bench,
            &mut self.textures,
        );
        let Some(scene) = scene else {
            return false;
        };
        let mut scene = begun(scene, given);
        check::draw(painter, &mut scene, placed);
        let Ok(extent) = scene.finish(self.lists) else {
            return false;
        };
        self.begin(Some(extent), TARGETS, true);
        self.phase = Phase::Checking;
        true
    }

    /// Hold rows of the picture of `check` that came back to what the
    /// processor draws. Whether each of them is that.
    fn checked(&mut self, painter: &mut Painter<'static, OPS>, offset: u64, got: &[u8]) -> bool {
        let (placed, given) = (self.placed, self.given());
        let bpp = if placed { GROUP_BPP } else { BAND_BPP };
        let row = usize::from(check::SIZE.0) * 4;
        // SAFETY: the pictures staged are drawn, and the next are staged for
        // the first frame.
        let spare = unsafe { self.spare() };
        let Some((pixels, line)) = spare.split_at_mut_checked(2 * row) else {
            return false;
        };
        let first = offset as usize;
        let mut at = 0;
        while at < got.len() {
            // The rest of a row, or a whole one.
            let (y, x) = ((first + at) / row, (first + at) % row);
            let region = vd::PRect {
                x: 0,
                y: y as u16,
                w: check::SIZE.0,
                h: 1,
            };
            let Some(mut band) = band_over(pixels, region, bpp) else {
                return false;
            };
            band.clear();
            check::draw(painter, &mut band, placed);
            let drawn = if given == Some(Clear::Premultiplied) {
                band.row(y as i32)
            } else {
                band.row_rgba8(y as i32, line).and_then(|n| line.get(..n))
            };
            let drawn = drawn.and_then(|d| d.get(x..));
            let Some(drawn) = drawn.filter(|d| !d.is_empty()) else {
                return false;
            };
            let n = drawn.len().min(got.len() - at);
            if got.get(at..at + n) != drawn.get(..n) {
                return false;
            }
            at += n;
        }
        true
    }

    // ── A frame ─────────────────────────────────────────────────────────

    /// Whether a frame may be written: the last one has gone out, and the
    /// buffers of the next are not being read.
    fn clear_to_write(&self) -> bool {
        self.part == Part::None && self.sets.get(self.set) == Some(&0)
    }

    /// A target no frame is on its way in.
    fn free(&self) -> Option<usize> {
        (0..TARGETS).find(|i| {
            self.targets.get(*i).is_some_and(|t| !t.busy)
                && self.client.view(TARGET + *i as u32).is_some()
        })
    }

    /// Take what was just written in hand: a scene, for `target`, or only the
    /// pictures it asked for.
    fn begin(&mut self, scene: Option<Extent>, target: usize, clear: bool) {
        self.frame = Frame {
            scene,
            set: self.set,
            target,
            clear,
        };
        self.set = (self.set + 1) % SETS;
        self.part = Part::Stage(0);
    }

    /// Make the next request of the frame in hand. Whether there was one.
    fn advance(&mut self) -> bool {
        loop {
            let set = self.frame.set as u32;
            let scene = self.frame.scene;
            // The part's bytes, where they go, and the part they end.
            let (name, from, all, at) = match (self.part, scene) {
                (Part::None, _) => return false,
                (Part::Stage(at), _) => {
                    let staged = self.textures.staged();
                    (STAGE + set, staged.as_ptr(), staged.len(), at)
                }
                (Part::Copies(at), _) if at < self.textures.copies().len() => {
                    return self.copy(at);
                }
                (Part::Copies(_), Some(_)) => {
                    self.part = Part::Draw;
                    continue;
                }
                // The pictures alone went up.
                (_, None) => {
                    self.part = Part::None;
                    return false;
                }
                (Part::Records(at), Some(e)) => {
                    let from = self.records.as_ptr().cast();
                    (RECORDS + set, from, e.records * 4, at)
                }
                (Part::Lists(at), Some(e)) => {
                    let from = self.lists.as_ptr().cast();
                    (LISTS + set, from, e.lists * 4, at)
                }
                (Part::Draw, Some(e)) => return self.draw(&e),
                (Part::Show, Some(_)) => return self.show(),
            };
            let len = all.saturating_sub(at).min(self.piece());
            // Bytes `at..at + len` of the buffer the part is about, which
            // stays as it is while the frame is in hand.
            if len != 0 && !self.upload(name, at, from.wrapping_add(at), len) {
                return false;
            }
            let next = at + len;
            self.part = match self.part {
                Part::Stage(_) if next < all => Part::Stage(next),
                Part::Stage(_) if scene.is_some() => Part::Records(0),
                Part::Records(_) if next < all => Part::Records(next),
                Part::Records(_) => Part::Lists(0),
                Part::Lists(_) if next < all => Part::Lists(next),
                _ => Part::Copies(0),
            };
            if len != 0 {
                return true;
            }
        }
    }

    /// Submit the copies from the `at`th on.
    fn copy(&mut self, at: usize) -> bool {
        let set = self.frame.set as u32;
        let view = |name: u32| self.client.view(name);
        let (Some(stage), Some(texels), Some(marks)) =
            (view(STAGE + set), view(TEXELS), view(MARKS))
        else {
            return false;
        };
        let mut items = [0u8; COPIES_EACH * gw::COPY_ITEM_LEN_BT];
        let copies = self.textures.copies().iter().skip(at).take(COPIES_EACH);
        let mut count = 0;
        for (c, item) in copies.zip(items.chunks_exact_mut(gw::COPY_ITEM_LEN_BT)) {
            let from = BufferCopy {
                view: stage,
                offset: c.offset.into(),
                bytes_per_row: c.pitch,
                rows_per_image: c.h.into(),
            };
            let to = TextureCopy {
                view: if c.marks { marks } else { texels },
                x: c.x.into(),
                y: c.y.into(),
                z: c.layer.into(),
                aspect: gw::ASPECT_COLOUR,
                ..TextureCopy::default()
            };
            let size = CopyExtent {
                width: c.w.into(),
                height: c.h.into(),
                depth_or_layers: 1,
            };
            if item_copy_buffer_texture(item, &from, &to, &size).is_none() {
                return false;
            }
            count += 1;
        }
        let items = items.get(..count * gw::COPY_ITEM_LEN_BT).unwrap_or(&[]);
        if !self.submit(items) {
            return false;
        }
        self.part = Part::Copies(at + count);
        true
    }

    /// Submit `items`, the last work so far that reads the frame's set.
    fn submit(&mut self, items: &[u8]) -> bool {
        let n = self
            .client
            .submit_on(self.request, gw::QUEUE_RASTER, &[], items, FOR_NOTHING);
        if !self.send(n) {
            return false;
        }
        if let Some(set) = self.sets.get_mut(self.frame.set) {
            *set = self.client.next_corr;
        }
        true
    }

    /// Submit the drawing of `scene`: of its plain squares by the shader's light
    /// form, and of the others by the full one. A form no square needs is left
    /// out; each passes over the other's.
    fn draw(&mut self, scene: &Extent) -> bool {
        let f = self.frame;
        let set = f.set as u32;
        let view = |name: u32| self.client.view(name);
        let target = if f.target < TARGETS {
            TARGET + f.target as u32
        } else {
            CHECK
        };
        let (Some(target), Some(light), Some(full)) = (
            view(target),
            self.client.pipeline(LIGHT_FORM),
            self.client.pipeline(FULL_FORM),
        ) else {
            return false;
        };
        let (Some(records), Some(lists), Some(texels), Some(marks)) = (
            view(RECORDS + set),
            view(LISTS + set),
            view(TEXELS),
            view(MARKS),
        ) else {
            return false;
        };
        let colour = [ColourAttachment {
            view: target,
            resolve: gw::HANDLE_NONE,
            load: if f.clear {
                gw::LOAD_CLEAR
            } else {
                gw::LOAD_LOAD
            },
            store: gw::STORE_STORE,
            clear: [0, 0, 0, ONE],
        }];
        let pass = PassExt {
            flags: 0,
            sample_count: 1,
            colour: &colour,
            depth: DepthAttachment {
                depth_clear: ONE,
                ..DepthAttachment::default()
            },
            viewport: [0; 6],
            scissor: [0; 4],
        };
        // Four corners a square.
        let range = DrawRange {
            index_format: gw::INDEX_NONE,
            vertex: &[],
            index: gw::HANDLE_NONE,
            first: 0,
            count: 4,
            base_vertex: 0,
            first_instance: 0,
            instances: scene.squares,
        };
        let mut items = [0u8; 1024];
        let mut n = item_begin_pass_ext(&mut items, &pass).unwrap_or(0);
        for (pipeline, squares) in [(light, scene.squares - scene.full), (full, scene.full)] {
            if squares != 0 {
                let bound = BindSet {
                    pipeline,
                    bindings: &[(0, records), (1, lists), (2, texels), (3, marks)],
                    dynamic: &[],
                };
                let room = items.get_mut(n..).unwrap_or(&mut []);
                n += item_draw_ext(room, &bound, &range).unwrap_or(0);
            }
        }
        n += item_end_pass(items.get_mut(n..).unwrap_or(&mut [])).unwrap_or(0);
        if !self.submit(items.get(..n).unwrap_or(&[])) {
            return false;
        }
        self.part = Part::Show;
        true
    }

    /// Export what was drawn, or have it read back.
    fn show(&mut self) -> bool {
        let target = self.frame.target;
        let kept = self.targets.get(target).filter(|_| self.exports);
        if let Some(fence) = kept.map(|t| t.fence) {
            // The export names the drawing's fence, which the provider gives
            // as it admits the drawing.
            if fence == gw::HANDLE_NONE || !self.export(target, fence) {
                return false;
            }
        } else {
            // One at a time: the rows of two would come mixed.
            if self.reading.is_some() || !self.read(target) {
                return false;
            }
            self.reading = Some(target);
        }
        self.part = Part::None;
        true
    }

    /// Export the picture the display did not show a second time.
    fn hand_over(&mut self) -> bool {
        let Some(target) = self.resend else {
            return false;
        };
        // Its drawing is long done.
        if self.export(target, gw::HANDLE_NONE) {
            self.resend = None;
            return true;
        }
        false
    }

    /// Hand `target` to the display, once `fence` has been answered, with the
    /// layers that lie under it.
    fn export(&mut self, target: usize, fence: u64) -> bool {
        let Some(view) = self.client.view(TARGET + target as u32) else {
            return false;
        };
        let (w, h) = (self.extent.0.into(), self.extent.1.into());
        let export = SurfaceExport {
            producer_fence: fence,
            sink_generation: self.generation,
            ..SurfaceExport::whole(view, w, h, gw::FORMAT_RGBA8_UNORM)
        };
        let tag = FOR_EXPORT | target as u32;
        let Some(corr) = self.client.reserve_upload(tag) else {
            return false;
        };
        let mut set = [0; SET];
        let set: &[u8] = match self.under.get(target) {
            Some(layers) if self.placement >= 0 => set_of(layers, self.extent, &mut set),
            _ => &[],
        };
        let n = gw::req_export_surface_over(self.request, corr, &export, set);
        if let Some(t) = self.targets.get_mut(target) {
            t.out = true;
        }
        self.send(n)
    }

    /// Have the next part of the picture in hand read back.
    fn go_on(&mut self) -> bool {
        let next = self.reading.filter(|_| self.read_on);
        let made = next.is_some_and(|target| self.read(target));
        self.read_on &= !made;
        made
    }

    /// Have the rows of `target` that the frame changed read back, from the
    /// first that has not been passed on, as many as the device holds.
    fn read(&mut self, target: usize) -> bool {
        let (name, extent, region) = match self.targets.get(target) {
            Some(t) => (TARGET + target as u32, self.extent, t.region),
            None => (CHECK, check::SIZE, None),
        };
        let region = region.unwrap_or(whole(extent));
        let row = u64::from(extent.0) * 4;
        let passed = self.rows.passed as u64;
        let rows = self.share().checked_div(row).unwrap_or(0).max(1);
        let left = (row * u64::from(region.h)).saturating_sub(passed);
        let n = self.client.readback(
            self.request,
            name,
            row * u64::from(region.y) + passed,
            left.min(row.saturating_mul(rows)) as u32,
            FOR_READ | target as u32,
        );
        self.send(n)
    }

    // ── What comes back ─────────────────────────────────────────────────

    /// Whether a frame the GPU drew is still on its way to where it shows.
    fn showing(&self) -> bool {
        self.targets.iter().any(|t| t.busy)
    }

    /// The device is `gone`, or draws no more. Every frame on its way is lost
    /// but those a display was given, and what the consumer of `pixels` lacks
    /// is the processor's to draw, once the display has answered.
    fn stand_down(&mut self, gone: bool) {
        self.part = Part::None;
        for i in 0..TARGETS {
            let Some(t) = self.targets.get_mut(i).filter(|t| gone || !t.out) else {
                continue;
            };
            let t = core::mem::replace(t, Kept::NONE);
            // A drawing that is not done goes back as it is heard.
            if t.drawn && !gone {
                self.release(t.fence);
            }
        }
        self.resend = None;
        self.warm = false;
        self.sets = [0; SETS];
        if self.rows.open != 0 && !self.torn {
            // What fills the open region spoils whole rows, however narrow the
            // change was.
            self.torn = true;
            self.pixels_stale = Some(whole(self.extent));
        }
        self.rows.passed = 0;
        self.reading = None;
        self.read_on = false;
        if let (None, Some(region)) = (self.want, self.pixels_stale) {
            self.want = Some(Want {
                surface: self.extent,
                region,
                black: false,
                here: true,
            });
        }
        self.extent = (0, 0);
    }

    /// Draw no more on this device.
    unsafe fn give_up(&mut self, sys: &SyscallTable, why: &[u8], reason: u16) {
        if self.phase == Phase::Off {
            return;
        }
        let mut line = Line::new();
        line.put(b"[draw_raster] the processor draws: ").put(why);
        if reason != 0 {
            line.put(b" (")
                .put(gw::reason_name(reason).as_bytes())
                .put(b")");
        }
        line.log(sys, WARN);
        self.phase = Phase::Off;
        self.stand_down(false);
    }

    /// Read what `outcomes` holds and act on each whole record. Whether
    /// anything moved.
    ///
    /// # Safety
    /// `sys` is the kernel's table, and `pixels` the output the instance was
    /// given.
    unsafe fn listen(
        &mut self,
        sys: &SyscallTable,
        pixels: i32,
        painter: &mut Painter<'static, OPS>,
    ) -> bool {
        let mut moved = false;
        loop {
            let room = self.inbound.len() - self.held;
            if room != 0 {
                let at = self.inbound.as_mut_ptr().add(self.held);
                let n = (sys.channel_read)(self.outcomes, at, room);
                if n > 0 {
                    self.held += (n as usize).min(room);
                    moved = true;
                }
            }
            let mut used = 0;
            // Each record is acted on as it is whole, but one whose answer or
            // whose rows have no room yet.
            while self.acks_len + ACK <= ACKS {
                let at = self.inbound.as_ptr().add(used);
                // SAFETY: only the read above and the move below write
                // `inbound`, and the record is done with by then.
                let rest = core::slice::from_raw_parts(at, self.held - used);
                match gw::decode_outcome(rest) {
                    Ok(Some((outcome, n))) => {
                        if !self.hear(sys, pixels, painter, &outcome) {
                            break;
                        }
                        used += n;
                    }
                    Ok(None) => break,
                    Err(reason) => {
                        // What follows cannot be told apart any more.
                        self.held = 0;
                        self.give_up(sys, b"an outcome did not decode", reason);
                        return true;
                    }
                }
            }
            if used == 0 {
                return moved;
            }
            moved = true;
            self.inbound.copy_within(used..self.held, 0);
            self.held -= used;
        }
    }

    /// Act on one outcome. `false` when it has to be heard again: its rows
    /// have not all gone to `pixels`.
    unsafe fn hear(
        &mut self,
        sys: &SyscallTable,
        pixels: i32,
        painter: &mut Painter<'static, OPS>,
        outcome: &Outcome<'_>,
    ) -> bool {
        // The client forgets an export as it is answered, and with that has
        // room for the request that gives its fence back.
        let export = self.exported(outcome);
        let mut made = [0u8; ACK];
        let (event, n) = self.client.apply(outcome, &mut made);
        self.ack(|_, out| {
            out.get_mut(..n)?.copy_from_slice(made.get(..n)?);
            Some(n)
        });
        self.note(outcome, export);
        match event {
            ClientEvent::Capabilities => {
                self.exports = self.client.features & gw::FEATURE_PRESENT_HANDOFF != 0;
                self.phase = Phase::Building;
            }
            ClientEvent::Finished { tag } if tag & FOR == FOR_READ => self.came_back(sys),
            ClientEvent::Bytes { offset, bytes, .. } => match self.reading {
                Some(TARGETS) => {
                    if self.checked(painter, offset, bytes) {
                        self.rows.passed += bytes.len();
                    } else {
                        self.give_up(sys, b"the GPU draws other bytes than it does", 0);
                    }
                }
                Some(target) => return self.pass_on(sys, pixels, target, offset, bytes),
                None => {}
            },
            ClientEvent::SurfaceRetired { surface, outcome } => {
                self.release_surface(surface);
                self.retired(sys, surface, &outcome);
            }
            ClientEvent::DeviceLost => {
                if self.phase != Phase::Asking && self.phase != Phase::Off {
                    self.counts.losses += 1;
                    log(
                        sys,
                        WARN,
                        b"[draw_raster] the processor draws: the GPU's device is gone",
                    );
                }
                self.phase = Phase::Asking;
                self.asked = false;
                // What is queued goes out even so: a record may be half sent,
                // and one that names a handle of the old device's is refused.
                self.stand_down(true);
            }
            ClientEvent::Failed { reason, .. } if self.phase == Phase::Asking => {
                // Once there is a device, the provider says so as it says that
                // one was lost.
                self.give_up(sys, b"there is no GPU", reason);
            }
            ClientEvent::Failed { reason, .. } => {
                self.give_up(sys, b"the GPU refused a request", reason);
            }
            _ => {}
        }
        true
    }

    /// The target whose export `outcome` answers.
    fn exported(&self, outcome: &Outcome<'_>) -> Option<usize> {
        let (Outcome::Handle { corr, .. }
        | Outcome::Completed { corr, .. }
        | Outcome::Rejected { corr, .. }
        | Outcome::Failed { corr, .. }
        | Outcome::Cancelled { corr, .. }) = *outcome
        else {
            return None;
        };
        let request = self.client.pending.get(self.client.find(corr)?)?;
        let export = request.kind == PEND_WORK && request.tag & FOR == FOR_EXPORT;
        export.then_some((request.tag & !FOR) as usize)
    }

    /// Keep what the client does not of an outcome, that of the export of
    /// target `export` if of one: the fences, and the surface.
    fn note(&mut self, outcome: &Outcome<'_>, export: Option<usize>) {
        let target = export.and_then(|i| self.targets.get_mut(i));
        match *outcome {
            Outcome::Caps { caps, .. } => {
                self.staging = le::u64_at(caps, gw::CAPS_MAX_STAGING_BYTES).unwrap_or(0);
            }
            Outcome::Accepted { corr, fence } => {
                let drawing = self.sets.get(self.frame.set) == Some(&corr);
                if self.part == Part::Show && drawing && self.exports {
                    if let Some(t) = self.targets.get_mut(self.frame.target) {
                        t.fence = fence;
                        t.drawn = false;
                    }
                }
            }
            Outcome::Handle { handle, .. } => {
                if let Some(t) = target {
                    t.surface = handle;
                }
            }
            Outcome::Completed { corr, fence, .. } => {
                for set in self.sets.iter_mut().filter(|set| **set == corr) {
                    *set = 0;
                }
                if let Some(t) = target {
                    let drawing = core::mem::replace(&mut t.fence, gw::HANDLE_NONE);
                    self.release(drawing);
                } else {
                    let mut named = self.targets.iter_mut().filter(|t| t.fence == fence);
                    if let Some(t) = named.next().filter(|_| fence != gw::HANDLE_NONE) {
                        // Its export waits for it by name.
                        t.drawn = true;
                        return;
                    }
                }
                self.release(fence);
            }
            Outcome::Failed { fence, .. } | Outcome::Cancelled { fence, .. } => {
                let kept = target.map(|t| core::mem::replace(t, Kept::NONE));
                self.release(fence);
                self.take_back(kept);
            }
            Outcome::Rejected { .. } => {
                let kept = target.map(|t| core::mem::replace(t, Kept::NONE));
                self.take_back(kept);
            }
            _ => {}
        }
    }

    /// The export of what `kept` was came to nothing: no display has it.
    fn take_back(&mut self, kept: Option<Kept>) {
        let kept = kept.unwrap_or(Kept::NONE);
        if kept.drawn {
            self.release(kept.fence);
        }
        self.release_surface(kept.surface);
    }

    /// Every byte that was asked for has come back: all of the picture, or a part
    /// as large as the device holds.
    unsafe fn came_back(&mut self, sys: &SyscallTable) {
        let Some(target) = self.reading else {
            return;
        };
        let (width, region) = match self.targets.get(target) {
            Some(t) => (self.extent.0, t.region),
            None => (check::SIZE.0, Some(whole(check::SIZE))),
        };
        let rows = region.map_or(0, |r| usize::from(r.h));
        if self.rows.passed < rows * usize::from(width) * 4 {
            self.read_on = true;
            return;
        }
        self.reading = None;
        self.rows.passed = 0;
        if target < TARGETS {
            self.shown(target);
        } else if self.phase == Phase::Checking {
            self.textures.clear();
            self.phase = Phase::Drawing;
            log(sys, INFO, b"[draw_raster] the GPU draws");
        }
    }

    /// The frame in `target` has reached whoever shows it.
    fn shown(&mut self, target: usize) {
        if let Some(t) = self.targets.get_mut(target) {
            t.busy = false;
            t.again = false;
            t.region = None;
        }
        if !self.exports {
            // The consumer of `pixels` lacks what is still on its way.
            let on_the_way = self.targets.iter().filter_map(|t| t.region);
            self.pixels_stale = on_the_way.fold(None, |a, b| Some(join(a, b)));
        }
    }

    /// What the display made of the frame exported as `surface`.
    unsafe fn retired(&mut self, sys: &SyscallTable, surface: u64, outcome: &vs::Outcome) {
        // What comes next is for the display as it is now.
        self.generation = outcome.sink_generation;
        let Some(target) = self.targets.iter().position(|t| t.surface == surface) else {
            return;
        };
        let Some(t) = self.targets.get_mut(target) else {
            return;
        };
        t.surface = gw::HANDLE_NONE;
        t.out = false;
        let drawing = self.phase == Phase::Drawing;
        let last = drawing && t.serial == self.serial && self.want.is_none();
        let presented = outcome.disposition == vs::DISPOSITION_PRESENTED;
        let extent = (self.extent.0.into(), self.extent.1.into());
        let fits = outcome.disposition != vs::DISPOSITION_REFUSED
            && (outcome.width, outcome.height) == extent;
        self.unfit = if presented || fits { 0 } else { self.unfit + 1 };
        // While frames keep coming one is as good as shown: the next makes up
        // for it. As many as there are targets may be of an extent the display
        // has just left; more, and it takes none.
        if presented || !drawing || (!last && self.unfit <= TARGETS) {
            self.shown(target);
            return;
        }
        // The last frame there is did not show: the display has a new
        // configuration, or it lost the frame. It is handed over once more.
        if t.again || !fits {
            self.unfit = 0;
            self.give_up(sys, b"the display does not show the GPU's frames", 0);
            return;
        }
        t.again = true;
        self.resend = Some(target);
    }

    /// Send `bytes`, from byte `offset` of `target` on, to `pixels` as part
    /// of the region the frame changed. `false` until all of them have gone.
    ///
    /// The last row is a region of its own: a consumer shows a frame once it
    /// has that, so one the loss of the device cuts short before it never
    /// shows.
    /// The layers under the frame go out just ahead of it, so that one cut
    /// short has sent none.
    unsafe fn pass_on(
        &mut self,
        sys: &SyscallTable,
        pixels: i32,
        target: usize,
        offset: u64,
        bytes: &[u8],
    ) -> bool {
        let Some(region) = self.targets.get(target).and_then(|t| t.region) else {
            return true;
        };
        let row = usize::from(self.extent.0) * 4;
        let first = offset.saturating_sub(row as u64 * u64::from(region.y)) as usize;
        let last_row = row * usize::from(region.h.saturating_sub(1));
        loop {
            let at = self.rows.passed;
            let left = bytes.get(at.saturating_sub(first)..).unwrap_or(&[]);
            if left.is_empty() {
                return true;
            }
            if self.torn {
                return false;
            }
            if self.rows.open == 0 {
                let last = at >= last_row;
                let header = vr::Header {
                    surface_w: self.extent.0,
                    surface_h: self.extent.1,
                    format: vr::FORMAT_RGBA8,
                    flags: FLAG_DAMAGE | if last { FLAG_LAST } else { 0 },
                    x: 0,
                    y: if last {
                        region.y + region.h - 1
                    } else {
                        region.y
                    },
                    w: self.extent.0,
                    h: if last { 1 } else { region.h - 1 },
                };
                let Ok(header) = header.encode() else {
                    return true;
                };
                if last && !self.place(sys, pixels, target) {
                    return false;
                }
                let n = (sys.channel_write)(pixels, header.as_ptr(), header.len());
                if n != header.len() as i32 {
                    return false;
                }
                self.rows.open = if last { row } else { last_row };
            }
            let left = left.get(..self.rows.open).unwrap_or(left);
            let n = dev_channel_write_part(sys, pixels, left);
            if n <= 0 {
                return false;
            }
            self.rows.passed += n as usize;
            self.rows.open -= n as usize;
        }
    }

    /// Send the set of the layers under `target`, once `pixels` has room for the
    /// header it goes ahead of: whole or not at all. Whether the header may
    /// follow.
    unsafe fn place(&self, sys: &SyscallTable, pixels: i32, target: usize) -> bool {
        let Some(layers) = self.under.get(target).filter(|_| self.placement >= 0) else {
            return true;
        };
        if dev_channel_writable(sys, pixels) < vr::HEADER as i32 {
            return false;
        }
        let mut set = [0; SET];
        let set = set_of(layers, self.extent, &mut set);
        (sys.channel_write)(self.placement, set.as_ptr(), set.len()) == set.len() as i32
    }

    /// End the region the loss of the device left open, with black. The
    /// processor draws the whole picture again straight after, before any of
    /// that shows, or, where the last row was the one left open, in place of
    /// the frame that shows it. Whether anything moved.
    unsafe fn mend(&mut self, sys: &SyscallTable, pixels: i32) -> bool {
        let black = [0u8; 256];
        let mut moved = false;
        while self.torn {
            let rest = black.get(..self.rows.open).unwrap_or(&black);
            let n = dev_channel_write_part(sys, pixels, rest);
            if n <= 0 {
                break;
            }
            moved = true;
            self.rows.open -= n as usize;
            self.torn = self.rows.open != 0;
        }
        moved
    }

    /// Count a frame of `pixels` pixels, drawn by the processor or by the
    /// GPU, and emit the metrics now and then.
    unsafe fn count(&mut self, sys: &SyscallTable, here: bool, region: vd::PRect) {
        let i = usize::from(here);
        if let (Some(frames), Some(pixels)) =
            (self.counts.frames.get_mut(i), self.counts.pixels.get_mut(i))
        {
            *frames = frames.wrapping_add(1);
            *pixels += u64::from(region.w) * u64::from(region.h);
        }
        let [gpu, cpu] = self.counts.frames;
        if !gpu.wrapping_add(cpu).is_multiple_of(FRAMES_PER_METRICS) || !dev_telemetry_enabled(sys)
        {
            return;
        }
        let me = dev_self_index(sys);
        if me < 0 {
            return;
        }
        let now = dev_micros(sys);
        let c = &self.counts;
        let values = [
            u64::from(gpu),
            u64::from(cpu),
            c.pixels[0],
            c.pixels[1],
            c.uploaded,
            u64::from(c.losses),
        ];
        for (id, value) in values.into_iter().enumerate() {
            dev_telemetry_metric(sys, -1, me as u16, now, METRIC_COUNTER, id as u16, value);
        }
    }
}

// ── The module's side ───────────────────────────────────────────────────

/// Have `region` of a `surface`-sized picture shown: of the retained frame,
/// or black.
pub fn want(s: &mut State, surface: (u16, u16), region: vd::PRect, black: bool) {
    if let Some(gpu) = s.gpu.as_mut() {
        gpu.want = Some(Want {
            surface,
            region,
            black,
            here: false,
        });
    }
}

/// Write the squares of the retained frame that `region` reaches.
unsafe fn write(s: &mut State, surface: (u16, u16), region: vd::PRect) -> Result<Extent, Cause> {
    let rasters = Rasters {
        inputs: inputs(s),
        placed: placed(s),
    };
    let (Some(gpu), Some(painter), Some(ingest)) =
        (s.gpu.as_mut(), s.painter.as_mut(), s.ingest.as_ref())
    else {
        return Err(Cause::Records);
    };
    let Some((frame, index)) = ingest.frame() else {
        return Err(Cause::Records);
    };
    let given = gpu.given();
    gpu.textures.begin();
    let scene = Scene::new(
        surface,
        region,
        gpu.records,
        gpu.squares,
        gpu.bench,
        &mut gpu.textures,
    );
    let Some(scene) = scene else {
        return Err(Cause::Lists);
    };
    let mut scene = begun(scene, given);
    raster::replay(frame, index, painter, &mut scene, ingest.store(), &rasters);
    scene.finish(gpu.lists)
}

/// Draw what is wanted next, on the GPU or as the processor's next job.
/// Whether it was begun.
unsafe fn resolve(s: &mut State) -> bool {
    let sys = &*s.syscalls;
    let Some(gpu) = s.gpu.as_mut() else {
        return false;
    };
    let Some(mut want) = gpu.want else {
        return false;
    };
    if want.black || gpu.phase != Phase::Drawing {
        want.here = true;
    }
    if !want.here && gpu.rest != 0 {
        gpu.rest -= 1;
        want.here = true;
    }
    if !want.here {
        if gpu.extent != want.surface {
            // The targets are made again, at the picture's extent.
            if gpu.showing() || gpu.part != Part::None || !gpu.idle() {
                return false;
            }
            // None is made meanwhile.
            gpu.extent = (0, 0);
            if gpu.give_back(TARGET, NAMES_END) {
                return true;
            }
            if (TARGET..NAMES_END).any(|n| gpu.client.claimed(n)) {
                return false;
            }
            gpu.extent = want.surface;
            gpu.targets = [Kept {
                stale: Some(whole(want.surface)),
                ..Kept::NONE
            }; TARGETS];
            return true;
        }
        if !gpu.clear_to_write() {
            return false;
        }
        let Some(target) = gpu.free() else {
            return false;
        };
        if gpu.exports && gpu.here && dev_channel_writable(sys, s.pixels) < gpu.pixels_room {
            // The processor's last frame is not shown yet.
            return false;
        }
        let stale = gpu.targets.get(target).and_then(|t| t.stale);
        let region = join(stale, want.region);
        let mut made = write(s, want.surface, region);
        let Some(gpu) = s.gpu.as_mut() else {
            return false;
        };
        if made == Err(Cause::Texture) && gpu.textures.lack() == Lack::Room {
            // The pictures of other frames are in the way.
            gpu.textures.clear();
            made = write(s, want.surface, region);
        }
        if drawn(s, made, target, want, region) {
            return true;
        }
        want.here = true;
    }
    here(s, want)
}

/// Take what `write` made of the frame wanted in hand. Whether the GPU draws
/// it.
unsafe fn drawn(
    s: &mut State,
    made: Result<Extent, Cause>,
    target: usize,
    want: Want,
    region: vd::PRect,
) -> bool {
    let sys = &*s.syscalls;
    let Some(gpu) = s.gpu.as_mut() else {
        return false;
    };
    let extent = match made {
        Ok(extent) => extent,
        Err(cause) => {
            let lack = gpu.textures.lack();
            if cause == Cause::Texture && lack == Lack::Room {
                gpu.textures.clear();
                gpu.rest = gpu.rest_next;
                gpu.rest_next = (gpu.rest_next * 2).min(REST_MOST);
            } else {
                gpu.warm = lack == Lack::Stage;
                // What was staged goes up, whoever draws the frame.
                gpu.begin(None, TARGETS, false);
            }
            return false;
        }
    };
    gpu.warm = false;
    gpu.rest_next = REST;
    gpu.serial = gpu.serial.wrapping_add(1).max(1);
    let serial = gpu.serial;
    for (i, t) in gpu.targets.iter_mut().enumerate() {
        if i == target {
            *t = Kept {
                busy: true,
                region: Some(want.region),
                serial,
                ..Kept::NONE
            };
        } else {
            t.stale = Some(join(t.stale, want.region));
        }
    }
    gpu.pixels_stale = Some(join(gpu.pixels_stale, want.region));
    gpu.here = false;
    gpu.want = None;
    gpu.begin(Some(extent), target, region == whole(want.surface));
    gpu.count(sys, false, region);
    s.shown = Some(want.surface);
    if s.placement >= 0 {
        // The next frame may be the retained one by the time this one shows.
        let layers = under(s, want.surface, want.black);
        let gpu = s.gpu.as_mut();
        if let Some(kept) = gpu.and_then(|g| g.under.get_mut(target)) {
            *kept = layers;
        }
    }
    true
}

/// Have the processor draw what is wanted, once every frame of the GPU's has
/// been shown. Whether it was begun.
unsafe fn here(s: &mut State, want: Want) -> bool {
    let sys = &*s.syscalls;
    let Some(gpu) = s.gpu.as_mut() else {
        return false;
    };
    gpu.want = Some(want);
    if gpu.showing() || gpu.torn {
        return false;
    }
    // What the consumer of `pixels` missed was of a picture this large: a new
    // stream's first frame is whole.
    let region = join(gpu.pixels_stale, want.region);
    let Some(region) = raster::intersect(region, whole(want.surface)) else {
        gpu.want = None;
        return false;
    };
    gpu.pixels_stale = None;
    gpu.want = None;
    gpu.here = true;
    for t in gpu.targets.iter_mut() {
        t.stale = Some(join(t.stale, region));
    }
    gpu.count(sys, true, region);
    start(&mut s.job, want.surface, region, want.black);
    place(s, want.black);
    true
}

/// Send up more of the pictures the retained frame needs, while the processor
/// draws it. Whether anything was begun.
unsafe fn warm(s: &mut State) -> bool {
    let Some(gpu) = s.gpu.as_mut() else {
        return false;
    };
    let ready = gpu.warm && gpu.want.is_none() && gpu.phase == Phase::Drawing;
    if !ready || !gpu.clear_to_write() {
        return false;
    }
    let surface = gpu.extent;
    let made = write(s, surface, whole(surface));
    if let Some(gpu) = s.gpu.as_mut() {
        gpu.warm = made == Err(Cause::Texture) && gpu.textures.lack() == Lack::Stage;
        gpu.begin(None, TARGETS, false);
    }
    true
}

/// One step of the build: hear the GPU, move the frame on its way forward,
/// or take the next. Whether anything moved.
///
/// # Safety
/// `s` is the instance `module_new` built, every pack held.
pub unsafe fn step(s: &mut State) -> bool {
    let sys = &*s.syscalls;
    let pixels = s.pixels;
    let mut moved = false;
    if let (Some(gpu), Some(painter)) = (s.gpu.as_mut(), s.painter.as_mut()) {
        moved |= gpu.listen(sys, pixels, painter);
        moved |= gpu.mend(sys, pixels);
    }
    if s.job.active {
        moved |= run_job(s);
    } else {
        if s.gpu.as_ref().is_some_and(|g| g.want.is_none()) {
            moved |= idle(s);
        }
        moved |= resolve(s);
    }
    moved |= warm(s);
    if let (Some(gpu), Some(painter)) = (s.gpu.as_mut(), s.painter.as_mut()) {
        moved |= gpu.drive(sys, painter);
    }
    moved
}
