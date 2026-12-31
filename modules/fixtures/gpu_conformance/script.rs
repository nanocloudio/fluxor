//! The GPU conformance script: RFC §15.1's indirect fixture, run the same
//! way on every provider, so the image it reads back is §15.5's
//! cross-provider image.
//!
//! One compute dispatch writes twelve vertices and two indirect draw
//! records from a small uploaded input; one raster pass draws both records
//! with no CPU readback or re-upload between the two. The non-indexed
//! record starts at a non-zero first vertex; the indexed one at a non-zero
//! first index and base vertex, with a non-zero first instance where the
//! provider advertises it, which tints what it draws. A provider that
//! ignores any of them draws a full-surface decoy or the wrong colour. Only
//! the final 64×64 target is read back, and compared with a CPU oracle that
//! ignores a band of 1.5 pixels along each edge, the tolerance the
//! rasterisers' tie-breaking rules leave. Where the provider advertises
//! mixed submissions, a new input is uploaded and the dispatch and the pass
//! run again as one submission on the general queue: its image is the
//! oracle's for that input, so it cannot be the first run's left over.
//!
//! Sans I/O: the caller sends what [`Script::next`] writes and gives every
//! outcome to [`Script::apply`]. A request is sent only after the one
//! before it has ended, so the script needs nothing but the handles it was
//! given. `no_std`, no allocation: the module and the native suite run this
//! same file.

use fluxor_abi::wire::le;
use fluxor_sdk::gpu::*;

/// The target's side, in pixels.
pub const SIDE: u32 = 64;
/// The target's bytes, RGBA8, rows top first.
pub const TARGET_BYTES: usize = (SIDE * SIDE * 4) as usize;
/// The bytes the script uploads: the input words and the indices, and the
/// mixed run's input words.
pub const UPLOAD_BYTES: u64 = INPUT_BYTES as u64 + INDEX_BYTES as u64;
pub const UPLOAD_BYTES_MIXED: u64 = UPLOAD_BYTES + INPUT_BYTES as u64;

/// Opaque red, green and blue as RGBA8.
pub const RED: [u8; 4] = [255, 0, 0, 255];
pub const GREEN: [u8; 4] = [0, 255, 0, 255];
pub const BLUE: [u8; 4] = [0, 0, 255, 255];
/// Green tinted by a first instance of 1.
pub const CYAN: [u8; 4] = [0, 255, 255, 255];
/// The pass's clear: opaque blue, low byte red.
const CLEAR_BLUE: u32 = 0xFFFF_0000;

/// The triangles' extent: 56/64 of the way to each edge, so the oracle's
/// pixel centres and edges are whole numbers of 1/64 NDC; the mixed run's,
/// 40/64.
const EXTENT: i32 = 56;
const EXTENT_MIXED: i32 = 40;

/// Position (3) and colour (3), little-endian f32.
const VERTEX_BYTES: u32 = 24;
const VERTICES: u32 = 12;
/// The indirect records: non-indexed (4 words) then indexed (5 words).
const ARGS_BYTES: u32 = 36;
/// The indexed record's offset and stride.
const INDEXED_AT: u64 = 16;
/// `[extent in thousandths, first instance]`.
const INPUT_BYTES: usize = 8;
/// Four u16 indices: one the first index skips, then the triangle.
const INDEX_BYTES: usize = 8;
/// `[3, 0, 1, 2]`: from first index 1 and base vertex 6, triangle B; from
/// index 0, a corner of the second decoy.
const INDICES: [u8; INDEX_BYTES] = [3, 0, 0, 0, 1, 0, 2, 0];

/// Writes the geometry and both indirect records. Vertices 0–2 and 9–11
/// are decoys, white triangles over the whole surface; 3–5 are triangle A
/// (red, lower left), drawn from first vertex 3; 6–8 are triangle B (green,
/// upper right), drawn by indices `[0, 1, 2]` from first index 1 and base
/// vertex 6. A provider ignoring any of these draws a decoy.
const KERNEL: &str = r#"
@group(0) @binding(0) var<storage, read> src: array<u32>;
@group(0) @binding(1) var<storage, read_write> verts: array<f32>;
@group(0) @binding(2) var<storage, read_write> args: array<u32>;
@compute @workgroup_size(64)
fn main(@builtin(global_invocation_id) gid: vec3<u32>) {
  if (gid.x != 0u) { return; }
  let s = f32(src[0]) / 1000.0;
  var pos = array<f32, 24>(-1.0, -1.0, 3.0, -1.0, -1.0, 3.0,
                           -s, -s, 0.0, -s, -s, 0.0,
                           s, s, 0.0, s, s, 0.0,
                           -1.0, -1.0, 3.0, -1.0, -1.0, 3.0);
  var col = array<f32, 12>(1.0, 1.0, 1.0, 1.0, 0.0, 0.0, 0.0, 1.0, 0.0, 1.0, 1.0, 1.0);
  for (var i = 0u; i < 12u; i = i + 1u) {
    let b = i * 6u;
    let g = (i / 3u) * 3u;
    verts[b + 0u] = pos[i * 2u];
    verts[b + 1u] = pos[i * 2u + 1u];
    verts[b + 2u] = 0.0;
    verts[b + 3u] = col[g];
    verts[b + 4u] = col[g + 1u];
    verts[b + 5u] = col[g + 2u];
  }
  args[0] = 3u; args[1] = 1u; args[2] = 3u; args[3] = 0u;
  args[4] = 3u; args[5] = 1u; args[6] = 1u; args[7] = 6u; args[8] = src[1];
}
"#;

/// Position and colour, the colour's blue raised by the instance index:
/// the first instance shows.
const SHADER: &str = r#"
struct VsOut {
  @builtin(position) pos: vec4<f32>,
  @location(0) colour: vec4<f32>,
};
@vertex
fn main(@location(0) position: vec3<f32>, @location(1) colour: vec3<f32>,
        @builtin(instance_index) instance: u32) -> VsOut {
  var o: VsOut;
  o.pos = vec4<f32>(position, 1.0);
  o.colour = vec4<f32>(colour.rg, min(colour.b + f32(instance), 1.0), 1.0);
  return o;
}
@fragment
fn fs(in: VsOut) -> @location(0) vec4<f32> {
  return in.colour;
}
"#;

// The requests, in order. Each is sent once the one before it has ended.
const CAPS: usize = 0;
const COMPUTE_PROGRAM: usize = 1;
const COMPUTE_PIPELINE: usize = 2;
const RASTER_PROGRAM: usize = 3;
const RASTER_PIPELINE: usize = 4;
const TARGET: usize = 5;
const INPUT: usize = 6;
const INPUT_WRITE: usize = 7;
const INPUT_UPLOAD: usize = 8;
const INPUT_READ: usize = 9;
const GEOMETRY: usize = 10;
const GEOMETRY_WRITE: usize = 11;
const GEOMETRY_VERTEX: usize = 12;
const ARGS: usize = 13;
const ARGS_WRITE: usize = 14;
const ARGS_INDIRECT: usize = 15;
const INDEX: usize = 16;
const INDEX_VIEW: usize = 17;
const INDEX_UPLOAD: usize = 18;
const DISPATCH: usize = 19;
const DRAW: usize = 20;
const TARGET_VIEW: usize = 21;
const READBACK: usize = 22;
const MIXED_UPLOAD: usize = 23;
const MIXED: usize = 24;
const MIXED_READBACK: usize = 25;
const STEPS: usize = 26;
/// The fences the script holds at once, none released: one a request.
const FENCES: u32 = STEPS as u32;

/// What [`Script::next`] asks of the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next {
    /// Send the first `n` bytes of the buffer it wrote.
    Send(usize),
    /// A request is outstanding: give its outcomes to [`Script::apply`].
    Wait,
    /// The script has ended: read [`Script::verdict`].
    Done,
}

/// How the script ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verdict {
    /// The request that was refused or failed, and why; `None` when every
    /// request ended well.
    pub fault: Option<(u8, u16)>,
    /// Pixels outside the edge band that differ from the oracle, on the
    /// first image.
    pub mismatches: u32,
    /// The same of the mixed run's image, where it ran.
    pub mixed_mismatches: Option<u32>,
    /// The first image's SHA-256.
    pub digest: [u8; 32],
    /// The provider's feature word.
    pub features: u32,
    /// The indexed record was drawn (the provider advertises indexed
    /// indirect draws).
    pub indexed: bool,
    /// The indexed record's first instance was non-zero (the provider
    /// advertises first instance).
    pub first_instance: bool,
    /// Bytes the script uploaded (its own count; the native suite holds the
    /// provider's to it) and read back: the inputs and the final targets,
    /// nothing in between.
    pub uploaded: u64,
    pub read_back: u64,
}

/// The script's state: where it is, the handles it was given, and the image.
pub struct Script {
    at: usize,
    waiting: bool,
    corr: u64,
    handles: [u64; STEPS],
    fences: [u64; STEPS],
    features: u32,
    min_align: u32,
    fault: Option<(u8, u16)>,
    image: [u8; TARGET_BYTES],
    /// The bytes of the image a result has filled, a bit each.
    filled: [u8; TARGET_BYTES / 8],
    first: Option<([u8; 32], u32)>,
    mixed: Option<u32>,
    uploaded: u64,
    read_back: u64,
}

impl Default for Script {
    fn default() -> Self {
        Self::new()
    }
}

impl Script {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            at: 0,
            waiting: false,
            corr: 1,
            handles: [HANDLE_NONE; STEPS],
            fences: [0; STEPS],
            features: 0,
            min_align: 4,
            fault: None,
            image: [0; TARGET_BYTES],
            filled: [0; TARGET_BYTES / 8],
            first: None,
            mixed: None,
            uploaded: 0,
            read_back: 0,
        }
    }

    fn has(&self, feature: u32) -> bool {
        self.features & feature != 0
    }

    fn done(&self) -> bool {
        self.fault.is_some() || self.at >= STEPS
    }

    /// The next request, written into `out`, or what to do instead. `out`
    /// holds a whole program record: [`REQUEST_BYTES`].
    pub fn next(&mut self, out: &mut [u8]) -> Next {
        if self.done() {
            return Next::Done;
        }
        if self.waiting {
            return Next::Wait;
        }
        // The mixed run, where the provider has none, is skipped.
        if self.at == MIXED_UPLOAD && !self.has(FEATURE_MIXED_SUBMIT) {
            self.at = STEPS;
            return Next::Done;
        }
        self.corr += 1;
        match self.encode(out) {
            Some(n) => {
                self.waiting = true;
                Next::Send(n)
            }
            None => {
                self.fault = Some((self.at as u8, REASON_MALFORMED));
                Next::Done
            }
        }
    }

    fn h(&self, step: usize) -> u64 {
        self.handles[step]
    }

    fn encode(&mut self, out: &mut [u8]) -> Option<usize> {
        let corr = self.corr;
        let rw = RIGHT_READ | RIGHT_WRITE | RIGHT_BIND;
        let align = u64::from(self.min_align.max(4));
        let round = |n: u64| n.div_ceil(align) * align;
        match self.at {
            CAPS => req_query_caps(out, corr),
            COMPUTE_PROGRAM => {
                let mut pack = [0u8; PACK_BYTES];
                let n = compute_pack(&mut pack, self.min_align)?;
                req_load_program(out, corr, HANDLE_NONE, 0, n as u32, pack.get(..n)?)
            }
            COMPUTE_PIPELINE => {
                req_create_pipeline(out, corr, self.h(COMPUTE_PROGRAM), QUEUE_COMPUTE, &[])
            }
            RASTER_PROGRAM => {
                let mut pack = [0u8; PACK_BYTES];
                let n = raster_pack(&mut pack, self.min_align)?;
                req_load_program(out, corr, HANDLE_NONE, 0, n as u32, pack.get(..n)?)
            }
            RASTER_PIPELINE => {
                let mut blob = [0u8; 256];
                let len = raster_state().encode(&mut blob)?;
                req_create_pipeline(
                    out,
                    corr,
                    self.h(RASTER_PROGRAM),
                    QUEUE_RASTER,
                    blob.get(..len)?,
                )
            }
            TARGET => req_create_texture(
                out,
                corr,
                &TextureSpec {
                    width: SIDE,
                    height: SIDE,
                    layers: 1,
                    format: FORMAT_RGBA8_UNORM,
                    usage: USAGE_RENDER_TARGET | USAGE_COPY_SRC | USAGE_MAP_READ,
                    rights: RIGHT_ALL,
                },
            ),
            INPUT => req_create_buffer(
                out,
                corr,
                round(64),
                USAGE_STORAGE | USAGE_COPY_DST,
                RIGHT_ALL,
                RESIDENCY_RESIDENT,
            ),
            INPUT_WRITE => req_create_view(
                out,
                corr,
                self.h(INPUT),
                0,
                64,
                USAGE_STORAGE | USAGE_COPY_DST,
                rw,
            ),
            INPUT_UPLOAD | MIXED_UPLOAD => {
                let extent = if self.at == INPUT_UPLOAD {
                    EXTENT
                } else {
                    EXTENT_MIXED
                };
                let first_instance = u32::from(self.has(FEATURE_FIRST_INSTANCE));
                let mut words = [0u8; INPUT_BYTES];
                le::put_u32(&mut words, 0, extent as u32 * 1000 / 64);
                le::put_u32(&mut words, 4, first_instance);
                self.uploaded += INPUT_BYTES as u64;
                req_upload(out, corr, self.h(INPUT_WRITE), 0, &words)
            }
            INPUT_READ => req_create_view(
                out,
                corr,
                self.h(INPUT),
                0,
                64,
                USAGE_STORAGE,
                RIGHT_READ | RIGHT_BIND,
            ),
            GEOMETRY => req_create_buffer(
                out,
                corr,
                round(u64::from(VERTEX_BYTES * VERTICES)),
                USAGE_STORAGE | USAGE_VERTEX,
                RIGHT_ALL,
                RESIDENCY_RESIDENT,
            ),
            GEOMETRY_WRITE => req_create_view(
                out,
                corr,
                self.h(GEOMETRY),
                0,
                u64::from(VERTEX_BYTES * VERTICES),
                USAGE_STORAGE,
                RIGHT_WRITE | RIGHT_BIND,
            ),
            GEOMETRY_VERTEX => req_create_view(
                out,
                corr,
                self.h(GEOMETRY),
                0,
                u64::from(VERTEX_BYTES * VERTICES),
                USAGE_VERTEX,
                RIGHT_READ | RIGHT_BIND,
            ),
            ARGS => req_create_buffer(
                out,
                corr,
                round(64),
                USAGE_STORAGE | USAGE_INDIRECT,
                RIGHT_ALL,
                RESIDENCY_RESIDENT,
            ),
            ARGS_WRITE => req_create_view(
                out,
                corr,
                self.h(ARGS),
                0,
                u64::from(ARGS_BYTES),
                USAGE_STORAGE,
                RIGHT_WRITE | RIGHT_BIND,
            ),
            ARGS_INDIRECT => req_create_view(
                out,
                corr,
                self.h(ARGS),
                0,
                u64::from(ARGS_BYTES),
                USAGE_INDIRECT,
                RIGHT_READ | RIGHT_BIND,
            ),
            INDEX => req_create_buffer(
                out,
                corr,
                round(INDEX_BYTES as u64),
                USAGE_INDEX | USAGE_COPY_DST,
                RIGHT_ALL,
                RESIDENCY_RESIDENT,
            ),
            INDEX_VIEW => req_create_view(
                out,
                corr,
                self.h(INDEX),
                0,
                INDEX_BYTES as u64,
                USAGE_INDEX | USAGE_COPY_DST,
                rw,
            ),
            INDEX_UPLOAD => {
                self.uploaded += INDEX_BYTES as u64;
                req_upload(out, corr, self.h(INDEX_VIEW), 0, &INDICES)
            }
            DISPATCH => {
                let mut items = [0u8; 512];
                let n = self.dispatch_item(&mut items)?;
                req_submit(out, corr, QUEUE_COMPUTE, &[], items.get(..n)?)
            }
            DRAW => {
                let mut items = [0u8; 512];
                let n = self.pass_items(&mut items)?;
                let waits = [self.fences[DISPATCH]];
                req_submit(out, corr, QUEUE_RASTER, &waits, items.get(..n)?)
            }
            TARGET_VIEW => req_create_view(
                out,
                corr,
                self.h(TARGET),
                0,
                TARGET_BYTES as u64,
                USAGE_COPY_SRC | USAGE_MAP_READ,
                RIGHT_READ | RIGHT_MAP,
            ),
            READBACK | MIXED_READBACK => {
                self.image = [0; TARGET_BYTES];
                self.filled = [0; TARGET_BYTES / 8];
                req_readback(out, corr, self.h(TARGET_VIEW), 0, TARGET_BYTES as u32)
            }
            MIXED => {
                let mut items = [0u8; 1024];
                let mut n = self.dispatch_item(&mut items)?;
                n += self.pass_items(items.get_mut(n..)?)?;
                req_submit(out, corr, QUEUE_GENERAL, &[], items.get(..n)?)
            }
            _ => None,
        }
    }

    fn dispatch_item(&self, out: &mut [u8]) -> Option<usize> {
        item_dispatch(
            out,
            self.h(COMPUTE_PIPELINE),
            &[
                (0, self.h(INPUT_READ)),
                (1, self.h(GEOMETRY_WRITE)),
                (2, self.h(ARGS_WRITE)),
            ],
            [1, 1, 1],
        )
    }

    /// One pass: clear, the non-indexed record, the indexed record where
    /// advertised, end.
    fn pass_items(&self, out: &mut [u8]) -> Option<usize> {
        let set = BindSet {
            pipeline: self.h(RASTER_PIPELINE),
            bindings: &[],
            dynamic: &[],
        };
        let vertex = [self.h(GEOMETRY_VERTEX)];
        let mut at = item_begin_pass(out, self.h(TARGET), PASS_CLEAR_COLOUR, CLEAR_BLUE)?;
        at += item_draw_indirect(
            out.get_mut(at..)?,
            &set,
            &DrawIndirect {
                index_format: INDEX_NONE,
                vertex: &vertex,
                index: HANDLE_NONE,
                args: self.h(ARGS_INDIRECT),
                offset: 0,
                draw_count: 1,
                stride: 16,
            },
        )?;
        if self.has(FEATURE_INDIRECT_DRAW_INDEXED) {
            at += item_draw_indirect(
                out.get_mut(at..)?,
                &set,
                &DrawIndirect {
                    index_format: INDEX_U16,
                    vertex: &vertex,
                    index: self.h(INDEX_VIEW),
                    args: self.h(ARGS_INDIRECT),
                    offset: INDEXED_AT,
                    draw_count: 1,
                    stride: 20,
                },
            )?;
        }
        at += item_end_pass(out.get_mut(at..)?)?;
        Some(at)
    }

    /// Take one outcome. Outcomes of an earlier request are ignored.
    pub fn apply(&mut self, outcome: &Outcome<'_>) {
        if self.done() {
            return;
        }
        let at = self.at;
        match *outcome {
            // A provider may announce its start this way, ahead of the answer
            // to the first request. From there on a loss ends the script.
            Outcome::DeviceLost { .. } if at == CAPS => {}
            Outcome::DeviceLost { .. } => {
                self.fault = Some((at as u8, REASON_DEVICE_LOST));
            }
            Outcome::Caps { corr, caps } if corr == self.corr => {
                self.features = le::u32_at(caps, CAPS_FEATURES).unwrap_or(0);
                self.min_align = le::u32_at(caps, CAPS_MIN_ALIGN).unwrap_or(4);
                // The records' offsets and strides, and the fences the
                // script holds, are within what the provider takes.
                let indirect = le::u32_at(caps, CAPS_INDIRECT_ALIGN).unwrap_or(4).max(1);
                let fences = le::u32_at(caps, CAPS_MAX_FENCES).unwrap_or(0);
                if !INDEXED_AT.is_multiple_of(u64::from(indirect))
                    || !20u32.is_multiple_of(indirect)
                {
                    self.fault = Some((at as u8, REASON_UNSUPPORTED_FEATURE));
                } else if fences < FENCES {
                    self.fault = Some((at as u8, REASON_FENCE_EXHAUSTED));
                }
            }
            Outcome::Handle { corr, handle } if corr == self.corr => {
                self.handles[at] = handle;
            }
            Outcome::Accepted { corr, fence } if corr == self.corr => {
                self.fences[at] = fence;
            }
            Outcome::Result {
                corr,
                offset,
                bytes,
                ..
            } if corr == self.corr => {
                if !self.land(offset, bytes) {
                    self.fault = Some((at as u8, REASON_MALFORMED));
                }
            }
            Outcome::Completed { corr, .. } if corr == self.corr => self.ended(),
            Outcome::Rejected { corr, reason, .. } | Outcome::Failed { corr, reason, .. }
                if corr == self.corr =>
            {
                self.fault = Some((at as u8, reason));
            }
            Outcome::Cancelled { corr, .. } if corr == self.corr => {
                self.fault = Some((at as u8, CANCELLED));
            }
            _ => {}
        }
    }

    /// Place a result's bytes; `false` when they fall outside the image or
    /// on bytes an earlier result filled.
    fn land(&mut self, offset: u64, bytes: &[u8]) -> bool {
        let Ok(from) = usize::try_from(offset) else {
            return false;
        };
        let Some(dst) = from
            .checked_add(bytes.len())
            .and_then(|end| self.image.get_mut(from..end))
        else {
            return false;
        };
        dst.copy_from_slice(bytes);
        for at in from..from + bytes.len() {
            let Some(bits) = self.filled.get_mut(at / 8) else {
                return false;
            };
            let bit = 1u8 << (at % 8);
            if *bits & bit != 0 {
                return false;
            }
            *bits |= bit;
        }
        self.read_back += bytes.len() as u64;
        true
    }

    /// Every byte of the image arrived.
    fn whole(&self) -> bool {
        self.filled.iter().all(|&b| b == 0xFF)
    }

    /// The outstanding request completed.
    fn ended(&mut self) {
        self.waiting = false;
        match self.at {
            READBACK | MIXED_READBACK if !self.whole() => {
                self.fault = Some((self.at as u8, REASON_MALFORMED));
                return;
            }
            READBACK => self.first = Some((self.digest(), self.mismatches(EXTENT))),
            MIXED_READBACK => self.mixed = Some(self.mismatches(EXTENT_MIXED)),
            _ => {}
        }
        self.at += 1;
    }

    fn digest(&self) -> [u8; 32] {
        fluxor_sdk::crypto::sha256::sha256(&self.image)
    }

    /// Pixels outside the edge band that differ from the oracle for
    /// triangles of `extent`.
    fn mismatches(&self, extent: i32) -> u32 {
        let indexed = self.has(FEATURE_INDIRECT_DRAW_INDEXED);
        let tinted = self.has(FEATURE_FIRST_INSTANCE);
        let mut wrong = 0;
        for y in 0..SIDE {
            for x in 0..SIDE {
                let Some(want) = oracle(x, y, extent, indexed, tinted) else {
                    continue;
                };
                let at = ((y * SIDE + x) * 4) as usize;
                if self.image.get(at..at + 4) != Some(&want[..]) {
                    wrong += 1;
                }
            }
        }
        wrong
    }

    /// How the script ended; meaningful once [`Script::next`] answers
    /// [`Next::Done`].
    #[must_use]
    pub fn verdict(&self) -> Verdict {
        let (digest, mismatches) = self.first.unwrap_or(([0; 32], u32::MAX));
        Verdict {
            fault: self.fault,
            mismatches,
            mixed_mismatches: self.mixed,
            digest,
            features: self.features,
            indexed: self.has(FEATURE_INDIRECT_DRAW_INDEXED),
            first_instance: self.has(FEATURE_FIRST_INSTANCE),
            uploaded: self.uploaded,
            read_back: self.read_back,
        }
    }
}

impl Verdict {
    /// Every request ended well, each image is the oracle's, and nothing
    /// came back but each run's final target.
    #[must_use]
    pub fn passed(&self) -> bool {
        let runs = 1 + u64::from(self.mixed_mismatches.is_some());
        self.fault.is_none()
            && self.mismatches == 0
            && self.mixed_mismatches.is_none_or(|m| m == 0)
            && self.uploaded == self.expected_upload()
            && self.read_back == runs * TARGET_BYTES as u64
    }

    /// The bytes the script uploaded for the runs it made.
    #[must_use]
    pub fn expected_upload(&self) -> u64 {
        if self.mixed_mismatches.is_some() {
            UPLOAD_BYTES_MIXED
        } else {
            UPLOAD_BYTES
        }
    }
}

/// A fault's reason when the request was cancelled: the contract gives a
/// cancellation a disposition, not a reason.
pub const CANCELLED: u16 = u16::MAX;

/// The largest program record the script builds.
const PACK_BYTES: usize = 2048;
/// A buffer that holds any request the script writes.
pub const REQUEST_BYTES: usize = PACK_BYTES + 512;

fn compute_pack(out: &mut [u8], min_align: u32) -> Option<usize> {
    let binding = |slot, access, min_size| PackBinding {
        slot,
        kind: BIND_STORAGE,
        access,
        min_size,
        align: min_align,
    };
    let bindings = [
        binding(0, BIND_ACCESS_READ, INPUT_BYTES as u32),
        binding(1, BIND_ACCESS_WRITE, VERTEX_BYTES * VERTICES),
        binding(2, BIND_ACCESS_WRITE, ARGS_BYTES),
    ];
    let mut spec = PackSpec::wgsl();
    spec.min_align = min_align;
    spec.workgroup = [64, 1, 1];
    encode(out, &spec, "main", &bindings, KERNEL.as_bytes())
}

fn raster_pack(out: &mut [u8], min_align: u32) -> Option<usize> {
    let mut spec = PackSpec::wgsl();
    spec.min_align = min_align;
    encode(out, &spec, "main", &[], SHADER.as_bytes())
}

/// Two f32x3 attributes, a triangle list, no culling, replace.
fn raster_state() -> RasterState {
    let mut st = RasterState {
        colour_format: FORMAT_RGBA8_UNORM,
        depth_format: FORMAT_NONE,
        vertex_stride: VERTEX_BYTES,
        topology: TOPOLOGY_TRIANGLE_LIST,
        cull: CULL_NONE,
        front_face: FRONT_FACE_CCW,
        blend: BLEND_REPLACE,
        depth_compare: DEPTH_ALWAYS,
        depth_write: false,
        attr_count: 2,
        ..RasterState::default()
    };
    st.attrs[0] = VertexAttr {
        location: 0,
        format: VATTR_F32X3,
        offset: 0,
    };
    st.attrs[1] = VertexAttr {
        location: 1,
        format: VATTR_F32X3,
        offset: 12,
    };
    st
}

/// The colour pixel `(x, y)` must be for triangles of `extent`, or `None`
/// inside the band along an edge. Coordinates are in 1/64 NDC: a pixel
/// centre is `(2x + 1 - 64, 63 - 2y)`, and the triangles' corners are whole
/// numbers. Triangle B is drawn where the indexed record is, cyan where its
/// first instance tints it.
#[must_use]
pub fn oracle(x: u32, y: u32, extent: i32, indexed: bool, tinted: bool) -> Option<[u8; 4]> {
    let u = 2 * x as i32 + 1 - 64;
    let v = 63 - 2 * y as i32;
    let e = extent;
    // 1.5 pixels is 3 units; along a diagonal, 3·√2 rounds up to 5.
    let near = |d: i32, band: i32| d.abs() <= band;
    // Triangle A: (-e, -e), (0, -e), (-e, 0).
    if near(u + e, 3) && v <= 3 && v >= -e - 3
        || near(v + e, 3) && u <= 3 && u >= -e - 3
        || near(u + v + e, 5) && u >= -e - 3 && v >= -e - 3
    {
        return None;
    }
    if u >= -e && v >= -e && u + v <= -e {
        return Some(RED);
    }
    // Triangle B: (e, e), (0, e), (e, 0).
    if indexed {
        if near(u - e, 3) && v >= -3 && v <= e + 3
            || near(v - e, 3) && u >= -3 && u <= e + 3
            || near(u + v - e, 5) && u <= e + 3 && v <= e + 3
        {
            return None;
        }
        if u <= e && v <= e && u + v >= e {
            return Some(if tinted { CYAN } else { GREEN });
        }
    }
    Some(BLUE)
}
