//! wasm_browser_gpu: the generic GPU raster driver on the browser's WebGPU
//!
//! Backend-agnostic 3D raster capability surface. The module holds ZERO
//! application knowledge: no shaders, no vertex formats, no uniform layouts.
//! Applications supply all of those as data via `CMD_SET_PIPELINE`; this
//! driver only frames the command stream and forwards it to the host backend
//! (`host_gpu_raster_*` in host_shims.js; a Vulkan or bare-metal driver
//! implements the same imports unchanged — WGSL compiles to SPIR-V via naga).
//!
//! ## Command stream (channel input, little-endian)
//!
//! Pipelines and vertex buffers are SLOTTED (ids 0..=7): an app creates any
//! number of pipelines (e.g. 0 = world, 1 = highlight overlay) and uploads
//! into independent vertex-buffer slots; DRAW names the (pipeline, buffer)
//! pair. Uniform buffers are per-pipeline.
//!
//! - SET_PIPELINE [0x03] [pipeline_id:u32] [desc_len:u32] [descriptor…]
//!   Creates/replaces render pipeline `pipeline_id` from an app-supplied
//!   descriptor:
//!     vertex_stride: u32
//!     attr_count:    u32                 (≤ 16)
//!     attrs:         attr_count × { format:u32, offset:u32, location:u32 }
//!     uniform_size:  u32                 (bytes; bound at @group(0) @binding(0))
//!     flags:         u32                 (bit0 = depth test, bit1 = cull back,
//!                                         bit2 = line-list topology,
//!                                         bit3 = suppress depth WRITE — for
//!                                         overlays that test against the scene
//!                                         but must not occlude it,
//!                                         bit4 = alpha-over blend (transparency),
//!                                         bits8-11 = sampled-texture count N:
//!                                           the pipeline reads N offscreen
//!                                           targets, bound as texture@(1+2i) +
//!                                           sampler@(2+2i); the app's shader
//!                                           declares the matching bindings.
//!                                           attr_count 0 → a vertexless
//!                                           fullscreen pipeline, drawn with
//!                                           DRAW_FULLSCREEN)
//!     shader_format: u32                 (0 = WGSL utf8, 1 = SPIR-V,
//!                                         2+ = reserved for native blobs;
//!                                         a driver REJECTS formats it cannot
//!                                         consume — apps ship the variant their
//!                                         hardware target needs, translated at
//!                                         build time from the canonical WGSL)
//!     shader_len:    u32
//!     shader:        one module, entry points `vs_main` / `fs_main`
//!   Attribute format codes: 0=float32 1=float32x2 2=float32x3 3=float32x4
//!                           4=uint32  5=unorm8x4
//!   Applied outside frame gating (device state, not frame content).
//!
//! - FRAME_BEGIN [0x01] [frame_ms:u32, clear_r:f32, clear_g:f32, clear_b:f32]
//!   (`frame_ms` gates frames generated before the GPU was ready: the
//!   producer stamps the kernel clock in milliseconds (`dev_millis`, low 32
//!   bits) when it generates the frame, and a frame stamped earlier than the
//!   moment the backend became ready is discarded. The first frame that
//!   passes opens the gate for the rest of the stream. A producer may pass
//!   u32::MAX to always pass the gate.)
//! - SET_UNIFORMS [0x02] [pipeline_id:u32] [byte_len:u32] [bytes…] — written
//!   verbatim into that pipeline's uniform buffer; layout is a contract
//!   between the app's shader and the app's producer module, opaque here.
//! - UPLOAD_VERTICES [0x10] [slot:u32] [byte_len:u32] [vertex_data…]
//!   (small, single-shot; replaces the slot's buffer)
//! - UPLOAD_INDICES  [0x11] [slot:u32] [byte_len:u32] [index_data…] (u32)
//! - UPLOAD_VERTICES_BEGIN [0x12] [slot:u32] [total_len:u32]
//!   Starts a streamed vertex upload into `slot`: the backend allocates a
//!   staging buffer of `total_len` bytes. Draws keep using the slot's
//!   previous geometry until the stream completes.
//! - UPLOAD_VERTICES_CHUNK [0x13] [slot:u32] [byte_len:u32] [data…]
//!   Appends to the slot's staging buffer. When the accumulated bytes reach
//!   `total_len`, the staging buffer atomically becomes the slot's active
//!   buffer. `byte_len` must be a multiple of 4 (backend writeBuffer rule).
//!   Like SET_PIPELINE, upload commands are device state: they are processed
//!   even while a stale frame is being discarded.
//! - UPLOAD_INDICES_BEGIN [0x14] [slot:u32] [total_len:u32]
//! - UPLOAD_INDICES_CHUNK [0x15] [slot:u32] [byte_len:u32] [data…]
//!   Streamed u32 index upload, same staging semantics as the vertex pair.
//!   An app replacing a slot's mesh should complete the vertex stream first,
//!   then the index stream: draws are indexed once indices exist, and an
//!   out-of-bounds index fetch is safe (zeroed) but visible for a frame.
//! - DRAW [0x20] [pipeline_id:u32] [slot:u32]
//!   Draws the slot's whole buffer with the pipeline (vertex count =
//!   slot bytes / pipeline stride; indexed if the slot has indices).
//!
//! ## Offscreen render targets & multi-pass
//!
//! Render the scene to an offscreen texture, then run fullscreen passes that
//! sample it — the generic substrate for post-processing (bloom / tonemap /
//! colour-grade), screen-space reflection, and (with a depth target) shadow
//! maps.
//!
//! - CREATE_TARGET [0x04] [render_target:u32] [width:u32] [height:u32] [flags:u32]
//!   Creates/replaces offscreen target `render_target` (id 0 = swapchain, rejected).
//!   width/height 0 track the canvas. flags bit0 = allocate a depth attachment
//!   (needed to render the scene into the target with depth testing). The
//!   target's colour is a sampleable texture the MSAA pass resolves into.
//!   Device state — applied outside frame gating.
//! - BEGIN_PASS [0x05] [frame_ms:u32] [render_target:u32] [flags:u32]
//!                     [clear_r:f32, clear_g:f32, clear_b:f32]
//!   Begins a render pass into `render_target` (0 = swapchain). flags bit0 = attach
//!   depth. The first BEGIN_PASS of a frame opens the encoder and takes the
//!   vsync gate (like FRAME_BEGIN); a later BEGIN_PASS auto-ends the previous
//!   pass. A multi-pass frame uses BEGIN_PASS for every pass and FRAME_END to
//!   submit; FRAME_BEGIN is the single-pass form (one swapchain pass).
//! - BIND_TEXTURE [0x06] [pipeline_id:u32] [unit:u32] [render_target:u32]
//!   Binds target `render_target`'s resolved colour texture to sampled `unit` of
//!   `pipeline_id`. The pipeline draws once all its declared units are bound.
//!   Device state.
//! - DRAW_FULLSCREEN [0x21] [pipeline_id:u32] [vertex_count:u32]
//!   Draws a vertexless pipeline (positions from @builtin(vertex_index);
//!   vertex_count 3 = fullscreen triangle) sampling its bound targets.
//! - FRAME_END [0xFF]  Ends the open pass and submits the whole encoder.
//!
//! Host binding (`wasm_browser_gpu` in `host_shims.js`): the
//! `host_gpu_raster_*` functions below, on the page's one shared WebGPU
//! device. Every pointer they take is read during the call.

#![no_std]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;
use fluxor_rt::*;

// Command opcodes
const CMD_FRAME_BEGIN: u8 = 0x01;
const CMD_SET_UNIFORMS: u8 = 0x02;
const CMD_SET_PIPELINE: u8 = 0x03;
const CMD_CREATE_TARGET: u8 = 0x04;
const CMD_BEGIN_PASS: u8 = 0x05;
const CMD_BIND_TEXTURE: u8 = 0x06;
const CMD_UPLOAD_VERTICES: u8 = 0x10;
const CMD_UPLOAD_INDICES: u8 = 0x11;
const CMD_UPLOAD_VERTICES_BEGIN: u8 = 0x12;
const CMD_UPLOAD_VERTICES_CHUNK: u8 = 0x13;
const CMD_UPLOAD_INDICES_BEGIN: u8 = 0x14;
const CMD_UPLOAD_INDICES_CHUNK: u8 = 0x15;
const CMD_DRAW: u8 = 0x20;
const CMD_DRAW_FULLSCREEN: u8 = 0x21;
const CMD_FRAME_END: u8 = 0xFF;

// Backend init answers (host_shims.js).
const GPU_INIT_READY: i32 = 0;
const GPU_INIT_PENDING: i32 = 1;
const GPU_INIT_NOT_STARTED: i32 = 2;

extern "C" {
    /// Which of the page's display surfaces the picture goes on, by its
    /// `presentation.surfaces` id; a length of 0 names none and takes the
    /// lowest. Answers 0, or `NOT_FOUND` when the page has no such surface.
    fn host_display_surface(ptr: *const u8, len: usize) -> i32;

    /// Initialize the GPU backend. Returns 0=ready, 1=pending, <0=error
    fn host_gpu_raster_init() -> i32;

    /// Poll init status
    fn host_gpu_raster_poll_init() -> i32;

    /// Create/replace render pipeline `id` from an app-supplied descriptor
    /// (see module docs for the wire layout). Returns 0 or <0 on error.
    fn host_gpu_raster_pipeline(id: u32, desc_ptr: *const u8, desc_len: u32) -> i32;

    /// Replace vertex-buffer `slot`. Returns 0 or <0 on error
    fn host_gpu_raster_upload_vertices(slot: u32, ptr: *const u8, byte_len: u32) -> i32;

    /// Begin a streamed vertex upload of `total_len` bytes into `slot`
    fn host_gpu_raster_vertices_begin(slot: u32, total_len: u32) -> i32;

    /// Append a chunk to the slot's streamed upload; swaps in when complete
    fn host_gpu_raster_vertices_chunk(slot: u32, ptr: *const u8, byte_len: u32) -> i32;

    /// Upload indices (u32) for `slot`. Returns index count or <0 on error
    fn host_gpu_raster_upload_indices(slot: u32, ptr: *const u8, byte_len: u32) -> i32;

    /// Begin a streamed index upload of `total_len` bytes into `slot`
    fn host_gpu_raster_indices_begin(slot: u32, total_len: u32) -> i32;

    /// Append a chunk to the slot's streamed index upload
    fn host_gpu_raster_indices_chunk(slot: u32, ptr: *const u8, byte_len: u32) -> i32;

    /// Write `byte_len` bytes verbatim into pipeline `id`'s uniform buffer
    fn host_gpu_raster_set_uniforms(id: u32, ptr: *const u8, byte_len: u32) -> i32;

    /// Begin frame with clear color
    fn host_gpu_raster_begin_frame(r: f32, g: f32, b: f32) -> i32;

    /// Draw vertex-buffer `slot` with pipeline `id`
    fn host_gpu_raster_draw(id: u32, slot: u32) -> i32;

    /// Create/replace offscreen render target `id` (0 = swapchain, rejected).
    /// w/h of 0 track the canvas size. flags bit0 = allocate depth. Returns 0/<0.
    fn host_gpu_raster_target(id: u32, w: u32, h: u32, flags: u32) -> i32;

    /// Begin a render pass into `render_target` (0 = swapchain). flags bit0 = attach
    /// depth. The first pass of a frame opens the encoder + takes the vsync gate.
    fn host_gpu_raster_begin_pass(render_target: u32, r: f32, g: f32, b: f32, flags: u32) -> i32;

    /// Bind offscreen target `render_target`'s resolved color texture to sampled
    /// unit `unit` of pipeline `pipeline_id`. Returns 0/<0.
    fn host_gpu_raster_bind_texture(pipeline_id: u32, unit: u32, render_target: u32) -> i32;

    /// Draw a vertexless pipeline (`count` vertices from @builtin(vertex_index))
    /// — a fullscreen post/reflection pass. Returns 0/<0.
    fn host_gpu_raster_draw_fullscreen(id: u32, count: u32) -> i32;

    /// End frame and present
    fn host_gpu_raster_end_frame() -> i32;
}

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    in_chan: i32,
    width: u16,
    height: u16,
    /// The page's name for the surface the picture goes on.
    surface: [u8; SURFACE_MAX],
    surface_len: u8,
    init_status: i32,
    in_frame: bool,
    frames: u32,
    /// The clock (milliseconds, low 32 bits) when the backend became ready:
    /// frames stamped earlier are discarded.
    ready_ms: u32,
    /// Where the stale-frame gate stands: `GATE_UNREADY`, `GATE_CLOSED`
    /// (holding frames against `ready_ms`) or `GATE_OPEN`.
    gate: u8,
    /// True while discarding a stale frame: commands are still parsed by
    /// their encoded length (so the stream stays framed), but their host
    /// effects are suppressed until the matching CMD_FRAME_END. Avoids
    /// byte-scanning for CMD_FRAME_END, which could match vertex/uniform/float
    /// payload bytes and resume parsing mid-command.
    skip_frame: bool,
    /// The command buffer, from the heap.
    cmd_buf: *mut u8,
    cmd_len: u32,
    cmd_cap: u32,
    cmd_offset: u32,
}

/// The backend has not been ready yet.
const GATE_UNREADY: u8 = 0;
/// Frames stamped before `ready_ms` are discarded.
const GATE_CLOSED: u8 = 1;
/// A fresh frame has passed: the channel is in order, so every later frame
/// is fresh too.
const GATE_OPEN: u8 = 2;

/// Whether a frame stamped `frame_ms` was generated before the backend
/// became ready. Compared by wrapping distance, and only until the first
/// fresh frame, so the 32-bit clock wrapping later never reads as stale.
fn frame_is_stale(st: &mut State, frame_ms: u32) -> bool {
    if frame_ms == u32::MAX || st.gate == GATE_OPEN {
        return false;
    }
    if (frame_ms.wrapping_sub(st.ready_ms) as i32) < 0 {
        return true;
    }
    st.gate = GATE_OPEN;
    false
}

/// The longest `presentation.surfaces` id.
const SURFACE_MAX: usize = 32;

/// The command buffer: 64 KiB, the module's heap arena.
const CMD_BUF_SIZE: u32 = 64 * 1024;

mod params_def {
    use super::{p_u16, State, SURFACE_MAX};

    fluxor_rt::define_params! {
        State;

        1, width, u16, 800
            => |s, d, len| { s.width = p_u16(d, len, 0, 800); };

        2, height, u16, 600
            => |s, d, len| { s.height = p_u16(d, len, 0, 600); };

        3, surface, str, 0, max SURFACE_MAX
            => |s, d, len| {
                let n = len.min(SURFACE_MAX);
                for i in 0..n { s.surface[i] = *d.add(i); }
                s.surface_len = n as u8;
            };
    }
}

fluxor_rt::module_facts! { state: State, arena: CMD_BUF_SIZE }

fn read_u32(buf: *const u8, offset: usize) -> u32 {
    // SAFETY: caller guarantees `offset + 4` is within `buf`'s allocation; the read is unaligned.
    unsafe {
        let ptr = buf.add(offset) as *const u32;
        core::ptr::read_unaligned(ptr)
    }
}

fn read_f32(buf: *const u8, offset: usize) -> f32 {
    // SAFETY: caller guarantees `offset + 4` is within `buf`'s allocation; the read is unaligned.
    unsafe {
        let ptr = buf.add(offset) as *const f32;
        core::ptr::read_unaligned(ptr)
    }
}

fn log_msg(sys: &SyscallTable, msg: &[u8]) {
    // SAFETY: `msg` is a readable slice.
    unsafe { dev_log(sys, 3, msg.as_ptr(), msg.len()) };
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes, `syscalls` the kernel's syscall table, and `params`
/// the config TLV blob of `params_len` bytes (may be null when it is empty).
#[no_mangle]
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
    if state.is_null() || syscalls.is_null() {
        return abi::answer::INVALID;
    }
    if state_size < core::mem::size_of::<State>() {
        return abi::answer::NO_MEMORY;
    }
    // SAFETY: the caller's contract: `state` is `state_size` writable bytes
    // and `params` is `params_len` readable bytes when it is not null.
    unsafe {
        let s = &mut *(state as *mut State);
        s.syscalls = syscalls as *const SyscallTable;
        s.in_chan = in_chan;
        s.init_status = GPU_INIT_NOT_STARTED;
        s.in_frame = false;
        s.frames = 0;
        s.ready_ms = 0;
        s.gate = GATE_UNREADY;
        s.skip_frame = false;
        s.cmd_len = 0;
        s.cmd_offset = 0;
        s.surface_len = 0;
        let is_tlv =
            !params.is_null() && params_len >= 4 && *params == 0xFE && *params.add(1) == 0x01;
        if is_tlv {
            params_def::parse_tlv(s, params, params_len);
        } else {
            params_def::set_defaults(s);
        }
        if host_display_surface(s.surface.as_ptr(), s.surface_len as usize) < 0 {
            log_msg(&*s.syscalls, b"[gpu] the page shows no such `surface`");
            return abi::registry::answer::NOT_FOUND;
        }
        s.cmd_buf = ((*s.syscalls).heap_alloc)(CMD_BUF_SIZE);
        if s.cmd_buf.is_null() {
            return abi::answer::NO_MEMORY;
        }
        s.cmd_cap = CMD_BUF_SIZE;
    }
    0
}

#[no_mangle]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    // SAFETY: the state `module_new` built, the step's alone for its
    // duration; the host imports are the module's binding and read every
    // span they are given during the call.
    unsafe {
        let st = &mut *(state as *mut State);
        let sys = &*st.syscalls;

        // The page device is shared, and a loss or a reset by another of its
        // consumers ends it under this module: the backend then answers
        // NOT_STARTED, and initialising again opens the successor.
        if st.init_status == GPU_INIT_READY {
            st.init_status = host_gpu_raster_poll_init();
        }
        if st.init_status == GPU_INIT_NOT_STARTED {
            st.init_status = host_gpu_raster_init();
        }
        if st.init_status == GPU_INIT_PENDING {
            st.init_status = host_gpu_raster_poll_init();
        }
        // No WebGPU on this page, or no device: nothing this module can
        // render, so it fails with the backend's answer.
        if st.init_status < 0 {
            log_msg(sys, b"[gpu] backend init failed");
            return StepReturn::error(st.init_status);
        }
        // No commands until the backend is up; the host wakes this module
        // when initialisation settles.
        if st.init_status != GPU_INIT_READY {
            return StepReturn::Continue;
        }
        if st.gate == GATE_UNREADY {
            st.ready_ms = dev_millis(sys) as u32;
            st.gate = GATE_CLOSED;
            log_msg(sys, b"[gpu] backend ready");
        }

        // Read commands from channel. A full buffer leaves input unread,
        // which no new write will announce: step again once it is processed.
        let mut buffer_full = false;
        loop {
            let available = st.cmd_cap - st.cmd_len;
            if available == 0 {
                buffer_full = true;
                break;
            }
            let n = (sys.channel_read)(
                st.in_chan,
                st.cmd_buf.add(st.cmd_len as usize),
                available as usize,
            );
            if n <= 0 {
                break;
            }
            st.cmd_len += n as u32;
        }

        // Process commands. Payload-carrying commands rewind to the opcode and
        // break when the payload has not fully arrived yet; the tail is
        // compacted below and completed on a later tick.
        while st.cmd_offset < st.cmd_len {
            let cmd = *st.cmd_buf.add(st.cmd_offset as usize);
            st.cmd_offset += 1;

            match cmd {
                CMD_SET_PIPELINE => {
                    if st.cmd_offset + 8 > st.cmd_len {
                        st.cmd_offset -= 1;
                        break;
                    }
                    let id = read_u32(st.cmd_buf, st.cmd_offset as usize);
                    let desc_len = read_u32(st.cmd_buf, st.cmd_offset as usize + 4);
                    if st.cmd_offset + 8 + desc_len > st.cmd_len {
                        st.cmd_offset -= 1;
                        break;
                    }
                    st.cmd_offset += 8;
                    let ptr = st.cmd_buf.add(st.cmd_offset as usize);
                    // Device state, not frame content: applied even while a
                    // stale frame is being discarded.
                    let rc = host_gpu_raster_pipeline(id, ptr, desc_len);
                    if rc < 0 {
                        log_msg(sys, b"[gpu] pipeline create failed");
                    } else {
                        log_msg(sys, b"[gpu] pipeline created");
                    }
                    st.cmd_offset += desc_len;
                }

                CMD_CREATE_TARGET => {
                    // 16 bytes: id, width, height, flags. Device state — applied
                    // regardless of frame gating (like pipeline/upload).
                    if st.cmd_offset + 16 > st.cmd_len {
                        st.cmd_offset -= 1;
                        break;
                    }
                    let id = read_u32(st.cmd_buf, st.cmd_offset as usize);
                    let w = read_u32(st.cmd_buf, st.cmd_offset as usize + 4);
                    let h = read_u32(st.cmd_buf, st.cmd_offset as usize + 8);
                    let flags = read_u32(st.cmd_buf, st.cmd_offset as usize + 12);
                    st.cmd_offset += 16;
                    if host_gpu_raster_target(id, w, h, flags) < 0 {
                        log_msg(sys, b"[gpu] target create failed");
                    }
                }

                CMD_BIND_TEXTURE => {
                    // 12 bytes: pipeline_id, unit, render_target. Device state.
                    if st.cmd_offset + 12 > st.cmd_len {
                        st.cmd_offset -= 1;
                        break;
                    }
                    let pid = read_u32(st.cmd_buf, st.cmd_offset as usize);
                    let unit = read_u32(st.cmd_buf, st.cmd_offset as usize + 4);
                    let tid = read_u32(st.cmd_buf, st.cmd_offset as usize + 8);
                    st.cmd_offset += 12;
                    host_gpu_raster_bind_texture(pid, unit, tid);
                }

                CMD_FRAME_BEGIN => {
                    // 16 bytes: frame_ms (u32) + clear color (3 floats)
                    if st.cmd_offset + 16 > st.cmd_len {
                        st.cmd_offset -= 1; // Rewind
                        break;
                    }
                    let frame_ms = read_u32(st.cmd_buf, st.cmd_offset as usize);
                    st.cmd_offset += 4;
                    let r = read_f32(st.cmd_buf, st.cmd_offset as usize);
                    let g = read_f32(st.cmd_buf, st.cmd_offset as usize + 4);
                    let b = read_f32(st.cmd_buf, st.cmd_offset as usize + 8);
                    st.cmd_offset += 12;

                    // Skip frames generated before the GPU was ready. Rather than
                    // byte-scanning for CMD_FRAME_END (which could match payload
                    // bytes), mark the frame as skipped: the loop keeps decoding
                    // each command by its encoded length so the stream stays
                    // framed, and host effects are suppressed until FRAME_END.
                    if frame_is_stale(st, frame_ms) {
                        st.skip_frame = true;
                        continue;
                    }

                    // The driver may refuse the frame (e.g. vsync throttle:
                    // one submitted frame per display refresh). Treat exactly
                    // like a stale frame: keep parsing, suppress host effects.
                    if host_gpu_raster_begin_frame(r, g, b) < 0 {
                        st.skip_frame = true;
                        continue;
                    }
                    st.in_frame = true;
                }

                CMD_BEGIN_PASS => {
                    // 24 bytes: frame_ms, render_target, flags, clear r/g/b. The
                    // multi-pass frame opener (scene→offscreen, then post→
                    // swapchain); gated exactly like FRAME_BEGIN.
                    if st.cmd_offset + 24 > st.cmd_len {
                        st.cmd_offset -= 1;
                        break;
                    }
                    let frame_ms = read_u32(st.cmd_buf, st.cmd_offset as usize);
                    let render_target = read_u32(st.cmd_buf, st.cmd_offset as usize + 4);
                    let flags = read_u32(st.cmd_buf, st.cmd_offset as usize + 8);
                    let r = read_f32(st.cmd_buf, st.cmd_offset as usize + 12);
                    let g = read_f32(st.cmd_buf, st.cmd_offset as usize + 16);
                    let b = read_f32(st.cmd_buf, st.cmd_offset as usize + 20);
                    st.cmd_offset += 24;

                    // Stale frame: keep decoding, suppress host effects.
                    if frame_is_stale(st, frame_ms) {
                        st.skip_frame = true;
                        continue;
                    }
                    if !st.skip_frame {
                        let rc = host_gpu_raster_begin_pass(render_target, r, g, b, flags);
                        // RETRY = vsync gate on the frame opener → skip the
                        // whole frame. Any other error (e.g. unknown target) is left
                        // for FRAME_END to still submit/clean the encoder.
                        if rc == abi::answer::RETRY {
                            st.skip_frame = true;
                            continue;
                        }
                        if rc >= 0 {
                            st.in_frame = true;
                        }
                    }
                }

                CMD_SET_UNIFORMS => {
                    if st.cmd_offset + 8 > st.cmd_len {
                        st.cmd_offset -= 1;
                        break;
                    }
                    let id = read_u32(st.cmd_buf, st.cmd_offset as usize);
                    let byte_len = read_u32(st.cmd_buf, st.cmd_offset as usize + 4);
                    if st.cmd_offset + 8 + byte_len > st.cmd_len {
                        st.cmd_offset -= 1;
                        break;
                    }
                    st.cmd_offset += 8;
                    let ptr = st.cmd_buf.add(st.cmd_offset as usize);
                    if !st.skip_frame {
                        host_gpu_raster_set_uniforms(id, ptr, byte_len);
                    }
                    st.cmd_offset += byte_len;
                }

                CMD_UPLOAD_VERTICES => {
                    if st.cmd_offset + 8 > st.cmd_len {
                        st.cmd_offset -= 1;
                        break;
                    }
                    let slot = read_u32(st.cmd_buf, st.cmd_offset as usize);
                    let byte_len = read_u32(st.cmd_buf, st.cmd_offset as usize + 4);
                    if st.cmd_offset + 8 + byte_len > st.cmd_len {
                        st.cmd_offset -= 1;
                        break;
                    }
                    st.cmd_offset += 8;
                    let ptr = st.cmd_buf.add(st.cmd_offset as usize);
                    if !st.skip_frame {
                        host_gpu_raster_upload_vertices(slot, ptr, byte_len);
                    }
                    st.cmd_offset += byte_len;
                }

                CMD_UPLOAD_VERTICES_BEGIN => {
                    if st.cmd_offset + 8 > st.cmd_len {
                        st.cmd_offset -= 1;
                        break;
                    }
                    let slot = read_u32(st.cmd_buf, st.cmd_offset as usize);
                    let total = read_u32(st.cmd_buf, st.cmd_offset as usize + 4);
                    st.cmd_offset += 8;
                    // Device state: processed regardless of skip_frame.
                    host_gpu_raster_vertices_begin(slot, total);
                }

                CMD_UPLOAD_VERTICES_CHUNK => {
                    if st.cmd_offset + 8 > st.cmd_len {
                        st.cmd_offset -= 1;
                        break;
                    }
                    let slot = read_u32(st.cmd_buf, st.cmd_offset as usize);
                    let byte_len = read_u32(st.cmd_buf, st.cmd_offset as usize + 4);
                    if st.cmd_offset + 8 + byte_len > st.cmd_len {
                        st.cmd_offset -= 1;
                        break;
                    }
                    st.cmd_offset += 8;
                    let ptr = st.cmd_buf.add(st.cmd_offset as usize);
                    host_gpu_raster_vertices_chunk(slot, ptr, byte_len);
                    st.cmd_offset += byte_len;
                }

                CMD_UPLOAD_INDICES => {
                    if st.cmd_offset + 8 > st.cmd_len {
                        st.cmd_offset -= 1;
                        break;
                    }
                    let slot = read_u32(st.cmd_buf, st.cmd_offset as usize);
                    let byte_len = read_u32(st.cmd_buf, st.cmd_offset as usize + 4);
                    if st.cmd_offset + 8 + byte_len > st.cmd_len {
                        st.cmd_offset -= 1;
                        break;
                    }
                    st.cmd_offset += 8;
                    let ptr = st.cmd_buf.add(st.cmd_offset as usize);
                    if !st.skip_frame {
                        host_gpu_raster_upload_indices(slot, ptr, byte_len);
                    }
                    st.cmd_offset += byte_len;
                }

                CMD_UPLOAD_INDICES_BEGIN => {
                    if st.cmd_offset + 8 > st.cmd_len {
                        st.cmd_offset -= 1;
                        break;
                    }
                    let slot = read_u32(st.cmd_buf, st.cmd_offset as usize);
                    let total = read_u32(st.cmd_buf, st.cmd_offset as usize + 4);
                    st.cmd_offset += 8;
                    // Device state: processed regardless of skip_frame.
                    host_gpu_raster_indices_begin(slot, total);
                }

                CMD_UPLOAD_INDICES_CHUNK => {
                    if st.cmd_offset + 8 > st.cmd_len {
                        st.cmd_offset -= 1;
                        break;
                    }
                    let slot = read_u32(st.cmd_buf, st.cmd_offset as usize);
                    let byte_len = read_u32(st.cmd_buf, st.cmd_offset as usize + 4);
                    if st.cmd_offset + 8 + byte_len > st.cmd_len {
                        st.cmd_offset -= 1;
                        break;
                    }
                    st.cmd_offset += 8;
                    let ptr = st.cmd_buf.add(st.cmd_offset as usize);
                    host_gpu_raster_indices_chunk(slot, ptr, byte_len);
                    st.cmd_offset += byte_len;
                }

                CMD_DRAW => {
                    if st.cmd_offset + 8 > st.cmd_len {
                        st.cmd_offset -= 1;
                        break;
                    }
                    let id = read_u32(st.cmd_buf, st.cmd_offset as usize);
                    let slot = read_u32(st.cmd_buf, st.cmd_offset as usize + 4);
                    st.cmd_offset += 8;
                    if !st.skip_frame {
                        host_gpu_raster_draw(id, slot);
                    }
                }

                CMD_DRAW_FULLSCREEN => {
                    // 8 bytes: pipeline_id, vertex_count. A vertexless fullscreen
                    // pass (post-process / reflection) sampling bound targets.
                    if st.cmd_offset + 8 > st.cmd_len {
                        st.cmd_offset -= 1;
                        break;
                    }
                    let id = read_u32(st.cmd_buf, st.cmd_offset as usize);
                    let count = read_u32(st.cmd_buf, st.cmd_offset as usize + 4);
                    st.cmd_offset += 8;
                    if !st.skip_frame {
                        host_gpu_raster_draw_fullscreen(id, count);
                    }
                }

                CMD_FRAME_END => {
                    if st.skip_frame {
                        st.skip_frame = false;
                    } else {
                        host_gpu_raster_end_frame();
                        st.in_frame = false;
                        st.frames = st.frames.wrapping_add(1);
                    }
                }

                _ => {
                    // Unknown opcode: the stream should never contain one — it
                    // means framing desynced. Log byte+offset for diagnosis.
                    let mut dbg = *b"[gpu] BAD op=00 at 00000";
                    let hi = (cmd >> 4) & 0xF;
                    let lo = cmd & 0xF;
                    dbg[14] = hex::digit(hi);
                    dbg[15] = hex::digit(lo);
                    let off = st.cmd_offset - 1;
                    for i in 0..5 {
                        dbg[23 - i] = b'0' + ((off / 10u32.pow(i as u32)) % 10) as u8;
                    }
                    log_msg(sys, &dbg);
                }
            }
        }

        // Compact processed commands
        if st.cmd_offset > 0 {
            let remaining = st.cmd_len - st.cmd_offset;
            if remaining > 0 {
                core::ptr::copy(
                    st.cmd_buf.add(st.cmd_offset as usize),
                    st.cmd_buf,
                    remaining as usize,
                );
            }
            st.cmd_len = remaining;
            st.cmd_offset = 0;
        }
        if buffer_full && st.cmd_len < st.cmd_cap {
            dev_wake_self(sys);
        }
        StepReturn::Continue
    }
}

fluxor_rt::wasm_entry!();
