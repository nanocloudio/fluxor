//! Flash Module — BOOTSEL Button Driver + Blob Serving + Runtime Parameter Store
//!
//! Three functions in one module:
//!
//! 1. **BOOTSEL button driver** — Reads via flash sideband (QSPI CS pin),
//!    debounces, and emits the canonical `input::button` raw
//!    transition contract on out[0]: one byte per debounced
//!    transition (0x01=pressed, 0x00=released). Same wire shape
//!    `modules/foundation/button` emits for GPIO pins; downstream
//!    `gesture` does click counting + FMP mapping.
//!
//! 2. **Blob serving** — Stores inline data blobs from config presets and
//!    serves them on out[1]: the consumer selects a blob by index with the
//!    `stream_select` edge contract's `SELECT`.
//!
//! 3. **Param store provider** — provides `runtime_params` (its manifest
//!    says so): other modules persist their params through STORE / DELETE /
//!    CLEAR_ALL, each keyed by the module the kernel names as the caller.
//!
//! 4. **Data store** — a `storage.block` source on out[2] (`store`) over the
//!    flash's data region (`flash_layout::DATA_STORE_SIZE` bytes directly below
//!    the parameter store, where a UF2 reflash never reaches): blocks of one
//!    erase sector (`flash_layout::FLASH_SECTOR`), one request at a time. A
//!    read is an XIP copy, answered at `SUBMIT`. A write erases its sector in
//!    one step and programs it a few pages per step after; it completes
//!    `LocalDurable`, since the flash keeps no volatile cache, so `FUA` and
//!    `FLUSH` cost nothing. Its buffer is lent until reaped. `EXEC` is not
//!    served: an erase takes as long as the flash takes. Where a `key_vault`
//!    keeps its record image's slots.
//!
//! **Params (from config):**
//! - `debounce_ms`: debounce window in ms (default 50)
//! - `presets`: inline blob data (type=blob, up to 8 blobs, 4KB total)
//!
//! **Outputs:**
//!   - out[0]: `input::button` raw transitions (OctetStream, 1 byte
//!     per debounced edge; 0x01=pressed, 0x00=released)
//!   - out[1]: Blob stream (`stream_select` by blob index, 512B chunks,
//!     `SET_HUP` at the blob's end)
//!   - out[2]: `storage.block` over the data store

#![no_std]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

use abi::contracts::storage::block::{self as blk, Cpl, Description, Req};
use abi::fence::Fence;

// ============================================================================
// Constants — BOOTSEL
// ============================================================================

/// FLASH_SIDEBAND opcode imported from the layered ABI.
use abi::internal::flash::SIDEBAND as FLASH_SIDEBAND;

/// Flash sideband operation: READ_CS
const READ_CS: u8 = abi::internal::flash::sideband_op::READ_CS;

// ============================================================================
// Constants — Flash Store Provider
// ============================================================================

const FLASH_RAW_ERASE: u32 = abi::registry::flash::RAW_ERASE;
const FLASH_RAW_PROGRAM: u32 = abi::registry::flash::RAW_PROGRAM;

const PARAM_STORE_OP: u32 = abi::registry::runtime_params::STORE;
const PARAM_DELETE_OP: u32 = abi::registry::runtime_params::DELETE;
const PARAM_CLEAR_ALL_OP: u32 = abi::registry::runtime_params::CLEAR_ALL;

const XIP_BASE: u32 = abi::platform::rp::flash_layout::XIP_BASE;
const SECTOR_SIZE: usize = abi::platform::rp::flash_layout::PARAM_STORE_SIZE;
const HEADER_SIZE: usize = 8;
const ENTRY_HEADER_SIZE: usize = 4;
const MAX_VALUE_LEN: usize = 250;
const PAGE_SIZE: usize = 256;

const STORE_MAGIC: u32 = abi::platform::rp::flash_layout::PARAM_STORE_MAGIC;
const STORE_VERSION: u8 = abi::platform::rp::flash_layout::PARAM_STORE_VERSION;

const FLAG_TOMBSTONE: u8 = 0x01;
const FLAG_CLEAR_ALL: u8 = 0x02;

const MAX_COMPACT_ENTRIES: usize = 32;
const COMPACT_ARENA_SIZE: usize = 384;

// ============================================================================
// Constants — Blob Serving
// ============================================================================

/// Maximum number of inline blobs
const MAX_BLOBS: usize = 8;

/// Maximum total blob storage (all blobs combined)
const MAX_BLOB_STORAGE: usize = 4096;

/// Write chunk size per step
const BLOB_CHUNK_SIZE: usize = 512;

#[repr(u8)]
#[derive(Clone, Copy, PartialEq)]
enum StreamPhase {
    Idle = 0,
    Streaming = 1,
}

// ============================================================================
// Compact entry — stored in module state for compaction scratch
// ============================================================================

#[repr(C)]
#[derive(Clone, Copy)]
struct CompactEntry {
    module_id: u8,
    tag: u8,
    arena_off: u16,
    value_len: u8,
}

// ============================================================================
// State Structure
// ============================================================================

#[repr(C)]
struct FlashState {
    syscalls: *const SyscallTable,
    out_chan: i32,
    // --- Config params ---
    debounce_ms: u16,
    _pad0: u16,
    // --- Debounce state ---
    /// Current debounced state (0=released, 1=pressed)
    current_state: u8,
    /// Raw reading from last sample
    last_raw: u8,
    /// Whether current debounced transition has been processed
    state_processed: u8,
    _pad1: u8,
    /// Timestamp when raw state last changed (for debounce)
    state_change_time: u32,
    // --- Error tracking ---
    error_count: u32,
    // --- Flash store provider ---
    /// The parameter store's sector, as the kernel partitioned this board's
    /// flash (`FLASH_LAYOUT`): its last. 0 until known, and then every
    /// parameter op is refused rather than aimed at the firmware.
    store_offset: u32,
    registered: u8,
    signaled_ready: u8,
    _pad3: [u8; 2],
    free_offset: u16,
    compact_arena_off: u16,
    compact_count: u8,
    _pad4: [u8; 3],
    compact_entries: [CompactEntry; MAX_COMPACT_ENTRIES],
    compact_arena: [u8; COMPACT_ARENA_SIZE],
    // --- Blob serving (out[1]) ---
    stream_chan: i32,
    blob_count: u8,
    current_blob: u8,
    stream_phase: StreamPhase,
    _blob_pad: u8,
    blob_write_pos: u16,
    blob_remaining: u16, // bytes remaining for current blob during TLV parsing
    blob_storage_used: u16,
    blob_offsets: [u16; MAX_BLOBS],
    blob_lengths: [u16; MAX_BLOBS],
    blob_storage: [u8; MAX_BLOB_STORAGE],
    // --- Data store: `storage.block` on out[2] ---
    /// The data store's first byte (offset from XIP); 0 until known.
    data_offset: u32,
    /// A write is in progress.
    store_busy: u8,
    /// A completion waits for `REAP`.
    store_done: u8,
    /// Next page of the write to program; `ERASE_FIRST` while its sector is
    /// still to be erased.
    store_page: u8,
    _store_pad: u8,
    /// The port reference the write's consumer reached this module through:
    /// the session its lend is bound to.
    store_session: i32,
    /// The write's borrowed buffer while it is programmed.
    store_src: usize,
    store_req: Req,
    store_cpl: Cpl,
}

/// `store_page` before the sector is erased.
const ERASE_FIRST: u8 = 0xFF;
/// Pages a step programs.
const PAGES_PER_STEP: u8 = 4;

/// BOOTSEL sample window in microseconds: the QSPI CS sideband raises no
/// interrupt, so the level is sampled on this period while `raw` is wired.
const BOOTSEL_SAMPLE_US: u32 = 10_000;
/// The device the data store's `LocalDurable` fences name ("flashdat").
const DATA_STORE_ID: u64 = 0x6661_6c73_6864_6174;

// ============================================================================
// Parameter Definitions
// ============================================================================

mod params_def {
    use super::FlashState;

    use super::p_u16;

    fluxor_rt::define_params! {
        FlashState;

        1, debounce_ms, u16, 50
            => |s, d, len| { s.debounce_ms = p_u16(d, len, 0, 50); };

        10, presets, blob, 0
            => |s, d, len| {
                // Self-delimiting blob chunks. First chunk of each blob starts
                // with a 2-byte LE total length header. Subsequent chunks are
                // pure data. blob_remaining tracks bytes left for current blob.
                if len == 0 { return; }

                let mut data = d;
                let mut data_len = len;

                // If no blob in progress, this is the first chunk of a new blob.
                // Read the 2-byte total length header and start a new entry.
                if s.blob_remaining == 0 {
                    if data_len < 2 { return; }
                    let total = (*data.add(0) as u16) | ((*data.add(1) as u16) << 8);
                    data = data.add(2);
                    data_len -= 2;
                    s.blob_remaining = total;

                    let idx = s.blob_count as usize;
                    if idx >= 8 { return; }
                    core::ptr::write_volatile(
                        s.blob_offsets.as_mut_ptr().add(idx),
                        s.blob_storage_used,
                    );
                    core::ptr::write_volatile(
                        s.blob_lengths.as_mut_ptr().add(idx),
                        0,
                    );
                    s.blob_count += 1;
                }

                if data_len == 0 || s.blob_count == 0 { return; }

                // Append data to current blob
                let idx = (s.blob_count - 1) as usize;
                let copy_len = if data_len < s.blob_remaining as usize {
                    data_len
                } else {
                    s.blob_remaining as usize
                };
                if (s.blob_storage_used as usize) + copy_len <= 4096 {
                    let off = s.blob_storage_used as usize;
                    let dst = s.blob_storage.as_mut_ptr().add(off);
                    let mut i = 0usize;
                    while i < copy_len {
                        core::ptr::write_volatile(dst.add(i), *data.add(i));
                        i += 1;
                    }
                    let prev_len = core::ptr::read_volatile(
                        s.blob_lengths.as_ptr().add(idx),
                    );
                    core::ptr::write_volatile(
                        s.blob_lengths.as_mut_ptr().add(idx),
                        prev_len + copy_len as u16,
                    );
                    s.blob_storage_used += copy_len as u16;
                }
                s.blob_remaining -= copy_len as u16;
            };
    }
}

// ============================================================================
// Module API
// ============================================================================

fluxor_rt::module_facts! { state: FlashState }

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes, `syscalls` the kernel's syscall table, and `params`
/// the config TLV blob of `params_len` bytes (may be null when it is empty).
#[no_mangle]
#[link_section = ".text.module_new"]
pub unsafe extern "C" fn module_new(
    _in_chan: i32,
    out_chan: i32,
    _ctrl_chan: i32,
    params: *const u8,
    params_len: usize,
    state: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    unsafe {
        if syscalls.is_null() || state.is_null() {
            return abi::answer::INVALID;
        }
        if state_size < core::mem::size_of::<FlashState>() {
            return abi::answer::NO_MEMORY;
        }

        let s = &mut *(state as *mut FlashState);
        s.syscalls = syscalls as *const SyscallTable;
        s.out_chan = out_chan;

        // Initialize runtime state
        s.current_state = 0;
        s.last_raw = 0;
        s.state_change_time = 0;
        s.state_processed = 1;
        s._pad0 = 0;
        s._pad1 = 0;
        s.error_count = 0;

        // Flash store provider state
        s.registered = 0;
        s.signaled_ready = 0;
        s._pad3 = [0; 2];
        s.free_offset = 0;
        s.compact_arena_off = 0;
        s.compact_count = 0;
        s._pad4 = [0; 3];

        // Blob serving state
        s.stream_chan = dev_channel_port(&*(syscalls as *const SyscallTable), 1, 1); // out[1]

        // Data store (out[2]): known once the layout is read on first step.
        s.data_offset = 0;
        s.store_busy = 0;
        s.store_done = 0;
        s.store_src = 0;
        s.blob_count = 0;
        s.current_blob = 0;
        s.stream_phase = StreamPhase::Idle;
        s._blob_pad = 0;
        s.blob_write_pos = 0;
        s.blob_storage_used = 0;

        // Parse params
        let is_tlv =
            !params.is_null() && params_len >= 4 && *params == 0xFE && *params.add(1) == 0x01;

        if is_tlv {
            params_def::parse_tlv(s, params, params_len);
        } else {
            params_def::set_defaults(s);
        }

        // Log blob state if any blobs loaded
        if s.blob_count > 0 {
            let sys = &*s.syscalls;
            let mut lb = [0u8; 40];
            let pfx = b"[flash] blobs=";
            let mut p = 0usize;
            while p < pfx.len() {
                *lb.as_mut_ptr().add(p) = *pfx.as_ptr().add(p);
                p += 1;
            }
            p += fmt_u32_raw(lb.as_mut_ptr().add(p), s.blob_count as u32);
            let mid = b" bytes=";
            let mut mi = 0usize;
            while mi < mid.len() {
                *lb.as_mut_ptr().add(p) = *mid.as_ptr().add(mi);
                p += 1;
                mi += 1;
            }
            p += fmt_u32_raw(lb.as_mut_ptr().add(p), s.blob_storage_used as u32);
            let ch = b" ch=";
            let mut ci = 0usize;
            while ci < ch.len() {
                *lb.as_mut_ptr().add(p) = *ch.as_ptr().add(ci);
                p += 1;
                ci += 1;
            }
            p += fmt_u32_raw(lb.as_mut_ptr().add(p), s.stream_chan as u32);
            dev_log(sys, 3, lb.as_ptr(), p);
        }

        // No GPIO claim needed — BOOTSEL is accessed via flash sideband

        // Seed debouncer with initial read to prevent ghost press at boot
        {
            let sys = &*s.syscalls;
            let mut arg = [READ_CS];
            let level = (sys.provider_call)(
                -1,
                FLASH_SIDEBAND,
                arg.as_mut_ptr(),
                1,
                core::ptr::null_mut(),
                0,
            );

            if level >= 0 {
                // Kernel returns 1=pressed, 0=not pressed
                let raw = if level != 0 { 1u8 } else { 0u8 };
                s.last_raw = raw;
                s.current_state = raw;
                s.state_processed = 1;
            }
        }

        0
    }
}

#[no_mangle]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    unsafe {
        if state.is_null() {
            return StepReturn::error(abi::answer::FAILED);
        }
        let s = &mut *(state as *mut FlashState);
        if s.syscalls.is_null() {
            return StepReturn::error(abi::answer::FAILED);
        }

        let sys = &*s.syscalls;

        // ---- Learn where the parameter store is, on first step ----
        if s.registered == 0 {
            s.registered = 1;
            // Where this board's parameter store is.
            let mut layout = [0u8; abi::platform::rp::flash_layout::GRAPH_FLASH_LEN];
            let rc = (sys.provider_call)(
                -1,
                abi::kernel_abi::FLASH_LAYOUT,
                layout.as_mut_ptr(),
                layout.len(),
                core::ptr::null_mut(),
                0,
            );
            let g =
                abi::platform::rp::flash_layout::GraphFlash::decode(&layout).filter(|_| rc >= 0);
            s.store_offset = g.map_or(0, |g| g.param_store);
            s.data_offset = g.map_or(0, |g| g.data_store);
            if s.store_offset != 0 {
                init_free_offset(s);
            }
            // Callers told RETRY while the partition was unknown may proceed.
            dev_notify_waiters(sys);
        }

        // ---- Data store: the write in progress, a few pages a step ----
        store_service(s);

        // ---- Signal ready (once) — gates downstream modules ----
        if s.signaled_ready == 0 {
            s.signaled_ready = 1;
            if s.out_chan >= 0 {
                dev_wake_in(sys, BOOTSEL_SAMPLE_US);
            }
            return StepReturn::Ready; // StepOutcome::Ready
        }

        let now = dev_millis(sys) as u32;

        // ---- Read BOOTSEL via flash sideband ----

        let mut arg = [READ_CS];
        let level = (sys.provider_call)(
            -1,
            FLASH_SIDEBAND,
            arg.as_mut_ptr(),
            1,
            core::ptr::null_mut(),
            0,
        );

        if level < 0 {
            s.error_count = s.error_count.wrapping_add(1);
            if s.error_count == 1 || s.error_count.is_multiple_of(5000) {
                let mut lb = [0u8; 32];
                let bp = lb.as_mut_ptr();
                let mut p = 0usize;
                let tag = b"[flash] err=";
                let mut t = 0usize;
                while t < tag.len() {
                    *bp.add(p) = *tag.as_ptr().add(t);
                    p += 1;
                    t += 1;
                }
                if level < 0 {
                    *bp.add(p) = b'-';
                    p += 1;
                    p += fmt_u32_raw(bp.add(p), (0i32.wrapping_sub(level)) as u32);
                } else {
                    p += fmt_u32_raw(bp.add(p), level as u32);
                }
                let tag2 = b" cnt=";
                t = 0;
                while t < tag2.len() {
                    *bp.add(p) = *tag2.as_ptr().add(t);
                    p += 1;
                    t += 1;
                }
                p += fmt_u32_raw(bp.add(p), s.error_count);
                dev_log(sys, 1, bp, p);
            }
            if s.out_chan >= 0 {
                dev_wake_in(sys, BOOTSEL_SAMPLE_US);
            }
            return StepReturn::Continue;
        }

        let raw_state = if level != 0 { 1u8 } else { 0u8 };

        // ---- Debounce ----

        // Microseconds until the next sample: the debounce window's close
        // when a level is settling, else the sample period.
        let mut next_us = BOOTSEL_SAMPLE_US;
        if raw_state != s.last_raw {
            s.last_raw = raw_state;
            s.state_change_time = now;
        } else if raw_state != s.current_state {
            let elapsed = now.wrapping_sub(s.state_change_time);
            if elapsed >= s.debounce_ms as u32 {
                s.current_state = raw_state;
                s.state_processed = 0;
            } else {
                let left_us = (s.debounce_ms as u32 - elapsed) * 1000;
                if left_us < next_us {
                    next_us = left_us;
                }
            }
        }

        // ---- Emit raw button transition on debounced edge ----
        //
        // One byte per transition (0x01=pressed, 0x00=released).
        // Same wire shape `modules/foundation/button` produces for
        // GPIO pins; downstream `gesture` does click counting and
        // FMP mapping.

        if s.state_processed == 0 && s.out_chan >= 0 {
            let poll = (sys.channel_poll)(s.out_chan, POLL_OUT);
            if poll > 0 && ((poll as u32) & POLL_OUT) != 0 {
                let byte = [s.current_state];
                let written = (sys.channel_write)(s.out_chan, byte.as_ptr(), 1);
                if written > 0 {
                    s.state_processed = 1;
                }
            }
            // If the channel was full, leave state_processed=0: its drain
            // steps this module again — never drop a transition.
        }
        if s.out_chan >= 0 {
            dev_wake_in(sys, next_us);
        }

        // ---- Blob serving on out[1] ----

        if s.stream_chan >= 0 {
            match s.stream_phase {
                // Idle until the consumer's `SELECT` (`select_blob`)
                // starts a blob.
                StreamPhase::Idle => {}
                StreamPhase::Streaming => {
                    // Check if output channel is ready for writing
                    let poll = (sys.channel_poll)(s.stream_chan, POLL_OUT);
                    if poll <= 0 || ((poll as u32) & POLL_OUT) == 0 {
                        return StepReturn::Continue; // Backpressure — the drain wakes
                    }

                    let idx = s.current_blob as usize;
                    let blob_off = *s.blob_offsets.as_ptr().add(idx) as usize;
                    let blob_len = *s.blob_lengths.as_ptr().add(idx) as usize;
                    let pos = s.blob_write_pos as usize;

                    if pos >= blob_len {
                        // Done — send EOF and return to idle
                        dev_channel_set_hup(sys, s.stream_chan);
                        s.stream_phase = StreamPhase::Idle;
                        return StepReturn::Continue;
                    }

                    // Write a chunk
                    let remaining = blob_len - pos;
                    let chunk = if remaining < BLOB_CHUNK_SIZE {
                        remaining
                    } else {
                        BLOB_CHUNK_SIZE
                    };
                    let src = s.blob_storage.as_ptr().add(blob_off + pos);
                    let written = (sys.channel_write)(s.stream_chan, src, chunk);
                    if written > 0 {
                        s.blob_write_pos += written as u16;
                    }

                    // Check if we finished
                    if s.blob_write_pos as usize >= blob_len {
                        dev_channel_set_hup(sys, s.stream_chan);
                        s.stream_phase = StreamPhase::Idle;
                        return StepReturn::Continue;
                    }

                    return StepReturn::Burst; // keep writing
                }
            }
        }

        StepReturn::Continue
    }
}

// ============================================================================
// Flash Store Provider Dispatch
// ============================================================================

/// `stream_select` `SELECT` on `stream` (out[1]): restart the blob stream at
/// the blob the position indexes. `INVALID` for a blob the presets do not
/// hold. The consumer has flushed its input, so the blob starts at once.
fn select_blob(s: &mut FlashState, arg: &[u8]) -> i32 {
    let Some(pos) = abi::contracts::stream_select::select::parse(arg) else {
        return answer::INVALID;
    };
    if pos >= u64::from(s.blob_count) {
        return answer::INVALID;
    }
    s.current_blob = pos as u8;
    s.blob_write_pos = 0;
    s.stream_phase = StreamPhase::Streaming;
    0
}

/// The `runtime_params` provider: a module's `STORE` / `DELETE` /
/// `CLEAR_ALL` arrive here as ordinary provider calls, and the overrides are
/// keyed by the calling module, which the kernel names (`QUERY_CALLER_MODULE`)
/// so no caller can write another's. `storage.block` ops come from the
/// consumer of the data store on `store` ([`store_op`]), and
/// `stream_select` from the consumer of the blob stream ([`select_blob`]).
///
/// # Safety
/// Kernel provider-dispatch entry point: `state` is the instance block this
/// module's `module_new` initialised, and `arg` points to `arg_len` bytes
/// (may be null when `arg_len` is 0) valid for the call.
#[cfg_attr(not(feature = "host-test"), export_name = "module_provider_dispatch")]
#[cfg_attr(
    not(feature = "host-test"),
    link_section = ".text.module_provider_dispatch"
)]
pub unsafe extern "C" fn flash_store_dispatch(
    state: *mut u8,
    handle: i32,
    opcode: u32,
    arg: *mut u8,
    arg_len: usize,
    _data: *mut u8,
    _data_len: usize,
) -> i32 {
    if state.is_null() {
        return abi::answer::INVALID; // INVALID
    }
    let s = &mut *(state as *mut FlashState);
    if s.syscalls.is_null() {
        return abi::answer::INVALID;
    }
    if opcode == abi::contracts::stream_select::SELECT {
        if arg.is_null() {
            return answer::INVALID;
        }
        return select_blob(s, core::slice::from_raw_parts(arg, arg_len));
    }
    if (opcode >> 8) as u16 == abi::registry::storage_block::ID {
        if arg.is_null() {
            return answer::INVALID;
        }
        return store_op(
            s,
            handle,
            opcode,
            core::slice::from_raw_parts_mut(arg, arg_len),
        );
    }
    let sys = &*s.syscalls;
    if s.store_offset == 0 {
        // The kernel did not say where the store is.
        return abi::answer::UNKNOWN_OP;
    }
    // The caller's module index: the store keys its overrides by it.
    let mut caller = [0u8; 12];
    let rc = (sys.provider_query)(
        -1,
        abi::kernel_abi::query_key::CALLER_MODULE,
        caller.as_mut_ptr(),
        caller.len(),
    );
    if rc != 12 {
        return if rc < 0 { rc } else { abi::answer::INVALID };
    }
    let module_id = match u8::try_from(u16::from_le_bytes([caller[0], caller[1]])) {
        Ok(id) if id != 0xFF => id,
        _ => return abi::answer::INVALID,
    };

    match opcode {
        PARAM_STORE_OP => {
            // arg = [tag:u8, value_bytes...]
            if arg.is_null() || arg_len < 1 {
                return abi::answer::INVALID;
            }
            let tag = *arg;
            let value_len = arg_len - 1;
            if value_len > MAX_VALUE_LEN {
                return abi::answer::INVALID;
            }
            store_param(s, sys, module_id, tag, arg.add(1), value_len)
        }
        PARAM_DELETE_OP => {
            // arg = [tag:u8]
            if arg.is_null() || arg_len < 1 {
                return abi::answer::INVALID;
            }
            delete_param(s, sys, module_id, *arg)
        }
        PARAM_CLEAR_ALL_OP => {
            // arg = [] for the caller's own overrides, [0xFF] for a factory
            // reset of every module's.
            if arg_len >= 1 && !arg.is_null() && *arg == 0xFF {
                erase_store(s, sys)
            } else {
                clear_all(s, sys, module_id)
            }
        }
        _ => abi::answer::UNKNOWN_OP, // UNKNOWN_OP
    }
}

// ============================================================================
// Flash Store Logic (PIC-safe: pointer arithmetic only)
// ============================================================================

/// Store a parameter override for the given module.
unsafe fn store_param(
    s: &mut FlashState,
    sys: &SyscallTable,
    module_id: u8,
    tag: u8,
    value: *const u8,
    value_len: usize,
) -> i32 {
    let entry_size = ENTRY_HEADER_SIZE + value_len;

    // If sector is virgin (never written), initialize it
    if s.free_offset == 0 {
        if write_header_and_entry(s, sys, module_id, tag, 0, value, value_len) < 0 {
            return abi::answer::NO_MEMORY; // NO_MEMORY
        }
        s.free_offset = (HEADER_SIZE + entry_size) as u16;
        return 0;
    }

    // Check if there's room
    if (s.free_offset as usize) + entry_size > SECTOR_SIZE {
        if compact(s, sys) < 0 {
            return abi::answer::NO_MEMORY;
        }
        if (s.free_offset as usize) + entry_size > SECTOR_SIZE {
            return abi::answer::NO_MEMORY; // still no room
        }
    }

    // Append entry
    if append_entry(s, sys, module_id, tag, 0, value, value_len) < 0 {
        return abi::answer::FAILED;
    }
    s.free_offset += entry_size as u16;
    0
}

/// Append a tombstone for a specific tag.
unsafe fn delete_param(s: &mut FlashState, sys: &SyscallTable, module_id: u8, tag: u8) -> i32 {
    let entry_size = ENTRY_HEADER_SIZE;
    if s.free_offset == 0 {
        return 0; // nothing to delete in virgin sector
    }
    if (s.free_offset as usize) + entry_size > SECTOR_SIZE && compact(s, sys) < 0 {
        return abi::answer::NO_MEMORY;
    }
    if append_entry(s, sys, module_id, tag, FLAG_TOMBSTONE, core::ptr::null(), 0) < 0 {
        return abi::answer::FAILED;
    }
    s.free_offset += entry_size as u16;
    0
}

/// Append a clear-all marker for a module.
unsafe fn clear_all(s: &mut FlashState, sys: &SyscallTable, module_id: u8) -> i32 {
    let entry_size = ENTRY_HEADER_SIZE;
    if s.free_offset == 0 {
        return 0;
    }
    if (s.free_offset as usize) + entry_size > SECTOR_SIZE && compact(s, sys) < 0 {
        return abi::answer::NO_MEMORY;
    }
    if append_entry(s, sys, module_id, 0, FLAG_CLEAR_ALL, core::ptr::null(), 0) < 0 {
        return abi::answer::FAILED;
    }
    s.free_offset += entry_size as u16;
    0
}

/// Erase the entire runtime store (factory reset).
unsafe fn erase_store(s: &mut FlashState, sys: &SyscallTable) -> i32 {
    let result = raw_flash_erase(sys, s.store_offset);
    if result < 0 {
        return result;
    }
    s.free_offset = 0;
    0
}

// ============================================================================
// Entry write helpers
// ============================================================================

/// Write sector header + first entry to a virgin sector.
unsafe fn write_header_and_entry(
    s: &mut FlashState,
    sys: &SyscallTable,
    module_id: u8,
    tag: u8,
    flags: u8,
    value: *const u8,
    value_len: usize,
) -> i32 {
    let total = HEADER_SIZE + ENTRY_HEADER_SIZE + value_len;
    if total > SECTOR_SIZE {
        return abi::answer::NO_MEMORY;
    }

    // Build in page buffer (on stack)
    let mut page_buf = [0xFFu8; PAGE_SIZE];
    let pb = page_buf.as_mut_ptr();

    // Header
    let magic_bytes = STORE_MAGIC.to_le_bytes();
    *pb = magic_bytes[0];
    *pb.add(1) = magic_bytes[1];
    *pb.add(2) = magic_bytes[2];
    *pb.add(3) = magic_bytes[3];
    *pb.add(4) = STORE_VERSION;
    *pb.add(5) = 0;
    *pb.add(6) = 1; // entry_count = 1
    *pb.add(7) = 0;

    // Entry
    *pb.add(HEADER_SIZE) = module_id;
    *pb.add(HEADER_SIZE + 1) = tag;
    *pb.add(HEADER_SIZE + 2) = flags;
    *pb.add(HEADER_SIZE + 3) = value_len as u8;

    let mut i = 0usize;
    while i < value_len && HEADER_SIZE + ENTRY_HEADER_SIZE + i < PAGE_SIZE {
        *pb.add(HEADER_SIZE + ENTRY_HEADER_SIZE + i) = *value.add(i);
        i += 1;
    }

    // Erase first (sector may have garbage)
    let r = raw_flash_erase(sys, s.store_offset);
    if r < 0 {
        return r;
    }

    // Program first page
    let r = raw_flash_program(sys, s.store_offset, pb);
    if r < 0 {
        return r;
    }

    // If entry spans into second page
    if total > PAGE_SIZE {
        let mut page2 = [0xFFu8; PAGE_SIZE];
        let p2 = page2.as_mut_ptr();
        let remaining_start = PAGE_SIZE - (HEADER_SIZE + ENTRY_HEADER_SIZE);
        let mut j = 0usize;
        while remaining_start + j < value_len {
            *p2.add(j) = *value.add(remaining_start + j);
            j += 1;
        }
        let r = raw_flash_program(sys, s.store_offset + PAGE_SIZE as u32, p2);
        if r < 0 {
            return r;
        }
    }

    0
}

/// Append an entry at free_offset.
unsafe fn append_entry(
    s: &mut FlashState,
    sys: &SyscallTable,
    module_id: u8,
    tag: u8,
    flags: u8,
    value: *const u8,
    value_len: usize,
) -> i32 {
    let start = s.free_offset as usize;
    let entry_size = ENTRY_HEADER_SIZE + value_len;

    if start + entry_size > SECTOR_SIZE {
        return abi::answer::NO_MEMORY;
    }

    // Determine which page(s) this entry spans
    // Use bit masking instead of division: page_start = start & !(PAGE_SIZE - 1)
    let page_mask = !(PAGE_SIZE - 1);
    let page_start = start & page_mask;
    let page_end_entry = (start + entry_size - 1) & page_mask;

    let mut page_buf = [0xFFu8; PAGE_SIZE];
    let pb = page_buf.as_mut_ptr();
    let entry_offset_in_page = start - page_start;

    // Write entry header
    *pb.add(entry_offset_in_page) = module_id;
    *pb.add(entry_offset_in_page + 1) = tag;
    *pb.add(entry_offset_in_page + 2) = flags;
    *pb.add(entry_offset_in_page + 3) = value_len as u8;

    // Write value (may partially fit in this page)
    let space_in_page = PAGE_SIZE - (entry_offset_in_page + ENTRY_HEADER_SIZE);
    let first_chunk = if value_len < space_in_page {
        value_len
    } else {
        space_in_page
    };
    let mut i = 0usize;
    while i < first_chunk {
        *pb.add(entry_offset_in_page + ENTRY_HEADER_SIZE + i) = *value.add(i);
        i += 1;
    }

    let r = raw_flash_program(sys, s.store_offset + page_start as u32, pb);
    if r < 0 {
        return r;
    }

    // If entry spans to next page
    if page_end_entry > page_start {
        let mut page2 = [0xFFu8; PAGE_SIZE];
        let p2 = page2.as_mut_ptr();
        let remaining = value_len - first_chunk;
        let mut j = 0usize;
        while j < remaining {
            *p2.add(j) = *value.add(first_chunk + j);
            j += 1;
        }
        let r = raw_flash_program(sys, s.store_offset + page_end_entry as u32, p2);
        if r < 0 {
            return r;
        }
    }

    0
}

// ============================================================================
// Compaction
// ============================================================================

/// Compact the sector: scan active entries, copy values to compact_arena,
/// erase sector, rewrite entries page-by-page.
unsafe fn compact(s: &mut FlashState, sys: &SyscallTable) -> i32 {
    let sector = (XIP_BASE + s.store_offset) as *const u8;
    let magic = read_u32_xip(sector);
    if magic != STORE_MAGIC {
        s.free_offset = 0;
        return 0;
    }

    // Reset compaction scratch
    s.compact_arena_off = 0;
    s.compact_count = 0;

    let mut off = HEADER_SIZE;

    while off + ENTRY_HEADER_SIZE <= SECTOR_SIZE {
        let mid = *sector.add(off);
        if mid == 0xFF {
            break;
        }
        let tag = *sector.add(off + 1);
        let flags = *sector.add(off + 2);
        let vlen = *sector.add(off + 3) as usize;

        if off + ENTRY_HEADER_SIZE + vlen > SECTOR_SIZE {
            break;
        }

        if flags & FLAG_CLEAR_ALL != 0 {
            // Remove all entries for this module
            let mut i = 0u8;
            while (i as usize) < (s.compact_count as usize) {
                let ep = s.compact_entries.as_ptr().add(i as usize);
                if (*ep).module_id == mid {
                    let last = (s.compact_count - 1) as usize;
                    let ep_mut = s.compact_entries.as_mut_ptr().add(i as usize);
                    if (i as usize) < last {
                        *ep_mut = *s.compact_entries.as_ptr().add(last);
                    }
                    s.compact_count -= 1;
                } else {
                    i += 1;
                }
            }
        } else if flags & FLAG_TOMBSTONE != 0 {
            // Remove specific tag
            let mut i = 0u8;
            while (i as usize) < (s.compact_count as usize) {
                let ep = s.compact_entries.as_ptr().add(i as usize);
                if (*ep).module_id == mid && (*ep).tag == tag {
                    let last = (s.compact_count - 1) as usize;
                    let ep_mut = s.compact_entries.as_mut_ptr().add(i as usize);
                    if (i as usize) < last {
                        *ep_mut = *s.compact_entries.as_ptr().add(last);
                    }
                    s.compact_count -= 1;
                    break;
                }
                i += 1;
            }
        } else {
            // Copy value from XIP into compact_arena
            let arena_off = s.compact_arena_off as usize;
            if arena_off + vlen > COMPACT_ARENA_SIZE {
                break;
            }

            let src = sector.add(off + ENTRY_HEADER_SIZE);
            let dst = s.compact_arena.as_mut_ptr().add(arena_off);
            let mut k = 0usize;
            while k < vlen {
                *dst.add(k) = *src.add(k);
                k += 1;
            }
            s.compact_arena_off = (arena_off + vlen) as u16;

            // Upsert into compact_entries
            let mut found = false;
            let mut i = 0u8;
            while (i as usize) < (s.compact_count as usize) {
                let ep = s.compact_entries.as_mut_ptr().add(i as usize);
                if (*ep).module_id == mid && (*ep).tag == tag {
                    (*ep).arena_off = arena_off as u16;
                    (*ep).value_len = vlen as u8;
                    found = true;
                    break;
                }
                i += 1;
            }
            if !found && (s.compact_count as usize) < MAX_COMPACT_ENTRIES {
                let ep = s.compact_entries.as_mut_ptr().add(s.compact_count as usize);
                (*ep).module_id = mid;
                (*ep).tag = tag;
                (*ep).arena_off = arena_off as u16;
                (*ep).value_len = vlen as u8;
                s.compact_count += 1;
            }
        }

        off += ENTRY_HEADER_SIZE + vlen;
    }

    // Erase sector
    let r = raw_flash_erase(sys, s.store_offset);
    if r < 0 {
        return r;
    }

    let count = s.compact_count as usize;

    // Build and write pages
    let mut page_buf = [0xFFu8; PAGE_SIZE];
    let pb = page_buf.as_mut_ptr();
    let mut entry_idx = 0usize;

    // Write header
    let magic_bytes = STORE_MAGIC.to_le_bytes();
    *pb = magic_bytes[0];
    *pb.add(1) = magic_bytes[1];
    *pb.add(2) = magic_bytes[2];
    *pb.add(3) = magic_bytes[3];
    *pb.add(4) = STORE_VERSION;
    *pb.add(5) = 0;
    let count_bytes = (count as u16).to_le_bytes();
    *pb.add(6) = count_bytes[0];
    *pb.add(7) = count_bytes[1];
    let mut write_off = HEADER_SIZE;

    // Write entries into page buffer, flushing pages as they fill
    while entry_idx < count {
        let ep = s.compact_entries.as_ptr().add(entry_idx);
        let mid = (*ep).module_id;
        let tag = (*ep).tag;
        let arena_off = (*ep).arena_off as usize;
        let vlen = (*ep).value_len as usize;
        let entry_size = ENTRY_HEADER_SIZE + vlen;

        if write_off + entry_size > SECTOR_SIZE {
            break;
        }

        // Write entry byte-by-byte into page buffer
        let hdr = [mid, tag, 0u8, vlen as u8];
        let mut byte_idx = 0usize;
        while byte_idx < entry_size {
            // pos_in_page = write_off & (PAGE_SIZE - 1)
            let pos_in_page = write_off & (PAGE_SIZE - 1);

            if byte_idx < ENTRY_HEADER_SIZE {
                *pb.add(pos_in_page) = *hdr.as_ptr().add(byte_idx);
            } else {
                let val_idx = byte_idx - ENTRY_HEADER_SIZE;
                *pb.add(pos_in_page) = *s.compact_arena.as_ptr().add(arena_off + val_idx);
            }

            write_off += 1;
            byte_idx += 1;

            // Flush page if full
            if (write_off & (PAGE_SIZE - 1)) == 0 {
                let page_off = write_off - PAGE_SIZE;
                let r = raw_flash_program(sys, s.store_offset + page_off as u32, pb);
                if r < 0 {
                    return r;
                }
                // Reset page buffer
                let mut k = 0usize;
                while k < PAGE_SIZE {
                    *pb.add(k) = 0xFF;
                    k += 1;
                }
            }
        }

        entry_idx += 1;
    }

    // Flush final partial page
    if (write_off & (PAGE_SIZE - 1)) != 0 {
        let page_start = write_off & !(PAGE_SIZE - 1);
        let r = raw_flash_program(sys, s.store_offset + page_start as u32, pb);
        if r < 0 {
            return r;
        }
    }

    s.free_offset = write_off as u16;
    0
}

// ============================================================================
// Flash bridge wrappers
// ============================================================================

/// Call kernel to erase runtime store sector.
unsafe fn raw_flash_erase(sys: &SyscallTable, offset: u32) -> i32 {
    let mut buf = offset.to_le_bytes();
    (sys.provider_call)(
        -1,
        FLASH_RAW_ERASE,
        buf.as_mut_ptr(),
        4,
        core::ptr::null_mut(),
        0,
    )
}

/// Call kernel to program a 256-byte page.
unsafe fn raw_flash_program(sys: &SyscallTable, offset: u32, page: *const u8) -> i32 {
    // Build [offset:4, data:256] on stack
    let mut buf = [0u8; 260];
    let bp = buf.as_mut_ptr();
    let ob = offset.to_le_bytes();
    *bp = ob[0];
    *bp.add(1) = ob[1];
    *bp.add(2) = ob[2];
    *bp.add(3) = ob[3];
    // Copy 256 bytes of page data
    let mut i = 0usize;
    while i < PAGE_SIZE {
        *bp.add(4 + i) = *page.add(i);
        i += 1;
    }
    (sys.provider_call)(-1, FLASH_RAW_PROGRAM, bp, 260, core::ptr::null_mut(), 0)
}

// ============================================================================
// Data store — storage.block over the flash's data region (out[2])
// ============================================================================

fn store_caps() -> Description {
    let sector = abi::platform::rp::flash_layout::FLASH_SECTOR;
    Description {
        logical_block_size: sector,
        block_count: u64::from(abi::platform::rp::flash_layout::DATA_STORE_SIZE / sector),
        max_blocks: 1,
        atomic_blocks: 1,
        queue_depth: 1,
        flags: blk::describe::F_WRITE | blk::describe::F_FUA | blk::describe::F_ASYNC,
        device_id: DATA_STORE_ID,
    }
}

/// `r` decided with `status`. Every write that completes is on the flash.
fn store_completion(r: &Req, status: i32) -> Cpl {
    let mut c = Cpl::bare(r.tag, status);
    if status == 0 && r.op != blk::op::READ {
        let f = Fence::LocalDurable {
            device_id: DATA_STORE_ID,
        };
        if let Some(n) = f.encode(&mut c.fence) {
            c.fence_len = n as u16;
        }
    }
    c
}

/// Decide the request in progress; a write's borrow is given back before its
/// completion becomes reapable.
unsafe fn store_finish(s: &mut FlashState, status: i32) {
    if s.store_src != 0 {
        blk_give_back(&*s.syscalls, s.store_session, &s.store_req);
        s.store_src = 0;
    }
    s.store_cpl = store_completion(&s.store_req, status);
    s.store_busy = 0;
    s.store_done = 1;
}

/// Advance the write in progress: the erase, then a few pages.
unsafe fn store_pump(s: &mut FlashState) {
    if s.store_busy == 0 {
        return;
    }
    let sys = &*s.syscalls;
    let sector = abi::platform::rp::flash_layout::FLASH_SECTOR;
    let at = s.data_offset + (s.store_req.lba as u32) * sector;
    if s.store_page == ERASE_FIRST {
        let rc = raw_flash_erase(sys, at);
        if rc < 0 {
            store_finish(s, rc);
            return;
        }
        s.store_page = 0;
        return;
    }
    let pages = (sector as usize / PAGE_SIZE) as u8;
    let src = s.store_src as *const u8;
    let mut n = 0u8;
    while n < PAGES_PER_STEP && s.store_page < pages {
        let off = s.store_page as usize * PAGE_SIZE;
        let rc = raw_flash_program(sys, at + off as u32, src.add(off));
        if rc < 0 {
            store_finish(s, rc);
            return;
        }
        s.store_page += 1;
        n += 1;
    }
    if s.store_page >= pages {
        store_finish(s, 0);
    }
}

/// [`store_pump`] plus its wakes: the next pass while the write runs, and
/// the consumer once its completion is reapable.
unsafe fn store_service(s: &mut FlashState) {
    if s.store_busy == 0 {
        return;
    }
    store_pump(s);
    let sys = &*s.syscalls;
    if s.store_busy != 0 {
        dev_wake_self(sys);
    } else {
        dev_notify_waiters(sys);
    }
}

/// `storage.block` on `store` (out[2]); `handle` is this module's port
/// reference on that edge.
unsafe fn store_op(s: &mut FlashState, handle: i32, op: u32, arg: &mut [u8]) -> i32 {
    use abi::registry::storage_block as SB;
    if s.data_offset == 0 {
        // The partition is read on the first step.
        return answer::RETRY;
    }
    let caps = store_caps();
    match op {
        SB::DESCRIBE => {
            if caps.encode(arg) {
                0
            } else {
                answer::INVALID
            }
        }
        SB::SUBMIT => {
            let Some(r) = Req::decode(arg) else {
                return answer::INVALID;
            };
            if !caps.admits(&r) {
                return answer::INVALID;
            }
            if s.store_busy != 0 || s.store_done != 0 {
                return answer::RETRY;
            }
            let buf = if r.has_buffer() {
                match blk_borrow(&*s.syscalls, handle, &r) {
                    Ok(p) => p,
                    Err(rc) => return rc,
                }
            } else {
                core::ptr::null_mut()
            };
            s.store_req = r;
            s.store_session = handle;
            match r.op {
                blk::op::READ => {
                    let from = (XIP_BASE + s.data_offset) as usize
                        + r.lba as usize * caps.logical_block_size as usize;
                    core::ptr::copy_nonoverlapping(from as *const u8, buf, r.buf_len as usize);
                    blk_give_back(&*s.syscalls, handle, &r);
                    store_finish(s, 0);
                }
                blk::op::WRITE => {
                    s.store_src = buf as usize;
                    s.store_busy = 1;
                    s.store_page = ERASE_FIRST;
                    // The erase and program run in the next steps.
                    dev_wake_self(&*s.syscalls);
                }
                // Nothing is cached: a flush has nothing to wait for.
                _ => store_finish(s, 0),
            }
            0
        }
        SB::REAP => {
            if s.store_done == 0 {
                // A write still running: the caller waits for its completion.
                return if s.store_busy != 0 { answer::RETRY } else { 0 };
            }
            s.store_done = 0;
            if s.store_cpl.encode(arg) {
                1
            } else {
                answer::INVALID
            }
        }
        _ => answer::UNKNOWN_OP,
    }
}

/// Initialize free_offset by scanning XIP sector.
unsafe fn init_free_offset(s: &mut FlashState) {
    let sector = (XIP_BASE + s.store_offset) as *const u8;
    let magic = read_u32_xip(sector);
    if magic != STORE_MAGIC {
        // Erased (all-ones) or foreign: either way the store starts empty.
        s.free_offset = 0;
        return;
    }
    let mut off = HEADER_SIZE;
    while off + ENTRY_HEADER_SIZE <= SECTOR_SIZE {
        let mid = *sector.add(off);
        if mid == 0xFF {
            break;
        }
        let vlen = *sector.add(off + 3) as usize;
        if off + ENTRY_HEADER_SIZE + vlen > SECTOR_SIZE {
            break;
        }
        off += ENTRY_HEADER_SIZE + vlen;
    }
    s.free_offset = off as u16;
}

/// Read u32 from XIP (unaligned, little-endian).
unsafe fn read_u32_xip(ptr: *const u8) -> u32 {
    let b0 = *ptr as u32;
    let b1 = (*ptr.add(1) as u32) << 8;
    let b2 = (*ptr.add(2) as u32) << 16;
    let b3 = (*ptr.add(3) as u32) << 24;
    b0 | b1 | b2 | b3
}

// ============================================================================
// Panic Handler
// ============================================================================

// Wasm entry-point wrappers — no-op on non-wasm targets. See
// `crates/fluxor-rt/src/wasm_entry.rs` for the wasm32 module_init_wasm /
// module_step_wasm definitions.
fluxor_rt::wasm_entry!();
