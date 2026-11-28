// host_asset_source native module — streams a host file as OctetStream.
//
// Params declared in `modules/platform/wasm/host_asset_source/manifest.toml`:
//   path: filesystem path to the asset (required, no default)
// Its TLV tag is declared there too, and generated into
// `abi::platform::native`.

use crate::abi::platform::native::linux as native;
use crate::kernel::exec::scheduler;
use crate::kernel::exec::scheduler::NativeVtable;
use crate::kernel::ipc::channel;
use crate::platform::linux::native_params::host_vtable;
use crate::platform::linux::native_params::instance_state;
use crate::platform::linux::native_params::tlv_str;
use crate::platform::linux::native_params::walk_tlv;
use crate::platform::linux::native_params::HostNative;

use std::fs::File;
use std::io::Read;

// Stay well below the smallest channel buffer (2 KB by default) — the
// kernel's ring `write` is all-or-nothing, so a chunk larger than the
// channel never gets written.
pub(super) const CHUNK_SIZE: usize = 1024;

use crate::abi::platform::native::linux::host_asset_source as asset_source_tags;
use crate::abi::platform::native::linux::host_asset_source::TAG_PATH as ASSET_TAG_PATH;

struct HostAssetState {
    out_chan: i32,
    file: Option<File>,
    eof: bool,
    /// Bytes read from the file but not yet written into the output
    /// channel (consumer was full). Drained before the next file read.
    pending: Vec<u8>,
    pending_pos: usize,
}

/// # Safety
/// `state` is this module's own arena state, exclusively the
/// step's for its duration.
unsafe extern "C" fn host_asset_step(state: *mut u8) -> i32 {
    // SAFETY: kernel-owned arena sized to `HostAssetState` by the loader.
    let st = unsafe { instance_state::<HostAssetState>(state) };

    if st.out_chan < 0 {
        return 1;
    }

    // Drain pending bytes left over from a previous step where the
    // channel didn't have room. Only after pending clears do we read
    // more from the file — this preserves byte order and prevents
    // truncation when the consumer back-pressures.
    while st.pending_pos < st.pending.len() {
        // SAFETY: `pending_pos < pending.len()` (loop condition); offset
        // and length stay within the owned Vec.
        let w = unsafe {
            channel::channel_write(
                st.out_chan,
                st.pending.as_ptr().add(st.pending_pos),
                st.pending.len() - st.pending_pos,
            )
        };
        if w > 0 {
            st.pending_pos += w as usize;
        } else {
            return 0;
        }
    }
    st.pending.clear();
    st.pending_pos = 0;

    if st.eof {
        return 1;
    }
    let Some(file) = st.file.as_mut() else {
        return 1;
    };

    let mut buf = [0u8; CHUNK_SIZE];
    let n = match file.read(&mut buf) {
        Ok(0) => {
            st.eof = true;
            crate::info!("[host_asset] eof");
            return 1;
        }
        Ok(n) => n,
        Err(e) => {
            crate::warn!("[host_asset] read error: {e}");
            st.eof = true;
            return 1;
        }
    };

    let mut written = 0usize;
    while written < n {
        // SAFETY: `written < n <= buf.len() = CHUNK_SIZE`; offset stays
        // within the stack buffer.
        let w =
            unsafe { channel::channel_write(st.out_chan, buf.as_ptr().add(written), n - written) };
        if w > 0 {
            written += w as usize;
        } else {
            // Channel full. Stash the remainder for the next step.
            st.pending.extend_from_slice(&buf[written..n]);
            return 0;
        }
    }
    0
}

/// Construct a `host_asset_source` instance: resolve its params and open the
/// asset file. Each instance keeps its own state.
fn build_host_asset_source(module_idx: usize, params: &[u8]) -> Result<Box<HostAssetState>, i32> {
    let mut path = String::new();
    walk_tlv(params, |tag, value| {
        if tag == ASSET_TAG_PATH {
            path = tlv_str(value).to_string();
        }
    });
    // `path` carries `required = true` in the manifest, so an empty
    // string here means the loader skipped its TLV validation.
    debug_assert!(!path.is_empty(), "host_asset_source: empty path");
    let out_chan = scheduler::module_port(module_idx, asset_source_tags::PORT_STREAM);

    let (file, eof) = match File::open(&path) {
        Ok(f) => {
            crate::info!("[host_asset] streaming {path}");
            (Some(f), false)
        }
        Err(e) => {
            crate::warn!("[host_asset] open '{path}' failed: {e}");
            (None, true)
        }
    };
    let st = Box::new(HostAssetState {
        out_chan,
        file,
        eof,
        pending: Vec::new(),
        pending_pos: 0,
    });
    crate::info!(
        "[inst] module {module_idx} = host_asset_source (native) out={out_chan} path='{path}'"
    );
    Ok(st)
}

impl HostNative for HostAssetState {
    fn build(slot: usize, params: &[u8]) -> Result<Box<Self>, i32> {
        build_host_asset_source(slot, params)
    }
}

/// The `host_asset_source` native module.
pub static HOST_ASSET_SOURCE: NativeVtable =
    host_vtable::<HostAssetState>(host_asset_step, native::host_asset_source::STATE_BYTES);
