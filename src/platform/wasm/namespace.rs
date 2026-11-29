//! WASM `storage.namespace` provider: directory enumeration over the browser
//! key space, the host index of `platform::host_index` answered by the
//! browser shim.
//!
//! The index is the same flat key space the object provider writes, plus the
//! shipped manifest the page serves; both live in `host_shims.js`, which
//! renders each answer in the contract's wire format. This file is the two
//! imports that reach it.

use crate::platform::host_index::Index;

extern "C" {
    /// `Index::stat` over the browser key space.
    fn host_ns_stat(key_ptr: *const u8, key_len: usize, out_ptr: *mut u8, out_cap: usize) -> i32;

    /// `Index::list` over the browser key space.
    fn host_ns_list(
        prefix_ptr: *const u8,
        prefix_len: usize,
        cursor_ptr: *const u8,
        cursor_len: usize,
        out_ptr: *mut u8,
        out_cap: usize,
    ) -> i32;
}

fn stat(key: &[u8], out: &mut [u8]) -> i32 {
    // SAFETY: the host reads `key` and writes at most `out.len()` bytes of
    // `out`, both valid for the call.
    unsafe { host_ns_stat(key.as_ptr(), key.len(), out.as_mut_ptr(), out.len()) }
}

fn list(prefix: &[u8], cursor: &[u8], out: &mut [u8]) -> i32 {
    // SAFETY: as `stat`, for each slice.
    unsafe {
        host_ns_list(
            prefix.as_ptr(),
            prefix.len(),
            cursor.as_ptr(),
            cursor.len(),
            out.as_mut_ptr(),
            out.len(),
        )
    }
}

/// The browser's index.
static BROWSER: Index = Index { stat, list };

/// Register the provider over the browser's index. Called from
/// `wasm_init_providers`.
pub fn register() {
    crate::platform::host_index::register(&BROWSER);
}
