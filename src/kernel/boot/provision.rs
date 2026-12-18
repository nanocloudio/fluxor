//! The node's provisioning record: the per-node values its graph's
//! provisioned params name (`fluxor_contracts::provision`).
//!
//! The node image header locates the record on every target, and bounds it
//! (`abi::wire::node_image`): on RP it is the board's provisioning sector,
//! on a RAM-loaded aarch64 image (bcm2712, uefi) and on a process host the
//! trailer after the image's payload. No target reads a filesystem for it.
//! It is read once, at boot beside the image's config, and kept for the life
//! of the kernel: it is the node's, so the graph of an update image resolves
//! from the record the node booted with.
//!
//! Before any module of the node's graph is constructed, [`check_graph`]
//! checks every reference the graph carries against the record and names
//! each key that does not answer: a required key the record lacks, or a
//! value its param cannot take. One such key refuses the whole graph, so
//! nothing runs half-constructed. A module's references are written out from
//! the record as it is constructed (`hal::RuntimeParams`); a platform with
//! no parameter store of its own resolves them through [`runtime_params`].

use crate::arch::atomic::{AtomicU8, Ordering};
use fluxor_contracts::graph::ComposedGraph;
use fluxor_contracts::provision::{self, Record, Unresolved};

/// 0 = not read yet, 1 = read.
static READ: AtomicU8 = AtomicU8::new(0);
static mut RECORD: Option<Record<'static>> = None;

/// Take the record from `window`: the bytes the image header locates it in,
/// at most its bound, mapped for the life of the kernel. The first window
/// given is the node's; a later one is ignored. A window that holds no
/// record that decodes leaves the node with none.
pub fn install(window: &'static [u8]) {
    if READ.load(Ordering::Acquire) == 1 {
        return;
    }
    let record = Record::decode(window);
    match &record {
        Some(r) => crate::info!("[provision] record holds {} key(s)", r.len()),
        None if window.is_empty() || window.iter().take(4).all(|&b| b == 0xFF) => {}
        None => crate::warn!("[provision] the provisioning record does not decode; none is used"),
    }
    // SAFETY: written once, at boot on core 0 before any module is
    // constructed, and released by the store below before any read.
    unsafe { *core::ptr::addr_of_mut!(RECORD) = record };
    READ.store(1, Ordering::Release);
}

/// The node's record, `None` when it holds none. Boot installs it as it
/// reads the booted image: on RP and a RAM-loaded aarch64 image beside the
/// image's config (`config::read_config_into`), on a process host as it
/// admits its image.
pub fn record() -> Option<Record<'static>> {
    if READ.load(Ordering::Acquire) == 0 {
        return None;
    }
    // SAFETY: written once before READ was released, never again.
    unsafe { *core::ptr::addr_of!(RECORD) }
}

/// Say why a reference could not be resolved.
pub fn say(why: Unresolved<'_>) {
    fn text(b: &[u8]) -> &str {
        core::str::from_utf8(b).unwrap_or("?")
    }
    match why {
        Unresolved::Missing { key, label } => {
            crate::error!("[provision] missing {} for {}", text(key), text(label));
        }
        Unresolved::Malformed { key, label } => {
            crate::error!("[provision] malformed {} for {}", text(key), text(label));
        }
        Unresolved::BadReference => {
            crate::error!("[provision] a reference in the params does not decode");
        }
        Unresolved::TooBig => {
            crate::error!("[provision] the resolved params do not fit the merge buffer");
        }
    }
}

/// Whether the node's record answers every reference `graph` carries. Each
/// one that does not is named; `false` refuses the graph whole.
pub fn check_graph(graph: &ComposedGraph<'_>) -> bool {
    let record = record();
    let mut failed = 0usize;
    for m in graph.modules() {
        for r in provision::refs(m.params) {
            let verdict = match r {
                Some(r) => provision::check(&r, record.as_ref()),
                None => Err(Unresolved::BadReference),
            };
            if let Err(why) = verdict {
                say(why);
                failed += 1;
            }
        }
    }
    if failed != 0 {
        crate::error!(
            "[provision] {} provisioned param(s) have no value this node takes; the graph is \
             refused",
            failed
        );
    }
    failed == 0
}

/// Bytes of the buffer a module's references are written out in where the
/// platform keeps no parameter store: a whole value of the longest an entry
/// holds, twice over, beside the module's own params.
#[cfg(feature = "aarch64-metal")]
const MERGE_BYTES: usize = 128 * 1024;

/// Where [`runtime_params`] writes a module's resolved params, one instance
/// at a time.
#[cfg(feature = "aarch64-metal")]
static mut MERGE: [u8; MERGE_BYTES] = [0u8; MERGE_BYTES];

/// The params a module is handed on a platform with no parameter store: its
/// compiled params in place, or, when they carry references, the params with
/// each reference written out from the node's record, in storage valid until
/// the next call.
#[cfg(feature = "aarch64-metal")]
pub fn runtime_params(compiled: &[u8]) -> crate::kernel::sys::hal::RuntimeParams {
    use crate::kernel::sys::hal::RuntimeParams;
    if !provision::has_refs(compiled) {
        return RuntimeParams::Compiled;
    }
    let record = record();
    let need = provision::resolved_bound(compiled, record.as_ref());
    if need > MERGE_BYTES {
        return RuntimeParams::TooLarge(need);
    }
    // SAFETY: one instantiation at a time on the scheduler core; the
    // previous merge's consumer has finished with the buffer (see
    // `RuntimeParams::Merged`).
    let buf = unsafe { &mut *core::ptr::addr_of_mut!(MERGE) };
    match provision::resolve(compiled, record.as_ref(), &mut buf[..need]) {
        Ok(n) => RuntimeParams::Merged(buf.as_ptr(), n),
        Err(why) => RuntimeParams::unprovisioned(why),
    }
}
