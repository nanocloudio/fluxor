//! `storage.namespace` over an index the host keeps: directory enumeration
//! answered by host functions the platform supplies ([`Index`]). The wasm
//! platform serves the browser key space through it.
//!
//! This is the enumeration sibling of the wasm object provider. Where the
//! object provider addresses *bytes* by key (GET/HEAD/RANGE_GET/PUT),
//! this provider answers the *directory* questions a scanner asks —
//! "what lives under this prefix?" (`LIST`) and "what is this entry?"
//! (`STAT`) — without POSIX `readdir`, which the browser has no native
//! equivalent for.
//!
//! ## One key space, two surfaces
//!
//! The index is the **same flat key space** the object provider writes:
//! a key like `saves/tetris` in the host's `objStore` (the OPFS-backed
//! write layer — see `host_shims.js`) is simultaneously a namespace entry.
//! `/` is the hierarchy separator, so that one key makes `LIST("")` yield
//! `saves` (a namespace) and `LIST("saves/")` yield `tetris` (an object).
//! The index unions two sources, both owned by the host shim:
//!
//!   - `objStore` — user-written / OPFS-hydrated keys (read-write).
//!   - a fetched **manifest** — shipped, immutable content the page
//!     serves over `fetch()` (read-only); its bytes are fetched lazily
//!     through the object provider, this surface only enumerates them.
//!
//! Pairing a namespace index with an object byte-store but keeping them
//! separate contracts is exactly the split the contract docs call out
//! (pure index providers — HTTP listings, S3 ListBucket — need not hold
//! bytes). A consumer scans here, then fetches each hit via
//! `storage.object` GET on the *same key*.
//!
//! ## Thin Rust, host-owned index
//!
//! All index logic (directory derivation, paging, etag synthesis) lives
//! in the host, where the key space actually is. Rust is the transport: a
//! small LOOKUP/STAT handle table plus the two host functions of an
//! [`Index`], which render the contract wire format straight into the
//! call's `arg` (`STAT`) or `data` (`LIST`):
//!
//!   - [`Index::stat`] — write a `STAT` record for an exact key.
//!   - [`Index::list`] — write a `LIST` page (entries + trailing cursor
//!     record) for a prefix and a name cursor.
//!
//! ## Synchronous answers, boot-ordered hydration
//!
//! `LIST`/`STAT` answer *synchronously* from the in-memory index — a
//! consumer treats a negative/empty `LIST` as "end of listing" and does
//! not retry, so RETRY is not an option here. The index has two sources,
//! both in `host_shims.js`: a one-shot OPFS walk + shipped-manifest fetch
//! at boot, and synchronous mutation on object `PUT`. Because an empty
//! `LIST` is terminal, a consumer must never observe the index mid-
//! hydration — so the canonical runtime *awaits* both boot sources
//! (`onNamespaceReady`) before the kernel steps any module. By the time a
//! scanner can issue its first `LIST`, the shipped tree is fully built;
//! `PUT`s thereafter mutate it in place. The per-handle fence is
//! `ViewConsistent`-shaped but, as a volatile browser index, advertised
//! `Volatile`.

use crate::abi::contracts::storage::namespace as dev_ns;
use crate::abi::fence as dev_fence;
use crate::kernel::module::user_span::UserSpan;
use crate::kernel::sys::answer;

/// Handles open at once.
pub const MAX_OPEN: usize = 16;
/// Longest `LOOKUP` path: every path in this index is a whole key of the
/// object layer, which `PUT` bounds by `STORAGE_KEY_MAX`.
const MAX_PATH_LEN: usize = crate::abi::contracts::storage::handle::STORAGE_KEY_MAX;

struct NsSlot {
    in_use: bool,
    path: [u8; MAX_PATH_LEN],
    path_len: usize,
}

const EMPTY_SLOT: NsSlot = NsSlot {
    in_use: false,
    path: [0u8; MAX_PATH_LEN],
    path_len: 0,
};

static mut SLOTS: [NsSlot; MAX_OPEN] = [EMPTY_SLOT; MAX_OPEN];

/// The host's index: the two functions that answer from it.
pub struct Index {
    /// Write a `STAT` record for the exact key `key` into `out`:
    /// `[size:u64 LE][mtime:u64 LE][kind:u8][etag_len:u8][etag]`. Returns
    /// the number of bytes written, or a negative answer (`NOT_FOUND` when the
    /// key names neither an object nor a prefix).
    pub stat: fn(key: &[u8], out: &mut [u8]) -> i32,
    /// Write one `LIST` page for `prefix`, resuming strictly after the name
    /// `cursor` (empty = first page), into `out`: zero or more
    /// `[name_len:u8][kind:u8][name]` entries followed by a trailing
    /// `[0xFF][0xFF][cursor_len:u8][cursor]` record whose cursor is the last
    /// name written when more remain, or empty at end of listing. Returns
    /// bytes written, or a negative answer.
    pub list: fn(prefix: &[u8], cursor: &[u8], out: &mut [u8]) -> i32,
}

/// The index the provider answers from, as [`register`] installed it.
static mut INDEX: Option<&'static Index> = None;

/// Register the provider over `index`, so any module declaring
/// `requires_contract = "storage.namespace"` dispatches LOOKUP / STAT /
/// LIST / CLOSE here. Called once, at platform init.
pub fn register(index: &'static Index) {
    use crate::kernel::module::provider;
    use crate::kernel::module::provider::contract as dev_class;
    // SAFETY: platform init, before any module runs; nothing reads it yet.
    unsafe { *core::ptr::addr_of_mut!(INDEX) = Some(index) };
    provider::register(dev_class::STORAGE_NAMESPACE, ns_dispatch);
}

/// The installed index.
fn index() -> Option<&'static Index> {
    // SAFETY: written once at platform init, read on the provider thread.
    unsafe { *core::ptr::addr_of!(INDEX) }
}

fn ns_dispatch(handle: i32, opcode: u32, arg: &mut [u8], mut data: UserSpan<'_>) -> i32 {
    // Every per-handle op arrives with the slot index LOOKUP returned. LIST
    // is prefix-driven from `arg`, so an index or -1 is both fine.
    let raw = handle;
    // SAFETY: provider dispatch runs on the one scheduler thread, which
    // alone touches the slot table.
    unsafe {
        // Per-handle fence: a volatile browser index advertises Volatile.
        if opcode == dev_fence::QUERY_OP {
            let slots = &*core::ptr::addr_of!(SLOTS);
            if !slots.get(raw as usize).is_some_and(|s| s.in_use) {
                return answer::UNKNOWN_OP;
            }
            return match dev_fence::Fence::Volatile.encode(arg) {
                Some(n) => n as i32,
                None => answer::INVALID,
            };
        }
        match opcode {
            dev_ns::LOOKUP => ns_lookup(arg),
            dev_ns::STAT => ns_stat(raw, arg),
            dev_ns::LIST => ns_list(arg, data.as_mut()),
            dev_ns::CLOSE => ns_close(raw),
            // Read-only enumeration surface: no mutation or change ops. LIST
            // is directory-shaped (namespace.rs::caps).
            dev_ns::CAPS => {
                crate::abi::kernel_abi::caps_word::answer(arg, dev_ns::caps::CHILD_NAMES)
            }
            _ => answer::UNKNOWN_OP,
        }
    }
}

/// `LOOKUP` — `arg` is the UTF-8 path; bind a handle to it. Resolution
/// is lenient: the handle is allocated for any non-empty path and the
/// real existence check happens in `STAT` (the index's NOT_FOUND),
/// which is exactly how `truffle_scanner` uses the pair (LOOKUP then
/// STAT, skipping entries whose STAT fails).
unsafe fn ns_lookup(path: &[u8]) -> i32 {
    if path.is_empty() || path.len() > MAX_PATH_LEN {
        return answer::INVALID;
    }
    let slots = &mut *core::ptr::addr_of_mut!(SLOTS);
    let idx = match slots.iter().position(|s| !s.in_use) {
        Some(i) => i,
        None => return answer::NO_MEMORY,
    };
    let slot = &mut slots[idx];
    slot.path[..path.len()].copy_from_slice(path);
    slot.path_len = path.len();
    slot.in_use = true;
    idx as i32
}

/// `STAT` — `arg` receives the resolved entry's
/// `[size][mtime][kind][etag_len][etag]` record, rendered by the host index.
unsafe fn ns_stat(raw: i32, out: &mut [u8]) -> i32 {
    let slots = &*core::ptr::addr_of!(SLOTS);
    let Some(slot) = slots.get(raw as usize).filter(|s| s.in_use) else {
        return answer::INVALID;
    };
    if out.len() < dev_ns::stat::FIXED_LEN {
        return answer::INVALID;
    }
    match index() {
        Some(ix) => (ix.stat)(&slot.path[..slot.path_len], out),
        None => answer::UNKNOWN_OP,
    }
}

/// `LIST` — parse the request, render one page into `out` (the caller's
/// `data`) through the host index, and write a `Volatile` fence into the
/// trailer. The cursor is the last name the previous page returned, and the
/// host renders the page in the contract's wire format.
fn ns_list(arg: &mut [u8], out: &mut [u8]) -> i32 {
    let Some(req) = dev_ns::list::parse_request(arg) else {
        return answer::INVALID;
    };
    // Names are UTF-8 and, directory-shaped, never hold a `/`: a prefix or
    // cursor that breaks either was not issued here.
    let cursor_ok = matches!(core::str::from_utf8(req.cursor), Ok(c) if !c.contains('/'));
    if core::str::from_utf8(req.prefix).is_err() || !cursor_ok {
        return answer::INVALID;
    }
    let Some(ix) = index() else {
        return answer::UNKNOWN_OP;
    };
    let written = (ix.list)(req.prefix, req.cursor, out);
    if written < 0 {
        return written;
    }
    let _ = dev_fence::trailer::put(arg, &dev_fence::Fence::Volatile);
    written
}

/// `CLOSE` — free the LOOKUP slot.
unsafe fn ns_close(raw: i32) -> i32 {
    let slots = &mut *core::ptr::addr_of_mut!(SLOTS);
    let Some(slot) = slots.get_mut(raw as usize).filter(|s| s.in_use) else {
        return answer::INVALID;
    };
    slot.in_use = false;
    slot.path_len = 0;
    answer::OK
}
