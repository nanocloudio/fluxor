//! Code the node did not boot with: workload packs and update images, in the
//! code region (`kernel::mem::arena::CODE`).
//!
//! Modules execute in place and the loader applies no relocations
//! (`docs/architecture/module_architecture.md`), so code that arrives at run
//! time is copied whole into a region of the code region — 64 KiB granules,
//! the largest page an aarch64 host uses, so protecting one region
//! never changes a neighbour's on any host — its module table is validated
//! exactly as the boot table is (`ModuleLoader::init_from_blob_with_len`),
//! and the region is made executable (`hal::code_region_protect`: D-/I-cache
//! maintenance on bare metal, an RW → RX `mprotect` on a hosted kernel)
//! before anything in it runs. Where the code region's ceiling is 0 (RP,
//! whose updates are its flash graph slots, and wasm) every stage is refused
//! with `UNKNOWN_OP`.
//!
//! **Packs.** A workload CREATE'd from `SOURCE_FMOD_PACK` carries its own
//! modules — a module table (FXMT) of `.fmod`s the node's firmware image does
//! not hold — beside the subgraph that wires them. Its region is bound to its
//! owner ([`bind`]) and released by the owner's teardown, by the add that
//! staged it rolling back, and by a rebuild. Every pack module is admitted
//! only if it is the module the orchestrator asked for: its full bytes match
//! one of the SHA-256 pins CREATE carries (an OCI layer digest is exactly that
//! hash), or it carries a signature the kernel verifies against its signing
//! root. A pack that names no pin and is unsigned runs nothing.
//!
//! **Update images.** A module (normally `ota_registry`) streams a node image
//! (`fluxor build --emit=node`: the `wire::node_image` header, the module
//! table and the config) into a region with `OTA_STAGE_WRITE`; the header,
//! however many writes it arrives in, sizes the region. `OTA_STAGE_CTRL` commits
//! it: the image is admitted as boot admits one (`boot::node_image::admit`:
//! header shape, ABI-surface pin, on a kernel image with a signing root its
//! signature, SHA-256 over the payload) and must carry an epoch above the
//! live one; then the region is made executable, the static loader and
//! config are re-pointed at it (`populate_static_state_with_len`, the
//! population boot performs) and a graph rebuild is requested. The committed
//! region is the live image from then on; the one it replaces is released by
//! the rebuild, when nothing of the old graph runs. The live epoch is RAM
//! state that starts at 0 each boot: an image must beat the last one
//! committed since boot, so an older epoch is refused within a boot, not
//! across one. A validation failure leaves the running graph untouched; a
//! populate or rebuild failure leaves it idle (fail-safe), recoverable by a
//! power cycle into the firmware image.
//!
//! Scheduler-thread state, like the scheduler's own: CREATE, provider calls,
//! owner teardown and the rebuild all run there.

use crate::kernel::mem::arena::{Owner, CODE};
use crate::kernel::mem::table::Table;
use crate::kernel::mem::zone::CODE_GRAIN;
use crate::kernel::module::loader::{self, ModuleLoader};
use crate::kernel::sys::answer;
use crate::kernel::sys::hal;

/// Update images the code region holds at once where the kernel takes them
/// (the target TOML's `[kernel] update_images`: its run loop rebuilds onto a
/// committed image): the live one and one being streamed. The plan sizes the
/// region for them beside the packs its `code_region` reserve holds
/// (`resource_ledger`).
pub const UPDATE_IMAGES: usize = if cfg!(fluxor_update_images) { 2 } else { 0 };

/// The largest update image: the loader's bound on a module table
/// (`MAX_MODULES_BLOB_SIZE`), header and config included. A stream whose
/// header states more is refused `NO_SPACE`.
pub const IMAGE_BYTES: usize = loader::MAX_MODULES_BLOB_SIZE;

/// Whether this kernel has a code region to stage code into.
pub const fn available() -> bool {
    crate::kernel::config::CODE_REGION_SIZE != 0
}

/// A region of the code region: `[base, base + len)`.
#[derive(Clone, Copy)]
struct Region {
    base: usize,
    len: usize,
}

impl Region {
    const NONE: Self = Self { base: 0, len: 0 };

    fn is_none(&self) -> bool {
        self.base == 0
    }

    /// Its bytes, for a copy or a protection flip.
    fn bytes(&self) -> &'static mut [u8] {
        if self.len == 0 {
            return &mut [];
        }
        // SAFETY: the code region handed `[base, base + len)` to its holder
        // alone, and only the scheduler thread reaches it.
        unsafe { core::slice::from_raw_parts_mut(self.base as *mut u8, self.len) }
    }

    /// A fresh region of at least `bytes`, writable and zeroed. `UNKNOWN_OP`
    /// where there is no code region or it cannot be made writable,
    /// `NO_SPACE` when it holds no such region.
    fn take(bytes: usize) -> Result<Region, i32> {
        if !available() {
            return Err(answer::UNKNOWN_OP);
        }
        let Some(len) = crate::kernel::mem::arena::footprint(bytes, CODE_GRAIN) else {
            return Err(answer::NO_SPACE);
        };
        let Some(ptr) = CODE.alloc(bytes, CODE_GRAIN, Owner::Kernel) else {
            return Err(answer::NO_SPACE);
        };
        let r = Region {
            base: ptr as usize,
            len,
        };
        if !hal::code_region_protect(r.bytes(), false) {
            // SAFETY: the allocation just made, referenced by nothing.
            unsafe { CODE.free(ptr, bytes) };
            return Err(answer::UNKNOWN_OP);
        }
        r.bytes().fill(0);
        Ok(r)
    }

    /// Writable again, and back to the code region.
    fn release(self) {
        if self.is_none() {
            return;
        }
        let _ = hal::code_region_protect(self.bytes(), false);
        // SAFETY: the holder's region, which nothing runs from any more.
        unsafe { CODE.free(self.base as *mut u8, self.len) };
    }
}

// ── Packs ─────────────────────────────────────────────────────────────────

/// Packs at once: one per owner, and one being staged; none where there is no
/// code region. The static profile's compiled size; where tables are sized at
/// boot they are sized from the owner table ([`size`]).
const PACKS: usize = packs_for(crate::kernel::workload::owner::OWNER_TABLE_SLOTS);

/// Packs for an owner table of `owners` slots.
const fn packs_for(owners: usize) -> usize {
    if available() {
        owners + 1
    } else {
        0
    }
}

#[derive(Clone, Copy)]
struct Pack {
    region: Region,
    /// Bound to an owner ([`bind`]): released by the owner's teardown.
    bound: bool,
}

impl Pack {
    const EMPTY: Self = Self {
        region: Region::NONE,
        bound: false,
    };
}

struct Packs {
    packs: Table<Pack, PACKS>,
    loaders: Table<ModuleLoader, PACKS>,
}

#[cfg(fluxor_planned_tables)]
static mut PACK_STATE: Packs = Packs {
    packs: Table::new(|_| Pack::EMPTY),
    loaders: Table::new(|_| ModuleLoader::new()),
};

#[cfg(not(fluxor_planned_tables))]
static mut PACK_STATE: Packs = Packs {
    packs: Table::from_array([Pack::EMPTY; PACKS]),
    loaders: Table::from_array([const { ModuleLoader::new() }; PACKS]),
};

/// Size the pack tables for `owners` owner slots: one pack each, and one
/// being staged.
///
/// # Safety
/// Graph-preparation context: no reference into the tables is live.
pub unsafe fn size(owners: usize) -> Result<(), crate::kernel::mem::table::TableError> {
    // SAFETY: the caller's contract.
    let st = unsafe { &*core::ptr::addr_of!(PACK_STATE) };
    let n = packs_for(owners);
    // SAFETY: as above.
    unsafe {
        st.packs.reserve(n)?;
        st.loaders.reserve(n)?;
    }
    st.packs.grow(n)?;
    st.loaders.grow(n)
}

fn packs() -> &'static mut Packs {
    // SAFETY: scheduler-thread state (see the module doc).
    unsafe {
        let p = &raw mut PACK_STATE;
        &mut *p
    }
}

/// A staged pack: its slot and the loader over it.
#[derive(Clone, Copy)]
pub struct Staged(usize);

/// Copy `pack` (an FXMT module table) into a fresh region and validate its
/// table. Writable until [`seal`]. `UNKNOWN_OP` where there is no code region or
/// the region cannot be made writable, `INVALID` for an empty pack or a table
/// the loader refuses, `NO_MEMORY` when no pack slot is free, `NO_SPACE` when the
/// code region holds no region that size.
pub fn stage(pack: &[u8]) -> Result<Staged, i32> {
    if !available() {
        return Err(answer::UNKNOWN_OP);
    }
    if pack.is_empty() {
        return Err(answer::INVALID);
    }
    let st = packs();
    let Some(id) = st.packs.iter().position(|p| p.region.is_none()) else {
        return Err(answer::NO_MEMORY);
    };
    let region = Region::take(pack.len())?;
    region.bytes()[..pack.len()].copy_from_slice(pack);
    let mut ldr = ModuleLoader::new();
    // SAFETY: the copy above lives in the region for as long as the pack does.
    if let Err(e) = unsafe { ldr.init_from_blob_with_len(region.base as *const u8, pack.len()) } {
        // The CREATE answers only INVALID; this names which part of the
        // module table the loader refused.
        crate::warn!("[live] code pack refused: {e:?}");
        region.release();
        return Err(answer::INVALID);
    }
    st.loaders[id] = ldr;
    st.packs[id] = Pack {
        region,
        bound: false,
    };
    Ok(Staged(id))
}

/// The loader over a staged pack.
pub fn loader(s: Staged) -> &'static ModuleLoader {
    &packs().loaders[s.0]
}

/// The modules of a staged pack, each as `(name_hash, its full .fmod bytes)`
/// — the bytes a pin is the SHA-256 of. Calls `f` once per module.
pub fn for_each_module(s: Staged, f: impl FnMut(u32, &[u8])) {
    loader(s).for_each_entry(f);
}

/// Make a staged pack's region executable: from here its code may run.
pub fn seal(s: Staged) -> bool {
    if !available() {
        return false;
    }
    hal::code_region_protect(packs().packs[s.0].region.bytes(), true)
}

/// The staged pack is `owner_slot`'s now: released with the owner.
pub fn bind(s: Staged, owner_slot: u16) {
    if !available() {
        return;
    }
    let p = &mut packs().packs[s.0];
    if CODE.bind(
        p.region.base as *mut u8,
        p.region.len,
        Owner::Owner(owner_slot),
    ) {
        p.bound = true;
    } else {
        crate::error!("[live] code pack for owner {owner_slot}: the code region's grants are full");
    }
}

/// Free pack `id`: writable again, its loader forgotten.
fn free(id: usize) {
    if !available() {
        return;
    }
    let st = packs();
    let p = st.packs[id];
    if p.region.is_none() {
        return;
    }
    st.loaders[id] = ModuleLoader::new();
    st.packs[id] = Pack::EMPTY;
    p.region.release();
}

/// Release a pack that was staged but never bound (its add failed).
pub fn release(s: Staged) {
    if !packs().packs[s.0].bound {
        free(s.0);
    }
}

/// Release `owner_slot`'s pack, when it has one. Call only once nothing of
/// the owner's runs: every module instantiated from it has been freed.
pub fn release_owner(owner_slot: u16) {
    if !available() {
        return;
    }
    CODE.release_owner(Owner::Owner(owner_slot), |ptr, len| {
        let region = Region {
            base: ptr as usize,
            len,
        };
        let _ = hal::code_region_protect(region.bytes(), false);
        let st = packs();
        if let Some(id) = st.packs.iter().position(|p| p.region.base == region.base) {
            st.loaders[id] = ModuleLoader::new();
            st.packs[id] = Pack::EMPTY;
        }
    });
}

/// Forget every pack — a rebuild drops every workload, and with it the code
/// they ran — and release an update image the rebuild has replaced.
pub fn reset() {
    if available() {
        for id in 0..packs().packs.len() {
            free(id);
        }
    }
    // SAFETY: scheduler-thread state.
    unsafe {
        STAGING = None;
        let retired = core::mem::replace(&mut *core::ptr::addr_of_mut!(RETIRED), Region::NONE);
        retired.release();
    }
}

/// `MODULE_DIGESTS`: `[count:u16][0:u16]` then `[name_hash:u32][sha256:32]`
/// per module of the node's own image, hashed straight into `out`; the
/// length written, or `SHORT_BUFFER` when `out` cannot hold every record. Every
/// module the image carries is listed, not only those its graph runs: each
/// one is pinnable.
pub fn node_digests(node: &ModuleLoader, out: &mut [u8]) -> i32 {
    let rec = crate::abi::kernel_abi::MODULE_DIGEST_RECORD;
    let count = node.module_count();
    let len = 4 + count * rec;
    let Some(out) = out.get_mut(..len) else {
        return answer::SHORT_BUFFER;
    };
    out[0..2].copy_from_slice(&(count as u16).to_le_bytes());
    out[2..4].copy_from_slice(&[0, 0]);
    let mut slots = out[4..].chunks_exact_mut(rec);
    node.for_each_entry(|hash, bytes| {
        if let Some(slot) = slots.next() {
            let mut h = crate::kernel::security::crypto::sha256::Sha256::new();
            h.update(bytes);
            slot[0..4].copy_from_slice(&hash.to_le_bytes());
            slot[4..36].copy_from_slice(&h.finalize());
        }
    });
    len as i32
}

/// The pack an owner's modules resolve from, while its add is in progress:
/// set by CREATE around the add, consulted by the instantiation path before
/// the node's own loader. Scheduler-thread state.
static mut STAGING: Option<usize> = None;

/// Resolve names in `s` first, until [`end_staging`].
pub fn begin_staging(s: Staged) {
    // SAFETY: scheduler-thread state.
    unsafe {
        STAGING = Some(s.0);
    }
}

/// Resolve names in the node's own image only again.
pub fn end_staging() {
    // SAFETY: scheduler-thread state.
    unsafe {
        STAGING = None;
    }
}

/// The loader `name_hash` resolves from during an add: the staging pack's
/// when it holds the module, else `fallback` (the node's own).
pub fn resolve(name_hash: u32, fallback: &ModuleLoader) -> &ModuleLoader {
    // SAFETY: scheduler-thread state.
    let staging = unsafe { STAGING };
    if let Some(id) = staging {
        let l = &packs().loaders[id];
        if l.find_by_name_hash(name_hash).is_ok() {
            return l;
        }
    }
    fallback
}

/// The kernel's verdict on one pack module: it passes `validate_module` like
/// every module the node runs (integrity, signature where present, and an
/// ABI-surface attestation equal to this kernel's), AND it is the module the
/// orchestrator asked for (`pinned` holds the SHA-256 of its full bytes) or
/// one the node's signing root signed. A pin names which bytes to run; it
/// does not excuse them from being built for this kernel.
pub fn admitted_with(
    bytes: &[u8],
    module: &loader::LoadedModule,
    pinned: impl Fn(&[u8; 32]) -> bool,
) -> bool {
    let Ok(signing) = loader::validate_module(module, "pack") else {
        return false;
    };
    if matches!(signing, loader::Signing::RootVerified) {
        return true;
    }
    let digest = {
        let mut h = crate::kernel::security::crypto::sha256::Sha256::new();
        h.update(bytes);
        h.finalize()
    };
    pinned(&digest)
}

// ── Update images ─────────────────────────────────────────────────────────

/// The region an update image is being streamed into, and the bytes staged.
static mut STREAM: (Region, usize) = (Region::NONE, 0);
/// The committed image the running graph's loader reads, once one is.
static mut LIVE: Region = Region::NONE;
/// The image a commit replaced: the graph running from it until the rebuild
/// the commit requested, which releases it ([`reset`]).
static mut RETIRED: Region = Region::NONE;
/// Epoch of the live committed image (0 = the firmware image; a staged
/// image's epoch must exceed it).
static mut LIVE_EPOCH: u64 = 0;

/// The image header of a stream whose region is not taken yet: it arrives
/// in whatever writes the stream makes, and sizes the region once whole.
static mut HEADER_BYTES: [u8; HEADER] = [0; HEADER];
const HEADER: usize = crate::abi::wire::node_image::HEADER_SIZE;

/// `OTA_STAGE_WRITE`: write `data` at `offset` of the image being streamed.
/// `offset == 0` begins a fresh stream. The first [`HEADER`] bytes may come
/// in any number of writes; once they have, the header's regions size the
/// stream's region. Writes advance monotonically — an offset below the bytes
/// staged is refused, so a dropped chunk is caught at once — and a forward
/// gap reads as zero.
pub fn stage_write(offset: usize, data: &[u8]) -> i32 {
    // SAFETY: scheduler-thread statics, single writer.
    let (stream, header) = unsafe {
        (
            &mut *core::ptr::addr_of_mut!(STREAM),
            &mut *core::ptr::addr_of_mut!(HEADER_BYTES),
        )
    };
    if offset == 0 {
        core::mem::replace(stream, (Region::NONE, 0)).0.release();
        header.fill(0);
    }
    let staged = stream.1;
    let Some(end) = offset.checked_add(data.len()) else {
        return answer::NO_SPACE;
    };
    if offset < staged {
        return answer::INVALID;
    }
    let (mut offset, mut data) = (offset, data);
    if stream.0.is_none() {
        // The header is still arriving: keep its bytes until it is whole.
        if offset < HEADER {
            let n = data.len().min(HEADER - offset);
            header[offset..offset + n].copy_from_slice(&data[..n]);
            (offset, data) = (offset + n, &data[n..]);
        }
        if end < HEADER {
            stream.1 = end;
            return 0;
        }
        let Ok(h) = crate::abi::wire::node_image::Header::decode(header, u64::MAX) else {
            return answer::INVALID;
        };
        let len = match usize::try_from(h.end()) {
            Ok(n) if n <= IMAGE_BYTES => n,
            _ => return answer::NO_SPACE,
        };
        let region = match Region::take(len) {
            Ok(r) => r,
            Err(e) => return e,
        };
        region.bytes()[..HEADER].copy_from_slice(header);
        *stream = (region, HEADER);
    }
    let region = stream.0;
    if end > region.len {
        return answer::NO_SPACE;
    }
    region.bytes()[offset..end].copy_from_slice(data);
    stream.1 = stream.1.max(end);
    0
}

/// `OTA_STAGE_CTRL`: commit or abort the streamed image, query the live
/// epoch (returned as a non-negative i32, saturated), or stage a region of
/// the running image by digest ([`stage_copy`]). `arg` is the whole
/// argument, command byte first.
pub fn stage_ctrl(arg: &[u8]) -> i32 {
    use crate::abi::internal::reconfigure::{
        OTA_CTRL_ABORT, OTA_CTRL_COMMIT, OTA_CTRL_COPY, OTA_CTRL_COPY_LEN, OTA_CTRL_EPOCH,
    };
    let Some(&cmd) = arg.first() else {
        return answer::INVALID;
    };
    match cmd {
        OTA_CTRL_COMMIT => commit(),
        OTA_CTRL_COPY => {
            let Some(a) = arg.get(..OTA_CTRL_COPY_LEN) else {
                return answer::INVALID;
            };
            let word = |at: usize| u32::from_le_bytes([a[at], a[at + 1], a[at + 2], a[at + 3]]);
            let mut digest = [0u8; 32];
            digest.copy_from_slice(&a[9..41]);
            stage_copy(word(1) as usize, word(5) as usize, &digest)
        }
        OTA_CTRL_ABORT => {
            // SAFETY: scheduler-thread statics.
            let (stream, header) = unsafe {
                (
                    &mut *core::ptr::addr_of_mut!(STREAM),
                    &mut *core::ptr::addr_of_mut!(HEADER_BYTES),
                )
            };
            core::mem::replace(stream, (Region::NONE, 0)).0.release();
            header.fill(0);
            0
        }
        OTA_CTRL_EPOCH => {
            // SAFETY: scheduler-thread static.
            let e = unsafe { LIVE_EPOCH };
            e.min(i32::MAX as u64) as i32
        }
        _ => answer::INVALID,
    }
}

/// Stage at `dst` the region of the running image that is exactly `size`
/// bytes and hashes to `digest`: one of the running module table's modules,
/// one of its programs, or its program section whole. These are the layers
/// an image is published as, so a layer the node already runs is never
/// fetched. Only regions of that size are hashed. The bytes go through
/// [`stage_write`], under its rules. `NOT_FOUND` when the running image
/// holds no such region.
///
/// The running image is the one the static loader reads: the image the node
/// booted, or the last one committed. Its bytes stay mapped while a stream is
/// staged, since only a commit's rebuild releases them.
pub fn stage_copy(dst: usize, size: usize, digest: &[u8; 32]) -> i32 {
    if size == 0 {
        return answer::INVALID;
    }
    // SAFETY: scheduler-thread context, as every OTA stage call; the loader
    // is re-pointed only by a commit or a boot, neither of which runs here.
    let loader = unsafe { crate::kernel::exec::scheduler::static_loader() };
    let mut found: Option<&'static [u8]> = None;
    loader.for_each_entry(|_, bytes| {
        if found.is_none() && bytes.len() == size && hashes_to(bytes, digest) {
            // SAFETY: the module table's bytes stay mapped for as long as the
            // loader reads them (see above), past this call.
            found = Some(unsafe { core::slice::from_raw_parts(bytes.as_ptr(), bytes.len()) });
        }
    });
    if found.is_none() {
        loader.for_each_program(|bytes| {
            if found.is_none() && bytes.len() == size && hashes_to(bytes, digest) {
                // SAFETY: as for a module, above.
                found = Some(unsafe { core::slice::from_raw_parts(bytes.as_ptr(), bytes.len()) });
            }
        });
    }
    if found.is_none() {
        if let Some((base, len)) = loader.program_section() {
            // SAFETY: `program_section` bounds the section inside the mapped
            // image it answers for.
            let section = unsafe { core::slice::from_raw_parts(base, len) };
            if len == size && hashes_to(section, digest) {
                found = Some(section);
            }
        }
    }
    match found {
        Some(bytes) => stage_write(dst, bytes),
        None => answer::NOT_FOUND,
    }
}

/// Whether `bytes` hash to `digest` under SHA-256.
fn hashes_to(bytes: &[u8], digest: &[u8; 32]) -> bool {
    let mut h = crate::kernel::security::crypto::sha256::Sha256::new();
    h.update(bytes);
    h.finalize()[..] == digest[..]
}

fn commit() -> i32 {
    // SAFETY: scheduler-thread statics; validation reads the staged bytes
    // this thread wrote.
    let (region, staged) = unsafe { *core::ptr::addr_of!(STREAM) };
    if region.is_none() {
        return answer::INVALID;
    }
    let image = &region.bytes()[..staged];
    let own = crate::kernel::boot::node_image::own_abi_pin();
    let header = match crate::kernel::boot::node_image::admit(image, &own) {
        Ok(header) => header,
        Err(why) => {
            use crate::kernel::boot::node_image::Refusal;
            crate::error!("[ota] commit: image refused: {}", why.reason());
            return match why {
                Refusal::Pin | Refusal::Signature(_) => answer::DENIED,
                Refusal::Malformed(_) | Refusal::Digest => answer::INVALID,
            };
        }
    };
    let epoch = header.epoch;
    // Epoch monotonicity: a replayed or stale image is refused.
    // SAFETY: scheduler-thread static.
    let live_epoch = unsafe { LIVE_EPOCH };
    if epoch <= live_epoch {
        crate::warn!("[ota] commit: epoch {epoch} <= live {live_epoch}; refused");
        return answer::BUSY;
    }
    // Make the region executable (cache maintenance / RX flip).
    if !hal::code_region_protect(region.bytes(), true) {
        crate::error!("[ota] commit: region protect failed");
        return answer::FAILED;
    }
    // Re-point loader + config at the region — the exact population boot
    // performs — then fire the rebuild bridge. From here failure leaves the
    // graph idle (the rebuild bridge's documented fail-safe posture).
    let modules = header.modules(image);
    let config = header.config(image);
    // SAFETY: single-threaded scheduler context; the region is the live
    // image's for the life of the committed generation.
    let populated = unsafe {
        crate::kernel::exec::scheduler::populate_static_state_with_len(
            config,
            modules.as_ptr(),
            modules.len(),
        )
    };
    if let Err(e) = populated {
        crate::error!("[ota] commit: populate failed: {e}");
        return answer::INVALID;
    }
    // The rebuild reloads STATIC_CONFIG, which populate just swapped to the
    // committed config.
    crate::kernel::exec::scheduler::request_rebuild();
    // SAFETY: scheduler-thread statics.
    unsafe {
        LIVE_EPOCH = epoch;
        let old = core::mem::replace(&mut *core::ptr::addr_of_mut!(LIVE), region);
        let stale = core::mem::replace(&mut *core::ptr::addr_of_mut!(RETIRED), old);
        stale.release();
        *core::ptr::addr_of_mut!(STREAM) = (Region::NONE, 0);
    }
    crate::warn!("[ota] committed image epoch {epoch} ({staged} bytes); rebuild requested");
    0
}
