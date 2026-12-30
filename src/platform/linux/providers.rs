// ============================================================================
// Linux FS Provider — real file I/O via libc
// ============================================================================

use crate::abi::fence::{DeviceId, Fence};
use crate::kernel::module::user_span::UserSpan;
use crate::platform::linux::flush::{self, OpenFile, Polled};
use crate::platform::linux::state_cell::StateCell;
use std::os::fd::{FromRawFd, OwnedFd};
use std::sync::Arc;

/// Stable device id for the Linux host's local filesystem. One
/// logical backing store from Fluxor's point of view, so a single
/// constant suffices.
const LINUX_FS_DEVICE_ID: DeviceId = 0x6c69_6e75_785f_6673; // "linux_fs"

/// The fence a successful `fsync(2)` achieves: bytes and metadata are on the
/// host's device. Durability across hosts needs a replicating provider
/// layered on top.
const LOCAL_DURABLE: Fence = Fence::LocalDurable {
    device_id: LINUX_FS_DEVICE_ID,
};

/// File handle table mapping Fluxor handles to host file descriptors (for
/// files) or directory streams (for OPENDIR'd directories). Slot index is
/// the Fluxor handle the caller passes back through subsequent FS_READ /
/// FS_READDIR / FS_CLOSE calls.
///
/// This table is a hard ceiling on concurrent opens for the whole node,
/// not a per-consumer one, and exhausting it surfaces far from its cause:
/// the open fails, and whatever the caller could not open becomes a
/// failure in that caller's own terms. Sizing it generously is worth more
/// than the memory it saves.
///
/// A replicated-state consumer is the demanding shape — it holds a write-
/// ahead log open per group plus a couple of metadata slots, so roughly
/// three handles per group — and 256 leaves room for sixty-odd groups
/// alongside everything else a node has open. The cost is the static
/// table below: 256 `LinuxFileSlot`s at 128 bytes each, 32 KiB of data on
/// a platform that already maps a 96 MiB state arena.
const MAX_OPEN_FILES: usize = 256;

/// How many handles the library's own provider tables can hand modules at
/// once: the part of the `handles` pool the boot plan derives. Files,
/// spawned processes and graph workloads (host-process workloads are the
/// workload provider's, whose handles it counts with its sandboxes).
pub fn handle_slots() -> usize {
    use crate::abi::contracts::resource as res;
    use crate::kernel::sys::resource_ledger::ceiling;
    let pool = |p: u16| ceiling(p) as usize;
    let workloads = pool(res::POOL_OWNERS).saturating_sub(1);
    MAX_OPEN_FILES + MAX_PROCS + pool(res::POOL_SANDBOXES) + workloads
}

struct LinuxFileSlot {
    /// The open file; `None` in a directory's slot. A flush under way shares
    /// it, so its descriptor outlives a close until the flush ends.
    file: Option<Arc<OpenFile>>,
    /// The last flush asked for when the file was last written: a fence of
    /// that one or an earlier one does not cover the write.
    written_after: u64,
    /// Who was told a flush of this file is under way, and is woken as it
    /// ends.
    waiter: Option<FlushWaiter>,
    /// `*mut libc::DIR` cast to a usize so the static can be initialized
    /// in `const` context (raw pointers aren't const-defaultable). 0
    /// when the slot is a file slot; non-zero when it's a dir slot
    /// opened via FS_OPENDIR. CLOSE picks the right libc tear-down by
    /// inspecting this field.
    dir_ptr: usize,
    in_use: bool,
    /// Strongest `Fence` the most recent successful op on this slot
    /// achieved. Each dispatcher arm writes this before returning
    /// success; `provider_query(handle, query_key::LAST_FENCE, …)`
    /// reads it back and encodes it on the wire.
    last_fence: Fence,
    /// Who opened the slot. Only that owner reaches it: a handle names a
    /// slot, and a slot answers its opener alone.
    owner: crate::kernel::workload::owner::OwnerHandle,
}

/// The module waiting on a file's flush.
#[derive(Clone, Copy)]
struct FlushWaiter {
    module: usize,
    /// The earliest submit it asked after.
    number: u64,
}

const EMPTY_SLOT: LinuxFileSlot = LinuxFileSlot {
    file: None,
    written_after: 0,
    waiter: None,
    dir_ptr: 0,
    in_use: false,
    last_fence: Fence::Volatile,
    owner: crate::kernel::workload::owner::OWNER_NODE,
};

/// The slot an index names; an index past the table otherwise, which every
/// arm refuses. The index is the provider's own: the kernel's handle around
/// it carries the generation that keeps a closed handle from naming the
/// slot's next file.
fn slot_index(handle: i32) -> usize {
    usize::try_from(handle).unwrap_or(usize::MAX)
}

static LINUX_FILES: StateCell<[LinuxFileSlot; MAX_OPEN_FILES]> =
    StateCell::new("LINUX_FILES", [EMPTY_SLOT; MAX_OPEN_FILES]);

/// The open slot `slot` names, if its caller's: its descriptor (-1 for a
/// directory) and directory stream, copied out so no reference to the table
/// outlives the look.
fn open_slot(slot: usize) -> Option<(i32, usize)> {
    let files = LINUX_FILES.lock();
    files
        .get(slot)
        .filter(|f| owned(f))
        .map(|f| (f.file.as_ref().map_or(-1, |o| o.fd()), f.dir_ptr))
}

/// The open file `slot` names, if its caller's and no directory.
fn open_file(slot: usize) -> Option<Arc<OpenFile>> {
    let files = LINUX_FILES.lock();
    files
        .get(slot)
        .filter(|f| owned(f))
        .and_then(|f| f.file.clone())
}

/// Whether the table has a free slot.
fn slot_free() -> bool {
    LINUX_FILES.lock().iter().any(|s| !s.in_use)
}

/// Whether `slot` is open and its caller's: the opener alone reaches a slot.
fn owned(slot: &LinuxFileSlot) -> bool {
    slot.in_use && slot.owner == crate::kernel::exec::scheduler::caller_owner()
}

/// Claim a file slot for `fd` on behalf of `owner`. The slot's index, or
/// `NO_MEMORY` with `fd` closed when the table is full.
///
/// # Safety
/// `fd` is open, and nothing else closes it.
unsafe fn claim_file_slot(fd: i32, owner: crate::kernel::workload::owner::OwnerHandle) -> i32 {
    use crate::kernel::sys::answer;
    let fd = OwnedFd::from_raw_fd(fd);
    let mut files = LINUX_FILES.lock();
    let Some(slot_idx) = files.iter().position(|s| !s.in_use) else {
        return answer::NO_MEMORY;
    };
    files[slot_idx] = LinuxFileSlot {
        file: Some(OpenFile::new(fd, slot_idx)),
        in_use: true,
        owner,
        ..EMPTY_SLOT
    };
    slot_idx as i32
}

/// Claim a directory slot for `dir` on behalf of `owner`.
unsafe fn claim_dir_slot(
    dir: *mut libc::DIR,
    owner: crate::kernel::workload::owner::OwnerHandle,
) -> i32 {
    use crate::kernel::sys::answer;
    let mut files = LINUX_FILES.lock();
    let Some(slot_idx) = files.iter().position(|s| !s.in_use) else {
        libc::closedir(dir);
        return answer::NO_MEMORY;
    };
    files[slot_idx] = LinuxFileSlot {
        dir_ptr: dir as usize,
        in_use: true,
        owner,
        ..EMPTY_SLOT
    };
    slot_idx as i32
}

/// Close what `slot` holds and free it. It never waits: a flush under way
/// keeps the file until it ends, and then wakes nobody.
unsafe fn vacate(slot: &mut LinuxFileSlot) {
    let was = core::mem::replace(slot, EMPTY_SLOT);
    if was.dir_ptr != 0 {
        libc::closedir(was.dir_ptr as *mut libc::DIR);
    }
    if let Some(file) = was.file {
        file.close();
    }
}

/// Close every slot `owner` holds: what an owner acting with the node's
/// authority opened goes with it (`owner_release`).
///
/// # Safety
/// Single-threaded platform dispatch only.
pub unsafe fn release_owner_files(owner: crate::kernel::workload::owner::OwnerHandle) {
    let mut files = LINUX_FILES.lock();
    for slot in files.iter_mut().filter(|s| s.in_use && s.owner == owner) {
        vacate(slot);
    }
}

/// Close every slot. A graph's preparation drops every handle of the graph
/// before it, so nothing names what those opened, and a flush one of them
/// waited on must not wake whatever module takes its place.
///
/// # Safety
/// Single-threaded platform dispatch only, with no handle left to a slot.
pub unsafe fn close_all_files() {
    for slot in LINUX_FILES.lock().iter_mut().filter(|s| s.in_use) {
        vacate(slot);
    }
}

/// `slot` was written: no flush asked for so far covers it.
fn note_written(slot: usize) {
    if let Some(s) = LINUX_FILES.lock().get_mut(slot) {
        s.written_after = s.file.as_ref().map_or(0, |f| f.submitted());
    }
}

/// Wake the calling module when submit `number` of `slot`'s file has its
/// answer. False when it cannot be promised (no module calls, or another
/// waits on the file): the caller then falls back to a retry pass.
///
/// No end is missed: the scheduler thread both records the waiter here and
/// collects what ended ([`collect_flushes`]), so a flush that ends after the
/// poll that found it under way is collected after this.
fn await_flush(slot: usize, number: u64) -> bool {
    let module = crate::kernel::exec::scheduler::current_module_index();
    if module >= crate::kernel::exec::scheduler::committed_module_slots() {
        return false;
    }
    let mut files = LINUX_FILES.lock();
    let Some(s) = files.get_mut(slot) else {
        return false;
    };
    match &mut s.waiter {
        Some(w) if w.module != module => return false,
        Some(w) => w.number = w.number.min(number),
        none => *none = Some(FlushWaiter { module, number }),
    }
    true
}

/// Whether `module` waits on a flush, which wakes it as it ends.
pub(super) fn awaits_flush(module: usize) -> bool {
    LINUX_FILES
        .lock()
        .iter()
        .any(|s| s.waiter.is_some_and(|w| w.module == module))
}

/// Latch each module whose flush ended since the last call; the first of
/// them. For the domain loop, after its wait. A file closed meanwhile wakes
/// nobody, whatever its slot holds now.
pub(super) fn collect_flushes() -> Option<u16> {
    let ended = flush::take_ended();
    if ended.is_empty() {
        return None;
    }
    let mut first = None;
    let mut files = LINUX_FILES.lock();
    for (slot, id) in ended {
        let Some(s) = files.get_mut(slot) else {
            continue;
        };
        let (Some(file), Some(w)) = (&s.file, s.waiter) else {
            continue;
        };
        if file.id() == id && file.settled(w.number) {
            s.waiter = None;
            crate::kernel::ipc::event::latch_module_wake(w.module);
            first = first.or(u16::try_from(w.module).ok());
        }
    }
    first
}

/// A poll of `slot`'s file was answered: its caller no longer waits for a
/// submit that is settled. `good` is the submit found durable, if one was,
/// and that is the slot's fence while nothing was written after the submit.
fn note_polled(slot: usize, file: &OpenFile, good: Option<u64>) {
    let mut files = LINUX_FILES.lock();
    let Some(s) = files.get_mut(slot) else {
        return;
    };
    if s.waiter.is_some_and(|w| file.settled(w.number)) {
        s.waiter = None;
    }
    if let Some(number) = good {
        s.last_fence = if number > s.written_after {
            LOCAL_DURABLE
        } else {
            Fence::Volatile
        };
    }
}

/// Record the strongest `Fence` the provider just achieved for
/// `slot`. The dispatcher's i32 return carries an answer / count; the
/// fence is surfaced per-handle and read back via
/// `provider_query(handle, query_key::LAST_FENCE, …)`. Every op
/// writes its fence on success — `Volatile` reads overwrite a prior
/// `LocalDurable` so the slot never reports a stale durability
/// claim.
unsafe fn record_slot_fence(slot: usize, fence: Fence) {
    if slot >= MAX_OPEN_FILES {
        return;
    }
    LINUX_FILES.lock()[slot].last_fence = fence;
}

/// Read back the fence advertised for `slot`'s most recent
/// successful op. Returns `None` for unbound slots; the kernel
/// introspection path treats that as `UNKNOWN_OP`.
pub fn slot_fence(handle: i32) -> Option<Fence> {
    let slot = slot_index(handle);
    if slot >= MAX_OPEN_FILES {
        return None;
    }
    let files = LINUX_FILES.lock();
    if !owned(&files[slot]) {
        return None;
    }
    Some(files[slot].last_fence)
}

/// Maximum FS path length the linux provider accepts. One byte
/// reserved for the trailing NUL so libc's path-arg primitives
/// can be called directly. Callers passing a longer path get
/// `TOO_BIG` rather than a silently truncated open.
pub(crate) const LINUX_FS_PATH_MAX: usize = 255;

/// Decode the two-path argument `LINK`, `RENAME` and friends share:
/// `[a_len: u16 LE][a][b_len: u16 LE][b]`, validating both as filesystem
/// paths and returning them NUL-terminated.
///
/// One decoder, because two copies of these offsets is two chances to
/// validate one path and not the other — and the unvalidated one is the
/// interesting half to an attacker.
///
fn two_paths(bytes: &[u8]) -> Option<([u8; 256], usize, [u8; 256], usize)> {
    let arg_len = bytes.len();
    if arg_len < 4 {
        return None;
    }
    let a_len = u16::from_le_bytes([bytes[0], bytes[1]]) as usize;
    if arg_len < 2 + a_len + 2 {
        return None;
    }
    let b_off = 2 + a_len + 2;
    let b_len = u16::from_le_bytes([bytes[2 + a_len], bytes[3 + a_len]]) as usize;
    if arg_len < b_off + b_len {
        return None;
    }
    let mut a = [0u8; 256];
    let mut b = [0u8; 256];
    validate_fs_path(&bytes[2..2 + a_len], &mut a).ok()?;
    validate_fs_path(&bytes[b_off..b_off + b_len], &mut b).ok()?;
    Some((a, a_len, b, b_len))
}

/// Validate + copy a UTF-8 path argument from a contract caller
/// into `out` and NUL-terminate it for libc.
///
/// Returns the path length in bytes (NOT counting the NUL) on
/// success, or a negative errno:
///
///   - `INVALID` if the path is empty or contains an
///     interior NUL byte (interior NULs let an attacker submit
///     `evil\0../etc/passwd` and have libc see `evil` while a
///     downstream policy check saw the longer string),
///   - `TOO_BIG` if the path length exceeds `LINUX_FS_PATH_MAX`,
///   - `INVALID` for an asset (`asset://<name>`), which only `OPEN` and
///     `OPENDIR` take.
///
/// Centralised so OPEN, OPEN_CREATE, and OPENDIR get identical path
/// validation. Per-arm length handling is how one of them ends up
/// truncating an overlong path where the others reject it, which turns a
/// caller's mistake into a silently different file.
fn validate_fs_path(bytes: &[u8], out: &mut [u8; 256]) -> Result<usize, i32> {
    use crate::kernel::sys::answer;
    let arg_len = bytes.len();
    if arg_len == 0 {
        return Err(answer::INVALID);
    }
    if arg_len > LINUX_FS_PATH_MAX {
        return Err(answer::TOO_BIG);
    }
    let mut i = 0;
    while i < arg_len {
        if bytes[i] == 0 {
            // Interior NUL — refuse rather than passing a
            // truncated path to libc. POSIX paths can't contain
            // NULs, so an interior NUL is always either a bug
            // or a path-splicing attack.
            return Err(answer::INVALID);
        }
        i += 1;
    }
    // An asset is only read (`OPEN` and `OPENDIR` resolve it first); every
    // other path operation on one is refused, never read as a relative path.
    if bytes.starts_with(super::assets::SCHEME) {
        return Err(answer::INVALID);
    }
    out[..arg_len].copy_from_slice(bytes);
    out[arg_len] = 0;
    Ok(arg_len)
}

/// The directory component of `path` as a NUL-terminated buffer, or `"."`
/// when the path has no separator. Trailing separators are ignored so
/// `"a/b/"` and `"a/b"` share a parent.
fn parent_of(path: &[u8]) -> [u8; 256] {
    let mut out = [0u8; 256];
    let mut end = path.len();
    while end > 1 && path[end - 1] == b'/' {
        end -= 1;
    }
    let mut cut = None;
    let mut i = end;
    while i > 0 {
        i -= 1;
        if path[i] == b'/' {
            cut = Some(i);
            break;
        }
    }
    match cut {
        // A leading-slash path's parent is the root itself.
        Some(0) => {
            out[0] = b'/';
        }
        Some(n) => out[..n].copy_from_slice(&path[..n]),
        None => out[0] = b'.',
    }
    out
}

/// `fsync(2)` the directory holding `path`, making the entry that names it
/// durable. This is what turns a created, removed, or renamed name into a
/// name a later mount can find; file `fsync` never does. Returns
/// `answer::OK` or a negative answer.
///
/// # Safety
/// Calls libc directly; `path` must be a valid slice with no interior NUL
/// (guaranteed by `validate_fs_path`).
unsafe fn fsync_parent_dir(path: &[u8]) -> i32 {
    use crate::kernel::sys::answer;
    let dir = parent_of(path);
    let fd = libc::open(
        dir.as_ptr() as *const libc::c_char,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
    );
    if fd < 0 {
        return fluxor_host_lane::answer::last_answer();
    }
    let rc = libc::fsync(fd);
    let err = if rc < 0 {
        fluxor_host_lane::answer::last_answer()
    } else {
        answer::OK
    };
    libc::close(fd);
    err
}

/// FS provider dispatch.
///
/// `OPEN` and `OPENDIR` answer the slot's index, which the kernel wraps in
/// a handle; every op on that handle arrives here with the index.
pub fn linux_fs_dispatch(handle: i32, opcode: u32, arg: &mut [u8], mut data: UserSpan<'_>) -> i32 {
    // SAFETY: provider dispatch runs on the scheduler thread, the only
    // thread touching the file-slot table.
    unsafe { fs_dispatch_on_thread(handle, opcode, arg, data.as_mut()) }
}

/// [`linux_fs_dispatch`]'s body.
///
/// # Safety
/// Scheduler thread only: raw file system calls on the caller's buffers.
unsafe fn fs_dispatch_on_thread(handle: i32, opcode: u32, arg: &mut [u8], data: &mut [u8]) -> i32 {
    use crate::abi::contracts::storage::fs as dev_fs;
    use crate::abi::fence as dev_fence;
    use crate::kernel::sys::answer;

    let arg_len = arg.len();

    // Cross-cutting fence-introspection opcode. Public surface:
    // `provider_query(handle, query_key::LAST_FENCE, …)`. The
    // kernel forwards it as `provider_call(handle, QUERY_OP, …)`
    // over the handle's route, so this dispatcher sees the slot's index.
    if opcode == dev_fence::QUERY_OP {
        if arg_len < dev_fence::WIRE_MAX_LEN {
            return answer::INVALID;
        }
        let Some(fence) = slot_fence(handle) else {
            return answer::UNKNOWN_OP;
        };
        let buf = &mut arg[..];
        return match fence.encode(buf) {
            Some(n) => n as i32,
            None => answer::INVALID,
        };
    }

    // The host's paths are the node's (the provider is node-only), served to
    // the node and to owners acting with its authority. Slots are stamped
    // with the caller's own owner: what it opened goes with it.
    let owner = crate::kernel::exec::scheduler::caller_owner();

    // FS capability bitmap (crates/fluxor-abi/src/contracts/storage/fs.rs::CAPS).
    // Linux implements the full read surface, the write surface, both
    // name-publication ops (RENAME, FSYNC_NAME), TRUNCATE, and fences that
    // do not hold the caller (FSYNC_ASYNC: threads of the provider's own
    // call `fsync(2)`, `linux::flush`). FSYNC, FSYNC_NAME, RENAME and
    // PREALLOCATE decide inside the call, on a blocking `fsync(2)`.
    if opcode == dev_fs::CAPS {
        let caps: u32 = dev_fs::caps::OPEN
            | dev_fs::caps::OPENDIR
            | dev_fs::caps::OPEN_CREATE
            | dev_fs::caps::WRITE
            | dev_fs::caps::FSYNC
            | dev_fs::caps::UNLINK
            | dev_fs::caps::MKDIR
            | dev_fs::caps::PREALLOCATE
            | dev_fs::caps::RENAME
            | dev_fs::caps::TRUNCATE
            | dev_fs::caps::FSYNC_NAME
            | dev_fs::caps::FSYNC_ASYNC
            // The host filesystem has `rmdir(2)`, `link(2)` and
            // `readlink(2)`.
            | dev_fs::caps::RMDIR
            | dev_fs::caps::LINK
            | dev_fs::caps::SYMLINK;
        return crate::abi::kernel_abi::caps_word::answer(arg, caps);
    }

    match opcode {
        dev_fs::OPEN => {
            if arg_len == 0 {
                return answer::INVALID;
            }
            if !slot_free() {
                return answer::NO_MEMORY;
            }

            // An asset (`asset://<name>[/<rest>]`) is the file the node
            // image's table names, opened read-only: an input of the graph.
            if let Some(path) = super::assets::host_path(arg) {
                let path = match path {
                    Ok(p) => p,
                    Err(e) => return e,
                };
                let fd_raw = libc::open(
                    path.as_ptr() as *const libc::c_char,
                    libc::O_RDONLY | libc::O_CLOEXEC,
                    0,
                );
                if fd_raw < 0 {
                    return fluxor_host_lane::answer::last_answer();
                }
                super::depfile::record(&path[..path.len() - 1]);
                return claim_file_slot(fd_raw, owner);
            }

            let mut path_buf = [0u8; 256];
            if let Err(e) = validate_fs_path(arg, &mut path_buf) {
                return e;
            }

            // Open policy: read-write on existing files, never auto-
            // create. `FS_OPEN` carries no flags, so the caller cannot
            // say "I need to write" versus "I'm just reading". Creating
            // on open would answer a missing file with an empty one
            // persisted on disk (a typo'd `GET /api/list/nope.png` would
            // 200), so a missing file is NOT_FOUND and the http handler
            // emits 404.
            let fd_raw = libc::open(
                path_buf.as_ptr() as *const libc::c_char,
                libc::O_RDWR | libc::O_CLOEXEC,
                0,
            );
            if fd_raw < 0 {
                // Fall back to read-only (covers files we can read
                // but not write, e.g. read-only-mounted assets).
                let fd_raw = libc::open(
                    path_buf.as_ptr() as *const libc::c_char,
                    libc::O_RDONLY | libc::O_CLOEXEC,
                    0,
                );
                if fd_raw < 0 {
                    // Preserve absence versus permission/I/O failure: storage consumers
                    // must not initialise a new world after a failed existing-file read.
                    return fluxor_host_lane::answer::last_answer();
                }
                super::depfile::record(arg);
                // FS handles carry their contract in the tag; the
                // vtable wrapper strips it on re-entry.
                return claim_file_slot(fd_raw, owner);
            }
            super::depfile::record(arg);
            claim_file_slot(fd_raw, owner)
        }
        dev_fs::OPEN_CREATE => {
            let mut path_buf = [0u8; 256];
            if let Err(e) = validate_fs_path(arg, &mut path_buf) {
                return e;
            }
            if !slot_free() {
                return answer::NO_MEMORY;
            }
            // O_RDWR|O_CREAT, mode 0600. Distinct opcode from
            // OPEN — callers opt in to the create-on-missing
            // behaviour so OPEN keeps its "loud on missing"
            // policy (see comment on the OPEN arm above).
            let fd_raw = libc::open(
                path_buf.as_ptr() as *const libc::c_char,
                libc::O_RDWR | libc::O_CREAT | libc::O_CLOEXEC,
                0o600,
            );
            if fd_raw < 0 {
                return answer::NO_DEVICE;
            }
            claim_file_slot(fd_raw, owner)
        }
        dev_fs::UNLINK => {
            let mut path_buf = [0u8; 256];
            if let Err(e) = validate_fs_path(arg, &mut path_buf) {
                return e;
            }
            let rc = libc::unlink(path_buf.as_ptr() as *const libc::c_char);
            if rc < 0 {
                fluxor_host_lane::answer::last_answer()
            } else {
                answer::OK
            }
        }
        dev_fs::MKDIR => {
            let mut path_buf = [0u8; 256];
            if let Err(e) = validate_fs_path(arg, &mut path_buf) {
                return e;
            }
            // Idempotent: an existing directory is success (scp -r sends a `D` per
            // level and may re-create; callers can `mkdir` the same path twice).
            let rc = libc::mkdir(path_buf.as_ptr() as *const libc::c_char, 0o755);
            if rc < 0 {
                match fluxor_host_lane::answer::last_answer() {
                    answer::EXISTS => answer::OK,
                    e => e,
                }
            } else {
                answer::OK
            }
        }
        dev_fs::RMDIR => {
            let mut path_buf = [0u8; 256];
            if let Err(e) = validate_fs_path(arg, &mut path_buf) {
                return e;
            }
            // Not idempotent, unlike MKDIR above: "the directory is gone" and
            // "the directory was never there" are the same end state, but a
            // caller removing a path it believes it created wants to hear
            // that it was not there.
            if libc::rmdir(path_buf.as_ptr() as *const libc::c_char) < 0 {
                return fluxor_host_lane::answer::last_answer();
            }
            // The removal is a change to the PARENT's directory entry, so
            // that is what has to reach media for the name to stay gone.
            fsync_parent_dir(&path_buf[..arg_len])
        }
        dev_fs::LINK => {
            let Some((existing, existing_len, new, new_len)) = two_paths(arg) else {
                return answer::INVALID;
            };
            // A directory hard link is refused by the kernel too, but saying
            // so here means the caller gets the contract's answer rather than
            // whatever the platform happens to raise.
            let mut st: libc::stat = core::mem::zeroed();
            if libc::stat(existing.as_ptr() as *const libc::c_char, &mut st) == 0
                && st.st_mode & libc::S_IFMT == libc::S_IFDIR
            {
                return answer::IS_DIRECTORY;
            }
            if libc::link(
                existing.as_ptr() as *const libc::c_char,
                new.as_ptr() as *const libc::c_char,
            ) < 0
            {
                return fluxor_host_lane::answer::last_answer();
            }
            let _ = existing_len;
            // Minted, not fenced — the contract's own rule. The caller
            // publishes with FSYNC_NAME on the new path.
            let _ = new_len;
            answer::OK
        }
        dev_fs::READLINK => {
            // `[path_len: u16][path]`, with `arg_len` sizing the OUTPUT
            // buffer. The two are different numbers: a caller reading a long
            // target through a short path would otherwise be told its own
            // path length is the limit.
            if arg_len < 2 {
                return answer::INVALID;
            }
            let path_len = usize::from(u16::from_le_bytes([arg[0], arg[1]]));
            if path_len == 0 || arg_len < 2 + path_len {
                return answer::INVALID;
            }
            let mut path_buf = [0u8; 256];
            if let Err(e) = validate_fs_path(&arg[2..2 + path_len], &mut path_buf) {
                return e;
            }
            let mut target = [0u8; 512];
            let n = libc::readlink(
                path_buf.as_ptr() as *const libc::c_char,
                target.as_mut_ptr() as *mut libc::c_char,
                target.len(),
            );
            if n < 0 {
                return fluxor_host_lane::answer::last_answer();
            }
            let n = n as usize;
            // `readlink(2)` truncates silently when the buffer is short, and
            // a truncated path is a different path. Refuse rather than hand
            // back a name that resolves somewhere else.
            if n == target.len() {
                return answer::TOO_BIG;
            }
            if n > arg_len {
                return answer::TOO_BIG;
            }
            arg[..n].copy_from_slice(&target[..n]);
            n as i32
        }
        dev_fs::TRUNCATE => {
            // `[len: u64 LE][path]`.
            if arg_len < 9 {
                return answer::INVALID;
            }
            let a = &arg[..];
            let len = u64::from_le_bytes([a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]]);
            if len > i64::MAX as u64 {
                return answer::INVALID;
            }
            let mut path_buf = [0u8; 256];
            if let Err(e) = validate_fs_path(&arg[8..], &mut path_buf) {
                return e;
            }
            // Shrink only, matching the contract. `truncate(2)` would happily
            // grow the file into a sparse tail, which is exactly the
            // behaviour the contract excludes: it publishes storage the file
            // never wrote as its contents.
            let mut st: libc::stat = core::mem::zeroed();
            if libc::stat(path_buf.as_ptr() as *const libc::c_char, &mut st) < 0 {
                return fluxor_host_lane::answer::last_answer();
            }
            if st.st_mode & libc::S_IFMT == libc::S_IFDIR {
                return answer::IS_DIRECTORY;
            }
            if len > st.st_size as u64 {
                return answer::INVALID;
            }
            if libc::truncate(path_buf.as_ptr() as *const libc::c_char, len as i64) < 0 {
                return fluxor_host_lane::answer::last_answer();
            }
            answer::OK
        }
        dev_fs::FSYNC_NAME => {
            let mut path_buf = [0u8; 256];
            let len = match validate_fs_path(arg, &mut path_buf) {
                Ok(n) => n,
                Err(e) => return e,
            };
            fsync_parent_dir(&path_buf[..len])
        }
        dev_fs::RENAME => {
            let Some((src_buf, src_len, dst_buf, dst_len)) = two_paths(arg) else {
                return answer::INVALID;
            };
            // `rename(2)` is atomic against a concurrent reader: the
            // destination name resolves to the old inode or the new one,
            // never to neither. It is NOT durable on return, so both
            // parents are fsynced before the fence is advertised — the
            // destination first, since that is the name a recovering
            // consumer looks for.
            if libc::rename(
                src_buf.as_ptr() as *const libc::c_char,
                dst_buf.as_ptr() as *const libc::c_char,
            ) < 0
            {
                return fluxor_host_lane::answer::last_answer();
            }
            let rc = fsync_parent_dir(&dst_buf[..dst_len]);
            if rc != answer::OK {
                return rc;
            }
            let src_parent = parent_of(&src_buf[..src_len]);
            let dst_parent = parent_of(&dst_buf[..dst_len]);
            if src_parent != dst_parent {
                let rc = fsync_parent_dir(&src_buf[..src_len]);
                if rc != answer::OK {
                    return rc;
                }
            }
            answer::OK
        }
        dev_fs::PREALLOCATE => {
            let slot_idx = slot_index(handle);
            let Some(file) = open_file(slot_idx) else {
                return answer::INVALID;
            };
            let fd = file.fd();
            if arg_len < 4 {
                return answer::INVALID;
            }
            let capacity = u32::from_le_bytes([arg[0], arg[1], arg[2], arg[3]]);
            if capacity == 0 {
                return answer::INVALID;
            }
            if let Some(refused) = file.failure() {
                return refused;
            }
            let mut st = core::mem::zeroed::<libc::stat>();
            if libc::fstat(fd, &mut st) != 0 {
                return fluxor_host_lane::answer::last_answer();
            }
            // Reserving never shrinks: a file already past the capacity keeps
            // its bytes.
            let size = (st.st_size as u64).max(u64::from(capacity));
            note_written(slot_idx);
            let rc = libc::posix_fallocate(fd, 0, capacity as libc::off_t);
            let grew = rc == 0 && libc::ftruncate(fd, size as libc::off_t) == 0;
            let err = if rc != 0 {
                -rc
            } else {
                fluxor_host_lane::answer::last_answer()
            };
            if !grew {
                return err;
            }
            if libc::lseek(fd, 0, libc::SEEK_SET) < 0 {
                return fluxor_host_lane::answer::last_answer();
            }
            // PREALLOCATE promises the capacity is physically backed and
            // crash-visible on success (see the contract in
            // `sdk::contracts::storage::fs`). fallocate + ftruncate reserve the
            // blocks and set the size, but neither is durable until the inode
            // metadata is flushed — fsync it so the fence matches fat32's
            // durable PREALLOCATE rather than reporting a false `Volatile`.
            if let Err(refused) = file.flush_now() {
                return refused;
            }
            record_slot_fence(slot_idx, LOCAL_DURABLE);
            answer::OK
        }
        dev_fs::READ => {
            let slot_idx = slot_index(handle);
            let Some((fd, _)) = open_slot(slot_idx) else {
                return answer::INVALID;
            };
            if data.is_empty() {
                return answer::INVALID;
            }
            let n = libc::read(fd, data.as_mut_ptr() as *mut libc::c_void, data.len());
            if n < 0 {
                answer::FAILED
            } else {
                // Reads reflect the kernel page cache; no
                // durability claim. Recording overwrites any prior
                // `LocalDurable` so the slot's fence stays honest.
                record_slot_fence(slot_idx, Fence::Volatile);
                n as i32
            }
        }
        // Both hand the bytes to the page cache, which copies them: the
        // caller's buffer is its own again as the call returns.
        dev_fs::WRITE | dev_fs::WRITE_ASYNC => {
            let slot_idx = slot_index(handle);
            let Some((fd, _)) = open_slot(slot_idx) else {
                return answer::INVALID;
            };
            if data.is_empty() {
                return answer::INVALID;
            }
            let n = libc::write(fd, data.as_ptr() as *const libc::c_void, data.len());
            note_written(slot_idx);
            if n < 0 {
                answer::FAILED
            } else {
                // Page-cache hand-off; not durable until FSYNC.
                record_slot_fence(slot_idx, Fence::Volatile);
                n as i32
            }
        }
        dev_fs::SEEK => {
            let slot_idx = slot_index(handle);
            let Some((fd, _)) = open_slot(slot_idx) else {
                return answer::INVALID;
            };
            let Some(offset) = dev_fs::seek::parse(arg).and_then(|v| i64::try_from(v).ok()) else {
                return answer::INVALID;
            };
            let pos = libc::lseek(fd, offset, libc::SEEK_SET);
            if pos < 0 {
                answer::FAILED
            } else {
                // Seek doesn't change durability, but it's a
                // successful op on this handle — record Volatile so
                // the slot fence describes the latest op.
                record_slot_fence(slot_idx, Fence::Volatile);
                answer::OK
            }
        }
        dev_fs::CLOSE => {
            let slot_idx = slot_index(handle);
            let mut files = LINUX_FILES.lock();
            if slot_idx >= MAX_OPEN_FILES || !owned(&files[slot_idx]) {
                // The fs contract's CLOSE answers 0 or BAD_HANDLE.
                return answer::BAD_HANDLE;
            }
            // Files and directories share the slot table, so a single
            // CLOSE op works for both.
            vacate(&mut files[slot_idx]);
            answer::OK
        }
        dev_fs::STAT => {
            let slot_idx = slot_index(handle);
            let Some((fd, _)) = open_slot(slot_idx) else {
                return answer::INVALID;
            };
            if arg_len != dev_fs::stat::LEN {
                return answer::INVALID;
            }
            let mut stat: libc::stat = core::mem::zeroed();
            let ret = libc::fstat(fd, &mut stat);
            if ret < 0 {
                return answer::FAILED;
            }
            // Metadata read; no durability claim.
            record_slot_fence(slot_idx, Fence::Volatile);
            dev_fs::Stat {
                size: stat.st_size as u64,
                mtime: stat.st_mtime as u64,
                ino: stat.st_ino as u64,
                nlink: stat.st_nlink as u32,
            }
            .answer(arg)
        }
        dev_fs::FSYNC => {
            let slot_idx = slot_index(handle);
            let Some(file) = open_file(slot_idx) else {
                return answer::INVALID;
            };
            match file.flush_now() {
                Ok(()) => {
                    record_slot_fence(slot_idx, LOCAL_DURABLE);
                    answer::OK
                }
                Err(refused) => refused,
            }
        }
        dev_fs::FSYNC_SUBMIT => {
            let Some(file) = open_file(slot_index(handle)) else {
                return answer::INVALID;
            };
            let Some(out) = arg.get_mut(..8) else {
                return answer::INVALID;
            };
            match file.submit() {
                Ok(ticket) => {
                    out.copy_from_slice(&ticket.to_le_bytes());
                    answer::OK
                }
                Err(refused) => refused,
            }
        }
        dev_fs::FSYNC_POLL => {
            let slot_idx = slot_index(handle);
            let Some(file) = open_file(slot_idx) else {
                return answer::INVALID;
            };
            let Some(ticket) = arg.first_chunk::<8>() else {
                return answer::INVALID;
            };
            match file.poll(u64::from_le_bytes(*ticket)) {
                Polled::Durable(number) => {
                    note_polled(slot_idx, &file, Some(number));
                    answer::OK
                }
                Polled::Pending(number) => {
                    if await_flush(slot_idx, number) {
                        crate::kernel::ipc::event::undertake_wake(
                            crate::kernel::exec::scheduler::current_module_index(),
                        );
                    }
                    answer::IN_PROGRESS
                }
                Polled::Refused(refused) => {
                    note_polled(slot_idx, &file, None);
                    refused
                }
            }
        }
        dev_fs::OPENDIR => {
            // An asset that is a directory lists as its host directory.
            let asset = match super::assets::host_path(arg) {
                Some(Ok(p)) => Some(p),
                Some(Err(e)) => return e,
                None => None,
            };
            let mut path_buf = [0u8; 256];
            if asset.is_none() {
                if let Err(e) = validate_fs_path(arg, &mut path_buf) {
                    return e;
                }
            }
            if !slot_free() {
                return answer::NO_MEMORY;
            }
            let path = asset.as_deref().unwrap_or(&path_buf);
            let dir = libc::opendir(path.as_ptr() as *const libc::c_char);
            if dir.is_null() {
                return answer::NO_DEVICE;
            }
            claim_dir_slot(dir, owner)
        }
        dev_fs::READDIR => {
            let slot_idx = slot_index(handle);
            let Some((_, dir_ptr)) = open_slot(slot_idx).filter(|&(_, d)| d != 0) else {
                return answer::INVALID;
            };
            if data.len() < 2 {
                return answer::INVALID;
            }
            let dir = dir_ptr as *mut libc::DIR;

            // Reserve 2 bytes for the count header.
            let mut out_pos: usize = 2;
            let mut count: u16 = 0;
            loop {
                // Where this entry starts, so an entry that does not fit
                // the caller's buffer is put back for the next call.
                let before = libc::telldir(dir);
                // libc::readdir returns NULL on end-of-dir OR error.
                // We don't distinguish — caller sees this as `0` for
                // "directory drained" either way.
                let ent = libc::readdir(dir);
                if ent.is_null() {
                    break;
                }
                let ent = &*ent;
                // Name length: find first NUL within d_name. `d_name` is
                // `[c_char; 256]`, and `c_char` is `i8` on x86_64 but `u8`
                // on aarch64 — `.cast::<u8>()` normalises both without
                // tripping clippy::unnecessary_cast on the arch where the
                // `as` form would be a no-op.
                let name: &[u8] =
                    core::slice::from_raw_parts(ent.d_name.as_ptr().cast(), ent.d_name.len());
                let nlen = name.iter().take(255).position(|&b| b == 0).unwrap_or(255);
                if nlen == 0 {
                    continue;
                }
                // Skip "." and ".." pseudo-entries.
                if &name[..nlen] == b"." || &name[..nlen] == b".." {
                    continue;
                }
                let is_dir = ent.d_type == libc::DT_DIR;
                let need = 2 + nlen;
                if out_pos + need > data.len() {
                    // Buffer full: put the entry back rather than drop it, so
                    // it opens the next batch. Unconditionally — `TOO_BIG` tells
                    // the caller to retry with a larger buffer, and an entry
                    // consumed on the way out is one the retry never sees.
                    libc::seekdir(dir, before);
                    if count == 0 {
                        return answer::TOO_BIG;
                    }
                    break;
                }
                data[out_pos] = nlen as u8;
                data[out_pos + 1] = if is_dir { 1 } else { 0 };
                data[out_pos + 2..out_pos + 2 + nlen].copy_from_slice(&name[..nlen]);
                out_pos += need;
                count += 1;
            }
            // Contract: return 0 once the directory is drained so the
            // caller can break the readdir loop on a single sentinel
            // instead of having to inspect the count header.
            if count == 0 {
                record_slot_fence(slot_idx, Fence::Volatile);
                0
            } else {
                data[..2].copy_from_slice(&count.to_le_bytes());
                record_slot_fence(slot_idx, Fence::Volatile);
                out_pos as i32
            }
        }
        _ => answer::UNKNOWN_OP,
    }
}

// ============================================================================
// Commands the node runs itself (`host_process::PROC_*`)
// ============================================================================
//
// The platform's `host_process` provider (`workload::host_process_dispatch`)
// hands these ops here. PROC_SPAWN (handle = -1) allocates a slot, starts the command
// confined (`node_command`: no_new_privs, every capability set empty, the
// default system-call filter) and answers the slot's index, which the kernel
// mints a `host_process` handle around. READ/STATUS/CLOSE arrive with that
// index. Completion is the real process exit (STATUS=0 once exited AND its
// output read to its end) — never a quiescence guess. Until then STATUS
// answers IN_PROGRESS and wakes the caller at the command's next change.
//
// GRANT: an executable allowlist, working directory, environment allowlist
// and timeout the operator configures for the runtime (`proc_grant`). The
// allowlist is what the node runs; the confinement is what a command may do
// once running: it holds no capability and gains none.
//
// OWNERS: a spawn acts with the node's authority, so only the node and an
// owner acting with it spawn (a workload is refused DENIED). A child is its
// spawner's: only that owner reads, polls or closes it, and the owner-release
// hook shuts it down with the owner.

use crate::abi::platform::linux::host_process::{PROC_CLOSE, PROC_READ, PROC_SPAWN, PROC_STATUS};

/// Commands the node runs at once: their `host_process` indexes are
/// `0..MAX_PROCS`.
pub const MAX_PROCS: usize = 8;

struct LinuxProcSlot {
    exec: Option<crate::platform::linux::node_command::NodeCommand>,
    in_use: bool,
    deadline: Option<std::time::Instant>,
    /// The owner that spawned the child: the slot is its alone, and the
    /// child goes with it.
    owner: crate::kernel::workload::owner::OwnerHandle,
}

static LINUX_PROCS: StateCell<[LinuxProcSlot; MAX_PROCS]> = StateCell::new(
    "LINUX_PROCS",
    [const {
        LinuxProcSlot {
            exec: None,
            in_use: false,
            deadline: None,
            owner: crate::kernel::workload::owner::OWNER_NODE,
        }
    }; MAX_PROCS],
);

/// Whether `slot` is a live child of the calling owner's: the spawner alone
/// reaches it.
fn proc_owned(slot: &LinuxProcSlot) -> bool {
    slot.in_use && slot.owner == crate::kernel::exec::scheduler::caller_owner()
}

/// Close child slot `idx`: the child is shut down, the slot's per-run state
/// cleared rather than left for whoever spawns into it next, and every
/// handle naming it retired.
fn close_proc_slot(procs: &mut [LinuxProcSlot; MAX_PROCS], idx: usize, grace: std::time::Duration) {
    proc_unwatch(idx);
    let slot = &mut procs[idx];
    if let Some(mut e) = slot.exec.take() {
        e.shutdown(grace);
    }
    slot.in_use = false;
    slot.deadline = None;
    slot.owner = crate::kernel::workload::owner::OWNER_NODE;
    crate::kernel::module::provider::retire_routes_naming(
        crate::abi::registry::host_process::ID,
        idx as i32,
    );
}

// ── Waking a caller when its command changes ──────────────────────────────
//
// `PROC_STATUS` answers `IN_PROGRESS` while a command runs and wakes the
// caller at the command's next change: output to read, its output's end,
// its exit. The waited-on descriptor (`NodeCommand::change_fd`) is a
// one-shot watch in the domain loop's wait, spent when it fires; the
// caller's next `PROC_STATUS` watches again.

/// The wait-set key of child slot `slot`'s watch.
fn proc_watch_key(slot: usize) -> u32 {
    const PROC_WATCH: u32 = 0x5052_0000;
    PROC_WATCH | slot as u32
}

/// Wake `module` when `source` (a descriptor of child slot `slot`'s
/// command) turns ready, replacing the slot's watch. False when no watch
/// could be set: the caller then falls back to a retry pass.
fn proc_watch(slot: usize, module: usize, source: std::os::fd::RawFd) -> bool {
    super::wait::watch_once(proc_watch_key(slot), source, module)
}

/// Stop watching child slot `slot`: its command is going.
fn proc_unwatch(slot: usize) {
    super::wait::unwatch(proc_watch_key(slot));
}

/// Shut down every child `owner` spawned. Part of the platform's
/// owner-release hook: a host process never outlives the owner that
/// spawned it.
///
/// # Safety
/// Single-threaded platform dispatch only.
pub unsafe fn release_owner_procs(owner: crate::kernel::workload::owner::OwnerHandle) {
    let mut procs = LINUX_PROCS.lock();
    for idx in 0..MAX_PROCS {
        if procs[idx].in_use && procs[idx].owner == owner {
            close_proc_slot(&mut procs, idx, std::time::Duration::from_millis(100));
        }
    }
}

/// The node's command grant — WHAT `PROC_SPAWN` may run and how, configured
/// for the runtime at launch: `--proc-allow` (the executables,
/// comma-separated; none given, nothing runs — a package launch passes its
/// `[host_process] allow` declaration and nothing else), `--proc-root`
/// (the working directory; the runtime's own when absent), `--proc-env` (the
/// environment names passed through; `PATH HOME USER LANG LC_ALL TERM` when
/// absent) and `--proc-timeout-ms` (120000 when absent). The allowlist names
/// what runs; every command runs confined (`node_command`); `root`/`env`/
/// `timeout` bound where it runs, what it sees and how long.
struct ProcGrant {
    root: Option<std::path::PathBuf>,
    allow: std::vec::Vec<String>,
    env_allow: std::vec::Vec<String>,
    timeout_ms: u64,
}

fn proc_grant() -> &'static ProcGrant {
    static GRANT: std::sync::OnceLock<ProcGrant> = std::sync::OnceLock::new();
    GRANT.get_or_init(|| {
        let f = super::flags::get();
        let default_env = || {
            ["PATH", "HOME", "USER", "LANG", "LC_ALL", "TERM"]
                .iter()
                .map(|s| s.to_string())
                .collect::<std::vec::Vec<_>>()
        };
        ProcGrant {
            root: f.proc_root.clone(),
            allow: f.proc_allow.clone(),
            env_allow: f.proc_env.clone().unwrap_or_else(default_env),
            timeout_ms: f.proc_timeout_ms.unwrap_or(120_000),
        }
    })
}

/// The node's commands (`host_process::PROC_*`), handed here by the
/// `host_process` provider. SPAWN's command line is `data` in; READ answers
/// into `arg`; the others take the index SPAWN answered.
pub(crate) fn proc_dispatch(handle: i32, opcode: u32, arg: &mut [u8], data: UserSpan<'_>) -> i32 {
    use crate::kernel::sys::answer;
    use crate::platform::linux::node_command::{NodeCommand, SpawnPolicy};

    let mut procs = LINUX_PROCS.lock();
    match opcode {
        PROC_SPAWN => {
            let line = data.as_slice();
            if line.is_empty() {
                return answer::INVALID;
            }
            // A host process acts with the node's authority: the node and an
            // owner acting with it spawn one, a workload never does. The
            // child is the spawning owner's, and goes with it.
            let owner = crate::kernel::exec::scheduler::caller_owner();
            if !crate::kernel::exec::scheduler::caller_authority().is_node() {
                return answer::DENIED;
            }
            let line = match core::str::from_utf8(line) {
                Ok(s) => s.trim(),
                Err(_) => return answer::INVALID,
            };
            let mut parts = line.split_whitespace();
            let cmd = match parts.next() {
                Some(c) => c,
                None => return answer::INVALID,
            };
            let grant = proc_grant();
            if !grant.allow.iter().any(|a| a == cmd) {
                return answer::DENIED; // not in the node's allowlist
            }
            let args: std::vec::Vec<&str> = parts.collect();
            let slot = match procs.iter().position(|s| !s.in_use) {
                Some(i) => i,
                None => return answer::NO_MEMORY,
            };
            // Scoped cwd + a declared (non-ambient) environment; the pipe is
            // the backpressure (a slow consumer throttles the child).
            let policy = SpawnPolicy {
                cwd: grant.root.clone(),
                env_allow: grant.env_allow.clone(),
            };
            match NodeCommand::spawn(cmd, &args, &policy) {
                Ok(exec) => {
                    procs[slot].exec = Some(exec);
                    procs[slot].in_use = true;
                    procs[slot].owner = owner;
                    procs[slot].deadline = Some(
                        std::time::Instant::now()
                            + std::time::Duration::from_millis(grant.timeout_ms),
                    );
                    slot as i32
                }
                Err(_) => answer::FAILED,
            }
        }
        PROC_READ => {
            let slot = usize::try_from(handle).unwrap_or(usize::MAX);
            if slot >= MAX_PROCS || !proc_owned(&procs[slot]) || arg.is_empty() {
                return answer::INVALID;
            }
            match procs[slot].exec.as_mut().and_then(|e| e.read(arg)) {
                Some(n) => n as i32,
                None => 0, // nothing ready this step
            }
        }
        PROC_STATUS => {
            let slot = usize::try_from(handle).unwrap_or(usize::MAX);
            if slot >= MAX_PROCS || !proc_owned(&procs[slot]) {
                return answer::INVALID;
            }
            // Past the deadline, kill the child — a runaway build can't wedge
            // the pipe (bounds the blast radius). The kill is reported through
            // the same completion answer as a natural exit, so the code below
            // carries `128 + SIGKILL` rather than a success a caller would act
            // on.
            let now = std::time::Instant::now();
            let deadline = procs[slot].deadline;
            let timed_out = deadline.is_some_and(|dl| now >= dl);
            let e = match procs[slot].exec.as_mut() {
                Some(e) => e,
                None => return answer::INVALID,
            };
            if timed_out {
                e.shutdown(std::time::Duration::from_millis(50));
            }
            // Done only when the child has exited AND its output has been
            // read to its end — otherwise a final chunk still in the pipe
            // would be lost.
            if !timed_out && (e.alive() || !e.output_over()) {
                // Still running: the caller is woken at the command's next
                // change, and owed a pass at its deadline, where the command
                // is killed. With nothing the host can watch, the call path
                // owes it a retry pass instead.
                let caller = crate::kernel::exec::scheduler::current_module_index();
                let is_module = caller < crate::kernel::exec::scheduler::committed_module_slots();
                if is_module && e.change_fd().is_some_and(|fd| proc_watch(slot, caller, fd)) {
                    crate::kernel::ipc::event::undertake_wake(caller);
                    if let Some(dl) = deadline {
                        let left = dl.saturating_duration_since(now).as_micros();
                        crate::kernel::ipc::event::owe_pass_after(
                            caller,
                            u32::try_from(left).unwrap_or(u32::MAX).max(1),
                        );
                    }
                }
                return answer::IN_PROGRESS;
            }
            // Every answer that says done carries how the command ended:
            // `arg` (LE i32) is its exit code, `128 + signal` when a signal
            // ended it, and -1 when the status could not be read at all. A
            // caller acting on the command's success — a fence agent on a
            // power cut — reads it; one that only waits ignores it.
            if let Some(out) = arg.get_mut(..4) {
                out.copy_from_slice(&e.exit_code().unwrap_or(-1).to_le_bytes());
            }
            0
        }
        PROC_CLOSE => {
            let slot = usize::try_from(handle).unwrap_or(usize::MAX);
            if slot < MAX_PROCS && proc_owned(&procs[slot]) {
                close_proc_slot(&mut procs, slot, std::time::Duration::from_millis(100));
            }
            0
        }
        _ => answer::UNKNOWN_OP,
    }
}
