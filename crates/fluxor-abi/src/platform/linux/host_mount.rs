// Platform: linux host mounts (contract class `host_mount`).
//
// Layer: platform/linux (host-specific). A node that publishes block devices
// to its own kernel (an NBD export of an encrypted volume) must mount the
// filesystem on them for its workloads. Mounting is a host-kernel mechanic,
// not a Fluxor one, so it lives in a host-scoped class, served by the Linux
// volume provider (`linux_volume`, a host provider of the node graph) and
// never by the runtime; a graph without one answers `UNKNOWN_OP`.
//
// The provider holds the policy, from the node's spawner, not the caller:
// - every mount point lies under one mount root the operator configures
//   (`fluxor-linux --mount-root`); a caller names a directory relative to it, and a
//   path that climbs out (`..`, absolute) is refused;
// - the source must be a block device, and one this node serves itself (a
//   network block device, or one stacked on it) only when the node image
//   declares it a node volume;
// - every mount is `nodev` and `nosuid`;
// - the answer is the kernel's refusal as a registered answer (the Linux
//   binding's translation), so a missing privilege is `DENIED` rather than
//   a mount(8) exit status that looks like any other failure;
// - a symlink inside the mount root is never followed by these ops: a
//   directory path through one is refused with `INVALID`. (The provider's
//   `fs` over a volume root follows a link that stays beneath that root and
//   refuses one that leaves it; that is how a projection is read.)
//
// MOUNT and UMOUNT wait on the device's I/O, and the device may be one this
// node serves itself, so neither blocks the caller: the first call starts
// the work and answers `RETRY`, and the caller asks again with the same
// request (a later step) until the answer is the result. The provider bounds
// the work it holds: a caller has a few jobs in flight at once (a further
// request answers `RETRY` until one finishes), and an answer nobody collects
// is dropped after a time. Both operations are idempotent against the host's
// mount table, so a caller whose answer was dropped asks again and gets the
// answer the lost one carried.
//
// PROJECT, REMOVE_TREE, GROUP_TREE and MKDIR_MODE work on directories under
// the same root, with the same symlink refusal, off the caller's thread the
// same way. They give a host-process workload's files and directories a mode
// and a group and swap them atomically — the permission model the portable
// `fs` contract deliberately lacks — so no caller spawns a mode or removal
// tool for it.
//
// Every op is a `handle = -1` call. `CAPS` answers its word in `arg`; every
// other op takes no `arg`: a request travels as `data` in, little-endian,
// and ROOT's answer as `data` out.
//
// The writes need the `host_mount.mount` grant; CAPS and ROOT the contract
// alone. Making a
// filesystem and checking one are userland tools; run them through the
// node's command runner (`host_process::PROC_SPAWN`).

/// Provider contract class for host mounts.
pub const CLASS: u16 = super::super::super::registry::host_mount::ID;

/// The privileges the provider holds for these ops, as the [`caps`] word:
/// [`caps::SYS_ADMIN`] (it may mount: `MOUNT`, `UMOUNT`, a memory-backed
/// `PROJECT`) and [`caps::CHOWN`] (it may give a file any group: `PROJECT`
/// and `GROUP_TREE` with a group the provider is not a member of), and
/// whether it runs the device ops ([`caps::DEVICE_OPS`]).
/// `arg` out is exactly 4 bytes, the `u32` LE word; no `data`. Returns 0.
pub use super::super::super::registry::host_mount::CAPS;
/// [`CAPS`] bits.
pub mod caps {
    /// The provider can mount in its mount namespace (the runtime's) — it holds
    /// `CAP_SYS_ADMIN` over the user namespace that owns that mount namespace,
    /// as `mount(2)` checks, probed with nothing mounted. Holding the capability
    /// in a user namespace of its own whose mount namespace is still the
    /// host's (`unshare -Urn`) is not enough, and clears the bit. In a user
    /// namespace that owns its mount namespace (`unshare -Urm`) the bit is set:
    /// a memory-backed `PROJECT` mounts there, while `MOUNT` of a block
    /// filesystem that user namespace may not mount still answers `DENIED`.
    pub const SYS_ADMIN: u32 = 1 << 0;
    /// `CAP_CHOWN` is held.
    pub const CHOWN: u32 = 1 << 1;
    /// The device ops (`NBD_ATTACH`, `NBD_DETACH`, `FLUSH`, `MKFS`, `FSCK`,
    /// `SIGNATURE`) run: the provider has a tool directory. A node in the
    /// `user` privilege mode that names none runs no device op, and each
    /// answers `DENIED`.
    pub const DEVICE_OPS: u32 = 1 << 2;
}

/// Mount a block device. `data = [dev_len:u16 LE][dir_len:u16 LE][fs_len:u8]
/// [flags:u8][dev][dir][fs]`: `dev` an absolute path resolving to a block
/// device beneath `/dev` (the device is mounted by its own name there, so
/// an alias swapped after the check reaches nothing else), `dir` relative
/// to the mount root (created when absent, parents included; the directory
/// itself is set to mode 0700), `fs` the filesystem type. Returns 0, or a
/// negative answer: `DENIED` without the privilege, `NO_DEVICE` for a source
/// that is no block device, `DENIED` for a network block device (or one
/// stacked on it) the node image does not declare a node volume, `INVALID`
/// for a source resolving outside `/dev` or a directory outside the root
/// (or reached through a symlink), `BUSY` for one holding a different mount;
/// `RETRY` while the mount runs or while the caller's jobs are all running.
/// A directory that already holds this device with the same access answers 0.
pub use super::super::super::registry::host_mount::MOUNT;
/// The mount root, written into `data`. Returns its length, or `NO_SPACE`
/// when `data` is too short.
pub use super::super::super::registry::host_mount::ROOT;
/// Unmount. `data = [dir]`, relative to the mount root. Returns 1 when it
/// unmounted, 0 when nothing was mounted there (also the answer to an
/// unmount whose earlier answer was dropped), or a negative answer (`BUSY`,
/// `DENIED`, `INVALID` for a path through a symlink) when it could not; `RETRY`
/// while the unmount runs or while the caller's jobs are all running.
///
/// What is unmounted is identified, not looked up: the directory's parent
/// is opened by the same walk as `MOUNT`'s and held; the mount at `dir` is
/// named by its mount id, read through that descriptor without following a
/// symlink; it must be mounted at exactly `dir` and be a mount `MOUNT` makes
/// — a block device's filesystem, `nodev` and `nosuid` — or the answer is
/// `BUSY` (a projection's memory filesystem is `REMOVE_TREE`'s); and the
/// unmount names `dir` through the held parent, refusing a symlink. The
/// unmount is strict: a volume still in use answers `BUSY`. A kernel that
/// reports no mount id answers `UNKNOWN_OP`. The directory holding `dir` must
/// not be one a workload can write: an entry renamed there between the
/// identification and the unmount is not seen.
pub use super::super::super::registry::host_mount::UMOUNT;

/// Give a directory tree under the mount root to a group. `data =
/// [dir_len:u16][dir][group:u32][policy:u8]`: every file, directory and
/// link inside `dir` (and `dir` itself) is group-owned by `group`; files get
/// group read and write, directories group read, write and search and the
/// setgid bit, so what the workload creates later inherits the group. A
/// mount point inside `dir` is left alone (its own volume); symlinks are
/// never followed. `dir` itself may be a mount point — the volume being
/// prepared. `policy` [`GT_ALWAYS`] walks the whole tree;
/// [`GT_ON_ROOT_MISMATCH`] does nothing when `dir` already has the group,
/// the setgid bit and group read, write and search. Returns 0, or a
/// negative answer (`NOT_FOUND`, `INVALID`, `DENIED`); `RETRY` while it runs, as
/// `MOUNT`.
pub use super::super::super::registry::host_mount::GROUP_TREE;
/// Project files into a directory under the mount root, replacing what an
/// earlier projection there put, atomically for a reader. `data =
/// [dir_len:u16][dir][group:u32][flags:u8][count:u16][entry]×count`, then
/// `[size:u64]` with [`P_SIZE`] only; entry
/// `[path_len:u16][path][mode:u16][data_len:u32][data]`, little-endian.
///
/// - `dir` is relative to the mount root, created when absent (mode 0755).
/// - `path` is relative to `dir`, `/`-separated, no empty, `.` or `..`
///   component, its first component not starting with `..`; two entries may
///   not name the same path.
/// - Layout: every entry is written into a fresh `..<timestamp>` directory;
///   a temporary link to it is renamed over `..data`; each top-level name
///   is a link `name → ..data/name`, made when new and removed when no entry
///   carries it any more; the previous timestamp directory is removed. A
///   reader that resolves `..data` once (opens it, then the files beneath)
///   sees one projection whole, never a mix of two.
/// - Read through the volume provider's `fs` (`dir` beneath a volume root),
///   `dir/name` resolves through `name`'s link and `..data`, both beneath
///   the root, to one projection's file: an open file is that projection's
///   whole, whatever swaps in after. A link that leaves the root (one that
///   climbs out, an absolute one, a magic link) is `DENIED` there.
/// - A file's `mode` is masked to `0o777`: no setuid, setgid or sticky bit
///   is ever written to one. Directories are `0o755`. With a `group` other
///   than [`NO_GROUP`], every file and directory is group-owned by it, group
///   read is added to each file, and each directory gets the setgid bit
///   (`0o2755`); with [`P_READ_ONLY`], `0o440` is added to every file's
///   mode.
/// - [`P_MEMORY`] mounts a memory filesystem (`nosuid,nodev`) at `dir` the
///   first time; later projections write into it. A different mount already
///   at `dir` is `BUSY`. The filesystem is bounded: it holds at most
///   `size` bytes ([`P_SIZE`]; less than the entries need is `NO_SPACE`), or
///   without one 64 MiB or what the entries need when that is more — at
///   most 1 GiB either way (`TOO_BIG`) — and as many files as the entries
///   need plus one per page of that size. While a later projection swaps in, the
///   bound is what the filesystem holds plus the new one's, and the new
///   one's again once the swap is done. Its pages are charged by the
///   kernel's memory accounting to whoever writes them: what `PROJECT`
///   writes to the volume provider's cgroup, what a workload writes into a writable
///   projection to the workload's. An orchestrator that bounds a
///   projection by a workload's memory quota states it as `size`.
/// - [`P_SIZE`] (with [`P_MEMORY`] only, else `INVALID`): `[size:u64]`
///   follows the last entry.
///
/// Returns 0, or a negative answer: `INVALID` (malformed, a path that climbs
/// out, a symlink on the way to `dir`), `EXISTS` (a top-level name already
/// in `dir` that is not the projection's own `..data` link), `DENIED` (a group the
/// provider may not give, a memory mount without `CAP_SYS_ADMIN`); `RETRY`
/// while it runs, as `MOUNT`.
pub use super::super::super::registry::host_mount::PROJECT;
/// Remove a directory tree under the mount root. `data = [dir]`, relative to
/// the root. The walk never follows a symlink (a link is removed, not what
/// it names) and never crosses into another mount: a memory filesystem a
/// `PROJECT` mounted inside (or at) `dir` is detached first, and any other
/// mount point inside answers `BUSY` with nothing removed — a mounted
/// volume is never deleted through this op. Each projection mount is opened
/// from the held parent directory without following a symlink, identified
/// by the mount id of that descriptor, and detached through the descriptor
/// itself only while that id is a projection's memory filesystem at exactly
/// that directory (else `BUSY`); what a process still holds open in it
/// stays readable to that process until it closes it. Returns 0 once the
/// tree is gone (also when there was none), or a negative answer (`BUSY`,
/// `INVALID` for a path through a symlink, `DENIED`); `RETRY` while it runs,
/// as `MOUNT`.
pub use super::super::super::registry::host_mount::REMOVE_TREE;

/// Make a directory under the mount root with an exact mode. `data =
/// [dir_len:u16][dir][mode:u16]`, little-endian: `dir` relative to the mount
/// root, created when absent (missing parents mode 0755), every component
/// reached without following a symlink; an existing directory is kept and
/// given the mode. `mode` is permission bits only (`0o000..=0o777`), set
/// exactly — the provider's umask does not apply — on the directory just
/// opened, never by a path looked up again; its owner and group are left as
/// they are. Returns 0, or a negative answer: `INVALID` (malformed, a mode with
/// a setuid, setgid or sticky bit or any bit above them, a path that climbs
/// out, a symlink on the way to or at `dir`), `NOT_DIRECTORY` (a component that is
/// not a directory), `DENIED` (a directory the provider may not change);
/// `RETRY` while it runs, as `MOUNT`.
pub use super::super::super::registry::host_mount::MKDIR_MODE;

// ─── Volume devices ──────────────────────────────────────────────────────
//
// What a volume's device needs before it is mounted and after: attaching
// this node's own export to a network block device, flushing and detaching
// it, reading whether a device holds a filesystem, making one and checking one. Each
// is a typed op the provider runs itself — never a command line a caller
// states — under the same device policy as `MOUNT`: a block device, and one
// this node serves itself only when the image declares it a node volume.
// Each answers off the caller's thread, as `MOUNT` (`RETRY` until the same
// request finds it done). `dev` is an absolute path, the rest of `data`
// after the fields named, resolving to a block device beneath `/dev`
// (`NO_DEVICE` for anything else, `INVALID` for a path that resolves outside
// `/dev`); the provider acts on that device's own name, as `MOUNT` does.

/// Write a block device's buffered blocks out and drop them. `data =
/// [dev]`, under `MOUNT`'s device policy. Returns the exit status (0
/// flushed), or a negative answer.
pub use super::super::super::registry::host_mount::FLUSH;
/// Check and repair, without asking, the filesystem on a device. `data =
/// [dev]`. Returns the check's exit status as `fsck(8)` states it (0 clean,
/// 1 errors corrected, 4 and above errors left or no check run), or a
/// negative answer.
pub use super::super::super::registry::host_mount::FSCK;
/// Make a filesystem on a device that holds none. `data =
/// [fs_len:u8][fs][dev]`: `fs` one of [`MKFS_TYPES`], made without
/// discarding the device first (a whole-device discard down a remote block
/// stack outlasts the device's I/O timeout). A device that already holds a
/// filesystem signature is `EXISTS`, never made over. Returns the make's
/// exit status (0 made), or a negative answer (`INVALID` for another type).
pub use super::super::super::registry::host_mount::MKFS;
/// Attach this node's own export to a network block device. `data =
/// [port:u16][block_size:u32][timeout_s:u16][dev]`: the export this node
/// serves on the loopback address at `port` (never another host's), the
/// device's block size (512, 1024, 2048 or 4096), and the I/O timeout in
/// seconds (1..=600; a server that stops answering fails the device's I/O
/// rather than holding it). `dev` must be a node volume the image declares.
/// Returns the attach's exit status (0 attached), or a negative answer:
/// `DENIED` for a device that is no declared node volume, `NO_DEVICE`,
/// `INVALID` for a malformed request.
pub use super::super::super::registry::host_mount::NBD_ATTACH;
/// Detach a network block device. `data = [dev]`, a declared node volume.
/// Returns the detach's exit status (0 detached), or a negative answer.
pub use super::super::super::registry::host_mount::NBD_DETACH;
/// Whether a device holds a filesystem signature. `data = [dev]`. Returns 1
/// when it does, 0 when it holds none `blkid` recognises, or a negative
/// answer (`IO_FAILED` when the device could not be read).
pub use super::super::super::registry::host_mount::SIGNATURE;

/// The filesystems [`MKFS`] makes.
pub const MKFS_TYPES: &[&str] = &["ext2", "ext3", "ext4", "xfs"];

/// `MOUNT` flag: mount read-only.
pub const F_RDONLY: u8 = 1 << 0;
/// `PROJECT` group meaning none: ownership is left as created.
pub const NO_GROUP: u32 = 0xFFFF_FFFF;
/// `PROJECT` flag: back `dir` with a memory filesystem.
pub const P_MEMORY: u8 = 1 << 0;
/// `PROJECT` flag: the projection is read-only (`0o440` added to modes).
pub const P_READ_ONLY: u8 = 1 << 1;
/// `PROJECT` flag: a `[size:u64]` bound on the memory filesystem follows the
/// entries (with [`P_MEMORY`] only).
pub const P_SIZE: u8 = 1 << 2;
/// `GROUP_TREE` policy: always walk the whole tree.
pub const GT_ALWAYS: u8 = 0;
/// `GROUP_TREE` policy: walk only when `dir` itself does not already match.
pub const GT_ON_ROOT_MISMATCH: u8 = 1;
