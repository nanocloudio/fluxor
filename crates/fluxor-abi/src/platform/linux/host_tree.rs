// Platform: linux workload root trees (contract class `host_tree`).
//
// Layer: platform/linux (host-specific). A directory tree built entry by
// entry, with owners, groups and modes, published whole and removed whole:
// a host-process workload's root, served by the Linux volume provider
// (`linux_volume`, a host provider of the graph) under the tree root its
// spawner names (`fluxor-linux --tree-root`), never by the runtime. Its
// ids are the sandbox's own (the workload provider mounts a root mapped
// through the sandbox's user namespace, so on-disk ids 0..65,535 are the
// sandbox's), which is why it lives with the host and not in the portable
// surface.
//
// What a workload root needs that `fs` deliberately does not carry: each
// entry's owner and group, its mode bits (setuid, setgid and sticky
// included), symbolic links, hard links, FIFOs and modification times.
// `fs` names no permission model; this contract is one, for one use:
// building a tree that the provider owns (an image's layers unpacked into a
// workload root), publishing it under its name in one step, and removing
// it. A provider serves it under a tree root of its own; a caller names a
// tree by one name beneath that root and never reaches anything else.
//
// ## A build
//
// `BEGIN(name)` mints a build. The build is made aside from `name` and is
// invisible under it until `COMMIT`; an earlier build of the name left
// unpublished (a crash, a closed handle) is discarded. Entries come with
// `ENTRY`, a file's bytes with `WRITE`, layers' deletions with `WHITEOUT`
// and `OPAQUE`, and `LAYER` ends a layer. `COMMIT` makes the tree durable
// and swaps it in under `name` whole (an earlier tree of the name is
// replaced and removed); `CLOSE` without `COMMIT` discards the build.
// `REMOVE(name)` removes a published tree and any build of it left behind.
//
// ## Names and paths
//
// A tree's name is one path component, not beginning with `.` (names
// beginning with `.` are the provider's own). An entry's path is relative
// to the tree's root, `/`-separated, every component non-empty and neither
// `.` nor `..`, no NUL, at most [`PATH_MAX`] bytes and [`DEPTH_MAX`]
// components; an empty path is the root itself (a DIR entry only). Paths
// are bytes, not text. A path's last component may not begin with `.wh.`
// (the prefix image layers reserve for whiteouts, which have ops of their
// own). Any other path is `INVALID`.
//
// The directories on the way to an entry are resolved inside the tree as a
// root directory resolves them: the tree's own symbolic links are followed,
// an absolute one from the tree's root, and nothing resolves outside it. An
// entry's own name is never followed: an entry replaces whatever is at its
// path (a directory meeting a directory keeps its contents and takes the
// new attributes). A directory on the way that does not exist is made,
// mode `0755`, owner and group 0.
//
// ## Owners
//
// An entry's `uid` and `gid` are written as given, below [`ID_MAX`]: the
// ids a workload sees inside its own sandbox. A larger one is `INVALID`. A
// mode is the permission bits with setuid, setgid and sticky (`0o7777`); a
// bit the provider cannot set is `DENIED`, never dropped. A directory's
// modification time is not kept.
//
// ## Answers
//
// As `fs`'s classes (`contracts/storage/fs.rs`): a result now; `RETRY` — nothing was
// taken, ask again; `IN_PROGRESS` — taken, ask again with the identical
// request (opcode, handle, `arg` **and `data`** bytes) and the answer to a
// later ask is the decision. Only `COMMIT` answers `IN_PROGRESS` (it waits
// on the device); every other op decides at once, a directory it replaces
// or removes being taken out of the tree by name at once and its storage
// reclaimed behind the call. A taken `COMMIT` completes even if its caller
// goes. `BUSY` from `BEGIN` or `REMOVE`: another build holds the name; ask
// again later.
//
// Records are little-endian.

/// Contract id and opcode class.
pub const CLASS: u16 = super::super::super::registry::host_tree::ID;

/// Start a build. `handle = -1`; `arg` in is the tree's name. Returns the
/// build, or `INVALID` (a name that is not one component, or begins with
/// `.`), `DENIED` (the provider's tree root is reachable by others than its
/// owner and group), `BUSY` (the name is held).
pub use super::super::super::registry::host_tree::BEGIN;
/// The provider's [`caps`] word. `arg` out is exactly 4 bytes.
pub use super::super::super::registry::host_tree::CAPS;
/// Release the build. Always releases; a build not committed is discarded.
pub use super::super::super::registry::host_tree::CLOSE;
/// Publish the build. `handle` = the build. `IN_PROGRESS` until decided; 0
/// when every byte of the tree is durable and the tree is under its name,
/// an earlier tree of the name replaced. The build is spent: every later op
/// on it but `CLOSE` is `INVALID`.
pub use super::super::super::registry::host_tree::COMMIT;
/// Add one entry. `handle` = the build; `data` in is one [`entry`] record.
/// A FILE stays open for its bytes until [`WRITE`] has given `size` of
/// them; another op on the build before then is `INVALID`. Returns 0 or a
/// negative answer: `INVALID` (a path or field outside the rules above),
/// `NOT_FOUND` (a hard link to nothing), `IS_DIRECTORY` (a hard link to a
/// directory), `NOT_DIRECTORY` (a path through something that is not a
/// directory), `DENIED` (an owner or mode bit the provider cannot give),
/// `TOO_BIG` (more entries in one layer than [`LAYER_ENTRIES_MAX`]).
pub use super::super::super::registry::host_tree::ENTRY;
/// The layer ends: what it named is forgotten. `handle` = the build.
pub use super::super::super::registry::host_tree::LAYER;
/// A layer hides everything lower beneath a directory. `handle` = the
/// build; `data` in is the directory's path. Every entry beneath it that
/// this layer did not name (as an entry, as a directory on the way to one,
/// or as a hard link's own name) is removed; a directory this layer named
/// is kept and entered. 0 also when the directory is not there.
pub use super::super::super::registry::host_tree::OPAQUE;
/// Remove a published tree and every build of it left behind. `handle =
/// -1`; `arg` in is the name. 0 when nothing is left under the name or its
/// build's (also when there was nothing); the storage is reclaimed behind
/// the call. `BUSY` while a build of the name is open.
pub use super::super::super::registry::host_tree::REMOVE;
/// A layer hides a lower layer's entry. `handle` = the build; `data` in is
/// the path. What it names is removed, unless this layer made it (a
/// whiteout hides lower layers only). 0 also when nothing is there.
pub use super::super::super::registry::host_tree::WHITEOUT;
/// The open FILE's next bytes. `handle` = the build; `data` in. Returns the
/// bytes taken (all of them unless the host wrote fewer); `RETRY` when none
/// could be; `INVALID` past the file's `size` or with no file open. At
/// `size` the file is given its owner, group, mode and time and closed.
pub use super::super::super::registry::host_tree::WRITE;

/// [`CAPS`] bits.
pub mod caps {
    /// Builds, entries of every kind, whiteouts, commit.
    pub const BUILD: u32 = 1 << 0;
    /// [`super::REMOVE`].
    pub const REMOVE: u32 = 1 << 1;
}

/// The ids an entry may carry are below this: a workload sandbox's ids.
pub const ID_MAX: u32 = 1 << 16;
/// The longest entry path, and the longest link target.
pub const PATH_MAX: usize = 4096;
/// The most components an entry path has.
pub const DEPTH_MAX: usize = 256;
/// The most entries one layer names (what `OPAQUE` and `WHITEOUT` tell
/// apart); past it `ENTRY` is `TOO_BIG`.
pub const LAYER_ENTRIES_MAX: usize = 1 << 22;

/// [`ENTRY`]'s record.
///
/// ```text
///   [kind: u8][mode: u16][uid: u32][gid: u32][mtime: i64][size: u64]
///   [path_len: u16][path][link_len: u16][link]
/// ```
///
/// `size` for a FILE only (0 otherwise); `link` a SYMLINK's target (bytes,
/// never resolved by the provider) or a HARDLINK's existing path (the
/// rules of paths); empty otherwise.
pub mod entry {
    /// A regular file; its bytes follow by `WRITE`.
    pub const FILE: u8 = 1;
    /// A directory.
    pub const DIR: u8 = 2;
    /// A symbolic link.
    pub const SYMLINK: u8 = 3;
    /// A second name for an existing file of the tree.
    pub const HARDLINK: u8 = 4;
    /// A FIFO.
    pub const FIFO: u8 = 5;
    /// A directory made when nothing is at the path, and anything that is
    /// there left as it is: a mount point the tree must have.
    pub const DIR_KEEP: u8 = 6;

    /// Bytes before the path.
    pub const HEAD: usize = 1 + 2 + 4 + 4 + 8 + 8;
    /// The longest record.
    pub const MAX: usize = HEAD + 2 + super::PATH_MAX + 2 + super::PATH_MAX;

    /// One entry.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Entry<'a> {
        pub kind: u8,
        pub mode: u16,
        pub uid: u32,
        pub gid: u32,
        pub mtime: i64,
        pub size: u64,
        pub path: &'a [u8],
        pub link: &'a [u8],
    }

    impl Entry<'_> {
        /// Write the record into `out`; its length, or `None` when it does
        /// not fit or a name is past [`super::PATH_MAX`].
        pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
            if self.path.len() > super::PATH_MAX || self.link.len() > super::PATH_MAX {
                return None;
            }
            let n = HEAD + 2 + self.path.len() + 2 + self.link.len();
            let o = out.get_mut(..n)?;
            o[0] = self.kind;
            o[1..3].copy_from_slice(&self.mode.to_le_bytes());
            o[3..7].copy_from_slice(&self.uid.to_le_bytes());
            o[7..11].copy_from_slice(&self.gid.to_le_bytes());
            o[11..19].copy_from_slice(&self.mtime.to_le_bytes());
            o[19..27].copy_from_slice(&self.size.to_le_bytes());
            let mut at = HEAD;
            for name in [self.path, self.link] {
                o[at..at + 2].copy_from_slice(&(name.len() as u16).to_le_bytes());
                at += 2;
                o[at..at + name.len()].copy_from_slice(name);
                at += name.len();
            }
            Some(n)
        }
    }

    /// Read a record that is exactly `b`.
    pub fn decode(b: &[u8]) -> Option<Entry<'_>> {
        let head = b.get(..HEAD)?;
        let le16 = |x: &[u8]| u16::from_le_bytes([x[0], x[1]]);
        let le32 = |x: &[u8]| u32::from_le_bytes([x[0], x[1], x[2], x[3]]);
        let le64 = |x: &[u8]| {
            let mut a = [0u8; 8];
            a.copy_from_slice(&x[..8]);
            u64::from_le_bytes(a)
        };
        let pl = usize::from(le16(b.get(HEAD..HEAD + 2)?));
        let path = b.get(HEAD + 2..HEAD + 2 + pl)?;
        let at = HEAD + 2 + pl;
        let ll = usize::from(le16(b.get(at..at + 2)?));
        let link = b.get(at + 2..at + 2 + ll)?;
        if at + 2 + ll != b.len() {
            return None;
        }
        Some(Entry {
            kind: head[0],
            mode: le16(&head[1..3]),
            uid: le32(&head[3..7]),
            gid: le32(&head[7..11]),
            mtime: le64(&head[11..19]) as i64,
            size: le64(&head[19..27]),
            path,
            link,
        })
    }
}
