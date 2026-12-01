//! `host_tree` under the tree root: workload roots built entry by entry
//! with their owners, groups and modes, published whole, removed whole.
//!
//! # Where
//!
//! Every tree is a directory directly beneath the tree root (the spawner's
//! `tree_root`), named by one component that does not begin with `.`. A
//! build of `<name>` is made in `.<name>.build` and swapped in at `COMMIT`.
//! Whatever leaves a tree — a replaced or whited-out directory, a discarded
//! build, a removed or replaced tree — is renamed at once to
//! `.<name>.trash-<n>` beside it and removed behind the call by the trash
//! thread, so no call waits on a removal. At start, every `.…build` and
//! `.…trash-…` the tree root holds (a crash's leftovers) is queued for
//! removal.
//!
//! # Resolution
//!
//! The directories on the way to an entry are resolved from the build's
//! root with `openat2(RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS |
//! RESOLVE_NO_XDEV)`: the tree's own symbolic links are followed as its
//! root would follow them, never out of it. The entry's own name is never
//! followed: every change is made through its parent's descriptor by name.
//!
//! # Confinement
//!
//! The server runs on a thread of its own that keeps `file_authority`'s
//! capabilities and `CAP_FSETID` (a setgid bit on a file whose group the
//! provider is not in is otherwise dropped by the host), and confines itself
//! to the tree root with Landlock where the host has it. The trash thread
//! and the commit jobs are started from it and inherit both.

use std::collections::HashSet;
use std::ffi::{CStr, CString};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::{mpsc, Arc, OnceLock};
use std::time::Duration;

use fluxor_abi::platform::linux::host_tree::{self as st, entry};

use crate::answer;
use crate::files::{Answer, Caller, Reply, Request};

/// Builds open at once, over every caller.
pub const MAX_BUILDS: usize = 16;

/// Directories a removal holds open at once; a deeper directory is moved up
/// beside the removal's top and removed from there.
pub const WALK_DEPTH: usize = 64;

/// Names a removal lists at a time.
const LIST_CHUNK: usize = 256;

/// The capabilities the tree server keeps on its thread.
const KEEP_CAPS: &[u32] = &[
    fluxor_host_lane::privilege::cap::DAC_OVERRIDE,
    fluxor_host_lane::privilege::cap::FOWNER,
    fluxor_host_lane::privilege::cap::CHOWN,
    fluxor_host_lane::privilege::cap::FSETID,
];

fn last_errno() -> i32 {
    fluxor_host_lane::answer::last_answer()
}

fn rc(r: libc::c_int) -> Result<(), i32> {
    if r < 0 {
        Err(last_errno())
    } else {
        Ok(())
    }
}

fn own(fd: libc::c_int) -> Result<OwnedFd, i32> {
    if fd < 0 {
        return Err(last_errno());
    }
    // SAFETY: a descriptor just returned by the host, owned by nobody else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn c(b: &[u8]) -> Result<CString, i32> {
    CString::new(b).map_err(|_| answer::INVALID)
}

fn lstat_at(dir: &OwnedFd, name: &CStr) -> Result<Option<libc::stat>, i32> {
    let mut s = core::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `dir` open, `name` NUL-terminated; `s` written on success.
    let r = unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            name.as_ptr(),
            s.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if r == 0 {
        // SAFETY: fstatat succeeded.
        return Ok(Some(unsafe { s.assume_init() }));
    }
    match last_errno() {
        e if e == answer::NOT_FOUND => Ok(None),
        e => Err(e),
    }
}

fn fstat(fd: &OwnedFd) -> Result<libc::stat, i32> {
    let mut s = core::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `fd` open; `s` written on success.
    rc(unsafe { libc::fstat(fd.as_raw_fd(), s.as_mut_ptr()) })?;
    // SAFETY: fstat succeeded.
    Ok(unsafe { s.assume_init() })
}

fn is_dir(s: &libc::stat) -> bool {
    s.st_mode & libc::S_IFMT == libc::S_IFDIR
}

/// `openat2` from `dir` with `resolve`.
fn openat2(dir: &OwnedFd, rel: &CStr, flags: i32, resolve: u64) -> Result<OwnedFd, i32> {
    // SAFETY: open_how is plain integers; all-zero is its empty value.
    let mut how: libc::open_how = unsafe { core::mem::zeroed() };
    how.flags = (flags | libc::O_CLOEXEC) as u64;
    how.resolve = resolve;
    // SAFETY: `how` live for its size; `rel` NUL-terminated; `dir` open.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dir.as_raw_fd(),
            rel.as_ptr(),
            &how as *const libc::open_how,
            core::mem::size_of::<libc::open_how>(),
        )
    };
    own(fd as i32)
}

/// Resolved inside a tree as its root resolves it.
const IN_TREE: u64 = libc::RESOLVE_IN_ROOT | libc::RESOLVE_NO_MAGICLINKS | libc::RESOLVE_NO_XDEV;
/// Below a directory, following nothing.
const BENEATH: u64 = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_XDEV;

/// The directory `name` in `dir`, opened without following a link or
/// crossing a mount. `Ok(None)`: it is not a directory there.
fn open_dir(dir: &OwnedFd, name: &CStr) -> Result<Option<OwnedFd>, i32> {
    match openat2(dir, name, libc::O_RDONLY | libc::O_DIRECTORY, BENEATH) {
        Ok(fd) => Ok(Some(fd)),
        Err(e) if e == answer::NOT_DIRECTORY || e == answer::NOT_FOUND => Ok(None),
        Err(e) => Err(e),
    }
}

/// 64-bit FNV-1a of a path: how a layer remembers what it named.
fn path_hash(p: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in p {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// An entry path's components, checked: `INVALID` for an empty, `.`,
/// `..` or NUL-holding component, a path past `PATH_MAX` or `DEPTH_MAX`.
/// An empty path is the root (no components).
fn components(p: &[u8]) -> Result<Vec<&[u8]>, i32> {
    if p.len() > st::PATH_MAX {
        return Err(answer::INVALID);
    }
    if p.is_empty() {
        return Ok(Vec::new());
    }
    let comps: Vec<&[u8]> = p.split(|&b| b == b'/').collect();
    if comps.len() > st::DEPTH_MAX
        || comps
            .iter()
            .any(|c| c.is_empty() || *c == b"." || *c == b".." || c.contains(&0))
    {
        return Err(answer::INVALID);
    }
    Ok(comps)
}

/// A tree's name: one component, not beginning with `.`.
fn tree_name(n: &[u8]) -> Result<CString, i32> {
    if n.is_empty() || n.len() > 200 || n[0] == b'.' || n.contains(&b'/') || n.contains(&0) {
        return Err(answer::INVALID);
    }
    c(n)
}

fn dotted(name: &CStr, suffix: &str) -> CString {
    let mut v = vec![b'.'];
    v.extend_from_slice(name.to_bytes());
    v.extend_from_slice(suffix.as_bytes());
    CString::new(v).expect("a tree name holds no NUL")
}

/// Give `fd` its owner, group and exact mode, read back: a bit the host
/// dropped is `DENIED`.
fn own_and_mode(fd: &OwnedFd, uid: u32, gid: u32, mode: u16) -> Result<(), i32> {
    // SAFETY: `fd` open.
    rc(unsafe { libc::fchown(fd.as_raw_fd(), uid, gid) })?;
    // SAFETY: `fd` open.
    rc(unsafe { libc::fchmod(fd.as_raw_fd(), libc::mode_t::from(mode)) })?;
    let s = fstat(fd)?;
    if s.st_mode & 0o7777 != u32::from(mode) {
        return Err(answer::DENIED);
    }
    Ok(())
}

fn times(mtime: i64) -> [libc::timespec; 2] {
    [
        libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_OMIT,
        },
        libc::timespec {
            tv_sec: mtime as libc::time_t,
            tv_nsec: 0,
        },
    ]
}

// ── Removal ─────────────────────────────────────────────────────────────

/// Up to `LIST_CHUNK` names in `dir` (no `.`/`..`), from its start.
fn list(dir: &OwnedFd) -> Result<Vec<CString>, i32> {
    // SAFETY: duplicating an open descriptor; the copy is the stream's.
    let dup = own(unsafe { libc::fcntl(dir.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) })?;
    let raw = std::os::fd::IntoRawFd::into_raw_fd(dup);
    // SAFETY: `raw` is an open directory descriptor, owned by the stream.
    let d = unsafe { libc::fdopendir(raw) };
    if d.is_null() {
        let e = last_errno();
        // SAFETY: the stream did not take it.
        unsafe { libc::close(raw) };
        return Err(e);
    }
    // SAFETY: `d` is an open stream; rewound to the start.
    unsafe { libc::rewinddir(d) };
    let mut out = Vec::new();
    while out.len() < LIST_CHUNK {
        // SAFETY: `d` is an open stream.
        let ent = unsafe { libc::readdir(d) };
        if ent.is_null() {
            break;
        }
        // SAFETY: readdir's entry holds a NUL-terminated name.
        let n = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
        if n.to_bytes() != b"." && n.to_bytes() != b".." {
            out.push(n.to_owned());
        }
    }
    // SAFETY: closes the stream and its descriptor.
    unsafe { libc::closedir(d) };
    Ok(out)
}

/// Call `f` with every name in `dir` (no `.`/`..`), in one pass of its
/// listing, read as it goes.
fn each_name(dir: &OwnedFd, mut f: impl FnMut(&CStr) -> Result<(), i32>) -> Result<(), i32> {
    // SAFETY: duplicating an open descriptor; the copy is the stream's.
    let dup = own(unsafe { libc::fcntl(dir.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) })?;
    let raw = std::os::fd::IntoRawFd::into_raw_fd(dup);
    // SAFETY: `raw` is an open directory descriptor, owned by the stream.
    let d = unsafe { libc::fdopendir(raw) };
    if d.is_null() {
        let e = last_errno();
        // SAFETY: the stream did not take it.
        unsafe { libc::close(raw) };
        return Err(e);
    }
    // SAFETY: `d` is an open stream; rewound to the start.
    unsafe { libc::rewinddir(d) };
    let mut r = Ok(());
    loop {
        // SAFETY: `d` is an open stream.
        let ent = unsafe { libc::readdir(d) };
        if ent.is_null() {
            break;
        }
        // SAFETY: readdir's entry holds a NUL-terminated name, copied out
        // before the stream moves.
        let n = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) }.to_owned();
        if n.to_bytes() == b"." || n.to_bytes() == b".." {
            continue;
        }
        r = f(&n);
        if r.is_err() {
            break;
        }
    }
    // SAFETY: closes the stream and its descriptor.
    unsafe { libc::closedir(d) };
    r
}

static MOVED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Remove `name` in `root` and everything beneath it: no link followed, no
/// mount crossed (`BUSY`), at most [`WALK_DEPTH`] directories open, the
/// listings read [`LIST_CHUNK`] names at a time.
pub fn remove_tree(root: &OwnedFd, name: &CStr) -> Result<(), i32> {
    let Some(s) = lstat_at(root, name)? else {
        return Ok(());
    };
    if !is_dir(&s) {
        // SAFETY: `root` open, `name` NUL-terminated.
        return rc(unsafe { libc::unlinkat(root.as_raw_fd(), name.as_ptr(), 0) });
    }
    let top = match open_dir(root, name) {
        Ok(Some(t)) => t,
        Ok(None) => return Ok(()),
        Err(e) if e == answer::CROSS_DEVICE => return Err(answer::BUSY),
        Err(e) => return Err(e),
    };
    // Each frame: a directory and its name in the frame below.
    let mut stack: Vec<(OwnedFd, CString)> = Vec::new();
    loop {
        let cur = stack.last().map_or(&top, |(fd, _)| fd);
        let names = list(cur)?;
        let mut descended = false;
        for n in &names {
            let Some(s) = lstat_at(cur, n)? else {
                continue;
            };
            if !is_dir(&s) {
                // SAFETY: `cur` open, `n` NUL-terminated.
                rc(unsafe { libc::unlinkat(cur.as_raw_fd(), n.as_ptr(), 0) })?;
                continue;
            }
            if stack.len() + 1 >= WALK_DEPTH {
                // Too deep to hold open: moved up beside the top, removed
                // from there on a later pass of the top.
                let k = MOVED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let up = c(format!(".up-{k}").as_bytes())?;
                // SAFETY: both directories open, both names NUL-terminated.
                rc(unsafe {
                    libc::renameat(cur.as_raw_fd(), n.as_ptr(), top.as_raw_fd(), up.as_ptr())
                })?;
                continue;
            }
            match open_dir(cur, n) {
                Ok(Some(sub)) => {
                    stack.push((sub, n.clone()));
                    descended = true;
                    break;
                }
                Ok(None) => {}
                Err(e) if e == answer::CROSS_DEVICE => return Err(answer::BUSY),
                Err(e) => return Err(e),
            }
        }
        if descended || names.len() == LIST_CHUNK {
            continue;
        }
        // `cur` is empty.
        match stack.pop() {
            Some((fd, n)) => {
                drop(fd);
                let parent = stack.last().map_or(&top, |(fd, _)| fd);
                // SAFETY: `parent` open, `n` NUL-terminated.
                rc(unsafe { libc::unlinkat(parent.as_raw_fd(), n.as_ptr(), libc::AT_REMOVEDIR) })?;
            }
            None => {
                drop(top);
                // SAFETY: `root` open, `name` NUL-terminated.
                return rc(unsafe {
                    libc::unlinkat(root.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR)
                });
            }
        }
    }
}

/// What leaves the trees is renamed here and removed by one thread, in
/// order.
#[derive(Clone)]
struct Trash {
    to: mpsc::Sender<CString>,
    /// Removals queued and not yet done.
    pending: Arc<std::sync::atomic::AtomicUsize>,
}

impl Trash {
    fn start(root: &OwnedFd) -> Result<Trash, String> {
        // SAFETY: duplicating an open descriptor for the thread.
        let root = own(unsafe { libc::fcntl(root.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) })
            .map_err(|e| format!("the tree root's descriptor: answer {e}"))?;
        let (to, from) = mpsc::channel::<CString>();
        let pending = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let left = pending.clone();
        std::thread::Builder::new()
            .name("volume-trash".into())
            .spawn(move || {
                for n in from {
                    if let Err(e) = remove_tree(&root, &n) {
                        log::warn!(
                            "[volume] trash {} not removed: answer {e}; it is retried at the \
                             next start",
                            n.to_string_lossy()
                        );
                    }
                    left.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
                }
            })
            .map_err(|e| format!("the trash thread: {e}"))?;
        Ok(Trash { to, pending })
    }

    fn queue(&self, name: CString) {
        self.pending
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        if self.to.send(name).is_err() {
            self.pending
                .fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        }
    }
}

static TRASHED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Rename `leaf` in `dir` to a fresh trash name of tree `name` in `root`
/// and queue it. Nothing there: done.
fn to_trash(
    trash: &Trash,
    root: &OwnedFd,
    dir: &OwnedFd,
    leaf: &CStr,
    name: &CStr,
) -> Result<(), i32> {
    loop {
        let k = TRASHED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let t = dotted(name, &format!(".trash-{}-{k}", std::process::id()));
        // SAFETY: both directories open, both names NUL-terminated.
        let r = unsafe {
            libc::renameat2(
                dir.as_raw_fd(),
                leaf.as_ptr(),
                root.as_raw_fd(),
                t.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        if r == 0 {
            trash.queue(t);
            return Ok(());
        }
        match last_errno() {
            e if e == answer::EXISTS => continue,
            e if e == answer::NOT_FOUND => return Ok(()),
            e => return Err(e),
        }
    }
}

// ── Builds ──────────────────────────────────────────────────────────────

/// A FILE entry waiting for its bytes.
struct OpenFile {
    fd: OwnedFd,
    left: u64,
    uid: u32,
    gid: u32,
    mode: u16,
    mtime: i64,
}

/// A commit running behind the call: its answer once decided.
type Job = Arc<OnceLock<i32>>;

struct Build {
    caller: Option<Caller>,
    name: CString,
    dir: OwnedFd,
    file: Option<OpenFile>,
    /// Paths this layer named, and the directories it named something in.
    named: HashSet<u64>,
    parents: HashSet<u64>,
    /// A layer gave the root its attributes.
    root_set: bool,
    commit: Option<Job>,
    spent: bool,
    /// The commit decided 0: the build is the tree now.
    published: bool,
}

/// The tree server's state.
pub struct Trees {
    root: OwnedFd,
    builds: Vec<Option<Build>>,
    trash: Trash,
}

/// How a path's last name is reached: its parent, and the name.
struct Place {
    parent: OwnedFd,
    leaf: CString,
}

impl Trees {
    /// The server of the tree root `root`; `Err` names what failed.
    pub fn open(root: &Path) -> Result<Trees, String> {
        let p = CString::new(root.as_os_str().as_bytes())
            .map_err(|_| format!("tree root {} holds a NUL", root.display()))?;
        // SAFETY: a NUL-terminated path.
        let fd = own(unsafe {
            libc::open(
                p.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        })
        .map_err(|e| format!("tree root {}: answer {e}", root.display()))?;
        let trash = Trash::start(&fd)?;
        Ok(Trees {
            root: fd,
            builds: (0..MAX_BUILDS).map(|_| None).collect(),
            trash,
        })
    }

    /// Queue every leftover build and trash the tree root holds.
    pub fn sweep(&self) -> Result<usize, i32> {
        let mut n = 0;
        let mut seen = HashSet::new();
        loop {
            let names = list(&self.root)?;
            let mut more = false;
            for name in names {
                let b = name.to_bytes();
                let leftover = b.first() == Some(&b'.')
                    && (b.ends_with(b".build") || b.windows(7).any(|w| w == b".trash-"));
                if leftover && seen.insert(name.clone()) {
                    self.trash.queue(name);
                    n += 1;
                    more = true;
                }
            }
            if !more {
                return Ok(n);
            }
        }
    }

    /// Removals queued and not yet done.
    pub fn trash_pending(&self) -> usize {
        self.trash
            .pending
            .load(std::sync::atomic::Ordering::Acquire)
    }

    pub fn root_fd(&self) -> &OwnedFd {
        &self.root
    }

    /// Whether the tree root's filesystem is mounted `nosuid`.
    pub fn nosuid(&self) -> bool {
        let mut s = core::mem::MaybeUninit::<libc::statvfs>::uninit();
        // SAFETY: `root` open; `s` written on success.
        let r = unsafe { libc::fstatvfs(self.root.as_raw_fd(), s.as_mut_ptr()) };
        // SAFETY: fstatvfs succeeded when r is 0.
        r == 0 && unsafe { s.assume_init() }.f_flag & libc::ST_NOSUID != 0
    }

    fn held(&self, name: &CStr) -> bool {
        self.builds
            .iter()
            .flatten()
            .any(|b| b.name.as_c_str() == name)
    }

    fn build(&mut self, handle: i32, caller: Caller) -> Result<&mut Build, i32> {
        let i = usize::try_from(handle).map_err(|_| answer::BAD_HANDLE)?;
        match self.builds.get_mut(i) {
            Some(Some(b)) if b.caller == Some(caller) => Ok(b),
            _ => Err(answer::BAD_HANDLE),
        }
    }

    /// Answer `opcode` for `caller`.
    pub fn call(
        &mut self,
        caller: Caller,
        opcode: u32,
        handle: i32,
        arg: &mut [u8],
        data: &[u8],
    ) -> Answer {
        self.reap();
        let r = match opcode {
            st::CAPS => {
                if arg.len() < 4 {
                    return Answer::rc(answer::INVALID);
                }
                arg[..4].copy_from_slice(&(st::caps::BUILD | st::caps::REMOVE).to_le_bytes());
                return Answer {
                    rc: 0,
                    out_len: 4,
                    data_len: 0,
                };
            }
            st::BEGIN => self.begin(caller, arg),
            st::REMOVE => self.remove(arg),
            st::ENTRY => self.with_build(handle, caller, |t, b| t.entry(b, data)),
            st::WRITE => self.with_build(handle, caller, |_, b| write(b, data)),
            st::WHITEOUT => self.with_build(handle, caller, |t, b| t.whiteout(b, data)),
            st::OPAQUE => self.with_build(handle, caller, |t, b| t.opaque(b, data)),
            st::LAYER => self.with_build(handle, caller, |_, b| {
                if b.file.is_some() {
                    return Err(answer::INVALID);
                }
                b.named.clear();
                b.parents.clear();
                Ok(0)
            }),
            st::COMMIT => self.commit(handle, caller),
            st::CLOSE => self.close(handle, caller),
            _ => Err(answer::UNKNOWN_OP),
        };
        let rc = r.unwrap_or_else(|e| e);
        if rc < 0 && rc != answer::IN_PROGRESS && rc != answer::RETRY {
            log::debug!("[volume] host_tree op {opcode:#06x} answered {rc}");
        }
        Answer::rc(rc)
    }

    fn with_build(
        &mut self,
        handle: i32,
        caller: Caller,
        f: impl FnOnce(&Trees, &mut Build) -> Result<i32, i32>,
    ) -> Result<i32, i32> {
        let i = usize::try_from(handle).map_err(|_| answer::BAD_HANDLE)?;
        let mut b = match self.builds.get_mut(i).and_then(Option::take) {
            Some(b) if b.caller == Some(caller) => b,
            Some(b) => {
                self.builds[i] = Some(b);
                return Err(answer::BAD_HANDLE);
            }
            None => return Err(answer::BAD_HANDLE),
        };
        let r = if b.spent || b.commit.is_some() {
            Err(answer::INVALID)
        } else {
            f(self, &mut b)
        };
        self.builds[i] = Some(b);
        r
    }

    fn begin(&mut self, caller: Caller, arg: &[u8]) -> Result<i32, i32> {
        let name = tree_name(arg)?;
        let rs = fstat(&self.root)?;
        if rs.st_mode & 0o007 != 0 {
            return Err(answer::DENIED);
        }
        if self.held(&name) {
            return Err(answer::BUSY);
        }
        let slot = self
            .builds
            .iter()
            .position(Option::is_none)
            .ok_or(answer::TOO_MANY_OPEN)?;
        let build = dotted(&name, ".build");
        to_trash(&self.trash, &self.root, &self.root, &build, &name)?;
        // SAFETY: `root` open, `build` NUL-terminated.
        rc(unsafe { libc::mkdirat(self.root.as_raw_fd(), build.as_ptr(), 0o700) })?;
        let dir = open_dir(&self.root, &build)?.ok_or(answer::IO_FAILED)?;
        // SAFETY: an open directory.
        rc(unsafe { libc::fsync(self.root.as_raw_fd()) })?;
        self.builds[slot] = Some(Build {
            caller: Some(caller),
            name,
            dir,
            file: None,
            named: HashSet::new(),
            parents: HashSet::new(),
            root_set: false,
            commit: None,
            spent: false,
            published: false,
        });
        Ok(slot as i32)
    }

    fn remove(&mut self, arg: &[u8]) -> Result<i32, i32> {
        let name = tree_name(arg)?;
        if self.held(&name) {
            return Err(answer::BUSY);
        }
        to_trash(&self.trash, &self.root, &self.root, &name, &name)?;
        to_trash(
            &self.trash,
            &self.root,
            &self.root,
            &dotted(&name, ".build"),
            &name,
        )?;
        // SAFETY: an open directory.
        rc(unsafe { libc::fsync(self.root.as_raw_fd()) })?;
        Ok(0)
    }

    /// The directory holding the last component of `comps` in build `b`,
    /// made where missing (`0755`, owner and group 0, named in this layer)
    /// when `make`; `Ok(None)` when one is missing and not made.
    fn parent_of(
        &self,
        b: &mut Build,
        comps: &[&[u8]],
        make: bool,
    ) -> Result<Option<OwnedFd>, i32> {
        let mut cur = openat2(&b.dir, c".", libc::O_PATH | libc::O_DIRECTORY, IN_TREE)?;
        let mut prefix: Vec<u8> = Vec::new();
        for comp in &comps[..comps.len().saturating_sub(1)] {
            if !prefix.is_empty() {
                prefix.push(b'/');
            }
            prefix.extend_from_slice(comp);
            let cp = c(&prefix)?;
            match openat2(&b.dir, &cp, libc::O_PATH | libc::O_DIRECTORY, IN_TREE) {
                Ok(fd) => cur = fd,
                Err(e) if e == answer::NOT_FOUND && make => {
                    let leaf = c(comp)?;
                    // SAFETY: `cur` open, `leaf` NUL-terminated.
                    rc(unsafe { libc::mkdirat(cur.as_raw_fd(), leaf.as_ptr(), 0o700) })?;
                    let made = open_dir(&cur, &leaf)?.ok_or(answer::IO_FAILED)?;
                    own_and_mode(&made, 0, 0, 0o755)?;
                    note(b, &prefix)?;
                    cur = made;
                }
                Err(e) if e == answer::NOT_FOUND => return Ok(None),
                Err(e) => return Err(e),
            }
        }
        Ok(Some(cur))
    }

    fn place(&self, b: &mut Build, path: &[u8], make: bool) -> Result<Option<Place>, i32> {
        let comps = components(path)?;
        let Some(last) = comps.last() else {
            return Err(answer::INVALID);
        };
        let leaf = c(last)?;
        Ok(self
            .parent_of(b, &comps, make)?
            .map(|parent| Place { parent, leaf }))
    }

    /// Clear the way for a new entry at `p`: a directory is moved to the
    /// trash, anything else unlinked. With `keep_dir`, a directory stays.
    fn clear(&self, b: &Build, p: &Place, keep_dir: bool) -> Result<bool, i32> {
        let Some(s) = lstat_at(&p.parent, &p.leaf)? else {
            return Ok(false);
        };
        if is_dir(&s) {
            if keep_dir {
                return Ok(true);
            }
            to_trash(&self.trash, &self.root, &p.parent, &p.leaf, &b.name)?;
        } else {
            // SAFETY: `parent` open, `leaf` NUL-terminated.
            rc(unsafe { libc::unlinkat(p.parent.as_raw_fd(), p.leaf.as_ptr(), 0) })?;
        }
        Ok(false)
    }

    fn entry(&self, b: &mut Build, data: &[u8]) -> Result<i32, i32> {
        if b.file.is_some() {
            return Err(answer::INVALID);
        }
        let e = entry::decode(data).ok_or(answer::INVALID)?;
        if e.mode > 0o7777 || e.uid >= st::ID_MAX || e.gid >= st::ID_MAX {
            return Err(answer::INVALID);
        }
        if e.kind != entry::FILE && e.size != 0 {
            return Err(answer::INVALID);
        }
        let comps = components(e.path)?;
        if comps.last().is_some_and(|l| l.starts_with(b".wh.")) {
            return Err(answer::INVALID);
        }
        if comps.is_empty() {
            return match e.kind {
                entry::DIR => {
                    let root = open_dir(&b.dir, c".")?.ok_or(answer::IO_FAILED)?;
                    own_and_mode(&root, e.uid, e.gid, e.mode)?;
                    b.root_set = true;
                    Ok(0)
                }
                entry::DIR_KEEP => Ok(0),
                _ => Err(answer::INVALID),
            };
        }
        let link_ok = match e.kind {
            entry::SYMLINK => !e.link.is_empty() && !e.link.contains(&0),
            entry::HARDLINK => components(e.link).is_ok_and(|l| !l.is_empty()),
            entry::FILE | entry::DIR | entry::FIFO | entry::DIR_KEEP => e.link.is_empty(),
            _ => false,
        };
        if !link_ok {
            return Err(answer::INVALID);
        }
        let p = self.place(b, e.path, true)?.ok_or(answer::IO_FAILED)?;
        let keep = matches!(e.kind, entry::DIR | entry::DIR_KEEP);
        if e.kind == entry::DIR_KEEP && lstat_at(&p.parent, &p.leaf)?.is_some() {
            note(b, e.path)?;
            return Ok(0);
        }
        let dir_there = self.clear(b, &p, keep)?;
        let (pfd, leaf) = (p.parent.as_raw_fd(), p.leaf.as_ptr());
        match e.kind {
            entry::FILE => {
                // SAFETY: `pfd` open, `leaf` NUL-terminated.
                let fd = own(unsafe {
                    libc::openat(
                        pfd,
                        leaf,
                        libc::O_WRONLY
                            | libc::O_CREAT
                            | libc::O_EXCL
                            | libc::O_NOFOLLOW
                            | libc::O_CLOEXEC,
                        0o600 as libc::c_uint,
                    )
                })?;
                let f = OpenFile {
                    fd,
                    left: e.size,
                    uid: e.uid,
                    gid: e.gid,
                    mode: e.mode,
                    mtime: e.mtime,
                };
                note(b, e.path)?;
                if f.left == 0 {
                    finish(f)?;
                } else {
                    b.file = Some(f);
                }
            }
            entry::DIR | entry::DIR_KEEP => {
                if !dir_there {
                    // SAFETY: as above.
                    rc(unsafe { libc::mkdirat(pfd, leaf, 0o700) })?;
                }
                let d = open_dir(&p.parent, &p.leaf)?.ok_or(answer::IO_FAILED)?;
                own_and_mode(&d, e.uid, e.gid, e.mode)?;
                note(b, e.path)?;
            }
            entry::SYMLINK => {
                let t = c(e.link)?;
                // SAFETY: `t` and `leaf` NUL-terminated, `pfd` open.
                rc(unsafe { libc::symlinkat(t.as_ptr(), pfd, leaf) })?;
                // SAFETY: as above; the link itself, never its target.
                rc(unsafe { libc::fchownat(pfd, leaf, e.uid, e.gid, libc::AT_SYMLINK_NOFOLLOW) })?;
                let ts = times(e.mtime);
                // SAFETY: as above; `ts` live for the call.
                rc(unsafe { libc::utimensat(pfd, leaf, ts.as_ptr(), libc::AT_SYMLINK_NOFOLLOW) })?;
                note(b, e.path)?;
            }
            entry::HARDLINK => {
                let t = self.place(b, e.link, false)?.ok_or(answer::NOT_FOUND)?;
                match lstat_at(&t.parent, &t.leaf)? {
                    None => return Err(answer::NOT_FOUND),
                    Some(s) if is_dir(&s) => return Err(answer::IS_DIRECTORY),
                    Some(_) => {}
                }
                // SAFETY: both directories open, both names NUL-terminated;
                // flags 0: a link at the target is linked, not followed.
                rc(unsafe { libc::linkat(t.parent.as_raw_fd(), t.leaf.as_ptr(), pfd, leaf, 0) })?;
                note(b, e.path)?;
            }
            entry::FIFO => {
                // SAFETY: as above.
                rc(unsafe { libc::mknodat(pfd, leaf, libc::S_IFIFO | 0o600, 0) })?;
                // Owner, then mode (a change of owner clears setgid), by the
                // name just made: nothing but this thread writes a build.
                // SAFETY: as above.
                rc(unsafe { libc::fchownat(pfd, leaf, e.uid, e.gid, libc::AT_SYMLINK_NOFOLLOW) })?;
                // SAFETY: as above.
                rc(unsafe { libc::fchmodat(pfd, leaf, libc::mode_t::from(e.mode), 0) })?;
                let ts = times(e.mtime);
                // SAFETY: as above.
                rc(unsafe { libc::utimensat(pfd, leaf, ts.as_ptr(), libc::AT_SYMLINK_NOFOLLOW) })?;
                note(b, e.path)?;
            }
            _ => return Err(answer::INVALID),
        }
        Ok(0)
    }

    fn whiteout(&self, b: &mut Build, path: &[u8]) -> Result<i32, i32> {
        if b.file.is_some() || components(path)?.is_empty() {
            return Err(answer::INVALID);
        }
        if b.named.contains(&path_hash(path)) {
            return Ok(0);
        }
        let Some(p) = self.place(b, path, false)? else {
            return Ok(0);
        };
        self.clear(b, &p, false)?;
        Ok(0)
    }

    fn opaque(&self, b: &mut Build, path: &[u8]) -> Result<i32, i32> {
        if b.file.is_some() {
            return Err(answer::INVALID);
        }
        components(path)?;
        // Nothing beneath it named in this layer: the directory is taken
        // out whole and made again with its own attributes.
        if !path.is_empty() && !b.parents.contains(&path_hash(path)) {
            let Some(p) = self.place(b, path, false)? else {
                return Ok(0);
            };
            let Some(s) = lstat_at(&p.parent, &p.leaf)? else {
                return Ok(0);
            };
            if !is_dir(&s) {
                return Ok(0);
            }
            to_trash(&self.trash, &self.root, &p.parent, &p.leaf, &b.name)?;
            // SAFETY: `parent` open, `leaf` NUL-terminated.
            rc(unsafe { libc::mkdirat(p.parent.as_raw_fd(), p.leaf.as_ptr(), 0o700) })?;
            let d = open_dir(&p.parent, &p.leaf)?.ok_or(answer::IO_FAILED)?;
            own_and_mode(&d, s.st_uid, s.st_gid, (s.st_mode & 0o7777) as u16)?;
            return Ok(0);
        }
        let dir = if path.is_empty() {
            openat2(&b.dir, c".", libc::O_RDONLY | libc::O_DIRECTORY, IN_TREE)?
        } else {
            let cp = c(path)?;
            match openat2(&b.dir, &cp, libc::O_RDONLY | libc::O_DIRECTORY, IN_TREE) {
                Ok(d) => d,
                Err(e) if e == answer::NOT_FOUND || e == answer::NOT_DIRECTORY => return Ok(0),
                Err(e) => return Err(e),
            }
        };
        self.clear_unnamed(b, &dir, path, 0)?;
        Ok(0)
    }

    /// Beneath `dir` (at `path`), take out every entry this layer did not
    /// name; enter the directories it did. Passes over the listing until one
    /// takes nothing out.
    fn clear_unnamed(
        &self,
        b: &Build,
        dir: &OwnedFd,
        path: &[u8],
        depth: usize,
    ) -> Result<(), i32> {
        if depth > st::DEPTH_MAX {
            return Err(answer::INVALID);
        }
        loop {
            let mut changed = false;
            each_name(dir, |n| {
                let mut child = path.to_vec();
                if !child.is_empty() {
                    child.push(b'/');
                }
                child.extend_from_slice(n.to_bytes());
                let Some(s) = lstat_at(dir, n)? else {
                    return Ok(());
                };
                if b.named.contains(&path_hash(&child)) {
                    if is_dir(&s) {
                        if let Some(sub) = open_dir(dir, n)? {
                            self.clear_unnamed(b, &sub, &child, depth + 1)?;
                        }
                    }
                    return Ok(());
                }
                changed = true;
                if is_dir(&s) {
                    to_trash(&self.trash, &self.root, dir, n, &b.name)
                } else {
                    // SAFETY: `dir` open, `n` NUL-terminated.
                    rc(unsafe { libc::unlinkat(dir.as_raw_fd(), n.as_ptr(), 0) })
                }
            })?;
            if !changed {
                return Ok(());
            }
        }
    }

    fn commit(&mut self, handle: i32, caller: Caller) -> Result<i32, i32> {
        let trash = self.trash.clone();
        // SAFETY: duplicating an open descriptor for the job.
        let root = own(unsafe { libc::fcntl(self.root.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) })?;
        let b = self.build(handle, caller)?;
        if b.spent {
            return Err(answer::INVALID);
        }
        if let Some(job) = &b.commit {
            return match job.get() {
                Some(&r) => {
                    b.commit = None;
                    b.spent = true;
                    b.published = r == 0;
                    Ok(r)
                }
                None => Err(answer::IN_PROGRESS),
            };
        }
        if b.file.is_some() {
            return Err(answer::INVALID);
        }
        if !b.root_set {
            own_and_mode(&b.dir, 0, 0, 0o755)?;
            b.root_set = true;
        }
        // SAFETY: duplicating an open descriptor for the job.
        let dir = own(unsafe { libc::fcntl(b.dir.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) })?;
        let name = b.name.clone();
        let job: Job = Arc::new(OnceLock::new());
        let done = job.clone();
        std::thread::Builder::new()
            .name("volume-commit".into())
            .spawn(move || {
                let r = publish(&trash, &root, &dir, &name).map_or_else(|e| e, |()| 0);
                let _ = done.set(r);
            })
            .map_err(|_| answer::RETRY)?;
        b.commit = Some(job);
        Err(answer::IN_PROGRESS)
    }

    fn close(&mut self, handle: i32, caller: Caller) -> Result<i32, i32> {
        let i = usize::try_from(handle).map_err(|_| answer::BAD_HANDLE)?;
        match self.builds.get(i) {
            Some(Some(b)) if b.caller == Some(caller) => {}
            _ => return Err(answer::BAD_HANDLE),
        }
        self.drop_build(i);
        Ok(0)
    }

    /// Release build `i`: a commit under way completes first (the slot is
    /// kept, callerless, until it does); anything else unpublished goes to
    /// the trash.
    fn drop_build(&mut self, i: usize) {
        let Some(mut b) = self.builds[i].take() else {
            return;
        };
        b.file = None;
        if b.commit.as_ref().is_some_and(|j| j.get().is_none()) {
            b.caller = None;
            self.builds[i] = Some(b);
            return;
        }
        let published = b.published || b.commit.as_ref().and_then(|j| j.get()) == Some(&0);
        if !published {
            let build = dotted(&b.name, ".build");
            if let Err(e) = to_trash(&self.trash, &self.root, &self.root, &build, &b.name) {
                log::warn!(
                    "[volume] build of {} not discarded: answer {e}",
                    b.name.to_string_lossy()
                );
            }
        }
    }

    /// Callerless builds whose commit has ended are released.
    fn reap(&mut self) {
        for i in 0..self.builds.len() {
            let ended = self.builds[i].as_ref().is_some_and(|b| {
                b.caller.is_none() && b.commit.as_ref().is_none_or(|j| j.get().is_some())
            });
            if ended {
                self.drop_build(i);
            }
        }
    }

    /// Close every build `caller` holds.
    pub fn release(&mut self, caller: Caller) {
        for i in 0..self.builds.len() {
            if self.builds[i]
                .as_ref()
                .is_some_and(|b| b.caller == Some(caller))
            {
                self.drop_build(i);
            }
        }
        self.reap();
    }
}

/// Remember that this layer named `path` (and something in its parent).
fn note(b: &mut Build, path: &[u8]) -> Result<(), i32> {
    if b.named.len() >= st::LAYER_ENTRIES_MAX {
        return Err(answer::TOO_BIG);
    }
    b.named.insert(path_hash(path));
    let parent = match path.iter().rposition(|&x| x == b'/') {
        Some(i) => &path[..i],
        None => &[][..],
    };
    b.parents.insert(path_hash(parent));
    Ok(())
}

fn write(b: &mut Build, data: &[u8]) -> Result<i32, i32> {
    let Some(f) = b.file.as_mut() else {
        return Err(answer::INVALID);
    };
    if data.is_empty() || data.len() as u64 > f.left {
        return Err(answer::INVALID);
    }
    // SAFETY: `data` live for its length; the descriptor is open.
    let n = unsafe { libc::write(f.fd.as_raw_fd(), data.as_ptr().cast(), data.len()) };
    if n < 0 {
        return Err(last_errno());
    }
    if n == 0 {
        return Err(answer::RETRY);
    }
    f.left -= n as u64;
    if f.left == 0 {
        let f = b.file.take().expect("the open file");
        finish(f)?;
    }
    Ok(n as i32)
}

/// A file's bytes are all written: its owner, group, mode (after the owner:
/// a change of owner clears setuid and setgid) and time.
fn finish(f: OpenFile) -> Result<(), i32> {
    own_and_mode(&f.fd, f.uid, f.gid, f.mode)?;
    let ts = times(f.mtime);
    // SAFETY: the descriptor is open; `ts` live for the call.
    rc(unsafe { libc::futimens(f.fd.as_raw_fd(), ts.as_ptr()) })
}

/// Make the build durable and swap it in under `name`.
fn publish(trash: &Trash, root: &OwnedFd, dir: &OwnedFd, name: &CStr) -> Result<(), i32> {
    // SAFETY: an open descriptor on the build's filesystem.
    rc(unsafe { libc::syncfs(dir.as_raw_fd()) })?;
    let build = dotted(name, ".build");
    let r = root.as_raw_fd();
    // SAFETY: `root` open, both names NUL-terminated.
    let placed =
        unsafe { libc::renameat2(r, build.as_ptr(), r, name.as_ptr(), libc::RENAME_NOREPLACE) };
    if placed != 0 {
        if last_errno() != answer::EXISTS {
            return Err(last_errno());
        }
        // SAFETY: as above.
        rc(unsafe { libc::renameat2(r, build.as_ptr(), r, name.as_ptr(), libc::RENAME_EXCHANGE) })?;
        // The tree it replaced now has the build's name.
        to_trash(trash, root, root, &build, name)?;
    }
    // SAFETY: an open directory.
    rc(unsafe { libc::fsync(r) })
}

/// Keep only the tree server's capabilities on the calling thread.
pub fn keep_tree_caps() -> std::io::Result<()> {
    crate::files::keep_only(KEEP_CAPS)
}

enum Msg {
    Call(Request, mpsc::SyncSender<Reply>),
    Release(Caller),
}

/// The tree server on a thread of its own, confined to the tree root.
pub struct TreeServer {
    to: mpsc::Sender<Msg>,
    pub confined: crate::landlock::Confined,
    /// Whether the tree root's filesystem is mounted `nosuid`.
    pub nosuid: bool,
    /// Leftovers queued for removal at start.
    pub swept: usize,
}

impl TreeServer {
    /// Start the server of `root`: open it, keep the tree server's
    /// capabilities on its thread, confine it to the root, queue the
    /// leftovers. `Err` names what failed.
    pub fn start(root: &Path) -> Result<TreeServer, String> {
        let root = root.to_path_buf();
        let (to, from) = mpsc::channel::<Msg>();
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("volume-trees".into())
            .spawn(move || {
                let set_up = keep_tree_caps()
                    .map_err(|e| format!("keeping the tree server's capabilities: {e}"))
                    .and_then(|()| Trees::open(&root))
                    .and_then(|t| {
                        crate::landlock::restrict_to(&[t.root_fd()])
                            .map_err(|e| format!("the Landlock ruleset was refused: {e}"))
                            .map(|c| (t, c))
                    });
                let mut trees = match set_up {
                    Ok((t, confined)) => {
                        let swept = t.sweep().unwrap_or(0);
                        let _ = ready_tx.send(Ok((confined, t.nosuid(), swept)));
                        t
                    }
                    Err(e) => {
                        let _ = ready_tx.send(Err(e));
                        return;
                    }
                };
                loop {
                    match from.recv_timeout(Duration::from_millis(100)) {
                        Ok(Msg::Call(r, back)) => {
                            let mut arg = r.arg;
                            let answer =
                                trees.call(r.caller, r.opcode, r.handle, &mut arg, &r.data);
                            let _ = back.send(Reply {
                                answer,
                                arg,
                                data: Vec::new(),
                            });
                        }
                        Ok(Msg::Release(c)) => trees.release(c),
                        Err(mpsc::RecvTimeoutError::Timeout) => trees.reap(),
                        Err(mpsc::RecvTimeoutError::Disconnected) => return,
                    }
                }
            })
            .map_err(|e| format!("the tree server thread: {e}"))?;
        let (confined, nosuid, swept) = ready_rx
            .recv()
            .map_err(|_| "the tree server thread ended".to_string())??;
        Ok(TreeServer {
            to,
            confined,
            nosuid,
            swept,
        })
    }

    /// Answer `r` on the server's thread.
    pub fn call(&self, r: Request) -> Reply {
        let (back, answer) = mpsc::sync_channel(1);
        let arg_len = r.arg.len();
        let failed = || Reply {
            answer: Answer::rc(answer::IO_FAILED),
            arg: vec![0; arg_len],
            data: Vec::new(),
        };
        if self.to.send(Msg::Call(r, back)).is_err() {
            return failed();
        }
        answer.recv().unwrap_or_else(|_| failed())
    }

    /// Close every build `caller` holds.
    pub fn release(&self, caller: Caller) {
        let _ = self.to.send(Msg::Release(caller));
    }
}
