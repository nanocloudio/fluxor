//! `fs` over the volume roots: the files of the volumes the node graph reads
//! and writes, served with the `file_authority` privilege and confined to
//! the roots the spawner's policy names.
//!
//! # Paths
//!
//! A caller names a file by its absolute host path, as it names one to the
//! platform's own file system. The path must lie beneath one of the volume
//! roots (the longest that holds it), with no `..` component; anything else
//! is `DENIED`. What lies below the root is resolved from a descriptor of
//! the root with `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS |
//! RESOLVE_NO_MAGICLINKS)`, so nothing resolves outside the root however
//! the tree beneath it is changed meanwhile. A name operation (`UNLINK`,
//! `MKDIR`, `RMDIR`, `LINK`, `RENAME`, `READLINK`) resolves the parent that
//! way and acts on the last name through the parent's descriptor, never
//! following it. Mounts beneath a root are crossed: the volumes are mounted
//! there.
//!
//! # Links
//!
//! The server follows a symbolic link only when no workload could have
//! made it: a projection's own links (see [`crate::mount`]), owned by this
//! provider's uid, which no workload holds or maps
//! ([`fluxor_host_lane::owned_links`] states the rule and resolves by it).
//! Any other link on the way, the last component's included, is `DENIED`:
//! the root holds every workload's volumes, so a link planted in one must
//! not reach another's files, though it stays beneath the root.
//!
//! # Confinement
//!
//! The server runs on a thread of its own ([`Server`]). Before it serves it
//! drops every capability but `file_authority`'s from itself (capabilities
//! are per thread: the mount privilege stays with the `host_mount` half) and
//! confines itself to the roots with Landlock ([`crate::landlock`]) where
//! the host has it.
//!
//! # Handles
//!
//! `OPEN`, `OPEN_CREATE` and `OPENDIR` answer the index of a slot of the
//! server's own table ([`MAX_OPEN`]); the runtime wraps it in a handle. A
//! slot answers the calling module that opened it alone — its scheduler slot
//! and that slot's occupancy — and is closed when that caller is gone.

use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, PathBuf};
use std::sync::mpsc;

use fluxor_abi::contracts::storage::fs as dev_fs;

use crate::answer;
use fluxor_host_lane::owned_links::resolve;
#[cfg(test)]
use fluxor_host_lane::owned_links::MAX_LINKS;

/// Files and directories the server holds open at once, over every caller.
pub const MAX_OPEN: usize = 256;

/// The longest path a caller names (the contract's `arg` bound).
pub const PATH_MAX: usize = 255;

/// The capabilities the file server keeps on its thread: `file_authority`'s.
const KEEP_CAPS: &[u32] = &[
    fluxor_host_lane::privilege::cap::DAC_OVERRIDE,
    fluxor_host_lane::privilege::cap::FOWNER,
    fluxor_host_lane::privilege::cap::CHOWN,
];

/// A calling module: its scheduler slot and that slot's occupancy.
pub type Caller = (u16, u32);

enum Open {
    File(OwnedFd),
    /// A directory stream (`*mut libc::DIR`), owned by the slot.
    Dir(usize),
}

struct Slot {
    open: Open,
    caller: Caller,
}

impl Drop for Slot {
    fn drop(&mut self) {
        if let Open::Dir(d) = self.open {
            // SAFETY: the stream this slot owns, closed once.
            unsafe { libc::closedir(d as *mut libc::DIR) };
        }
    }
}

/// One root: its path and a descriptor of it.
struct Root {
    path: PathBuf,
    fd: OwnedFd,
}

/// The file server's state: the roots, the open slots, and the uid whose
/// links it follows (its own; see [Links](self#links)).
pub struct Files {
    roots: Vec<Root>,
    slots: Vec<Option<Slot>>,
    owner: u32,
}

/// The answer for this thread's last host error.
fn last_errno() -> i32 {
    fluxor_host_lane::answer::last_answer()
}

fn ok_or_errno(rc: libc::c_int) -> i32 {
    if rc < 0 {
        last_errno()
    } else {
        0
    }
}

fn name(leaf: &[u8]) -> Result<CString, i32> {
    CString::new(leaf).map_err(|_| answer::INVALID)
}

fn fstat(fd: &OwnedFd) -> Result<libc::stat, i32> {
    let mut st = core::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `fd` is open; `st` written on success.
    if unsafe { libc::fstat(fd.as_raw_fd(), st.as_mut_ptr()) } != 0 {
        return Err(last_errno());
    }
    // SAFETY: fstat succeeded.
    Ok(unsafe { st.assume_init() })
}

/// What a call answers: its code, the bytes of `arg` that are the answer,
/// and the span's answered length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Answer {
    pub rc: i32,
    pub out_len: usize,
    pub data_len: usize,
}

impl Answer {
    /// An answer that is its code alone.
    pub fn rc(rc: i32) -> Answer {
        Answer {
            rc,
            out_len: 0,
            data_len: 0,
        }
    }
}

impl Files {
    /// The server of `roots`, each opened now; `Err` names one that cannot
    /// be.
    pub fn open(roots: &[PathBuf]) -> Result<Files, String> {
        // SAFETY: geteuid has no preconditions.
        Files::open_as(roots, unsafe { libc::geteuid() })
    }

    /// [`Files::open`], following the links `owner` made.
    fn open_as(roots: &[PathBuf], owner: u32) -> Result<Files, String> {
        let mut out = Vec::new();
        for r in roots {
            let c = CString::new(r.as_os_str().as_bytes())
                .map_err(|_| format!("volume root {} holds a NUL", r.display()))?;
            // SAFETY: a NUL-terminated path.
            let fd = unsafe {
                libc::open(
                    c.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err(format!(
                    "volume root {}: {}",
                    r.display(),
                    std::io::Error::last_os_error()
                ));
            }
            out.push(Root {
                path: r.clone(),
                // SAFETY: a descriptor just returned, owned from here.
                fd: unsafe { OwnedFd::from_raw_fd(fd) },
            });
        }
        Ok(Files {
            roots: out,
            slots: (0..MAX_OPEN).map(|_| None).collect(),
            owner,
        })
    }

    /// Descriptors of the roots, for the Landlock ruleset.
    pub fn root_fds(&self) -> Vec<&OwnedFd> {
        self.roots.iter().map(|r| &r.fd).collect()
    }

    /// The root `path` lies beneath (the longest that holds it) and its
    /// components below it. `DENIED` for a path outside every root or with
    /// a `..` component; `INVALID` for an empty, relative or NUL-holding
    /// one; `TOO_BIG` past [`PATH_MAX`].
    fn locate<'p>(&self, path: &'p [u8]) -> Result<(usize, Vec<&'p [u8]>), i32> {
        if path.is_empty() || path.contains(&0) || path[0] != b'/' {
            return Err(answer::INVALID);
        }
        if path.len() > PATH_MAX {
            return Err(answer::TOO_BIG);
        }
        let mut comps: Vec<&[u8]> = Vec::new();
        for c in path.split(|&b| b == b'/') {
            match c {
                b"" | b"." => {}
                b".." => return Err(answer::DENIED),
                c => comps.push(c),
            }
        }
        let mut best: Option<(usize, usize)> = None;
        for (i, r) in self.roots.iter().enumerate() {
            let rc: Vec<&[u8]> = r
                .path
                .components()
                .filter_map(|c| match c {
                    Component::Normal(n) => Some(n.as_bytes()),
                    _ => None,
                })
                .collect();
            if comps.len() >= rc.len()
                && comps[..rc.len()] == rc[..]
                && best.is_none_or(|(_, n)| rc.len() > n)
            {
                best = Some((i, rc.len()));
            }
        }
        let Some((i, n)) = best else {
            // Named, so a workload's volume lent from outside the node's
            // volume roots is told apart from a permission refusal.
            log::warn!(
                "[volume] {} is beneath no volume root: refused",
                String::from_utf8_lossy(path)
            );
            return Err(answer::DENIED);
        };
        Ok((i, comps[n..].to_vec()))
    }

    /// Open `path` beneath its root with `flags`.
    fn open_path(&self, path: &[u8], flags: i32, mode: u32) -> Result<OwnedFd, i32> {
        let (r, comps) = self.locate(path)?;
        resolve(&self.roots[r].fd, &comps, flags, mode, self.owner)
    }

    /// The directory holding `path`'s last name, opened beneath its root,
    /// and that name. `INVALID` for a root itself, which has no name of its
    /// own to act on.
    fn parent(&self, path: &[u8]) -> Result<(OwnedFd, CString), i32> {
        let (r, comps) = self.locate(path)?;
        let Some((leaf, above)) = comps.split_last() else {
            return Err(answer::INVALID);
        };
        let dir = resolve(
            &self.roots[r].fd,
            above,
            libc::O_RDONLY | libc::O_DIRECTORY,
            0,
            self.owner,
        )?;
        Ok((dir, name(leaf)?))
    }

    fn claim(&mut self, open: Open, caller: Caller) -> i32 {
        match self.slots.iter().position(Option::is_none) {
            Some(i) => {
                self.slots[i] = Some(Slot { open, caller });
                i as i32
            }
            None => {
                drop(Slot { open, caller });
                answer::NO_MEMORY
            }
        }
    }

    fn slot(&self, handle: i32, caller: Caller) -> Option<&Open> {
        let i = usize::try_from(handle).ok()?;
        match self.slots.get(i)? {
            Some(s) if s.caller == caller => Some(&s.open),
            _ => None,
        }
    }

    fn file(&self, handle: i32, caller: Caller) -> Option<&OwnedFd> {
        match self.slot(handle, caller)? {
            Open::File(f) => Some(f),
            Open::Dir(_) => None,
        }
    }

    /// Close every slot `caller` holds.
    pub fn release(&mut self, caller: Caller) {
        for s in &mut self.slots {
            if s.as_ref().is_some_and(|s| s.caller == caller) {
                *s = None;
            }
        }
    }

    /// Slots open now.
    pub fn open_count(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }

    /// Answer `opcode` for `caller`. `arg` is the call's `arg`, answered
    /// over; `data` the span: the caller's bytes when it moves in, its
    /// room when it moves out.
    pub fn call(
        &mut self,
        caller: Caller,
        opcode: u32,
        handle: i32,
        arg: &mut [u8],
        data: &mut [u8],
    ) -> Answer {
        match opcode {
            dev_fs::READ | dev_fs::READDIR => self.read(caller, opcode, handle, data),
            dev_fs::READLINK => {
                let (rc, n) = self.readlink(arg);
                Answer {
                    rc,
                    out_len: n,
                    data_len: 0,
                }
            }
            dev_fs::STAT => {
                let rc = self.stat(caller, handle, arg);
                Answer {
                    rc,
                    out_len: if rc >= 0 { arg.len() } else { 0 },
                    data_len: 0,
                }
            }
            dev_fs::CAPS => {
                if arg.len() < 4 {
                    return Answer::rc(answer::INVALID);
                }
                arg[..4].copy_from_slice(&caps().to_le_bytes());
                Answer {
                    rc: 0,
                    out_len: 4,
                    data_len: 0,
                }
            }
            _ => Answer::rc(self.act(caller, opcode, handle, arg, data)),
        }
    }

    fn act(&mut self, caller: Caller, opcode: u32, handle: i32, arg: &[u8], data: &[u8]) -> i32 {
        match opcode {
            dev_fs::OPEN => {
                let fd = match self.open_path(arg, libc::O_RDWR, 0) {
                    Ok(fd) => fd,
                    Err(e)
                        if e == answer::DENIED
                            || e == answer::READ_ONLY
                            || e == answer::IS_DIRECTORY =>
                    {
                        match self.open_path(arg, libc::O_RDONLY, 0) {
                            Ok(fd) => fd,
                            Err(e) => return e,
                        }
                    }
                    Err(e) => return e,
                };
                self.claim(Open::File(fd), caller)
            }
            dev_fs::OPEN_CREATE => match self.open_path(arg, libc::O_RDWR | libc::O_CREAT, 0o600) {
                Ok(fd) => self.claim(Open::File(fd), caller),
                Err(e) => e,
            },
            dev_fs::OPENDIR => {
                let fd = match self.open_path(arg, libc::O_RDONLY | libc::O_DIRECTORY, 0) {
                    Ok(fd) => fd,
                    Err(e) => return e,
                };
                let raw = std::os::fd::IntoRawFd::into_raw_fd(fd);
                // SAFETY: an open directory descriptor, owned by the stream
                // from here.
                let d = unsafe { libc::fdopendir(raw) };
                if d.is_null() {
                    let e = last_errno();
                    // SAFETY: the stream did not take it.
                    unsafe { libc::close(raw) };
                    return e;
                }
                self.claim(Open::Dir(d as usize), caller)
            }
            dev_fs::CLOSE => match usize::try_from(handle).ok().and_then(|i| {
                self.slots
                    .get_mut(i)
                    .filter(|s| s.as_ref().is_some_and(|s| s.caller == caller))
            }) {
                Some(s) => {
                    *s = None;
                    0
                }
                None => answer::BAD_HANDLE,
            },
            dev_fs::WRITE | dev_fs::WRITE_ASYNC => {
                let Some(f) = self.file(handle, caller) else {
                    return answer::INVALID;
                };
                if data.is_empty() {
                    return answer::INVALID;
                }
                // SAFETY: `data` is live for its length.
                let n = unsafe { libc::write(f.as_raw_fd(), data.as_ptr().cast(), data.len()) };
                if n < 0 {
                    last_errno()
                } else {
                    n as i32
                }
            }
            dev_fs::SEEK => {
                let Some(f) = self.file(handle, caller) else {
                    return answer::INVALID;
                };
                let Some(off) = dev_fs::seek::parse(arg).and_then(|v| i64::try_from(v).ok()) else {
                    return answer::INVALID;
                };
                // SAFETY: an open descriptor.
                let pos = unsafe { libc::lseek(f.as_raw_fd(), off, libc::SEEK_SET) };
                if pos < 0 {
                    last_errno()
                } else {
                    0
                }
            }
            dev_fs::FSYNC => {
                let Some(f) = self.file(handle, caller) else {
                    return answer::INVALID;
                };
                // SAFETY: an open descriptor.
                ok_or_errno(unsafe { libc::fsync(f.as_raw_fd()) })
            }
            dev_fs::PREALLOCATE => self.preallocate(caller, handle, arg),
            dev_fs::UNLINK => match self.parent(arg) {
                Ok((dir, leaf)) => {
                    // SAFETY: `dir` is open, `leaf` NUL-terminated.
                    ok_or_errno(unsafe { libc::unlinkat(dir.as_raw_fd(), leaf.as_ptr(), 0) })
                }
                Err(e) => e,
            },
            dev_fs::MKDIR => match self.parent(arg) {
                Ok((dir, leaf)) => {
                    // SAFETY: `dir` is open, `leaf` NUL-terminated.
                    let rc = unsafe { libc::mkdirat(dir.as_raw_fd(), leaf.as_ptr(), 0o755) };
                    match ok_or_errno(rc) {
                        e if e == answer::EXISTS => 0,
                        e => e,
                    }
                }
                Err(e) if e == answer::INVALID && self.locate(arg).is_ok() => 0,
                Err(e) => e,
            },
            dev_fs::RMDIR => match self.parent(arg) {
                Ok((dir, leaf)) => {
                    // SAFETY: `dir` is open, `leaf` NUL-terminated.
                    let rc = unsafe {
                        libc::unlinkat(dir.as_raw_fd(), leaf.as_ptr(), libc::AT_REMOVEDIR)
                    };
                    match ok_or_errno(rc) {
                        // SAFETY: an open directory.
                        0 => ok_or_errno(unsafe { libc::fsync(dir.as_raw_fd()) }),
                        e => e,
                    }
                }
                Err(e) => e,
            },
            dev_fs::FSYNC_NAME => match self.parent(arg) {
                // SAFETY: an open directory.
                Ok((dir, _)) => ok_or_errno(unsafe { libc::fsync(dir.as_raw_fd()) }),
                Err(e) => e,
            },
            dev_fs::LINK | dev_fs::RENAME => self.two_names(opcode, arg),
            dev_fs::TRUNCATE => self.truncate(arg),
            _ => answer::UNKNOWN_OP,
        }
    }

    fn read(&mut self, caller: Caller, opcode: u32, handle: i32, data: &mut [u8]) -> Answer {
        if opcode == dev_fs::READ {
            let Some(f) = self.file(handle, caller) else {
                return Answer::rc(answer::INVALID);
            };
            if data.is_empty() {
                return Answer::rc(answer::INVALID);
            }
            // SAFETY: `data` is writable for its length.
            let n = unsafe { libc::read(f.as_raw_fd(), data.as_mut_ptr().cast(), data.len()) };
            if n < 0 {
                return Answer::rc(last_errno());
            }
            return Answer {
                rc: n as i32,
                out_len: 0,
                data_len: n as usize,
            };
        }
        let Some(Open::Dir(d)) = self.slot(handle, caller) else {
            return Answer::rc(answer::INVALID);
        };
        let dir = *d as *mut libc::DIR;
        if data.len() < 2 {
            return Answer::rc(answer::INVALID);
        }
        let mut at = 2usize;
        let mut count: u16 = 0;
        loop {
            // SAFETY: an open stream this slot owns.
            let before = unsafe { libc::telldir(dir) };
            // SAFETY: as above.
            let ent = unsafe { libc::readdir(dir) };
            if ent.is_null() {
                break;
            }
            // SAFETY: readdir's entry holds a NUL-terminated name.
            let (nm, is_dir) = unsafe {
                (
                    core::ffi::CStr::from_ptr((*ent).d_name.as_ptr()).to_bytes(),
                    (*ent).d_type == libc::DT_DIR,
                )
            };
            if nm.is_empty() || nm == b"." || nm == b".." || nm.len() > 255 {
                continue;
            }
            let need = 2 + nm.len();
            if at + need > data.len() {
                // SAFETY: back to where this entry began, for the next call.
                unsafe { libc::seekdir(dir, before) };
                if count == 0 {
                    return Answer::rc(answer::TOO_BIG);
                }
                break;
            }
            data[at] = nm.len() as u8;
            data[at + 1] = u8::from(is_dir);
            data[at + 2..at + need].copy_from_slice(nm);
            at += need;
            count += 1;
        }
        if count == 0 {
            return Answer::rc(0);
        }
        data[..2].copy_from_slice(&count.to_le_bytes());
        Answer {
            rc: at as i32,
            out_len: 0,
            data_len: at,
        }
    }

    fn stat(&self, caller: Caller, handle: i32, arg: &mut [u8]) -> i32 {
        let Some(f) = self.file(handle, caller) else {
            return answer::INVALID;
        };
        if arg.len() != dev_fs::stat::LEN {
            return answer::INVALID;
        }
        match fstat(f) {
            Ok(st) => dev_fs::Stat {
                size: st.st_size as u64,
                mtime: st.st_mtime as u64,
                ino: st.st_ino,
                nlink: st.st_nlink,
            }
            .answer(arg),
            Err(e) => e,
        }
    }

    fn preallocate(&self, caller: Caller, handle: i32, arg: &[u8]) -> i32 {
        let Some(f) = self.file(handle, caller) else {
            return answer::INVALID;
        };
        let Some(cap) = arg
            .get(..4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
            .filter(|&c| c != 0)
        else {
            return answer::INVALID;
        };
        let st = match fstat(f) {
            Ok(st) => st,
            Err(e) => return e,
        };
        let size = (st.st_size as u64).max(u64::from(cap));
        // SAFETY: an open descriptor.
        let rc = unsafe { libc::posix_fallocate(f.as_raw_fd(), 0, cap as libc::off_t) };
        if rc != 0 {
            return -rc;
        }
        let fd = f.as_raw_fd();
        // SAFETY: integer calls on an open descriptor.
        let failed = unsafe {
            libc::ftruncate(fd, size as libc::off_t) != 0
                || libc::lseek(fd, 0, libc::SEEK_SET) < 0
                || libc::fsync(fd) != 0
        };
        if failed {
            return last_errno();
        }
        0
    }

    fn readlink(&self, arg: &mut [u8]) -> (i32, usize) {
        let Some(n) = arg
            .get(..2)
            .map(|b| usize::from(u16::from_le_bytes([b[0], b[1]])))
        else {
            return (answer::INVALID, 0);
        };
        let Some(path) = arg.get(2..2 + n).filter(|p| !p.is_empty()) else {
            return (answer::INVALID, 0);
        };
        let (dir, leaf) = match self.parent(path) {
            Ok(p) => p,
            Err(e) => return (e, 0),
        };
        let mut target = [0u8; 512];
        // SAFETY: `target` is writable for its length.
        let got = unsafe {
            libc::readlinkat(
                dir.as_raw_fd(),
                leaf.as_ptr(),
                target.as_mut_ptr().cast(),
                target.len(),
            )
        };
        if got < 0 {
            return (last_errno(), 0);
        }
        let got = got as usize;
        if got == target.len() || got > arg.len() {
            return (answer::TOO_BIG, 0);
        }
        arg[..got].copy_from_slice(&target[..got]);
        (got as i32, got)
    }

    fn two_names(&self, opcode: u32, arg: &[u8]) -> i32 {
        let Some((a, b)) = two_paths(arg) else {
            return answer::INVALID;
        };
        let (pa, la) = match self.parent(a) {
            Ok(p) => p,
            Err(e) => return e,
        };
        let (pb, lb) = match self.parent(b) {
            Ok(p) => p,
            Err(e) => return e,
        };
        if opcode == dev_fs::LINK {
            let mut st = core::mem::MaybeUninit::<libc::stat>::uninit();
            // SAFETY: `pa` is open, `la` NUL-terminated; `st` written on success.
            let rc = unsafe {
                libc::fstatat(
                    pa.as_raw_fd(),
                    la.as_ptr(),
                    st.as_mut_ptr(),
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            // SAFETY: fstatat succeeded when rc is 0.
            if rc == 0 && unsafe { st.assume_init() }.st_mode & libc::S_IFMT == libc::S_IFDIR {
                return answer::IS_DIRECTORY;
            }
            // SAFETY: both directories open, both names NUL-terminated; no
            // symbolic link at the source is followed (flags 0).
            return ok_or_errno(unsafe {
                libc::linkat(pa.as_raw_fd(), la.as_ptr(), pb.as_raw_fd(), lb.as_ptr(), 0)
            });
        }
        // SAFETY: both directories open, both names NUL-terminated.
        let rc =
            unsafe { libc::renameat(pa.as_raw_fd(), la.as_ptr(), pb.as_raw_fd(), lb.as_ptr()) };
        if rc != 0 {
            return last_errno();
        }
        // SAFETY: an open directory.
        if unsafe { libc::fsync(pb.as_raw_fd()) } != 0 {
            return last_errno();
        }
        let same = fstat(&pa).ok().map(|s| (s.st_dev, s.st_ino))
            == fstat(&pb).ok().map(|s| (s.st_dev, s.st_ino));
        // SAFETY: an open directory.
        if !same && unsafe { libc::fsync(pa.as_raw_fd()) } != 0 {
            return last_errno();
        }
        0
    }

    fn truncate(&self, arg: &[u8]) -> i32 {
        if arg.len() < 9 {
            return answer::INVALID;
        }
        let mut l = [0u8; 8];
        l.copy_from_slice(&arg[..8]);
        let len = u64::from_le_bytes(l);
        if len > i64::MAX as u64 {
            return answer::INVALID;
        }
        let f = match self.open_path(&arg[8..], libc::O_WRONLY, 0) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let st = match fstat(&f) {
            Ok(st) => st,
            Err(e) => return e,
        };
        if len > st.st_size as u64 {
            return answer::INVALID;
        }
        // SAFETY: an open descriptor.
        ok_or_errno(unsafe { libc::ftruncate(f.as_raw_fd(), len as libc::off_t) })
    }
}

/// `[a_len:u16][a][b_len:u16][b]`.
fn two_paths(b: &[u8]) -> Option<(&[u8], &[u8])> {
    let al = usize::from(u16::from_le_bytes([*b.first()?, *b.get(1)?]));
    let a = b.get(2..2 + al)?;
    let at = 2 + al;
    let bl = usize::from(u16::from_le_bytes([*b.get(at)?, *b.get(at + 1)?]));
    let p = b.get(at + 2..at + 2 + bl)?;
    (b.len() == at + 2 + bl).then_some((a, p))
}

/// The `fs` capability word this server answers.
pub fn caps() -> u32 {
    use dev_fs::caps as c;
    c::OPEN
        | c::OPENDIR
        | c::OPEN_CREATE
        | c::WRITE
        | c::FSYNC
        | c::UNLINK
        | c::MKDIR
        | c::PREALLOCATE
        | c::RENAME
        | c::TRUNCATE
        | c::FSYNC_NAME
        | c::RMDIR
        | c::LINK
        | c::SYMLINK
}

/// Keep only `file_authority`'s capabilities on the calling thread: the
/// effective, permitted and inheritable sets of this thread are cut to
/// them (capabilities are per thread; the rest of the process keeps its
/// own).
pub fn keep_file_authority_only() -> std::io::Result<()> {
    keep_only(KEEP_CAPS)
}

/// Keep only `caps` on the calling thread: its effective, permitted and
/// inheritable sets are cut to them.
pub fn keep_only(caps: &[u32]) -> std::io::Result<()> {
    #[repr(C)]
    struct Header {
        version: u32,
        pid: libc::c_int,
    }
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Data {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    let mut h = Header {
        version: 0x2008_0522,
        pid: 0,
    };
    let mut d = [Data::default(); 2];
    // SAFETY: a version-3 header and two data words, live for the call.
    if unsafe { libc::syscall(libc::SYS_capget, &mut h, d.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut keep = 0u64;
    for &c in caps {
        keep |= 1u64 << c;
    }
    for (i, w) in d.iter_mut().enumerate() {
        let k = (keep >> (32 * i)) as u32;
        w.effective &= k;
        w.permitted &= k;
        w.inheritable &= k;
    }
    let mut h = Header {
        version: 0x2008_0522,
        pid: 0,
    };
    // SAFETY: as above; `pid` 0 is the calling thread.
    if unsafe { libc::syscall(libc::SYS_capset, &mut h, d.as_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// A call handed to the server thread.
pub struct Request {
    pub caller: Caller,
    pub opcode: u32,
    pub handle: i32,
    pub arg: Vec<u8>,
    /// The span: the caller's bytes when it moves in, zeros of its room
    /// when it moves out.
    pub data: Vec<u8>,
}

/// What the server thread answers a [`Request`]: its answer, and `arg` and
/// the span as they stand after it.
pub struct Reply {
    pub answer: Answer,
    pub arg: Vec<u8>,
    pub data: Vec<u8>,
}

enum Msg {
    Call(Request, mpsc::SyncSender<Reply>),
    Release(Caller),
}

/// The file server on a thread of its own, confined to the roots.
pub struct Server {
    to: mpsc::Sender<Msg>,
    /// How the thread confined itself.
    pub confined: crate::landlock::Confined,
}

impl Server {
    /// Start the server of `roots`: open them, then on its own thread keep
    /// only `file_authority`'s capabilities and confine itself to them.
    /// `Err` names what failed; the provider must not serve then.
    pub fn start(roots: &[PathBuf]) -> Result<Server, String> {
        let files = Files::open(roots)?;
        let (to, from) = mpsc::channel::<Msg>();
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("volume-files".into())
            .spawn(move || {
                let mut files = files;
                let confined = keep_file_authority_only()
                    .map_err(|e| format!("keeping file_authority alone: {e}"))
                    .and_then(|()| {
                        crate::landlock::restrict_to(&files.root_fds())
                            .map_err(|e| format!("the Landlock ruleset was refused: {e}"))
                    });
                let go = confined.is_ok();
                let _ = ready_tx.send(confined);
                if !go {
                    return;
                }
                for m in from {
                    match m {
                        Msg::Call(mut r, back) => {
                            let answer =
                                files.call(r.caller, r.opcode, r.handle, &mut r.arg, &mut r.data);
                            let _ = back.send(Reply {
                                answer,
                                arg: r.arg,
                                data: r.data,
                            });
                        }
                        Msg::Release(c) => files.release(c),
                    }
                }
            })
            .map_err(|e| format!("the file server thread: {e}"))?;
        let confined = ready_rx
            .recv()
            .map_err(|_| "the file server thread ended".to_string())??;
        Ok(Server { to, confined })
    }

    /// Answer `r` on the server's thread.
    pub fn call(&self, r: Request) -> Reply {
        let (back, answer) = mpsc::sync_channel(1);
        let arg_len = r.arg.len();
        if self.to.send(Msg::Call(r, back)).is_err() {
            return Reply {
                answer: Answer::rc(answer::IO_FAILED),
                arg: vec![0; arg_len],
                data: Vec::new(),
            };
        }
        answer.recv().unwrap_or(Reply {
            answer: Answer::rc(answer::IO_FAILED),
            arg: vec![0; arg_len],
            data: Vec::new(),
        })
    }

    /// Close every slot `caller` holds.
    pub fn release(&self, caller: Caller) {
        let _ = self.to.send(Msg::Release(caller));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::path::Path;

    /// A fresh directory for one test, removed when dropped.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Scratch {
            let p = std::env::temp_dir()
                .join(format!("fluxor-volume-files-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            Scratch(p)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn me() -> u32 {
        // SAFETY: geteuid has no preconditions.
        unsafe { libc::geteuid() }
    }

    fn mkdir(p: &Path) {
        std::fs::create_dir_all(p).unwrap();
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// A projection at `dir` the way `PROJECT` writes one: `key` a link
    /// through `..data` to `..<stamp>/key`.
    fn project(dir: &Path, stamp: &str, value: &str) {
        mkdir(dir);
        let ts = dir.join(format!("..{stamp}"));
        mkdir(&ts);
        std::fs::write(ts.join("key"), value).unwrap();
        symlink(format!("..{stamp}"), dir.join("..data")).unwrap();
        symlink("..data/key", dir.join("key")).unwrap();
    }

    /// Swap the projection at `dir` to `..<stamp>` holding `value`, as
    /// `PROJECT` does: a new directory, a link renamed over `..data`, the
    /// old directory removed.
    fn swap(dir: &Path, old: &str, stamp: &str, value: &str) {
        let ts = dir.join(format!("..{stamp}"));
        mkdir(&ts);
        std::fs::write(ts.join("key"), value).unwrap();
        let tmp = dir.join("..data_tmp");
        symlink(format!("..{stamp}"), &tmp).unwrap();
        std::fs::rename(&tmp, dir.join("..data")).unwrap();
        std::fs::remove_dir_all(dir.join(format!("..{old}"))).unwrap();
    }

    fn path(p: &Path) -> Vec<u8> {
        p.as_os_str().as_bytes().to_vec()
    }

    fn read(files: &Files, p: &Path) -> Result<String, i32> {
        let fd = files.open_path(&path(p), libc::O_RDONLY, 0)?;
        let mut s = String::new();
        std::fs::File::from(fd).read_to_string(&mut s).unwrap();
        Ok(s)
    }

    #[test]
    fn a_projection_is_read_through_its_own_links() {
        let t = Scratch::new("projection");
        let vol = t.0.join("pod-a/secret");
        project(&vol, "1", "tok-1");
        let files = Files::open_as(std::slice::from_ref(&t.0), me()).unwrap();
        assert_eq!(read(&files, &vol.join("key")), Ok("tok-1".into()));
        assert_eq!(read(&files, &vol.join("..data/key")), Ok("tok-1".into()));
    }

    #[test]
    fn a_path_with_no_link_resolves_and_a_missing_one_is_not_found() {
        let t = Scratch::new("plain");
        mkdir(&t.0.join("v"));
        std::fs::write(t.0.join("v/f"), "x").unwrap();
        let files = Files::open_as(std::slice::from_ref(&t.0), me()).unwrap();
        assert_eq!(read(&files, &t.0.join("v/f")), Ok("x".into()));
        assert_eq!(read(&files, &t.0.join("v/nope")), Err(answer::NOT_FOUND));
    }

    #[test]
    fn a_link_another_uid_made_is_denied() {
        let t = Scratch::new("other-owner");
        let vol = t.0.join("pod-a/secret");
        project(&vol, "1", "tok-1");
        // Every link here is this test's; a server following another uid's
        // links finds none of them its own.
        let files = Files::open_as(std::slice::from_ref(&t.0), me().wrapping_add(1)).unwrap();
        assert_eq!(read(&files, &vol.join("key")), Err(answer::DENIED));
    }

    #[test]
    fn a_link_climbing_into_another_workloads_volume_is_denied() {
        let t = Scratch::new("climb");
        project(&t.0.join("pod-b/secret"), "1", "theirs");
        let mine = t.0.join("pod-a/claim");
        mkdir(&mine);
        // A relative link that stays beneath the root.
        symlink("../../pod-b/secret/key", mine.join("steal")).unwrap();
        let files = Files::open_as(std::slice::from_ref(&t.0), me()).unwrap();
        assert_eq!(read(&files, &mine.join("steal")), Err(answer::DENIED));
    }

    #[test]
    fn an_absolute_link_is_denied() {
        let t = Scratch::new("absolute");
        project(&t.0.join("pod-b/secret"), "1", "theirs");
        let mine = t.0.join("pod-a/claim");
        mkdir(&mine);
        symlink(t.0.join("pod-b/secret/..1/key"), mine.join("steal")).unwrap();
        symlink("/proc/self/fd/0", mine.join("magic")).unwrap();
        let files = Files::open_as(std::slice::from_ref(&t.0), me()).unwrap();
        assert_eq!(read(&files, &mine.join("steal")), Err(answer::DENIED));
        assert_eq!(read(&files, &mine.join("magic")), Err(answer::DENIED));
    }

    #[test]
    fn a_link_in_a_directory_others_can_write_is_denied() {
        let t = Scratch::new("writable");
        let vol = t.0.join("pod-a/claim");
        project(&vol, "1", "planted");
        for mode in [0o775, 0o757, 0o1777] {
            std::fs::set_permissions(&vol, std::fs::Permissions::from_mode(mode)).unwrap();
            let files = Files::open_as(std::slice::from_ref(&t.0), me()).unwrap();
            assert_eq!(
                read(&files, &vol.join("key")),
                Err(answer::DENIED),
                "{mode:o}"
            );
        }
    }

    #[test]
    fn a_path_through_more_links_than_the_bound_is_denied() {
        let t = Scratch::new("chain");
        let d = t.0.join("v");
        mkdir(&d);
        std::fs::write(d.join("end"), "x").unwrap();
        // l0 -> l1 -> ... -> l<n> -> end
        let n = MAX_LINKS;
        symlink("end", d.join(format!("l{n}"))).unwrap();
        for i in (0..n).rev() {
            symlink(format!("l{}", i + 1), d.join(format!("l{i}"))).unwrap();
        }
        let files = Files::open_as(std::slice::from_ref(&t.0), me()).unwrap();
        assert_eq!(read(&files, &d.join("l1")), Ok("x".into()));
        assert_eq!(read(&files, &d.join("l0")), Err(answer::DENIED));
    }

    #[test]
    fn a_read_during_swaps_is_one_projections_file_whole() {
        let t = Scratch::new("swap");
        let vol = t.0.join("pod-a/secret");
        project(&vol, "0", "value-0");
        let files = Files::open_as(std::slice::from_ref(&t.0), me()).unwrap();
        let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let swapper = {
            let vol = vol.clone();
            let done = done.clone();
            std::thread::spawn(move || {
                let mut i = 0;
                while !done.load(std::sync::atomic::Ordering::Relaxed) {
                    swap(
                        &vol,
                        &i.to_string(),
                        &(i + 1).to_string(),
                        &format!("value-{}", i + 1),
                    );
                    i += 1;
                    std::thread::sleep(std::time::Duration::from_micros(100));
                }
                i
            })
        };
        for _ in 0..2000 {
            let v = read(&files, &vol.join("key")).expect("a read during a swap");
            assert!(
                v.starts_with("value-") && v[6..].parse::<u32>().is_ok(),
                "{v}"
            );
        }
        done.store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(swapper.join().unwrap() > 0);
    }

    #[test]
    fn a_name_operation_acts_on_the_link_itself() {
        let t = Scratch::new("unlink");
        let vol = t.0.join("pod-a/secret");
        project(&vol, "1", "tok-1");
        let mut files = Files::open_as(std::slice::from_ref(&t.0), me()).unwrap();
        let p = path(&vol.join("key"));
        assert_eq!(files.act((1, 1), dev_fs::UNLINK, -1, &p, &[]), 0);
        assert!(std::fs::symlink_metadata(vol.join("key")).is_err());
        assert_eq!(
            std::fs::read_to_string(vol.join("..1/key")).unwrap(),
            "tok-1"
        );
    }
}
