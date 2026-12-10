//! Resolving a path beneath a directory through the links its provider
//! made, and no others.
//!
//! A provider that serves or binds files beneath a root it shares with
//! workloads (the volume provider's `fs`, the workload provider's volume
//! sources) follows a symbolic link only when no workload could have made
//! it: a projection's own links (each name a link through `..data` to a
//! `..<timestamp>` directory, swapped by one rename). A link is followed
//! when
//!
//! - the link and the directory holding it are owned by `owner`, the
//!   providers' uid, which no workload holds or maps;
//! - that directory has no group or other write bit, so no one else adds a
//!   name to it;
//! - its target is relative and stays inside that directory: no `..`
//!   component, no leading `/`;
//! - it is one of at most [`MAX_LINKS`] in the path.
//!
//! Any other link on the way, the last component's included, is `DENIED`.
//! A path with no link resolves in one `openat2(RESOLVE_BENEATH |
//! RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`; one with a link is walked
//! a component at a time from descriptors the walk holds, and walked again
//! when a projection's swap removes a directory it was crossing, so one
//! open is one projection's file, whole.

use std::ffi::{CStr, CString};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use fluxor_abi::answer;

/// The longest link target followed.
const TARGET_MAX: usize = 255;

fn last_errno() -> i32 {
    crate::answer::last_answer()
}

/// How often a resolution the kernel could not hold beneath the root
/// against a concurrent rename (`EAGAIN`), or a walk whose projection was
/// swapped under it, is tried again before it is answered.
const RESOLVE_TRIES: usize = 8;

/// The links one path may follow.
pub const MAX_LINKS: usize = 8;

/// Beneath the directory, through no link of any kind.
const RESOLVE_NO_LINKS: u64 =
    libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS;

/// The answer for a host errno, a link the server does not follow included.
fn answer_of_errno(e: i32) -> i32 {
    match e {
        // A link not followed (`ELOOP`) or a path that would leave the
        // directory (`EXDEV`) is refused, as a path outside the roots is.
        libc::ELOOP | libc::EXDEV => answer::DENIED,
        e => crate::answer::answer_of(e),
    }
}

/// One `openat2` of `rel` beneath `dir` through no link; the host errno on
/// failure.
fn openat2_raw(dir: &OwnedFd, rel: &CStr, flags: i32, mode: u32) -> Result<OwnedFd, i32> {
    // SAFETY: open_how is plain integers; all-zero is its empty value.
    let mut how: libc::open_how = unsafe { core::mem::zeroed() };
    how.flags = (flags | libc::O_CLOEXEC) as u64;
    how.mode = if flags & libc::O_CREAT != 0 {
        u64::from(mode)
    } else {
        0
    };
    how.resolve = RESOLVE_NO_LINKS;
    let mut tries = 0;
    loop {
        // SAFETY: `how` is live for its size; `rel` NUL-terminated; `dir`
        // open.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                dir.as_raw_fd(),
                rel.as_ptr(),
                &how as *const libc::open_how,
                core::mem::size_of::<libc::open_how>(),
            )
        };
        if fd >= 0 {
            // SAFETY: a descriptor just returned, owned by nobody else.
            return Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) });
        }
        tries += 1;
        match crate::answer::last_host_errno() {
            libc::EAGAIN if tries < RESOLVE_TRIES => continue,
            e => return Err(e),
        }
    }
}

/// Why a walk stopped short.
enum Stop {
    /// The answer to give.
    Answer(i32),
    /// A directory a followed link led into is gone: a projection was
    /// swapped meanwhile. Walked again.
    Swapped,
}

/// Open `comps` beneath `root` with `flags` (and `mode`, creating),
/// following only the links `owner` made (see the module's rule). The
/// answer when it cannot: `DENIED` for a link not followed or a path that
/// would leave `root`.
pub fn resolve(
    root: &OwnedFd,
    comps: &[&[u8]],
    flags: i32,
    mode: u32,
    owner: u32,
) -> Result<OwnedFd, i32> {
    match openat2_raw(root, &joined(comps)?, flags, mode) {
        Ok(fd) => return Ok(fd),
        Err(libc::ELOOP) => {}
        Err(e) => return Err(answer_of_errno(e)),
    }
    let mut tries = 0;
    loop {
        match walk(root, comps, flags, mode, owner) {
            Ok(fd) => return Ok(fd),
            Err(Stop::Answer(a)) => return Err(a),
            Err(Stop::Swapped) => {
                tries += 1;
                if tries >= RESOLVE_TRIES {
                    return Err(answer::NOT_FOUND);
                }
            }
        }
    }
}

/// [`resolve`]'s walk: one component at a time, from descriptors it holds,
/// each followed link checked before its target is walked.
fn walk(
    root: &OwnedFd,
    comps: &[&[u8]],
    flags: i32,
    mode: u32,
    owner: u32,
) -> Result<OwnedFd, Stop> {
    let errno = |e: i32| Stop::Answer(answer_of_errno(e));
    let mut cur = openat2_raw(root, c".", libc::O_PATH | libc::O_DIRECTORY, 0).map_err(errno)?;
    let mut rest: std::collections::VecDeque<Vec<u8>> = comps.iter().map(|c| c.to_vec()).collect();
    let mut links = 0usize;
    while let Some(c) = rest.pop_front() {
        let leaf = name(&c).map_err(Stop::Answer)?;
        let last = rest.is_empty();
        let (f, m) = if last {
            (flags, mode)
        } else {
            (libc::O_PATH | libc::O_DIRECTORY, 0)
        };
        match openat2_raw(&cur, &leaf, f, m) {
            Ok(fd) if last => return Ok(fd),
            Ok(fd) => {
                cur = fd;
                continue;
            }
            Err(libc::ELOOP) => {}
            Err(libc::ENOENT) if links > 0 => return Err(Stop::Swapped),
            Err(e) => return Err(errno(e)),
        }
        links += 1;
        if links > MAX_LINKS {
            return Err(Stop::Answer(answer::DENIED));
        }
        let target = owned_link(&cur, &leaf, owner).map_err(Stop::Answer)?;
        let tcomps = link_target(&target).ok_or(Stop::Answer(answer::DENIED))?;
        for t in tcomps.into_iter().rev() {
            rest.push_front(t);
        }
    }
    // No component names the root itself; `.` opened above.
    openat2_raw(&cur, c".", flags, mode).map_err(errno)
}

/// The target of the link `leaf` in `dir`, when `owner` made it: the link
/// and `dir` owned by `owner`, and `dir` writable by no one else. `DENIED`
/// for any other link, or for a name that is no link at all (a magic link
/// refused on the way).
fn owned_link(dir: &OwnedFd, leaf: &CStr, owner: u32) -> Result<Vec<u8>, i32> {
    // SAFETY: `leaf` NUL-terminated; `dir` open.
    let raw = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            leaf.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(last_errno());
    }
    // SAFETY: a descriptor just returned, owned from here.
    let link = unsafe { OwnedFd::from_raw_fd(raw) };
    let ls = fstat(&link)?;
    let ds = fstat(dir)?;
    if ls.st_mode & libc::S_IFMT != libc::S_IFLNK
        || ls.st_uid != owner
        || ds.st_uid != owner
        || ds.st_mode & 0o022 != 0
    {
        return Err(answer::DENIED);
    }
    let mut buf = vec![0u8; TARGET_MAX + 1];
    // SAFETY: `link` is an `O_PATH` descriptor of the link, which an empty
    // path names; `buf` is live for its length.
    let n = unsafe {
        libc::readlinkat(
            link.as_raw_fd(),
            c"".as_ptr(),
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len(),
        )
    };
    if n < 0 {
        return Err(last_errno());
    }
    let n = n as usize;
    if n > TARGET_MAX {
        return Err(answer::DENIED);
    }
    buf.truncate(n);
    Ok(buf)
}

/// A followed link's target as components, when it stays inside the
/// directory that holds the link: relative, no `..`, no NUL, and naming
/// something below the directory rather than the directory itself.
fn link_target(t: &[u8]) -> Option<Vec<Vec<u8>>> {
    if t.first() == Some(&b'/') || t.contains(&0) {
        return None;
    }
    let mut out = Vec::new();
    for c in t.split(|&b| b == b'/') {
        match c {
            b"" | b"." => {}
            b".." => return None,
            c => out.push(c.to_vec()),
        }
    }
    (!out.is_empty()).then_some(out)
}

/// A path's components below its root, `/`-joined (`.` for the root).
fn joined(comps: &[&[u8]]) -> Result<CString, i32> {
    if comps.is_empty() {
        return Ok(c".".to_owned());
    }
    CString::new(comps.join(&b'/')).map_err(|_| answer::INVALID)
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
