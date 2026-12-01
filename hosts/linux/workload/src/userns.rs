//! An isolated workload's user namespace, and its root and volumes mounted
//! mapped through it.
//!
//! [`create`] makes the namespace and writes its maps: the workload's ids
//! `0..65536` are the host's `base..base + 65536`, the slice of the policy's
//! range its sandbox slot names. The provider writes them (it holds the
//! `identity` privilege: `CAP_SETUID`, `CAP_SETGID` over the host's ids),
//! from a helper child that made the namespace and waits until it is held
//! by descriptor.
//!
//! [`mapped_tree`] clones a source beneath a policy root (resolved through
//! no symbolic link) and mounts the clone mapped through the namespace
//! (`mount_setattr(MOUNT_ATTR_IDMAP)`), detached, in the provider's own
//! mount namespace (the `isolate` privilege): the workload's init attaches
//! it. Through such a mount, on-disk id `n` is the workload's `n`, so what
//! the workload makes lands unshifted. A filesystem that cannot be mounted
//! mapped is named in the log and the spawn refused (`EOPNOTSUPP`): an
//! isolated workload never runs without its namespace.

use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use fluxor_abi::answer;

use crate::plan::{openat2_raw, SLICE};

/// `mount_setattr(2)`'s id-mapping attribute (`<linux/mount.h>`).
const MOUNT_ATTR_IDMAP: u64 = 0x0010_0000;

/// The Fluxor answer for this thread's last host error.
fn neg_errno() -> i32 {
    fluxor_host_lane::answer::last_answer()
}

/// A user namespace whose ids `0..65536` are the host's `base..`, held by
/// descriptor. Errno of the step the host refused.
pub fn create(base: u32) -> Result<OwnedFd, i32> {
    let mut ready = [0i32; 2];
    let mut release = [0i32; 2];
    // SAFETY: two-element arrays, writable for the calls.
    unsafe {
        if libc::pipe2(ready.as_mut_ptr(), libc::O_CLOEXEC) != 0 {
            return Err(neg_errno());
        }
        if libc::pipe2(release.as_mut_ptr(), libc::O_CLOEXEC) != 0 {
            libc::close(ready[0]);
            libc::close(ready[1]);
            return Err(neg_errno());
        }
    }
    // SAFETY: the helper runs only system calls and `_exit`s.
    let child = unsafe { libc::fork() };
    if child < 0 {
        let e = neg_errno();
        // SAFETY: our descriptors, closed once.
        unsafe {
            for fd in [ready[0], ready[1], release[0], release[1]] {
                libc::close(fd);
            }
        }
        return Err(e);
    }
    if child == 0 {
        // SAFETY: the forked helper, single-threaded, async-signal-safe.
        unsafe {
            libc::close(ready[0]);
            libc::close(release[1]);
            let ok: u8 = u8::from(libc::unshare(libc::CLONE_NEWUSER) == 0);
            libc::write(ready[1], (&raw const ok).cast(), 1);
            let mut b = [0u8; 1];
            libc::read(release[0], b.as_mut_ptr().cast(), 1);
            libc::_exit(0);
        }
    }
    // SAFETY: our ends, closed once.
    unsafe {
        libc::close(ready[1]);
        libc::close(release[0]);
    }
    let mut ok = [0u8; 1];
    // SAFETY: our pipe's read end.
    let n = unsafe { libc::read(ready[0], ok.as_mut_ptr().cast(), 1) };
    let result = if n == 1 && ok[0] == 1 {
        write_maps(child, base).and_then(|()| {
            let path =
                CString::new(format!("/proc/{child}/ns/user")).map_err(|_| answer::INVALID)?;
            // SAFETY: a NUL-terminated path.
            let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
            if fd < 0 {
                return Err(neg_errno());
            }
            // SAFETY: a descriptor just returned to us.
            Ok(unsafe { OwnedFd::from_raw_fd(fd) })
        })
    } else {
        Err(answer::DENIED)
    };
    // SAFETY: our descriptors; the helper ends once its release closes.
    unsafe {
        libc::close(ready[0]);
        libc::close(release[1]);
        let mut st = 0;
        while libc::waitpid(child, &mut st, 0) < 0
            && fluxor_host_lane::answer::last_host_errno() == libc::EINTR
        {}
    }
    if let Err(e) = result {
        log::warn!(
            "[workload] a user namespace of ids {base}..{} could not be made (answer {e})",
            u64::from(base) + u64::from(SLICE),
        );
    }
    result
}

/// Write `pid`'s user namespace maps: `0 base 65536` for uids and gids.
fn write_maps(pid: i32, base: u32) -> Result<(), i32> {
    let map = format!("0 {base} {SLICE}\n");
    for f in ["uid_map", "gid_map"] {
        std::fs::write(format!("/proc/{pid}/{f}"), map.as_bytes())
            .map_err(|e| fluxor_host_lane::answer::answer_of_io(&e))?;
    }
    Ok(())
}

/// The name of the filesystem `fd` is on, for a refusal.
fn filesystem_name(fd: RawFd) -> String {
    // SAFETY: a zeroed statfs is a valid out-parameter.
    let mut st: libc::statfs = unsafe { core::mem::zeroed() };
    // SAFETY: `st` is writable for the call.
    if unsafe { libc::fstatfs(fd, &mut st) } != 0 {
        return "an unknown filesystem".into();
    }
    let magic = st.f_type as u64;
    let name = match magic {
        0x6969 => "nfs",
        0x6573_5546 => "fuse",
        0x0102_1994 => "tmpfs",
        0xEF53 => "ext4",
        0x5846_5342 => "xfs",
        0x9123_683E => "btrfs",
        0x794C_7630 => "overlayfs",
        0x4d44 => "vfat",
        0x2011_BAB0 => "exfat",
        0xFF53_4D42 => "cifs",
        0x0102_0304 => "squashfs",
        _ => return format!("filesystem type {magic:#x}"),
    };
    name.into()
}

/// The tree at `rel` beneath `root` (resolved through no symbolic link),
/// cloned whole and mounted mapped through user namespace `ns` with the
/// `MOUNT_ATTR_*` `attrs`, detached. `EOPNOTSUPP` for a filesystem that
/// cannot be mounted mapped (logged by name), else the step's errno.
pub fn mapped_tree(root: &Path, rel: &Path, ns: &OwnedFd, attrs: u64) -> Result<OwnedFd, i32> {
    let root_c = CString::new(root.as_os_str().as_bytes()).map_err(|_| answer::INVALID)?;
    let rel_c = CString::new(rel.as_os_str().as_bytes()).map_err(|_| answer::INVALID)?;
    // SAFETY: a NUL-terminated path.
    let rfd = unsafe {
        libc::open(
            root_c.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if rfd < 0 {
        return Err(neg_errno());
    }
    // SAFETY: a descriptor just returned to us.
    let rfd = unsafe { OwnedFd::from_raw_fd(rfd) };
    let src = openat2_raw(
        rfd.as_raw_fd(),
        rel_c.as_ptr(),
        libc::O_PATH | libc::O_NOFOLLOW,
        libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS,
    );
    if src < 0 {
        return Err(if src == -libc::ELOOP {
            answer::INVALID
        } else {
            fluxor_host_lane::answer::answer_of(src.saturating_neg())
        });
    }
    // SAFETY: a descriptor just returned to us.
    let src = unsafe { OwnedFd::from_raw_fd(src) };
    // SAFETY: integer arguments and a NUL-terminated empty path.
    let tree = unsafe {
        libc::syscall(
            libc::SYS_open_tree,
            src.as_raw_fd(),
            c"".as_ptr(),
            libc::OPEN_TREE_CLONE
                | libc::OPEN_TREE_CLOEXEC
                | libc::AT_RECURSIVE as libc::c_uint
                | libc::AT_EMPTY_PATH as libc::c_uint,
        )
    } as i32;
    if tree < 0 {
        return Err(neg_errno());
    }
    // SAFETY: a descriptor just returned to us.
    let tree = unsafe { OwnedFd::from_raw_fd(tree) };
    // Private: a clone of a shared mount joins its peer group, and what the
    // workload mounts beneath it would propagate back to the host's.
    let a = libc::mount_attr {
        attr_set: attrs | MOUNT_ATTR_IDMAP,
        attr_clr: 0,
        propagation: libc::MS_PRIVATE,
        userns_fd: ns.as_raw_fd() as u64,
    };
    // SAFETY: a live mount_attr of the size passed, on our own descriptor.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            tree.as_raw_fd(),
            c"".as_ptr(),
            (libc::AT_EMPTY_PATH | libc::AT_RECURSIVE) as libc::c_uint,
            &a as *const libc::mount_attr,
            core::mem::size_of::<libc::mount_attr>(),
        )
    };
    if rc != 0 {
        let e = std::io::Error::last_os_error();
        log::warn!(
            "[workload] {} ({}) cannot be mounted mapped into a workload's user namespace: {e}; \
             an isolated workload runs only in a namespace of its own, so it is refused",
            root.join(rel).display(),
            filesystem_name(src.as_raw_fd())
        );
        return Err(answer::WRONG_MODE);
    }
    Ok(tree)
}

/// Whether this host can make a user namespace with a slice of maps at
/// all: probed once, with the policy's first slice. A provider that cannot
/// runs no isolated workload.
pub fn available(base: u32) -> bool {
    create(base).is_ok()
}
