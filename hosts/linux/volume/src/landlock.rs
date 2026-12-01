//! Landlock: the file server's thread confined to the volume roots.
//!
//! The file server resolves every path beneath a root with `openat2`; the
//! ruleset is the second wall, held by the kernel whatever the server's own
//! code does: the thread that serves `fs` may reach nothing outside the
//! roots, with any access right this kernel's Landlock can deny. It is
//! applied to that thread alone (`landlock_restrict_self` confines the
//! caller), because Landlock also forbids mounting, which the
//! `host_mount` half does on threads of its own.
//!
//! Within the roots, every right but executing, making device nodes and
//! device ioctls is allowed. On a kernel whose Landlock is older than
//! ABI 2, a file is never renamed or linked into another directory (the
//! kernel refuses it), which the file server answers as `CROSS_DEVICE`.
//!
//! Landlock needs `no_new_privs`, which the spawner sets on every provider.
//! A kernel built without Landlock, or booted with it disabled, has none to
//! give: [`restrict_to`] then says so, and the file server is confined by
//! `openat2` alone, stated once in the provider's log.

use std::os::fd::{AsRawFd, OwnedFd};

/// `landlock_create_ruleset`'s flag that asks for the ABI version.
const CREATE_RULESET_VERSION: u32 = 1 << 0;
/// `landlock_add_rule`'s rule type: a path and what lies beneath it.
const RULE_PATH_BENEATH: u32 = 1;

/// Filesystem access rights (`LANDLOCK_ACCESS_FS_*`).
pub mod access {
    pub const EXECUTE: u64 = 1 << 0;
    pub const WRITE_FILE: u64 = 1 << 1;
    pub const READ_FILE: u64 = 1 << 2;
    pub const READ_DIR: u64 = 1 << 3;
    pub const REMOVE_DIR: u64 = 1 << 4;
    pub const REMOVE_FILE: u64 = 1 << 5;
    pub const MAKE_CHAR: u64 = 1 << 6;
    pub const MAKE_DIR: u64 = 1 << 7;
    pub const MAKE_REG: u64 = 1 << 8;
    pub const MAKE_SOCK: u64 = 1 << 9;
    pub const MAKE_FIFO: u64 = 1 << 10;
    pub const MAKE_BLOCK: u64 = 1 << 11;
    pub const MAKE_SYM: u64 = 1 << 12;
    /// ABI 2.
    pub const REFER: u64 = 1 << 13;
    /// ABI 3.
    pub const TRUNCATE: u64 = 1 << 14;
    /// ABI 5.
    pub const IOCTL_DEV: u64 = 1 << 15;
}

/// The rights Landlock of ABI `abi` can deny.
pub fn handled(abi: u32) -> u64 {
    let mut h = (1u64 << 13) - 1;
    if abi >= 2 {
        h |= access::REFER;
    }
    if abi >= 3 {
        h |= access::TRUNCATE;
    }
    if abi >= 5 {
        h |= access::IOCTL_DEV;
    }
    h
}

/// The rights allowed beneath a root: all those handled, less executing,
/// making device nodes and device ioctls.
pub fn allowed(abi: u32) -> u64 {
    handled(abi) & !(access::EXECUTE | access::MAKE_CHAR | access::MAKE_BLOCK | access::IOCTL_DEV)
}

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
}

#[repr(C, packed)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

/// What [`restrict_to`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Confined {
    /// The calling thread is confined to the roots, by Landlock of this ABI.
    InForce(u32),
    /// The host has no Landlock to give (`ENOSYS`: not built in;
    /// `EOPNOTSUPP`: disabled at boot).
    Unavailable(i32),
}

/// The Landlock ABI this kernel offers, or the errno that says it offers
/// none.
pub fn abi() -> Result<u32, i32> {
    // SAFETY: a version query: no attribute, size 0.
    let v = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            core::ptr::null::<RulesetAttr>(),
            0usize,
            CREATE_RULESET_VERSION,
        )
    };
    if v < 0 {
        return Err(
            fluxor_host_lane::answer::host_errno_of(&std::io::Error::last_os_error())
                .unwrap_or(libc::ENOSYS),
        );
    }
    Ok(v as u32)
}

/// Confine the calling thread, and every thread it starts after, to the
/// directories `roots` (descriptors of them): nothing outside them is
/// reached with any right Landlock handles. `Err` for a ruleset the kernel
/// offered and then refused: the thread must not serve.
pub fn restrict_to(roots: &[&OwnedFd]) -> std::io::Result<Confined> {
    let abi = match abi() {
        Ok(v) => v,
        Err(e) if e == libc::ENOSYS || e == libc::EOPNOTSUPP => {
            return Ok(Confined::Unavailable(e));
        }
        Err(e) => return Err(std::io::Error::from_raw_os_error(e)),
    };
    let attr = RulesetAttr {
        handled_access_fs: handled(abi),
    };
    // SAFETY: a live attribute of the size passed.
    let rs = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &attr as *const RulesetAttr,
            core::mem::size_of::<RulesetAttr>(),
            0u32,
        )
    };
    if rs < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: the descriptor just returned, owned from here.
    let rs: OwnedFd = unsafe { std::os::fd::FromRawFd::from_raw_fd(rs as i32) };
    for root in roots {
        let rule = PathBeneathAttr {
            allowed_access: allowed(abi),
            parent_fd: root.as_raw_fd(),
        };
        // SAFETY: a live rule of the type named; `rs` is a ruleset.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                rs.as_raw_fd(),
                RULE_PATH_BENEATH,
                &rule as *const PathBeneathAttr,
                0u32,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    // SAFETY: integer arguments; `rs` is a ruleset. Needs no_new_privs.
    let rc = unsafe { libc::syscall(libc::SYS_landlock_restrict_self, rs.as_raw_fd(), 0u32) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(Confined::InForce(abi))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rights_grow_with_the_abi_and_never_allow_executing() {
        assert_eq!(handled(1), 0x1FFF);
        assert_ne!(handled(2) & access::REFER, 0);
        assert_ne!(handled(3) & access::TRUNCATE, 0);
        for abi in 1..=6 {
            let a = allowed(abi);
            assert_eq!(a & !handled(abi), 0);
            assert_eq!(
                a & (access::EXECUTE | access::MAKE_BLOCK | access::MAKE_CHAR),
                0
            );
            assert_ne!(a & access::WRITE_FILE, 0);
        }
    }
}
