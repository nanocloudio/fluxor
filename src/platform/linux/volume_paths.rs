//! The node's own file system stops at the volumes.
//!
//! The platform's `fs` (`providers::linux_fs_dispatch`) is the host file
//! system for the node's modules. The files beneath the mount root, the
//! volume roots and the tree root are the volume provider's
//! (`linux_volume`, under its `file_authority` privilege and confined to
//! those roots): a module reaches a volume's by binding the name `volumes`,
//! a workload root's through `host_tree`. So the runtime never reads
//! or writes a volume's files itself — there is one path to them, not two —
//! and every path op the platform's `fs` takes is refused (`DENIED`) when
//! its path lies beneath one of those roots, after resolving `..`, a
//! relative path and every symbolic link of the part that exists.
//!
//! This is the runtime keeping to its side, not the boundary: the volume
//! provider's own confinement and, once the runtime holds no privilege, the
//! host's permissions are.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

use crate::abi::contracts::storage::fs as dev_fs;
use crate::kernel::module::user_span::UserSpan;
use crate::kernel::sys::answer;

/// The roots the volume provider serves, each resolved once: the mount
/// root, every `--volume-root` and the tree root.
fn roots() -> &'static [PathBuf] {
    static ROOTS: OnceLock<Vec<PathBuf>> = OnceLock::new();
    ROOTS.get_or_init(|| {
        let f = super::flags::get();
        std::iter::once(super::flags::mount_root_of(f))
            .chain(f.volume_roots.iter().cloned())
            .chain(std::iter::once(super::flags::tree_root_of(f)))
            .map(|r| resolved(&r))
            .collect()
    })
}

/// `p` made absolute, its `..` taken lexically, and the longest part of it
/// that exists resolved through its symbolic links.
pub fn resolved(p: &Path) -> PathBuf {
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(p)
    };
    let mut lexical = PathBuf::new();
    for c in abs.components() {
        match c {
            Component::ParentDir => {
                lexical.pop();
            }
            Component::CurDir => {}
            c => lexical.push(c),
        }
    }
    let mut head = lexical.clone();
    let mut tail = Vec::new();
    loop {
        if let Ok(real) = std::fs::canonicalize(&head) {
            return tail.iter().rev().fold(real, |acc: PathBuf, n| acc.join(n));
        }
        match (head.file_name().map(OsStr::to_os_string), head.parent()) {
            (Some(n), Some(up)) => {
                tail.push(n);
                head = up.to_path_buf();
            }
            _ => return lexical,
        }
    }
}

/// Whether `path` lies beneath one of `roots`, resolved as [`resolved`]
/// resolves it.
pub fn beneath(roots: &[PathBuf], path: &[u8]) -> bool {
    let p = resolved(Path::new(OsStr::from_bytes(path)));
    roots.iter().any(|r| p.starts_with(r))
}

/// The paths an `fs` op names in `arg`.
fn paths_of(opcode: u32, arg: &[u8]) -> Vec<&[u8]> {
    let two = |a: &'_ [u8]| -> Option<(usize, usize, usize)> {
        let al = usize::from(u16::from_le_bytes([*a.first()?, *a.get(1)?]));
        let at = 2 + al;
        let bl = usize::from(u16::from_le_bytes([*a.get(at)?, *a.get(at + 1)?]));
        Some((al, at + 2, bl))
    };
    match opcode {
        dev_fs::OPEN
        | dev_fs::OPEN_CREATE
        | dev_fs::OPENDIR
        | dev_fs::UNLINK
        | dev_fs::MKDIR
        | dev_fs::RMDIR
        | dev_fs::FSYNC_NAME => vec![arg],
        dev_fs::TRUNCATE => arg.get(8..).into_iter().collect(),
        dev_fs::READLINK => arg
            .get(..2)
            .map(|b| usize::from(u16::from_le_bytes([b[0], b[1]])))
            .and_then(|n| arg.get(2..2 + n))
            .into_iter()
            .collect(),
        dev_fs::LINK | dev_fs::RENAME => match two(arg) {
            Some((al, bat, bl)) => [arg.get(2..2 + al), arg.get(bat..bat + bl)]
                .into_iter()
                .flatten()
                .collect(),
            None => Vec::new(),
        },
        _ => Vec::new(),
    }
}

/// The node's `fs`: the platform's, refusing what lies beneath a volume
/// root or the mount root.
pub fn node_fs_dispatch(handle: i32, opcode: u32, arg: &mut [u8], data: UserSpan<'_>) -> i32 {
    let roots = roots();
    if paths_of(opcode, arg)
        .iter()
        .any(|p| !p.is_empty() && beneath(roots, p))
    {
        return answer::DENIED;
    }
    super::providers::linux_fs_dispatch(handle, opcode, arg, data)
}
