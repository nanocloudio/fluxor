//! What the volume provider enforces, and where it comes from.
//!
//! Every word here reaches the provider from the spawner, never from the
//! runtime: the spawner reads the operator's flags and the node image
//! before the runtime parses anything, tells the provider the policy's
//! words, and refuses a runtime that asks to tell it anything but its
//! clock origin and mailbox sizes (`host_lane::spawner::RUNTIME_TOLD`).
//!
//! | word | from | meaning |
//! |---|---|---|
//! | `mount_root` | spawner, `--mount-root` (default `/var/lib/fluxor/mounts`) | where every mount, projection and tree of `host_mount` lies; made by the spawner and its owner's, never the provider's |
//! | `volume_root` (one per root) | spawner, `--volume-root` (default: the mount root) | the trees `fs` serves; nothing outside them is reached |
//! | `mount_ns` | spawner | `<device>:<inode>` of the spawner's mount namespace, which the provider must share |
//! | `tree_root` | spawner, `--tree-root` (default `/var/lib/fluxor/trees`) | where every `host_tree` tree lies; neither beneath nor above the mount root or a volume root, so no other contract reaches a tree; none told, `host_tree` is not served |
//! | `privilege` | spawner: `user` or `rooted`, the node's privilege mode | a `user` node names a tool directory only when it runs device ops |
//! | `tool_dir` | spawner, `--volume-tool-dir` (default `/usr/sbin` on a `rooted` node, none on a `user` node: no device op runs) | where the device ops' host tools are run from: a directory only this user namespace's root may change — owned by uid 0 as the provider sees it, writable by neither its group nor others, every directory above it the same or (in a user namespace) owned by a user the namespace does not map — and each tool a regular file held the same way; checked at start (`mount::check_tool_dir`) and before each run, never waived. In a user namespace (an unprivileged rig, `unshare -U`) the host's `/usr/sbin` is owned by an unmapped user and refused: the rig names a directory of its own, holding the tools its device ops run (`nbd-client`, `blockdev`, `blkid`, `mkfs`, `fsck` and their `mkfs.<type>`/`fsck.<type>` helpers), empty when it runs none |
//! | `node_volumes` | the image's record (`linux_volume`'s param) | devices this node serves itself that may be mounted all the same |

use std::path::{Component, Path, PathBuf};

use fluxor_host_lane::spawner::PrivilegeMode;

use crate::mount::NodeVolumes;

/// The mount root when the operator names none.
pub const DEFAULT_MOUNT_ROOT: &str = "/var/lib/fluxor/mounts";

/// The device tools' directory when the operator names none.
pub const DEFAULT_TOOL_DIR: &str = "/usr/sbin";

/// What the provider serves under.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub mount_root: PathBuf,
    pub volume_roots: Vec<PathBuf>,
    pub node_volumes: NodeVolumes,
    /// The mount namespace the spawner runs in, `(device, inode)`; `None`
    /// when it stated none.
    pub mount_ns: Option<(u64, u64)>,
    /// How the node runs; `None` when the spawner told no mode (a provider
    /// run by hand), served as `rooted` is.
    pub privilege: Option<PrivilegeMode>,
    /// Where the device ops' host tools are run from; `None`: the node runs
    /// no device op (a `user` node that names no tool directory).
    pub tool_dir: Option<PathBuf>,
    /// Where `host_tree`'s trees lie; `None`: it is not served.
    pub tree_root: Option<PathBuf>,
}

/// Whether `p` is an absolute path with no `.` or `..` component: a root
/// is named exactly.
fn plain_absolute(p: &Path) -> bool {
    p.is_absolute()
        && p.components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
}

impl Policy {
    /// The policy of the spawner's `told` words and the image's `args`
    /// words (the provider's argument, its `module_type` word already
    /// removed). `Err` names what is refused.
    pub fn from_words(
        told: &[(String, String)],
        args: &[(String, String)],
    ) -> Result<Policy, String> {
        let mut mount_root = None;
        let mut volume_roots = Vec::new();
        let mut mount_ns = None;
        let mut tool_dir = None;
        let mut privilege = None;
        let mut tree_root = None;
        for (k, v) in told {
            match k.as_str() {
                "mount_root" => mount_root = Some(PathBuf::from(v)),
                "tool_dir" => tool_dir = Some(PathBuf::from(v)),
                PrivilegeMode::WORD => {
                    privilege = Some(
                        PrivilegeMode::parse(v)
                            .ok_or_else(|| format!("privilege `{v}` is not user or rooted"))?,
                    );
                }
                "tree_root" => tree_root = Some(PathBuf::from(v)),
                "volume_root" => volume_roots.push(PathBuf::from(v)),
                "mount_ns" => {
                    let parsed = v
                        .split_once(':')
                        .and_then(|(d, i)| Some((d.parse().ok()?, i.parse().ok()?)));
                    mount_ns = Some(
                        parsed.ok_or_else(|| format!("mount_ns `{v}` is not <device>:<inode>"))?,
                    );
                }
                // The runtime's own words, which carry no authority.
                "clock_origin_us" | "mailbox_bytes" => {}
                other => return Err(format!("told `{other}`, which is no word of its policy")),
            }
        }
        let mut node_volumes = NodeVolumes::default();
        for (k, v) in args {
            match k.as_str() {
                "node_volumes" => node_volumes = NodeVolumes::parse(v)?,
                // The composer's words: what it serves, which ports are wired.
                "serves" | "wired" => {}
                other => return Err(format!("unknown argument `{other}`")),
            }
        }
        let mount_root = mount_root.ok_or("the spawner told no mount_root")?;
        // A rooted node runs the device ops from the default directory when
        // it names none; a user node runs none unless it names one.
        if tool_dir.is_none() && privilege != Some(PrivilegeMode::User) {
            tool_dir = Some(PathBuf::from(DEFAULT_TOOL_DIR));
        }
        if volume_roots.is_empty() {
            volume_roots.push(mount_root.clone());
        }
        for r in std::iter::once(&mount_root)
            .chain(&volume_roots)
            .chain(tool_dir.iter())
            .chain(tree_root.iter())
        {
            if !plain_absolute(r) {
                return Err(format!(
                    "`{}` is not an absolute path without `.` or `..`",
                    r.display()
                ));
            }
        }
        if let Some(t) = &tree_root {
            if let Some(r) = std::iter::once(&mount_root)
                .chain(&volume_roots)
                .find(|r| t.starts_with(r) || r.starts_with(t))
            {
                return Err(format!(
                    "the tree root {} overlaps {}: a tree is reached through host_tree alone",
                    t.display(),
                    r.display()
                ));
            }
        }
        Ok(Policy {
            mount_root,
            volume_roots,
            node_volumes,
            mount_ns,
            privilege,
            tool_dir,
            tree_root,
        })
    }

    /// Whether this process runs in the mount namespace the spawner stated.
    /// `Err` says why not.
    pub fn check_mount_ns(&self) -> Result<(), String> {
        let Some(want) = self.mount_ns else {
            return Ok(());
        };
        let have = own_mount_ns().map_err(|e| format!("its mount namespace: {e}"))?;
        if have != want {
            return Err(format!(
                "it runs in mount namespace {}:{}, not the spawner's {}:{}: the volume provider \
                 mounts in the namespace it shares with the runtime",
                have.0, have.1, want.0, want.1
            ));
        }
        Ok(())
    }
}

/// `(device, inode)` of this process's mount namespace.
pub fn own_mount_ns() -> std::io::Result<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata("/proc/self/ns/mnt")?;
    Ok((m.dev(), m.ino()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    #[test]
    fn the_volume_roots_default_to_the_mount_root() {
        let p = Policy::from_words(&w(&[("mount_root", "/m")]), &[]).unwrap();
        assert_eq!(p.volume_roots, vec![PathBuf::from("/m")]);
        let p = Policy::from_words(
            &w(&[
                ("mount_root", "/m"),
                ("volume_root", "/v1"),
                ("volume_root", "/v2"),
            ]),
            &w(&[("node_volumes", "/dev/nbd0,/dev/nbd1"), ("serves", "fs")]),
        )
        .unwrap();
        assert_eq!(p.volume_roots.len(), 2);
        assert_eq!(p.node_volumes.0.len(), 2);
    }

    #[test]
    fn a_user_node_runs_device_ops_only_from_a_tool_directory_it_names() {
        let m = ("mount_root", "/m");
        let p = Policy::from_words(&w(&[m]), &[]).unwrap();
        assert_eq!(p.tool_dir, Some(PathBuf::from(DEFAULT_TOOL_DIR)));
        let p = Policy::from_words(&w(&[m, ("privilege", "rooted")]), &[]).unwrap();
        assert_eq!(p.privilege, Some(PrivilegeMode::Rooted));
        assert_eq!(p.tool_dir, Some(PathBuf::from(DEFAULT_TOOL_DIR)));
        let p = Policy::from_words(&w(&[m, ("privilege", "user")]), &[]).unwrap();
        assert_eq!(p.tool_dir, None);
        let p =
            Policy::from_words(&w(&[m, ("privilege", "user"), ("tool_dir", "/t")]), &[]).unwrap();
        assert_eq!(p.tool_dir, Some(PathBuf::from("/t")));
        assert!(Policy::from_words(&w(&[m, ("privilege", "root")]), &[]).is_err());
    }

    #[test]
    fn a_word_that_is_not_the_policys_is_refused() {
        // The runtime may tell its clock and mailboxes, nothing else.
        assert!(Policy::from_words(
            &w(&[
                ("mount_root", "/m"),
                ("volume_root", "/v"),
                ("clock_origin_us", "1")
            ]),
            &[]
        )
        .is_ok());
        assert!(Policy::from_words(&w(&[("mount_root", "/m"), ("root", "/")]), &[]).is_err());
        assert!(Policy::from_words(&w(&[]), &[]).is_err(), "no mount root");
        assert!(
            Policy::from_words(&w(&[("mount_root", "/m"), ("tool_dir", "sbin")]), &[]).is_err(),
            "a tool directory is absolute"
        );
        assert!(Policy::from_words(&w(&[("mount_root", "rel")]), &[]).is_err());
        assert!(Policy::from_words(
            &w(&[("mount_root", "/m"), ("volume_root", "/m/../etc")]),
            &[]
        )
        .is_err());
        assert!(
            Policy::from_words(&w(&[("mount_root", "/m")]), &w(&[("node_volumes", "nbd0")]))
                .is_err()
        );
        assert!(
            Policy::from_words(&w(&[("mount_root", "/m")]), &w(&[("volume_root", "/")])).is_err(),
            "a root is the spawner's word, never the image's argument"
        );
    }

    #[test]
    fn the_tree_root_lies_apart_from_every_other_root() {
        let p = Policy::from_words(
            &w(&[
                ("mount_root", "/m"),
                ("volume_root", "/v"),
                ("tree_root", "/t"),
            ]),
            &[],
        )
        .unwrap();
        assert_eq!(p.tree_root, Some(PathBuf::from("/t")));
        for t in ["/m/trees", "/v/t", "/", "/m/../t", "trees"] {
            assert!(
                Policy::from_words(
                    &w(&[
                        ("mount_root", "/m"),
                        ("volume_root", "/v"),
                        ("tree_root", t)
                    ]),
                    &[]
                )
                .is_err(),
                "{t}"
            );
        }
        assert!(
            Policy::from_words(&w(&[("mount_root", "/m")]), &w(&[("tree_root", "/t")])).is_err(),
            "a root is the spawner's word"
        );
    }

    #[test]
    fn the_mount_namespace_is_checked_when_stated() {
        let own = own_mount_ns().unwrap();
        let mut p = Policy::from_words(&w(&[("mount_root", "/m")]), &[]).unwrap();
        assert!(p.check_mount_ns().is_ok());
        p.mount_ns = Some(own);
        assert!(p.check_mount_ns().is_ok());
        p.mount_ns = Some((own.0, own.1 + 1));
        assert!(p.check_mount_ns().is_err());
    }
}
