//! `fluxor-provider-volume` — the node's volumes on a Linux host, as the
//! host provider that realises `linux_volume`: the `host_mount` contract,
//! and the files of the volumes the node graph reads and writes as `fs`.
//!
//! - [`mount`]: `host_mount` — mounting a block device under the mount
//!   root and unmounting it strictly, projections, tree removal, group
//!   ownership and exact directory modes, each off the lane's thread and
//!   answered through the caller's retry. Held to the mount root, and
//!   refusing a device this node serves itself unless the image declares it
//!   a node volume; and the devices beneath them — attaching this node's
//!   own export to a network block device, detaching, flushing, probing,
//!   making and checking a filesystem — as typed ops. Needs the `mount`
//!   privilege (`CAP_SYS_ADMIN`).
//! - [`files`]: `fs` over the volume roots, under the `file_authority`
//!   privilege (`CAP_DAC_OVERRIDE`, `CAP_FOWNER`, `CAP_CHOWN`): every path
//!   resolved beneath one root with `openat2(RESOLVE_BENEATH |
//!   RESOLVE_NO_MAGICLINKS)` — a link that stays beneath the root is
//!   followed, one that leaves it is `DENIED` — on a thread of its own that
//!   holds no mount privilege and confines itself to the roots with
//!   Landlock ([`landlock`]) where the host has it.
//! - [`trees`]: `host_tree` under the tree root — workload roots built
//!   entry by entry with their owners, groups and modes, published whole
//!   and removed whole, on a thread of its own holding `file_authority`'s
//!   capabilities and `CAP_FSETID`, resolving inside each tree as its root
//!   would and confined to the tree root with Landlock where the host has it.
//! - [`policy`]: the mount root, the volume roots, the node volumes and the
//!   mount namespace — from the spawner, which read them from the operator
//!   and the node image; never from the runtime.
//! - [`serve`]: the lane handler.
//!
//! The provider runs under the spawner's provider identity, never root. It
//! shares the runtime's mount namespace and its propagation (the spawner
//! starts it there and tells it which, and it refuses to serve in another):
//! a mount it makes is one the runtime and its workloads see.

#![allow(
    unsafe_code,
    reason = "mount(2), umount2(2), openat2(2), the *at calls on held descriptors, statx, \
              directory streams, per-thread capset and the Landlock calls are system calls with \
              no safe std equivalent"
)]

pub mod files;
pub mod landlock;
pub mod mount;
pub mod policy;
pub mod serve;
pub mod trees;

/// The answers this provider gives: the registry's. A host error becomes
/// one through `fluxor_host_lane::answer`.
pub(crate) use fluxor_abi::answer;
