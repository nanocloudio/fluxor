//! `fluxor-provider-workload` — workloads as host processes on a Linux
//! host, as the host provider that realises `linux_workload`: the
//! `workload` contract's host-process source kind (reached by binding the
//! name `host`), `host_process`'s `CAPS`, and sessions — a command or a
//! terminal joined to a workload, a workload's own output — on its lanes.
//!
//! - [`policy`]: the source roots, the ids, the capability ceiling, whether
//!   a null sandbox runs at all and the control-group subtree — from the
//!   spawner, never the runtime — and the check of every CREATE against
//!   them.
//! - [`source`]: a CREATE's host-process source and options.
//! - [`plan`]: a spawn planned before the fork.
//! - [`userns`]: an isolated workload's user namespace (a slice of 65536
//!   of the policy's ids, its sandbox slot's) and its root and volumes
//!   mounted mapped through it.
//! - [`child`]: what the forked children run.
//! - [`sandbox`]: spawn, lifecycle, control groups, the owner's network
//!   handle, the restart sweep.
//! - [`session`]: sessions multiplexed on a lane, with credit.
//! - [`serve`]: the lane handler.
//!
//! The provider runs under the spawner's provider identity, never root,
//! with the `isolate` privilege (namespaces, control groups, pivots and
//! mounts inside sandboxes: `CAP_SYS_ADMIN`, `CAP_SYS_CHROOT`, `CAP_KILL`,
//! `CAP_SETPCAP`) and the `identity` privilege (the policy's ids:
//! `CAP_SETUID`, `CAP_SETGID`).

#![allow(
    unsafe_code,
    reason = "fork, setns, unshare, open_tree, move_mount, mount_setattr, fsopen/fsmount, \
              pivot_root, the id maps, pseudo-terminals, epoll and descriptor passing are \
              system calls with no safe std equivalent"
)]

pub mod builders;
pub mod child;
pub mod netdecl;
pub mod plan;
pub mod policy;
pub mod sandbox;
pub mod serve;
pub mod session;
pub mod source;
pub mod userns;
