//! The Linux platform's owner release, library half.
//!
//! The kernel delivers one release edge for every owner it frees
//! (`provider::notify_owner_released`, at the top of
//! `scheduler::free_owner`), whichever path freed it: the drain driver, the
//! workload verbs (KILL/DESTROY), `reconfigure::FREE_OWNER`, admission
//! rollback. The `workload` provider observes it (`OWNER_RELEASED`) and
//! answers it here, so what an owner holds through this library's providers
//! goes with the owner on every one of those paths, and no path has to
//! remember to close anything itself.

use crate::kernel::workload::owner::OwnerHandle;

/// Release everything `owner` holds through this library's providers, while
/// the owner still resolves: the host files (the node's own file system,
/// never a volume's: `volume_paths`) and the processes an owner acting with
/// the node's authority opened and spawned. Its host-process workloads and
/// their sessions are the workload provider's, its network endpoints the
/// network provider's and the volume files it opened the volume provider's:
/// each observes the same release through its `host_lane` (and hears every
/// calling module that goes), and has let go of them when its observer
/// returns. The runtime holds no sandbox and no volume file to release.
pub fn release_owner(owner: OwnerHandle) {
    if owner.is_node() {
        return;
    }
    // SAFETY: owner release runs on the scheduler thread, as every dispatch.
    unsafe {
        super::providers::release_owner_files(owner);
        super::providers::release_owner_procs(owner);
    }
}
