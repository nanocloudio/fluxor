//! The Linux runtime's own `workload` and `host_process` providers.
//!
//! - `workload`: the kernel's graph backend (`workload_graph`), as on
//!   every target — an fmod graph or pack staged into this runtime's live
//!   graph, and the owner facts (`OWNERS`). Workloads as host processes are
//!   the workload provider's (`linux_workload`, a host provider of the
//!   graph), reached by binding the name `host`; this runtime holds no
//!   sandbox, no namespace and no privilege over one.
//! - `host_process`: the commands the node runs itself (`PROC_*`), confined
//!   (`node_command`). Its `CAPS` here answers 0: this runtime realises no
//!   host-process source; the workload provider's `CAPS` (through `host`)
//!   says what it realises.
//!
//! The kernel's release notice (`OWNER_RELEASED`, which this provider
//! observes) releases what an owner holds through this library's providers
//! (`owner_release`).

use crate::kernel::module::user_span::UserSpan;
use crate::kernel::workload::owner::OwnerHandle;

/// `workload` provider dispatch: the kernel's graph backend.
pub fn linux_workload_dispatch(
    handle: i32,
    opcode: u32,
    arg: &mut [u8],
    data: UserSpan<'_>,
) -> i32 {
    if opcode == crate::abi::internal::reconfigure::OWNER_RELEASED {
        let Some(rec) = arg.get(..8) else {
            return crate::kernel::sys::answer::INVALID;
        };
        let owner = OwnerHandle {
            slot: u16::from_le_bytes([rec[0], rec[1]]),
            generation: u32::from_le_bytes([rec[4], rec[5], rec[6], rec[7]]),
        };
        super::owner_release::release_owner(owner);
        return 0;
    }
    // SAFETY: provider dispatch runs on the scheduler thread, as the graph
    // backend requires.
    unsafe { crate::kernel::workload::workload_graph::workload_dispatch(handle, opcode, arg, data) }
}

/// `host_process` provider dispatch: the node's own commands; `CAPS` 0.
pub fn host_process_dispatch(handle: i32, opcode: u32, arg: &mut [u8], data: UserSpan<'_>) -> i32 {
    use crate::abi::platform::linux::host_process as hp;
    match opcode {
        hp::CAPS => crate::abi::kernel_abi::caps_word::answer(arg, 0),
        hp::PROC_SPAWN | hp::PROC_READ | hp::PROC_STATUS | hp::PROC_CLOSE => {
            super::providers::proc_dispatch(handle, opcode, arg, data)
        }
        _ => crate::kernel::sys::answer::UNKNOWN_OP,
    }
}
