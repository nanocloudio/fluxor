// Internal: fault / diagnostics / scheduler monitoring.
//
// Layer: internal (unstable, kernel-private).
//
// Consumed only by the monitor / debug PIC modules. Not part of the
// public ABI — the opcode numbers may change.

/// Pop the next fault record from the fault ring.
/// handle=-1, arg=96-byte output buffer (`step_guard::FaultRecord` layout:
/// `[module_idx:u16][caused_by:u16][fault_kind:u8][0:u8]
/// [fault_count:u16][tick:u32][restart_count:u16][0:u16]
/// [line:u32][column:u32][path_len:u16][0:u8;6][path:u8;64]`, caused_by
/// 0xFFFF when independent; line, column and path name a `PANIC`'s site,
/// the path's last 64 bytes when `path_len` is longer, and are zero for
/// every other kind).
/// Returns 1 if a record was copied, 0 if empty, negative on error.
pub use super::super::registry::monitor::FAULT_MONITOR_POP;
/// Subscribe to fault events. handle=event_handle (or -1 to unsubscribe).
/// Kernel signals the event whenever any module faults. Only one subscriber.
pub use super::super::registry::monitor::FAULT_MONITOR_SUBSCRIBE;
/// Query per-module fault stats. handle=module_idx, arg=12-byte output
/// buffer (FaultStats layout). Returns 0 or negative answer.
pub use super::super::registry::monitor::FAULT_STATS_QUERY;
/// Query a module's scheduler-visible state. handle=module_idx,
/// arg=`MODULE_STATE_LEN`-byte output buffer (or larger, for the name). Returns 0 or negative answer.
///
/// This is what settles "why is this module not being stepped?" without
/// inference. The scheduler already tracks every field; until this
/// opcode existed none of them were reachable from a module, so the
/// only evidence available was absence from the step histogram — which
/// is a different question and was being read as this one.
///
/// Output layout (all little-endian):
///
/// ``text
///   [0..2]   idx: u16
///   [2]      flags: u8    — bit0 present, bit1 ready, bit2 finished
///   [3]      fault_state: u8  — 0 Running, 1 Faulted, 2 Recovering,
///                               3 Terminated
///   [4]      wake_flags: u8   — bit0 stepped every pass, bit1 has a
///                               static cadence
///   [5]      domain_id: u8
///   [6]      protection: u8 — the level the kernel enforces: 0
///                               privileged, 1 contained, 2 isolated
///   [7]      name_len: u8 — 0 when the buffer had no room for a name
///   [8..10]  restart_count: u16
///   [10..14] inactive_for_ticks: u32 — consecutive ticks the readiness
///                               gate has blocked this module
///   [14..18] slot_generation: u32
///   [18..34] grants: [u64; 2] — contracts, then op-level grants
///   [34..]   name: name_len bytes — the module's type name
/// ``
///
/// Returns the number of bytes written, so a caller learns the width it
/// actually got rather than assuming the one it asked for. A buffer of
/// exactly `MODULE_STATE_LEN` is valid and yields `name_len = 0`.
///
/// Trust class is deliberately absent: the scheduler does not keep it per
/// module, and a field invented at the emitter would be a reading nobody
/// could trust.
pub use super::super::registry::monitor::MODULE_STATE_QUERY;
/// Query step timing histogram. handle=module_idx (or -1 for global),
/// arg=output buffer of 8*u32 (bucket counts). Returns 0 or answer.
pub use super::super::registry::monitor::STEP_HISTOGRAM_QUERY;

/// The fixed header `MODULE_STATE_QUERY` always writes. A variable
/// name may follow it when the caller's buffer is larger.
pub const MODULE_STATE_LEN: usize = 34;

/// Longest module name the query will copy.
pub const MODULE_STATE_NAME_MAX: usize = 32;

/// Buffer size that always receives the header and a full name.
pub const MODULE_STATE_MAX: usize = MODULE_STATE_LEN + MODULE_STATE_NAME_MAX;

/// `MODULE_STATE_QUERY` output offsets, so the layout above is spelled once.
pub mod module_state_off {
    pub const IDX: usize = 0;
    pub const FLAGS: usize = 2;
    pub const FAULT_STATE: usize = 3;
    pub const WAKE_FLAGS: usize = 4;
    pub const DOMAIN_ID: usize = 5;
    pub const PROTECTION: usize = 6;
    pub const NAME_LEN: usize = 7;
    pub const RESTART_COUNT: usize = 8;
    pub const INACTIVE_FOR_TICKS: usize = 10;
    pub const SLOT_GENERATION: usize = 14;
    pub const GRANTS: usize = 18;
}

/// `MODULE_STATE_QUERY` flag bits in output byte 2.
pub mod module_state_flags {
    /// The scheduler slot is non-empty.
    pub const PRESENT: u8 = 1 << 0;
    /// The module has signalled `StepOutcome::Ready`.
    pub const READY: u8 = 1 << 1;
    /// The module has finalised (`Done` or terminated).
    pub const FINISHED: u8 = 1 << 2;
}

/// `MODULE_STATE_QUERY` wake bits in output byte 4.
pub mod module_state_wake {
    /// The module is stepped in every pass of its domain.
    pub const EVERY_PASS: u8 = 1 << 0;
    /// The module has a static cadence.
    pub const CADENCE: u8 = 1 << 1;
}

/// Raise a fault against a module. handle=-1,
/// arg=[module_idx:u16 LE, fault_kind:u8]. Fault kinds mirror
/// `step_guard::fault_type::*` (TIMEOUT=1, STEP_ERROR=2, PANIC=3,
/// MPU_FAULT=4, DRAIN_TIMEOUT=5). Returns 0 or -answer.
pub use super::super::registry::monitor::FAULT_RAISE;

/// Query arena memory usage. handle=-1.
/// Returns (used_bytes: u16, total_bytes: u16) packed as u32:
/// (used << 16) | total.
pub use super::super::registry::monitor::ARENA_USAGE;

/// Query an interrupt-mode module's metrics. handle=-1, arg=[mode:u8, slot:u8]
/// (2 bytes input). `mode` is the `ExecMode` byte of an interrupt mode
/// (2 = `timer`, 3 = `irq`; any other byte is `INVALID`); `slot` is the slot
/// index within that mode. On success, writes the 24-byte metrics record to
/// the arg buffer.
pub use super::super::registry::monitor::INTERRUPT_METRICS;
