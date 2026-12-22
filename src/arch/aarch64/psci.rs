//! PSCI: the firmware's power-state interface, reached through whichever
//! conduit the machine's firmware answers on.
//!
//! A secure monitor at EL3 (the Pi 5's Trusted Firmware) takes `smc`; a
//! hypervisor (QEMU `virt`) takes `hvc`. The platform tells this module
//! which ([`configure`]) before the first call: `bcm2712.rs` from a
//! per-board constant, `uefi.rs` from the FADT's `ARM_BOOT_ARCH` flags.

use crate::arch::atomic::{AtomicBool, Ordering};

/// How PSCI calls reach the firmware.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Conduit {
    /// `smc #0`: a secure monitor at EL3.
    Smc,
    /// `hvc #0`: a hypervisor at EL2.
    Hvc,
}

static HVC: AtomicBool = AtomicBool::new(false);

/// Choose the conduit. Called once by the platform at boot.
pub fn configure(conduit: Conduit) {
    HVC.store(conduit == Conduit::Hvc, Ordering::Relaxed);
}

/// PSCI `CPU_ON` (SMC64 function id).
const CPU_ON: u64 = 0xC400_0003;
/// PSCI `SYSTEM_OFF` (SMC32 function id).
const SYSTEM_OFF: u64 = 0x8400_0008;
/// PSCI `CPU_SUSPEND` (SMC64 function id).
pub const CPU_SUSPEND: u64 = 0xC400_0001;
/// PSCI `CPU_OFF` (SMC32 function id).
const CPU_OFF: u64 = 0x8400_0002;
/// PSCI `AFFINITY_INFO` (SMC64 function id).
const AFFINITY_INFO: u64 = 0xC400_0004;
/// PSCI `PSCI_FEATURES` (SMC32 function id).
const PSCI_FEATURES: u64 = 0x8400_000A;

/// `PSCI_FEATURES` for `CPU_SUSPEND`: bit 1, the extended power-state
/// format.
const SUSPEND_EXTENDED: u32 = 1 << 1;

/// Whether calls take `hvc` (else `smc`): for code that makes the call
/// itself, as the suspend that powers the core down does.
pub fn conduit_is_hvc() -> bool {
    HVC.load(Ordering::Relaxed)
}

/// A PSCI call: function id in x0, three arguments, the return value in x0.
///
/// The SMC Calling Convention lets the firmware return results in x0–x3
/// and, before SMCCC v1.1, leave x4–x17 unpredictable, so all of them are
/// clobbers. Not `nomem`: the firmware acts on memory the caller published
/// (a woken core runs code and reads data the caller wrote), so the
/// compiler must not move the caller's stores past the call.
///
/// # Safety
/// A secure-monitor or hypervisor call with whatever effect the function
/// has; the caller owns the state it changes.
unsafe fn call(fid: u64, a1: u64, a2: u64, a3: u64) -> u64 {
    let ret: u64;
    macro_rules! conduit {
        ($insn:literal) => {
            core::arch::asm!(
                $insn,
                inout("x0") fid => ret,
                inout("x1") a1 => _,
                inout("x2") a2 => _,
                inout("x3") a3 => _,
                out("x4") _, out("x5") _, out("x6") _, out("x7") _,
                out("x8") _, out("x9") _, out("x10") _, out("x11") _,
                out("x12") _, out("x13") _, out("x14") _, out("x15") _,
                out("x16") _, out("x17") _,
                options(nostack),
            )
        };
    }
    if HVC.load(Ordering::Relaxed) {
        conduit!("hvc #0");
    } else {
        conduit!("smc #0");
    }
    ret
}

/// Start the core `target_mpidr` names at `entry_point` with `context_id`
/// in x0, MMU off, at the EL the firmware hands cores over at. Returns
/// the PSCI status: 0 on success, negative on refusal (`-2`
/// `INVALID_PARAMETERS` for an MPIDR that names no core, `-4`
/// `ALREADY_ON`).
///
/// # Safety
/// `entry_point` must be the physical address of code prepared to run on a
/// cold core (no MMU, no stack), and whatever it reads with its MMU off
/// must be at the point of coherency before this call.
pub unsafe fn cpu_on(target_mpidr: u64, entry_point: u64, context_id: u64) -> i32 {
    call(CPU_ON, target_mpidr, entry_point, context_id) as i32
}

/// Power the machine off. Returns only if the firmware refuses.
pub fn system_off() {
    // SAFETY: the call ends the machine, or changes nothing if refused.
    unsafe { call(SYSTEM_OFF, 0, 0, 0) };
}

/// How `CPU_SUSPEND` reads its power-state word on this firmware, from
/// `PSCI_FEATURES`; none when the firmware does not implement it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SuspendFormat {
    /// The original format: the state type in bit 16, the state id in bits
    /// 0..15, the power level in bits 24..25.
    Original,
    /// The extended format: the state type in bit 30, the state id in bits
    /// 0..27.
    Extended,
}

/// `PSCI_FEATURES(CPU_SUSPEND)`: the power-state format, or none when the
/// firmware refuses the call.
pub fn suspend_format() -> Option<SuspendFormat> {
    // SAFETY: a query; it changes nothing.
    let rc = unsafe { call(PSCI_FEATURES, CPU_SUSPEND, 0, 0) } as i32;
    if rc < 0 {
        return None;
    }
    Some(if rc as u32 & SUSPEND_EXTENDED != 0 {
        SuspendFormat::Extended
    } else {
        SuspendFormat::Original
    })
}

impl SuspendFormat {
    /// The power-state word for this core alone (power level 0, state id
    /// 0): a standby that keeps the core's state, or a power-down that
    /// loses it.
    pub const fn core_state(self, power_down: bool) -> u32 {
        match (self, power_down) {
            (_, false) => 0,
            (SuspendFormat::Original, true) => 1 << 16,
            (SuspendFormat::Extended, true) => 1 << 30,
        }
    }
}

/// `CPU_SUSPEND` in a standby state (`power_state` from
/// [`SuspendFormat::core_state`]): returns once a wake arrives, as `WFI`
/// does, with the PSCI status (0, or negative on refusal).
///
/// # Safety
/// The calling core's own suspend; `power_state` names a standby state, in
/// which the core keeps its context.
pub unsafe fn cpu_suspend_standby(power_state: u32) -> i32 {
    // SAFETY: the caller's contract; a standby returns like WFI.
    unsafe { call(CPU_SUSPEND, u64::from(power_state), 0, 0) as i32 }
}

/// Turn the calling core off. Returns only if the firmware refuses, with
/// the PSCI status.
///
/// # Safety
/// The calling core has left everything it ran: nothing waits on it, and
/// it holds nothing another core needs.
pub unsafe fn cpu_off() -> i32 {
    // SAFETY: the caller's contract.
    unsafe { call(CPU_OFF, 0, 0, 0) as i32 }
}

/// Whether the core `target_mpidr` names is on, off or on its way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Affinity {
    On,
    Off,
    OnPending,
    /// A PSCI status the call returned instead.
    Refused(i32),
}

/// `AFFINITY_INFO` for the core `target_mpidr` names (level 0).
pub fn affinity_info(target_mpidr: u64) -> Affinity {
    // SAFETY: a query; it changes nothing.
    match unsafe { call(AFFINITY_INFO, target_mpidr, 0, 0) } as i32 {
        0 => Affinity::On,
        1 => Affinity::Off,
        2 => Affinity::OnPending,
        rc => Affinity::Refused(rc),
    }
}
