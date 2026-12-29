//! RP2350 states that power the switched core off (`resume = "reboot"`):
//! `power_down` (P1.4, both SRAM domains kept), `power_down_low` (P1.5,
//! SRAM0 kept) and `power_down_cold` (P1.7, nothing kept).
//!
//! **Entry** ([`enter`]), from core 0 in Thread mode with core 1 never
//! launched (held off through the power-on state machine for the stay):
//! the always-on timer on the low-power oscillator; each watched pin armed
//! on a power-up slot as a level wake on the inverse of the level it reads,
//! and the always-on alarm as a power-up source; the scratch words
//! ([`resume::Scratch`]) written; then, for a state that keeps SRAM, the
//! interrupt controller's enables and priorities and the vector table's
//! address in the record, the boot vector (`BOOT0..3`) aimed at
//! [`fluxor_warm_vector`], the core's context saved, the record sealed, and
//! the request made (`STATE.REQ`) before `WFI`. Each armed pin is read
//! again after the request: one that moved withdraws it, and its edge is
//! delivered as on any wake. A request the power manager refuses, a wake
//! before it powers down, or a debug probe asking for the core
//! (`CURRENT_PWRUP_REQ.CORESIGHT`) leaves the node as it was: the boot
//! vector and the record cleared, the stay taken in `dormant` for the probe.
//! While a probe asks, the kernel service [`holds::service::DEBUG_PROBE`]
//! holds, so the ladder selects no such state under it.
//!
//! **Warm boot**: the boot ROM calls [`fluxor_warm_vector`] (RAM) on core
//! 0's own stack, just below the frame the entry saved its context at: the
//! stack under that frame is dead from the entry on, and lies in the memory
//! every warm state keeps. It checks the record's marker and CRC from RAM alone, brings the
//! flash up at the ROM's clocks (the QSPI pads out of isolation, the ROM's
//! connect, exit and flush, the XIP setup function saved at the cold boot
//! put back in boot RAM and run), then [`fluxor_warm_boot`] reads the
//! image's digest and the two stores' generations from flash and hands the
//! boot back to the ROM, cold, on any mismatch ([`resume::verdict`]),
//! before the PLLs. Otherwise: the regulator back, the clock tree, the
//! peripherals out of reset, TIMER1 started and stitched forward from the
//! always-on count, the system control block, the MPU, the interrupt
//! controller and the vector table as the record keeps them, each kernel
//! provider's `warm_restore` (`providers::KERNEL_PROVIDERS`), the wake
//! sources cleared and the pin that woke the chip delivered as an edge, and
//! the context restored: [`enter`] returns as from any other state, and
//! the kernel's `resumed_from` starts the cold groups again.
//!
//! **Cold boot** ([`cold_boot`]): every boot clears the boot vector, the
//! record and the scratch tag. A boot that finds the tag after the switched
//! core powered up from a power-up source (`LAST_SWCORE_PWRUP` not the
//! chip reset) is the boot after a state that kept nothing, or a refused
//! warm boot: the resume epoch continues from the scratch words.

use super::{dormant, mask, unmask, AtomicU32, Entry, Woke, Woken, DORMANT_MIN_MS};
use crate::atomic::Ordering;
use crate::kernel::power::holds;
use crate::kernel::power::resume::{self, Cold, Record, Scratch, SCRATCH_COLD, SCRATCH_WORDS};
use crate::platform::rp::aon;
use crate::platform::rp::regs::{read32, wait_until, write32};

// ── POWMAN ──────────────────────────────────────────────────────────────

/// POWMAN.
const POWMAN: usize = 0x4010_0000;
/// Every write to a register at or below `BOOTDIS` carries this in its top
/// half, or it is dropped.
const PASSWORD: u32 = 0x5afe << 16;
const SEQ_CFG: usize = 0x34;
const STATE: usize = 0x38;
const TIMER: usize = 0x88;
const PWRUP0: usize = 0x8c;
const CURRENT_PWRUP_REQ: usize = 0x9c;
const LAST_SWCORE_PWRUP: usize = 0xa0;
const SCRATCH0: usize = 0xb0;
const BOOT0: usize = 0xd0;

/// `SEQ_CFG`: the regulator is in its low-power mode; the power-up sequence
/// uses the high-power and low-power regulators; the SRAM domains power up
/// with the switched core (0) or keep their low-power state (1).
mod seq_cfg {
    pub const USING_VREG_LP: u32 = 1 << 16;
    pub const USE_VREG_HP: u32 = 1 << 5;
    pub const USE_VREG_LP: u32 = 1 << 4;
    pub const HW_PWRUP_SRAM0: u32 = 1 << 1;
    pub const HW_PWRUP_SRAM1: u32 = 1 << 0;
}

/// `STATE`: the request field and its status bits.
mod state {
    pub const REQ_SHIFT: u32 = 4;
    pub const CHANGING: u32 = 1 << 13;
    pub const WAITING: u32 = 1 << 12;
    pub const BAD_HW_REQ: u32 = 1 << 11;
    pub const BAD_SW_REQ: u32 = 1 << 10;
    /// Write-clear: a power-up came while the request waited.
    pub const PWRUP_WHILE_WAITING: u32 = 1 << 9;
    /// Write-clear: the request was ignored.
    pub const REQ_IGNORED: u32 = 1 << 8;
}

/// `TIMER`: the always-on alarm powers the switched core up; it runs from
/// the low-power oscillator.
const TIMER_PWRUP_ON_ALARM: u32 = 1 << 5;
const TIMER_USING_LPOSC: u32 = 1 << 17;

/// `PWRUPx`: `SOURCE` (GPIO number, bits 5:0), `ENABLE`, `DIRECTION` (1: high),
/// `MODE` (0: level), the write-clear `STATUS`.
mod pwrup {
    pub const ENABLE: u32 = 1 << 6;
    pub const DIRECTION_HIGH: u32 = 1 << 7;
    pub const STATUS: u32 = 1 << 9;
}
/// The power manager's GPIO power-up slots.
const PWRUP_SLOTS: usize = 4;

/// `CURRENT_PWRUP_REQ` / `LAST_SWCORE_PWRUP`, one bit per source: the chip
/// reset, the four GPIO slots, a debug probe, the always-on alarm.
mod source {
    pub const CHIP_RESET: u32 = 1 << 0;
    pub const fn pwrup(slot: usize) -> u32 {
        1 << (1 + slot)
    }
    pub const CORESIGHT: u32 = 1 << 5;
    pub const ALARM: u32 = 1 << 6;
}

/// The boot vector's first word: the boot ROM runs the vector only while it
/// holds; `BOOT1` holds the entry point under this mask.
const BOOT_MAGIC: u32 = 0xb007_c0d3;
const BOOT_ENTRY_MASK: u32 = 0x4ff8_3f2d;

/// `PADS_QSPI`: SCLK, SD0..3 and SS, their `ISO` bit, through the atomic
/// clear alias.
const PADS_QSPI_ISO_CLR: usize = 0x4004_0000 + crate::platform::rp::regs::ATOMIC_CLR + 0x04;
const PAD_ISO: u32 = 1 << 8;

/// Boot RAM, where the boot ROM leaves the flash's XIP setup function.
const BOOT_RAM: usize = crate::platform::chip::BOOT2_SRC as usize;
/// Bytes of the XIP setup function.
const XIP_SETUP_BYTES: usize = 256;

/// Spin bound on a power-manager step.
const LIMIT: u32 = 1_000_000;

fn pm_read(reg: usize) -> u32 {
    // SAFETY: a POWMAN register read.
    unsafe { read32(POWMAN + reg) }
}

/// A write to a password-protected register.
fn pm_write(reg: usize, v: u32) {
    // SAFETY: a POWMAN register, with its password.
    unsafe { write32(POWMAN + reg, PASSWORD | (v & 0xffff)) };
}

/// A write to an unprotected 32-bit register (`SCRATCHx`, `BOOTx`).
fn pm_write_word(reg: usize, v: u32) {
    // SAFETY: a POWMAN register with no password.
    unsafe { write32(POWMAN + reg, v) };
}

// ── The cortex's own registers ──────────────────────────────────────────

const SCB_SCR: usize = 0xE000_ED10;
const SCR_SLEEPDEEP: u32 = 1 << 2;
const SCB_VTOR: usize = 0xE000_ED08;
const NVIC_ISER: usize = 0xE000_E100;
const NVIC_ICER: usize = 0xE000_E180;
const NVIC_IPR: usize = 0xE000_E400;
/// Interrupt lines, in words of enables and of priorities.
const ISER_WORDS: usize = crate::platform::chip::IRQ_COUNT.div_ceil(32);
const IPR_WORDS: usize = crate::platform::chip::IRQ_COUNT.div_ceil(4);

// ── The record's platform words ─────────────────────────────────────────

/// The context [`fluxor_power_down_wait`] saves: r4-r11, MSP, PSP, MSPLIM,
/// PSPLIM, CONTROL, PRIMASK, BASEPRI, lr (`CTX_*` byte offsets in the
/// assembly).
const CTX_WORDS: usize = 16;
/// The saved MSP's word.
const CTX_MSP: usize = 8;
const W_ISER: usize = CTX_WORDS;
const W_IPR: usize = W_ISER + ISER_WORDS;
const W_VTOR: usize = W_IPR + IPR_WORDS;
/// The armed pins, a byte per power-up slot: `0x80 | high << 6 | pin`, or
/// 0 for a slot not armed.
const W_PINS: usize = W_VTOR + 1;
const _: () = assert!(W_PINS < resume::PLATFORM_WORDS);

const PIN_ARMED: u8 = 0x80;
const PIN_HIGH: u8 = 0x40;
const PIN_MASK: u8 = 0x3f;

// ── Retained memory ─────────────────────────────────────────────────────

/// The resume record. In `.uninit`, beside the crash record: the startup
/// code leaves it, and only the entry and the boots write it.
#[link_section = ".uninit.FLUXOR_RESUME_RECORD"]
#[no_mangle]
static mut FLUXOR_RESUME_RECORD: core::mem::MaybeUninit<Record> = core::mem::MaybeUninit::uninit();

/// The flash's XIP setup function, as the boot ROM left it in boot RAM at
/// the cold boot: boot RAM is cleared by the ROM on a warm boot.
#[no_mangle]
static mut FLUXOR_XIP_SETUP: [u32; XIP_SETUP_BYTES / 4] = [0; XIP_SETUP_BYTES / 4];

/// The boot ROM's `connect_internal_flash`, `flash_exit_xip` and
/// `flash_flush_cache`, resolved at the cold boot; zero where it found
/// none, which the entry refuses.
#[no_mangle]
static mut FLUXOR_WARM_ROM: [usize; 3] = [0; 3];

/// What ended the stay, as the warm boot found it, for [`enter`] to return.
static WARM_WOKE: AtomicU32 = AtomicU32::new(0);
const WOKE_ALARM: u32 = 1;
const WOKE_PIN: u32 = 2;

/// The sub-microsecond remainder the last stitch left.
static CARRY_Q16: AtomicU32 = AtomicU32::new(0);

fn record() -> *mut Record {
    (&raw mut FLUXOR_RESUME_RECORD).cast::<Record>()
}

/// The record's marker cleared: nothing reads it as a record again.
fn clear_record() {
    // SAFETY: the record's first word, in retained memory this module
    // alone writes.
    unsafe { core::ptr::write_volatile(&raw mut (*record()).magic, 0) };
}

fn clear_boot_vector() {
    for i in 0..4 {
        pm_write_word(BOOT0 + 4 * i, 0);
    }
}

fn read_scratch() -> [u32; SCRATCH_WORDS] {
    core::array::from_fn(|i| pm_read(SCRATCH0 + 4 * i))
}

fn write_scratch(w: &[u32; SCRATCH_WORDS]) {
    for (i, v) in w.iter().enumerate() {
        pm_write_word(SCRATCH0 + 4 * i, *v);
    }
}

/// The scratch tag cleared, where the words hold ours: another record kept
/// in the same words (`trail`) is keyed on its own tag and left.
fn clear_scratch() {
    if Scratch::decode(&read_scratch()).is_some() {
        pm_write_word(SCRATCH0, 0);
    }
}

// ── Cold boot ───────────────────────────────────────────────────────────

/// Every boot, on core 0, once the kernel's clock runs: the XIP setup
/// function and the ROM's flash entry points kept for a warm boot; the
/// boot vector, the record and the scratch tag cleared; and, after a state
/// that kept nothing or a refused warm boot, the resume epoch continued.
pub(in crate::platform::rp) fn cold_boot() {
    // SAFETY: boot RAM holds the XIP setup function the ROM left; the
    // statics are this module's, written once here before any reader.
    unsafe {
        core::ptr::copy_nonoverlapping(
            BOOT_RAM as *const u32,
            (&raw mut FLUXOR_XIP_SETUP).cast::<u32>(),
            XIP_SETUP_BYTES / 4,
        );
        if let Some(rom) = crate::platform::rp::bootrom::FlashRom::resolve() {
            FLUXOR_WARM_ROM = [
                rom.connect as usize,
                rom.exit_xip as usize,
                rom.flush_cache as usize,
            ];
        }
    }
    clear_boot_vector();
    clear_record();
    let left = Scratch::decode(&read_scratch());
    clear_scratch();
    let after_powerup = pm_read(LAST_SWCORE_PWRUP) & !source::CHIP_RESET != 0;
    if let (Some(left), true) = (left, after_powerup) {
        crate::kernel::power::booted_after_reboot(&left);
    }
}

// ── Entry ───────────────────────────────────────────────────────────────

/// The `STATE.REQ` value of the reboot state named `name`, and whether it
/// keeps SRAM (a warm boot).
pub(super) fn request_of(name: &str) -> Option<(u32, bool)> {
    match name {
        "power_down" => Some((0xC, true)),
        "power_down_low" => Some((0xD, true)),
        "power_down_cold" => Some((0xF, false)),
        _ => None,
    }
}

/// The debug probe's hold, refreshed: held while a probe asks the power
/// manager for the switched core. Each `enter` on core 0 looks.
pub(super) fn refresh_probe() {
    let asks = pm_read(CURRENT_PWRUP_REQ) & source::CORESIGHT != 0;
    if asks != holds::service_held(holds::service::DEBUG_PROBE) {
        holds::hold_service(holds::service::DEBUG_PROBE, asks);
    }
}

/// The interrupt program status: 0 in Thread mode.
fn ipsr() -> u32 {
    let v: u32;
    // SAFETY: a special-register read.
    unsafe {
        core::arch::asm!("mrs {}, IPSR", out(reg) v, options(nomem, nostack, preserves_flags))
    };
    v
}

/// What [`commit`] needs, set by [`enter`] before the wait.
struct Pending {
    req: u32,
    warm: bool,
    pins: [u8; PWRUP_SLOTS],
}

static mut PENDING: Pending = Pending {
    req: 0,
    warm: false,
    pins: [0; PWRUP_SLOTS],
};

/// `hal::Power::enter` for a reboot state: `req` its `STATE.REQ`, `warm`
/// whether it keeps SRAM.
pub(super) fn enter(entry: &Entry, rung: &AtomicU32, req: u32, warm: bool) -> Woken {
    // A probe that asks for the core keeps it: the stay is dormant's.
    if ipsr() != 0 || pm_read(CURRENT_PWRUP_REQ) & source::CORESIGHT != 0 {
        refresh_probe();
        return dormant(0, entry, rung);
    }
    aon::regs::start();
    if pm_read(TIMER) & TIMER_USING_LPOSC == 0 {
        return dormant(0, entry, rung);
    }
    // A warm boot needs the ROM's entry points and its pre-flash code in
    // RAM, which the link places there.
    // SAFETY: the ROM entry points, written once at the cold boot.
    if warm && (unsafe { FLUXOR_WARM_ROM }.contains(&0) || !pre_flash_in_ram()) {
        return dormant(0, entry, rung);
    }
    let image = crate::kernel::boot::config::read_layout();
    if warm && image.is_none() {
        return dormant(0, entry, rung);
    }
    let saved_irq = mask();
    if rung.load(Ordering::SeqCst) != 0 {
        unmask(saved_irq);
        return Woke::Rung.not_entered();
    }
    let now = crate::platform::rp::timer::now_us();
    let target = match entry.wake_at {
        Some(at) => match aon::alarm_ms(aon::regs::now_ms(), now, at, DORMANT_MIN_MS) {
            Some(t) => Some(t),
            None => {
                unmask(saved_irq);
                return dormant(0, entry, rung);
            }
        },
        None => None,
    };
    // The watched pins on the power-up slots: a level wake on the inverse
    // of what each reads now. More pins than slots cannot all wake it.
    let mut pins = [0u8; PWRUP_SLOTS];
    let mut armed = 0usize;
    let mut over = false;
    crate::platform::rp::io::gpio::each_watched(|pin, _edges| {
        if armed == PWRUP_SLOTS || pin > PIN_MASK {
            over = true;
            return;
        }
        let high = crate::platform::rp::io::gpio::level(pin);
        pins[armed] = PIN_ARMED | if high { PIN_HIGH } else { 0 } | pin;
        armed += 1;
    });
    if over || (armed == 0 && target.is_none()) {
        unmask(saved_irq);
        return dormant(0, entry, rung);
    }
    // Both ends of the stay on an edge of the always-on count.
    let aon_at = aon::regs::next_edge();
    let us_at = crate::platform::rp::timer::now_us();
    if let Some(t) = target {
        let got = aon::regs::arm(t);
        if got != t || got < aon::regs::now_ms() + DORMANT_MIN_MS {
            aon::regs::disarm();
            unmask(saved_irq);
            return dormant(0, entry, rung);
        }
        // SAFETY: POWMAN's TIMER through its set alias, with its password.
        unsafe { set_pm(TIMER, TIMER_PWRUP_ON_ALARM) };
    }
    for (slot, p) in pins.iter().enumerate() {
        if p & PIN_ARMED != 0 {
            let dir = if p & PIN_HIGH != 0 {
                0
            } else {
                pwrup::DIRECTION_HIGH
            };
            pm_write(
                PWRUP0 + 4 * slot,
                u32::from(p & PIN_MASK) | dir | pwrup::STATUS,
            );
            pm_write(
                PWRUP0 + 4 * slot,
                u32::from(p & PIN_MASK) | dir | pwrup::ENABLE,
            );
        }
    }
    let scratch = Scratch {
        state: entry.state,
        flags: if warm { 0 } else { SCRATCH_COLD },
        resume_epoch: crate::kernel::power::resume_epoch(),
        anchor_us: us_at,
        aon_ms: aon_at,
        deadline_us: entry.wake_at.unwrap_or(u64::MAX),
    };
    write_scratch(&scratch.encode());
    // The return: SRAM powered with the core, both regulators in the
    // sequence.
    pm_write(
        SEQ_CFG,
        (pm_read(SEQ_CFG) & !(seq_cfg::HW_PWRUP_SRAM0 | seq_cfg::HW_PWRUP_SRAM1))
            | seq_cfg::USE_VREG_HP
            | seq_cfg::USE_VREG_LP,
    );
    if warm {
        if let Some(l) = image {
            fill_record(entry.state, &l, &pins);
        }
    }
    // SAFETY: written before the wait; [`commit`] reads it on this core.
    unsafe {
        PENDING = Pending { req, warm, pins };
    }
    #[cfg(feature = "smp")]
    crate::platform::rp::core1::hold_off();
    // SAFETY: this core's SCB.
    unsafe { write32(SCB_SCR, read32(SCB_SCR) | SCR_SLEEPDEEP) };
    WARM_WOKE.store(0, Ordering::Relaxed);
    // SAFETY: the record's platform words, in retained memory; the routine
    // returns 1 from the warm boot's restore, 0 from a wake that came
    // before the power-down, 2 from a refused request.
    let waited =
        unsafe { fluxor_power_down_wait((&raw mut (*record()).platform).cast::<u32>(), commit) };
    // SAFETY: this core's SCB.
    unsafe { write32(SCB_SCR, read32(SCB_SCR) & !SCR_SLEEPDEEP) };
    #[cfg(feature = "smp")]
    crate::platform::rp::core1::release_hold();
    match waited {
        1 => {
            unmask(saved_irq);
            let woke = if WARM_WOKE.load(Ordering::Relaxed) & WOKE_ALARM != 0 {
                Woke::Deadline
            } else {
                Woke::Source { module: None }
            };
            woke.in_state(entry.state)
        }
        _ => {
            // Withdrawn (`commit` already did, for a refusal), or woken
            // before the power-down: everything the entry armed undone.
            if waited == 0 {
                withdraw();
            }
            unwind(&pins, true);
            unmask(saved_irq);
            Woke::Source { module: None }.not_entered()
        }
    }
}

/// The record for a warm boot out of `state`: what the flash holds now,
/// the interrupt controller, the vector table, the armed pins. The
/// context is saved and the record sealed in [`commit`].
fn fill_record(
    state: u8,
    image: &crate::kernel::boot::config::FlashLayout,
    pins: &[u8; PWRUP_SLOTS],
) {
    let flash = flash_facts(image.header_addr);
    // SAFETY: the record, in retained memory this module alone writes; the
    // NVIC and SCB words are this core's.
    unsafe {
        let r = &mut *record();
        *r = Record::EMPTY;
        r.image_digest = flash.image_digest;
        r.image_at = image.header_addr;
        r.param_generation = flash.param_generation;
        r.vault_generation = flash.vault_generation;
        r.state = state;
        for i in 0..ISER_WORDS {
            r.platform[W_ISER + i] = read32(NVIC_ISER + 4 * i);
        }
        for i in 0..IPR_WORDS {
            r.platform[W_IPR + i] = read32(NVIC_IPR + 4 * i);
        }
        r.platform[W_VTOR] = read32(SCB_VTOR);
        r.platform[W_PINS] = u32::from_le_bytes(*pins);
    }
}

/// What the flash holds: the digest the image header at `header_at`
/// states, and the generations of the parameter store and of the data
/// store the key vault lies in.
fn flash_facts(header_at: u32) -> resume::Flash {
    use crate::abi::platform::rp::flash_layout::{DATA_STORE_SIZE, PARAM_STORE_SIZE, XIP_BASE};
    use crate::abi::wire::node_image::DIGEST_AT;
    const LAYOUT: crate::abi::platform::rp::flash_layout::GraphFlash =
        crate::platform::chip::GRAPH_FLASH;
    // SAFETY: XIP reads of the image header and of the two store regions,
    // with the flash up.
    unsafe {
        let d = (header_at as usize + DIGEST_AT) as *const [u8; 8];
        let params = core::slice::from_raw_parts(
            (XIP_BASE + LAYOUT.param_store) as *const u8,
            PARAM_STORE_SIZE,
        );
        let data = core::slice::from_raw_parts(
            (XIP_BASE + LAYOUT.data_store) as *const u8,
            DATA_STORE_SIZE as usize,
        );
        resume::Flash {
            image_digest: u64::from_be_bytes(core::ptr::read_volatile(d)),
            param_generation: resume::generation(params),
            vault_generation: resume::generation(data),
        }
    }
}

/// Called by [`fluxor_power_down_wait`] with the context saved: the record
/// sealed and the boot vector aimed at the warm vector (a warm state), the
/// request made, and each armed pin read again. Nonzero to wait; 0 when
/// the request was refused or withdrawn, with everything it set undone.
extern "C" fn commit() -> u32 {
    // SAFETY: [`enter`] wrote it before the wait, on this core.
    let (req, warm, pins) = unsafe { (PENDING.req, PENDING.warm, PENDING.pins) };
    if warm {
        // SAFETY: the record, in retained memory. The warm boot's stack
        // starts at the saved MSP, the bottom of the wait's frame: nothing
        // below it is live once the request is made.
        unsafe {
            (*record()).seal();
            let top = (*record()).platform[CTX_MSP] & !7;
            let vector = fluxor_warm_vector as usize as u32;
            pm_write_word(BOOT0 + 4, vector ^ BOOT_ENTRY_MASK);
            pm_write_word(BOOT0 + 8, top);
            pm_write_word(BOOT0 + 12, vector | 1);
            pm_write_word(BOOT0, BOOT_MAGIC);
        }
    }
    pm_write(STATE, req << state::REQ_SHIFT);
    let s = pm_read(STATE);
    if s & (state::REQ_IGNORED | state::BAD_SW_REQ | state::BAD_HW_REQ) != 0 {
        pm_write(STATE, state::REQ_IGNORED | state::PWRUP_WHILE_WAITING);
        unwind(&pins, false);
        return 0;
    }
    // A pin that moved since it was read: its wake is a level already
    // true, or one the move went past. The request is withdrawn and the
    // edge delivered.
    let mut moved = false;
    for p in pins {
        if p & PIN_ARMED != 0 {
            let high = crate::platform::rp::io::gpio::level(p & PIN_MASK);
            if high != (p & PIN_HIGH != 0) {
                crate::platform::rp::io::gpio::moved(p & PIN_MASK, high);
                moved = true;
            }
        }
    }
    if moved {
        withdraw();
        unwind(&pins, false);
        return 0;
    }
    1
}

/// The request taken back: the switched core's state asked again.
fn withdraw() {
    pm_write(STATE, 0);
    let _ = wait_until(LIMIT, || {
        pm_read(STATE) & (state::WAITING | state::CHANGING) == 0
    });
    pm_write(STATE, state::REQ_IGNORED | state::PWRUP_WHILE_WAITING);
}

/// Everything an entry armed, undone: the boot vector, the record, the
/// scratch tag, the power-up slots and the alarm. `alarm` also disarms the
/// always-on alarm itself (the caller's own clean-up does once).
fn unwind(pins: &[u8; PWRUP_SLOTS], alarm: bool) {
    clear_boot_vector();
    clear_record();
    clear_scratch();
    clear_wakes(pins);
    if alarm {
        aon::regs::disarm();
    }
}

/// The power-up sources the entry armed, disabled and their status
/// cleared; the alarm no longer a power-up source.
fn clear_wakes(pins: &[u8; PWRUP_SLOTS]) {
    for (slot, p) in pins.iter().enumerate() {
        if p & PIN_ARMED != 0 {
            pm_write(PWRUP0 + 4 * slot, pwrup::STATUS);
            pm_write(PWRUP0 + 4 * slot, 0);
        }
    }
    // SAFETY: POWMAN's TIMER through its clear alias, with its password.
    unsafe { clear_pm(TIMER, TIMER_PWRUP_ON_ALARM) };
}

/// # Safety
/// `reg` a POWMAN register with a password.
unsafe fn set_pm(reg: usize, bits: u32) {
    // SAFETY: the caller's contract; the atomic set alias.
    unsafe {
        write32(
            POWMAN + reg + crate::platform::rp::regs::ATOMIC_SET,
            PASSWORD | bits,
        )
    };
}

/// # Safety
/// As [`set_pm`].
unsafe fn clear_pm(reg: usize, bits: u32) {
    // SAFETY: the caller's contract; the atomic clear alias.
    unsafe {
        write32(
            POWMAN + reg + crate::platform::rp::regs::ATOMIC_CLR,
            PASSWORD | bits,
        )
    };
}

// ── Warm boot ───────────────────────────────────────────────────────────

/// TIMER1's write registers: the low word is held until the high word's
/// write copies both.
const TIMER1: usize = crate::platform::chip::MONOTONIC_BASE as usize;
const TIMEHW: usize = TIMER1;
const TIMELW: usize = TIMER1 + 0x04;

/// The warm boot from the flash being up: called by
/// [`fluxor_warm_vector`] below the saved frame, at the boot ROM's clocks.
/// Returns (0) only to hand the boot back to the ROM, cold; otherwise
/// restores the entry's context and never returns.
#[no_mangle]
extern "C" fn fluxor_warm_boot() -> u32 {
    // SAFETY: the record's marker and CRC held in the vector; read whole.
    let rec = unsafe { core::ptr::read_volatile(record()) };
    let flash = flash_facts(rec.image_at);
    if let Err(why) = resume::verdict(&rec, &flash) {
        refuse(why);
        return 0;
    }
    // The regulator out of its low-power mode before the clocks rise.
    let _ = wait_until(LIMIT, || pm_read(SEQ_CFG) & seq_cfg::USING_VREG_LP == 0);
    use crate::platform::chip::{SYS_CLK_HZ, XOSC_HZ};
    if crate::platform::rp::clocks::bringup::init(XOSC_HZ, SYS_CLK_HZ).is_err()
        || !crate::platform::rp::clocks::bringup::release_peripherals()
    {
        // Past the PLLs nothing is handed back: a reset boots cold, and the
        // scratch words say why the warm boot failed.
        refuse(Cold::NoRecord);
        crate::platform::rp::watchdog::arm_for_boot();
        loop {
            crate::arch::cortex_m::nop();
        }
    }
    // The flash's fast read mode, as the cold boot set it.
    // SAFETY: core 1 is in the boot ROM, no DMA channel runs and no
    // interrupt is enabled yet.
    unsafe { crate::platform::rp::xip::enter(SYS_CLK_HZ) };
    // Back to the operating point the stay began at.
    crate::platform::rp::point::restore();
    crate::platform::rp::timer::init_scheduler_alarm();
    stitch();
    crate::platform::rp::watchdog::arm_for_boot();
    // The system control block, the MPU and the peripheral gates; the
    // vector table and the interrupt controller as the entry left them.
    crate::platform::rp::protection::init();
    // SAFETY: this core's SCB and NVIC, before any line is enabled.
    unsafe {
        write32(SCB_VTOR, rec.platform[W_VTOR]);
        for i in 0..IPR_WORDS {
            write32(NVIC_IPR + 4 * i, rec.platform[W_IPR + i]);
        }
    }
    crate::platform::rp::counters::enable_cycle_counter();
    for p in crate::platform::rp::providers::KERNEL_PROVIDERS {
        (p.warm_restore)();
        crate::trace!("[power] warm boot: {} restored", p.class);
    }
    // The wake: what ended the stay, the pin that woke the chip delivered
    // as an edge, every source cleared.
    let pins = rec.platform[W_PINS].to_le_bytes();
    let last = pm_read(LAST_SWCORE_PWRUP);
    let mut woke = 0;
    for (slot, p) in pins.iter().enumerate() {
        if p & PIN_ARMED != 0 && last & source::pwrup(slot) != 0 {
            crate::platform::rp::io::gpio::moved(p & PIN_MASK, p & PIN_HIGH == 0);
            woke |= WOKE_PIN;
        }
    }
    let fired = aon::regs::disarm();
    clear_wakes(&[pins[0], pins[1], pins[2], pins[3]]);
    if fired || last & source::ALARM != 0 {
        woke |= WOKE_ALARM;
    }
    WARM_WOKE.store(woke, Ordering::Relaxed);
    clear_boot_vector();
    clear_record();
    clear_scratch();
    // SAFETY: this core's NVIC: the lines the entry had enabled.
    unsafe {
        for i in 0..ISER_WORDS {
            write32(NVIC_ICER + 4 * i, u32::MAX);
            write32(NVIC_ISER + 4 * i, rec.platform[W_ISER + i]);
        }
    }
    // SAFETY: the context the entry saved, on a stack that lies in the
    // memory the state kept; never returns.
    unsafe { fluxor_warm_restore((&raw const (*record()).platform).cast::<u32>()) }
}

/// The warm boot refused for `why`: the record cleared, and the scratch
/// words left for the cold boot after it, saying why.
fn refuse(why: Cold) {
    clear_record();
    clear_boot_vector();
    if let Some(s) = Scratch::decode(&read_scratch()) {
        write_scratch(&s.refusing(why).encode());
    }
}

/// TIMER1 written forward from the entry's anchor by the always-on ticks
/// since its edge, on an edge of the count; the remainder carried.
fn stitch() {
    let Some(s) = Scratch::decode(&read_scratch()) else {
        return;
    };
    let edge = aon::regs::next_edge();
    let st = aon::stitch(
        s.anchor_us,
        edge.saturating_sub(s.aon_ms),
        1000 << 16,
        CARRY_Q16.load(Ordering::Relaxed),
    );
    CARRY_Q16.store(st.carry_q16, Ordering::Relaxed);
    // SAFETY: TIMER1's write registers, low then high; no alarm is armed
    // this early in the boot.
    unsafe {
        write32(TIMELW, st.now_us as u32);
        write32(TIMEHW, (st.now_us >> 32) as u32);
    }
}

// ── Assembly ────────────────────────────────────────────────────────────

unsafe extern "C" {
    /// Save the context into `ctx`, call `commit`, and wait (`WFI`) if it
    /// says to. Returns 0 from a wake before the power-down, 2 when
    /// `commit` refused; 1 when [`fluxor_warm_restore`] resumes it.
    fn fluxor_power_down_wait(ctx: *mut u32, commit: extern "C" fn() -> u32) -> u32;
    /// Restore the context in `ctx` and return 1 from
    /// [`fluxor_power_down_wait`].
    fn fluxor_warm_restore(ctx: *const u32) -> !;
    /// The boot ROM's warm vector (`BOOT3`).
    fn fluxor_warm_vector();
    /// The end of the code the warm boot runs before the flash is up: the
    /// link holds everything from [`fluxor_warm_vector`] to it in RAM.
    fn fluxor_warm_pre_flash_end();
}

// The context: r4-r11 at 0, MSP 32, PSP 36, MSPLIM 40, PSPLIM 44, CONTROL
// 48, PRIMASK 52, BASEPRI 56, lr 60. MSP is taken after the push, so the
// restore pops the frame the wait pushed and returns to its caller; the
// frame and the caller's stack lie in the memory the state keeps.
core::arch::global_asm!(
    ".section .data.ram_func.fluxor_power_down_wait, \"awx\", %progbits",
    ".global fluxor_power_down_wait",
    ".type fluxor_power_down_wait, %function",
    ".thumb_func",
    ".balign 4",
    "fluxor_power_down_wait:",
    "    push {{r3-r11, lr}}",
    "    stmia r0, {{r4-r11}}",
    "    mrs r2, MSP",
    "    str r2, [r0, #32]",
    "    mrs r2, PSP",
    "    str r2, [r0, #36]",
    "    mrs r2, MSPLIM",
    "    str r2, [r0, #40]",
    "    mrs r2, PSPLIM",
    "    str r2, [r0, #44]",
    "    mrs r2, CONTROL",
    "    str r2, [r0, #48]",
    "    mrs r2, PRIMASK",
    "    str r2, [r0, #52]",
    "    mrs r2, BASEPRI",
    "    str r2, [r0, #56]",
    "    str lr, [r0, #60]",
    "    blx r1",
    "    cmp r0, #0",
    "    beq 1f",
    "    dsb",
    "    wfi",
    "    movs r0, #0",
    "    pop {{r3-r11, pc}}",
    "1:",
    "    movs r0, #2",
    "    pop {{r3-r11, pc}}",
    ".size fluxor_power_down_wait, . - fluxor_power_down_wait",
    "",
    ".global fluxor_warm_restore",
    ".type fluxor_warm_restore, %function",
    ".thumb_func",
    ".balign 4",
    "fluxor_warm_restore:",
    "    movs r1, #0",
    "    msr MSPLIM, r1",
    "    msr PSPLIM, r1",
    "    ldr r1, [r0, #36]",
    "    msr PSP, r1",
    "    ldr r1, [r0, #32]",
    "    msr MSP, r1",
    "    ldr r1, [r0, #40]",
    "    msr MSPLIM, r1",
    "    ldr r1, [r0, #44]",
    "    msr PSPLIM, r1",
    "    ldr r1, [r0, #48]",
    "    msr CONTROL, r1",
    "    isb",
    "    ldr r1, [r0, #56]",
    "    msr BASEPRI, r1",
    "    ldr r1, [r0, #52]",
    "    msr PRIMASK, r1",
    "    ldmia r0, {{r4-r11}}",
    "    clrex",
    "    movs r0, #1",
    "    pop {{r3-r11, pc}}",
    ".size fluxor_warm_restore, . - fluxor_warm_restore",
    "",
    // The warm vector: the record's marker, then its CRC-32 (reflected,
    // 0xEDB88320) bit by bit over the length and the body; the QSPI pads
    // out of isolation; the ROM's connect, exit-XIP and flush; the XIP
    // setup function back in boot RAM and run from its retained copy; then
    // the rest in Rust from flash. Any check that fails returns to the ROM,
    // which boots cold.
    ".global fluxor_warm_vector",
    ".type fluxor_warm_vector, %function",
    ".thumb_func",
    ".balign 4",
    "fluxor_warm_vector:",
    "    push {{r4-r6, lr}}",
    "    ldr r0, ={record}",
    "    ldr r1, [r0]",
    "    ldr r2, ={magic}",
    "    cmp r1, r2",
    "    bne 9f",
    "    adds r1, r0, #4",
    "    ldr r2, ={crc_bytes}",
    "    mov.w r3, #-1",
    "    ldr r5, ={poly}",
    "2:",
    "    ldrb r4, [r1], #1",
    "    eors r3, r3, r4",
    "    movs r4, #8",
    "3:",
    "    lsrs r3, r3, #1",
    "    it cs",
    "    eorcs r3, r3, r5",
    "    subs r4, r4, #1",
    "    bne 3b",
    "    subs r2, r2, #1",
    "    bne 2b",
    "    mvns r3, r3",
    "    ldr r1, [r0, #{crc_off}]",
    "    cmp r1, r3",
    "    bne 9f",
    "    ldr r1, ={pads}",
    "    mov.w r2, #{iso}",
    "    movs r3, #6",
    "4:",
    "    str r2, [r1], #4",
    "    subs r3, r3, #1",
    "    bne 4b",
    "    ldr r4, ={rom}",
    "    ldr r1, [r4, #0]",
    "    blx r1",
    "    ldr r1, [r4, #4]",
    "    blx r1",
    "    ldr r1, [r4, #8]",
    "    blx r1",
    "    ldr r0, ={xip}",
    "    ldr r1, ={bootram}",
    "    movs r2, #{xip_words}",
    "5:",
    "    ldr r3, [r0], #4",
    "    str r3, [r1], #4",
    "    subs r2, r2, #1",
    "    bne 5b",
    "    ldr r0, ={xip}",
    "    adds r0, r0, #1",
    "    blx r0",
    "    ldr r0, ={warm_boot}",
    "    blx r0",
    "9:",
    "    pop {{r4-r6, pc}}",
    ".ltorg",
    ".size fluxor_warm_vector, . - fluxor_warm_vector",
    ".global fluxor_warm_pre_flash_end",
    "fluxor_warm_pre_flash_end:",
    ".text",
    record = sym FLUXOR_RESUME_RECORD,
    magic = const resume::RECORD_MAGIC,
    crc_bytes = const resume::RECORD_CRC_BYTES,
    crc_off = const resume::RECORD_CRC_OFFSET,
    poly = const 0xEDB8_8320u32,
    pads = const PADS_QSPI_ISO_CLR,
    iso = const PAD_ISO,
    rom = sym FLUXOR_WARM_ROM,
    xip = sym FLUXOR_XIP_SETUP,
    bootram = const BOOT_RAM,
    xip_words = const XIP_SETUP_BYTES / 4,
    warm_boot = sym fluxor_warm_boot,
);

/// Whether the code the warm boot runs before the flash is up lies in RAM.
fn pre_flash_in_ram() -> bool {
    const RAM: core::ops::Range<usize> = 0x2000_0000..0x2008_2000;
    let (from, to) = (
        fluxor_warm_vector as usize,
        fluxor_warm_pre_flash_end as usize,
    );
    RAM.contains(&from) && from <= to && to <= RAM.end
}
