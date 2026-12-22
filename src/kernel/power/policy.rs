//! The node's operating state, and which modules run in it.
//!
//! The boot configuration's `PLCY` section (`fluxor_contracts::policy`)
//! names the node's operating states, the transitions between them and the
//! states each module runs in. A module the current state does not run is
//! **withheld**: the pass engine does not step it and owes none of its
//! windows, and every wake latched for it is set aside here, without ringing
//! a core, until a state that runs it comes; then each is latched once.
//! Switching state only moves masks and rings the cores: no module is
//! called.
//!
//! The operating state is its own field. It is never the power state (the
//! sleep state a core is in) nor the activation state (an owner paused, a
//! module faulted): a wake set aside for a paused owner stays in the
//! owner-pause store, and one set aside for a withheld module stays here.
//!
//! Transitions fire on:
//! - visibility: `Seen` when a surface becomes focused or visible, `Hidden`
//!   when every surface is hidden ([`surface_visibility`]);
//! - `Deadline`: a window of a withheld module the target state runs came
//!   due ([`at_pass`], from the pass engine);
//! - `Source`: a wake latched for a withheld module the target state runs
//!   ([`defer`]);
//! - `Done` and `Bound`: a background state's work is over, or its time
//!   bound ran out ([`after_pass`]);
//! - `Input`: a board wake input an asleep state armed fired
//!   ([`input_fired`], taken by [`at_pass`]).
//!
//! In a background state a module of an `audio` group runs only while its
//! group's audio sink is audible ([`audible`]), and a `sync` group's timed
//! windows come no sooner than the background floor after its last run
//! ([`floor_until`]). A node with no `PLCY` section has one operating state:
//! nothing is withheld and every check here is one load.

use crate::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicU8, Ordering};
use fluxor_contracts::boot_config::BootConfig;
use fluxor_contracts::policy::{
    module_flags, traits, BoardInput, Policy, Reason, Trigger, Visibility,
    CHARGE_HYSTERESIS_PERMILLE, MAX_SURFACES,
};

use super::Islands;
use crate::kernel::exec::scheduler::{committed_module_slots, MAX_MODULES};
use crate::kernel::workload::bitmask::{ModuleMask, MODULE_MASK_WORDS};

/// The installed policy. Written only by [`install`], in boot or
/// graph-preparation context, before any reader runs.
struct Installed(core::cell::UnsafeCell<Option<Policy<'static>>>);

// SAFETY: written only by `install` while nothing reads it (boot or graph
// preparation, one context); read-only afterwards.
unsafe impl Sync for Installed {}

static POLICY: Installed = Installed(core::cell::UnsafeCell::new(None));

/// The policy, if the node has one.
fn policy() -> Option<Policy<'static>> {
    // SAFETY: see `Installed`: no write overlaps a read.
    unsafe { *POLICY.0.get() }
}

/// The current operating state.
static CURRENT: AtomicU8 = AtomicU8::new(0);
/// Moves on every change of operating state.
static EPOCH: AtomicU32 = AtomicU32::new(0);
/// Some module is withheld: the guard every latch reads first.
static ACTIVE: AtomicBool = AtomicBool::new(false);
/// The current state is a background state with a floor: the guard of the
/// `sync` floor.
static FLOORED: AtomicBool = AtomicBool::new(false);
/// The modules the current state does not run.
static WITHHELD: [AtomicU64; MODULE_MASK_WORDS] = [const { AtomicU64::new(0) }; MODULE_MASK_WORDS];
/// Wakes latched for withheld modules, latched again when they run.
static DEFERRED: [AtomicU64; MODULE_MASK_WORDS] = [const { AtomicU64::new(0) }; MODULE_MASK_WORDS];
/// Each surface's visibility (`Visibility` as its byte).
static VISIBILITY: [AtomicU8; MAX_SURFACES] = [const { AtomicU8::new(0) }; MAX_SURFACES];
/// The groups whose audio sink is audible, a bit each.
static AUDIBLE: AtomicU16 = AtomicU16::new(0);
/// When the current state was entered (µs).
static ENTERED_AT: AtomicU64 = AtomicU64::new(0);
/// A state a `Source` trigger asks for, plus one; 0 for none. Taken by the
/// next pass: a wake may latch where no state can change (an interrupt).
static PENDING: AtomicU8 = AtomicU8::new(0);
/// Per module, when it last ran in a background state (µs): the start of
/// its `sync` floor.
static LAST_BACKGROUND_RUN: [AtomicU64; MAX_MODULES] = [const { AtomicU64::new(0) }; MAX_MODULES];
/// State changes, and background states left by their bound.
static CHANGES: AtomicU32 = AtomicU32::new(0);
/// The current state is asleep: its withheld are released and the board's
/// inputs armed.
static ASLEEP: AtomicBool = AtomicBool::new(false);
/// The gauge's last report: charge per mille (`NO_REPORT` before one),
/// external power, and whether the charge is low by the policy.
static CHARGE: AtomicU16 = AtomicU16::new(NO_REPORT);
static EXTERNAL: AtomicBool = AtomicBool::new(false);
static LOW: AtomicBool = AtomicBool::new(false);
const NO_REPORT: u16 = u16::MAX;

static BOUND_EXITS: AtomicU32 = AtomicU32::new(0);

/// The board's wake inputs, when they are not the board facts. Written
/// only by [`install_inputs`], in boot context, before any reader runs.
struct InstalledInputs(core::cell::UnsafeCell<Option<&'static [BoardInput]>>);

// SAFETY: as `Installed`.
unsafe impl Sync for InstalledInputs {}

static BOARD_INPUTS: InstalledInputs = InstalledInputs(core::cell::UnsafeCell::new(None));

/// The most board inputs an asleep state arms: a bit each in [`ARMED`] and
/// [`FIRED`].
pub const MAX_INPUTS: usize = 32;
/// The board inputs the platform armed, a bit each.
static ARMED: AtomicU32 = AtomicU32::new(0);
/// The armed inputs that fired since the last pass, a bit each. Set from
/// interrupt context ([`input_fired`]), taken by [`at_pass`].
static FIRED: AtomicU32 = AtomicU32::new(0);

/// The board's wake inputs, which an asleep state arms: the board facts
/// the build emits (`[[power.inputs]]`), or those a platform installed. A
/// board that names none has none.
pub fn inputs() -> &'static [BoardInput] {
    // SAFETY: see `InstalledInputs`: no write overlaps a read.
    let installed = unsafe { *BOARD_INPUTS.0.get() };
    let all = installed.unwrap_or(crate::kernel::config::facts::POWER_INPUTS);
    &all[..all.len().min(MAX_INPUTS)]
}

/// Install `inputs` as the board's wake inputs in place of the board
/// facts: a platform that learns its inputs at boot (from firmware tables).
///
/// # Safety
/// As [`install`], and before it: no state is asleep.
pub unsafe fn install_inputs(inputs: &'static [BoardInput]) {
    // SAFETY: the caller's contract: nothing reads the cell now.
    unsafe { *BOARD_INPUTS.0.get() = Some(inputs) };
}

/// Arm (`on`) or disarm every board input: its island held as a wake
/// source while the platform has it armed.
fn arm_inputs(on: bool) {
    for (i, input) in inputs().iter().enumerate() {
        let bit = 1u32 << i;
        if on {
            if crate::kernel::sys::hal::arm_input(i as u8, input.line, input.active, true) {
                ARMED.fetch_or(bit, Ordering::AcqRel);
                super::holds::board_input(i as u8, input.block, true);
            } else {
                crate::warn!("[power] board input {i} ({}) is not armed", input.block);
            }
        } else if ARMED.fetch_and(!bit, Ordering::AcqRel) & bit != 0 {
            crate::kernel::sys::hal::arm_input(i as u8, input.line, input.active, false);
            super::holds::board_input(i as u8, input.block, false);
        }
    }
    if !on {
        FIRED.store(0, Ordering::Release);
    }
}

/// Board input `index` fired. Interrupt-safe: an atomic and a ring; the
/// next pass takes `Input` from the current state ([`at_pass`]).
pub fn input_fired(index: u8) {
    if usize::from(index) >= MAX_INPUTS {
        return;
    }
    FIRED.fetch_or(1 << index, Ordering::AcqRel);
    super::wake();
}

/// The fired inputs: `Input` from the current state, which, out of an
/// asleep state, disarms every input. A fired input the node is still
/// asleep after (no `Input` transition, or one to another asleep state)
/// is armed again: a platform may arm an input for one assertion.
fn take_inputs() {
    let fired = FIRED.swap(0, Ordering::AcqRel);
    if fired == 0 {
        return;
    }
    fire(Trigger::Input);
    if !ASLEEP.load(Ordering::Acquire) {
        return;
    }
    for (i, input) in inputs().iter().enumerate() {
        if fired & (1 << i) != 0
            && ARMED.load(Ordering::Acquire) & (1 << i) != 0
            && !crate::kernel::sys::hal::arm_input(i as u8, input.line, input.active, true)
        {
            ARMED.fetch_and(!(1 << i), Ordering::AcqRel);
            super::holds::board_input(i as u8, input.block, false);
        }
    }
}

/// Install the policy of the boot configuration `bc` (none: one operating
/// state), and enter its initial state.
///
/// # Safety
/// Boot or graph-preparation context: no pass runs and nothing reads the
/// policy concurrently.
pub unsafe fn install(bc: &BootConfig<'static>) {
    // SAFETY: the caller's contract.
    unsafe { install_policy(bc.policy()) }
}

/// Install `policy` (none: one operating state), and enter its initial
/// state.
///
/// # Safety
/// As [`install`].
pub unsafe fn install_policy(installed: Option<Policy<'static>>) {
    // SAFETY: the caller's contract: nothing reads the cell now.
    unsafe { *POLICY.0.get() = installed };
    for w in WITHHELD.iter().chain(DEFERRED.iter()) {
        w.store(0, Ordering::Relaxed);
    }
    for v in &VISIBILITY {
        v.store(Visibility::Focused as u8, Ordering::Relaxed);
    }
    for t in &LAST_BACKGROUND_RUN {
        t.store(0, Ordering::Relaxed);
    }
    AUDIBLE.store(0, Ordering::Relaxed);
    PENDING.store(0, Ordering::Relaxed);
    CHARGE.store(NO_REPORT, Ordering::Relaxed);
    EXTERNAL.store(false, Ordering::Relaxed);
    LOW.store(false, Ordering::Relaxed);
    if ASLEEP.swap(false, Ordering::SeqCst) {
        super::holds::release_owners([0; MODULE_MASK_WORDS]);
        arm_inputs(false);
    }
    ACTIVE.store(false, Ordering::SeqCst);
    FLOORED.store(false, Ordering::Relaxed);
    let initial = policy().map_or(0, |p| p.initial);
    CURRENT.store(initial, Ordering::Relaxed);
    if policy().is_some() {
        apply(initial);
    }
}

/// Install the policy of the boot configuration blob `blob`, which the
/// config parse has accepted; a blob that does not decode installs none.
///
/// # Safety
/// As [`install`]; `blob` stays mapped and unchanged for the life of the
/// node.
pub unsafe fn install_from(blob: &'static [u8]) {
    match fluxor_contracts::boot_config::decode(blob) {
        // SAFETY: the caller's contract.
        Ok(bc) => unsafe { install(&bc) },
        // SAFETY: the caller's contract.
        Err(_) => unsafe { install_policy(None) },
    }
}

/// Whether some module is withheld: one load, the guard of every check.
#[inline(always)]
pub fn active() -> bool {
    ACTIVE.load(Ordering::Relaxed)
}

/// Whether the current state withholds `module`.
#[inline]
pub fn withheld(module: usize) -> bool {
    module < MAX_MODULES
        && WITHHELD[module / 64].load(Ordering::Acquire) & (1 << (module % 64)) != 0
}

/// Set aside a wake latched for withheld `module`. Interrupt-safe: an
/// atomic, and where the current state leaves on a `Source` for a state that
/// runs `module`, a mark the next pass takes and a ring.
pub fn defer(module: usize) {
    if module >= MAX_MODULES {
        return;
    }
    DEFERRED[module / 64].fetch_or(1 << (module % 64), Ordering::Release);
    let Some(p) = policy() else {
        return;
    };
    if let Some(to) = p.next(CURRENT.load(Ordering::Relaxed), Trigger::Source) {
        if p.runs(to, module, AUDIBLE.load(Ordering::Relaxed)) {
            PENDING.store(to + 1, Ordering::Release);
            super::wake();
        }
    }
}

/// Move to state `to`: the new withheld set is masked before any wake
/// latched for it is set aside, and a released module's mask is cleared
/// before its set-aside wakes are latched again, so a wake racing the
/// switch lands in one store or the other and is delivered once.
fn apply(to: u8) {
    let Some(p) = policy() else {
        return;
    };
    let audible = AUDIBLE.load(Ordering::Relaxed);
    let slots = committed_module_slots().min(MAX_MODULES);
    let mut newly = [0u64; MODULE_MASK_WORDS];
    let mut withheld_now = [0u64; MODULE_MASK_WORDS];
    let mut released = [0u64; MODULE_MASK_WORDS];
    let mut any = false;
    for (w, word) in WITHHELD.iter().enumerate() {
        let mut next = 0u64;
        for b in 0..64 {
            let m = w * 64 + b;
            if m >= slots {
                break;
            }
            if !p.runs(to, m, audible) {
                next |= 1 << b;
            }
        }
        withheld_now[w] = next;
        let prev = word.swap(next, Ordering::SeqCst);
        newly[w] = next & !prev;
        released[w] = prev & !next;
        any |= next != 0;
    }
    ACTIVE.store(any, Ordering::SeqCst);
    FLOORED.store(
        p.background_floor_ms != 0 && p.state(to).is_some_and(|s| s.background()),
        Ordering::Relaxed,
    );
    // Wakes latched for the newly withheld before their mask was visible.
    let taken = crate::kernel::ipc::event::take_wake_in_mask(&ModuleMask::from_words(newly));
    for (w, bits) in taken.as_words().iter().enumerate() {
        if *bits != 0 {
            DEFERRED[w].fetch_or(*bits, Ordering::Release);
        }
    }
    // The released: their set-aside wakes, latched once.
    for (w, rel) in released.iter().enumerate() {
        if *rel == 0 {
            continue;
        }
        let mut bits = DEFERRED[w].fetch_and(!*rel, Ordering::AcqRel) & *rel;
        while bits != 0 {
            let b = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            crate::kernel::ipc::event::relatch_module_wake(w * 64 + b);
        }
    }
    let changed = CURRENT.swap(to, Ordering::SeqCst) != to;
    // Chip idle: the withheld hold nothing and the board's inputs are armed.
    let asleep = p.state(to).is_some_and(|s| s.traits & traits::ASLEEP != 0);
    let was = ASLEEP.swap(asleep, Ordering::SeqCst);
    if asleep || was {
        super::holds::release_owners(if asleep {
            withheld_now
        } else {
            [0; MODULE_MASK_WORDS]
        });
    }
    if asleep != was {
        arm_inputs(asleep);
    }
    ENTERED_AT.store(crate::kernel::sys::hal::now_micros(), Ordering::Relaxed);
    EPOCH.fetch_add(1, Ordering::Relaxed);
    if changed {
        CHANGES.fetch_add(1, Ordering::Relaxed);
    }
    super::wake();
}

/// Take `trigger` from the current state, if it leads anywhere.
fn fire(trigger: Trigger) -> bool {
    let Some(p) = policy() else {
        return false;
    };
    match p.next(CURRENT.load(Ordering::Relaxed), trigger) {
        Some(to) => {
            apply(to);
            true
        }
        None => false,
    }
}

/// Whether any surface the node reports is seen.
fn seen(count: usize) -> bool {
    VISIBILITY[..count.clamp(1, MAX_SURFACES)]
        .iter()
        .any(|v| Visibility::from_u8(v.load(Ordering::Relaxed)).is_none_or(Visibility::seen))
}

/// Surface `surface` became `visibility`, as its authority reports it: the
/// node is seen while any of its surfaces is focused or visible, and a
/// change between seen and hidden fires `Seen` or `Hidden`. Kernel context.
pub fn surface_visibility(surface: usize, visibility: Visibility) {
    let Some(p) = policy() else {
        return;
    };
    if surface >= MAX_SURFACES {
        return;
    }
    let count = usize::from(p.surface_count);
    let before = seen(count);
    VISIBILITY[surface].store(visibility as u8, Ordering::Relaxed);
    let after = seen(count);
    if before != after {
        fire(if after {
            Trigger::Seen
        } else {
            Trigger::Hidden
        });
    }
}

/// Audio sink `module` became audible (`on`) or fell silent past its
/// silence run: its group's `audio` reason holds while it is audible. In a
/// background state the withheld set follows at once. Kernel context.
pub fn audible(module: usize, on: bool) {
    let Some(p) = policy() else {
        return;
    };
    let m = p.module(module);
    if m.reason != Reason::Audio || usize::from(m.group) >= 16 {
        return;
    }
    let bit = 1u16 << m.group;
    let prev = if on {
        AUDIBLE.fetch_or(bit, Ordering::Relaxed)
    } else {
        AUDIBLE.fetch_and(!bit, Ordering::Relaxed)
    };
    if (prev & bit != 0) != on {
        let now = CURRENT.load(Ordering::Relaxed);
        if p.state(now).is_some_and(|s| s.background()) {
            apply(now);
        }
    }
}

/// At the start of a primary pass: the board inputs that fired, a state a
/// `Source` asked for, then a `Deadline` whose target runs a withheld
/// module `due` says has a window due now.
pub fn at_pass(due: &dyn Fn(usize) -> bool) {
    let Some(p) = policy() else {
        return;
    };
    take_inputs();
    let pending = PENDING.swap(0, Ordering::AcqRel);
    if pending != 0 {
        apply(pending - 1);
    }
    if !active() {
        return;
    }
    let Some(to) = p.next(CURRENT.load(Ordering::Relaxed), Trigger::Deadline) else {
        return;
    };
    let audible = AUDIBLE.load(Ordering::Relaxed);
    let slots = committed_module_slots().min(MAX_MODULES);
    if (0..slots).any(|m| withheld(m) && p.runs(to, m, audible) && due(m)) {
        apply(to);
    }
}

/// After a primary pass that left nothing to run now (`quiet`): `Done` when
/// no module the Done target withholds has work (`busy` says whether one
/// has), else `Bound` when the state's bound ran out.
pub fn after_pass(quiet: bool, busy: &dyn Fn(usize) -> bool) {
    let Some(p) = policy() else {
        return;
    };
    let current = CURRENT.load(Ordering::Relaxed);
    let Some(state) = p.state(current) else {
        return;
    };
    if !state.background() {
        return;
    }
    if quiet {
        if let Some(to) = p.next(current, Trigger::Done) {
            let audible = AUDIBLE.load(Ordering::Relaxed);
            let slots = committed_module_slots().min(MAX_MODULES);
            let leaving = |m: usize| p.runs(current, m, audible) && !p.runs(to, m, audible);
            if !(0..slots).any(|m| leaving(m) && busy(m)) {
                apply(to);
                return;
            }
        }
    }
    if state.bound_ms != 0 {
        let now = crate::kernel::sys::hal::now_micros();
        let entered = ENTERED_AT.load(Ordering::Relaxed);
        if now.saturating_sub(entered) >= u64::from(state.bound_ms) * 1000 && fire(Trigger::Bound) {
            BOUND_EXITS.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// The state a `Deadline` from the current state leads to, where one does:
/// a withheld module's window then still owes the domain its deadline.
pub fn deadline_target() -> Option<u8> {
    policy()?.next(CURRENT.load(Ordering::Relaxed), Trigger::Deadline)
}

/// Whether withheld `module` runs in `state`.
pub fn runs_in(state: u8, module: usize) -> bool {
    policy().is_some_and(|p| p.runs(state, module, AUDIBLE.load(Ordering::Relaxed)))
}

/// Whether the `sync` floor applies now: one load, the guard of
/// [`floor_until`] and [`ran`].
#[inline(always)]
pub fn floored() -> bool {
    FLOORED.load(Ordering::Relaxed)
}

/// The time before which a `sync` module's timed windows are not due (µs,
/// absolute): its last background run plus the background floor, while the
/// node is in a background state; 0 otherwise.
pub fn floor_until(module: usize) -> u64 {
    let Some(p) = policy() else {
        return 0;
    };
    if module >= MAX_MODULES || p.module(module).reason != Reason::Sync {
        return 0;
    }
    if !p
        .state(CURRENT.load(Ordering::Relaxed))
        .is_some_and(|s| s.background())
    {
        return 0;
    }
    let last = LAST_BACKGROUND_RUN[module].load(Ordering::Relaxed);
    if last == 0 {
        return 0;
    }
    last.saturating_add(u64::from(p.background_floor_ms) * 1000)
}

/// `module` was stepped at `now`: in a background state, its `sync` floor
/// starts again.
pub fn ran(module: usize, now: u64) {
    let Some(p) = policy() else {
        return;
    };
    if module < MAX_MODULES
        && p.module(module).reason == Reason::Sync
        && p.state(CURRENT.load(Ordering::Relaxed))
            .is_some_and(|s| s.background())
    {
        LAST_BACKGROUND_RUN[module].store(now.max(1), Ordering::Relaxed);
    }
}

/// `q` with only the wakes the current state arms.
pub fn armed(q: super::QuietStatement) -> super::QuietStatement {
    super::QuietStatement {
        wakes: Islands(q.wakes.0 & arms().0),
        ..q
    }
}

/// The islands whose wake sources the current state arms.
pub fn arms() -> Islands {
    policy()
        .and_then(|p| p.state(CURRENT.load(Ordering::Relaxed)))
        .map_or(Islands::ALL, |s| s.arms)
}

/// `POWER_BATTERY`: gauge `module` reported `report`. Below the policy's
/// low-charge threshold off external power the node takes `low_charge`;
/// back above it by the hysteresis, or on external power, `charged`. `false`
/// when `module` is not the graph's gauge. Kernel context.
pub fn battery(module: usize, report: &crate::abi::contracts::battery::Report) -> bool {
    let Some(p) = policy() else {
        return false;
    };
    if module >= MAX_MODULES || p.module(module).flags & module_flags::GAUGE == 0 {
        return false;
    }
    CHARGE.store(report.charge_permille, Ordering::Relaxed);
    EXTERNAL.store(report.on_external_power, Ordering::Relaxed);
    let threshold = p.low_charge_permille;
    if threshold == 0 {
        return true;
    }
    let low = !report.on_external_power && report.charge_permille < threshold;
    let restored = report.on_external_power
        || report.charge_permille >= threshold.saturating_add(CHARGE_HYSTERESIS_PERMILLE);
    if low && !LOW.swap(true, Ordering::Relaxed) {
        fire(Trigger::LowCharge);
    } else if restored && LOW.swap(false, Ordering::Relaxed) {
        fire(Trigger::Charged);
    }
    true
}

/// The gauge's last report: charge per mille and external power; none
/// before its first.
pub fn charge() -> Option<(u16, bool)> {
    let c = CHARGE.load(Ordering::Relaxed);
    (c != NO_REPORT).then(|| (c, EXTERNAL.load(Ordering::Relaxed)))
}

/// The current operating state and its epoch: `state | epoch << 8`.
pub fn current() -> u32 {
    u32::from(CURRENT.load(Ordering::Relaxed)) | (EPOCH.load(Ordering::Relaxed) << 8)
}

/// State changes since boot, and background states left by their bound.
pub fn counts() -> (u32, u32) {
    (
        CHANGES.load(Ordering::Relaxed),
        BOUND_EXITS.load(Ordering::Relaxed),
    )
}
