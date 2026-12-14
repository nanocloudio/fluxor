//! How much work one provider call may do inside its caller's step.
//!
//! A provider call runs in its caller's step and the step guard charges it
//! there, so a provider that does heavy work on a caller's behalf (a key
//! vault's signature, a public key's derivation) bounds every call. The
//! bound is a budget in instructions derived from declared facts: the
//! step deadline the target's scheduler enforces, the clock the core runs
//! at, and what an instruction may cost on that core once flash fetch and
//! cache refills are counted. A provider may spend half of the caller's
//! step; the other half is the caller's.
//!
//! The work is spent through a [`Meter`]: each unit of a resumable
//! computation has a pinned instruction cost, and a call runs units while
//! the next one's cost fits what is left. The schedule therefore depends on
//! public constants and the budget alone, never on the data being worked
//! on. At least one unit runs per call, so a computation always ends.
//!
//! The profile below matches the silicon and board TOMLs, and every unit
//! cost bounds what the object code executes on the core.

/// What the pacing of one module ABI is derived from, beside the deadline
/// the step guard enforces on the step being charged (which the kernel
/// answers at run time, `kernel_abi::query_key::STEP_DEADLINE`, board and
/// graph overrides included).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Profile {
    /// The silicon's production system clock, in Hz: the clock the
    /// cycles-per-instruction bound was measured at.
    pub sys_hz: u32,
    /// Cycles one instruction may take on this core, flash fetch and cache
    /// refills included: the worst any unit kind was measured at on the
    /// die (the kernel's µs timer around each unit, against the unit's
    /// figure), rounded up. Measured on pico2w-a (RP2350) at up to 6.0, for
    /// a P-256 comb unit, and on picow-a (RP2040) at up to 5.7, for an
    /// Ed25519 field unit; hot loops run at 2.4 to 5.
    pub cycles_per_instruction: u32,
}

/// The RP2350 (Cortex-M33, thumbv8m): `targets/silicon/rp2350.toml`.
#[cfg(all(target_arch = "arm", target_has_atomic = "ptr"))]
pub const PROFILE: Option<Profile> = Some(Profile {
    sys_hz: 150_000_000,
    cycles_per_instruction: 6,
});

/// The RP2040 (Cortex-M0+, thumbv6m): `targets/silicon/rp2040.toml`.
#[cfg(all(target_arch = "arm", not(target_has_atomic = "ptr")))]
pub const PROFILE: Option<Profile> = Some(Profile {
    sys_hz: 125_000_000,
    cycles_per_instruction: 6,
});

/// Cores whose work fits a step whole (aarch64, the process hosts, wasm):
/// no pacing.
#[cfg(not(target_arch = "arm"))]
pub const PROFILE: Option<Profile> = None;

/// The share of the caller's step a provider call may spend: one part in
/// this many.
pub const PROVIDER_SHARE: u32 = 2;

/// Instructions a key vault spends on a paced call before its first unit,
/// priced at the profile's rate: the request's dispatch, the caller and
/// liveness queries, the deadline query, the job lookup (the request's
/// bytes compared against the job's) and the slot and key copies. On a core
/// that executes in place the path runs cold, its lines evicted by the
/// caller's step, so the figure is the die's: from the vault's entry to its
/// first unit, 136 µs on pico2w-a and 343 µs on picow-a (p99 of each), about
/// 570 cache misses on the RP2040.
#[cfg(all(target_arch = "arm", target_has_atomic = "ptr"))]
pub const VAULT_CALL_OVERHEAD: u32 = 4_000;
/// The RP2040's: 8,000 instructions at the profile's rate are 384 µs.
#[cfg(all(target_arch = "arm", not(target_has_atomic = "ptr")))]
pub const VAULT_CALL_OVERHEAD: u32 = 8_000;
/// Cores without a profile spend whatever a call takes; the figure only
/// sizes what such a core's tests compare.
#[cfg(not(target_arch = "arm"))]
pub const VAULT_CALL_OVERHEAD: u32 = 4_000;

impl Profile {
    /// The clock the profile is held to at a core now clocked at
    /// `sys_hz_now` (0: unknown): the lesser of that clock and the
    /// production one. A slower clock is less work per call, a faster one
    /// no more, because its flash waits cost more cycles.
    const fn clock_hz(&self, sys_hz_now: u32) -> u32 {
        if sys_hz_now == 0 || sys_hz_now > self.sys_hz {
            self.sys_hz
        } else {
            sys_hz_now
        }
    }

    /// The instructions a microsecond holds at a core now clocked at
    /// `sys_hz_now`, in 256ths, rounded down (at least 1): one division,
    /// so a meter converts time to instructions with a multiplication
    /// alone. Exact at a whole number of kilohertz per instruction, as
    /// every production clock is.
    pub const fn per_us_q8(&self, sys_hz_now: u32) -> u32 {
        let per = (self.cycles_per_instruction as u64) * 1000;
        let k = match ((self.clock_hz(sys_hz_now) / 1000) as u64 * 256).checked_div(per) {
            Some(k) => k,
            None => u32::MAX as u64,
        };
        if k == 0 {
            1
        } else if k > u32::MAX as u64 {
            u32::MAX
        } else {
            k as u32
        }
    }

    /// Instructions one provider call may spend in a step of `deadline_us`,
    /// for a core now clocked at `sys_hz_now` (0: unknown): its share of
    /// [`instructions_in_us`](Self::instructions_in_us).
    pub const fn call_instructions(&self, deadline_us: u32, sys_hz_now: u32) -> u32 {
        let n = ((deadline_us as u64 * self.per_us_q8(sys_hz_now) as u64) >> 8)
            / PROVIDER_SHARE as u64;
        if n > u32::MAX as u64 {
            u32::MAX
        } else {
            n as u32
        }
    }

    /// The instructions `us` microseconds hold at a core now clocked at
    /// `sys_hz_now` (0: unknown), at the profile's cycles an instruction.
    pub const fn instructions_in_us(&self, us: u32, sys_hz_now: u32) -> u32 {
        q8_instructions(us, self.per_us_q8(sys_hz_now))
    }

    /// The microseconds `instructions` hold at a core now clocked at
    /// `sys_hz_now` (0: unknown): the inverse of
    /// [`instructions_in_us`](Self::instructions_in_us), rounded up, so the
    /// instructions a span of time was priced at convert back to that span
    /// whole even where a microsecond holds no whole number of them.
    pub const fn us_for_instructions(&self, instructions: u32, sys_hz_now: u32) -> u32 {
        let k = self.per_us_q8(sys_hz_now) as u64;
        let scaled = (instructions as u64) << 8;
        let n = match (scaled + k.saturating_sub(1)).checked_div(k) {
            Some(n) => n,
            None => u64::MAX,
        };
        if n > u32::MAX as u64 {
            u32::MAX
        } else {
            n as u32
        }
    }

    /// The shortest step deadline, in microseconds, at the production
    /// clock, whose call budget holds `overhead` and a unit of `unit`
    /// instructions: the inverse of [`call_instructions`](Self::call_instructions),
    /// rounded up.
    pub const fn min_deadline_us(&self, unit: u32, overhead: u32) -> u32 {
        let instructions = unit as u64 + overhead as u64;
        let cycles = instructions * PROVIDER_SHARE as u64 * self.cycles_per_instruction as u64;
        let scaled = cycles * 1_000_000;
        let hz = self.sys_hz as u64;
        let us = match scaled.checked_div(hz) {
            Some(q) => {
                if q * hz < scaled {
                    q + 1
                } else {
                    q
                }
            }
            None => u64::MAX,
        };
        if us > u32::MAX as u64 {
            u32::MAX
        } else {
            us as u32
        }
    }
}

/// The instructions `us` microseconds hold at `per_us_q8` (256ths of an
/// instruction a microsecond), saturating: a multiplication, no division.
const fn q8_instructions(us: u32, per_us_q8: u32) -> u32 {
    let n = (us as u64 * per_us_q8 as u64) >> 8;
    if n > u32::MAX as u64 {
        u32::MAX
    } else {
        n as u32
    }
}

/// The instructions a call has left to spend on units.
#[derive(Clone, Copy, Debug)]
pub struct Meter {
    left: u32,
    unbounded: bool,
    ran: bool,
    spent: bool,
    clock: Option<Clock>,
}

/// The wall clock a call's meter is held to: what its units truly took,
/// whatever their pinned costs said, so a core slower per instruction than
/// its profile still ends the call inside its share.
#[derive(Clone, Copy, Debug)]
pub struct Clock {
    /// Microseconds now; reads `ctx`.
    read: unsafe fn(*const u8) -> u32,
    ctx: *const u8,
    /// When the call began, and when its first unit did.
    start_us: u32,
    units_us: u32,
    /// The instructions the call's share holds, its overhead included, and
    /// the microseconds they hold at the profile's rate.
    share: u32,
    share_us: u32,
    /// The profile's instructions a microsecond at the core's clock, in
    /// 256ths (`Profile::per_us_q8`): a unit's check divides nothing.
    per_us_q8: u32,
    /// The pinned costs of the units run so far.
    charged: u32,
}

impl Meter {
    /// No bound: every unit runs (a core that does the work whole).
    pub const fn unbounded() -> Self {
        Self {
            left: 0,
            unbounded: true,
            ran: false,
            spent: false,
            clock: None,
        }
    }

    /// `instructions` to spend.
    pub const fn instructions(instructions: u32) -> Self {
        Self {
            left: instructions,
            unbounded: false,
            ran: false,
            spent: false,
            clock: None,
        }
    }

    /// A call's meter on this target: its profile's budget in a step of
    /// `deadline_us` less `overhead` already spent, at a clock of
    /// `sys_hz_now`; unbounded without a profile.
    pub const fn for_call(overhead: u32, deadline_us: u32, sys_hz_now: u32) -> Self {
        match PROFILE {
            Some(p) => Self::instructions(
                p.call_instructions(deadline_us, sys_hz_now)
                    .saturating_sub(overhead),
            ),
            None => Self::unbounded(),
        }
    }

    /// This meter, holding no more than `n` instructions: a graph's cap on
    /// a target's budget, or a budget where the target sets none.
    pub const fn capped(self, n: u32) -> Self {
        if self.unbounded || n < self.left {
            Self::instructions(n)
        } else {
            self
        }
    }

    /// This meter, held also to the wall clock of a call that began at
    /// `start_us` (as `read(ctx)` answers it) and has `overhead` of its
    /// share priced outside the meter: before each unit after the first,
    /// what is left is bound by the time the call has run, its overhead's
    /// included, and the unit runs only if, at the rate the call's units
    /// have truly run since the first began, it ends inside the share. The
    /// first unit always runs, so a computation always ends. No effect when
    /// unbounded.
    ///
    /// # Safety
    /// `read(ctx)` must be sound to call for as long as the meter is used.
    pub unsafe fn on_clock(
        mut self,
        read: unsafe fn(*const u8) -> u32,
        ctx: *const u8,
        start_us: u32,
        overhead: u32,
        sys_hz_now: u32,
    ) -> Self {
        if !self.unbounded {
            let share = self.left.saturating_add(overhead);
            self.clock = Some(Clock {
                read,
                ctx,
                start_us,
                units_us: start_us,
                share,
                share_us: match PROFILE {
                    Some(p) => p.us_for_instructions(share, sys_hz_now),
                    None => u32::MAX,
                },
                per_us_q8: match PROFILE {
                    Some(p) => p.per_us_q8(sys_hz_now),
                    None => 0,
                },
                charged: 0,
            });
        }
        self
    }

    /// Whether a unit of `cost` fits what is left, the first-unit allowance
    /// aside: a meter that cannot hold the dearest unit of a computation
    /// would overrun its step.
    pub const fn holds(&self, cost: u32) -> bool {
        self.unbounded || cost <= self.left
    }

    /// Whether a unit costing `cost` runs now, spending it if so. The first
    /// unit of a call always runs.
    pub fn take(&mut self, cost: u32) -> bool {
        if self.unbounded {
            self.ran = true;
            self.spent = true;
            return true;
        }
        if self.clock.is_some() {
            return self.take_on_clock(cost);
        }
        if self.ran && cost > self.left {
            return false;
        }
        self.left = self.left.saturating_sub(cost);
        self.ran = true;
        self.spent = true;
        true
    }

    /// `take` on a meter held to the clock `on_clock` set, out of line so a
    /// meter without one pays only a test. What the call has left is bound
    /// by the time it has run, and after its first unit a unit runs only if
    /// it would end inside the share at the rate the call's units have truly
    /// run: a unit priced below what it costs this core cannot carry the
    /// call past its share.
    #[inline(never)]
    fn take_on_clock(&mut self, cost: u32) -> bool {
        let Some(mut c) = self.clock else {
            return false;
        };
        // SAFETY: `on_clock`'s contract.
        let now = unsafe { (c.read)(c.ctx) };
        if c.charged == 0 {
            c.units_us = now;
        } else {
            // What is left is bound by the time the call has run (a unit
            // has run, so the meter has started), and the unit runs only
            // if `elapsed + ⌊cost × run / charged⌋` stays inside the share:
            // compared as products, so a unit's check divides nothing.
            let elapsed = now.wrapping_sub(c.start_us);
            let floor = c
                .share
                .saturating_sub(q8_instructions(elapsed, c.per_us_q8));
            if self.left > floor {
                self.left = floor;
            }
            if cost > self.left {
                return false;
            }
            let Some(room) = c.share_us.checked_sub(elapsed) else {
                return false;
            };
            let run = now.wrapping_sub(c.units_us);
            if cost as u64 * run as u64 >= (room as u64 + 1) * c.charged as u64 {
                return false;
            }
        }
        self.left = self.left.saturating_sub(cost);
        self.ran = true;
        self.spent = true;
        c.charged = c.charged.saturating_add(cost);
        self.clock = Some(c);
        true
    }

    /// Whether a unit has run on this meter: a step's later computations
    /// get only what the earlier ones left.
    pub const fn started(&self) -> bool {
        self.ran
    }

    /// Whether a unit has run or a charge been made on this meter, the
    /// clock's bound aside: a step whose share only time has narrowed.
    pub const fn spent(&self) -> bool {
        self.spent
    }

    /// Spend all that is left, as a provider call that takes the step's
    /// share does (no effect when unbounded): later units wait for the next
    /// step's meter.
    pub fn exhaust(&mut self) {
        if !self.unbounded {
            self.left = 0;
            self.ran = true;
            self.spent = true;
        }
    }

    /// Charge `cost` instructions of work already done (no effect when
    /// unbounded): a unit whose cost is known only once it has run. The
    /// meter counts as started.
    pub fn spend(&mut self, cost: u32) {
        if !self.unbounded {
            self.left = self.left.saturating_sub(cost);
            self.ran = true;
            self.spent = true;
        }
    }

    /// Charge `us` microseconds of work already done, at a core now clocked
    /// at `sys_hz_now`, in the instructions the profile counts for that
    /// time (none without a profile; the meter still counts as started).
    pub fn spend_us(&mut self, us: u32, sys_hz_now: u32) {
        let n = match PROFILE {
            Some(p) => p.instructions_in_us(us, sys_hz_now),
            None => 0,
        };
        self.spend(n);
    }

    /// Bound what is left by the wall clock of the step it was given for:
    /// of its `share`, the instructions `elapsed_us` microseconds already
    /// held (at a core now clocked at `sys_hz_now`) are gone, metered or
    /// not. A meter the clock lowers counts as started, so a unit then runs
    /// only on what the step truly has left, the first included, but not as
    /// spent; no effect when unbounded.
    pub fn bound_by_clock(&mut self, share: u32, elapsed_us: u32, sys_hz_now: u32) {
        if self.unbounded {
            return;
        }
        let used = match PROFILE {
            Some(p) => p.instructions_in_us(elapsed_us, sys_hz_now),
            None => return,
        };
        let floor = share.saturating_sub(used);
        if self.left > floor {
            self.left = floor;
            self.ran = true;
        }
    }

    /// Instructions left (0 when unbounded).
    pub const fn left(&self) -> u32 {
        self.left
    }

    pub const fn is_unbounded(&self) -> bool {
        self.unbounded
    }
}
