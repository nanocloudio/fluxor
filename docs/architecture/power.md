# Power ladders

Every target states, as data, what its hardware or host can stop while a
core has nothing to run, how long each step down costs, and which events can
end it. The kernel reads that ladder at build time and, each time a core is
quiet, picks the deepest state the core's demand allows. The rule is one
pure function shared by every target; the targets differ only in their data.

Source: `crates/fluxor-contracts/src/power.rs` (the types, `validate`,
`select`), `tools/src/target_power.rs` (the reader both the kernel build and
the tools use), the `[power]` section of each file under `targets/`.

## 1) Islands

An **island** is anything a sleep state can stop: a clock, an oscillator, a
PLL, a power area, a memory bank, an attached device's supply. A silicon or
host description names its islands; a board adds the islands of what it
attaches. A target names at most 64, so a set of islands is one bit each of a
`u64` (`Islands`).

Islands are shared blocks. A state of scope `core` stops the core that
enters it, which is never named as an island. The island that carries the
cross-core doorbell appears in the `wakes_from` of every state a doorbell can
end.

## 2) The `[power]` section

A silicon or host description states the whole ladder:

```toml
[power]
islands = ["timer", "gpio", "clk_peri", "osc"]
wake_kinds = ["interrupt"]        # source kinds the wait set accepts
wait_set_max = 62                 # only where the wait set's size is fixed

[[power.clocks]]
name = "timer0"
island = "timer"
resolution_us = 1
drift_ppm = 100
alarm_step_us = 1
alarm_max_us = 4294967295
provenance = "datasheet"

[[power.states]]                  # shallowest first
name = "idle"
scope = "core"                    # "core" or "chip"
stops = []
wakes_from = ["timer", "gpio", "clk_peri"]
resume = "in_place"               # "in_place", "reentry" or "reboot"
clock = "timer0"                  # absent: no clock keeps counting
entry_us = 0
exit_us = 1
abortable_entry = true
provenance = "estimate"

[[power.states]]
name = "deep"
scope = "chip"
stops = ["clk_peri", "osc"]
wakes_from = ["timer", "gpio"]
resume = "in_place"
clock = "timer0"
entry_us = 10
exit_us = 100
abortable_entry = false
break_even_us = 400               # default entry_us + exit_us
current_ua = 900                  # optional
provenance = "measured"
scenario = "deep_sleep_soak"      # the rig scenario that measured it
```

A board states only what it attaches:

```toml
[power]
islands_add = ["radio"]
```

### Clocks

| Key | Meaning |
|---|---|
| `name` | The clock's name, which a state's `clock` names |
| `island` | The island it runs on |
| `resolution_us` | The smallest step it counts |
| `drift_ppm` | Its worst-case drift |
| `alarm_step_us` | An alarm span is a whole number of these |
| `alarm_max_us` | The longest single alarm; a longer sleep is a chain of wakes |
| `provenance`, `scenario` | Where the numbers come from (§4) |

### States

| Key | Meaning |
|---|---|
| `name` | The target's own name for the state |
| `scope` | `core`: the core that enters it; `chip`: every core quiet |
| `stops` | The islands that stop in it |
| `wakes_from` | The islands whose events can still end it |
| `resume` | `in_place`: execution continues; `reentry`: the core restarts at a kernel entry with memory intact; `reboot`: only `retains` survives |
| `retains` | Required of a `reboot` state, the banks that survive (`[]` for none); stated for no other |
| `clock` | The clock that keeps counting, if one does |
| `entry_us`, `exit_us` | Time to enter, and to be running again, kernel work included |
| `abortable_entry` | Whether a wake during entry aborts it at once |
| `break_even_us` | The least residency that saves energy; default `entry_us + exit_us`. State 0's is zero by definition and is not stated |
| `current_ua` | Supply current, where known |
| `provenance`, `scenario` | Where the numbers come from (§4) |

`wake_kinds` names the source kinds the target's wait set accepts:
`interrupt` (a hardware interrupt line) and `handle` (a handle the host hands
the node). `wait_set_max`, where the wait set holds a fixed number of
sources beside the kernel's own, is what a graph's host-bound wake sources
are admitted against.

## 3) Rules

The kernel build and the tools hold every ladder to the same rules, and a
refusal names the file, the table and the field:

- 1 to 64 islands, 1 to 16 states, at most 8 clocks, at least one wake kind;
  every name distinct within its list; every island and clock a state or
  clock names exists.
- A clock counts in steps of at least 1 µs; its alarm step is at least 1 µs
  and its longest alarm at least one step.
- A state's clock runs on an island the state does not stop and is woken
  from. A state stops none of its wake islands and retains none it stops, and
  something ends it: a wake island or a clock.
- State 0 resumes in place; it is what a core does when nothing deeper
  qualifies.
- Each state is deeper than the one before it: it stops at least as much,
  wakes from no more, and pays back no sooner.
- Every number carries a provenance.

Every silicon and host target of the catalog states a `[power]`; every
board's ladder is its base's.

## 4) Provenance

Each clock and each state carries a `provenance` for its numbers:
`datasheet`, `measured` or `estimate`. A state's provenance is the weakest
source among its numbers. `measured` names, in `scenario`, the rig scenario
that measured them; no other provenance names one.

## 5) The quiet statement

When no module of a domain is bursting and nothing is latched, the domain
states what it asks of the time until its next work (`QuietStatement`):

| Part | Meaning |
|---|---|
| `deadline` | The window of the earliest due work: not useful before `earliest`, owed by `latest` |
| `wakes` | The islands of its armed event wakes |
| `latency_us` | The longest it may take to be running again after an event wake; unbounded when it has no event wakes |
| `holds` | The islands its drivers hold running |
| `retain` | The banks that must survive: all of them unless a reboot grant applies |

Domains that share a core merge into one statement: the least deadline (owed
by the lesser `latest`, not before the later `earliest` that still falls
inside it), the union of wakes, holds and retained banks, and the least
latency.

## 6) Selection

`select(ladder, statement, reach, now, quiet_since)` returns a state, the
latest time its clock wakes the core, the slack the platform may merge
within, and whether the wake is a link of a chain. `reach` is `chip` when the
core's statement is the whole chip's (one core, or the last core to go
quiet), else `core`.

A state is a **candidate** when it stops no held island, every armed wake's
island is in its `wakes_from`, `exit_us` (plus `entry_us` when its entry
cannot be aborted) fits the latency bound, its scope is within `reach`, and,
for a `reboot` state, its `retains` covers every bank asked for.

- **With a deadline**, selection takes the deepest candidate that has a
  clock, can be entered and left before `latest` less its clock's margin
  (resolution plus drift over the span), and whose break-even the time to
  `latest` pays back. Its wake is armed at `latest − exit_us − margin`,
  rounded down to the alarm step. A span past the clock's longest alarm is
  armed for the longest alarm and marked chained: the core wakes, finds
  nothing due, and selects again.
- **With no deadline**, nothing predicts how long the quiet lasts. The core
  waits in the deepest zero-break-even candidate, and steps to each deeper
  candidate once it has stayed for that candidate's break-even, the step-down
  armed on the current state's clock. A core between bursts of work never
  enters a state it cannot pay back, and an idle one reaches the bottom of
  the ladder. A state with no clock is left only by an event.
- When nothing deeper qualifies, state 0, woken for the deadline as nearly
  as its clock allows.

The slack is the window's width as seen from the wake: the platform may end
the wait anywhere from `wake_at − slack_us` to `wake_at`, so it can merge
wakeups across its own timers.

## 7) What the kernel compiles in

The kernel build reads `[power]` of the target it builds for, and the
`islands_add` of the board it names, into the generated kernel facts:
`LADDER` (a `fluxor_contracts::power::Ladder`), `WAIT_SET_MAX` for sizing
a wait set at compile time, and `ISLAND_NAMES`, `CLOCK_NAMES` and
`SLEEP_STATE_NAMES` for reports. A ladder the rules refuse fails the build.

## 8) Sleeping and waking

Every domain loop sleeps through one portable call (`kernel::power::sleep`).
At the end of a pass that left nothing to run, the loop builds the core
statement, the kernel selects a state, and the platform is handed the state,
the wake time, the wake islands and the slack. The platform's power table
(`hal::Power`) has two entries: `enter`, which waits in the state until a
wake source fires, the core is rung, or the wake time comes, and `ring`,
which ends one core's `enter` from anywhere (another core, an interrupt, a
host callback). Every platform realises both.

**The statement a loop builds.** The pass engine gives the core statement of
the domains a core runs (`pass::quiet_statement`): the deadline is the
pass's window (a `WAKE_AT` or cadence window keeps its earliest end, any
exact deadline is a point), the wakes are what the ladder's state 0 wakes
from less its clocks' islands (the deadline is the clock's) while any
module is active, the latency is the least tick period of a domain with an
active module, the holds are every island while an active module holds a
grant that drives hardware (device registers, PCIe, DMA, an interrupt line,
GPIO, SPI, I2C, PIO, UART, ADC, PWM, a USB host or PCIe device), and every
bank is retained. The loop merges the kernel deadlines it owes as
`due_in` statements: the heartbeat that repeats the boot record, the
platform's after-pass work (a log to move to the console, a host's
housekeeping, a stop drain, a device stack's service time), a `timer`
domain's period, and `LONGEST_SLEEP_US`. These are not the pass engine's:
an idle pass still reports no deadline.

**Check and wait are one step.** Each core has a rung word. A ring marks it
with the first ringer's reason (a source and the module it names, or the
ringing core), then rings the core if it is inside `enter`. A core marks
itself inside before its last look at the word, and each platform's
`enter` looks once more where a ring cannot be lost: a sticky event that a
wait for an event returns on at once, a look with interrupts masked before
a wait for an interrupt (a pending interrupt ends that wait even masked), a
readiness wait over the host's wake descriptor. A ring that lands during a
pass leaves the word set: the sleep after the pass returns without
entering, and the next pass sees the work. A core waiting on another (a
call it posted to the primary) waits for a ring with the word it held set
aside and put back after, so a ring meant for its next sleep is not spent.

**The platforms.** A bare-metal core waits for an event or an interrupt
with its own alarm armed at the wake time, and a ring is an event to every
core and, on a machine whose wait for an interrupt an event does not end,
an interrupt to the rung core. A process host waits in one readiness wait
over its wake descriptor, the module wait set and a timer on the boot-time
clock armed absolute at the window's latest end; the readiness wait's
timeout is the earliest end, and the thread's timer slack is the window's
width (set only when it changes), so the host may coalesce the wake within
the window. A browser host waits after the kernel returns: the kernel
returns the selected state's wake time (none for `event_wait`, which only
a host event ends) and exports the state, and the host realises the wait on
its own timer; a host event latches its module's wake and rings.

`sleep` returns why the core woke:

| Reason | Meaning |
|---|---|
| deadline | The wake time came |
| source | A wake source fired: the module it is bound to, where it names one |
| doorbell | Another core rang this one, named |
| imposed | The platform took time from the node while it waited (a host suspending it): the boot-time clock moved a second or more, and ten slacks, past the kernel's clock; the length is measured, and deadlines that passed are due at once |
| early | It returned before the wake time with no reason seen: harmless, and counted |

A sleep the core was rung out of before it could enter is no sleep: it is
neither counted nor named.

The kernel keeps, per core, each state's entries, total residency and
longest residency, a count per wake reason, and the passes run
(`power::stats`). A browser host reads them summed over cores as one record
(`kernel_power_counts`: the address of little-endian `u32`s, `[passes,
state_count, reason_count, sleeps[state_count], wakes[reason_count]]`,
counted since boot and wrapping). A per-sleep record (core, state, reason,
residency, deadline, the source it names) reaches the telemetry ring only
while a consumer's filter admits the power signal (`FILTER_POWER`, which
`FILTER_ALL` leaves out: a consumer asks for it by name), gated by one load,
and is written at the end of the next pass, never from inside `enter`, so an
observed node does not wake itself to report.

A chip state needs every core quiet; until the kernel keeps a quiet mask, a
core selects with `reach = core`.
