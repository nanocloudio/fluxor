# Power ladders

Every target states, as data, what its hardware or host can stop while a
core has nothing to run, how long each step down costs, and which events can
end it. The kernel reads that ladder at build time and, each time a core is
quiet, picks the deepest state the core's demand allows. The rule is one
pure function shared by every target; the targets differ only in their data.

Source: `crates/fluxor-contracts/src/power.rs` (the types, `validate`,
`select`, the block map's `Block`), `tools/src/target_power.rs` (the reader
both the kernel build and the tools use), `tools/src/power_report.rs` (the
power report and the battery gate), the `[power]` section of each file under
`targets/`.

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
loses_state = []                  # islands whose stopping loses what sits on them
wake_kinds = ["interrupt"]        # source kinds the wait set accepts
wait_set_max = 62                 # only where the wait set's size is fixed

[[power.clocks]]
name = "us_timer"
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
clock = "us_timer"                # absent: no clock keeps counting
entry_us = 0
exit_us = 1
abortable_entry = true
provenance = "estimate"

[[power.states]]
name = "deep"
scope = "chip"
stops = ["osc"]
gates = ["clk_peri"]              # stopped unless a driver holds it
wakes_from = ["timer", "gpio", "clk_peri"]
resume = "in_place"
clock = "us_timer"
entry_us = 10
exit_us = 100
abortable_entry = false
break_even_us = 400               # default entry_us + exit_us
current_ua = 900                  # optional
provenance = "measured"
scenario = "deep_sleep_soak"      # the rig scenario that measured it
```

A board states only what it attaches: its islands, and the blocks on them
(§9):

```toml
[power]
islands_add = ["radio"]

[[power.blocks_add]]
class = "spi.radio"
needs = ["radio", "clk_peri"]
wakes = ["clk_peri"]
provenance = "estimate"
```

`loses_state` names the islands whose stopping loses the state of what sits
on them (a power area, a supply), as against a clock, whose blocks keep
their registers while stopped. Only these make a driver re-initialise (§10).

### Clocks

| Key | Meaning |
|---|---|
| `name` | The clock's name, which a state's `clock` names |
| `island` | The island it runs on |
| `resolution_us` | The smallest step it counts |
| `drift_ppm` | Its worst-case drift |
| `calibrated_ppm` | Optional: its worst-case drift once the kernel has calibrated it against a more accurate clock; less than `drift_ppm`. The kernel's margins use it from the first calibration on |
| `alarm_step_us` | An alarm span is a whole number of these |
| `alarm_max_us` | The longest single alarm; a longer sleep is a chain of wakes |
| `provenance`, `scenario` | Where the numbers come from (§4) |

### States

| Key | Meaning |
|---|---|
| `name` | The target's own name for the state |
| `scope` | `core`: the core that enters it; `chip`: every core quiet |
| `stops` | The islands that stop in it, whatever is held |
| `gates` | The islands it stops unless a driver holds them. A held gate does not refuse the state; an unheld gate ends nothing |
| `wakes_from` | The islands whose events can still end it |
| `resume` | `in_place`: execution continues; `reentry`: the core restarts at a kernel entry with memory intact; `reboot`: only `retains` survives |
| `retains` | Required of a `reboot` state, the banks that survive (`[]` for none); stated for no other |
| `clock` | The clock that keeps counting, if one does |
| `entry_us`, `exit_us` | Time to enter, and to be running again, kernel work included |
| `abortable_entry` | Whether a wake during entry aborts it at once |
| `break_even_us` | The least residency that saves energy. Where this state, the one before it and `run_ua` all state a current it is derived from energy and is not stated (below); otherwise its default is `entry_us + exit_us`. State 0's is zero by definition and is not stated |
| `current_ua` | Supply current, where known |
| `wake_slots` | Optional: how many wake sources the state can be armed with at once (a reboot state's wake registers); a statement arming more refuses it |
| `provenance`, `scenario` | Where the numbers come from (§4) |

**Break-even from energy.** With `run_ua` (the section's supply current
while running) stated, a state whose current and whose predecessor's current
are known pays back when the charge it saves covers the charge its
transition spends: for `T = entry_us + exit_us`,
`ceil(T × (run_ua − current_ua) / (prev_current_ua − current_ua))`, never
less than `T` nor than the previous state's break-even. Its current must be
below the previous state's, and the previous state's at most `run_ua`.

**Memory and pool zones.** A target that has `reboot` states states the
memory its islands hold, and the two zones of the kernel's pool:

```toml
[[power.memory]]
island = "sram0"
base = 0x20000000
len = 0x40000
provenance = "datasheet"

[[power.pool_zones]]              # exactly two: the retained zone, then the cold zone
retention = "retained"
island = "sram0"
base = 0x2002A000
len = 0x16000

[[power.pool_zones]]
retention = "cold"
island = "sram1"
base = 0x20040000
len = 0x42000
```

Memory ranges are disjoint, at most `MAX_MEMORY`, each on a known island
that some state retains. The retained zone ends where the cold zone begins,
the two lie on different islands, and each lies inside a memory range of
its island. The kernel build checks the linker script's fixed pool base
against the retained zone and the pool's size against the two together.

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
- A state's clock runs on an island the state neither stops nor gates and is
  woken from. A state stops none of its wake islands, gates none it stops and
  retains none it stops, and something ends it: a wake island or a clock.
- A calibrated drift is less than the clock's own.
- State 0 resumes in place; it is what a core does when nothing deeper
  qualifies.
- Each state is deeper than the one before it: it stops at least as much,
  stops or gates at least as much, wakes from no more, and pays back no
  sooner.
- A target with a state that stops or gates an island no clock runs on
  states a block map (§9).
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
| `retain` | The memory islands the node's retained data occupies; a `reboot` state is a candidate only if it retains all of them (§12) |
| `wake_slots` | How many wake sources it arms; a state with fewer `wake_slots` is not a candidate |

Domains that share a core merge into one statement: the least deadline (owed
by the lesser `latest`, not before the later `earliest` that still falls
inside it), the union of wakes, holds and retained banks, and the least
latency, and the sum of their wake slots.

## 6) Selection

`select(ladder, statement, reach, now, quiet_since)` returns a state, the
latest time its clock wakes the core, the slack the platform may merge
within, and whether the wake is a link of a chain. `reach` is `chip` when the
core's statement is the whole chip's (one core, or the last core to go
quiet), else `core`.

A state is a **candidate** when it stops no held island, every armed wake's
island is in its `wakes_from`, `exit_us` (plus `entry_us` when its entry
cannot be aborted) fits the latency bound, its scope is within `reach`, and,
for a `reboot` state, its `retains` covers every island asked for, and
its `wake_slots`, where stated, are no fewer than the statement arms.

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

No sleep ends nearer to a deadline than state 0's exit and its clock's margin
(`power::WAKE_LEAD_US`). A pass owed within a latency is therefore a window
that opens that long before the latency ends, so the wake that ends the sleep
serves it, and a latency no longer than that is due at once. A pass owed
after a wait (a retry one tick on) opens when the wait is over, never sooner,
and is owed that long after.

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
exact deadline is a point), the holds, wakes and latency are the hold
table's (below), and the retained islands are the graph's grant (§12). The loop merges the kernel
deadlines it owes, each as an **owned** deadline (`owned_in`): owed only
while the islands of its class's block run, so a state that stops them
stops the work with them and the deadline lapses. They are the watchdog's
feed (class `watchdog`: a watchdog that counts on a stopped clock needs no
feeding), a device console's service time while it holds the bus
(`console.usb`), a serial console's drain while it sends (`console.uart`),
a clock calibration's window (`clock.calibrate`), and the heartbeat that
repeats the boot record (`heartbeat`), owed only while a sink hears it (the
log has a reader or a telemetry consumer is subscribed). A platform's
after-pass work (a log to move to the console, a host's housekeeping, a stop
drain) and a `timer` domain's period are plain `due_in` deadlines. None of
these is the pass engine's: an idle pass still reports no deadline, and
nothing bounds a sleep that no deadline, owned or plain, asks to end.

**Holds.** The kernel keeps one hold table for the node
(`kernel::power::holds`). Each entry sits on a hardware handle the kernel
tracks (a kernel provider's handle, a minted claim, a mapped region, a DMA
channel), a bound interrupt line or watched pin (a **source**), or a kernel
service, and carries its class's block from the target's map
(`[[power.blocks]]`): the islands it needs and the islands its armed events
wake from. A class the map does not name needs every island.

- A module that holds by instance (the default) holds its handle's needs
  from open to close. A module that declares dynamic holds holds them only
  between `POWER_HOLD` on and off (counted), except, unless it also declares
  that it re-initialises, the needs on islands that lose state.
- Every hold and source of a module ends when it does: teardown, fault,
  restart, finish. The kernel's own services hold through the same table.
- A change recomputes each core's summary, and a change in it rings the
  cores, from a module's call or an interrupt alike.

A core's statement reads its summary: the holds of every core (an island is
the node's, and no core's state may stop another core's driver's hardware),
and the wakes and least latency of its own armed sources. A core with no
armed source states no wakes and an unbounded latency.

**State lost.** After a stay in a state that stopped, or gated while nothing
held it, an island that loses state, each module that re-initialises and
whose unheld hardware needs that island has its lost epoch advanced and is
woken. `POWER_STATE` reads `[lost_epoch u32][resume_epoch u32]`: the
module's lost epoch, and the resumes from a chip state since boot. A
module compares them with the values it last saw.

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
returns the time to the selected state's wake (none for `event_wait`, which
only a host event ends) and exports the state, and the host realises the wait
on its own timer; a host event latches its module's wake and rings. That time
never ends before the window opens (`Deferred::wait_us`): the state takes up
to a millisecond to leave, so for a window narrower than that its wake time
falls before the opening, and a page called back then would find nothing due
and poll until something was.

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

A chip state needs every core quiet. Where the ladder has one, each core
publishes its quiet in one chip word (`power::chip`): a bit per quiet core,
a claim bit, and a generation that every core leaving its quiet, coming
online or going offline moves in the same step. A core marks itself inside,
takes its last look at its rung word, writes its statement, then sets its
bit; the core whose bit completes the online set is the last. It merges
every core's statement (the least deadline, every owned deadline, the union
of wakes, holds and banks, the least latency), takes the latest of their
quiets as the chip's, and selects over the whole ladder with `reach = chip`
(`fluxor_contracts::power::chip`, which the power report uses too). For a
chip state it claims the chip by swapping the word it read for the same
word with the claim set; a word that moved since fails the swap, and the
core backs off to its own `core` state. Every other core selects with
`reach = core`. While the claim holds no bit clears: a core that wakes rings
the claimer once and waits for the claim to drop, which the platform does
once its entry is past the steps every core must be quiet for. Every
return of a sleep leaves the core's quiet, and a platform whose wait masks
interrupts leaves it before it lifts the mask, so no interrupt is taken
while a core counts as quiet. Entry into a chip state is the same on every
core. A core that runs no loop (never started, or stopped when its domain
emptied) is not online and needs no bit. On a ladder with no chip state the
chip word is never touched. `enter` reports the state it entered, if any; a
state asked for that the platform could not enter is waited in as state 0
and said so. Statistics count only the state entered.

**A chip clock across a stay.** Where a state stops the clock the kernel
counts time on, the platform carries the kernel clock across the stay on
the state's own clock: both ends taken on one of its ticks, the kernel clock
written forward by the ticks between, the sub-microsecond remainder carried
to the next stay rather than dropped, and every armed alarm whose time the
count stepped past forced to fire. A wake too near to arm on the slower
clock with room to spare is waited in a shallower state instead. Where the
ladder states a calibrated drift for a clock, the kernel calibrates it
against the kernel clock over a held window at boot and uses the calibrated
drift for its margins from then on.

## 9) The block map

A target maps each class of hardware handle the kernel tracks, and each
kernel service, to a **block**: the islands that must run while it is held
(`needs`) and the islands its armed events wake from (`wakes`).

```toml
[[power.blocks]]
class = "gpio"
needs = []
wakes = ["gpio"]
provenance = "datasheet"

[[power.blocks]]
class = "console.usb"
needs = ["clk_usb", "pll_usb", "xosc"]
wakes = ["clk_usb"]
follows = ["clk_sys"]
min_hz = 52800000
held = "attached"
period_us = 8000
provenance = "estimate"
```

| Key | Meaning |
|---|---|
| `class` | A contract the kernel serves (its registry name), a claim class under one (`<contract>.<family>`), an op grant, or a kernel service (`fluxor_contracts::power::SERVICES`: `console.usb`, `console.uart`, `clock.calibrate`, `watchdog`, `heartbeat`, `debug.probe`) |
| `needs` | The islands that run while it is held |
| `wakes` | The islands its armed events sit on |
| `held` | A kernel service only: when the kernel holds it. `always`; `never` (it holds nothing, and the deadline it owes lapses with its islands: a watchdog on a stopped clock); `attached` (its bus configured and not suspended; a debug probe while a debugger asks for power); `sending` (bytes queued); `subscribed` (a sink hears it); `window` (for `window_us` at boot, and again when a wake finds its clock's error past the calibrated bound) |
| `follows` | The islands its timing follows: while it is held, a change of operating point that disturbs one of them changes its timing (§14) |
| `min_hz` | Stated only beside `follows`: the slowest clock of those islands at which it works, whoever holds it (a bus controller whose events cross into the core clock) |
| `period_us` | A kernel service only: the deadline it owes while held and its islands run (`0`: none). The kernel reads its service periods from the map (`Block::period_us`) |
| `window_us` | Required of `held = "window"`, stated for no other |
| `provenance`, `scenario` | Where the facts come from (§4) |

A board adds the blocks of what it attaches (`[[power.blocks_add]]`) and
never redefines a class of its base. A class the map does not name needs
every island and its events may sit on any. A target whose states stop or
gate only its clocks' islands (a process host, a browser, a machine whose
one state is a wait for an interrupt) states no map; any other states one,
and the tools refuse a class the registry does not know.

The kernel build compiles the map in as `BLOCKS` (`power::Block`: `needs`,
`wakes`, `period_us`, `follows`, `min_hz`) and
`BLOCK_CLASSES`, in the same order; `power::block_of` looks a class up.

## 10) Driver facts in the module manifest

Four top-level manifest keys, beside `steps`:

```toml
holds = "dynamic"                 # "instance" (the default) or "dynamic"
reinit = true                     # only beside holds = "dynamic"
clock = { min_hz = 48000000 }     # or "fixed"
wakes = ["gpio", { class = "rp_raw.uart", latency_us = 2000 }]
```

| Key | Meaning |
|---|---|
| `holds` | `instance`: the module holds the needs of each hardware handle it opens from open to close. `dynamic`: it holds nothing on its handles until it calls `dev_power_hold(handle, true)`, around its use (a transfer in flight, an armed receive), and releases with `dev_power_hold(handle, false)` |
| `reinit` | It re-initialises its device in its next step after a state stopped an island in `loses_state` its unheld hardware needs (`dev_power_state`'s lost epoch moved). Without it, those islands stay held while a handle is open |
| `wakes` | The block classes its armed events sit on, each with the longest an event may wait to be served (`latency_us`, default its domain's tick). A source of a class not declared wakes nothing |
| `clock` | What its hardware's timing needs of the core clock while it holds a handle whose block `follows` one (§14): `"fixed"`, no change at all, or `{ min_hz = N }`, any operating point of at least N Hz. Unstated, the kernel holds such a module's clock fixed |

The composer writes all three into the module's graph record: `holds` and
`reinit` as flags (`MODULE_FLAG_HOLDS_DYNAMIC`, `MODULE_FLAG_REINIT`),
`wakes` as up to `MAX_WAKE_SOURCES` wake sources, each a class's name hash
and its latency (0: the domain's tick), and `clock` as `min_clock_hz` (0:
unstated; `graph::CLOCK_FIXED`, `u32::MAX`: fixed). An event source the module arms of
a class its record does not list still holds its block's islands, but
wakes nothing and bounds no latency. A consumer of a
contract another module serves holds nothing: only the driver holding the
hardware does, and demand reaches it through its waiters.

## 11) The power report and the battery gate

Every build of a graph for a target with a ladder prints, per domain, after
the grants and protection reports:

```text
Power (pico2w-battery):
  power: domain 0 floor dormant; 59 timed wakes an hour (`temp_sensor` cadence 53, watchdog 6)
  power:   power_down granted: retained data 22 KiB fits sram0's retained zone (76 KiB)
  power:   power_down_low granted: retained data 22 KiB fits sram0's retained zone (76 KiB)
  power:   power_down_cold not granted: retained data 22 KiB is held in sram0, which it does not keep
  power:   not counted: `console.usb` holds clk_usb, pll_usb, xosc through `console.usb` while its bus is attached (a kernel service); while it lasts the floor is sleep
  power:   no current estimate: a state it waits in states no current_ua against a budget of 50 uA
  power: battery gate passed (2000 mAh, at most 120 timed wakes an hour)
```

- **The floor** is what selection gives a quiet that lasts for ever, with
  the domain's shortest deadline (one tick for a module stepped every pass,
  a `timer` domain's period, or its shortest cadence), its declared wakes and
  their least latency, every bank kept, and `reach = chip` only while no
  domain of the graph is placed on another core. Two floors are computed:
  the one its demand allows, holding nothing, and the one it reaches, with
  every hold that lasts whatever happens outside the graph: each
  `holds = "instance"` driver's hardware (each grant the block map names,
  itself or the claim classes under it) and the kernel services held
  `always`.
- **The chain** gives every reason the next state down is out of reach: a
  hold on an island it stops, a wake island it cannot be woken from (or
  gates), a latency its exit cannot meet, a chip state with a domain on
  another core, more wakes armed than its wake slots, a reboot state that
  does not keep the graph's retained data (named with the byte counts), or
  the deadline its break-even, entry, exit and margin do not fit.
- **Reboot grants** follow, one line per `reboot` state: `granted`, or why
  not, in KiB against the zone it would need.
- **Operating points** follow on a target with more than one (§14), one
  line each: `eligible`, or why not: a module of the graph holds a block
  that follows the clock and keeps it fixed (by its `clock`, or by stating
  none), the point is below a holder's `min_hz`, or it or the first point
  states no `run_ua`.
- **Not counted** are holds that last only while something outside the graph
  holds (a bus attached, a sink subscribed, bytes queued, a calibration
  window) and dynamic holds; each is named with the floor it gives while it
  lasts.
- **Timed wakes an hour** are counted by running the kernel's own selection
  over an hour of the domain's static timers (§5.4 coalescing): cadences,
  their chained alarms past a clock's longest alarm, the early wakes a
  clock's margin takes (at the calibrated drift), and the kernel deadlines
  owed in the states it waits in: the watchdog's feed, and a calibration
  window's holds at boot. A module stepped every pass makes them unbounded.
  Event wakes are not counted.
- **The current estimate** is each state's residency times its `current_ua`,
  where every state it waits in states one, and never decides anything.

A board that runs from a cell states its battery:

```toml
[battery]
battery_mah = 2000
max_wakes_per_hour = 120
budget_ua = 50                    # optional, shown beside the estimate
```

Every graph built for it is held to the **battery gate**, and refused naming
each rule it fails:

1. no module is stepped every pass and no domain polls;
2. each domain reaches the floor its demand allows: the holds that always
   last keep it from no state its wakes, latency and banks allow;
3. its timed wakes an hour, summed over its domains, are at most
   `max_wakes_per_hour`.

There is no allow-fail and no exemption list. The CYW43 radio's driver is
stepped every pass (its interrupt status is read over the bus it shares), so
a battery graph with the radio fails rule 1; that is the honest answer until
the driver has an event to wait on.

## 12) Reboot states, pool zones and residency groups

A `reboot` state keeps only the memory islands in its `retains`; the node
boots again and finds there what it left. What the node must find decides
which reboot states a graph may use, and the build decides it.

**Residency groups.** A graph names groups of its modules, and how each
comes back:

```yaml
groups:
  - name: radio
    members: [cyw43, wifi, ip]
    retention: cold               # "retained" or "cold"
    resume_after: [sensors]
```

A `retained` group's state survives a reboot state and its modules continue
where they stopped. A `cold` group's modules are built again in place (their
state zeroed, constructed again, their input channels emptied, their edges
kept), so their hardware is initialised again. Every module named in no
group is in the implicit retained group. A module is in at most one group, a
graph names at most `MAX_GROUPS` (the implicit group counts), and
`resume_after` names groups that must be ready before this one resumes, as
a graph without cycles. The composer writes each module's group, its
`MODULE_FLAG_COLD` and its `resume_after` mask into its graph record; a fan
the composer adds takes its neighbour's residency.

**The carve.** The pool has two zones (§2): the retained zone, at the top of
the retained island after the kernel's statics and stacks, and the cold zone
on the next island. The build sums what the node must keep (the kernel's
tables at their bound, the state of every retained group's modules, every
channel ring) and what it may lose (the state of the cold groups' modules),
and carves (`graph::plan::carve_zones`):

- everything over the whole pool: refused;
- every group cold: the pool is one zone and nothing is retained;
- the retained data fits the retained zone and the cold data the cold zone:
  split, and only the retained zone's island is retained;
- otherwise one zone, and both islands are retained.

The islands retained are the graph's **grant**, written into the boot
config's graph header (`retain`). The kernel reads it as a build fact into
each core's quiet statement, and lays the pool out by it
(`graph::plan::layout_of`), the same rule as the build, before it carves
its first table.

**The kernel's layout.** Laid as one zone, the pool is split as on a target
with no zones. Laid split, the kernel checks that its pool is the target's
two zones (`POOL_ZONES`) and refuses the graph otherwise, then:

- the **retained zone** holds the tables, carved down from its top; the code
  region at its bottom, since a warm boot checks the image in flash and
  continues in it, reloading no module code; and a state arena for the
  retained groups' modules and every channel with an end outside the cold
  groups;
- the **cold zone** is one state arena for the cold groups' modules and the
  channels whose ends are all cold.

Each zone's channel rings come from its own state arena, so there is no
separate buffer arena: the buffer ceiling and the state entry are checked
against the two arenas together. A module's memory follows its group, a
channel a module opens itself is always retained (it may hand it on), and
the kernel's own allocations are always retained. A retained allocation
never spills into the cold zone: one that does not fit fails, and the boot
policy leaves its module out. After a reboot state the cold arena is rebuilt
before the cold groups restart, so what they take is zeroed again.

<!-- vocabulary-exempt-begin: a security ruling on one chip's warm boot, which must name the facility it trusts -->
**RP2350.** `power_down` keeps both SRAM islands, `power_down_low` keeps
`sram0` only, and `power_down_cold` keeps nothing. Core 0's stack sits at the
bottom of `sram0`, the statics and core 1's stack above it, and the pool at
a fixed base (`__kernel_pool_base`) to the end of RAM, so a graph whose
retained data fits the rest of `sram0` reaches `power_down_low`. A wake from
any of them enters through the POWMAN boot vector, which the boot ROM takes
before searching for an image, so a vector boot never runs the ROM's image
verification, signed build or not. Its integrity rests on the boot record's
CRC, the digest of the image read back from flash, the record's
generations, POWMAN being Secure-only (no `mmio` or `rp_raw` claim and no
Non-secure or DMA grant covers it, which a gate test holds), and retained
RAM that nothing outside the chip writes while powered down. The switched
core's blocks (`rp_raw.*`, `mmio`, `platform_dma`, bound interrupts) need
the `switched_core` island, so a graph holding them never powers down.
<!-- vocabulary-exempt-end -->


# Part II — Operating states

## 13) Operating states and visibility

A node's **operating state** says which of its modules run. It is not its
power state (how deeply a core sleeps, §8) and not a module's activation
(whether it is resident, stepped or finished): the three move separately,
and none is a field of another. The power ladder still chooses each sleep;
an operating state only changes which modules owe the node work and which
wake sources stay armed through the sleep.

A module the current state does not run is **withheld**: it is not
stepped, its cadence and `WAKE_AT` windows owe its domain no deadline, its
readiness holds no one, and a wake latched for it is set aside. When a state
that runs it is entered, each set-aside wake is latched once and its
cadence resynchronises from the time it returns (no catch-up of the windows
it missed); a module never stepped steps on return. The new withheld set is
masked before any wake latched for it is set aside, and a released module's
mask is cleared before its set-aside wakes are latched again, so a wake
racing a change of state is delivered exactly once.

### Visibility

Each surface the node shows has a **visibility**, reported by its authority:
`focused` (seen and taking input), `visible` (seen, input elsewhere) or
`hidden` (not seen: a background tab, a minimised window, a locked screen,
a page frozen or cached by its browser). The node is **seen** while any of
its surfaces is focused or visible. SurfaceTraits carries it in byte 23
(`VIS_FOCUSED`, `VIS_VISIBLE`, `VIS_HIDDEN`), so an application that adapts
to its surface learns it with the rest of its surface's traits. A panel that
cannot tell reports `focused`.

The kernel learns visibility from its platform, not from the traits
channel: the module that drains that channel runs only in the foreground. A
change between seen and not seen fires the policy's `Seen` or `Hidden`.

### The built-in policy

A graph with a surface (a module with the capability `display.scanout` or an
`input.*` capability, one producing an input or accessibility contract, or
one consuming the accessibility tree) and no `operating_states:` of its own
runs under the built-in policy:

| State | Traits | Runs |
| --- | --- | --- |
| 0 `foreground` | surfaces shown, reconfigurable | every module |
| 1 `background` | background | the members of groups whose `background_policy` allows it, and nothing else |

`Hidden` moves 0 to 1 and `Seen` moves 1 to 0. A group's
`background_policy` is one of:

- `audio`: runs in the background while its audio sink is **audible**
  (sound above the floor within the last 3 s, `SILENCE_RELEASE_MS`), so
  background playback continues and a paused player stops costing anything
  three seconds later;
- `call`, `transfer`: runs in the background throughout;
- `sync`: runs in the background with its timed windows no closer than the
  background floor after its last background run; an event (data arriving,
  a host completion) still wakes it at once.

The **background floor** is the target's `[power] background_floor_ms`, or
60 s (`DEFAULT_BACKGROUND_FLOOR_MS`) where the target states none. Under
the built-in policy a module in no group is withheld in the background, so a
forgotten module costs nothing when the node is not seen. A fan instance runs where the module
it fans out of runs.

The build refuses a policy it can prove wrong: a surface that runs in a
background state, a module running in the background wired to a surface, a
module running in the background whose input comes only from a withheld
module, an `audio` group with no audio sink, and a `Deadline` transition no
withheld module's window can fire.

### Declared operating states

A graph names its own states under `operating_states:`:

```yaml
operating_states:
  initial: active
  states:
    - name: active
    - name: idle
      background: true
      arms: [gpio]          # the islands whose wake sources stay armed
      bound_ms: 600000      # leave by `Bound` after ten minutes
  transitions:
    - { from: active, on: hidden, to: idle }
    - { from: idle, on: seen, to: active }
    - { from: idle, on: source, to: active }
groups:
  - name: telemetry
    members: [sampler, uplink]
    background_policy: sync
    operating_states: [active, idle]
```

A state runs the groups that list it in `operating_states`; a group that
lists none, and a module in no group, run in every state. A transition fires
on one of:

- `seen`, `hidden`: the node's visibility changed;
- `deadline`: a withheld module that the target state runs has a window due;
- `source`: a wake latched for a withheld module that the target state runs;
- `done`: in a background state, no module the target withholds has work
  left (no wake owed, no wait, no window due) and the pass ended quiet;
- `bound`: a background state's `bound_ms` ran out. `Bound` moves the state;
  it does not cut a step short.

`done` and `bound` leave background states only.

- `low_charge`, `charged`: the fuel gauge's charge fell below the graph's
  `low_charge_permille` off external power, or came back above it by 50 per
  mille (`CHARGE_HYSTERESIS_PERMILLE`) or onto external power.
- `input`: a board wake input the state armed fired. `input` leaves asleep
  states only.

### Chip idle

A background state with `asleep: true` is an **asleep state**, the way a
node reaches chip idle: the board's wake
inputs (`[[power.inputs]]` in its board file: a lid, a power button, a
keyboard; each a name, the block class it wakes through, its pin or
interrupt line and how it asserts) are armed, and the modules the state
withholds hold no islands, the display and its backlight among them. With
their holds gone and the inputs armed, the selector (§6) reaches the deepest
state the inputs can end; nothing else is special about it. The platform's
power table names the inputs (`hal::Power::inputs`) and arms each as the
kernel's own watch (`hal::Power::arm_input`): on RP its
pin is claimed by the kernel, so no module can claim it, and an input whose
pin a module or the boot configuration already claimed is not armed. An
input's assertion, from interrupt context or after the chip wakes from
dormant or a power-up wake, latches for the next pass, which takes `input`
from the current state; a fired input the node stays asleep after is armed
again. Leaving the
state disarms the inputs and the withheld modules' holds count again; a
driver whose hardware lost its state meanwhile re-initialises on its lost
epoch as after any sleep (§8).

### The fuel gauge

A fuel gauge is a module with the capability `power.battery`. It reports to
the node's policy with `POWER_BATTERY` (`contracts::battery`): the charge
per mille, the rate out of the battery in mW (negative while charging),
whether the node is on external power, and the gauge's time to empty where
it has one. Only a module the build marks as the graph's gauge is answered.
The graph gives the threshold:

```yaml
operating_states:
  initial: active
  low_charge_permille: 150
  states:
    - name: active
    - name: saver
    - { name: asleep, background: true, asleep: true }
  transitions:
    - { from: active, on: low_charge, to: saver }
    - { from: saver, on: charged, to: active }
    - { from: active, on: hidden, to: asleep }
    - { from: asleep, on: seen, to: active }
```

A charge transition in a graph with no gauge or no threshold is refused at
build. `battery_file`, a host module, is the fixture gauge: it reads `key=value`
lines (`charge_permille`, `rate_mw`, `external`, `time_to_empty_s`) from a
host file every `period_ms`.

### Presence

A module whose work must not stop while the node is unseen declares it in
its manifest: `presence = "continuous"`. On a target whose platform imposes
suspension on its nodes (`[power] suspension = "imposed"`: a browser tab, a
phone application) the build refuses such a module when the graph's
operating states withhold it: what a continuous service needs there is an
always-present node elsewhere, which the graph reaches as a remote peer. A
node that comes and goes with its surface is an **intermittent node**; its
**background wake** is what its platform still lets it run when unseen: the
groups the policy runs in the background, at their floor.

### The record

The policy is its own boot-config section, `PLCY`
(`fluxor_contracts::policy`), written only for a graph with a surface or
declared operating states:

| Bytes | Field |
| --- | --- |
| 0 | state count (1..=8) |
| 1 | initial state |
| 2 | transition count (..=16) |
| 3 | surface count (1..=8) |
| 4..8 | background floor, ms |
| 8..10 | low-charge threshold, per mille (0: none) |
| 10..12 | reserved |
| 12.. | per state, 20 bytes: name hash `u32`, arms `u64`, traits `u8` and 3 reserved, bound `u32` |
| .. | per transition, 4 bytes: from, trigger, to, 0 |
| .. | module count `u16`, 2 reserved; per module, 4 bytes: runs-in state mask, group, reason, flags (surface, audio sink, gauge) |

The kernel installs it with the graph (`kernel::power::policy`). The wasm
platform reports the page's visibility and the audio sink's audibility to it
through its `kernel_surface_visibility` and `kernel_audio_audible` exports,
and `kernel_operating_state` answers the current state and its epoch. A
platform with no surface authority reports nothing, and its node stays in
its initial state.

## 14) Operating points

A silicon whose core clock can change lists its **operating points**,
fastest first; the first is the clock it boots at, and a target with one
point or none never switches:

```toml
[[power.points]]
name = "150mhz"
clock_hz = 150000000
supply_mv = 1100                  # optional: the core supply the point sets
switch_us = 200                   # how long a switch to it takes
disturbs = ["clk_sys"]            # the islands whose clock the switch changes
run_ua = 11000                    # optional: the current while running here
provenance = "estimate"
```

At most `MAX_POINTS`, each with a clock, each slower than the one before.
The kernel build compiles them in as `POINTS`
(`power::point::Point`) and `POINT_NAMES`; a target without points has an
empty `POINTS`.

A block whose timing follows a clock says so in the block map (`follows`,
§9), and a driver holding such a block states what it needs of the clock
(`clock`, §10). A block that works only above some clock states it
(`min_hz`), which binds every holder and is all a kernel service asks. The
kernel folds the needs of the handles and services held
(`point::ClockNeed`: any fixed holder keeps the current point; otherwise the
highest minimum) and, once per window, picks the point the load asks for
(`point::choose`): the slowest point every need allows at which each
domain's duty, scaled to that clock, stays under the headroom (default one
half) and whose current at that duty beats racing to idle at the current
point. A missed window or a burst carried across passes steps up to the
first point at once, and a minimum above the current clock to the slowest
point that meets it. A point without a stated `run_ua` is never chosen over
the current one.

The primary switches with every other core parked between two module steps.
It waits for them no longer than a step at the default deadline and a
millisecond over; if a core has not parked by then the point stays as it is
and the next window asks again, so a core that has stopped cannot hold the
primary, whose loop is what reports it.

**RP2350.** Four points, 150, 75, 48 and 24 MHz, each disturbing only
`clk_sys`: the kernel moves `clk_peri` onto `pll_usb` at boot, and `clk_ref`
and the microsecond timer run from the crystal, so the UART and SPI keep
their rates and time is unaffected. I2C, PIO and PWM are clocked by
`clk_sys` and follow it. The USB controller needs `clk_sys` at least a tenth
faster than its own 48 MHz (RP2350-E12), so while the USB console is attached
the chip runs at 75 MHz or more; where a driver holds the clock fixed below
that, the console leaves its pull-up down. No point states a supply: the
datasheet calls a core supply other than 1.1 V possibly unreliable. The
150 MHz current is the datasheet's CoreMark figure; the slower points' and
every switch time are estimates.

## 15) Board facts

A board states, beside the islands and blocks it attaches, what only the
board knows:

```toml
[[power.inputs]]                  # a wake input an operating state that sleeps arms
name = "lid"
block = "gpio"                    # the block class it wakes through
pin = 9                           # or irq = N: its interrupt line
active = "falling"                # low, high, falling, rising or both
provenance = "datasheet"

[[power.masks]]                   # a state of the base's ladder the board cannot use
state = "deep"
reason = "the board hangs on its way out"
provenance = "measured"
scenario = "deep_soak"

[[power.devices]]                 # a device's power control, driven by its driver
name = "backlight"
gpio = 12
on = "high"
off = "low"
provenance = "datasheet"
```

A masked state leaves the board's ladder at build time (state 0 cannot be
masked), and the power report names it with the board's reason. The kernel
build compiles the inputs in as `POWER_INPUTS`
(`fluxor_contracts::policy::BoardInput`: the name's hash, the block class,
the pin or line, how it asserts) and the devices as `POWER_DEVICES`
(`power::BoardDevice`); a board with none has empty tables.

A host whose platform suspends the node on its own states
`suspension = "imposed"` in its `[power]` (a browser tab), and may state
`background_floor_ms` beside it; the operating-state policy reads both.

