# Input maps

An application says what its controls are called and what they are bound to
in one file, its **binding map**. The build compiles the map, `input_binder`
runs it, and the application reads `ControlEvents`: its own names, whatever
the player has in hand.

```text
keyboard, pads, pointer, switches ─┐
a document's input elements ───────┤
remote devices, agents ────────────┼─> input_binder ─> controls, facts ─> application
the application's commands ────────┘        ▲
                                    the application's map
```

The device side of a map is Fluxor's: which key, which button, which stick.
The names are the application's, and nothing in Fluxor knows what one of
them does. Records: [input_capability_surface.md](../architecture/input_capability_surface.md).

## A graph with a binder

```yaml
target: wasm

# The application answers the binder on `commands`, so the two are a loop.
scheduler:
  accept_cycles: true

modules:
  - name: keyboard
    type: wasm_browser_keyboard
  - name: gamepad
    type: wasm_browser_gamepad
  - name: input
    type: input_binder
    map:
      build: "@binding_compiler"
      from: bindings/game.yaml
  - name: game
    type: my_game

wiring:
  - { from: keyboard.events, to: input.keys }
  - { from: gamepad.events, to: input.pads }
  - { from: input.controls, to: game.controls }
  - { from: input.facts, to: game.facts }
  - { from: game.input_commands, to: input.commands }
```

`@binding_compiler` is a bound name of `fluxor.toml`
([stacks.md](../architecture/stacks.md)); Fluxor publishes its usual provider:

```toml
[uses.stacks]
binding_compiler = "binding_compiler"
```

List the modules in the order they should step: device producers, whatever
draws the interface, the binder, the application. Input then reaches the
application in the pass it arrives in.

Each input of the binder takes **one producer**, and the build refuses a
second: a pad slot or a pointer id always means one device.

| Input | Carries |
|---|---|
| `keys`, `pads`, `pointer`, `switches` | what devices report |
| `virtual_pads` | a pad a document draws |
| `screen` | a document's input elements |
| `keys_claimed` | held while the keyboard types into something |
| `commands` | sets, profiles, seats, rebinding |
| `feedback` | motor levels, from the application |
| `load` | what a player bound before, and profiles from outside the map |
| `remote`, `remote_sessions` | the controls of other devices' binders, over a `remote_channel`, and the end of their sessions |
| `agent` | an agent's controls |
| `replay` | a recording |

| Output | Carries |
|---|---|
| `controls`, `shell`, `ui` | controls, each on the output its map gives it |
| `facts` | what is bound, its label, who sits where, what was used last |
| `rumble` | motor commands, for the pad producer's `feedback` |
| `overrides` | the player's own bindings, to keep |
| `journal` | a recording |

## A map

```yaml
include: [ui.yaml]

screen:
  fire: button
  stick: stick

controls:
  game.move: stick
  game.fire: button
  game.look: { kind: delta, sources: [device] }
  game.menu: { kind: button, to: shell }
  game.rumble: feedback

sets:
  always:
    game.menu: [pad/start, key/Escape]
  play:
    game.move:
      - pad/stick_left: { deadzone: 0.12, curve: 1.5 }
      - screen/stick
      - dpad: { up: key/KeyW, down: key/KeyS, left: key/KeyA, right: key/KeyD }
    game.fire: [pad/south, key/Space, screen/fire]
    game.look: { pointer/motion: { scale: 2000 } }
    game.rumble: pad/rumble
  menu:
    include_set: ui

start: play
seats: { first_press: 2 }

profiles:
  lefty:
    play:
      game.move: { pad/stick_right: { deadzone: 0.12 } }
```

Every name, kind, number and path is checked. An error is one line, with the
file, line and column, and a run reports all it finds.

### `controls`

A control has a name and a kind. By convention the name is dotted and starts
with the application. Only its FNV-1a32 travels, and two names of one map
that hash alike are refused.

| Kind | Value |
|---|---|
| `button` | 0 or 32767 |
| `axis` | −32768 to 32767, springs back |
| `level` | the same, but it stays where it is set: a slider, a throttle |
| `stick` | x and y; positive y is down |
| `delta` | relative motion, in a unit the map's `scale` chooses |
| `point` | x and y, 0 to 32767 across a screen element, −1 when untouched |
| `feedback` | an output: a strong and a weak motor |

`{ kind, to, sources }` says more: `to` is the output it goes to, `controls`
(the default), `shell` or `ui`, so two modules read their own controls
without a tee. `sources` is who may work it, any of `device`, `screen`,
`remote` and `agent`; all of them by default.

### `screen`

The input elements of the documents the application draws, by id, with their
kinds. A `screen/<id>` the map does not declare is refused. A graph that
hands the compiler the documents' own lists (`params: { elements: … }`) also
has the declarations held to them, so an element under another name is
an error and not a dead button.

### `sets`

A set is a group of bindings that is on or off. `always` cannot be turned
off. `start` names the sets that are on at first; without it that is the
first one the map lists.

`include_set` takes the bindings of another set, or of a list of them, for
every control this one does not bind itself.

Three commands switch sets, each for one seat or for all: `set.on`,
`set.off` and `set.swap`, which is one change with no moment of both or
neither.

**What is held waits.** A binding that starts to work ignores a source that
is held at that moment until it is let go. The button that opened a menu
does not choose its first entry. A `level` is exempt and takes effect at
once.

### Device paths

| Path | Kind |
|---|---|
| `key/<code>`: a key by position, as `KeyboardEvent.code` names it | button |
| `pad/south`, `east`, `west`, `north`, `l1`, `r1`, `l2`, `r2`, `l3`, `r3`, `select`, `start`, `home`, `dpad_up`, `dpad_down`, `dpad_left`, `dpad_right` | button |
| `pad/stick_left`, `pad/stick_right`; with `.x` or `.y`, one axis | stick, axis |
| `pad/l2.value`, `pad/r2.value` | axis |
| `pad.label/a`, `b`, `x`, `y`: by what the pad prints | button |
| `pad/rumble` | feedback |
| `pad0/…` to `pad3/…`: one slot | |
| `vpad/…`: the same names, on `virtual_pads` | |
| `pointer/motion`, `pointer/wheel` | delta |
| `pointer/primary`, `secondary`, `tertiary`, `back`, `forward` | button |
| `switch/<bank>/<pin>` | button |
| `screen/<id>` | as declared |

The pointer is bound only while it is captured. Motion is in surface pixels,
the wheel in 1/120 of a detent.

### Composites and processors

| Composite | Makes |
|---|---|
| `dpad: { up, down, left, right }` | a stick, a diagonal as far as a straight push |
| `axis: { neg, pos }` | an axis |
| `split4: { from, dir, at, release, sectors }` | a button, one direction of a stick. With 8 sectors (the default) a diagonal is two directions, with 4 it is one |
| `threshold: { from, at, release }` | a button, an axis pushed far enough |
| `chord: [ … ]` | a button, down while all are |
| `toggle: <source>` | a button that a press turns on and the next off |

`at` presses and `release`, which is lower, lets go, so a stick at the edge
does not press again and again. `release` is 0.1 below `at` unless a map
says otherwise.

A path takes processors, always worked in this order: `deadzone` (0 to
below 1), `curve` (an exponent, 0.25 to 4), `invert` (`true`, or `x` or `y`
for one axis), `swap`, `scale`, `toggle`. They are whole-number arithmetic
over tables the compiler makes, so every target gives the same result, and
`scale` carries what is less than a unit, so slow motion adds up.

A binding has at most 16 paths, composites and processors together.

### How bindings merge

Everything bound to a control on one seat is one value: a button is down
while any holder has it down; the farthest push of an axis or a stick wins;
a level is where it was last set; motion is summed; the latest touch of a
point wins.

### `seats`

A seat is one person's devices. What it stands for is the application's.

| Mode | Seats |
|---|---|
| `single` | everything is seat 0. The default |
| `first_press`, `{ first_press: <seats> }` | the keyboard, the pointer, the screen and drawn pads are seat 0. A pad, and a remote device, takes the lowest free seat at its first press; four seats unless the map says |
| `{ fixed: { key: 0, pad0: 0, pad1: 1, switch/0: 1 } }` | as written |

A pad that goes keeps its seat, and a pad with the same vendor and product
gets it back, in whatever slot. `seat.assign` moves a device.

### `profiles`

A profile is chosen with `profile.use`. Its list for a control replaces the
default bindings of the **device types it names** (`key`, `pad`, `vpad`,
`pointer`, `switch`, `screen`) and keeps the rest: one that names only pad
paths leaves the keyboard alone. `<type>/none` takes a type's bindings away.

A profile can also be compiled apart, for a map that is already running: a
file with one profile and nothing else, `input`, and the map it is for,
`map`. The output is the records `load` takes, and `profile_nodes` is the
room the binder keeps for one.

### `include`

Paths of other maps, relative to this one. They are merged first, and the
including map's word stands: for a control in a set, for `seats` and for
`start`. A control or an element both declare must be declared alike.

## Commands

FMP messages; the type is the hash of the name. Payloads are
`abi::contracts::input::binding::Command`. Seat 0xFF is every seat, where a
command takes one.

| Command | Does |
|---|---|
| `set.on`, `set.off`, `set.swap` | switches sets |
| `profile.use` | chooses a profile; 0 for none |
| `seat.assign` | moves a device to a seat |
| `override.set` | binds a control, or one part of a composite (`up`, `neg`), to an input the player chose |
| `override.clear` | drops a seat's own bindings |
| `capture.next` | reports the seat's next press as a `CAPTURED` fact, and binds nothing until then |
| `capture.cancel` | gives up on it |

## Rebinding

The application draws the screen and keeps the result; the binder catches the
press and holds the binding.

1. Send `capture.next`. The next press comes back as a `CAPTURED` fact: a
   device, a code and its label.
2. Send `override.set` with them.
3. The binder writes all of that seat's bindings to `overrides`, a record
   that drops the old ones first. Keep the bytes.
4. Write them to `load` when the application starts again.

A player's binding wins over the profile, and the profile over the map. It
replaces bindings of the same device type, as a profile does. The records
name sets, controls and elements by hash, so they outlive a new version of
the map; one that names something the map no longer has does nothing.

## Facts

| Fact | Says |
|---|---|
| `BOUND` | one path bound to a control on a seat, and its label. A control's facts come together and replace the ones before |
| `LAST_USED` | the device a seat last used. A stick inside its dead zone does not count |
| `SEAT` | a device, its ids, and the seat it has |
| `CAPTURED` | what `capture.next` caught |

A label is a code point: the character on the key in the host's layout or on
the pad's button, or one from `LABEL_FIRST` for those with a name
(`fluxor_sdk::input::labels::label_text`). The application shows the words
for the device in hand and knows no devices.

## Typing

A drawn text field and the bindings share one keyboard. While something is
typed into, its module holds any control on `keys_claimed`: every key binding
of the seat lets go, and none works until the claim ends. A key that is still
down then waits, so the Enter that sent a form does not also press a button.

## Recording and replaying

With `journal` wired, the binder writes every record it acts on there first,
with the time. A key typed while the keyboard is claimed is left out, so a
password is in no recording. What the application sends on `feedback` is its
answer and not its input, and is left out too.

A recording written to `replay` puts the binder at rest and works it from the
recording alone, at the recording's pace, until the channel closes. The same
recording and the same map give the same controls.

## Memory

The binder allocates once, at its start: the map and the tables over it, at
most `state_bytes`. A map that takes more is refused then, naming the param.
`holders`, `overrides` and `profile_nodes` size the tables for what is held
on the screen and from afar, for the players' own bindings, and for a loaded
profile.
