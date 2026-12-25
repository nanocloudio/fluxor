# switch_bank

A bank of up to 32 switches on GPIO pins, debounced and sent together: one
record with every pin's state when any of them has changed, and one at the
start (`abi::contracts::input::switches`). For one button on one pin, see
[button](../button/README.md).

```yaml
- name: panel
  type: switch_bank
  pins: [2, 3, 4, 5]
```

## Files

- `manifest.toml`
- `mod.rs`: the pins, the channel and the wakes
- `debounce.rs`: the debounce, and what is owed while the channel is full

## Interface

| Port | Direction | Content type | |
|---|---|---|---|
| `events` | output | `SwitchEvents` | 8-byte records; bit i is the i-th of `pins`, set while pressed |

Builds for: `rp2350`, `bcm2712`. [manifest.toml](manifest.toml) is the
declaration.

## Parameters

| Param | Default | |
|---|---|---|
| `pins` | required | the GPIO of each switch, a list in bank order; none twice |
| `pull` | `up` | `none`, `up` or `down`, for every pin |
| `active_low` | 1 | 1 when a pressed switch pulls its pin low, 0 when high |
| `debounce_ms` | 5 | how long a pin must stay at its new level, 0 to 1000 |
| `bank` | 0 | which bank the records name, 0 to 7 |

## Behaviour

- A change counts once its pin has stayed at the new level for `debounce_ms`.
  A bounce starts the time again.
- The first record is sent `debounce_ms` after the start, with the switches
  held by then.
- While the channel is full the newest state waits. Pins pressed and released
  meanwhile are sent once each, together, ahead of it.
- A pin another module holds, or that the board keeps for itself, refuses the
  graph.

## Waking

| Target | What steps it |
|---|---|
| `rp2350` | an edge on one of its pins, and the end of a hold; nothing at rest |
| `bcm2712` | a window of half `debounce_ms`, between 1 and 5 ms: pins there have no edge watch, so its domain never sleeps longer than that |

On a target that watches edges, each pin takes an event and two handles of the
kernel's pools. When a pool has none left the bank reads its pins on the
window instead.
