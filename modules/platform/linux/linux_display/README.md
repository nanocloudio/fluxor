# linux_display

Linux-only native display sink with frame memory. Consumes `VideoRaster`
records on its `pixels` input and either writes each presented frame as a
PPM file, shows it in a host window, or discards it. In window mode it is
also the window's input source: pointer, key and text records leave on its
`pointer`, `keys` and `text` outputs. In headless mode a script plays that
input instead, with no window system.

## A host provider

The display runs out of the runtime's process: the build realises each instance
as `fluxor-provider-window` (`hosts/linux/window/`),
published beside `fluxor-linux` and found there. `fluxor-linux` holds no
presentation code; the provider holds the window system.

## Modes

| Mode       | Behaviour                                                                     |
|------------|-------------------------------------------------------------------------------|
| `file`     | write each presented frame to `<path>` with `%04d` substituted from a counter |
| `null`     | take the stream and present nothing: for performance and backpressure tests   |
| `window`   | open a host window, show each frame, and send the window's input              |
| `headless` | send the input the `events` script plays, and write each frame when `path` names a file |

A window mode with no window system to open one on refuses the instance.
The optional `traits` output states the extent presented and, in `window`
and `headless` mode, the host actions the display carries out and those in
force, for `linux_surface_traits`.

## Configuration

Configured via `[[params]]` in [manifest.toml](manifest.toml):

| Param    | Type | Default                                  | Meaning                                                       |
|----------|------|------------------------------------------|---------------------------------------------------------------|
| `mode`   | enum | `file` (or stack default)                | `file`, `null`, `window` or `headless`                        |
| `path`   | str  | `./target/host-display/frame_%04d.ppm`   | PPM path template (used in `file` and `headless` mode)        |
| `width`  | u32  | 480 (range 1..=4096)                     | the window's first width, in surface pixels                   |
| `height` | u32  | 480 (range 1..=4096)                     | the window's first height, in surface pixels                  |
| `scale`  | u32  | 1 (range 1..=16)                         | window pixels per surface pixel, each way, in `window` mode   |
| `events` | str  | empty                                    | the script `headless` mode plays; its steps are listed in `hosts/linux/window/src/events.rs` |

The stream states its surface: `width` and `height` size the window until
the first frame arrives, and the window then takes the extent of the
surface in the stream.

```yaml
modules:
  - name: display
    type: linux_display
    mode: file
    path: ./target/host-display/frame_%04d.ppm
    width: 480
    height: 480
```

`%04d` in the path is replaced with a zero-padded sequence number.
A path with no `%d` overwrites a single file (useful for "current
frame" preview in tools that re-read on change).

The parent directory of `path` is created on demand.

When wired through the `display` platform stack
([stacks/display.toml](../../../../stacks/display.toml)) the module
instance is named `display` and its params come from
`platform.display.*` in the YAML.

## The stream

Every record on `pixels` is a 20-byte region header and that region's
pixels (`abi::contracts::video_raster`): the surface's extent, the pixel
format (RGB565 or RGBA8), a rectangle on the surface and two flags. The
display takes surfaces up to 4096 x 4096.

- A frame is one or more regions; the one flagged last ends it. The display
  holds the picture and presents at that region, so a frame of several
  regions appears whole: file mode writes one PPM a frame, never a partial
  one.
- A damage frame changes only its regions; the rest of the picture stays. A
  frame without the damage flag tiles the whole surface top to bottom.
- A record the contract refuses (a damaged header, a region outside its
  surface, a broken tiling, a surface past 4096 on an axis) is counted and
  logged, its frame is abandoned, the picture stays as last presented, and
  the stream is scanned forward for the next header of the surface in use.
- The alpha of an RGBA8 region is not kept, unless `placement` is wired:
  nothing else lies behind the picture.

The PPM is written as P6 binary RGB888.

## Layers

With `placement` wired the picture on `pixels` lies over up to four others,
one each on `layer0` to `layer3`. `draw_raster` with `placed: 1` draws such a
picture and sends both ports; `layer<N>` is its raster input N
([displays.md](../../../../docs/guides/displays.md#placed-surfaces)).

```yaml
wiring:
  - from: shell.pixels
    to:   display.pixels
  - from: shell.placement
    to:   display.placement
  - from: picture.pixels
    to:   display.layer0
```

- Each frame shown is black, then each layer the picture's records place,
  scaled into its hole by the filter they name, then the picture by its own
  alpha. File and headless mode write the whole of it.
- The part of a layer a record names is cut to the layer's frame, and what is
  left fills the hole. A part wholly outside the frame shows nothing.
- A layer is a `VideoRaster` stream like `pixels`, at its own extent and its
  own pace. A new frame of one is shown at once, over the picture last
  shown; only the box it shows in is put together again.
- A frame on `pixels` is shown when its records have arrived, and moves the
  layers with it.
- A record that places a raster input above 3 is logged once and shows
  nothing. A layer wired without `placement` is refused.

The display's own process puts the layers together, in memory; the module
graph's step carries none of it.

## Window input

In `window` mode the display sends what the window reports. Positions and
pixel wheel deltas are in surface pixels: window pixels divided by `scale`.

| Port      | Content type    | Records |
|-----------|-----------------|---------|
| `pointer` | `PointerEvents` | move, down, up, enter and leave for the mouse (pointer 0) and for touch contacts; wheel records, a line scroll in 1/120 detent and a smooth scroll in eighths of a surface pixel, positive toward the end and the right |
| `keys`    | `KeyEvents`     | key down and up with modifiers; `key_code` the logical key, `scan_code` the key's position as its USB HID usage, 0 for a key without one |
| `text`    | `TextEvents`    | text a key press typed, and an input method's composition and result |

A key record is flagged `KEY_TEXT` only when that key press sent a COMMIT
on `text`: text with no control character while neither Ctrl nor Meta is
held. Backspace, Enter, arrows and shortcuts arrive unflagged and are the
application's to act on. While an input method is composing, a key pressed
sends no record.

No key stays down. When the window loses the focus it sends an up for every
key held. A press that is no repeat is sent as one even for a key that was
held: its release was missed. A repeat of a key not held is its press. A
release is sent only for a key whose press was, with the `key_code` that press
had.

The display sends no `MSG_LABEL`: the window system does not say what a key
prints before it is pressed.

Records wait in three bounded queues of 64. A record a full channel
refuses is offered again on the next step; a queue that is itself full
drops its oldest record.

### Host actions

With `tree` wired, a click on a node that asks for a host action runs it:
the primary button pressed and released inside the node's bounds, the node
not disabled. The display carries out `HOST_ACTION_POINTER_CAPTURE` and
`HOST_ACTION_FULLSCREEN`, which shows the window alone on its screen, or
puts it back. `traits` says so (`offered`), and which are in force (`held`).

### Pointer capture

With `tree` wired, a node of the application's accessibility tree that asks
for `HOST_ACTION_POINTER_CAPTURE` captures the mouse when it is clicked: the
primary button pressed and released inside its bounds, the node not disabled.
The click itself arrives as any click does, then `KIND_CAPTURE_START`. From
there the cursor is hidden and the mouse has no position: its motion arrives
as `KIND_MOVE_REL`, in surface pixels, and buttons and the wheel carry a
position of zero. Escape, or the window losing the focus, lets it go with
`KIND_CAPTURE_END`; that Escape is not sent on `keys`.

- Under Wayland the cursor is locked in place. A compositor without pointer
  constraints cannot capture, and the click is then only a click. One without
  relative pointer motion captures, and no `KIND_MOVE_REL` arrives.
- Under X11 the cursor is confined to the window, and the motion is the
  mouse's own, so it does not stop at the window's edge.
- The motion is the device's, without the desktop's pointer acceleration.

### Input method

Wire the application's `AccessibilityTree` output to the optional `tree`
input and the window allows its input method while the tree's focused node
is editable, placed at that node's bounds, and turns it off otherwise.
Without `tree`, text is what key presses type.

```yaml
wiring:
  - from: app.pixels
    to:   display.pixels
  - from: app.tree
    to:   display.tree
  - from: display.pointer
    to:   app.pointer
  - from: display.keys
    to:   app.keys
  - from: display.text
    to:   app.text
```
