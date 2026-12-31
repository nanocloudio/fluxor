# linux_display

Linux-only native display sink with frame memory. Consumes `VideoRaster`
records on its `pixels` input and either writes each presented frame as a
PPM file, shows it in a host window, or discards it. In window mode it is
also the window's input source: pointer, key and text records leave on its
`pointer`, `keys` and `text` outputs. In headless mode a script plays that
input instead, with no window system.

`layer0` to `layer3` take the pictures a rasteriser leaves holes for, and
`placement` says where each shows under the one on `pixels`.
[Displays](../../../../docs/guides/displays.md) explains the wiring.

`frames`, and `frames0` to `frames3` for the layers, take a GPU provider's
frames instead of pixels, and answer each on the `outcomes` output of the same
name. A display needs `pixels` or `frames`; one with neither, or with both
forms of one layer, refuses to start. [GPU frames](#gpu-frames) says what
becomes of them.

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

A window mode with no window system to open one on refuses the instance, and
one that loses its connection to the window system ends with the reason.

The optional `traits` output states the extent presented, whether it is seen
and, in `window` and `headless` mode, the host actions the display carries out
and those in force, for `linux_surface_traits`:

- In every mode the first record says `hidden` and the second that the surface
  is seen. A window is seen once it has shown its first picture, which is black;
  the other modes are at once.
- A producer that draws when it starts and again when it is seen draws twice.
  `file` and `headless` mode then write one file more, and a script's `frame N`
  counts it.
- Under X11 a window that is minimized or covered whole is `hidden`. Under
  Wayland the compositor does not say so, and wants no pictures meanwhile.
- A size that changes is stated too.

## Configuration

Configured via `[[params]]` in [manifest.toml](manifest.toml):

| Param    | Type | Default                                  | Meaning                                                       |
|----------|------|------------------------------------------|---------------------------------------------------------------|
| `mode`   | enum | `file` (or stack default)                | `file`, `null`, `window` or `headless`                        |
| `path`   | str  | `./target/host-display/frame_%04d.ppm`   | PPM path template (used in `file` and `headless` mode)        |
| `width`  | u32  | 480 (range 1..=4096)                     | the window's first width, in surface pixels                   |
| `height` | u32  | 480 (range 1..=4096)                     | the window's first height, in surface pixels                  |
| `scale`  | u32  | 1 (range 1..=16)                         | window pixels per surface pixel, each way, in `window` mode   |
| `resizable` | u8 | 0 (0 or 1)                              | 1: the window has the size its user gives it, in `window` mode |
| `events` | str  | empty                                    | the script `headless` mode plays; its steps are listed in `hosts/linux/window/src/events.rs` |

The stream states its surface: `width` and `height` size the window until
the first frame arrives, and the window then takes the extent of the
surface in the stream. With `resizable: 1` it keeps the size its user gives it,
and `traits` states that for the producer to draw at. A picture of another size
shows from the top left corner on, and past it the window is black.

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
  layers with it. One whose records are lost, as when the display starts again
  in the middle of a stream, shows over the layers as they are, and the next one
  takes the newest records.
- A record that places a raster input above 3 is logged once and shows
  nothing. A display with a layer wired and neither `placement` nor `frames`
  refuses to start.

The display's own process puts the layers together, in memory or, with a GPU
provider's frames wired, on the GPU; the module graph's step carries none of it.

## GPU frames

Wire `linux_gpu`'s `scanout` to `frames` and `outcomes` back to its
`scanout_outcomes`, and the frames its client exports are shown without
passing through the processor: the GPU provider's process and the display's
have the same pictures open in GPU memory.

```yaml
wiring:
  - from: gpu.scanout
    to:   display.frames
  - from: display.outcomes
    to:   gpu.scanout_outcomes
```

- `file` and `headless` mode show each frame as it comes, at its own size, and
  answer it `presented` by `device_copy`. Only what is written to a file is
  read back from the GPU.
- `window` mode draws them into the window on the GPU, at the window's refresh.
  A frame without a time shows at the next one, each at one of its own. A frame
  with a time shows at the refresh nearest to it on the runtime's clock, evenly
  spaced, and those a later one overtakes are `dropped`. While one is due within
  200 ms the display draws at every refresh: a film of 24 frames a second costs as
  many pictures as the window has refreshes.
- What comes on `pixels` and `layer0` to `layer3` shows at a refresh of that window
  too. Of several pictures of one port between two refreshes, the newest shows.
- Up to two frames of a port wait at the display and the others on their
  channel. A frame without a time behind two with one therefore waits for the
  first of them to end.
- While a window is not seen, its frames wait. One with a time ends `dropped`
  once a later one overtakes it.
- `null` mode shows none: it opens no picture, and answers each frame `refused`.
- Both processes must be on one GPU under one driver. The display compares the
  first picture it is handed with what the provider was to draw, and the log
  says what came of it.
- With `pixels` wired too, the newest picture of the two is the one on top. A
  picture that completes on `pixels` while a frame waits to be shown is the
  older of the two, and shows only if that frame does not.
- `frames_shown`, `frames_dropped`, `copied_bytes`, `uploaded_bytes` and
  `readback_bytes` are the module's metrics.

### An interface over a scene

A frame on `frames` brings the set that places the layers under it, so an
interface that `draw_raster` draws on a GPU with `placed: 1` shows over other
pictures as one on `pixels` does. A layer is the frames of a GPU provider on
`frames0` to `frames3`, or pixels on `layer0` to `layer3`. Every GPU client has
a `linux_gpu` of its own:

```yaml
wiring:
  - { from: raster.commands, to: raster_gpu.commands }
  - { from: raster_gpu.outcomes, to: raster.outcomes }
  - { from: raster_gpu.scanout, to: display.frames }
  - { from: display.outcomes, to: raster_gpu.scanout_outcomes }
  - { from: raster.pixels, to: display.pixels }
  - { from: raster.placement, to: display.placement }
  - { from: scene.commands, to: scene_gpu.commands }
  - { from: scene_gpu.outcomes, to: scene.outcomes }
  - { from: scene_gpu.scanout, to: display.frames0 }
  - { from: display.outcomes0, to: scene_gpu.scanout_outcomes }
```

- The display puts everything together on the GPU: black, the layers from the
  bottom, the picture on top. What comes as pixels goes there once for each new
  picture, and shows as it does without a GPU, to the byte.
- The colours of a GPU provider's picture are multiplied by its alpha already.
  A layer's alpha is not used.
- A frame of a layer that is placed nowhere is `presented` too, and shows once
  it is placed. One that places layers itself is `refused`.
- A frame that is not shown moves no layer.
- When a provider ends, its last picture stays until another takes its place.
- A display that finds no GPU, or whose GPU cannot draw into its window, puts
  `pixels` and `layer0` to `layer3` together in memory, and answers each frame
  `refused`.
- A GPU that fails once it is open ends the display with the reason, and the
  runtime starts it again.

## Closing the window

When the user closes the window, `traits` says that it is hidden and `closed`
sends one record: 0, four bytes. The display runs on without the window, and
answers its GPU providers and its metrics. A graph that is to end with its window
wires the record to the program's exit:

```yaml
wiring:
  - from: display.closed
    to:   cli_out.exit_in
```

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
