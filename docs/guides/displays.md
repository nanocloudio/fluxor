# Displays

A display is ordinary graph wiring: a producer sends a draw list or pixels
on a channel, and a panel driver shows them. Touch, where the panel has it,
is a separate input plane with its own driver. This guide describes both,
with the in-tree panel drivers as the reference.

Source: `modules/drivers/st7701s/`, `modules/drivers/gt911/`,
`modules/foundation/draw_raster/`, `modules/foundation/panel_surface_traits/`,
`crates/fluxor-sdk/src/video/raster/`.

## Pipeline shape

```text
application ──VideoDraw──▶ panel driver ──▶ panel
picture     ──VideoRaster─▶ panel driver (a surface the draw list places)

touch driver ──▶ gesture / UI modules
```

An application that draws its own interface sends a draw list
(`VideoDraw`: rectangles, rounded rectangles, borders, pixmaps, glyph runs;
see [av_capability_surface.md](../architecture/av_capability_surface.md)).
A panel driver that rasterises the list itself needs no framebuffer: it
keeps the last committed frame's records and draws them again every
refresh. A picture another producer draws (a decoded image, a video frame)
arrives as `VideoRaster` on its own edge, and a `SURFACE` record of the draw
list places it.

The panel driver owns the refresh timeline. It declares `video.draw`,
`video.raster`, `video.scanout`, `display.scanout` and `presentation.clock`,
so a display group with one panel driver has its presentation clock with
nothing more configured.

On a target whose display takes pixels (the host's display window on a
process host, `wasm_browser_canvas`), `draw_raster` stands between the two: the same
rasteriser as a module, a draw list in and region rasters out. A draw list
gives the same pixels through either.

The host's display window takes the size of the picture it is sent. With
`resizable: 1` it has the size its user gives it, and states that on `traits`
for the application to draw at. A picture of another size then shows from the top
left corner on, and past it the window is black. `traits` also states whether the
window is seen, where the window system tells the display. `closed` sends a record
once its user has closed it.

### Placed surfaces

By default `draw_raster` carries out `SURFACE` by drawing: each frame of the
other producer's picture is copied to it, drawn into the bands it touches
and sent on with the interface over it. That is right for a panel, whose
driver scans the bands out, and for a small picture. Over a large picture
that moves it makes the whole screen one canvas, every pixel of which
passes through the rasteriser at the picture's rate.

A display that can lay one picture over another takes them apart instead.
Give `draw_raster` `placed: 1`, wire the other producer straight to the
display, and wire `placement` beside `pixels`:

```text
application ──VideoDraw──▶ draw_raster ──pixels (RGBA8)──▶ display
                                       ──placement───────▶ display
picture     ──VideoRaster or VideoScanout────────────────▶ display (the layer for raster input N)
```

- `pixels` holds the interface alone: transparent where nothing is drawn,
  and cleared inside the box of each `SURFACE` record, through its clip and
  its alpha.
- `placement` (`VideoPlacement`) carries one set of records ahead of each
  frame of `pixels`: for every surface shown, the raster input it names, the
  hole it shows in with its rounded corners, and which part of the picture
  goes where. An interface that rests sends neither. A frame that a display on
  the GPU's side shows takes its set with it instead
  ([Over other pictures](#over-other-pictures)).
- No picture is wired to `draw_raster`, and it sends no frame when a
  picture has a new one.

| Display | Layers |
|---|---|
| `wasm_browser_canvas` | each surface is a canvas of the page, of any sink (`wasm_browser_present` and `wasm_browser_gpu` among them); the browser puts them together ([wasm_browser_host.md](../architecture/wasm_browser_host.md#display-surfaces)) |
| the host's display window | `layer0` to `layer3`, the rasteriser's raster inputs 0 to 3, or `frames0` to `frames3`, the same drawn by a GPU provider |
| a panel driver | none: it merges at scan-out, as it draws |

The rasteriser never sees a placed picture, so it cannot know its size: the
`src` of a `SURFACE` goes to the display as the application wrote it, and the
display cuts it to the picture's extent. What is left fills the box, as it
does when the rasteriser draws the surface. An application so shows the whole
of a picture, whatever its size, with a `src` of `0, 0, 65535, 65535`, and a
picture that changes size is cut again with its next frame.

`placed: 1` is for a picture with something under it. On the lowest surface of
a page there is nothing: `wasm_browser_canvas` then shows the colour of every
pixel at full strength, however little of the pixel is covered, and
`wasm_browser_present` shows it over black.

A picture that is scaled is filtered by the display, so its edges and its
interpolated pixels are the display's own. The interface and the records are
the same on every one. A `SURFACE` inside a group, or under a rotation, a
skew or a mirroring, has no hole a display can fill: it is not shown, and is
logged.

A wide interface wants a deep band: each band replays the frame's records.
The default build's groups, masks and clip paths hold the band to 7,680
pixels, five rows at 1290 across; an interface that draws none of them sets
`layer_depth`, `mask_depth` and `clip_paths` to 0 and takes as deep a band as
it has memory for.

A layer is less than a drawn `SURFACE` in three ways. A display shows each
raster input once, where the frame's last `SURFACE` naming it put it. A layer
is opaque, whatever alpha its picture carries. And the rasteriser never sees
the picture, so the hole is there before the picture's first frame, and over a
`src` that lies outside it, and shows black.

### Repainting a box

By default every frame repaints the whole surface, and `draw_raster` sends
all of it: 8.3 MB for a 1920 × 1080 interface in RGBA8, however little of it
changed. With `damage: partial` a frame may name a box as its `damage`, and
`draw_raster` draws and sends that box alone.

- The application's `draw` port says that its frames name boxes, with
  `partial` as its `damage` fact. The build refuses that against an instance
  at `full`, the default. An instance at `partial` takes whole frames too.
- A frame carries every record that shows inside its box. The box is cleared
  and drawn from that frame alone, never over what was there.
- Over placed surfaces a frame carries every `SURFACE` of the picture,
  those outside its box too. The display shows the pictures the latest frame
  names, so one that is left out disappears.
- The first frame of a stream is sent whole, whatever box it names.
- `partial` needs `placed: 1`, or no `surfaces`. An instance that draws
  pictures itself draws one again, when it changes, from the last frame's
  records, which then have to be all of the interface.

A whole frame also repairs whatever the display missed. A box does not: where
a display refused a region, the old pixels stay until a frame repaints them.

### Drawing on a GPU

`variant: gpu` is the default build's operations drawn by the GPU behind a
provider of the GPU contract
([gpu_contract.md](../architecture/gpu_contract.md)). Every pixel is the byte
the default build gives it: the shader is translated from the same pixel rules.
The processor can draw every frame too, and does so whenever the GPU cannot,
so an application neither knows nor asks which of the two drew one.

It is built for a page and for a process host, which have such a provider; a
graph for any other target that names it is refused. Choose it for a host whose
GPU is faster at this than its processor, or whose processor has other work. It
is not the faster build everywhere, and it does not find out: once the GPU
draws, it draws every frame it can. On a Raspberry Pi 5 the processor is the
faster of the two on a page of cards and text. For one of 1280 × 704:

| On a Raspberry Pi 5 | Time a frame | |
|---|---|---|
| The processor draws it, on one core | about 3 ms | measured |
| The GPU draws it, all by the shader's full form | 83 ms | measured |
| The GPU draws it, all by the shader's light form | 17 ms | measured |
| The processor writes it down for the GPU | 0.7 ms | measured |

There the GPU build saves the processor about two milliseconds a frame, and
the picture comes later: the light form, which draws all of such a page, still
takes about six times as long as one core. The two forms are described
[below](#the-shaders-two-forms).

```text
application ──VideoDraw──▶ draw_raster ──commands──▶ GPU provider ──scanout──▶ display
                                       ◀──outcomes──              ◀─outcomes──
                                       ──pixels (RGBA8)──▶ display
```

- `commands` and `outcomes` go to the provider and back: on a page
  `wasm_browser_compute`, elsewhere the host's GPU provider. The two modules
  answer each other, so the graph sets `scheduler.accept_cycles`.
- The provider is `draw_raster`'s alone. An application that also draws on the
  GPU itself gives that module a second provider and a second display
  ([gpu_contract.md](../architecture/gpu_contract.md#15-composition)).
- With the provider wired to a display that shows its frames, `pixels` carries
  the processor's frames alone. Wire it all the same: they are what shows until
  the GPU draws, and after its device is lost.
- On a page the GPU's frames go to `wasm_browser_present` and the processor's to
  `wasm_browser_canvas`. Wire both sinks to one display surface: the page shows
  whichever presented last. Give `wasm_browser_present` `extent: frame`, so that
  both take the size of the picture, and a `width` and `height` the largest
  picture fits.
- The host's display takes both: the GPU's frames on `frames`, answered on its
  `outcomes`, and the processor's on `pixels`. The newer of the two shows.
- With no display on the GPU's side, or one that shows none of its frames, the
  rows that changed are read back and sent on `pixels`: in parts, one after
  another, when they are more than half of what the provider moves at a time
  (its `staging_kb`).

On a page, with the application's module as `app`:

```yaml
scheduler:
  accept_cycles: true

modules:
  - name: raster
    type: draw_raster
    variant: gpu
    format: rgba8
    width: 1920
    height: 1080
    band_bytes: 184320
  - name: gpu
    type: wasm_browser_compute
  - name: screen
    type: wasm_browser_present
    width: 1920
    height: 1080
    extent: frame
  - name: canvas
    type: wasm_browser_canvas
    width: 1920
    height: 1080

wiring:
  - { from: app.draw, to: raster.draw }
  - { from: raster.commands, to: gpu.commands }
  - { from: gpu.outcomes, to: raster.outcomes }
  - { from: gpu.scanout, to: screen.frames }
  - { from: screen.outcomes, to: gpu.scanout_outcomes }
  - { from: raster.pixels, to: canvas.pixels }
```

The shader draws rectangles, circular corners, borders, glyphs, and upright
pictures at their own size or scaled, all through the clips, and lays a group
of them over the rest. What it has no rule for, the processor works out as a
picture and the GPU puts in place:

| Worked out by the processor | Kept as |
|---|---|
| Paths and strokes | coverage, a byte a pixel: one picture up to 64 × 64, else blocks of 256 × 16 where the edges are |
| Shadows and arc bands | coverage, in tiles of 128 × 64 |
| Corners that are not circular, or are too large for the shader's arithmetic | coverage of the four corners |
| Clip paths, and a group's mask | coverage |
| Gradients and patterns | colours, in tiles of 128 × 64; along an axis the gradient does not change on, one strip of 16 |
| Pictures turned, skewed or averaged (`FILTER_AREA`) | colours, in tiles of 128 × 64 |
| Groups with a mask or a filter, inside another group, in a picture, or under a clip path | colours, in tiles of 128 × 64 |

These, the glyphs and the application's own pictures stay in two textures on
the GPU, each named by where it comes from or by what it is made of. One that
is drawn again, or again a whole number of pixels further on, is found there
and not sent again. A path of up to 64 × 64 pixels, a shadow, a gradient and
the like are known by what they are made of, so the processor works them out
only when they are not there. The coverage of a larger path, a clip path or a
mask, and the pixels of such a group, are worked out for every frame to find
that out. Of a small path, what shows is kept: one that slides under the edge
of its clip is worked out at each step. When a texture is full, the rows
longest unused make room, and past `pictures` of them a picture longest unused
does. So a path that turns, a new picture in every frame, sends itself and no
other.

The processor draws the whole of a frame, as the default build would:

- until the device has answered, both forms of its shader have compiled, and a
  small picture that uses every part of both has come back from it byte for
  byte as the processor draws it. A device that gives another byte draws
  nothing;
- after the device is lost or refuses a request, or the display on its side
  does not show the GPU's frames, until another device answers;
- while the pictures new to the frame are more than `upload_kb` holds, or more
  than 192. They go up a part at a time meanwhile, and the GPU draws a later
  frame. A raster input whose every frame is larger than `upload_kb` is the
  processor's each time it changes;
- when its shapes exceed `records_kb`, or its lists `lists_kb`;
- when its pictures do not fit the textures together, or one is more than
  2,048 pixels wide or tall. The processor then draws the next 30 frames
  before the GPU is tried again, and twice as many each time that fails, up to
  1,920;
- when it has more than eight clip paths at once, or a border too large for
  32-bit arithmetic: one with an edge a million pixels away, or one not of
  a single solid colour with a side 512 pixels wide or more, or whose
  side's width times half its box is more than about 520,000 square pixels.

The graph sets `format: rgba8`, which is not the default. The build refuses to
construct with another `format`, with `commands` or `outcomes` unwired, with
`damage: partial`, or with a param of the table below under its least.

| Param | Default | |
|---|---|---|
| `records_kb` | 256 | the shapes of a frame, 32 to 192 bytes each, and what clips them; at least 4 |
| `lists_kb` | 384 | which shapes reach each square of 16 × 16 pixels: four bytes for each, and four for the square; at least 1. At 1920 × 1080 the default holds eleven shapes a square on average: a page that needs more is the processor's, every frame of it. It also bounds the surface, at 64 squares a KiB: 1920 × 1080 is 8,160 squares and needs at least 128. Every frame of a larger surface is the processor's |
| `upload_kb` | 512 | the pictures new to the GPU a frame may bring, at least 128 |
| `pictures` | 2048 | pictures, tiles and glyphs kept in each texture, at least 16; rounded down to a power of two. One frame can count on nine in ten of them |
| `texel_layers` | 2 | layers of 2048 × 2048 colours, at least 1 |
| `mark_layers` | 1 | layers of 2048 × 2048 coverage and glyphs, at least 1 |

A wide surface wants a deep band for the frames the processor draws. A level
of this build's group, mask and clip-path buffers is 61,440 pixels, thirty-two
rows of 1,920, so `band_bytes` can be up to 184,320 with them in use, or
245,760 with `placed: 1`, whose band takes four bytes a pixel and not three.

The heap this build takes beside its frames, resources, surfaces, packs,
filters and band, computed from its params:

| Part | Size | Default |
|---|---|---|
| Shapes | `records_kb` × 1,024 | 262,144 |
| Lists and squares | `lists_kb` × 1,536 | 589,824 |
| Pictures on their way up | `upload_kb` × 1,024 | 524,288 |
| Tables of the pictures | `pictures` × 80 | 163,840 |
| Group buffers | `layer_depth` × 245,760 | 983,040 |
| Mask buffers | `mask_depth` × 61,440 | 122,880 |
| Clip-path masks | `clip_paths` × 61,440 | 491,520 |
| Path cells | `path_bytes` + 122,880 | 130,560 |
| **Total** | | **3,268,096** |

The rest is fixed: the `base` of the variant's `heap_per_param`, which counts
the 122,880 bytes of the path cells too. They are sixteen rows of 1,920 pixels
more than `path_bytes` asks for, so that a wide path is drawn in few passes.

| On the GPU | Size | Default |
|---|---|---|
| Colours | `texel_layers` × 16 MiB | 32 MiB |
| Coverage and glyphs | `mark_layers` × 4 MiB | 4 MiB |
| Shapes, lists and uploads, two of each | (`records_kb` + `lists_kb` + `upload_kb`) × 2 KiB | 2.25 MiB |
| Three pictures of the surface | width × height × 12 | 23.7 MiB at 1920 × 1080 |

The provider needs room for all of it in its `resident_mb`: 128 by default on
`wasm_browser_compute`, 256 on the host's GPU provider. The defaults above come
to 62.0 MiB at 1920 × 1080 and 80.4 MiB at 2560 × 1440. A provider without the room
refuses, and the processor draws. On a page a surface of 3840 × 2160, whose
three pictures are 94.9 MiB, needs `resident_mb: 144`, or `texel_layers: 1`.

The three pictures of the surface are `draw_raster`'s own. The host's GPU
provider, wired to a display, holds up to three more in the same `resident_mb`:
those it shares with the display, each width × height × 4. The defaults then come
to 85.7 MiB at 1920 × 1080 and 122.6 MiB at 2560 × 1440. It needs room for two of
the three. After a change of size, up to three pictures of the size before stay
in GPU memory, outside that count, until newer ones have taken their place.

The log says when the GPU begins to draw (`[draw_raster] the GPU draws`) and
why it stopped (`[draw_raster] the processor draws: …`). A single frame left to
the processor is not logged, but counted: every 64 frames the module emits
`frames_gpu`, `frames_processor`, `pixels_gpu`, `pixels_processor`,
`upload_bytes` and `device_losses`. While the GPU draws, a `frames_processor`
that keeps rising is frames past one of the limits above, most often a param's.
`upload_bytes` counts the shapes and lists of each frame the GPU draws, and the
pictures that went up: more a frame than `records_kb` and `lists_kb` together
is pictures that change.

#### The shader's two forms

The picture is drawn in squares of 16 × 16 pixels, each by one of two forms of
the shader. Both give the same bytes. The full form draws any square, and reads
for every pixel what reaches the square. The light form is given that with the
square, and draws one where all of this holds:

- at most eight things reach it, counted from the last that covers all of it
  and lets nothing through;
- each is a rectangle, a border of one colour, a glyph, a picture at its own
  size, or something the processor worked out, as coverage or as colours;
- no more than four of them have a side between pixels or a round corner that
  matters there. A border counts twice;
- those corners are circular, of a radius of at most 496 pixels;
- no group, no clip path and no edge of a rounded clip reaches into it.

A page of cards, pictures and text is made of such squares. One under a group
that fades in is not: while the group is there, every square under it is drawn
by the full form.

#### Over other pictures

`placed: 1` means what it does in the default build
([Placed surfaces](#placed-surfaces)): the picture is transparent where a
`SURFACE` lies, no picture is wired to `draw_raster`, and the display shows each
on a layer. A 3D scene under the interface is then a GPU client of its own, with
its own provider and its own display surface. None of its pixels pass through
`draw_raster`, and the interface is not drawn again when the scene moves.

A frame says where its layers go by the way it takes itself:

| Frame | Goes by | Alpha | Its set of layers |
|---|---|---|---|
| drawn by the GPU, for a display on its side | the provider's `scanout` | premultiplied | with the frame, behind its record |
| drawn by the GPU and read back | `pixels` | straight | on `placement`, ahead of the frame's last row |
| drawn by the processor | `pixels` | straight | on `placement`, ahead of the frame |

- `placement` is wired to the display that takes `pixels`, and to no other: it
  carries nothing about the frames that go by `scanout`. With `surfaces` above 0
  the module refuses to construct without it.
- A display moves its layers as it shows the frame that places them. A frame it
  does not show moves none, but for the last ones before a page is told that its
  GPU is lost; the next picture puts that right. On a page whose kernel runs in a
  Worker the two come to the screen by separate ways, and a layer can lie beside
  its hole for a moment while it moves
  ([worker mode](../architecture/wasm_browser_host.md#worker-mode)).
- The set of a frame read back is sent whole, in one write of 720 bytes at most,
  and only when the frame's last row is there to follow it. A frame that the
  loss of the device cuts short before that leaves no set behind, and the
  processor's next frame brings its own.

On a page, with `app` the module that sends the draw list and `scene` the one
that draws through the GPU contract:

```yaml
scheduler:
  accept_cycles: true

presentation:
  surfaces:                        # the interface is shown over the scene
    - { id: picture, role: display, module: picture_out, surface_input: 0 }
    - { id: shell, role: display, module: screen }

modules:
  - name: scene_gpu
    type: wasm_browser_compute
    resident_mb: 96
  - name: picture_out
    type: wasm_browser_present
    surface: picture
    width: 1280
    height: 720
  - name: raster
    type: draw_raster
    variant: gpu
    format: rgba8
    placed: 1
    surfaces: 1
    width: 1920
    height: 1080
    band_bytes: 245760
  - name: gpu
    type: wasm_browser_compute
  - name: screen
    type: wasm_browser_present
    surface: shell
    width: 1920
    height: 1080
    extent: frame
  - name: canvas
    type: wasm_browser_canvas
    surface: shell
    width: 1920
    height: 1080

wiring:
  - { from: scene.commands, to: scene_gpu.commands }
  - { from: scene_gpu.outcomes, to: scene.outcomes }
  - { from: scene_gpu.scanout, to: picture_out.frames }
  - { from: picture_out.outcomes, to: scene_gpu.scanout_outcomes }
  - { from: app.draw, to: raster.draw }
  - { from: raster.commands, to: gpu.commands }
  - { from: gpu.outcomes, to: raster.outcomes }
  - { from: gpu.scanout, to: screen.frames }
  - { from: screen.outcomes, to: gpu.scanout_outcomes }
  - { from: raster.pixels, to: canvas.pixels }
  - { from: raster.placement, to: canvas.placement }
```

The host's display is wired alike, one display in place of the page's surfaces.
`gpu.scanout` goes to its `frames`, `raster.pixels` and `raster.placement` to the
ports of those names, and each picture under the interface to an input of its
own: a scene drawn on the GPU from its provider's `scanout` to one of `frames0` to
`frames3`, any other to one of `layer0` to `layer3` as `VideoRaster`. Each GPU
input answers on an output of its own, `outcomes` or `outcomes0` to `outcomes3`,
wired back to the `scanout_outcomes` of the provider that feeds it. The display
puts them together on the GPU, and none is read back on the way there.

It does so for its files and in its window alike. Where no GPU opens, or the one
that does cannot draw into the window, it shows no GPU provider's frames: the
interface is read back and comes on `pixels`, and a scene drawn on the GPU is
read back by its own client and sent to a layer as `VideoRaster`.

In its window the GPU's frames show at a refresh. Those of `draw_raster` name no
time, so each has a refresh of its own, and `draw_raster` draws at the pace of the
window. While nobody sees the window none shows, and they wait
([gpu_contract.md](../architecture/gpu_contract.md#12-presentation)).

## The ST7701S panel driver

`st7701s` drives an ST7701S RGB-parallel panel from an RP2350.

| Port | Content type | |
|---|---|---|
| `draw` | `VideoDraw` | The draw list. The last committed frame is retained and drawn again every refresh. Every frame's damage is the whole surface. |
| `surface0` | `VideoRaster` | A raster a `SURFACE` record places, held whole at its own resolution. With no `draw` edge the driver shows it stretched over the panel, or with `surface_fit: whole` centred over black at the largest whole-number scale that fits. |

### What it draws

The driver is built two ways (`[[variant]]`); a graph picks one with the
module entry's `variant:` (`variant: full`), else it gets the default:

| Variant | Draws | Memory beyond the plain driver |
|---|---|---|
| `panel` (default) | every `video_draw` operation that needs no buffer of the band: rectangles, borders, pixmaps, glyphs, paths and strokes, pictures, `TRANSFORM`, `ALPHA`, linear, radial and sweep gradients and patterns of up to 16 stops, `PALETTE`, dashed strokes, shadows and arc bands (`FILL_ARC_BAND`) | the PAINT slots, in the instance state |
| `full` | all of that, groups (`LAYER_BEGIN`/`LAYER_END`), masks and clip paths, and filter groups (`FILTER`) once `filter_results` is above 0 | `layer_depth` group buffers of 30,720 bytes, `mask_depth` mask buffers and `clip_paths` clip-path masks of 7,680 bytes each (one level is 16 rows of 480); the defaults (1, 1, 1) add 46,080 bytes of heap; filters add `filter_bytes` |
| `basic` | the operations of the first contract alone: rectangles, borders, pixmaps, glyphs, paths and strokes, pictures | none |

Each `video_draw` operation past the first contract is a build feature of
its own, and a build carries code for its features' operations alone, so
a panel whose producer sends only first-contract records takes `basic`,
the smallest image (on the RP2350 about 45 KB less than `panel`).
`draw_raster` has the same three builds, its default `full`, and a fourth
that [draws on a GPU](#drawing-on-a-gpu). Both `full` builds and the `gpu`
one draw filter groups (`FILTER`) once `filter_results` is above 0 (a
filter needs a `layer_depth`): a filter program reads up to
`filter_reach` pixels past a band, so each group, mask and clip-path
level then holds the band widened by `filter_reach` on every side, and
`filter_bytes` pays for the widening, the 4,096-byte program and
`filter_results + 2` images of the widened band. For `st7701s` the band
is `band_rows × width`: at the defaults with a `filter_reach` of 16 that
is 512 × 48, and one result slot needs 400,384 bytes of `filter_bytes`.
In `draw_raster` the band is at most the rows of the widest stream
`band_bytes` holds. An instance short of `filter_bytes` refuses to
construct and names the bytes it needs.

Each variant's manifest states exactly what it draws, so the composer
refuses a producer that may send a group to the `panel` build. The `full`
build refuses to construct with a band of more than 7,680 pixels
(`band_rows × width`) while any buffer is in use, naming the buffer.
Deeper values than the defaults are for a board with the memory.

`dither = 1` ordered-dithers each band at the RGB565 conversion (a 4 × 4
Bayer matrix on panel pixels, so the band height changes nothing; the band
cache keeps the dithered bytes). Gradients band less on a 565 panel with
it; the default 0 is the plain rounding.

### Bands and the ring

The driver draws a refresh a band at a time: `band_rows` rows (default 16)
into one scratch band of three bytes a pixel, converted to RGB565 into a
slot of a ring of `ring_rows / band_rows` slots (default three). A DMA scan
list (`platform_dma_handle` `LIST_START`) sends one entry a band to the PIO
state machine that puts pixels on the pins: from a ring slot when the
driver armed the entry in time, and as one fill colour when it did not.
Four PIO state machines make HSYNC, VSYNC, DE and the pixel clock and never
stop. No software sits in the panel's timing.

A band can be armed until the scan is two entries short of it: the entry
being sent and the one after it are the scan's. The driver draws ahead of
the scan by up to the ring, and a slot is free again once its band has been
sent. The scan starts once the ring is full, so the first refresh is not
drawn against it.

So a ring of N slots covers N − 2 band periods in which nothing is drawn:
the driver's own sleep, its input, the rest of its domain, and the slower
passes a core makes while the other fills the flash cache they share. A
moving picture sent from the other core needs more of it than a still one:
eight 8-row slots (`band_rows: 8`, `ring_rows: 64`) held 30 Hz without a
band lost where six lost one in some 160,000.

A new frame takes effect whole, at the first band of the first refresh
drawn after its `COMMIT`; a refresh never shows parts of two frames. Until
a frame has committed the panel is black.

### Refresh rate

`refresh_mhz` (default 60000) is the graph's choice. The driver reads the
system clock and sets the sync divider, in steps of 1/256, to the nearest
rate; a frame of `width × height` active pixels is
`(2 × width + 61) × (height + 29)` sync cycles. It refuses to construct at
a rate whose pixel clock is above `pclk_max_khz` (default 18000) or an
eighth of the system clock, which is what the pixel state machine needs.

For 480 × 480 on a 150 MHz system clock:

| `refresh_mhz` | Achieved | Divider | Pixel clock | 16-row band | Budget, system cycles a pixel |
|---|---|---|---|---|---|
| 60000 | 59.98 Hz | 4 + 208/256 | 15.6 MHz | 524 µs | 10.9 |
| 45000 | 45.00 Hz | 6 + 106/256 | 11.7 MHz | 699 µs | 14.5 |
| 40000 | 40.01 Hz | 7 + 55/256 | 10.4 MHz | 786 µs | 16.3 |

The budget is the whole of one core over a refresh, for everything a pixel
costs: walking the records, coverage, compositing and the RGB565
conversion.

### A band that is not drawn in time

A band whose entry is still fill when the scan loads it is an underrun.
The panel shows `underrun_rgb565` (default black) on those rows for that
refresh, the `underruns` counter moves, and nothing else happens: sync, the
porches and the pixel clock do not move, and an underrun is never a fault.

The driver does not chase the scan. When the scan catches it, it resumes at
the first band it can still finish (two past the one being sent, and one
further for each band period a band has been costing), and the bands
between go out as fill. So a frame that costs more than the budget shows a
share of its bands every refresh, in step with the scan, instead of
falling a refresh behind.

Two things blank bands that the driver drew in time:

- **The start.** The list starts on its first entry with the second next,
  so the first two bands of the first refresh are fill. The driver's
  `underruns` leaves those two out.
- **A flash write.** The kernel holds interrupts for a flash erase or
  program, so it first returns every armed entry of every list to fill:
  the panel shows fill for the length of the write instead of a slot a
  refresh old. Afterwards the driver arms bands as before and the picture
  is whole within one refresh. The bands a write blanked are counted in
  `underruns`; while a write lasts longer than a refresh, the scan's
  position, and with it `refreshes`, `underruns` and the measured rate,
  stand still for the whole refreshes that pass.

### Heavy frames

What a frame costs depends on what it draws. Counted on a Cortex-M33 model
for a 480 × 480 surface drawn in bands of 16 rows, drawing and conversion
together, in instructions per surface pixel:

| Frame | Instructions a pixel |
|---|---|
| Black, or one opaque background | 7.7 to 8.2 |
| A background, a rounded rectangle and a line of glyphs | 9.0 |
| A translucent fill of the whole surface | 21.1 |
| 32 opaque rounded rectangles | 21.8 |
| A background and a filled disc across the surface (a path) | 28.5 |
| A background and 20 filled 48-pixel icons (path resources) | 30.3 |
| A background, 32 rounded rectangles, 32 borders and 400 glyphs | 42.6 |
| A background and 1,800 a8 glyphs | 50.5 |
| A background and an 8-pixel stroke of the disc | 102.7 |
| A background and the 20 icons stroked a pixel wide | 307.4 |
| A 160 × 160 RGB565 surface at three times its size, copied | 2.4 |
| The same surface, drawn | 31.0 |
| The same surface at a scale that is not a whole number | 173.5 |

Paths cost by their edges more than by their area, and a stroke costs
more again: it covers the union of its outline, so where the pieces of
its outline cross or lie on one another a pixel is covered once, and
finding that is a sweep of every row the outline reaches. On the same
model, with the default `path_bytes`, per pixel the path covers:

| Path | Instructions a covered pixel |
|---|---|
| A large fill (the disc) | 29 (18 with a whole band of cells) |
| A 48-pixel filled icon | about 200 |
| A large stroke (the 8-pixel ring) | about 1,670 (1,110 with a whole band of cells) |
| A 48-pixel icon stroked a pixel wide | about 5,200 |

A path is flattened again in every band, and every strip of `path_bytes`,
it crosses; a curve whose control points all miss the strip is not. So on
one core of the RP2350 a frame of 20 filled icons over a background,
about 7.0 million instructions, draws at about 14 refreshes a second, and
the same icons stroked, about 71 million, at about 1.4 (at one and a half
cycles an instruction, below): give a
picture of icons the band cache, which brings a refresh that shows it
again back to a few instructions a pixel. A shape as wide as the panel
draws faster with `path_bytes` holding a whole band (30,720 at 480
wide), since it is then flattened once a band.

A cycle is not an instruction: allow about one and a half cycles for each,
more for code running from flash with a cold cache. By that measure the
first two rows are inside the 40 Hz budget; a panel of cards and text is
not, on one core, and shows part of its bands each refresh.

On a Pico 2 W the cold cache is most of it. A background, one rounded
rectangle and 32 glyphs draw in 0.7 ms a 16-row band in the mean and 2 ms
where the text is, and show whole at 30 Hz, not at 40. Every band also costs the driver
and the kernel a visit, so 8-row bands draw the same frame dearer: at 30 Hz
they do not fit. Three params go with a drawn frame:

- `ring_rows`: enough slots past the first three to cover the bands that
  cost more than their time (six 16-row slots there).
- the module's `step_deadline_us`: one of its dearest bands past a
  millisecond (6000 there; the default 2000 ends the driver).
- the domain's `tick_us`: what one burst of drawing may take (8000 there).

### A picture at a whole-number scale

An RGB565 surface shown at a whole-number scale with its corner on a whole
pixel is copied to the panel, not drawn: a 160 × 160 picture on the 480 ×
480 panel is each texel three pixels each way. What the panel gets is
byte for byte what drawing it gives. There is nothing to turn on; the
driver finds the bands it can copy when a frame commits, or when the
surface changes its extent or format.

It goes band by band. Around the surface a band may show black, or the one
opaque colour a rectangle over the whole panel was filled with. A band
anything else is drawn in is drawn whole, and every band of the surface is
drawn when it is translucent, under a rounded clip, bilinear at a scale
above one, or shown with `dither` on.

So a picture alone fits a refresh that the same picture under a menu may
not. On the model above, a translucent menu over ten of the thirty bands
costs about 38 instructions a pixel in those ten: more than twice what a
30 Hz refresh leaves a band. Keep what is drawn over a moving picture off
the bands of the picture, or lower `refresh_mhz`.

A picture that does not divide the panel, 160 × 144 say, is stretched when
`draw` is not wired, and every pixel of it sampled. `surface_fit: whole`
shows it centred at three times its size instead, with a black border, and
copies it.

### The band cache

A picture that stays up for more than one refresh need not be drawn every
refresh. With `cache_bytes` set, from a picture's second refresh each band
the driver draws is also kept, as the RGB565 bytes it sent, encoded as runs
of one colour and literal pixels, while it fits; a kept band is copied into
its slot instead of being drawn, byte for byte what drawing it gives.
Encoding a band costs about what drawing it does, so the driver encodes in
the time the full ring leaves it, over as many refreshes as that takes, and
loses no band to it. A picture that is late without the cache, and one whose
ring leaves no such time (three slots never do) after 30 refreshes, is
encoded at once, which may cost it bands in that one refresh. A
`COMMIT`, or a new raster on `surface0`, drops every kept band, so a
picture's first refresh is always drawn, and a stream that commits a frame
every refresh keeps nothing and costs what it costs without a cache. A band
copied from a surface is not kept.

On the same Cortex-M33 model, the 480 × 480 panel of cards and text above
(43 instructions a pixel to draw) costs 3.9 a pixel from the cache, and
encoding it, once, 17.6. It keeps in 69,408 bytes of its 460,800 bytes of
RGB565; its largest band takes 3,112 bytes. `cache_bytes` holds a table of
four bytes a band and then the bands: one that does not hold a picture's
bands keeps the ones that fit, in scan order, and draws the rest.

Read it from the telemetry, or from the status line `status_s` turns on:

```text
[st7701s] measured_mhz=40006 refreshes=400 underruns=0 cached_bands=30 cache_used=69408 late_frames=0 render_us_per_band=… band_us=786
```

| Counter | Meaning |
|---|---|
| `refresh_mhz` | The rate the sync divider gives (telemetry). `measured_mhz` in the status line is the rate the scan ran at since the last line, from bands sent. |
| `refreshes` | Refreshes scanned. |
| `underruns` | Bands that went out as fill after the driver could have armed them. |
| `cached_bands`, `cache_used` | Bands of the picture shown that the cache holds, and the bytes they take (status line). |
| `late_frames` | Committed frames that waited more than one refresh to show. |
| `render_us_per_band` | The mean time the driver spent on a band over the last refresh, drawing and conversion. |

- `render_us_per_band` below `band_us` with `underruns` still: the content
  fits. The ratio is the share of its core the panel takes.
- `render_us_per_band` above `band_us`: the content does not fit. About
  `band_us / render_us_per_band` of the bands show each refresh and
  `underruns` rises by the rest, `refreshes × bands × (1 − share)`.
- `underruns` rising in bursts with `render_us_per_band` below `band_us`:
  something else held the driver's core for longer than the ring covers
  (about `ring_rows / band_rows − 2` band periods), or a flash write ran.

To fit a frame: give it a band cache if it stays up, lower `refresh_mhz`,
give the driver a core to itself,
draw fewer translucent and glyph-dense pixels, or keep text in glyph packs
the node image holds (`pack0` to `pack3`), which cost no resource memory
and no transfer.

### Memory

One heap block, sized by the params (`heap_per_param` in the manifest), and
the instance state:

| Part | Size | Default (480 × 480) |
|---|---|---|
| Ring | `ring_rows` × 960 | 46,080 |
| Scratch band | `band_rows` × 1,440 | 23,040 |
| Retained frames (two) | `frame_bytes` × 2 | 16,384 |
| Defined resources | `resource_bytes` | 16,384 |
| Read buffer | `record_bytes` | 1,024 |
| `surface0` (two buffers) | `surface_bytes` × 2 | 0 |
| Band cache | `cache_bytes` | 0 |
| Path cells | `path_bytes` | 7,680 |
| State | | about 6,400 |
| **Total** | | **about 117,100** |

The ring and scratch factors are for a row of 480 pixels, the widest the
driver takes. The smallest useful instance, bands of 8 rows with a ring of
24, two 4 KiB frames, every resource a `RES_REF` and path cells for one
row, takes 45,696 bytes of heap. The kernel keeps one table of 64 list entries for every scan list of
the node: a panel's bands (`height / band_rows`, at least three) must fit
what the table has free, or the scan fails to start and the log says so.

Path cells are the only memory a path costs beyond its resource bytes:
one `i32` a pixel of the rows a path is drawn through at a time. A path
is drawn as many rows at a time as `path_bytes` holds at the columns it
reaches, flattened again for each such strip, so the default's four rows
of a full-width path, or 40 rows of a 48-pixel icon, cost nothing in
memory whatever the path's size or its number of segments. A stroke
also keeps the outline segments that reach its strip, four `i32` each,
beside the rows, so it covers their union: where its outline overlaps
itself, at a sharp turn or where the path crosses itself, a pixel is
covered once. It takes as many columns at a time as leave room for 32
segments, which is as many as one row of it may meet; a row met by more
adds their coverage. `path_bytes` must hold one row of `width` and 129
cells (516 bytes).

A frame larger than `frame_bytes`, more defined resource bytes than
`resource_bytes`, or a record larger than `record_bytes` is a stream fault:
the driver logs it with the byte offset, keeps showing the retained frame,
and skips to the next `STREAM`.

### Pins

The PIO programs fix the shape of a layout; the params place it:

- 16 data pins in a row from `data0_pin`, one RGB565 pixel a pixel clock;
- `de_pin`, `vsync_pin`, `hsync_pin`, `pclk_pin` in a row, in that order;
- all 20 inside GPIO 0-31, or all inside GPIO 16-47: the driver sets the
  PIO blocks' GPIO base from them;
- `cs_pin`, `sck_pin`, `sda_pin` (the 9-bit register SPI), `rst_pin` and
  `bl_pin` (active low; 255 for no backlight pin) anywhere;
- `pio_sync` and `pio_data`: two different PIO blocks.

Anything else is refused at construction with the reason.

| | Waveshare RP2350-Touch-LCD-4 (the defaults) | A 30-pin RP2350A board with a wireless chip |
|---|---|---|
| Data | 24-39 | 2-17 |
| DE, VSYNC, HSYNC, PCLK | 20, 21, 22, 23 | 18, 19, 20, 21 |
| Register SPI: CS, SCK, SDA | 18, 2, 3 | 22, 26, 27 |
| Reset | 19 | 28 |
| Backlight | 40 | none (255) |
| GPIO base | 16 | 0 |

The backlight comes on when the scan starts. `mirror_x` (default 1)
reverses the panel's source scan direction.

### Placement and edges

Give the driver a `poll` domain on a core of its own (domain 1 on RP2350):
it then draws without regard to a tick.

```yaml
execution:
  domains:
    - name: main
    - name: scan
      exec: poll

modules:
  - name: app
    domain: main
  - name: st7701s
    domain: scan
    params:
      refresh_mhz: 40000

wiring:
  - from: app.draw
    to: st7701s.draw
```

In a `tick` domain the tick must be shorter than the scan takes over
`ring_rows − band_rows` rows (1,048 µs at the 60 Hz defaults), and the
domain's other modules must leave the core the time a refresh costs; on a
shared core that means a lower `refresh_mhz`.

The `draw` edge needs nothing stated: the port asks for the `transaction`
rate class, since a frame is a few kilobytes that arrive when the picture
changes. An edge into `surface0` on an RP target must state its class:
`VideoRaster` edges are `video` class unless told otherwise, and RP buffer
arenas host no `video`-class ring.

```yaml
wiring:
  - from: decoder.pixels
    to: st7701s.surface0
    rate: transaction
```

Set `surface_bytes` to the largest surface the input will carry, in its own
format (a 240 × 240 RGB565 picture: 115,200); the driver keeps two.

## Touch: the GT911 driver

`gt911` drives GT911 five-point capacitive touch controllers over I2C,
with configurable pin assignments. It selects the controller's I2C
address during the reset sequence, verifies the product ID, then binds an
event to the controller's interrupt line. On each interrupt it reads the
active touch points and writes one `TouchEvent` record per contact to its
`touch` output port (`InputEvent` content type).

Downstream interpretation (tap, gesture, UI navigation) is the consumer's
job; the driver reports contacts, not semantics. See
[input_gestures.md](input_gestures.md) for the interpretation layer.

## Declaring the surface

Fixed-function panels have a statically known viewport and input modality
set. The `panel_surface_traits` module emits one surface-traits record
describing the configured geometry, orientation and modalities, so an
application reacts to a buttoned panel the same way it reacts to a
browser window. A screenless device (display count zero) is described the
same way: the record then advertises an audio-only surface with physical
buttons.

## Design guidance

- Send a draw list where the content is drawn (interfaces, text, charts)
  and a raster where it is a picture; a draw list costs kilobytes where a
  framebuffer costs hundreds.
- Keep coordinate transform policy (rotation, mirroring, axis mapping)
  explicit in configuration rather than implicit in a consumer.
- Keep transport and backlight concerns inside the panel driver.
- Choose the refresh rate for the content: a rate the frame fits shows
  every band; a higher one shows fill.

## Related documentation

- [../architecture/av_capability_surface.md](../architecture/av_capability_surface.md) — the draw list and raster contracts, and their facts
- [../architecture/pipeline.md](../architecture/pipeline.md) — pipeline and channel model
- [../architecture/concurrency.md](../architecture/concurrency.md) — domains and cores
- [input_gestures.md](input_gestures.md) — turning input events into commands
- module READMEs under `modules/drivers/st7701s/` and `modules/drivers/gt911/`
