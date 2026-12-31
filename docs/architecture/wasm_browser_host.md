# WASM Browser Host

<!-- vocabulary-exempt-begin: a platform page: how the browser host realises the wasm runtime -->

The browser host runs the WASM platform target inside a browser tab.
The platform itself is host-agnostic ([wasm_platform.md](wasm_platform.md)); this doc is
normative only for browser hosts. It defines the host page that loads
a `.wasm` bundle and drives the kernel, the browser-specific host
imports above the kernel-uniform set, the catalogue of browser surface
modules, and the storage, audio, and lifecycle behaviour of the browser
embedding.

Everything host-side lives in `src/platform/wasm/host/`; the surface
modules live in `modules/platform/wasm/`, and the kernel's platform
providers (fs, storage, namespace, stream clock) in `src/platform/wasm/`.

---

## 1. Position in the architecture

```
Fluxor node graph (target-agnostic)
      |
      | AudioSample / VideoRaster / KeyEvents / PointerEvents / OctetStream / ...
      v
WASM kernel + modules (one .wasm bundle, per wasm_platform.md)
      |
      | kernel-uniform host imports (time, log, random, instantiate, invoke)
      | + browser-specific host imports (this doc §3)
      v
browser host page + shims (runtime.html, host_shims.js)
      |
      | WebAudio AudioWorklet / WebGPU / Canvas 2D / WebSocket / fetch / OPFS / DOM events
      v
browser platform APIs
```

Everything from the kernel up is binary-identical across hosts; only
the host layer changes.

---

## 2. Host page and bootstrap

Source: `src/platform/wasm/host/runtime.html`,
`src/platform/wasm/host/host_shims.js`,
`src/platform/wasm/host/fluxor-worker.js`.

`runtime.html` is the single generic shell. It:

1. fetches `scenario.json`, beside the page, to learn what to render,
   and composes a DOM layout from its `presentation:` block (canvas /
   player / terminal surfaces; [Display surfaces](#display-surfaces));
2. loads `fluxor.wasm` and instantiates it with the import object
   built by `host_shims.js`;
3. calls `kernel_init()`, then calls `kernel_step()` through the
   step pump (`fluxor.makePump`): bounded synchronous bursts that yield
   to the event loop between them, so a busy graph cannot starve the
   page's own event handling. When a step returns a sleep of 4 ms or
   more (the graph is idle under adaptive idle), the pump stops and
   waits on a timer for that long; input on the page (in a Worker, an
   `input` message) ends the wait at once. Host completions (a fetch, a
   decode, a GPU map) are read at the next step, within one deadline. A
   shorter sleep yields and steps again: a tick below the browser's
   timer clamp. The pump ends when the graph does: once every module has
   finished (`kernel_ended()`), or on a trap or a panic, nothing steps the
   kernel again and the page says why it stopped.

`host_shims.js` implements every `extern "C"` import the kernel
declares (the kernel-uniform set plus the browser capability imports
in §3) and the child-module syscall bridge that forwards
`env.channel_*` / `env.provider_*` imports of instantiated modules to
the kernel's exports. The invariant is one-to-one: every wasm-side
extern has a matching `host_*` shim entry, and a missing entry fails
instantiation with a `LinkError` naming the import.

A child module has its own linear memory, so the bridge copies every
span through kernel scratch and back, and zero-copy channel lends answer
`WRONG_MODE` across it ([wasm_platform.md §6](wasm_platform.md#6-host-import-surface)).

### Serving

`fluxor run` on a scenario with a `host:` block (a `kind: scenario` file,
or a graph's inline `scenario:` block), or on a wasm graph with no block,
which it serves at `/` on a free port, writes every file the browser
fetches into one document root, `target/scenarios/<name>/root` under the
scenario's project, and runs a graph on the build's process host that
serves it. Under each
`serve:` binding's `prefix` (the root itself for `/`; a `serve:` names a
wasm component) the root holds:

| File                   | Content                                                    |
|------------------------|------------------------------------------------------------|
| `index.html`           | `runtime.html` with `surface_runtime.js`, the overlay renderer and the application's static page and page colour inlined, or a link to the component's `host_page` |
| `fluxor.wasm`          | a link to the component's bundle, `target/wasm/<graph>.wasm` |
| `host_shims.js`        | the kernel's import surface and bindings                   |
| `fluxor-worker.js`     | the worker-mode script                                     |
| `gamepads.txt`         | how pads outside the standard layout number their parts; §4.11 |
| `scenario.json`        | the scenario name, bundle URL, playlist and `presentation:` |
| `fluxor-manifest.json` | with a `list:` binding: one `{ key, size, mtime, etag }` per listed file |
| `<path>/`              | each `list:` binding's directory, linked at its `path` (default `/api/list`) |

The shell, `surface_runtime.js`, the overlay renderer, `host_shims.js`,
`fluxor-worker.js` and `gamepads.txt` are read from
`target/wasm32-unknown-unknown/release/` in the scenario's project,
beside the kernel the bundle is made from. They are runtimes of
the wasm triple, published with `fluxor.wasm` at its epoch together with
`endpoint_runtime.js` and `browser_surface.css`: `fluxor sync` installs
the pinned copies there, and in Fluxor `make` builds them there with the
rest (`make firmware TARGET=wasm` builds the wasm kernel alone). A page
outside a scenario loads them from the same path, and serves
`gamepads.txt` beside `host_shims.js`: the page fetches it from there.

`surface_runtime.js` holds what every page with a display needs: the
surface-traits authority (`installSurfaceTraits`, §4.9), the mapping from
the page to a surface's pixels, and the hash an action goes by. The overlay
renderer (`browser_overlay_runtime.js`) uses it and is needed only by a
graph with a `presentation.shell`, so a page that loads both loads
`surface_runtime.js` first.

A manifest key is `<path>/<relpath>` without a leading `/`: the file's URL
relative to the page, so the kernel fetching a key, and the shell's
playlist, resolve it under whichever prefix serves the page. The shell
sets the document's base to that prefix, so `/viewer` and `/viewer/`
resolve alike. The playlist is the keys under the first `list:` binding's
path, so the server needs no listing handler. Two `serve:` bindings need
distinct prefixes, and nothing is placed through a linked directory: a
prefix or path that would land in one is refused.

The host graph targets the build's process host, takes the host net
provider from `platform: { net: {} }` and wires `web.net_in` and
`web.net_out` to it, one edge each way (each host's docs,
[host docs](../hosts/), show the whole graph):

```yaml
platform:
  net: {}
scheduler:
  accept_cycles: true              # the net_in/net_out pair is a 2-cycle
include:
  - stack: "@file_server"
    as: web
    params:
      port: 9876                   # the scenario's host.port
      root: /abs/path/target/scenarios/<name>/root
```

`@file_server` is a bound name ([stacks.md](stacks.md#bound-names)): the
project the scenario belongs to binds it to a stack, its own or a
published one, under `[uses.stacks]`; Fluxor ships no default. A stack fits when it
meets this interface:

| Item | Kind | Meaning |
|---|---|---|
| `port` | param, `integer` | TCP port to listen on |
| `root` | param, `string` | absolute path of a directory; a GET for `/p` serves `root/p`, following symbolic links; a path naming a directory serves its `index.html`; the content type comes from the extension (`.wasm` as `application/wasm`) |
| `net_in`, `net_out` | exports, `NetProto` | the connection to the platform `net` stack |

A provider may declare more params, each with a default, and more
exports. `fluxor run --print-synthesised` prints the host graph and writes
the root without a binding; `--validate-only` and a run expand the
include, so an unbound name is refused there, naming the line to add.

A workload package may carry a page and the file server it was emitted with.
A launch of one writes the same root in its own private directory, serves it
with the host graph above and prints the address
([workload-packages.md](../guides/workload-packages.md#pages)).

### Display surfaces

`presentation.surfaces` lists what the page shows. The entries of role
`display` are one display, laid over each other in the order they are
listed, the first at the bottom:

```yaml
presentation:
  surfaces:
    - id: picture              # another producer's canvas
      role: display
      module: picture_out
      surface_input: 0         # it shows where `shell` places raster input 0
    - id: shell                # over it, transparent where nothing is drawn
      role: display
      module: shell_out
modules:
  - name: picture_out
    type: wasm_browser_present
    surface: picture
  - name: shell_out
    type: wasm_browser_canvas
    surface: shell
```

- Each canvas sink (`wasm_browser_canvas`, `wasm_browser_present`,
  `wasm_browser_gpu`) says which surface is its own with its `surface`
  param, the surface's `id`. A page with one display needs neither.
- A surface has one picture. When a 2D sink and a GPU sink name the same one,
  the page shows whichever presented last. `draw_raster`'s `gpu` variant
  relies on this: its frames come from the GPU or from the processor
  ([displays.md](../guides/displays.md#drawing-on-a-gpu)).
- The lowest surface is opaque, and so is one with a `surface_input`. Any
  other keeps its alpha, so the page shows what is under it; the browser puts
  the canvases together and no pixel of one passes through another's producer.
  The alpha of `wasm_browser_canvas` is straight; that of the two GPU sinks is
  premultiplied.
- A surface with a `surface_input` shows only in the hole the picture above
  it left for that raster input. It is hidden until a frame places it, and
  again when a frame leaves it out. `draw_raster` with `placed` set draws
  such a picture and says where the holes are
  ([displays.md](../guides/displays.md#placed-surfaces)). The 2D sink takes
  those records on its `placement` port (§4.2), and a frame that
  `wasm_browser_present` shows brings its own (§4.4). The page cuts the part
  they name to the surface's canvas, then moves, scales and clips the canvas to
  match (`createDisplayStack` in `host_shims.js`). A surface without a
  `surface_input` fills the display.
- The top surface takes the pointer, carries the accessibility mirror, and
  is the one the surface traits measure. A `fullscreen` host action (§4.8)
  shows the whole display.

Every entry may turn off what a display surface does besides showing its
picture. Each is on unless the entry says `false`:

| Key | What it does |
|---|---|
| `tap_button` | a press sends a BUTTON byte each way to `wasm_browser_button` |
| `sound_note` | a note over the surface while the browser is holding the sound back (§6) |

`fluxor build` refuses a surface whose sink does not name it when there are
several, a `surface_input` on the top surface or used twice, and an option
that is not a boolean. A key it does not know, in an entry or in
`presentation` itself, is refused too.

### The static page

`presentation.static_page` names an HTML file beside the graph: the
application's own page, shown until its graph draws and again once the
graph has stopped. It is HTML, CSS and pictures and runs no script.

```yaml
presentation:
  static_page: page.html
```

`fluxor run`, and the build of a package, fold the stylesheets, pictures and
fonts it names into the one document, 4 MiB at most, and refuse a script, an
event handler attribute, a frame, `@import`, and a file that is not beside
it: the page is shown whether or not anything can be fetched. A package
carries the folded page in its graph. The shell shows it in a sandboxed
frame.

The host fills in the facts the page marks and leaves the rest of it alone.
Style does the rest:

| In the page | Holds |
|---|---|
| `<html data-fluxor-state>` | `loading` while the bundle downloads, `starting` until the first frame, `stopped` |
| `--fluxor-loaded` on `<html>` | the part of the bundle downloaded, 0 to 1; 0 when the size is not known |
| `data-fluxor="loaded"` | the bytes downloaded, as text (`2.4 MB`) |
| `data-fluxor="total"` | the bytes there are; empty when the server gave no size, or compressed the body itself |
| `data-fluxor="progress"` | a `<progress>`, moved; with no size known it shows that something is going on |
| `data-fluxor="reason"` | why the graph stopped |

The page goes with the first frame the user can see: one of the top
surface, or of a surface with no `surface_input`. A graph stops when its
last module finishes, on a trap or a panic, or when its bundle cannot be
fetched; the first reason is the one shown.

### The page's colour

`presentation.page_color` is the colour of the page behind and around the
display: what shows where the application draws nothing, and under a static
page that paints no background of its own.

```yaml
presentation:
  page_color: "#0f1410"
```

It is one opaque colour, `#rrggbb`, in quotes: YAML takes a bare `#` for a
comment. `fluxor build` refuses anything else, a translucent colour among
them. Without the key the page has the host's own near-black (`--bg-canvas`
in `runtime.html`).

The key is the browser's alone. A native window and a panel show nothing of a
page: their picture is the size of the display, and a build for one checks
the key and does nothing with it. A component with a `host_page` reads the
key from `scenario.json` and applies it itself.

**Why it is there.** Since iOS 26, Safari and the web apps it installs blur
the top of a page under the status bar, some way into the page itself. They
leave the blur out where WebKit finds a colour to paint the bar with, and a
page has a say in that only through its boxes. `theme-color` is not read.
WebKit's rule (`LocalFrameView::fixedContainerEdges` and
`_shouldHideTopScrollPocket`, read at `b9c1028b0d79`) is:

- It looks at one point, 4 pixels down in the middle of the page, and goes up
  from what lies there to the first `position: fixed` or `sticky` box. With
  no such box there is no colour and the blur stays: the background of `html`
  or `body` alone does not do.
- The box is at least 0.9 of the page's width, and at most 1.05 of its height.
- The colour is the box's `background-color`. Each box on the way up that is
  as wide and has a background has to have the same one: with two colours, or
  a `backdrop-filter`, WebKit samples pixels or falls back to the page's
  background.
- The first colour found for a box the size of the page is kept, so a colour
  that comes later changes nothing.

So the shell puts the colour on everything WebKit meets there: the container
of the display surfaces (`#surfaces`), which is fixed and fills the page, the
holder of a layered display inside it, and the static page's frame, with
`html` and `body` behind them. `fluxor` writes it into `index.html`, which has
it from the first paint. The layered surfaces themselves stay transparent. The
debug log, which is fixed and narrow, stays right of the middle and below the
safe area. A change to the shell has to leave all of that so; the page colour
e2e applies the rule to the page in Chromium.

Do not add `apple-mobile-web-app-status-bar-style: black-translucent`: the page
then runs under the status bar, and installed apps that have it are reported
to stay blurred whatever their boxes are.

### Worker mode

With `#worker` in the page URL (or a `worker` query parameter, where the
server answers a path with a query), the kernel runs off the main thread:
`fluxor-worker.js` loads `host_shims.js` inside a Web Worker (with a
minimal `window` / `document` stub) and runs `kernel_init` plus the
`kernel_step` pump there. The page keeps the `AudioContext` and input capture;
each display surface's canvases are transferred to the worker as
`OffscreenCanvas`es, so WebGPU present and the 2D canvas sink (§4.2) paint
worker-side. A canvas is painted in 2D or by the GPU, never both, so each
surface has two, and the worker posts the page which to show, once its
picture is on it. It also posts where a picture places the surfaces under
it, naming the canvas the picture is on. The page keeps what it is told of a
canvas it does not show, and applies it as it shows that canvas, so a
surface changes canvas and moves what is under it in one task.

A picture painted in the worker does not reach the screen through the page,
though, and nothing ties the two together. The worker posts the places as it
paints the picture. The browser takes the picture from the worker when it is
ready to, usually by the worker's next refresh, and a busy worker or a busy
browser puts that off. So while a picture and the surfaces under it move, those
surfaces can lie beside their holes: for a refresh or so as a rule, for longer
on a busy machine, and there is no number of refreshes that it stays within.
They are in their holes again once the browser has caught up, and a picture that
rests lies exactly over them. With the kernel on the page's own thread both
change in one task, so a graph whose surfaces should not be seen beside their
holes as they move runs there.

The accessibility mirror (§4.8) is DOM and stays on the page: the worker posts
it each checked batch. PCM crosses to the page by `postMessage`, and the
page pushes the live audio-clock lead back to the worker on a ~10 ms timer
so the audio-paced sink keeps draining as the clock advances. This keeps a
CPU-bound core from monopolising the page: audio scheduling, GPU promise
completion, presentation, and input stay live on the main thread.

Input is captured on the page in either mode, into one queue per input
class (`__fluxor_<class>_queue`: keyboard, pointer, button, gamepad, action,
surface traits, and the mirror's text edits and accessibility actions), and
each is drained by its module's `host_*_pop` import where the kernel steps. In worker mode the page posts every
non-empty queue to the worker in one `input` message on a ~16 ms timer
(`postInputBatch` in `host_shims.js`), and the worker appends the records
to its own queues in the order they were captured. What a hidden page lets
go of (§4.9, §4.11) goes in a batch posted as it is hidden. A rumble command
goes the other way, in a `gamepad-rumble` message: a worker has no Gamepad
API.

A graph need not hold the module that drains a class, so every queue has a
cap, on the page and in the worker: past it a queue loses its oldest
records. The keyboard's loses its key labels (§4.9) first, so a label never
costs a key. The kernel-side sources lose nothing they have taken: a record
the output channel refuses is held and written first on the next step.

---

## 3. Browser-specific host imports

Source: extern declarations in `src/platform/wasm/*.rs` (the kernel's
platform providers) and `modules/platform/wasm/*/mod.rs` (each surface
module's own), implementations in `src/platform/wasm/host/host_shims.js`.

In addition to the kernel-uniform imports ([wasm_platform.md §6](wasm_platform.md#6-host-import-surface)), the
browser host provides one import group per capability: a surface
module's host binding, which only that module imports. Adding a
capability is one module with one extern block plus one binding.

```text
// Every canvas sink: the display surface its `surface` param names, asked
// for before its first frame. 0, or NOT_FOUND for one the page has not.
host_display_surface(id, id_len) -> i32

// Raster present (wasm_browser_canvas): one region of a frame, as pixels
// and a rectangle. format 0 = RGB565, 1 = RGBA8; flags 1 = the region opens
// a frame, 2 = it completes one.
host_canvas_present(ptr, len, width: u32, height: u32, format: u32,
                    x: u32, y: u32, surface_w: u32, surface_h: u32, flags: u32)
// The surfaces under the frame in progress, bottom to top: whole
// VideoPlacement records, which the module has checked.
host_canvas_layers(records, len)

// GPU-resident present (wasm_browser_present, §4.4): one video_scanout frame
// record, copied on the page device from the texture its lease names, and
// behind it the VideoPlacement records it brings, which the module has checked.
// Answers a DISPOSITION_*: 1 presented, 3 dropped, 4 refused; or 0 for a frame
// with a time, which waits for its refresh.
host_present_frame(frame, frame_len, width: u32, height: u32) -> i32
host_present_settled(lease) -> i32   // the next frame done waiting: its lease (u64)
                                     // and DISPOSITION_*; 0 when there is none
host_present_epoch() -> u32     // advances when the endpoint's configuration ends

// Realtime audio sink (AudioWorklet ring).
host_audio_play(ptr, len, sample_rate: u32, channels: u32)
host_audio_ready() -> i32       // renderer can consume PCM now
host_audio_lead_us() -> u64     // sound the ring still has to play, now

// Audio-clock StreamTime snapshot (24-byte record); 1 once started, else 0.
host_stream_time(out) -> i32

// Input event queues, one pop import per source class.
host_keyboard_pop(buf, len) -> i32         // KeyEvents records
host_pointer_pop(buf, len) -> i32          // PointerEvents records
host_gamepad_pop(buf, len) -> i32          // GamepadEvents records
host_gamepad_rumble(gamepad_id: u32, effect_kind: u32, duration_ms: u32,
                    strong: u32, weak: u32) // one CMD_RUMBLE, for the page; §4.11
host_button_pop(buf, len) -> i32           // debounced button bytes
host_action_pop(buf, len) -> i32           // FNV-hashed action records
host_surface_traits_pop(buf, len) -> i32   // SurfaceTraits records

// Accessibility mirror and its text field (§4.8).
host_a11y_open(tree_wired: u32)            // mirror a tree, or text only
host_a11y_stage(ptr, len)                  // one checked tree record
host_a11y_commit(apply: u32)               // apply the staged batch, or drop it
host_a11y_action_pop(buf, len) -> i32      // AccessibilityActions records
host_a11y_text_pop(buf, len) -> i32        // text edits, by field

// WebSocket transport (byte tunnel).
host_ws_open(url_ptr, url_len) -> i32      // handle; opens asynchronously
host_ws_send(handle, data, len) -> i32     // bytes accepted (0 until open)
host_ws_recv(handle, buf, len) -> i32      // bytes; 0 none; -107 ended

// Addressed WebSocket links (§4.5): message boundaries and opcodes kept,
// link events reported rather than inferred.
host_ws_link_open(origin, origin_len, path, path_len) -> i32
host_ws_link_event(handle) -> i32          // 0, or (kind << 16) | code
host_ws_link_send(handle, opcode, data, len) -> i32
host_ws_link_next(handle) -> i32           // -1, or (opcode << 24) | remaining
host_ws_link_recv(handle, buf, len) -> i32 // bytes of the oldest message
host_ws_link_close(handle, code) -> i32    // 0 = let go of an ended link

// HTTP exchange (§4.6): one fetch() per request, status and head kept.
host_http_open(method, method_len, origin, origin_len, path, path_len,
               headers, headers_len, body, body_len) -> i32
host_http_status(handle) -> i32            // -3 pending, -2 failed, else code
host_http_head(handle, buf, len) -> i32    // CRLF field lines, whole or -2
host_http_recv(handle, buf, len) -> i32    // bytes; 0 pending; -1 end; -2 failed
host_http_close(handle) -> i32

// HTTP fetch transport. Backs the `host_browser_fetch` channel source
// and the wasm FS provider (§5).
host_fetch_open(url_ptr, url_len) -> i32
host_fetch_recv(handle, buf, len) -> i32
host_fetch_size(handle) -> i32             // four-state, see below
host_fetch_total(handle, out) -> i32       // the same length as a u64: 8 once written
host_fetch_write(handle, buf, len) -> i32  // stage bytes; published as one file at close
host_fetch_close(handle) -> i32

// storage.object provider (§5).
host_object_head / host_object_range_open / host_object_recv /
host_object_close / host_object_put / host_object_delete

// storage.namespace provider (§5).
host_ns_stat / host_ns_list

// Image decode (createImageBitmap + OffscreenCanvas): the
// wasm_browser_image_codec and wasm_browser_image_decode, the image_decode
// provider.
host_image_decode_open / host_image_decode_object /
host_image_decode_size / host_image_decode_recv /
host_image_decode_close
host_image_request_open / host_image_request_push /   // the codec's
host_image_request_decode / host_image_request_extent // exchange half

// Generic GPU surfaces (§4.4). One adapter and one device serve them all.
host_gpu_raster_*                          // pipelines, buffers, passes, draw, frame
host_gpu_service_*                         // the GPU contract's device half

// Camera capture and decoded-scan display.
host_camera_frame(buf, len) -> i32         // [w:u16][h:u16][luma w*h] frames
host_scan_result(ptr, len)

// Shared-surface capture (§4.7): RGB565 pixels into buf and the frame's
// width and height into extent; pixel bytes written, 0 none yet, negative =
// ended.
host_display_frame(buf, len, extent) -> i32

// Kernel-log scrollback widget.
host_terminal_emit(ptr, len)
```

URLs handed to the fetch imports resolve relative to the page origin;
the `asset://` scheme is served from the bundle's baked-in asset
section without a network request.

`host_fetch_size` is a four-state code. The wasm FS provider
(`src/platform/wasm/fs.rs`) translates it into `FS_STAT` semantics,
which in turn drives length-aware HTTP serving:

| Return | Meaning                                                  | FS_STAT  | HTTP commits |
|--------|----------------------------------------------------------|----------|--------------|
| `>= 0` | Content-Length received                                  | `OK`     | `200 OK` with `Content-Length`          |
| `-1`   | Headers received, no Content-Length (chunked / unknown)  | `UNKNOWN_OP` | streaming `200 OK` (body ends on close) |
| `-2`   | Hard failure — `fetch()` rejected or response not OK     | `NO_DEVICE` | `502 Bad Gateway`                       |
| `-3`   | Headers not yet received (`fetch()` promise unresolved)  | `RETRY` | keep polling; never commit on this state |

The four-way split lets an HTTP server wait for an outcome before
committing a response code, so a slow `fetch()` failure surfaces as
`502` rather than a truncated `200 OK`.

---

## 4. Surface module catalogue

Each browser surface is a module like any other: a manifest and a
`mod.rs` under `modules/platform/wasm/<name>/`, built as a wasm32 payload
and placed by the graph. The kernel instantiates it through its module
host; its `extern "C" host_*` imports are its host binding, registered in
`host_shims.js` under the module's name (`bindings`), and the module
bridge gives the module exactly that binding, bound to the module's own
memory. A module importing a function outside its binding is refused at
instantiation. A surface whose JavaScript ships outside `host_shims.js`
registers its binding with `FluxorHostExt.register(name, factory)`.

Input sources (one per class, per [input_capability_surface.md](input_capability_surface.md)):

| Module | Output port → content type | Notes |
|--------|----------------------------|-------|
| `wasm_browser_keyboard` | `events` → `KeyEvents` | DOM `KeyboardEvent` → 8-byte key records, and what each key prints; §4.9 |
| `wasm_browser_pointer`  | `events` → `PointerEvents` | mouse / touch / stylus, unified, the wheel, and pointer capture; §4.9 |
| `wasm_browser_gamepad`  | `events` → `GamepadEvents`; optional `feedback` in (`GamepadEvents`) | Gamepad API state, and rumble back to the pad; §4.11 |
| `wasm_browser_button`   | `raw` → `OctetStream` | debounced tap transitions on the player surface |
| `wasm_browser_action`   | `commands` → `FmpMessage` | overlay controls → FNV-hashed semantic commands |
| `wasm_browser_surface_traits` | `events` → `SurfaceTraits` | viewport / device-pixel-ratio / modality / audio-config authority, and the sound, safe area and host actions; §4.9 |
| `wasm_browser_accessibility` | `tree` in (`AccessibilityTree`), `actions` out (`AccessibilityActions`), `text` out (`TextEvents`) | the DOM mirror of a drawn UI and its text field; §4.8 |

Media, transport, and diagnostics:

| Module | Ports | Notes |
|--------|-------|-------|
| `wasm_browser_audio`    | `audio` in (`AudioSample`) | §4.1 |
| `wasm_browser_canvas`   | `pixels` in (`VideoRaster`); optional `placement` in (`VideoPlacement`) | §4.2 |
| `wasm_browser_image_codec` | `encoded` in (`OctetStream`) → `pixels` out (`VideoRaster`); `request_in` (`ExchangeRequest`) → `response_out` (`ExchangeResponse`) | §4.3 |
| `wasm_browser_gpu`      | `commands` in (`OctetStream`); params `width`, `height` (default 800 × 600), `surface` | §4.4 |
| `wasm_browser_compute`  | `commands` in (`GpuCommand`), `outcomes` out (`GpuOutcome`); optional `scanout` out (`VideoScanout`) and `scanout_outcomes` in (`VideoScanoutOutcome`); params `resident_mb` (default 128), `staging_kb` (default 8192) | one for each client; §4.4 |
| `wasm_browser_present`  | `frames` in (`VideoScanout`), `outcomes` out (`VideoScanoutOutcome`); params `width`, `height`, `extent`, `surface` | the GPU-resident display sink; §4.4 |
| `wasm_browser_websocket`| `tx` in / `rx` out (`OctetStream`) | §4.5 |
| `wasm_browser_ws`       | `open_in` in, `ws_in` in (`WsFrame`), `ws_out` out (`WsFrame`), `event_out` out | §4.5 |
| `host_browser_fetch`    | `bytes` out (`OctetStream`); optional `progress` out (`TransferProgress`) | §4.6 |
| `wasm_browser_http`     | `request_in` in (`ExchangeRequest`), `response_out` out (`ExchangeResponse`) | §4.6 |
| `wasm_browser_image_decode` | none; provides `image_decode` | decodes a byte range of an object to pixels at the caller's size, through the browser's decoder |
| `wasm_browser_camera`   | `frames` out (`OctetStream`) | luma frames from `getUserMedia`, for a downstream decoder |
| `wasm_browser_display_capture` | `pixels` out (`VideoRaster`) | RGB565 frames of a surface the person chose to share, from `getDisplayMedia`; §4.7 |
| `wasm_browser_scan_out` | `result` in (`OctetStream`) | surfaces a decoded byte result (e.g. a scanned token) in the page |
| `wasm_browser_navigate` | `requests` in (`FmpMessage`, accepts `navigate`) | follows a navigation request on the page; §4.10 |
| `wasm_browser_terminal` | none | drains the kernel log ring (`LOG_RING_DRAIN`) into a DOM scrollback via `host_terminal_emit`; the wasm analogue of UART logging |

### 4.1 `wasm_browser_audio` — AudioWorklet PCM sink

Source: `modules/platform/wasm/wasm_browser_audio/mod.rs`; scheduler in `host_shims.js`.

Params: `sample_rate` (u32, required), `channels` (u8, default 1),
`lead_ms` (u8, default 120).

The shim registers a `pcm-ring` `AudioWorkletProcessor` that maintains
a ring of PCM frames and reads one quantum per `process()` call; on
underrun it emits silence and freezes its read cursor so content and
any frame cursor stay synchronised. Where the sound breaks off, comes
back, or skips what an overfull ring dropped, the step is eased over
5 ms: a gap is not also a click.

The module forwards signed-16-bit PCM blocks via `host_audio_play` as
they come, but only until the ring holds about `lead_ms` of audio, then
holds — leaving PCM in the input channel so backpressure propagates
upstream and the whole pipeline is paced by the audio clock.
`host_audio_ready` gates pre-unlock delivery, and `host_audio_lead_us`
is the sound the ring still has to play. The ring reports what it has
played only every ~21 ms, and a busy page reads that late, so the shim
reckons on from the last report by the `AudioContext`'s own clock: the
lead and the played-frame clock below are right whenever they are read.

In a non-secure context (plain-HTTP LAN address), where the
AudioWorklet API is unavailable, the shim falls back to a
`ScriptProcessorNode` driving the same ring, preserving the identical
clock-locked contract.

The sink declares `capabilities = ["audio.sample",
"presentation.clock"]`; the wasm StreamTime provider
(`src/platform/wasm/stream_time.rs`) exposes the played-frame clock
through `provider_query(-1, STREAM_TIME)` — a unit is one sample frame at
the playback rate, as on every audio sink — so producers and presenters
share one authoritative A/V clock exactly as with the process host's and
rp2350's audio sinks.

### 4.2 `wasm_browser_canvas` — raster sink

Source: `modules/platform/wasm/wasm_browser_canvas/mod.rs`.

Params: `width` (u16, required), `height` (u16, required): the largest
surface the canvas accepts, which sizes its buffer. The stream states
its own surface. Every record on `pixels` is the region header of the
`VideoRaster` contract
(`crates/fluxor-abi/src/contracts/video_raster.rs`, 20 bytes) and that
region's pixels, in RGB565 or RGBA8 as the header says; there is no
headerless form. The alpha is straight. It is used on a surface laid over
another ([Display surfaces](#display-surfaces)), and ignored on the lowest. The canvas element takes the
extent of the surface in the stream.

The header has one definition. The module reads and checks it and hands
the shim plain pixels and a rectangle; no host file parses or writes
it.

- A frame's regions are staged and painted together at the region
  flagged `LAST`, so a frame of several regions appears whole.
- A frame whose regions carry `DAMAGE` changes only those rectangles;
  the rest of the canvas keeps its picture. A frame without it tiles
  the whole surface top to bottom (one region is the common case).
- A record the contract refuses (a region outside its surface, an
  unknown format or flag, a surface past `width` × `height`, a broken
  tiling, a surface change inside a frame) is counted and skipped. The
  frame it belonged to is abandoned, the canvas keeps what it last
  showed, and the stream is scanned forward for the next header of the
  surface in use.

`surface` names the display surface the canvas is on. The optional
`placement` port takes the `VideoPlacement` records of a picture with
surfaces under it (`crates/fluxor-abi/src/contracts/video_placement.rs`):
one set ahead of each frame on `pixels`, saying where each surface shows.
The module takes a frame's set as the frame's last region arrives, checks the
records, and hands them over with the frame, so the picture and what is under
it move together, or nearly so in [worker mode](#worker-mode). It does not wait
for a set: the producer writes each before the frame it belongs to, and a frame
that finds none is shown over the surfaces as they are. After a frame it
refused, the module takes the newest set that has come. A set with a record the
contract refuses places nothing; it is counted and logged.

The port declares the facts `formats = [rgb565, rgba8]` and
`regions = [damage, bands]`, so a producer that declares what it sends
is checked against them when the graph is composed. The shim converts
to RGBA in JS and paints with Canvas 2D `putImageData`. The module
declares `capabilities = ["video.raster", "display.scanout",
"presentation.clock"]`.

### 4.3 `wasm_browser_image_codec` — encoded image → pixels

Source: `modules/platform/wasm/wasm_browser_image_codec/mod.rs` (ports),
`serve.rs` (exchange).

The browser's decoder (`createImageBitmap` plus an `OffscreenCanvas`)
behind two surfaces; a graph wires either or both.

- **Ports.** `encoded` bytes in, `VideoRaster` out. Each image goes out
  as one region record covering the whole `width` × `height` surface in
  RGB565; the module writes the header. `width` and `height` must be set
  when the ports are wired.
- **Exchange.** A provider on `request_in` / `response_out`. A request
  is a `CALL` with verb 0, its body one encoded image and its
  `content-type` the image's type; the target is not read. The answer
  is one `VideoRaster` record at the image's natural size, typed
  `video_raster::MEDIA_TYPE`, in the format the request's `accept`
  names (`rgba8` or `rgb565`; `rgba8` when it names none). Outcomes:
  `REFUSED` for a type the page does not decode (PNG, JPEG, GIF, WebP,
  BMP, AVIF are taken; a request naming no type is refused rather than
  sniffed), for an `accept` naming no format it writes, and for an op
  other than `CALL`; `TOO_LARGE` for a body past `max_bytes`, a
  picture past `max_pixels` or a side past 65 535; `FAILED` for bytes
  that do not decode; `BUSY` when eight exchanges are already in
  hand. Bodies go to the page as they arrive, under request credit a
  64 KiB window at a time, so no image is held in wasm memory and the
  exchanges decode concurrently, each answered when done. The pixel cap
  bounds what crosses the edge; the browser has already decoded a
  picture it then refuses.

Params: `width`, `height`, `max_bytes` (default 16 MiB, both halves),
`max_pixels` (default 4096 × 4096).

### 4.4 `wasm_browser_gpu` / `wasm_browser_compute` — generic GPU surfaces

Source: `modules/platform/wasm/wasm_browser_gpu/mod.rs`, `modules/platform/wasm/wasm_browser_compute/mod.rs`.

Backend-agnostic GPU drivers. Neither holds application knowledge: no
shaders, no vertex or pixel semantics. The application ships its
shaders as data and describes the work as a command stream.

- **Raster** (`wasm_browser_gpu`, `capabilities = ["gpu.render",
  "display.scanout"]`) → `host_gpu_raster_*`: app-supplied render
  pipelines (WGSL), vertex / index / uniform buffers (single-shot or
  streamed), draw calls, and frame lifecycle, presenting to a canvas.
  The command byte layout is documented in the module doc-comment in
  `modules/platform/wasm/wasm_browser_gpu/mod.rs`. Present timing is the application's
  decision — pace it on the audio `STREAM_TIME` clock for A/V sync.
- **Contract** (`wasm_browser_compute`, `capabilities =
  ["gpu.compute", "gpu.render"]`) → `host_gpu_service_*`: the generic
  GPU contract ([gpu_contract.md](gpu_contract.md)) — program packs,
  buffers, textures and bounded views, compute and raster pipelines,
  dependency-ordered submissions, fences, structured outcomes,
  readback and device reset. Validation, handles, sealing, residency,
  output commit and epochs are the shared cores; the JavaScript half
  owns device objects and nothing else.

A contract provider serves one client. A page with several clients has a
`wasm_browser_compute` for each, with its own `resident_mb` and `staging_kb`
([gpu_contract.md](gpu_contract.md#13-budgets)) and, where the client shows
something, its own `wasm_browser_present`
([gpu_contract.md](gpu_contract.md#15-composition) has a graph of two). The
page keeps the device objects of each instance apart and ends them with it.
Each instance takes about 1 MB of the page's memory for its buffers and tables,
beside what any module's instance takes.

All of them draw from **one adapter and one device** for the whole page.
WebGPU resources belong to the device that created them, so a second
device would be a disjoint resource world: a buffer a compute shader
wrote could not be bound as raster geometry without a CPU round trip at
every hand-off. Sharing a device does not merge the surfaces'
capabilities or oblige any to own a swapchain — it only makes the
hand-off expressible.

Sharing a device also shares its end. When the device is lost, every surface
on the page sees the same loss: each contract provider reports it as a new
epoch and asks for a successor, waiting between attempts when the browser gives
none ([gpu_contract.md](gpu_contract.md#14-faults-and-recovery)); the raster
surface initialises again, and refuses commands naming pipelines, targets or
buffers until the app sends them again. A contract reset is not a loss: it ends
the objects of the provider that was asked, and the device and every other
surface go on.

- **Present** (`wasm_browser_present`, `capabilities = ["video.scanout",
  "display.scanout"]`, `transfer = "device_copy"`): the display sink of the
  contract's presentation hand-off. When `wasm_browser_compute` has its
  `scanout` ports wired to this sink, it advertises
  `FEATURE_PRESENT_HANDOFF`. It forwards each export once its render has
  completed, and lodges the frame's lease with the page
  (`host_gpu_service_lease`). The sink resolves the lease there, among those of
  the provider the frame names, and copies the leased texture into its WebGPU
  canvas on the same device: no pixel reaches CPU-visible memory, and
  completion means queued. Each frame gets one outcome back. The provider then
  drops the lease and lets the storage go. A device loss ends every lease and
  advances the sink's generation; a contract reset ends the leases of its own
  provider and leaves the generation as it is.

  The canvas is `width` by `height`, and a frame of another extent is answered
  stale. With `extent: frame` those are the largest extent instead, and the
  canvas takes each frame's own, as the 2D sink's does.

  A frame may say where the page's other display surfaces show through its
  picture: `VideoPlacement` records follow its own record, one set of up to 720
  bytes. The module checks them and hands them to the page with the frame, and
  the page moves those surfaces as it shows it; [worker mode](#worker-mode) says
  how near the two come there. A frame that is answered stale,
  dropped or refused moves none, one that waits for its time keeps its set until
  then, and one that brings no set leaves them where they are. A set with a
  record the contract refuses places nothing; it is counted and logged. A record
  that is no frame is passed over with as many bytes behind it as it says its set
  has, and is counted and logged as well.

  A page learns of a lost device only when the browser reports it, so the last
  frames given to that device may be answered presented and never show, and yet
  have moved the surfaces under them. The next picture puts those in its holes.

  The canvas takes a frame's extent before it has a texture to copy to, and a
  change of extent empties it. If the browser then gives no texture, the frame is
  answered dropped and the canvas stays empty until the next one. The producer
  whose newest frame that was sends it again, as `draw_raster` does: once, and
  after that it draws on the processor.

  A frame that names a time (in the kernel's microseconds) waits on the page,
  up to four at once, and is copied in the animation frame callback of its
  refresh, whatever the module graph is doing then. That is the refresh that
  comes as long after its time as those of the frames before it did, so frames
  evenly timed stand equally long although neither clock is exact: a frame
  stands a refresh longer or shorter only when the drift between the two has
  added up to one. A frame overtaken by a later one is dropped. A hidden page
  has no refreshes, so its frames wait until it is seen again. A frame without
  a time is shown at once.

The browser backend is WebGPU. The compute surface's contract is the
same one the native (the host's GPU provider) and replay (`gpu_replay`)
providers implement, so a graph wired to it runs unchanged on any of
them, shipping the program pack the target accepts. Application-specific
GPU pipelines (a console rasteriser, a scientific kernel) are
applications that consume these surfaces; they live out of tree.

### 4.5 WebSocket modules

Source: `modules/platform/wasm/wasm_browser_websocket/mod.rs`.

`wasm_browser_websocket` is a bidirectional raw byte transport:
`tx` / `rx` `OctetStream` ports, `url` param, backed by
`host_ws_open` / `host_ws_send` / `host_ws_recv`. Each direction owns
a fixed-size retry buffer, so no bytes are dropped under backpressure:
an unsent tail drains before new input is pulled. The handle opens
asynchronously; neither direction progresses until the handshake
completes. A socket that cannot be opened, is refused, fails or closes
ends the stream: every message it received is delivered first, then the
module's step fails with the host's answer and the graph's fault policy
decides whether it reconnects. Stream-surface semantics live in modules layered above it,
the same way `tls` wraps `net_proto` byte streams. It is not a
remote-channel transport: a remote channel needs a session with a
beginning, an end and an authenticated peer, which a raw byte stream
does not carry.

`wasm_browser_ws` (`modules/platform/wasm/wasm_browser_ws/mod.rs`) is the addressed
connector: the same four ports, records and link count
(`ws_control::WS_LINKS`) a socket-backed WebSocket connector offers, so
a consumer holding several links moves between the two by wiring
alone. `open_in` carries `ws_control` open records (which link, which
path), `ws_in` / `ws_out` carry `WsFrame` envelopes whose `conn` field
is the link index, and `event_out` carries `ws_control` events: a link
opened, ended with a close code, or never opened. A path names the
resource; the `origin` param names where (empty means the page's
origin over `ws:` or `wss:` to match how the page was served), and a
path carrying its own scheme or host is answered FAILED. A browser
sends and receives whole messages, so fragments arriving on `ws_in`
are assembled until their final frame and sent as one, and a received
message longer than one envelope leaves as fragments whose last
carries `fin`. Backed by `host_ws_link_*`, which keeps message
boundaries and opcodes and reports a close only after every message
that preceded it has been taken.

### 4.6 `host_browser_fetch` — HTTP fetch source

Source: `modules/platform/wasm/host_browser_fetch/mod.rs`.

Streams one URL's response body into a `bytes` output port via
`host_fetch_open` / `host_fetch_recv`. The `host_*` prefix marks it as
a host-provided capability in the same family as a process host's
modules. One in-flight request per module instance; for parallel
fetches, instantiate one module per URL. The end of the body ends the
stream (HUP); a request that cannot be made or fails (refused, an HTTP
error, a body cut short) ends it in error after every byte that did
arrive. The module finishes either way.

The optional `progress` port carries `TransferProgress` records
(`crates/fluxor-abi/src/contracts/transfer.rs`): the bytes handed on so
far, and the size of the body when the response gave one. The first goes
out once the response has answered and the last after the last byte, saying
whether the body came whole; those between are dropped when the reader has
no room. A body the browser inflates has no size: the header states the
bytes sent.

`wasm_browser_http` (`modules/platform/wasm/wasm_browser_http/mod.rs`) is the browser as an
HTTP exchange provider: a provider of the exchange contract
([exchange.md](exchange.md)) speaking its HTTP binding and declaring
`stream.ordered_ack.exchange`, answering with the same records and
statuses a socket-backed HTTP client does, so a
requester moves between the two by wiring alone. Request records arrive
on `request_in`; each request is collected whole (`fetch()` takes its
body in one piece, up to `PAYLOAD_MAX`), and the page's `fetch()`
performs it. The answer leaves on `response_out` under the request's
exchange id: a response HEAD with the status as its detail, the
response's header fields (the content type among them) as meta and the
first body bytes, then BODY
records as the rest arrives, never past the requester's credit.

A request's target is a path and the `origin` param names where (empty
means the page's origin); a request may name its authority in a `host`
header, which must match a set origin and is dialled over https when
none is set. A target with its own scheme or host, anything but a call
with a method (a publish, a CONNECT or an upgrade), a broadcast, or a
header value that would split its line is answered 400; a request
past what it collects 413; more exchanges at once than it holds 503; a
fetch that fails before the response head, or a head too large for one
record, 502. A fetch that fails after the head aborts the exchange; an
ABORT from the requester cancels the fetch. Redirects are followed. One
exchange is performed at a time; a graph that wants concurrency
instantiates more. Backed by `host_http_*`, kept apart from the fetch
imports because those serve the written store and the asset bank ahead
of the network and discard the status.

### 4.7 `wasm_browser_display_capture` — shared-surface source

Source: `modules/platform/wasm/wasm_browser_display_capture/mod.rs`.

The peer of §4.2: that module presents pixels this host owns, this one
produces pixels it does not — the screen, window, or tab the person
picked in the browser's own share dialog. `getDisplayMedia` is the only
API for it, so capture is JS and the graph side is a pump.

Params: `width` / `height` (u16, required). The dimensions are the
*backing* size, not the shared size: the person choosing what to share
decides the extent and may change it mid-session, so each frame is one
region record whose header (§4.2) states the surface that arrived, and
the buffer bounds what a frame may be. Larger surfaces are scaled to
fit rather than refused. The shim hands over pixels and their extent;
the module writes the header. The module declares `capabilities =
["video.raster", "display.capture"]`.

Frames are RGB565, so `capture.pixels -> display.pixels` resolves
against any raster display that takes RGB565, `wasm_browser_canvas`
among them, with no converter.

Ending is one-way. When the person stops sharing — through the
browser's UI, which the page never sees otherwise — the current frame
finishes and the module latches. It does not pull again, because
pulling again means a fresh picker.

### 4.8 `wasm_browser_accessibility` — the mirror of a drawn UI

Source: `modules/platform/wasm/wasm_browser_accessibility/mod.rs`; the mirror in
`host_shims.js` (`createAccessibilityMirror`).

An application that draws its own controls into a raster is opaque to
assistive technology and to the platform's text machinery. It publishes
an accessibility tree (`AccessibilityTree`,
`crates/fluxor-abi/src/contracts/accessibility.rs`); this module mirrors
the tree into the page and reports back what was done to it.

| Port | Content type | Carries |
|------|--------------|---------|
| `tree` in | `AccessibilityTree` | the application's nodes, in batches ended by `APPLY` |
| `actions` out | `AccessibilityActions` | `ACTIVATE`, `FOCUS`, `SET_VALUE`, `RESYNC` |
| `text` out | `TextEvents` | `COMMIT`, `COMPOSE`, `DELETE`, `SELECT` from the mirror's text fields |

**Batches are all or nothing.** The module parses every record and
checks every batch before the page is touched: a node whose parent is
not in the tree, a cycle, more nodes than the port's `max_nodes` fact
(1,024), a string past its limit, text that is not UTF-8, an unknown
role or host action, or a secret carrying a value rejects the whole
batch. The page
keeps the tree it showed, the reason is logged, and the module sends
`RESYNC` on `actions`; it then ignores batches until one opens with
`TREE`. It sends `RESYNC` at its start too. A checked batch is applied
in one synchronous pass, so the page never shows part of one.

**Where.** One subtree inside the display surface element, laid over
its canvas, with `translate="no"`. An element's CSS bounds are its
node's bounds ÷ 64 × (the canvas's shown width ÷ its raster width): the
inverse of the pointer mapping (§4.9), recomputed on every presented
frame and every resize. Bounds keep magnifiers, touch exploration and
the input method's window on the drawn control.

**Elements.** A node is a `<div>` with its ARIA role, states, name and
description, and takes no pointer events. It is never a native button
or link: a native button turns Enter and Space into a click, which
would activate the control a second time beside the key record, and a
link carries no URL. An editable node is an `<input>` or `<textarea>`;
a slider or spinbutton is a native range or number input, which is what
some screen readers adjust. Those take pointer events, so a tap focuses
them natively and a phone raises its keyboard; the event still reaches
the surface's pointer listeners, so the application sees the same tap.
Elements are transparent, never `opacity: 0` or `visibility: hidden`,
which assistive technology may skip; the application draws its own
focus ring.

**Focus.** The application's focused node is the mirror's one tab stop,
so Tab from page chrome enters there. A `FOCUS` record moves DOM focus
only when focus is already in the mirror or on the page body: the
application never takes focus from page chrome. A focus change the
mirror did not cause is a `FOCUS` action, with `NO_NODE` when focus
leaves the surface.

**Actions.** A click on a mirrored control (assistive technology's
"press") is `ACTIVATE`; a value set on a native range is `SET_VALUE`,
and the element waits for the application's echo. Keys are never
actions: every key reaches the application as a key record.

**Host actions.** A node may name in `host_action` one thing the host
does itself when the node is pressed, for what a browser allows only
inside the user's own gesture: by the time the application had seen the
press and answered, the gesture would be over. The page looks for the
node under the pointer when the primary button goes down and again when it
comes up, and runs the action before that event returns when both are the
same node. It looks only among the nodes that ask for an action and are
not disabled (`hostActionAt`), and takes the one painted last. A node that
asks for nothing covers none, so an application that draws something over
such a node takes the node away or disables it. The press reaches the
application as usual, beside the action. `HOST_ACTIONS` in `host_shims.js`
is the one table from a `HOST_ACTION_*` to its function:

| Action | The page |
|---|---|
| `POINTER_CAPTURE` | captures the pointer (§4.9) |
| `FULLSCREEN` | shows the whole display alone, with the mirror over it, or leaves |
| `WAKE_LOCK` | keeps the screen on, or lets it dim. A browser drops the lock with a hidden page; it is taken again when the page is seen |
| `LANDSCAPE`, `PORTRAIT` | turns the screen that way and holds it, or lets it turn. A phone turns only a page shown alone, so the display goes fullscreen first |

All but the capture are switches: pressed while it is on, it goes off. A
press from assistive technology, or Enter or Space on the mirrored
element, runs the action too, beside its `ACTIVATE`. Which actions this
browser can do and which are in force are on the surface-traits channel
(`offered` and `held`, §4.9), so an application draws a control only for one
that will work, and draws it as on when it is. Safari on iPhone has no
element fullscreen, and neither it nor a desktop browser turns the screen:
there those bits are clear.

**Text.** A mirror text field is controlled: the application owns its
value and selection, and the element changes only by echo of the tree,
except while an input method composes.

- A `beforeinput` outside a composition is stopped and translated. An
  insert (typing, autocorrect, paste, drop, a line break) is a `SELECT`
  when the element's selection is not where the application last put
  it, then `COMMIT`; text past 1,024 bytes is split at scalar
  boundaries with `CONTINUES` on all but the last. A deletion is
  `DELETE`, measured on the value in grapheme clusters, words or lines
  as the input type says, in scalar values. Undo and redo are stopped
  and not translated: the key reaches the application unflagged.
- A composition is reported from its composition events alone:
  `COMPOSE START`, a `COMPOSE` per update with the input method's
  highlighted range, `COMPOSE END`, then `COMMIT` when it produced
  text. The `beforeinput` types a composition raises are never
  translated; one browser sends `insertFromComposition` after
  `compositionend`, and translating it would commit the text twice.
  An echo that arrives mid-composition waits for its end.
- A change the browser makes that cannot be stopped is undone at the
  `input` event that follows; an `input` with no `beforeinput` before
  it (autofill) replaces the whole value.
- A selection the user moves is `SELECT`; the mirror's own echo is not.

Offsets on the wire are Unicode scalar values; the mirror converts from
the DOM's UTF-16 units.

With `tree` unwired the mirror is one text field over the surface,
focused by the first tap on it, and its records carry `NO_TARGET` and
no offsets.

**Secrets.** A secret node carries no value, and none enters the page.
Its element is a password field holding one bullet per scalar of the
length the node states, so offsets and deletion work. What the user
types, pastes or autofills into it goes to the application on `text`
and is never left in the DOM.

**What the page can see.** The mirror puts the application's names,
values and descriptions into the page DOM, where the browser's
extensions can read them; that is what makes them reachable. Text
reaches only the module wired to `text`. Application strings enter the
page through `textContent`, `value` and `setAttribute` with attribute
names from fixed tables, never as markup and never as a URL, so a
module cannot inject script or navigation through its tree.

**Worker mode.** The module runs where the kernel steps and the mirror
where the DOM is. The worker posts `{ type: 'a11y', open }` once and
`{ type: 'a11y', bytes }` per applied batch; the mirror's actions and
text edits return through the `accessibility_action` and `text` input
queues.

### 4.9 Pointer, wheel, capture, keys and device pixel ratio

Two pixel spaces are in play. *Logical pixels* are the viewport's (CSS
pixels); size classes key on them. *Surface pixels* are the pixels of
the raster a surface presents: its canvas's own `width` × `height`,
whatever size the page shows it at. Pointer positions, pixel wheel
deltas and accessibility bounds are all in surface pixels, through one
mapping (`surfaceGeometry` in `host_shims.js`). A canvas whose control
was transferred to a worker keeps the attributes it left with, so in
worker mode the page takes the raster's extent from each frame the
worker reports showing.

**Device pixel ratio.** `wasm_browser_surface_traits` reports
`dpr_eighths`: `devicePixelRatio` in eighths, to the nearest eighth,
within 1..=255 (a reported ratio is never 0, which means unreported). A
producer renders at viewport × `dpr_eighths` ÷ 8 for its raster to be
presented 1:1. A window moved to a screen of another density, or a
page zoom, fires no `resize`, so the publisher also listens on a
`resolution` media query for the ratio in force and arms one for the
next ratio each time it fires; a ratio change bumps the epoch like a
resize.

**Conditions.** Beside what the surface is (`MSG_TRAITS`), the same channel
says what the browser has done to it and can do for it, in a record of its
own (`MSG_CONDITIONS`), sent when any of it changes:

- the sound: `AUDIO_LOCKED` until a gesture lets it start (§6),
  `AUDIO_RUNNING`, or `AUDIO_INTERRUPTED` while the system has taken the
  output away. An application that shows its own note turns the page's off
  (`sound_note`);
- the insets: how far in from each edge of the display the screen's shape
  or the system's bars cover it, in logical pixels, measured from the
  display's own edges with `env(safe-area-inset-*)`. A browser changes those
  with no event of its own, and may do it after the `resize` of a toolbar that
  moved, so the publisher also watches the size of the element it measures
  them with. What it reports is what the browser says: Safari is reported
  to keep a top inset that is too large after its toolbar shrinks, until the
  page is shown again, and measuring once more gives the same number;
- the host actions `offered` and `held` (§4.8).

**Wheel.** A `wheel` listener on each display surface, not passive so
it can keep the page from scrolling, queues `KIND_WHEEL` pointer
records (`installWheel`). CSS-pixel deltas become `WHEEL_PIXELS` in
eighths of a surface pixel; line deltas become `WHEEL_DETENTS` at
three lines a detent; a page is the surface's height. At most one
record per unit goes out per animation frame, the deltas summed and
the last position carried; a sum past one record is split, never
clamped. A wheel event with Ctrl held is the browser's zoom and a
trackpad's pinch: it is neither forwarded nor stopped, and reaches the
application as a ratio change.

**Touch.** Each display surface cancels `touchstart` (`installPointer`, a
listener that is not passive). iOS Safari starts a text selection, with its
loupe, on a tap followed by a hold, which is how a player works a drawn
button, and `user-select: none` does not stop it. The pointer events still
come, so the graph's input is the same, and so do `touchend` and
`pointerup`, on which the sound unlocks (§6) and host actions run (§4.8).
The browser's mouse events, its `click` and its move of the focus do not
follow a cancelled touch, so two touches are left to it: one on a field of
the mirror, which focuses the field and raises the keyboard, and any while
text is being written in a field, since a tap elsewhere is what puts the
keyboard away. A screen reader on iOS activates a control by a simulated
touch where the page listens for pointers; cancelled, it reaches the
application as that press alone, with no `ACTIVATE` after it.

**Capture.** Pointer capture hides the cursor and holds it on the surface,
and motion then arrives as `KIND_MOVE_REL`, the pointer event's own
deltas, with no `KIND_MOVE` (`installPointer`). A press on a node whose
host action asks for it captures (§4.8), and nothing else does. The browser
says later whether it did, so
`KIND_CAPTURE_START` follows the whole press that asked, and
`KIND_CAPTURE_END` comes when the browser lets the pointer go: on Escape,
or when the page loses the focus. No button is held after it. A browser
that has no pointer capture, or refuses it, sends neither.

**Keys.** The keyboard producer (`installKeyboard`) posts each key
record one task after its keydown. The browser raises the `beforeinput`
a key causes inside the keydown's own task, so by then the mirror has
said whether its text field translated it; such a key carries
`KEY_TEXT`, and the application does not apply it a second time. A
keydown an input method owns produces no key record. A held key is
reported once.

- `scan_code` is the key's place on the keyboard, whatever the layout: the
  USB HID usage (page `0x07`) of `KeyboardEvent.code`, 0 for a code that
  has none (`keyUsage`). Held keys are told apart by `code`, so the left
  and the right Shift are two keys; an event with no `code`, as some
  on-screen keyboards send, goes by its `keyCode`.
- No key stays down. Every held key goes up when the window loses the
  focus and when the page is hidden, since no keyup reaches the page from
  then on. A keydown that is no repeat, for a key still held, says its
  keyup was missed: the release goes out first, then the press. Some
  systems send no keyup for a key let go while Meta is held, and this puts
  it right at the next press.
- Where the browser has `navigator.keyboard.getLayoutMap`, one `MSG_LABEL`
  per writing key says what the user's layout prints on it, when the
  producer starts and on `layoutchange`: one character, a letter in upper
  case. A key whose legend is not one 16-bit code point has none. A
  browser that lacks the API or refuses it sends no labels.

Outside the mirror the page stops Enter, Shift, Space
and the arrows from scrolling or activating page chrome; in a mirror
text field those must type, so there the caret and focus keys are
stopped instead (arrows, Home, End, PageUp, PageDown, Tab, Ctrl/Meta+A)
and reach the application as plain keys.

### 4.10 `wasm_browser_navigate` — following a link

Source: `modules/platform/wasm/wasm_browser_navigate/mod.rs`; the page half
is `followNavigation` in `host_shims.js`. The kernel may step in a Worker,
where no module reaches the page's location, so a module asks the page to
navigate. `requests` carries FMP messages; one of type `navigate`
(FNV-1a of the name) has the payload `[target: u8][url: UTF-8]`, target 0
for this tab and 1 for a new tab, the URL at most 2048 bytes, absolute or
relative to the document. Other message types are ignored, so a
producer's whole command stream can be wired in. The module drops, and
logs, a request with another target byte, no URL, a URL that is not UTF-8
or one past the bound; the rest go to the page (`host_navigate`), across
the Worker boundary as one `navigate` message.

The page resolves the URL against `document.baseURI` and follows only an
`http:` or `https:` result; any other scheme (`javascript:`, `data:`,
`file:`, `blob:`, `mailto:`) and a URL that does not parse are dropped and
logged. This tab is `location.assign`. A new tab is
`window.open(url, "_blank", "noopener")`, and only while the page holds a
user activation (`navigator.userActivation.isActive`): the pointer or key
event that caused the request reached the kernel moments before, and the
browser keeps its activation for a few seconds. Without one, where the
browser would block the tab, the URL opens in this tab.

### 4.11 `wasm_browser_gamepad` — pads, their layout and their motors

Source: `modules/platform/wasm/wasm_browser_gamepad/mod.rs`; the page half
is `installGamepadPoller` in `host_shims.js`.

A browser raises no event for a pad's state, so while a pad is connected
the page polls `navigator.getGamepads()` once per animation frame, and
queues `GamepadEvents` records only when something changed. A pad at rest
sends nothing. With no pad, no animation frame wakes the page.

| When | Records |
|------|---------|
| a pad connects | `MSG_CONNECTION`, `MSG_STATE`, `MSG_STATE_EXT` |
| a button of the first 16 or a stick changes | `MSG_STATE` |
| the centre button (button 16) or how far a trigger is pulled changes | `MSG_STATE_EXT` |
| a pad goes | `MSG_CONNECTION`, then both states with nothing held |
| the page is hidden | for each pad that holds something, its states with nothing held |
| the page is seen again | what is held then, if anything |

A hidden page gets no animation frame, so no release would reach it: it
lets go of everything as it is hidden. The connection record carries the
USB vendor and product ids where `Gamepad.id` tells them, in either of the
two forms browsers write it, and 0 where it does not.

**Slots.** Indices past the contract's four slots are not reported. A
presentation overlay may also draw pads on the page; one slot table,
`__fluxor_gamepad_slots`, keeps the two apart. A drawn pad holds the slot
its shell declares. A pad the browser reports takes the slot of its own
`Gamepad.index` when nobody holds it, else the lowest free slot, and moves
when a drawn pad claims the one it had.

**Layout.** A browser puts the pads it knows into the W3C standard layout
(`Gamepad.mapping` is `standard`) and leaves the rest in the device's own
numbering. The page puts one of those into the standard layout itself, and
reports it as `MAPPING_STANDARD`, when `gamepads.txt` has a row for it; one
with no row is reported as it is, as `MAPPING_LEGACY`. The file is fetched
once, when the first such pad connects, and the pad is reported when the
answer is in; a fetch that fails is a table with no rows. The table is an
altered extract of the community database its header names. Its numbers are
the ones the operating system's driver gives a pad, so the page reads it
only on a system where the browser takes its numbers from there too
(`numberedByDriver`).

- **The browser's numbers.** Buttons and axes are the table's numbers. A
  browser has no hats: it lists the driver's axes in ascending order of
  their codes, and a hat is two axes there, x then y, whose codes come
  after those of the sticks, triggers and pedals. With `H` hats, hat `h` is
  the two axes at `axes.length - 2 × (H - h)`, x −1 left and 1 right, y −1
  up and 1 down. `H` is one more than the highest hat the row uses.
- **Which row.** Vendor and product choose it. No browser tells a pad's
  version, on which the table may have several rows: of those whose parts
  the pad has, one whose version has its top bit set comes first (a pad
  with a driver of its own, which numbers it its own way), then the first
  in the file. A row may name two parts the browser does not list, which
  read as not pressed; one that names more is for another device.
- **Triggers on a whole axis.** A browser reads 0 for an axis until it
  first moves, and such a trigger rests at −1, so it is at rest until it
  has read something else.

**Rumble.** `feedback`, when wired, takes `CMD_RUMBLE`. The module hands
each command to the page (`host_gamepad_rumble`; from a worker in a
`gamepad-rumble` message), which plays it as a `dual-rumble` effect on
the `vibrationActuator` of the pad holding that slot. A drawn pad, a pad
with no motors and a browser with no such API ignore it. An effect the
browser plays lasts five seconds at most, so a longer one, and a level
with no duration, which holds until the next command, is played again
before it runs out. The timer for that exists only while a level is held.
Motors stop on `EFFECT_STOP` or a command with both levels at 0, when the
page is hidden, when the pad goes, when `feedback` closes, and when the
Fluxor kernel stops; they stay stopped until the next command.

---

## 5. Storage providers

The browser host implements the platform storage contracts as
providers, not graph modules; any module that speaks the contracts
works on wasm unchanged.

### FS provider — `src/platform/wasm/fs.rs`

Fronts `fetch()` behind the FS contract (`FS_OPEN` / `FS_READ` /
`FS_STAT` / `FS_CLOSE`), the wasm equivalent of `fat32` over NVMe on
bare metal. `FS_OPEN` returns a slot immediately with the fetch in
flight; `FS_READ` maps the shim's four-state return to bytes / RETRY
/ EOF / error; `FS_STAT` maps `host_fetch_size` per the §3 table.
`FS_WRITE` stages its `data` against the handle and publishes the bytes
as one file at `FS_CLOSE`, in the persistent layer `storage.object` reads.
`FS_SEEK` and `FS_FSYNC` return `UNKNOWN_OP`; the streaming fetch model has no
equivalent.

### `storage.object` provider — `src/platform/wasm/object.rs`

Adds the bounded-range reads that demand-paging needs, plus a write
layer:

- **Read layer.** `HEAD` / `RANGE_GET` over `fetch()` with byte
  ranges, serving shipped, immutable content from the page origin and
  the in-bundle `asset://` map.
- **Write layer.** `PUT` stages the blob in the shim's in-memory
  object store, so an immediately following `GET` / `HEAD` /
  `RANGE_GET` of the same key sees it, and persists it in the
  background to OPFS (Origin Private File System), with an IndexedDB
  fallback where OPFS is unavailable (insecure contexts, older
  browsers). The store is re-hydrated from persistent storage at
  boot, so a key written in a prior session reads back after a
  reload. This is what lets user-written data (save states, imported
  assets) survive in the browser. `DELETE` removes a key from this layer
  only (`host_object_delete`); a key served by the read layer is not the
  provider's to delete.

`LIST` answers `UNKNOWN_OP`: the read layer falls through to `fetch()` against
the page origin, which cannot be enumerated, and a listing of the written
layer alone would omit objects `GET` serves. Enumeration is the
`storage.namespace` provider's.

Reads consult the written store before falling through to `fetch()`.
Durability is best-effort: the per-handle fence stays `Volatile`,
matching the browser quota model (origin storage may be evicted) and
the endpoint surface's best-effort cache role.

### `storage.namespace` provider — `src/platform/wasm/namespace.rs`

The browser has no `readdir`, so directory-style discovery derives a
tree from the same flat key space the object layer writes. `/` is the
hierarchy separator over the union of the written object store and a
fetched manifest of shipped content (`manifestUrl`, default
`fluxor-manifest.json`: a JSON array of `{key, size, mtime?, etag?}`).
A key `saves/tetris` makes `LIST("")` yield `saves` (namespace) and
`LIST("saves/")` yield `tetris` (object); a consumer scans here, then
fetches each hit via `storage.object` on the same key.

`LIST` / `STAT` answer synchronously from the in-memory union index:
a scanner treats a negative `LIST` as end-of-listing, so these never
return `RETRY`. The index hydrates asynchronously at boot and mutates
synchronously on object `PUT`; a scan that races boot sees a smaller
tree, never a stall. `LIST` pages by name: the cursor is the last name
the page returned, in UTF-8 byte order, and a write behind it never shifts
the next page; `STAT`
returns size, mtime, kind, and an etag (a stable FNV hash synthesised
per key for written entries, or the manifest-supplied etag for shipped
content).

### `image_decode` provider — `modules/platform/wasm/wasm_browser_image_decode/mod.rs`

`DECODE` names a byte range of an object by its key. The shim reads that
range the way the `storage.object` provider reads a key (the written store,
then `asset://`, then a ranged `fetch()` of the origin), decodes it with
`createImageBitmap`, scales it to the requested size on an
`OffscreenCanvas` and packs it as RGB565. The encoded bytes never enter
wasm memory. `RECV` answers `RETRY` until the pixels exist, then drains
them; a missing or short range, or bytes the browser cannot decode, is
`IO_FAILED`.

`modules/foundation/object_bank` composes the two surfaces into a
storage-backed asset bank: enumerate a prefix via `storage.namespace`
`LIST`, stream each entry via `storage.object` `GET` / `RANGE_GET`.
Wired as `button → gesture → object_bank → codec → audio_out`, a
browser plays media from a user-populatable library (imported through
the object write layer, or listed in `fluxor-manifest.json`) rather
than only bundle-baked `asset://` tracks.

---

## 6. Audio unlock and lifecycle

Browsers refuse to start an `AudioContext` without a user gesture.
The shim's policy:

- A page creates an `AudioContext` only for a graph with an audio
  sink: binding `wasm_browser_audio` brings it up (in a Worker, the
  worker posts `audio-wire` and the page brings its own up and starts
  its 10 ms lead reports). A page without one shows no audio indicator
  and is not woken by lead reports.

- Before unlock, the audio sink's PCM stays backpressured upstream
  (`host_audio_ready` reports not-ready), rather than being consumed
  and discarded.
- Any qualifying gesture on the page (`pointerdown`, `pointerup`,
  `click`, `keydown`, `touchstart`, `touchend`) resumes the context;
  queued PCM then flushes.
- While the browser holds the sound back, the page says so over the
  display, since a graph that runs on in silence looks like one without
  sound. The note goes when the context runs, and comes back if the
  browser stops it again. A display surface turns the note off with
  `sound_note: false`, for an application that says so itself: it learns
  the same from the surface-traits channel (§4.9). An embedder's own page
  learns it from `onSoundHeld`.
- The shim listens for context `statechange` and re-issues `resume()`
  whenever the context reports suspended or interrupted after having
  run, so recovery after an interruption (a WebKit behaviour) does
  not need a fresh gesture where the platform allows it.

Camera access (`wasm_browser_camera`) requests `getUserMedia` lazily
on the first frame pull and simply produces no frames until the user
grants it.

Display capture (`wasm_browser_display_capture`) requests
`getDisplayMedia` the same way, and differs in what happens after: the
person chooses *what* is shared in the browser's own picker, and can
stop it at any time from the browser's own UI. A refusal and a stop are
both reported once as ended, and the shim does not call
`getDisplayMedia` again — re-calling it would re-open the picker, which
is asking someone for a screen they just took back. A new capture is a
new module instance.

---

## 7. Validation

A browser-host integration is healthy when:

- The same `<config>.wasm` runs with no rebuild wherever the host
  imports are provided; only the host layer differs.
- Application modules upstream of `wasm_browser_*` surface modules consume
  native AV / input / control content types; nothing knows it is a
  browser.
- Audio scheduling is implemented once in the shim's worklet ring; no
  application code touches WebAudio.
- Input identity is preserved end-to-end; the input surface modules emit
  source-side records with no application mapping.
- The host's own copies of contract values (the mirror's role table and
  record constants, the key and wheel constants) equal the contract's:
  each is declared on a line naming the contract constant it stands
  for, and `fluxor ci` compares them.
- `fluxor ci` drives the real host files against a small DOM in its
  `wasm-host-shims (node)` phase. Its `gpu-browser` phase runs a headless
  Chromium on a software adapter, for the GPU contract and for
  `draw_raster`'s `gpu` variant, and reports itself skipped where Chromium
  or Mesa's lavapipe is not installed. A screen reader, an input method and
  a phone keyboard are checked by hand.
- Every wasm extern, the kernel's and each surface module's, has a matching
  `host_*` shim entry, and the shims behave as the modules above rely on when
  driven from
  a fake linear memory under `node` — the `wasm-host-shims (node)`
  phase of `fluxor ci`, which reports itself skipped rather than
  passed when no `node` is on the path.
- A surface is a module, a manifest, and a host binding; adding one changes
  neither the kernel, its ABI, nor the platform contract.

---

## 8. Related documentation

- [wasm_platform.md](wasm_platform.md) — the platform target this host
  runs. Owns the module envelope, wasm bundle format, kernel-uniform
  host imports, and how the host drives the kernel.
- [av_capability_surface.md](av_capability_surface.md) — surfaces
  `wasm_browser_audio` and `wasm_browser_canvas` consume.
- [input_capability_surface.md](input_capability_surface.md) — surfaces
  the input surface modules produce, and their record shapes.
- [storage_capability_surface.md](storage_capability_surface.md) — the
  storage surfaces the §5 providers implement.
- [protocol_surfaces.md](protocol_surfaces.md) — protocol substrate the
  WebSocket modules feed.
- [browser_capability_surface.md](browser_capability_surface.md) — the
  browser as a pure-JS endpoint, without a WASM kernel.
- [endpoint_capability_surface.md](endpoint_capability_surface.md) — the
  generic endpoint surface that path follows.

<!-- vocabulary-exempt-end -->
