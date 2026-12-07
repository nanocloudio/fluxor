# `src/platform/wasm/host/` — the wasm runtime's host page + shims

This directory holds the **wasm runtime's user-facing surface** —
the HTML page that loads a `.wasm` bundle in a browser tab and the
JS shim that satisfies every `extern "C"` import the kernel
declares. They are part of the wasm *platform* in the same sense
that a process host's runtime binary is part of that host's
platform — generic, scenario-agnostic, and shared by every wasm
bundle.

## Files

- **`runtime.html`** — the single shell. Fetches `scenario.json`
  beside the page to learn what to render, composes a DOM layout from
  the `presentation:` block (canvas / player / terminal surfaces),
  loads `fluxor.wasm`, instantiates with the shim, and drives
  `kernel_init` + `kernel_step` through the step pump
  (`fluxor.makePump`), which sleeps while the graph is idle. Per-role navigation is built into the shell: a display
  surface advances on click and steps back on double-click; a player
  surface toggles play/pause on click and advances on double-click.

- **`host_shims.js`** — the JS implementation of every `extern "C"`
  import the wasm kernel declares (`host_now_us`, `host_log`,
  `host_panic`, `host_csprng_fill`, its providers' `host_fetch_*`,
  `host_object_*`, `host_ns_*`, `host_stream_time`, and the module
  bridge `host_instantiate_module` / `invoke` / `dispatch` / `destroy`
  with the child-module syscall bridge), and the host binding of every
  surface module (`host_audio_play`, `host_canvas_present`,
  `host_keyboard_pop`, `host_ws_*`, `host_image_decode_*`, …), which
  only the module of that name imports, against its own memory and
  with its own host handles. Every extern fn has a matching shim entry;
  a missing one fails CI. It also holds what the page itself runs for
  the input and accessibility modules,
  so both are loadable (and tested) outside a browser page: the input
  queues and their caps, the gamepad poller, the keyboard and wheel
  producers, and the accessibility mirror with its text field
  (`docs/architecture/wasm_browser_host.md` §4.8, §4.9).

- **`endpoint_runtime.js`** — generic reusable browser-endpoint
  runtime (exposes `window.BrowserSurface`) described
  in `docs/architecture/browser_capability_surface.md` §8. Owns
  the generic mechanics: WebSocket connect + reconnect, packet
  dispatch over the `[kind|flags|reserved|payload_len]` envelope,
  audio unlock + PCM scheduling, RGB565 raster sink, input
  capture lifecycle, diagnostics. Profile-specific code
  (renderers, keymaps, wire encoders) lives next to the
  application page that loads it.

  Not loaded by `runtime.html` above — the wasm runtime carries
  its own kernel + shims and doesn't need the JS-side runtime.
  Used by **pure-JS browser endpoints** that talk to a fluxor
  producer over WebSocket without downloading a wasm kernel; such an
  endpoint carries its own `<profile>_browser_profile.js` alongside
  the generic `endpoint_runtime.js` core.

  On import it injects **`browser_surface.css`** and exposes the
  touch-surface factory (`BrowserSurface.createPlayerShell` /
  `applyTouchDefaults`) — see below.

- **`browser_surface.css`** — the system-neutral touch-UI primitive
  (iOS callout/loupe suppression, orientation-driven canvas+controls
  flex layout, base `.pad-button` visuals). Theme-able via six CSS
  custom properties (`--surface-bg`/`--surface-fg`/`--button-border`/
  `--button-active-bg`/`--canvas-bg`/`--canvas-aspect`). `endpoint_
  runtime.js` injects it on import (one-shot, idempotent) so player
  pages inherit a consistent touch UX without re-coding the reset +
  flex layout per system. System-specific bits (canvas aspect, which
  buttons exist, theme colors) are supplied by `createPlayerShell()`.
  `example.html` is a hand-written smoke page: open it locally and
  DevTools-rotate portrait↔landscape to see the orientation flip.

## How they ship

These files are part of the wasm runtime set. `make firmware TARGET=wasm`
copies `runtime.html`, `host_shims.js`, `fluxor-worker.js`,
`browser_overlay_runtime.js`, `endpoint_runtime.js` and
`browser_surface.css` beside the kernel, into
`target/wasm32-unknown-unknown/release/`; `fluxor publish` publishes each
as a runtime of that triple with `fluxor.wasm`, at its epoch; and
`fluxor sync` installs the pinned copies at the same path in a consumer.
A page made from a bundle loads the files from there, never from a
Fluxor checkout. `example.html` and this README are not shipped.

## How they get served

`fluxor run` on a scenario with a `host:` block writes every file the
browser fetches into one document root and runs a process-host graph that serves
it through the stack the scenario's project binds as `@file_server`.
Under each `serve:` binding's `prefix` the root holds `index.html` (the
shell, with `browser_overlay_runtime.js` inlined), `fluxor.wasm`,
`host_shims.js`, `fluxor-worker.js`, `scenario.json`, and, with a `list:`
binding, `fluxor-manifest.json` and the listed directory. The host files
are read from beside the kernel in the scenario's project, as above. The
layout and the interface a bound file server meets are in
[`docs/architecture/wasm_browser_host.md`](../../../../docs/architecture/wasm_browser_host.md#serving).

## Why this lives under `src/platform/wasm/`

The page and shim are the wasm runtime, not part of any one
application, so they live with the platform. A per-bundle page with
its own shim copy would drift from the kernel ABI. Every platform has
the same shape: one runtime, and graphs that are pure YAML manifests.

- **Process hosts**: the host's runtime binary (`[build] runtime_bin`).
- **RP / BCM**: the kernel firmware blob built by `make firmware`.
- **WASM**: `src/platform/wasm/host/*`.

No per-bundle HTML, no per-bundle JS. One runtime, infinitely many
graphs.

**Host extensions:** domain-specific host executors are NOT part of
`host_shims.js`. They ship as separately served scripts that call
`FluxorHostExt.register(name, factory)` at load; the shim's generic
capability entries delegate through the registry, loading the script
lazily on first use (`importScripts` in a Worker, `<script>` injection
on the page). The registry currently has no in-tree clients: app-domain
GPU work goes through the generic `wasm_browser_compute` provider instead
(pipelines, buffers and dispatch lists arrive as channel data, so no
host-side executor is needed).

## How `presentation:` drives layout

The wasm component graph's top-level `presentation:` block declares
which DOM surfaces to compose:

```yaml
target: wasm

presentation:
  layout: stacked
  surfaces:
    - { id: main, role: display, module: display }
    - { id: term, role: terminal, module: terminal, rows: 12 }

modules:
  - { name: display, type: wasm_browser_canvas, width: 960, height: 540 }
  - { name: terminal, type: wasm_browser_terminal, rows: 12 }
  ...
```

The shell creates a `<div class="surface" data-role="display">`
per surface; the `host_canvas_present` shim mounts its canvas
inside the display surface; `host_terminal_emit` writes into the
terminal surface. Per-role CSS handles spacing, borders,
and hit regions.

## Adding new surface roles

A new `role` (e.g. `gamepad-overlay`) needs:

1. CSS in `runtime.html` styling `.surface[data-role="..."]`.
2. (Optionally) a buildSurface() branch for any role-specific DOM.
3. A matching wasm-side module declaring `presentation: surface
   role` in its manifest so the scenario validator picks it up.

That's the full extension surface. No JS bundling, no new tooling.
