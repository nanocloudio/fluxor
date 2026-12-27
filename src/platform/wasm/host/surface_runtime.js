// surface_runtime.js — what a page knows about the surface it shows.
//
// `installSurfaceTraits` is the browser's Surface Traits authority: it
// watches the display's box, the pointers, the gamepads, the device pixel
// ratio and the page's visibility, the screen's safe area, the state of the
// sound and what the host does for the application, and queues a snapshot
// (`input::surface_traits`) on `__fluxor_surface_traits_queue` whenever one
// of them changes. `surfaceLocalCoords` maps a page position to surface
// pixels, and `fnv1a32` is the hash every name crosses into the kernel as.
//
// It stands alone: a page that draws no overlay controls loads this file and
// not `browser_overlay_runtime.js`, which itself needs this one first.
//
// `tools/tests/browser_overlay_runtime_surface.rs` holds its constants to the
// contract; `tests/host/surface_traits_publisher.test.js` runs it.

(function (root) {
  'use strict';

  // FNV-1a 32-bit — byte-identical to the kernel's
  // `abi::wire::fnv1a32` / `runtime.rs::fnv1a` (offset 0x811c9dc5,
  // prime 0x01000193). `Math.imul` does the 32-bit wrapping multiply
  // that a plain `*` would lose precision on. Action ids are ASCII, so
  // `charCodeAt` equals the UTF-8 byte the kernel hashes.
  function fnv1a32(str) {
    let h = 0x811c9dc5 | 0;
    for (let i = 0; i < str.length; i++) {
      h ^= str.charCodeAt(i) & 0xff;
      h = Math.imul(h, 0x01000193);
    }
    return h >>> 0;
  }

  // ── Surface Traits publisher ──────────────────────────
  //
  // The browser is the trait *authority*: it owns viewport geometry,
  // orientation, the coarse size class, which input modalities are
  // present, and the audio config — and it is the only place that learns
  // when any of these change. The publisher pushes that state onto the
  // kernel-bound `__fluxor_surface_traits_queue`, where the
  // `wasm_browser_surface_traits` module drains it onto a `SurfaceTraits`
  // channel.
  //
  // Coalescing: any number of raw events collapse into at most one record
  // per animation frame, and a record is only enqueued when the derived
  // traits actually changed (epoch bumps per change). Size classes carry
  // hysteresis so a viewport hovering on a breakpoint does not thrash.
  // Thresholds MUST match input::surface_traits.rs.
  //
  // Two kinds of record go out, each when something of its own changed:
  // what the surface is (MSG_TRAITS, always the first), and what the
  // browser has done to it and can do for it (MSG_CONDITIONS, `kind:
  // 'conditions'`): the safe area, the sound, the host actions. The two
  // share one epoch.

  const ST = {
    ORIENT_PORTRAIT: 0, ORIENT_LANDSCAPE: 1,
    SIZE_COMPACT: 0, SIZE_REGULAR: 1, SIZE_EXPANDED: 2,
    COMPACT_ENTER_PX: 580, REGULAR_ENTER_PX: 600,
    EXPANDED_LEAVE_PX: 880, EXPANDED_ENTER_PX: 900,
    MOD_KEY: 0x0001, MOD_POINTER_FINE: 0x0002, MOD_POINTER_COARSE: 0x0004,
    MOD_TOUCH: 0x0008, MOD_GAMEPAD: 0x0010, MOD_PHYSICAL_BUTTONS: 0x0020,
  };

  // Mirror of input::surface_traits::size_class_for — same hysteresis.
  function sizeClassFor(px, prev) {
    if (prev === ST.SIZE_EXPANDED) {
      if (px < ST.EXPANDED_LEAVE_PX) {
        return (px < ST.COMPACT_ENTER_PX) ? ST.SIZE_COMPACT : ST.SIZE_REGULAR;
      }
      return ST.SIZE_EXPANDED;
    }
    if (prev === ST.SIZE_COMPACT) {
      if (px >= ST.EXPANDED_ENTER_PX) return ST.SIZE_EXPANDED;
      if (px >= ST.REGULAR_ENTER_PX) return ST.SIZE_REGULAR;
      return ST.SIZE_COMPACT;
    }
    // SIZE_REGULAR / cold start.
    if (px >= ST.EXPANDED_ENTER_PX) return ST.SIZE_EXPANDED;
    if (px < ST.COMPACT_ENTER_PX) return ST.SIZE_COMPACT;
    return ST.SIZE_REGULAR;
  }

  function installSurfaceTraits(win, opts) {
    opts = opts || {};
    const w = win || (typeof window !== 'undefined' ? window : {});
    const queue = w.__fluxor_surface_traits_queue
      || (w.__fluxor_surface_traits_queue = []);
    // Previous size classes feed hysteresis; start neutral (regular).
    let prevW = ST.SIZE_REGULAR;
    let prevH = ST.SIZE_REGULAR;
    let lastKey = null;     // change-detection key (excludes epoch)
    let lastConditions = [0, 0, 0, 0, 0, 0, 0].join(','); // what no record says
    let epoch = 0;
    let scheduled = false;

    // The width the display surface actually RENDERS at — the display
    // container's content box, not the window. Page chrome (body margins,
    // the .surface border) makes the container narrower than the window;
    // reporting window.innerWidth here would have the app compose a frame
    // wider than the box it displays in, forcing the browser to resample
    // every pixel down by a non-integer factor (heavy blur — the exact
    // artifact device-pixel supersampling exists to remove). The canvas
    // keeps its aspect (`height: auto`), so an exact width ⇒ an exact
    // height ⇒ raster px map 1:1 onto device px. Falls back to the window
    // when no display surface is mounted (headless / terminal scenarios).
    // Of several surfaces laid over each other the last is the uppermost:
    // the picture the application lays out, whatever shows under it.
    function displayEl() {
      const d = w.document;
      if (!d) return null;
      const canvas = d.querySelector('.stage canvas');
      if (canvas) return canvas.parentElement;
      const surfaces = d.querySelectorAll('.surface[data-role="display"]');
      return surfaces.length ? surfaces[surfaces.length - 1] : null;
    }
    function displayBoxWidth() {
      try {
        const el = displayEl();
        if (el && el.clientWidth > 0) return el.clientWidth | 0;
      } catch (_) { /* fall through */ }
      return 0;
    }
    // The height actually AVAILABLE to the display box: the visual
    // viewport (which tracks a mobile browser's collapsing URL bar —
    // `innerHeight` does not) minus the box's offset from the top of the
    // document. Reporting the raw window height makes the app compose a
    // frame that necessarily overflows the fold by the page-header height,
    // so its bottom rows sit off-screen (and on touch devices the page
    // scroll needed to reach them fights the app's own scrolling).
    function displayBoxHeight() {
      try {
        const el = displayEl();
        if (!el) return 0;
        const rect = el.getBoundingClientRect();
        const docTop = rect.top + (w.scrollY || 0);
        const vvh = (w.visualViewport && w.visualViewport.height)
          || w.innerHeight || 0;
        const avail = Math.floor(vvh - docTop);
        return avail > 0 ? avail : 0;
      } catch (_) { /* fall through */ }
      return 0;
    }

    // The safe area's insets in CSS pixels, as `env()` gives them: read off
    // an element of no size that is padded by them.
    let ruler = null;
    function safeArea() {
      const d = w.document;
      if (!d || !d.body || !d.createElement || !w.getComputedStyle) return [0, 0, 0, 0];
      if (!ruler || !ruler.isConnected) {
        ruler = d.createElement('div');
        ruler.setAttribute('aria-hidden', 'true');
        ruler.style.cssText = 'position:fixed;left:0;top:0;width:0;height:0;visibility:hidden;'
          + 'pointer-events:none;box-sizing:content-box;'
          + 'padding:env(safe-area-inset-top,0px) env(safe-area-inset-right,0px) '
          + 'env(safe-area-inset-bottom,0px) env(safe-area-inset-left,0px)';
        d.body.appendChild(ruler);
      }
      const cs = w.getComputedStyle(ruler);
      const px = (v) => { const n = parseFloat(v); return n > 0 ? n : 0; };
      return [px(cs.paddingLeft), px(cs.paddingTop), px(cs.paddingRight), px(cs.paddingBottom)];
    }
    // The same measured from the display's own edges: what of the display
    // lies under the screen's shape or the system's bars. A display that
    // stands clear of an edge has nothing covered there.
    function displayInsets() {
      try {
        const [left, top, right, bottom] = safeArea();
        if (!(left || top || right || bottom)) return [0, 0, 0, 0];
        const el = displayEl();
        const vw = w.innerWidth || 0, vh = w.innerHeight || 0;
        const r = el ? el.getBoundingClientRect() : { left: 0, top: 0, right: vw, bottom: vh };
        const in16 = (v) => Math.max(0, Math.min(0xFFFF, Math.ceil(v)));
        return [in16(left - r.left), in16(top - r.top),
          in16(right - (vw - r.right)), in16(bottom - (vh - r.bottom))];
      } catch (_) { return [0, 0, 0, 0]; }
    }

    // What the browser has done to the surface and can do for it. Test
    // override: opts.viewport's `insets` ([left, top, right, bottom]),
    // `audioState`, `offered`, `held`.
    function probeConditions() {
      const v = opts.viewport;
      const insets = v ? (v.insets || [0, 0, 0, 0]) : displayInsets();
      const audioState = (v ? v.audioState : w.__fluxor_audio_state) | 0;
      const host = v ? { offered: v.offered | 0, held: v.held | 0 }
        : (w.fluxor && typeof w.fluxor.hostActions === 'function') ? w.fluxor.hostActions(w)
        : { offered: 0, held: 0 };
      return { audioState, offered: host.offered, held: host.held, insets };
    }

    function probe() {
      // Test override: opts.viewport = { width, height, coarse, fine,
      // touch, gamepads, audioChannels, audioRateHz, physicalButtons }.
      const v = opts.viewport;
      const vw = v ? (v.width | 0) : (displayBoxWidth() || (w.innerWidth | 0));
      const vh = v ? (v.height | 0) : (displayBoxHeight() || (w.innerHeight | 0));
      const mq = (q) => !!(w.matchMedia && w.matchMedia(q).matches);
      const coarse = v ? !!v.coarse : mq('(pointer: coarse)');
      const fine = v ? !!v.fine : mq('(pointer: fine)');
      const touch = v ? !!v.touch
        : (('ontouchstart' in w) || ((w.navigator && w.navigator.maxTouchPoints | 0) > 0));
      let pads = 0;
      if (v && typeof v.gamepads === 'number') {
        pads = v.gamepads | 0;
      } else if (w.navigator && w.navigator.getGamepads) {
        try {
          for (const g of w.navigator.getGamepads()) if (g && g.connected) pads++;
        } catch (_) { pads = 0; }
      }
      const audioCh = v ? (v.audioChannels | 0)
        : ((w.__fluxor_audio_traits && w.__fluxor_audio_traits.channels) | 0);
      const audioHz = v ? (v.audioRateHz >>> 0)
        : ((w.__fluxor_audio_traits && w.__fluxor_audio_traits.rateHz) >>> 0);
      const physBtns = v ? !!v.physicalButtons : false;
      // Device pixel ratio: how many surface pixels a producer renders per
      // logical pixel for its raster to be presented 1:1. The viewport stays
      // in logical (CSS) pixels, so size class and layout are unaffected;
      // only the raster's resolution follows it.
      const dpr = v
        ? (v.dpr || 1)
        : ((typeof w.devicePixelRatio === 'number' && w.devicePixelRatio > 0) ? w.devicePixelRatio : 1);
      // Visibility: 0 focused, 1 visible, 2 hidden (`fluxor.pageVisibility`).
      const vis = (v && typeof v.visibility === 'number') ? (v.visibility | 0)
        : ((w.fluxor && typeof w.fluxor.pageVisibility === 'function') ? w.fluxor.pageVisibility(w) : 0);
      return { vw, vh, coarse, fine, touch, pads, audioCh, audioHz, physBtns, dpr, vis };
    }

    // Queue one record, with the next epoch. A page without the module that
    // drains the queue never empties it, so past QUEUE_CAP the oldest record
    // that a later one of its kind replaces goes: what is left always holds
    // the latest of each kind.
    const QUEUE_CAP = 64;
    function publish(rec) {
      epoch = (epoch + 1) >>> 0;
      rec.epoch = epoch;
      queue.push(rec);
      while (queue.length > QUEUE_CAP) {
        const old = queue.findIndex((r, i) => queue.some((l, at) => at > i && l.kind === r.kind));
        queue.splice(Math.max(0, old), 1);
      }
      if (w.fluxor && typeof w.fluxor.noteInput === 'function') w.fluxor.noteInput('surface_traits');
    }

    // Look at everything again and publish what changed.
    function recompute() {
      const traits = recomputeTraits();
      return recomputeConditions() || traits;
    }

    function recomputeConditions() {
      const c = probeConditions();
      const key = [c.audioState, c.offered, c.held, ...c.insets].join(',');
      if (key === lastConditions) return false;
      lastConditions = key;
      publish({
        kind: 'conditions', audioState: c.audioState, offered: c.offered, held: c.held,
        insetLeft: c.insets[0], insetTop: c.insets[1], insetRight: c.insets[2], insetBottom: c.insets[3],
      });
      return true;
    }

    function recomputeTraits() {
      const p = probe();
      const orientation = (p.vw >= p.vh) ? ST.ORIENT_LANDSCAPE : ST.ORIENT_PORTRAIT;
      const scW = sizeClassFor(p.vw, prevW);
      const scH = sizeClassFor(p.vh, prevH);
      prevW = scW;
      prevH = scH;
      let modalities = ST.MOD_KEY; // a browser surface always has a keyboard path
      if (p.fine) modalities |= ST.MOD_POINTER_FINE;
      if (p.coarse) modalities |= ST.MOD_POINTER_COARSE;
      if (p.touch) modalities |= ST.MOD_TOUCH;
      if (p.pads > 0) modalities |= ST.MOD_GAMEPAD;
      if (p.physBtns) modalities |= ST.MOD_PHYSICAL_BUTTONS;

      // `dpr_eighths`: the nearest eighth, halves up, within 1..=255. A
      // reported ratio is never 0, which means unreported: a page zoomed
      // far out still reports its smallest step.
      const dpr8 = Math.max(1, Math.min(255, Math.floor((p.dpr || 1) * 8 + 0.5)));
      const key = [orientation, scW, scH, p.vw, p.vh, modalities, p.pads,
        p.audioCh, p.audioHz, dpr8, p.vis].join(',');
      if (key === lastKey) return false;
      lastKey = key;
      publish({
        orientation, sizeClassW: scW, sizeClassH: scH,
        viewportW: p.vw, viewportH: p.vh, modalities,
        gamepadCount: p.pads, audioChannels: p.audioCh,
        audioRateHz: p.audioHz, displayCount: 1, dpr8, visibility: p.vis,
      });
      return true;
    }

    // Coalesce a burst of raw events into one recompute per frame.
    function schedule() {
      if (scheduled) return;
      scheduled = true;
      const raf = w.requestAnimationFrame
        ? (cb) => w.requestAnimationFrame(cb)
        : (cb) => setTimeout(cb, 16);
      raf(() => { scheduled = false; recompute(); });
    }

    let stop = () => {};
    if (!opts.noAutoWire && w.addEventListener) {
      const onChange = () => schedule();
      const listeners = [['resize', w]];
      w.addEventListener('resize', onChange);
      // The safe area changes with no event of its own, and may do so after
      // the `resize` it comes with, as a phone's browser moves its bars: the
      // ruler, which `env()` pads, changes size whenever it does.
      let insetWatch = null;
      if (w.ResizeObserver) {
        safeArea();
        if (ruler) {
          insetWatch = new w.ResizeObserver(onChange);
          insetWatch.observe(ruler, { box: 'border-box' });
        }
      }
      if (w.visualViewport && w.visualViewport.addEventListener) {
        w.visualViewport.addEventListener('resize', onChange);
        listeners.push(['resize', w.visualViewport]);
      }
      for (const evt of ['gamepadconnected', 'gamepaddisconnected', 'orientationchange']) {
        w.addEventListener(evt, onChange);
        listeners.push([evt, w]);
      }
      // A change of visibility is published at once: a hidden page runs no
      // animation frame to coalesce it in.
      const onVisibility = () => { recompute(); };
      for (const evt of ['focus', 'blur']) {
        w.addEventListener(evt, onVisibility);
        listeners.push([evt, w, onVisibility]);
      }
      if (w.document && w.document.addEventListener) {
        w.document.addEventListener('visibilitychange', onVisibility);
        listeners.push(['visibilitychange', w.document, onVisibility]);
      }
      // A window moved to a screen of another density, or a page zoom,
      // changes the device pixel ratio without a `resize`. A media query
      // for the ratio in force stops matching when it changes; it names one
      // ratio, so it is armed again for the new one each time it fires.
      let dprQuery = null;
      const onDpr = () => { armDpr(); schedule(); };
      const disarmDpr = () => {
        if (dprQuery && dprQuery.removeEventListener) dprQuery.removeEventListener('change', onDpr);
        dprQuery = null;
      };
      function armDpr() {
        disarmDpr();
        if (!w.matchMedia || !(w.devicePixelRatio > 0)) return;
        const query = w.matchMedia('(resolution: ' + w.devicePixelRatio + 'dppx)');
        if (!query || !query.addEventListener) return;
        query.addEventListener('change', onDpr);
        dprQuery = query;
      }
      armDpr();
      stop = () => {
        for (const [evt, tgt, fn] of listeners) tgt.removeEventListener(evt, fn || onChange);
        if (insetWatch) insetWatch.disconnect();
        disarmDpr();
      };
    }

    // Startup baseline so a freshly-wired consumer has a record immediately.
    recompute();
    return { recompute, schedule, stop, _sizeClassFor: sizeClassFor };
  }

  // Map a page-space pointer position into SURFACE pixels: the pixels of the
  // raster a module renders + hit-tests in. When a canvas is mounted (any
  // raster-rendering module, e.g. content_controls), that is the canvas's own
  // rect + raster width/height, so a 240×80 content panel yields panel-local
  // coords and a 960×540 display yields 960×540. A canvas-less surface uses
  // the element rect + a 960×540 fallback. This is the mapping for a page
  // that carries this file without host_shims.js; the full-wasm host maps
  // with `fluxor.surfacePoint` there, which also knows the extent of a
  // canvas a Worker presents into.
  function surfaceLocalCoords(el, clientX, clientY) {
    const isCanvas = el && el.tagName && el.tagName.toUpperCase() === 'CANVAS';
    const canvas = isCanvas
      ? el
      : (el && el.querySelector ? el.querySelector('canvas') : null);
    const target = canvas || el;
    const rect = target.getBoundingClientRect();
    const logicalW = (canvas && canvas.width) || 960;
    const logicalH = (canvas && canvas.height) || 540;
    const scaleX = logicalW / (rect.width || logicalW);
    const scaleY = logicalH / (rect.height || logicalH);
    return {
      x: Math.round((clientX - rect.left) * scaleX),
      y: Math.round((clientY - rect.top) * scaleY),
    };
  }

  const api = { installSurfaceTraits, surfaceLocalCoords, sizeClassFor, fnv1a32 };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.FluxorSurface = api;
})(typeof window !== 'undefined' ? window : (typeof globalThis !== 'undefined' ? globalThis : this));
