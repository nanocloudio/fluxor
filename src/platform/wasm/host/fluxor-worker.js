// Fluxor kernel Worker — runs the wasm kernel (kernel_init + the kernel_step
// pump) OFF the main thread, so a graph that keeps a CPU busy does not
// monopolise the page: audio scheduling, GPU promise completion, presentation
// and input all stay live on the main thread.
//
// The kernel's host imports run synchronously inside kernel_step, so they run
// HERE, in the Worker. That works because:
//   - WebGPU (compute + present) and the 2D canvas sink run in a Worker, drawing
//     into the OffscreenCanvas of each display surface, transferred from the
//     page (host_shims `displays`, or `offscreenSurface` for one).
//   - the accessibility mirror is DOM, so it stays on the page: checked tree
//     batches are posted to it, and its actions and text edits come back with
//     the rest of the input.
//   - fetch / WebSocket / crypto / performance / OPFS all exist in Workers.
//   - audio has no AudioContext in a Worker, so the shim's audio out (`audioOut`)
//     posts PCM to the page (which schedules it) and reads back the page's last
//     audio-clock report.
//   - input + logs cross via postMessage.
//
// host_shims.js is reused unchanged except for the canvas and `audioOut`
// opts — the few
// `window.`/`document.` references it makes are satisfied by the shims set up below
// (self.window = self + a minimal document stub) before it is imported.

// --- environment shims so the (DOM-assuming) host_shims.js loads in a Worker ---
self.window = self; // window.fluxor / window.__fluxor_*_queue / window.location -> self.*
const _noop = () => {};
// Minimal document: host_shims only creates throwaway <canvas> elements (the real
// present surfaces are the transferred OffscreenCanvases) and
// (un)registers audio-unlock listeners (a no-op here; the page unlocks audio).
self.document = {
  createElement: (tag) => {
    if (tag === 'canvas') { const c = new OffscreenCanvas(1, 1); try { c.style = {}; } catch (e) {} return c; }
    return { style: {}, appendChild: _noop, setAttribute: _noop };
  },
  querySelector: () => null,
  addEventListener: _noop,
  removeEventListener: _noop,
  body: { appendChild: _noop },
  head: { appendChild: _noop },
};

let kernel = null;
let cachedAudioLeadUs = 0n;   // updated from the page's audio scheduler
let cachedAudioPlayed = null; // { frames, rate } played (the A/V present master clock)
let cachedAudioReady = false; // page AudioContext running + worklet connected
let booted = false;
let pump = null;              // the kernel step pump, once booted
let hostImports = null;       // the host imports, once built
let pageVisibility = null;    // the page's last visibility report, until the kernel takes it


function workerErrorText(e) {
  if (!e) return '(no error object)';
  const name = e.name ? e.name + ': ' : '';
  const msg = e.message || String(e);
  return name + msg + (e.stack ? '\n' + e.stack : '');
}

// Errors from async WebGPU work and promise continuations do not pass through the
// synchronous kernel_step try/catch. Forward both Worker-global failure channels to
// the page before the Worker is terminated or the rejection disappears in devtools.
self.addEventListener('error', (e) => {
  postMessage({ type: 'panic', msg: '[worker] uncaught error: ' + workerErrorText(e.error || e) +
    (e.filename ? ' at ' + e.filename + ':' + e.lineno + ':' + e.colno : '') });
});
self.addEventListener('unhandledrejection', (e) => {
  postMessage({ type: 'panic', msg: '[worker] unhandled rejection: ' + workerErrorText(e.reason) });
});

self.onmessage = async (e) => {
  const m = e.data;
  if (m.type === 'input') {
    // Repopulate the queues host_shims' host_*_pop functions drain (which
    // wakes the modules that drain each class that arrived): `queues`
    // holds every per-class queue the page captured (keyboard, pointer, button,
    // gamepad, action, surface traits, text, accessibility actions), which land
    // in the self.__fluxor_*_queue globals host_shims drains (window === self
    // here).
    // Every queue is capped: a class no module in the graph drains loses its
    // oldest records instead of growing. The page posts input only after `boot`,
    // whose handler loads host_shims before it first yields.
    if (self.fluxor) {
      self.fluxor.putInputQueues(self, m.queues);
    }
    // Input ends an idle sleep even when no bound module drains its class.
    if (pump) pump.wake();
    return;
  }
  // The page's visibility (`fluxor.pageVisibility`) and its sound's
  // audibility: the kernel's operating state follows both.
  if (m.type === 'visibility') {
    if (kernel && hostImports) hostImports.setVisibility(m.visibility);
    else pageVisibility = m.visibility;
    return;
  }
  if (m.type === 'audible') {
    if (kernel && hostImports) hostImports.setAudible(!!m.on);
    return;
  }
  if (m.type === 'audio-lead') {
    const wasReady = cachedAudioReady;
    cachedAudioLeadUs = BigInt(Math.max(0, Math.floor(m.leadUs || 0)));
    cachedAudioPlayed = m.played || null;
    cachedAudioReady = !!m.ready;
    // The page's renderer came up: the audio sink holding PCM upstream
    // until then is woken to send it.
    if (!wasReady && cachedAudioReady && hostImports) hostImports.wakeModulesNamed('wasm_browser_audio');
    return;
  }
  if (m.type !== 'boot' || booted) return;
  booted = true;
  try {
    importScripts(m.shimsUrl);

    // Namespace-hydration gate (set synchronously by the onNamespaceReady
    // callback inside buildHostImports; awaited before the step loop).
    let namespaceReadyP = Promise.resolve();
    const imports = self.fluxor.buildHostImports({
      getKernel: () => kernel,
      onLog: (level, msg) => postMessage({ type: 'log', level, msg }),
      // The trap that ends the kernel follows, and says it has stopped; this
      // says why, first.
      onPanic: (msg) => { postMessage({ type: 'panic', msg }); postMessage({ type: 'stopped', reason: msg }); },
      // A picture, on canvas `which` of the surface's.
      onCanvasFrame: (w, h, surface, which) => postMessage({ type: 'canvas-frame', w, h, surface, which }),
      // Which of a surface's canvases has its picture: the page shows that.
      onCanvasShown: (surface, which) => postMessage({ type: 'canvas-shown', surface, which }),
      // Where the surfaces under that picture show: the page moves them once
      // it shows the canvas the picture is on, `which` here too.
      onCanvasLayers: (msg) => postMessage({ type: 'canvas-layers', ...msg }),
      // The accessibility mirror is DOM, so it is on the page: what the
      // module says to it (`{ type: 'a11y', open }`, `{ type: 'a11y', bytes }`,
      // each batch already checked) crosses here.
      onAccessibility: (msg) => postMessage(msg, msg.bytes ? [msg.bytes.buffer] : []),
      // A navigation request is followed where the location is, on the page
      // (`followNavigation`).
      onNavigate: (msg) => postMessage(msg),
      // The pads and their motors are the page's (`installGamepadPoller`).
      onGamepadRumble: (msg) => postMessage(msg),
      // The OffscreenCanvases of each display surface, one for a GPU present
      // and one for a 2D canvas: `[{ id, canvas: [a, b] }]` bottom to top, or
      // the one of a page with a single display.
      displays: m.displays,
      offscreenSurface: m.canvas,
      fetchUrlOverride: (req) => m.assetUrl || req,
      assetBank: m.assetBank || new Map(),
      manifestUrl: m.manifestUrl,
      // Gate the step loop on namespace hydration (manifest + OPFS): the
      // `storage.namespace` LIST/STAT answer synchronously and treat an
      // empty LIST as end-of-listing, so a scanner that steps before the
      // manifest fetch lands reads an empty tree as complete and misses all
      // shipped content permanently. The main-thread runtime.html awaits
      // this; the Worker must too (it owns kernel_step) — else the index
      // races the first LIST. Captured here, awaited before `runPump()`.
      onNamespaceReady: (p) => { namespaceReadyP = p; },
      // Audio has no AudioContext in a Worker: PCM goes to the page (which owns
      // the AudioContext), and the lead, readiness and played frames are the
      // page's last report.
      audioOut: {
        // The graph has an audio sink: the page brings its AudioContext up
        // and starts reporting the lead.
        wire: () => postMessage({ type: 'audio-wire' }),
        schedule: (i16, sampleRate, channels) => {
          const copy = new Int16Array(i16); // detach for transfer
          postMessage({ type: 'audio', pcm: copy.buffer, sampleRate, channels }, [copy.buffer]);
          // The page's ring report comes back asynchronously. Consume local
          // transport credit now so repeated audio_step calls in one Worker
          // burst stop at the 120 ms lead target rather than flooding the
          // MessagePort/ring.
          const frames = Math.floor(copy.length / Math.max(1, channels | 0));
          if (sampleRate > 0 && frames > 0) {
            cachedAudioLeadUs += BigInt(Math.round(frames * 1000000 / sampleRate));
          }
        },
        ready: () => cachedAudioReady,
        leadUs: () => cachedAudioLeadUs,
        played: () => cachedAudioPlayed,
      },
    });

    hostImports = imports;
    kernel = await WebAssembly.instantiate(m.module, imports);
    const initRet = kernel.exports.kernel_init();
    if (pageVisibility !== null) { hostImports.setVisibility(pageVisibility); pageVisibility = null; }
    postMessage({ type: 'log', level: 2, msg: `[worker] kernel_init() -> ${initRet}` });
    // Wait for the namespace index (manifest + OPFS) to hydrate before the
    // first kernel_step, so a boot scanner's LIST sees the full shipped tree
    // instead of racing the fetch and reading it as empty.
    await namespaceReadyP;
    postMessage({ type: 'log', level: 2, msg: '[worker] namespace hydrated; starting pump' });
    runPump();
  } catch (err) {
    postMessage({ type: 'panic', msg: '[worker] boot failed: ' + (err && err.message || err) });
    postMessage({ type: 'stopped', reason: String(err && err.message || err) });
  }
};

// The kernel step pump (`fluxor.makePump`, host_shims.js): time-budgeted
// bursts that yield between them, so the Worker takes input and audio-lead
// messages and flushes its postMessages, and that sleep until the
// scheduler's next window, or until a host completion wakes a module, so an
// idle page costs no CPU.
function runPump() {
  pump = self.fluxor.makePump({
    step: kernel.exports.kernel_step,
    budgetMs: 4, // as on the page: the Worker's own animation frames wait for a burst
    stepMax: 256,
    onTrap: (err) => {
      postMessage({ type: 'panic', msg: '[worker] kernel_step trapped: ' + (err && err.message || err) });
      postMessage({ type: 'stopped', reason: String(err && err.message || err) });
    },
    ended: () => kernel.exports.kernel_ended() !== 0,
    onEnd: () => postMessage({ type: 'stopped', reason: 'the program ended' }),
    onPerf: (p) => postMessage({ type: 'perf', ticksPerSec: p.ticksPerSec, bursts: p.bursts, budgetBound: p.budgetBound, sleeps: p.sleeps, budgetMs: 4, stepMax: 256 }),
  });
  pump.start();
}
