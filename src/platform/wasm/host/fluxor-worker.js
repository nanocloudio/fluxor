// Fluxor emulation Worker — runs the wasm kernel (kernel_init + the kernel_step
// pump) OFF the main thread, so a CPU-bound core (e.g. a console emulator at >95%
// CPU) no longer monopolises the page: audio scheduling, GPU promise completion,
// presentation and input all stay live on the main thread.
//
// The kernel's host imports run synchronously inside kernel_step, so they run
// HERE, in the Worker. That works because:
//   - WebGPU (compute + present) and the 2D canvas sink run in a Worker, drawing
//     into an OffscreenCanvas transferred from the page (host_shims
//     `offscreenSurface`).
//   - the accessibility mirror is DOM, so it stays on the page: checked tree
//     batches are posted to it, and its actions and text edits come back with
//     the rest of the input.
//   - fetch / WebSocket / crypto / performance / OPFS all exist in Workers.
//   - audio has no AudioContext in a Worker, so the shim's audio out (`audioOut`)
//     posts PCM to the page (which schedules it) and reads back the page's last
//     audio-clock report.
//   - input + logs cross via postMessage.
//
// host_shims.js is reused unchanged except for the `offscreenSurface` and `audioOut`
// opts — the few
// `window.`/`document.` references it makes are satisfied by the shims set up below
// (self.window = self + a minimal document stub) before it is imported.

// --- environment shims so the (DOM-assuming) host_shims.js loads in a Worker ---
self.window = self; // window.fluxor / window.__fluxor_*_queue / window.location -> self.*
const _noop = () => {};
// Minimal document: host_shims only creates throwaway <canvas> elements (the real
// present surface is the transferred OffscreenCanvas via offscreenSurface) and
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
    // Repopulate the queues host_shims' host_*_pop functions drain: `queues`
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
    return;
  }
  if (m.type === 'audio-lead') {
    cachedAudioLeadUs = BigInt(Math.max(0, Math.floor(m.leadUs || 0)));
    cachedAudioPlayed = m.played || null;
    cachedAudioReady = !!m.ready;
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
      onPanic: (msg) => postMessage({ type: 'panic', msg }),
      onCanvasFrame: (w, h) => postMessage({ type: 'canvas-frame', w, h }),
      // The accessibility mirror is DOM, so it is on the page: what the
      // module says to it (`{ type: 'a11y', open }`, `{ type: 'a11y', bytes }`,
      // each batch already checked) crosses here.
      onAccessibility: (msg) => postMessage(msg, msg.bytes ? [msg.bytes.buffer] : []),
      offscreenSurface: m.canvas,     // OffscreenCanvas the page shows: GPU present or 2D canvas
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

    kernel = await WebAssembly.instantiate(m.module, imports);
    const initRet = kernel.exports.kernel_init();
    postMessage({ type: 'log', level: 2, msg: `[worker] kernel_init() -> ${initRet}` });
    // Wait for the namespace index (manifest + OPFS) to hydrate before the
    // first kernel_step, so a boot scanner's LIST sees the full shipped tree
    // instead of racing the fetch and reading it as empty.
    await namespaceReadyP;
    postMessage({ type: 'log', level: 2, msg: '[worker] namespace hydrated; starting pump' });
    runPump();
  } catch (err) {
    postMessage({ type: 'panic', msg: '[worker] boot failed: ' + (err && err.message || err) });
  }
};

// Time-budgeted cooperative pump (same shape as the main-thread fallback). Running
// in the Worker, a long burst no longer blocks the page; the yield between bursts
// lets the Worker process incoming input/audio-lead messages and flush postMessages.
function runPump() {
  const STEP_BUDGET_MS = 12; // a touch larger than main-thread: the Worker is dedicated
  const STEP_MAX = 256;
  const kStep = kernel.exports.kernel_step;
  let diagTicks = 0, diagBudgetBound = 0, diagBursts = 0, diagLast = performance.now();
  const ch = new MessageChannel();
  function pump() {
    const start = performance.now();
    let i = 0;
    for (; i < STEP_MAX; i++) {
      try { kStep(); diagTicks++; }
      catch (err) { postMessage({ type: 'panic', msg: '[worker] kernel_step trapped: ' + (err && err.message || err) }); return; }
      if (performance.now() - start >= STEP_BUDGET_MS) { i++; break; }
    }
    diagBursts++;
    if (i >= STEP_MAX || performance.now() - start >= STEP_BUDGET_MS) diagBudgetBound++;
    // (Present is driven by the app graph's modules — e.g. a PRESENT command
    // on the generic compute driver — paced on the audio clock fed here from
    // cachedAudioPlayed; no present call needed in the pump.)
    const now = performance.now();
    if (now - diagLast >= 2000) {
      const dt = (now - diagLast) / 1000;
      postMessage({ type: 'perf', ticksPerSec: Math.round(diagTicks / dt), bursts: diagBursts, budgetBound: diagBudgetBound, budgetMs: STEP_BUDGET_MS, stepMax: STEP_MAX });
      diagTicks = 0; diagBursts = 0; diagBudgetBound = 0; diagLast = now;
    }
    ch.port2.postMessage(0);
  }
  ch.port1.onmessage = pump;
  ch.port2.postMessage(0);
}
