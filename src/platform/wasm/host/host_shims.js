// Fluxor wasm host-import shim — single source of truth for the JS-side
// functions the wasm kernel and the browser surface modules import from
// `env`.
//
// The kernel imports what `extern "C"` blocks under `src/platform/wasm/`
// declare: time, log, panic, entropy, the module bridge
// (`host_instantiate_module`, `host_invoke_module`, `host_dispatch_module`,
// `host_destroy_module`) and its platform providers' bindings (fs, object,
// namespace, stream clock). A missing one makes `WebAssembly.instantiate`
// throw "LinkError: import 'env.host_X' is not defined".
//
// Every browser surface (`modules/platform/wasm/<name>/`) is a wasm module
// with its own `host_*` imports: its host binding, registered below under the
// module's name (`bindings`), or by a separately served script through
// `FluxorHostExt.register(name, factory)`. The module bridge gives a module
// exactly its binding, bound to the module's own memory, and refuses one
// that imports anything else.
//
// Usage:
//   <script src="/host_shims.js"></script>
//   <script type="module">
//     const setKernel = (k) => { /* called once kernel is instantiated */ };
//     const imports = window.fluxor.buildHostImports({
//       getKernel: () => kernel,                  // required
//       onLog: (level, msg) => console.log(...), // optional
//       onPanic: (msg) => stopLoop(),            // optional
//       onCanvasFrame: (w, h, surface, which) => {}, // optional; `which` in a Worker
//       onCanvasShown: (surface, which) => {},   // optional, in a Worker
//       onCanvasLayers: (m) => stack.place(m),   // optional: where surfaces under a frame show
//       onAccessibility: (m) => mirror.handle(m), // required for the mirror
//       onNavigate: (m) => worker-side relay,      // optional; on the page it follows
//       onGamepadRumble: (m) => worker-side relay, // optional; on the page it plays
//       onSoundHeld: (held) => {},               // optional: the browser wants input first
//       canvasContainer: stage,                   // where the canvas goes, on a page with one display
//       displays: [{ id, container, input }],     // or one for each display surface, bottom to top;
//                                                 // `input` on one that shows in a picture's hole
//     });
//     const { instance } = await WebAssembly.instantiate(bytes, imports);
//     kernel = instance;
//   </script>
//
// Coverage test in tools/tests/wasm_host_shim_coverage.rs scans the kernel's
// and every surface module's extern blocks and asserts each import has its
// function here.

(function () {
  // ── Status answers ────────────────────────────────────────────────────
  // Every status a shim answers the kernel or a module with, by its ABI
  // registry name (`[[answer]]` in crates/fluxor-abi/registry/registry.toml).
  // A shim spells `ANSWER.RETRY`, never the number; each row's value is
  // checked against the registry by tools/tests/host_shims_registry.rs,
  // which also requires every registry row to be here.
  const ANSWER = Object.freeze({
    OK: 0, /* registry: answer::OK */
    FAILED: -1, /* registry: answer::FAILED */
    DENIED: -13, /* registry: answer::DENIED */
    BAD_ADDRESS: -14, /* registry: answer::BAD_ADDRESS */
    NO_UNIT: -6, /* registry: answer::NO_UNIT */
    BAD_HANDLE: -9, /* registry: answer::BAD_HANDLE */
    IO_FAILED: -5, /* registry: answer::IO_FAILED */
    RETRY: -11, /* registry: answer::RETRY */
    NO_MEMORY: -12, /* registry: answer::NO_MEMORY */
    NO_SPACE: -28, /* registry: answer::NO_SPACE */
    READ_ONLY: -30, /* registry: answer::READ_ONLY */
    TOO_BIG: -7, /* registry: answer::TOO_BIG */
    EXISTS: -17, /* registry: answer::EXISTS */
    IS_DIRECTORY: -21, /* registry: answer::IS_DIRECTORY */
    NOT_DIRECTORY: -20, /* registry: answer::NOT_DIRECTORY */
    TOO_MANY_OPEN: -23, /* registry: answer::TOO_MANY_OPEN */
    CROSS_DEVICE: -18, /* registry: answer::CROSS_DEVICE */
    NOT_EMPTY: -39, /* registry: answer::NOT_EMPTY */
    NO_SUBJECT: -3, /* registry: answer::NO_SUBJECT */
    BUSY: -16, /* registry: answer::BUSY */
    NO_DEVICE: -19, /* registry: answer::NO_DEVICE */
    NOT_EXECUTABLE: -8, /* registry: answer::NOT_EXECUTABLE */
    INVALID: -22, /* registry: answer::INVALID */
    IN_PROGRESS: -36, /* registry: answer::IN_PROGRESS */
    UNKNOWN_OP: -38, /* registry: answer::UNKNOWN_OP */
    NOT_FOUND: -2, /* registry: answer::NOT_FOUND */
    SHORT_BUFFER: -34, /* registry: answer::SHORT_BUFFER */
    OVERFLOW: -75, /* registry: answer::OVERFLOW */
    WRONG_MODE: -95, /* registry: answer::WRONG_MODE */
    MESSAGE_TOO_LONG: -90, /* registry: answer::MESSAGE_TOO_LONG */
    ADDRESS_IN_USE: -98, /* registry: answer::ADDRESS_IN_USE */
    ADDRESS_UNAVAILABLE: -99, /* registry: answer::ADDRESS_UNAVAILABLE */
    UNREACHABLE: -101, /* registry: answer::UNREACHABLE */
    NO_BUFFERS: -105, /* registry: answer::NO_BUFFERS */
    NOT_CONNECTED: -107, /* registry: answer::NOT_CONNECTED */
    TIMED_OUT: -110, /* registry: answer::TIMED_OUT */
    REFUSED: -111, /* registry: answer::REFUSED */
    RETAINED: -200, /* registry: answer::RETAINED */
  });

  // ── The ring the page's sound plays from ──────────────────────────────
  // A circular buffer of stereo PCM, CLOCK-LOCKED: `render` gives as many
  // frames as the hardware asks for, at its rate. Playback is locked to the
  // hardware clock, never to how fast PCM arrives: wasm_browser_audio stops
  // arrivals at its lead target, so a speed taken from them would feed itself
  // into a slowdown, and changing it bends the pitch.
  //
  // With nothing left to play it gives silence and does NOT advance its read
  // cursor, so the next real samples play at the LIVE clock, never after a
  // silence backlog. That is what makes it drift-free: falling behind costs
  // latency (bounded by the ring's depth), never accumulated delay. On overflow
  // it drops the OLDEST frames, so latency stays bounded.
  //
  // One class for both of its places: the AudioWorklet's render thread, whose
  // module is made from this text (so it uses nothing from outside itself), and
  // the page, where a context without AudioWorklet pulls it
  // (`ensureScriptProcessor`). `outRate` is the context's rate.
  class PcmRing {
    constructor(outRate) {
      this.outRate = outRate;
      this.inRate = outRate;   // rate of the PCM fed in
      this.CAP = 0;            // capacity in frames (sized on first data)
      this.ring = null;        // Float32Array, interleaved stereo (CAP*2)
      this.writeFrame = 0;     // total frames written (monotonic)
      this.readFrame = 0;      // fractional read cursor in source frames
      this.under = 0;          // cumulative underflow frames (silence given)
      this.over = 0;           // cumulative overflow frames (dropped oldest)
      this.dry = true;         // whether the last frame given was that silence
      this.cut = false;        // whether sound was dropped since
      this.last = [0, 0];      // the last frame given
      this.step = [0, 0];      // what `fade` of still eases the sound over a break
      this.fade = 0;
    }
    push(m) {
      if (!m || !m.pcm) return;
      if (!this.ring) {
        this.inRate = m.rate || this.outRate;
        // ~320ms capacity. LEAD_TARGET holds production near 120ms, leaving ~200ms
        // headroom for Worker/main-thread feedback jitter without adding latency.
        this.CAP = Math.max(2048, Math.ceil(this.inRate * 0.32));
        this.ring = new Float32Array(this.CAP * 2);
      }
      const pcm = m.pcm;            // Float32 interleaved stereo
      const n = pcm.length >> 1;    // frames
      const CAP = this.CAP, ring = this.ring;
      // Bound latency: if this write would exceed capacity, drop the oldest.
      const held = this.writeFrame - Math.floor(this.readFrame);
      if (held + n > CAP) {
        const drop = held + n - CAP;
        this.readFrame += drop;
        this.over += drop;
        this.cut = true;
      }
      for (let f = 0; f < n; f++) {
        const at = ((this.writeFrame + f) % CAP) * 2;
        ring[at] = pcm[f * 2];
        ring[at + 1] = pcm[f * 2 + 1];
      }
      this.writeFrame += n;
    }
    // Fill the output channels `L` and `R` (null for a mono output).
    render(L, R) {
      const ring = this.ring, CAP = this.CAP, pace = this.inRate / this.outRate;
      // A break in the sound is a step in it, and a step is a click. The step is
      // spread over 5 ms on the far side of the break: silence starts from where
      // the sound was, sound from where the silence was, and what follows sound
      // that was dropped from where that broke off.
      const ease = 1 / (this.outRate * 0.005);
      for (let i = 0; i < L.length; i++) {
        let l = 0, r = 0;
        const dry = this.writeFrame - this.readFrame < 1;
        if (dry) this.under++;
        else {
          const i0 = Math.floor(this.readFrame), frac = this.readFrame - i0;
          const a = (i0 % CAP) * 2;
          const b = this.writeFrame - i0 > 1 ? ((i0 + 1) % CAP) * 2 : a;
          l = ring[a] + (ring[b] - ring[a]) * frac;
          r = ring[a + 1] + (ring[b + 1] - ring[a + 1]) * frac;
          this.readFrame += pace;
        }
        if (dry !== this.dry || this.cut) {
          this.dry = dry;
          this.cut = false;
          this.step = [this.last[0] - l, this.last[1] - r];
          this.fade = 1;
        }
        if (this.fade > 0) {
          l += this.step[0] * this.fade;
          r += this.step[1] * this.fade;
          this.fade -= ease;
          this.last = [l, r];
        } else {
          this.last[0] = l;
          this.last[1] = r;
        }
        L[i] = l;
        if (R) R[i] = r;
      }
    }
    // Where it is once what it has rendered ends, at `at` on the context's clock.
    // `consumed` counts CONTENT frames, at `inRate`: the stream clock's units.
    report(at) {
      return { at, fill: Math.max(0, this.writeFrame - this.readFrame), inRate: this.inRate,
               under: this.under, over: this.over, consumed: this.readFrame };
    }
  }

  // The ring on the audio render thread: PCM in and reports out by its port.
  const PCM_RING_PROCESSOR_SRC = PcmRing.toString() + `
registerProcessor('pcm-ring', class extends AudioWorkletProcessor {
  constructor() {
    super();
    this.pcm = new PcmRing(sampleRate);
    this.quanta = 0;
    this.port.onmessage = (e) => this.pcm.push(e.data);
  }
  process(_inputs, outputs) {
    const L = outputs[0][0], R = outputs[0][1] || null;
    this.pcm.render(L, R);
    if (++this.quanta === 8) { // every ~21ms at 128 frames/quantum/48k
      this.quanta = 0;
      this.port.postMessage(this.pcm.report(currentTime + L.length / sampleRate));
    }
    return true;
  }
});
`;

  // Clock-locked AudioWorklet ring scheduler (the wasm_browser_audio sink).
  // Locking playback to the audio clock keeps the producer in step; a
  // per-block scheduler could only insert silence to catch up, compounding into
  // seconds of drift.
  // The ring is shared by BOTH the in-process path (buildHostImports below) and
  // the Worker bridge (runtime.html runs the kernel off-thread and forwards PCM
  // to the page, which owns the AudioContext — a Worker has none). ALWAYS runs
  // on the main thread. `onLog(level, msg)` surfaces once-per-second stats. Do
  // NOT reintroduce a block scheduler or a deep buffer — the ring is shallow
  // (~40ms) and clock-locked, so it's low-latency AND drift-free.
  // The kernel step pump, shared by the Worker and the main-thread page.
  // `kernel_step` returns how long the scheduler may wait, µs: 0 while work
  // is pending (a module bursting, a wake latched), u32::MAX when nothing is
  // due at all, else the time to its next window. A burst steps while the
  // answer is 0, until `budgetMs` or `stepMax`, and then yields through a
  // MessageChannel so the event loop runs between budget slices. Any other
  // answer ends the burst: the pump sleeps on a timer for that long, or with
  // no timer at all for u32::MAX, and `wake()` ends the sleep at once. Every
  // host completion a module waits on (input, socket and fetch data, a
  // decode, a frame, the audio lead) latches that module's wake through
  // `kernel_host_event` and then calls `wake()`; the kernel calls it too
  // (`host_wake_scheduler`) when it latches a wake from host context.
  //   o.step()          one kernel_step; returns its wait, µs
  //   o.budgetMs        most time one burst holds the thread
  //   o.stepMax         most steps one burst runs
  //   o.onTrap(err)     a step threw; the pump stops
  //   o.ended()         optional: whether the graph is over, asked before a sleep
  //   o.onEnd()         it is; the pump stops
  //   o.onPerf(stats)   every ~2 s: { ticksPerSec, bursts, budgetBound, sleeps }
  const NO_DEADLINE_US = 0xFFFFFFFF;
  // The wake of the pump running in this realm (a Worker or a page runs one).
  let pumpWake = null;
  function wakeScheduler() { if (pumpWake) pumpWake(); }
  function makePump(o) {
    const ch = new MessageChannel();
    let timer = 0, sleeping = false, stopped = false, posted = false;
    let diagTicks = 0, diagBursts = 0, diagBudgetBound = 0, diagSleeps = 0;
    let diagLast = performance.now();
    function post() {
      if (posted) return;
      posted = true;
      ch.port2.postMessage(0);
    }
    function burst() {
      posted = false;
      sleeping = false;
      timer = 0;
      if (stopped) return;
      const start = performance.now();
      let i = 0, sleepUs = 0, bound = true;
      for (; i < o.stepMax; i++) {
        try { sleepUs = o.step() >>> 0; diagTicks++; }
        catch (err) { stopped = true; o.onTrap(err); return; }
        if (sleepUs > 0) { bound = false; break; }
        if (performance.now() - start >= o.budgetMs) break;
      }
      diagBursts++;
      if (bound) diagBudgetBound++;
      const now = performance.now();
      if (o.onPerf && now - diagLast >= 2000) {
        const dt = (now - diagLast) / 1000;
        o.onPerf({ ticksPerSec: Math.round(diagTicks / dt), bursts: diagBursts,
                   budgetBound: diagBudgetBound, sleeps: diagSleeps });
        diagTicks = 0; diagBursts = 0; diagBudgetBound = 0; diagSleeps = 0; diagLast = now;
      }
      if (sleepUs === 0) {
        post();
        return;
      }
      if (o.ended && o.ended()) { stopped = true; o.onEnd(); return; }
      sleeping = true;
      diagSleeps++;
      if (sleepUs !== NO_DEADLINE_US) timer = setTimeout(burst, sleepUs / 1000);
    }
    ch.port1.onmessage = burst;
    const pump = {
      start: post,
      // End a sleep now: something the kernel reads has arrived.
      wake() {
        if (!sleeping || stopped) return;
        if (timer) clearTimeout(timer);
        sleeping = false;
        timer = 0;
        post();
      },
      stop() {
        stopped = true;
        if (timer) clearTimeout(timer);
        if (pumpWake === pump.wake) pumpWake = null;
      },
      sleeping: () => sleeping,
    };
    pumpWake = pump.wake;
    return pump;
  }

  // The page's visibility, as `kernel_surface_visibility` takes it: focused
  // (the page has input focus), visible (shown, focus elsewhere) or hidden
  // (a background tab, a minimised window, a locked phone, a frozen or
  // cached page).
  const VIS_FOCUSED = 0, VIS_VISIBLE = 1, VIS_HIDDEN = 2;
  function pageVisibility(win) {
    const d = win && win.document;
    if (!d) return VIS_FOCUSED;
    if (d.visibilityState === 'hidden') return VIS_HIDDEN;
    return (typeof d.hasFocus === 'function' && !d.hasFocus()) ? VIS_VISIBLE : VIS_FOCUSED;
  }
  // `cb(visibility)` once now and on each change of `pageVisibility(win)`.
  // A frozen page, or one leaving for the back-forward cache, is hidden
  // until it resumes. Returns the function that removes the listeners.
  function watchVisibility(win, cb) {
    let last = -1, frozen = false;
    const check = (e) => {
      const t = e && e.type;
      if (t === 'freeze' || t === 'pagehide') frozen = true;
      else if (t === 'resume' || t === 'pageshow') frozen = false;
      const v = frozen ? VIS_HIDDEN : pageVisibility(win);
      if (v === last) return;
      last = v;
      cb(v);
    };
    const on = [];
    const listen = (tgt, evt) => { if (tgt && tgt.addEventListener) { tgt.addEventListener(evt, check); on.push([tgt, evt]); } };
    for (const evt of ['visibilitychange', 'freeze', 'resume']) listen(win.document, evt);
    for (const evt of ['focus', 'blur', 'pagehide', 'pageshow']) listen(win, evt);
    check();
    return () => { for (const [tgt, evt] of on) tgt.removeEventListener(evt, check); };
  }

  // `onReady()` runs when the renderer becomes able to consume (the context
  // runs and a ring node is connected): the host wakes the audio sink, which
  // holds its PCM upstream until then. `onAudible(on)` runs when the sound
  // the sink sends starts being audible, and when it has been silent for
  // SILENCE_RELEASE_MS: the kernel runs an audio group in the background
  // only while it is audible. A hidden page whose sound has stopped
  // suspends its context, so the audio thread stops too; sound or the page
  // being seen again resumes it. `onHeld(on)` runs when the browser turns out
  // to be holding the page's sound back, which a click, a tap or a key ends,
  // and when it no longer is. `state()` is the sound's state as the surface's
  // authority reports it (`surface_traits::AUDIO_*`), and the authority looks
  // again whenever it changes.
  const AUDIO_UNREPORTED = 0;   // surface_traits::AUDIO_UNREPORTED
  const AUDIO_LOCKED = 1;       // surface_traits::AUDIO_LOCKED
  const AUDIO_RUNNING = 2;      // surface_traits::AUDIO_RUNNING
  const AUDIO_INTERRUPTED = 3;  // surface_traits::AUDIO_INTERRUPTED
  function createAudioScheduler(onLog, onReady, onAudible, onHeld) {
    onLog = onLog || (() => {});
    // Sample magnitude (of 32768) above which a block is sound, not
    // silence or dither.
    const AUDIBLE_FLOOR = 8;
    const SILENCE_RELEASE_MS = 3000;
    let audible = false, lastSoundT = 0, silenceTimer = 0;
    let pageHidden = false, suspendedForSilence = false;
    function noteBlock(peak) {
      if (peak <= AUDIBLE_FLOOR) return;
      lastSoundT = performance.now();
      if (!audible) {
        audible = true;
        if (onAudible) onAudible(true);
      }
      if (!silenceTimer) silenceTimer = setTimeout(checkSilence, SILENCE_RELEASE_MS);
    }
    function checkSilence() {
      silenceTimer = 0;
      if (!audible) return;
      const left = SILENCE_RELEASE_MS - (performance.now() - lastSoundT);
      if (left > 0) { silenceTimer = setTimeout(checkSilence, left); return; }
      audible = false;
      if (onAudible) onAudible(false);
      suspendIfIdle();
    }
    function suspendIfIdle() {
      if (audible || !pageHidden || !audioCtx || audioCtx.state !== 'running') return;
      suspendedForSilence = true;
      audioCtx.suspend().catch(() => {});
    }
    function resumeFromIdle() {
      if (!suspendedForSilence) return;
      suspendedForSilence = false;
      if (audioCtx && audioCtx.state !== 'closed') audioCtx.resume().catch(() => {});
    }
    // A context asked to run takes a moment to; one the browser holds back
    // stays as it is.
    const HELD_AFTER_MS = 500;
    let held = false, heldTimer = 0;
    // A context that is neither running nor held is on its way to one of
    // the two, or was paused here for its silence: the state stands.
    let soundState = AUDIO_UNREPORTED;
    function noteState() {
      const interrupted = !!audioCtx && audioCtx.state === 'interrupted';
      const next = !audioCtx || audioCtx.state === 'closed' ? AUDIO_UNREPORTED
        : audioCtx.state === 'running' ? AUDIO_RUNNING
        : held ? (interrupted ? AUDIO_INTERRUPTED : AUDIO_LOCKED)
        : soundState;
      if (next === soundState) return;
      soundState = next;
      window.__fluxor_audio_state = next;
      noteConditions(window);
    }
    const waitsForInput = () => wired && !suspendedForSilence
      && !!audioCtx && audioCtx.state !== 'running' && audioCtx.state !== 'closed';
    function noteHeld() {
      if (waitsForInput()) {
        if (!held && !heldTimer) heldTimer = setTimeout(() => { heldTimer = 0; setHeld(waitsForInput()); }, HELD_AFTER_MS);
        return;
      }
      if (heldTimer) { clearTimeout(heldTimer); heldTimer = 0; }
      setHeld(false);
    }
    function setHeld(on) {
      const changed = on !== held;
      held = on;
      noteState();
      if (changed && onHeld) onHeld(on);
    }
    const readyNow = () => { if (onReady && audioCtx && audioCtx.state === 'running' && workletNode) onReady(); };
    let audioCtx = null;
    let workletNode = null;       // the 'pcm-ring' AudioWorkletNode
    let workletInitStarted = false;
    let workletBlobUrl = null;
    // Race cushion only. The wasm sink now leaves canonical pre-gesture PCM in
    // Fluxor channels until ready()==true, so this must never become a second,
    // unbounded audio timeline in JavaScript.
    const pendingPcm = [];
    let pendingPcmFrames = 0;
    const PENDING_PCM_MS = 120;
    let unlockListenersInstalled = false;
    let waitingLogged = false;
    // The frames handed to the ring, and what it last reported: the frames it
    // had played, by `reportAt` on the context's clock (-1 before the first).
    // A report comes only every ~21 ms and waits behind busy main-thread work
    // (a kernel step burst), so by itself it is old, and by an unknown amount:
    // the ring is reckoned on from it by the clock it is stamped with.
    let givenFrames = 0, consumedFrames = 0, reportAt = -1;
    let ringInRate = 0, underCount = 0, overCount = 0;
    let realtimeBaseFrames = 0, realtimeBaseT = -1;
    // Phase-0 audio perf: lowest ring fill (ms) seen since the last [audio] tick
    // (the underflow-risk dip) + under/over at the last tick (for per-window deltas).
    let audioLeadMinMs = Infinity, audioPrevUnder = 0, audioPrevOver = 0;
    function ensureAudio(sampleRate) {
      if (!audioCtx) {
        audioCtx = new (window.AudioContext || window.webkitAudioContext)({ sampleRate });
        // Safari/WebKit can drop the context to 'interrupted' (its audio session was
        // taken) or 'suspended' AFTER it was running. While interrupted the worklet's
        // process() does NOT fire — no audio drains, the frame cursor freezes (so
        // video races ahead), and the on/off cycling sounds gurgly. Auto-resume on
        // every state change so it recovers without needing a fresh user gesture.
        audioCtx.onstatechange = () => {
          if (!audioCtx || audioCtx.state === 'closed') return;
          if (audioCtx.state === 'running') {
            waitingLogged = false;
            removeUnlockListeners();
            flushPending();
            readyNow();
          } else if (!suspendedForSilence) {
            // WebKit may require a new trusted gesture after an interruption.
            installUnlockListeners();
            audioCtx.resume().catch(() => {});
          }
          noteHeld();
        };
      }
      return audioCtx;
    }
    const plays = () => !!audioCtx && audioCtx.state === 'running' && !!workletNode;
    const contentRate = () => ringInRate || (audioCtx && audioCtx.sampleRate | 0) || 44100;
    // The content frames played by now: those of the last report, and what the
    // ring has played on since, to the end of what it was given.
    function playedFrames() {
      const since = reportAt < 0 ? 0 : Math.max(0, audioCtx.currentTime - reportAt);
      return Math.min(consumedFrames + since * contentRate(), givenFrames);
    }
    // The content frames given to the ring and not yet played.
    const leadFrames = () => (plays() ? givenFrames - playedFrames() : 0);
    // Fold one ring report (from the worklet port OR the ScriptProcessor
    // fallback) into the scheduler's reckoning. Shared so both audio
    // backends drive the identical stats/backpressure/cursor path.
    function applyRingReport(s) {
      ringInRate = s.inRate; reportAt = s.at;
      underCount = s.under; overCount = s.over; consumedFrames = s.consumed;
      if (realtimeBaseT < 0) { realtimeBaseT = performance.now(); realtimeBaseFrames = s.consumed; }
      // Phase-0 audio perf: the backend reports far more often than the 1 s
      // [audio] tick, so sample the LOW tail here — a near-0 dip between ticks
      // is a hair from underflow that the instantaneous snapshot would miss.
      if (s.inRate) { const lm = s.fill / s.inRate * 1000; if (lm < audioLeadMinMs) audioLeadMinMs = lm; }
    }
    // ScriptProcessorNode fallback for a NON-SECURE context (no AudioWorklet).
    // AudioWorklet is only exposed in a SECURE context (https:// or
    // http://localhost). Served over a plain-http LAN IP (e.g. a kiosk panel at
    // http://192.168.x.x) `ctx.audioWorklet` is undefined, so playback would be
    // silent. Presents the same `{ port: { postMessage } }` + `connect` surface
    // the rest of the scheduler expects from an AudioWorkletNode, so `schedule`,
    // `flushPending`, `ready` and the stats line are all backend-agnostic. The
    // ring lives on the main thread and is pulled by onaudioprocess against the
    // context clock — the same drift-free, clock-locked contract as the worklet.
    function ensureScriptProcessor(ctx) {
      const BUF = 4096; // ~85ms/block at 48k; large enough to stay ahead of main-thread jitter
      let sp;
      try { sp = ctx.createScriptProcessor(BUF, 0, 2); }
      catch (e) { sp = ctx.createScriptProcessor(BUF, 1, 2); } // some UAs reject 0 inputs
      const ring = new PcmRing(ctx.sampleRate | 0);
      sp.onaudioprocess = (e) => {
        const out = e.outputBuffer;
        ring.render(out.getChannelData(0), out.numberOfChannels > 1 ? out.getChannelData(1) : null);
        applyRingReport(ring.report(ctx.currentTime));
      };
      sp.connect(ctx.destination);
      // Node-like adapter: the scheduler only ever calls `.port.postMessage(msg)`
      // and `.connect()`; keep a ref to sp/ring so they're not GC'd.
      workletNode = { port: { postMessage: (msg) => ring.push(msg) },
                      connect: () => {}, _sp: sp, _ring: ring };
      onLog(2, '[audio] ScriptProcessor fallback ready (no AudioWorklet — non-secure context; ctx=' + ctx.state + ')');
      ctx.resume().catch(() => {});
      flushPending();
      readyNow();
    }
    // Kick off the (async) worklet module load + node creation exactly once.
    // addModule works on a suspended context, so the node is ready by the time
    // the gesture resumes playback. PCM that arrives meanwhile queues, then flushes.
    function ensureWorklet(ctx) {
      if (workletInitStarted) return;
      workletInitStarted = true;
      // Non-secure context (plain-http LAN IP): no AudioWorklet → fall back to a
      // ScriptProcessorNode so audio still plays instead of being disabled.
      if (!ctx.audioWorklet) { ensureScriptProcessor(ctx); return; }
      workletBlobUrl = URL.createObjectURL(new Blob([PCM_RING_PROCESSOR_SRC], { type: 'application/javascript' }));
      ctx.audioWorklet.addModule(workletBlobUrl).then(() => {
        const node = new AudioWorkletNode(ctx, 'pcm-ring', { numberOfInputs: 0, numberOfOutputs: 1, outputChannelCount: [2] });
        node.addEventListener('processorerror', (e) => {
          onLog(3, '[audio] AudioWorklet processorerror: ' + ((e && e.message) || 'render processor failed'));
        });
        node.port.onmessage = (e) => applyRingReport(e.data);
        node.connect(ctx.destination);
        workletNode = node;
        onLog(2, '[audio] fixed-rate worklet ready (ctx=' + ctx.state + ', rate=1.00) — resuming');
        ctx.resume().catch(() => {}); // kick it in case it came up suspended/interrupted
        flushPending();
        readyNow();
      }).catch((err) => { onLog(3, '[audio] worklet init failed: ' + (err && err.message || err)); });
    }
    const UNLOCK_EVENTS = ['pointerdown', 'pointerup', 'click', 'keydown', 'touchstart', 'touchend'];
    const hasDoc = (typeof document !== 'undefined');
    function installUnlockListeners() {
      if (!hasDoc || unlockListenersInstalled) return;
      for (const e of UNLOCK_EVENTS) document.addEventListener(e, unlockAudioOnGesture, true);
      unlockListenersInstalled = true;
    }
    function removeUnlockListeners() {
      if (!hasDoc || !unlockListenersInstalled) return;
      for (const e of UNLOCK_EVENTS) document.removeEventListener(e, unlockAudioOnGesture, true);
      unlockListenersInstalled = false;
    }
    function enqueuePending(msg) {
      const frames = msg.pcm.length >> 1;
      const maxFrames = Math.max(1, Math.ceil((msg.rate || 44100) * PENDING_PCM_MS / 1000));
      pendingPcm.push(msg);
      pendingPcmFrames += frames;
      while (pendingPcmFrames > maxFrames && pendingPcm.length > 1) {
        const old = pendingPcm.shift();
        pendingPcmFrames -= old.pcm.length >> 1;
      }
    }
    function flushPending() {
      if (!workletNode || !audioCtx || audioCtx.state !== 'running') return;
      for (const msg of pendingPcm) workletNode.port.postMessage(msg, [msg.pcm.buffer]);
      givenFrames += pendingPcmFrames;
      pendingPcm.length = 0;
      pendingPcmFrames = 0;
    }
    function unlockAudioOnGesture() {
      const ctx = ensureAudio(44100);
      ensureWorklet(ctx);
      if (ctx.state === 'running') { removeUnlockListeners(); flushPending(); return; }
      // Invoke resume synchronously in the trusted event task. Only completion is
      // asynchronous; Safari's autoplay policy depends on that distinction.
      ctx.resume().then(() => {
        if (ctx.state === 'running') { removeUnlockListeners(); flushPending(); }
      }).catch(() => {});
    }
    // Bring-up when a graph wires the sink (`wire`): create the context +
    // worklet and try to resume. With autoplay allowed (desktop with sound
    // permission, kiosk, headless) the resume succeeds without any gesture;
    // where it's blocked the context stays suspended until the unlock
    // listeners fire. It runs when the sink is bound, not on first PCM:
    // host_audio_ready() backpressures PCM upstream until ready()==true, so
    // "create the context on first host_audio_play" would never fire. A page
    // whose graph has no audio sink creates no AudioContext.
    let wired = false;
    function wire() {
      if (wired) return;
      wired = true;
      installUnlockListeners();
      if (typeof window !== 'undefined' && (window.AudioContext || window.webkitAudioContext)) {
        try { const ctx = ensureAudio(44100); ensureWorklet(ctx); ctx.resume().catch(() => {}); }
        catch (e) { onLog(3, '[audio] eager init failed: ' + ((e && e.message) || e)); }
        noteHeld();
      }
    }
    let audioPlayCalls = 0, audioPlayBytesAccepted = 0, audioPlayLastSurfaced = 0, audioPeakAbs = 0;
    function surfaceAudioStats() {
      const now = performance.now();
      if ((now - audioPlayLastSurfaced) < 1000) return;
      audioPlayLastSurfaced = now;
      const ctxState = audioCtx ? audioCtx.state : 'no-ctx';
      const ctxRate = audioCtx ? (audioCtx.sampleRate | 0) : 0;
      const rate = contentRate();
      const ringMs = leadFrames() / rate * 1000;
      // realtime = real frames consumed / (rate x wall). ~1.0 = producer keeps up.
      let realtime = 0;
      if (realtimeBaseT >= 0) {
        const wall = (now - realtimeBaseT) / 1000;
        if (wall > 0.05) realtime = (consumedFrames - realtimeBaseFrames) / (rate * wall);
      }
      // String concat (not `${}` template literals): host_shims.js is served as a
      // file whose `${` are env-escaped to `$${` and never collapsed, so template
      // interpolation here would print a stray `$` in this user-read diagnostic.
      // Per-window (this ~1 s tick) underflow/overflow deltas + the worst ring dip:
      // the actionable "new events since last tick" the cumulative counters hide.
      const dUnder = underCount - audioPrevUnder, dOver = overCount - audioPrevOver;
      audioPrevUnder = underCount; audioPrevOver = overCount;
      const leadMin = (audioLeadMinMs === Infinity) ? ringMs : audioLeadMinMs;
      audioLeadMinMs = Infinity;
      onLog(2,
        // Keep the historical field name for the existing realtime probes. It is
        // bytes accepted by this scheduler, not proof of hardware playback; cursor
        // and ctx carry that distinction.
        '[audio] calls=' + audioPlayCalls + ' bytes_played=' + audioPlayBytesAccepted +
        ' ring=' + ringMs.toFixed(0) + 'ms dip=' + leadMin.toFixed(0) + 'ms' +
        ' under=' + underCount + '(+' + dUnder + ') over=' + overCount + '(+' + dOver + ')' +
        ' realtime=' + realtime.toFixed(2) +
        ' played=' + Math.floor(consumedFrames) +
        ' peak=' + audioPeakAbs + ' ctx=' + ctxState + ' hw_rate=' + ctxRate);
      audioPeakAbs = 0;
    }
    return {
      // The graph has an audio sink: bring the context up (once).
      wire,
      // Whether `wire` has run.
      wired: () => wired,
      // Whether the sink's sound is audible now.
      audible: () => audible,
      state: () => soundState,
      // The page became `visibility` (`pageVisibility`): hidden and silent
      // suspends the context; seen again resumes it.
      visibility(v) {
        pageHidden = v === VIS_HIDDEN;
        if (pageHidden) suspendIfIdle();
        else resumeFromIdle();
      },
      // Schedule a block of interleaved Int16 PCM. `bytes` = the source byte count
      // for the stats (the in-process path passes the wasm byte length; the Worker
      // bridge can omit it). Converts to stereo-interleaved Float32 and hands it to
      // the ring processor — no AudioBufferSource, no running schedTime.
      schedule(i16, sampleRate, channels, bytes) {
        audioPlayCalls++;
        const ctx = ensureAudio(sampleRate);
        ensureWorklet(ctx);
        // A suspended context never resumes itself; the gesture-unlock handles it,
        // but resume() here is harmless (no-op when not allowed) and recovers if a
        // gesture already happened before the first PCM arrived.
        if (ctx.state !== 'running' && ctx.state !== 'closed' && !suspendedForSilence) ctx.resume().catch(() => {});
        const len = bytes != null ? bytes : i16.byteLength;
        const ch = Math.max(1, channels | 0);
        const rateHz = ctx.sampleRate | 0;
        const prevAudio = window.__fluxor_audio_traits;
        if (!prevAudio || prevAudio.channels !== ch || prevAudio.rateHz !== rateHz) {
          window.__fluxor_audio_traits = { channels: ch, rateHz };
          if (window.__fluxor_surface_traits && window.__fluxor_surface_traits.schedule) window.__fluxor_surface_traits.schedule();
        }
        const frames = Math.floor(i16.length / ch);
        if (!frames) { surfaceAudioStats(); return; }
        // interleaved Int16 (any channel count) -> stereo-interleaved Float32
        const f32 = new Float32Array(frames * 2);
        let blockPeak = 0;
        for (let f = 0; f < frames; f++) {
          const sl = i16[f * ch];
          const sr = ch > 1 ? i16[f * ch + 1] : sl;
          f32[f * 2] = sl / 32768;
          f32[f * 2 + 1] = sr / 32768;
          const al = sl < 0 ? -sl : sl, ar = sr < 0 ? -sr : sr;
          if (al > blockPeak) blockPeak = al;
          if (ar > blockPeak) blockPeak = ar;
        }
        if (blockPeak > audioPeakAbs) audioPeakAbs = blockPeak;
        noteBlock(blockPeak);
        if (blockPeak > AUDIBLE_FLOOR) resumeFromIdle();
        const msg = { pcm: f32, rate: sampleRate };
        if (workletNode && ctx.state === 'running') {
          workletNode.port.postMessage(msg, [f32.buffer]);
          // Port delivery and the worklet's fill report are asynchronous. Account
          // for this write immediately so host_audio_lead_us applies backpressure
          // within the same wasm scheduler burst instead of flooding a second of
          // retained startup PCM before the first report returns.
          givenFrames += frames;
        } else enqueuePending(msg);
        audioPlayBytesAccepted += len;
        surfaceAudioStats();
      },
      // The wasm sink uses this to distinguish an empty live ring from a browser
      // renderer that cannot consume anything yet. Returning false preserves PCM
      // upstream instead of silently throwing away the beginning of a stream.
      ready() {
        const ok = !!(audioCtx && audioCtx.state === 'running' && workletNode);
        if (!ok && !waitingLogged) {
          waitingLogged = true;
          onLog(2, '[audio] waiting for a tap to start/resume WebAudio');
        }
        return ok;
      },
      // Audio buffered in the ring (µs) — the kernel sink (wasm_browser_audio)
      // paces production to this so the pipeline locks to the audio clock. 0 until
      // the processor is up + running; ready() disambiguates unavailable from empty.
      leadUs: () => BigInt(Math.round(leadFrames() / contentRate() * 1_000_000)),
      // The master clock for the unified A/V present: `{ frames, rate }`, the
      // content sample frames whose audio has been PLAYED and the rate they play
      // at. Underflow silence does not advance them, so video remains
      // aligned to audio content even when the producer cannot sustain the
      // hardware rate. null until audio is running.
      played: () => (plays() ? { frames: playedFrames(), rate: contentRate() } : null),
    };
  }

  // The size of a response's body in bytes, or null when it is not known. A
  // body the browser decompresses is longer than the `Content-Length` it
  // came under, so a response with a content coding has none.
  function bodyLength(resp) {
    const coding = resp.headers.get('content-encoding');
    if (coding && coding !== 'identity') return null;
    const stated = resp.headers.get('content-length');
    const length = stated === null || stated === undefined || stated === '' ? NaN : Number(stated);
    return Number.isSafeInteger(length) && length >= 0 ? length : null;
  }

  // ── Host-extension registry ──
  // The host binding of a module this shim does not carry: a separately
  // served script calls FluxorHostExt.register(name, factory) at load, under
  // the module's name. When a module of that name is instantiated,
  // factory(ctx) returns its `host_*` functions; `ctx` gives them the
  // calling module's memory (`buffer()`, `view(ptr, len)`, `str(ptr, len)`)
  // and the page log (`log(level, msg)`). Idempotent across page + Worker
  // load orders.
  const FluxorHostExt = globalThis.FluxorHostExt = globalThis.FluxorHostExt || {
    _factories: new Map(),
    register(name, factory) { this._factories.set(name, factory); },
    has(name) { return this._factories.has(name); },
    create(name, ctx) { const f = this._factories.get(name); return f ? f(ctx) : null; },
  };


  // ── Page-captured input queues ────────────────────────────────────
  //
  // Input is captured where the DOM is — the page — into one
  // `__fluxor_<class>_queue` global per input class, and drained where the
  // kernel steps by the matching `host_<class>_pop` import. When the kernel
  // steps in a Worker those are two different globals, so the page moves
  // every class across in one message: `postInputBatch` on the page,
  // `putInputQueues` in the Worker. A class listed here crosses; nothing
  // else needs to know the list.
  //
  // Each class has a cap. A graph need not hold the module that drains a
  // class, and a queue nothing drains must not grow with every pointer
  // move: past its cap a queue loses its oldest records, on whichever side
  // it sits. The keyboard's queue loses its key labels first, so a label
  // never costs a key.
  const INPUT_QUEUE_CAPS = {
    keyboard: 1024,
    pointer: 1024,
    button: 256,
    gamepad: 256,
    action: 256,
    surface_traits: 64,
    text: 1024,
    accessibility_action: 256,
  };
  const INPUT_QUEUE_CLASSES = Object.keys(INPUT_QUEUE_CAPS);

  function inputQueueOf(win, cls) {
    const key = '__fluxor_' + cls + '_queue';
    return win[key] || (win[key] = []);
  }

  // Drop the oldest records of a class's queue past its cap.
  function capQueue(cls, queue) {
    let over = queue.length - INPUT_QUEUE_CAPS[cls];
    if (over <= 0) return;
    if (cls === 'keyboard') {
      for (let i = 0; i < queue.length && over > 0;) {
        if (queue[i].msg === KEY_MSG_LABEL) { queue.splice(i, 1); over--; } else i++;
      }
    }
    if (cls === 'surface_traits') {
      // Each kind is a snapshot: the last of one stays however many of the
      // other came after it.
      for (let i = 0; i < queue.length && over > 0;) {
        const { kind } = queue[i];
        if (queue.some((later, at) => at > i && later.kind === kind)) { queue.splice(i, 1); over--; } else i++;
      }
    }
    if (over > 0) queue.splice(0, over);
  }

  // The host built in this realm (`buildHostImports`) wakes the modules that
  // drain an input class when records reach its queue; a realm with no host
  // (the page while the kernel steps in a Worker) wakes nobody here, and the
  // Worker wakes them when the batch lands (`putInputQueues`).
  let inputArrived = null;
  function noteInput(cls) { if (inputArrived) inputArrived(cls); }

  // Append one record to a class queue, within the class's cap. Every
  // producer on the page pushes through here, or calls `noteInput` after a
  // push of its own.
  function pushInput(win, cls, rec) {
    const queue = inputQueueOf(win, cls);
    queue.push(rec);
    capQueue(cls, queue);
    noteInput(cls);
  }

  // Empty every non-empty class queue into `{ class: records[] }`, or null
  // when nothing is waiting.
  function takeInputQueues(win) {
    let batch = null;
    for (const cls of INPUT_QUEUE_CLASSES) {
      const q = win['__fluxor_' + cls + '_queue'];
      if (q && q.length) (batch || (batch = {}))[cls] = q.splice(0);
    }
    return batch;
  }

  // Append a batch from `takeInputQueues` to this side's class queues, in
  // the order it was captured, each within its cap.
  function putInputQueues(win, batch) {
    if (!batch) return;
    for (const cls of INPUT_QUEUE_CLASSES) {
      const recs = batch[cls];
      if (!recs || !recs.length) continue;
      const queue = inputQueueOf(win, cls);
      for (const rec of recs) queue.push(rec);
      capQueue(cls, queue);
      noteInput(cls);
    }
  }

  // Page side of the Worker bridge: post every class queue the page has
  // captured since the last call as one `input` message. Returns whether a
  // message was posted.
  function postInputBatch(win, post) {
    const queues = takeInputQueues(win);
    if (!queues) return false;
    post({ type: 'input', queues });
    return true;
  }

  // ── Gamepad API producer (wasm_browser_gamepad) ───────────────────
  //
  // Polls `navigator.getGamepads()` once per animation frame and pushes
  // `input::gamepad` records into `__fluxor_gamepad_queue` when a pad
  // changes: on attach a MSG_CONNECTION, a MSG_STATE and a MSG_STATE_EXT,
  // each of the two states again when anything in it changes, and on detach
  // a MSG_CONNECTION and both states released (connected = 0, nothing held)
  // so a consumer that reads only states lets go of what was held. A pad at
  // rest sends nothing. Browser indices at or past the contract's
  // MAX_GAMEPADS are not reported. Runs on the page — a Worker has no
  // Gamepad API — in both main-thread and Worker mode.
  //
  // MSG_STATE_EXT holds the browser's buttons from 16 on, the centre button
  // the first of them, and how far buttons 6 and 7, the triggers, are
  // pulled.
  //
  // HIDDEN. A hidden page gets no animation frame, so no release would
  // reach it: when the page is hidden every pad that holds something sends
  // states with nothing held, and the first frame after it is seen again
  // sends what is held then.
  //
  // MAPPING. A pad the browser gives the standard layout is reported as it
  // is. One it leaves in the device's own numbering is put into the
  // standard layout by its row in `gamepads.txt` (below) and reported as
  // MAPPING_STANDARD; with no row it is reported as it is, MAPPING_LEGACY.
  //
  // SLOTS. The contract has MAX_GAMEPADS slots and two producers fill
  // them: this poller, and the pads a presentation overlay draws on the
  // page (`makeHostSinks`, browser_overlay_runtime.js). One table,
  // `__fluxor_gamepad_slots`, says who holds each slot, so the two never
  // answer on the same one. A drawn pad holds the slot its shell declares
  // (`'virtual'`); a pad the browser reports takes the slot of its own
  // `Gamepad.index` when nobody holds it, else the lowest free one
  // (`'physical:<index>'`), and moves when a drawn pad claims the slot it
  // had.
  //
  // RUMBLE. `rumble(m)` plays a CMD_RUMBLE on the pad holding its slot,
  // through `Gamepad.vibrationActuator`; a drawn pad, a pad with no motors
  // and a browser with no such API ignore it. An effect the browser plays
  // ends by itself, so a level held until the next command is played again
  // before it runs out, by a timer that exists only while the level is
  // held. Motors stop when the page is hidden, when their pad goes, and on
  // `stopRumble()`, and stay stopped until the next command.
  const GAMEPAD_SLOTS = 4;                  // gamepad::MAX_GAMEPADS
  const GAMEPAD_MSG_STATE = 0x01;           // gamepad::MSG_STATE
  const GAMEPAD_MSG_CONNECTION = 0x02;      // gamepad::MSG_CONNECTION
  const GAMEPAD_MSG_STATE_EXT = 0x03;       // gamepad::MSG_STATE_EXT
  const GAMEPAD_MAPPING_STANDARD = 0;       // gamepad::MAPPING_STANDARD
  const GAMEPAD_MAPPING_LEGACY = 1;         // gamepad::MAPPING_LEGACY
  const GAMEPAD_BTN_L2 = 6;                 // gamepad::BTN_L2
  const GAMEPAD_BTN_R2 = 7;                 // gamepad::BTN_R2
  const GAMEPAD_TRIGGER_MAX = 32767;        // gamepad::TRIGGER_MAX
  const GAMEPAD_EFFECT_STOP = 0;            // gamepad::EFFECT_STOP
  const GAMEPAD_EFFECT_DUAL_RUMBLE = 1;     // gamepad::EFFECT_DUAL_RUMBLE
  const RUMBLE_EFFECT_MS = 5000;  // the longest effect a browser plays
  const RUMBLE_REARM_MS = 4500;   // a longer level is played again this long after

  function gamepadSlots(win) {
    return win.__fluxor_gamepad_slots
      || (win.__fluxor_gamepad_slots = new Array(GAMEPAD_SLOTS).fill(null));
  }

  function gamepadAxis(v) {
    v = Number(v);
    if (!(v === v)) return 0;
    if (v > 1) v = 1; else if (v < -1) v = -1;
    return Math.round(v * 32767);
  }
  function gamepadTrigger(button) {
    const v = button ? Number(button.value) || 0 : 0;
    return Math.round(Math.max(0, Math.min(1, v)) * GAMEPAD_TRIGGER_MAX);
  }

  // USB ids from `Gamepad.id`, which carries them as
  // "… (… Vendor: 045e Product: 028e)" or "45e-28e-…" depending on the
  // browser, not always with their leading zeros; 0/0 when it carries
  // neither.
  function gamepadUsbIds(id) {
    const s = String(id || '');
    const m = /Vendor:\s*([0-9a-f]{1,4})\s+Product:\s*([0-9a-f]{1,4})\b/i.exec(s)
      || /^([0-9a-f]{1,4})-([0-9a-f]{1,4})-/i.exec(s);
    return m
      ? { vendorId: parseInt(m[1], 16), productId: parseInt(m[2], 16) }
      : { vendorId: 0, productId: 0 };
  }

  // What a pad in the standard layout holds, as both states carry it.
  function gamepadSnapshot(g) {
    let low = 0, high = 0;
    const buttons = g.buttons || [];
    for (let i = 0; i < 32 && i < buttons.length; i++) {
      const b = buttons[i];
      if (!b || !(b.pressed || b.value > 0.5)) continue;
      if (i < 16) low |= 1 << i; else high |= 1 << (i - 16);
    }
    const axes = g.axes || [];
    return {
      buttonBits: low,
      axisLx: gamepadAxis(axes[0]), axisLy: gamepadAxis(axes[1]),
      axisRx: gamepadAxis(axes[2]), axisRy: gamepadAxis(axes[3]),
      buttonBitsExt: high,
      l2: gamepadTrigger(buttons[GAMEPAD_BTN_L2]), r2: gamepadTrigger(buttons[GAMEPAD_BTN_R2]),
    };
  }
  const GAMEPAD_RELEASED = gamepadSnapshot({});
  const GAMEPAD_STATE_FIELDS = ['buttonBits', 'axisLx', 'axisLy', 'axisRx', 'axisRy'];
  const GAMEPAD_EXT_FIELDS = ['buttonBitsExt', 'l2', 'r2'];

  // ── Pads in their own numbering (gamepads.txt) ──
  //
  // `gamepads.txt`, served beside this file, says for a pad which of the
  // device's buttons, axes and hats is each part of the standard pad; its
  // header is the format. Its numbers are the ones the operating system's
  // driver gives the pad, so it is read only where the browser takes its
  // numbers from there too (`numberedByDriver`).
  //
  // THE BROWSER'S NUMBERS are the table's but for the hats. A browser has
  // no hats: it lists the driver's axes in ascending order of their codes,
  // and a hat is two axes there, x then y, whose codes follow those of the
  // sticks, triggers and pedals. So the table's axis n is the browser's
  // axis n, and with H hats, hat h is the two axes at
  // `axes.length - 2 * (H - h)`. H is taken from the row, as the highest
  // hat it uses and one more. A hat's x is -1 left and 1 right, its y -1 up
  // and 1 down.
  //
  // WHICH ROW. A browser tells a pad's vendor and product and not its
  // version, on which the table may have several rows. Of those the pad has
  // the parts for, a version with its top bit set comes first: it says the
  // pad has a driver of its own, which numbers it otherwise than the
  // general one does. Then the first in the table's order. A row may name a
  // part or two the browser does not list (a key beside the pad's buttons),
  // which then read as not pressed; a row that names more is for another
  // device.
  const PAD_TABLE_FILE = 'gamepads.txt';
  const PAD_BUTTONS = 17;           // parts of a row that are buttons, 0..=16
  const PAD_PARTS = 21;             // and after them the four stick axes
  const PAD_PARTS_MISSING_MAX = 2;
  const PAD_VERSION_OWN_DRIVER = 0x8000;
  // Where this file was served from: the table is beside it.
  const HOST_SCRIPT_URL = (typeof document !== 'undefined' && document.currentScript
    && document.currentScript.src) || '';

  // Whether this browser takes a pad's numbers from the operating system's
  // driver, and that system is the table's. Android's does not, though it
  // may name the same system.
  function numberedByDriver(nav) {
    const brand = nav.userAgentData && nav.userAgentData.platform;
    if (brand) return ['Linux', 'Chrome OS', 'Chromium OS'].includes(brand);
    return String(nav.platform || '').startsWith('Linux') && !/Android/.test(nav.userAgent || '');
  }

  // One part of a row: `{ button }`, `{ axis, half, reversed }`, `{ hat, dir }`,
  // null for a part the pad does not have; undefined for text that is none.
  function padPart(text) {
    if (text === '') return null;
    let m = /^\d+$/.exec(text);
    if (m) return { button: Number(text) };
    m = /^a(\d+)(~?)$/.exec(text);
    if (m) return { axis: Number(m[1]), half: false, reversed: m[2] !== '' };
    m = /^([+-])a(\d+)$/.exec(text);
    if (m) return { axis: Number(m[2]), half: true, reversed: m[1] === '-' };
    m = /^h(\d+)\.([1248])$/.exec(text);
    if (m) return { hat: Number(m[1]), dir: Number(m[2]) };
    return undefined;
  }

  // The table as a map from `vendor << 16 | product` to its rows in order.
  function parsePadTable(text) {
    const table = new Map();
    for (const line of String(text).split('\n')) {
      const m = /^([0-9a-f]{4}) ([0-9a-f]{4}) ([0-9a-f]{4}) (\S+)/.exec(line);
      if (!m) continue;
      const parts = m[4].split(',').map(padPart);
      if (parts.length !== PAD_PARTS || parts.includes(undefined)) continue;
      // A stick is a whole axis.
      if (parts.slice(PAD_BUTTONS).some((p) => p && (p.axis === undefined || p.half))) continue;
      const hats = parts.reduce((n, p) => (p && p.hat !== undefined ? Math.max(n, p.hat + 1) : n), 0);
      const key = parseInt(m[1], 16) * 0x10000 + parseInt(m[2], 16);
      if (!table.has(key)) table.set(key, []);
      table.get(key).push({ version: parseInt(m[3], 16), parts, hats });
    }
    return table;
  }

  // The row for a pad, or null.
  function padRow(table, ids, g) {
    const buttons = (g.buttons || []).length;
    const axes = (g.axes || []).length;
    const fits = (row) => {
      const plain = axes - 2 * row.hats;
      return row.parts.filter((p) => p && (p.button !== undefined ? p.button >= buttons
        : (p.axis !== undefined ? p.axis >= plain : plain < 0))).length <= PAD_PARTS_MISSING_MAX;
    };
    const rows = (table.get(ids.vendorId * 0x10000 + ids.productId) || []).filter(fits);
    return rows.find((row) => row.version & PAD_VERSION_OWN_DRIVER) || rows[0] || null;
  }

  // The function that reads a pad by `row`, as the buttons and axes of a
  // standard one.
  function padRemapper(row) {
    // A trigger that is a whole axis rests at one end of it, but a browser
    // reads 0 for an axis until it first moves: such an axis is at rest
    // until it has read something else.
    const moved = new Set();
    return (g) => {
      const axes = g.axes || [];
      const buttons = g.buttons || [];
      const at = (n) => Number(axes[n]) || 0;
      const push = (p) => (p.reversed ? -at(p.axis) : at(p.axis));
      const pulled = (value) => ({ pressed: value > 0.5, value });
      const button = (p) => {
        if (!p) return pulled(0);
        if (p.button !== undefined) return buttons[p.button] || pulled(0);
        if (p.hat !== undefined) {
          const x = axes.length - 2 * (row.hats - p.hat);
          const along = p.dir === 1 || p.dir === 4 ? at(x + 1) : at(x);
          return pulled((p.dir === 1 || p.dir === 8 ? -along : along) > 0.5 ? 1 : 0);
        }
        const v = push(p);
        if (p.half) return pulled(Math.max(0, v));
        if (v !== 0) moved.add(p.axis);
        return pulled(moved.has(p.axis) ? (v + 1) / 2 : 0);
      };
      return {
        buttons: row.parts.slice(0, PAD_BUTTONS).map(button),
        axes: row.parts.slice(PAD_BUTTONS).map((p) => (p ? push(p) : 0)),
      };
    };
  }

  // The poller of this realm (a page runs one), which a rumble command
  // reaches when the kernel steps on the page.
  let pagePads = null;

  // `opts.noAutoWire` leaves the animation-frame loop off so a caller can
  // drive `poll()` itself. A page that hands its queues to a Worker installs
  // this before it starts to, so what a hidden page lets go of is in the
  // last batch. Returns `{ poll, rumble, stopRumble, stop }`; `poll()`
  // answers the number of records it pushed.
  function installGamepadPoller(win, opts) {
    opts = opts || {};
    const nav = win.navigator;
    const slots = gamepadSlots(win);
    // browser index → { id, slot, tag, read, mapping, vendorId, productId, state }
    const held = new Map();
    let hidden = false;

    function connection(slot, connected, ent) {
      return { kind: GAMEPAD_MSG_CONNECTION, gamepadId: slot, connected,
               mapping: ent.mapping, vendorId: ent.vendorId, productId: ent.productId };
    }
    function state(slot, connected, st) {
      return { kind: GAMEPAD_MSG_STATE, gamepadId: slot, connected, buttonBits: st.buttonBits,
               axisLx: st.axisLx, axisLy: st.axisLy, axisRx: st.axisRx, axisRy: st.axisRy };
    }
    function ext(slot, connected, st) {
      return { kind: GAMEPAD_MSG_STATE_EXT, gamepadId: slot, connected,
               buttonBitsExt: st.buttonBitsExt, l2: st.l2, r2: st.r2 };
    }
    const differs = (a, b, fields) => fields.some((f) => a[f] !== b[f]);
    // The records that take a pad from what it last said to `now`.
    function changes(ent, now) {
      const recs = [];
      if (differs(ent.state, now, GAMEPAD_STATE_FIELDS)) recs.push(state(ent.slot, 1, now));
      if (differs(ent.state, now, GAMEPAD_EXT_FIELDS)) recs.push(ext(ent.slot, 1, now));
      ent.state = now;
      return recs;
    }
    // Push `{ slot, recs }` in slot order; the number of records pushed.
    function pushAll(out) {
      let pushed = 0;
      for (const o of out.sort((a, b) => a.slot - b.slot)) {
        for (const rec of o.recs) { pushInput(win, 'gamepad', rec); pushed++; }
      }
      return pushed;
    }

    // The connected pads the contract has slots for, by browser index.
    function connectedPads() {
      let pads = null;
      // getGamepads throws where a permissions policy blocks the API.
      try { pads = nav && nav.getGamepads ? nav.getGamepads() : null; } catch (e) { pads = null; }
      const present = new Map();
      for (const g of Array.from(pads || [])) {
        if (g && g.connected && g.index >= 0 && g.index < GAMEPAD_SLOTS) present.set(g.index, g);
      }
      return present;
    }

    // The table is fetched once, when the first pad that may need it
    // connects. One that cannot be had is an empty one.
    let padTable = null;
    let padTableAsked = false;
    function askPadTable() {
      if (padTableAsked) return;
      padTableAsked = true;
      const settle = (table) => { padTable = table; wake(); };
      let answer;
      try {
        answer = Promise.resolve(win.fetch(HOST_SCRIPT_URL.replace(/[^/]*$/, PAD_TABLE_FILE)));
      } catch (_) { answer = Promise.reject(new Error('no fetch')); }
      answer.then((r) => (r.ok ? r.text() : '')).then(parsePadTable).then(settle, () => settle(new Map()));
    }
    // How a pad is read, `{ mapping, read }`; null while the table that says
    // is on its way, and the pad is not reported until it is here.
    function readerOf(g, ids) {
      const read = (pad) => pad;
      if (g.mapping === 'standard') return { mapping: GAMEPAD_MAPPING_STANDARD, read };
      if ((ids.vendorId || ids.productId) && numberedByDriver(nav)) {
        if (!padTable) { askPadTable(); return null; }
        const row = padRow(padTable, ids, g);
        if (row) return { mapping: GAMEPAD_MAPPING_STANDARD, read: padRemapper(row) };
      }
      return { mapping: GAMEPAD_MAPPING_LEGACY, read };
    }

    function poll() {
      if (hidden) return 0;
      const present = connectedPads();
      const out = []; // { slot, recs }

      // Pads that went away or gave their index to another, and pads whose
      // slot a drawn pad now holds. The drawn pad answers there, in states
      // that say nothing of the centre button and the triggers, so those
      // are let go.
      for (const [index, ent] of held) {
        const owned = slots[ent.slot] === ent.tag;
        const g = present.get(index);
        if (g && g.id === ent.id && owned) continue;
        held.delete(index);
        stopMotor(ent.slot);
        if (!owned) {
          if (differs(ent.state, GAMEPAD_RELEASED, GAMEPAD_EXT_FIELDS)) {
            out.push({ slot: ent.slot, recs: [ext(ent.slot, 1, GAMEPAD_RELEASED)] });
          }
          continue;
        }
        slots[ent.slot] = null;
        out.push({ slot: ent.slot, recs: [connection(ent.slot, 0, ent),
          state(ent.slot, 0, GAMEPAD_RELEASED), ext(ent.slot, 0, GAMEPAD_RELEASED)] });
      }

      for (const index of Array.from(present.keys()).sort((a, b) => a - b)) {
        const g = present.get(index);
        let ent = held.get(index);
        if (!ent) {
          const ids = gamepadUsbIds(g.id);
          const reader = readerOf(g, ids);
          if (!reader) continue;
          const slot = slots[index] === null ? index : slots.indexOf(null);
          if (slot < 0) continue; // every slot is held
          ent = Object.assign({ id: g.id, slot, tag: 'physical:' + index }, ids, reader);
          ent.state = gamepadSnapshot(ent.read(g));
          slots[slot] = ent.tag;
          held.set(index, ent);
          out.push({ slot, recs: [connection(slot, 1, ent), state(slot, 1, ent.state), ext(slot, 1, ent.state)] });
          continue;
        }
        const recs = changes(ent, gamepadSnapshot(ent.read(g)));
        if (recs.length) out.push({ slot: ent.slot, recs });
      }
      return pushAll(out);
    }

    // ── Rumble ──
    const motors = new Map(); // slot → { actuator, strong, weak, left, timer }

    function stopMotor(slot) {
      const motor = motors.get(slot);
      if (!motor) return;
      forgetMotor(slot, motor);
      const a = motor.actuator;
      try {
        Promise.resolve(typeof a.reset === 'function' ? a.reset()
          : a.playEffect('dual-rumble', { duration: 0, strongMagnitude: 0, weakMagnitude: 0 }))
          .catch(() => {});
      } catch (_) { /* the pad has gone, and its motors with it */ }
    }
    function forgetMotor(slot, motor) {
      if (motor.timer) win.clearTimeout(motor.timer);
      motor.timer = 0;
      if (motors.get(slot) === motor) motors.delete(slot);
    }
    function stopRumble() { for (const slot of Array.from(motors.keys())) stopMotor(slot); }
    // Play the next stretch of a level, and come back for the one after
    // while there is one.
    function play(slot, motor) {
      const duration = Math.min(motor.left, RUMBLE_EFFECT_MS);
      motor.timer = 0;
      if (motor.left > duration) {
        motor.timer = win.setTimeout(() => {
          motor.left -= RUMBLE_REARM_MS;
          play(slot, motor);
        }, RUMBLE_REARM_MS);
      }
      // An actuator that refuses the effect is not asked again.
      const refused = () => forgetMotor(slot, motor);
      try {
        Promise.resolve(motor.actuator.playEffect('dual-rumble', {
          startDelay: 0, duration,
          strongMagnitude: motor.strong / 255, weakMagnitude: motor.weak / 255,
        })).catch(refused);
      } catch (_) { refused(); }
    }
    // `m` is `{ gamepadId, effectKind, durationMs, strong, weak }`, a
    // CMD_RUMBLE by field.
    function rumble(m) {
      const slot = m.gamepadId;
      if (m.effectKind !== GAMEPAD_EFFECT_STOP && m.effectKind !== GAMEPAD_EFFECT_DUAL_RUMBLE) return;
      if (hidden || m.effectKind === GAMEPAD_EFFECT_STOP || !(m.strong || m.weak)) {
        stopMotor(slot);
        return;
      }
      let actuator = null;
      for (const [index, ent] of held) {
        if (ent.slot !== slot || slots[slot] !== ent.tag) continue;
        const g = connectedPads().get(index);
        actuator = (g && g.vibrationActuator) || null;
      }
      if (!actuator || typeof actuator.playEffect !== 'function') return;
      const was = motors.get(slot);
      if (was) forgetMotor(slot, was);
      const motor = { actuator, strong: m.strong, weak: m.weak, left: m.durationMs || Infinity, timer: 0 };
      motors.set(slot, motor);
      play(slot, motor);
    }

    // The loop runs only while a pad is connected, or one still held has
    // its release to report: with no pad, no animation frame wakes the page.
    // A pad arriving is announced by `gamepadconnected`.
    let running = false;
    let handle = 0;
    const frame = () => {
      handle = 0;
      if (!running) return;
      poll();
      if (held.size || connectedPads().size) handle = win.requestAnimationFrame(frame);
    };
    const wake = () => {
      if (running && !handle) handle = win.requestAnimationFrame(frame);
    };
    if (!opts.noAutoWire && nav && nav.getGamepads && typeof win.requestAnimationFrame === 'function') {
      running = true;
      if (typeof win.addEventListener === 'function') win.addEventListener('gamepadconnected', wake);
      if (connectedPads().size) wake();
    }
    const stopVisibility = watchVisibility(win, (v) => {
      if ((v === VIS_HIDDEN) === hidden) return;
      hidden = v === VIS_HIDDEN;
      if (!hidden) { wake(); return; }
      stopRumble();
      const out = [];
      for (const ent of held.values()) {
        if (slots[ent.slot] === ent.tag) out.push({ slot: ent.slot, recs: changes(ent, GAMEPAD_RELEASED) });
      }
      pushAll(out);
    });
    function stop() {
      if (running && typeof win.removeEventListener === 'function') {
        win.removeEventListener('gamepadconnected', wake);
      }
      running = false;
      if (handle && typeof win.cancelAnimationFrame === 'function') win.cancelAnimationFrame(handle);
      handle = 0;
      stopVisibility();
      stopRumble();
      if (pagePads === poller) pagePads = null;
    }
    const poller = { poll, rumble, stopRumble, stop };
    pagePads = poller;
    return poller;
  }

  // ── Surface geometry ──────────────────────────────────────────────
  //
  // SURFACE PIXELS are the pixels of the raster presented on a surface,
  // whatever size the page lays its canvas out at. Pointer positions,
  // pixel wheel deltas and accessibility bounds are all in them.
  // `surfaceGeometry` answers the canvas of a surface element, where the
  // page shows it, the raster's extent, and the surface pixels per CSS
  // pixel on each axis: the one mapping the pointer listeners, the wheel
  // producer and the accessibility mirror share. A surface with no canvas
  // is the canonical 960 x 540.
  //
  // The raster's extent is the canvas's own `width` x `height`, except for
  // a canvas whose control was transferred to a Worker: its attributes
  // stay as they were when it left, so the page records the extent the
  // kernel last presented there (`noteSurfaceExtent`, from the Worker's
  // `canvas-frame` message) and that is used instead.
  const surfaceExtents = new WeakMap();
  function noteSurfaceExtent(canvas, width, height) {
    if (canvas && width > 0 && height > 0) surfaceExtents.set(canvas, { width, height });
  }
  function surfaceGeometry(el) {
    const isCanvas = el && el.tagName && String(el.tagName).toUpperCase() === 'CANVAS';
    const canvas = isCanvas ? el : (el && el.querySelector ? el.querySelector('canvas') : null);
    const target = canvas || el;
    const rect = target.getBoundingClientRect();
    const noted = canvas ? surfaceExtents.get(canvas) : null;
    const width = (noted && noted.width) || (canvas && canvas.width) || 960;
    const height = (noted && noted.height) || (canvas && canvas.height) || 540;
    return {
      canvas, rect, width, height,
      sx: width / (rect.width || width),
      sy: height / (rect.height || height),
    };
  }
  // A page position in surface pixels.
  function surfacePoint(el, clientX, clientY) {
    const g = surfaceGeometry(el);
    return {
      x: Math.round((clientX - g.rect.left) * g.sx),
      y: Math.round((clientY - g.rect.top) * g.sy),
    };
  }

  // ── Display stack ─────────────────────────────────────────────────
  //
  // One display made of several surfaces laid over each other. The upper
  // ones are transparent where nothing is drawn. A picture can also say where
  // the surfaces under it show (`abi::contracts::video_placement`): the hole
  // it left for each, in its own pixels. The surface's element is then the
  // hole's box, cutting a canvas that is moved and scaled so that the right
  // part of it falls there. No pixel of it is read.

  const PLACE_RECORD_SIZE = 48; // video_placement::RECORD_SIZE
  const PLACE_OFF_INPUT = 2;    // video_placement::OFF_INPUT
  const PLACE_OFF_FILTER = 3;   // video_placement::OFF_FILTER
  const PLACE_OFF_SHOW = 8;     // video_placement::OFF_SHOW
  const PLACE_OFF_RADII = 16;   // video_placement::OFF_RADII
  const PLACE_OFF_DST = 24;     // video_placement::OFF_DST
  const PLACE_OFF_SRC = 40;     // video_placement::OFF_SRC
  const PLACE_LAYERS_MAX = 15;  // video_placement::LAYERS_MAX
  const FILTER_NEAREST = 0;     // video_draw::FILTER_NEAREST

  // The layers in `bytes`, whole records a module has checked. `show`,
  // `radii` and `dst` are in the pixels of the picture they lie under, `src`
  // in the layer's own. A record that shows nothing is a set's that places
  // nothing.
  function readLayers(bytes) {
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const layers = [];
    for (let at = 0; at + PLACE_RECORD_SIZE <= bytes.byteLength; at += PLACE_RECORD_SIZE) {
      const words = (off) => [0, 2, 4, 6].map((i) => dv.getUint16(at + off + i, true));
      const rect = ([x, y, w, h]) => ({ x, y, w, h });
      layers.push({
        input: dv.getUint8(at + PLACE_OFF_INPUT),
        filter: dv.getUint8(at + PLACE_OFF_FILTER),
        show: rect(words(PLACE_OFF_SHOW)),
        radii: words(PLACE_OFF_RADII),
        dst: rect([0, 4, 8, 12].map((i) => dv.getInt32(at + PLACE_OFF_DST + i, true) / 64)),
        src: rect(words(PLACE_OFF_SRC)),
      });
    }
    return layers.filter((l) => l.show.w > 0);
  }

  // `holder` is the element whose children the surfaces are, and what a
  // fullscreen action shows. `surfaces` are bottom to top: `id`, the
  // element `el`, and for one that shows in a hole of a picture above it,
  // the raster input `input` that picture knows it by. Such a surface is
  // hidden until it is placed, whenever a frame leaves it out, and while the
  // part of it a frame names lies outside its canvas.
  //
  // Returns `{ frame, place, layout, stop }`: `frame(id, width, height)`
  // after each frame shown, `place(m)` with what `onCanvasLayers` gave, and
  // `layout()` when the page has moved.
  function createDisplayStack(win, holder, surfaces) {
    holder.setAttribute('data-display-stack', '');
    const stack = surfaces.map((s, at) => ({
      id: s.id, el: s.el, input: s.input, at, canvas: null, width: 0, height: 0,
    }));
    const byId = (id) => stack.find((s) => s.id === id);
    const holed = (s) => s.input !== undefined && s.input !== null;
    const placed = new Map(); // surface id → what it last said lies under it
    for (const s of stack) {
      Object.assign(s.el.style, { position: 'absolute', inset: '0', zIndex: String(s.at * (PLACE_LAYERS_MAX + 1)) });
      if (s.at < stack.length - 1) s.el.style.pointerEvents = 'none';
      if (holed(s)) s.el.style.visibility = 'hidden';
    }

    const px = (v) => (Math.round(v * 1000) / 1000) + 'px';
    // The part of `src` that lies on a canvas of `width` x `height`, or null
    // when none does. A picture that shows a surface through a hole never
    // sees it, and may name more than the canvas has (0, 0, 65535, 65535 is
    // all of it): the cut is the display's, and what is left fills `dst`.
    const cut = (src, width, height) => {
      const w = Math.min(src.x + src.w, width) - src.x;
      const h = Math.min(src.y + src.h, height) - src.y;
      return w > 0 && h > 0 ? { x: src.x, y: src.y, w, h } : null;
    };
    function lay(s, over, layer, order) {
      const { show, radii } = layer;
      const inner = surfaceGeometry(s.el);
      const src = inner.canvas ? cut(layer.src, inner.width, inner.height) : layer.src;
      if (!src) {
        s.el.style.visibility = 'hidden';
        return;
      }
      const g = surfaceGeometry(over.el);
      const box = holder.getBoundingClientRect();
      const m = placed.get(over.id);
      const kx = g.rect.width / m.width;
      const ky = g.rect.height / m.height;
      Object.assign(s.el.style, {
        visibility: 'visible',
        zIndex: String((over.at - 1) * (PLACE_LAYERS_MAX + 1) + 1 + order),
        inset: 'auto', overflow: 'hidden',
        left: px(g.rect.left - box.left - (holder.clientLeft || 0) + show.x * kx),
        top: px(g.rect.top - box.top - (holder.clientTop || 0) + show.y * ky),
        width: px(show.w * kx), height: px(show.h * ky),
        borderRadius: radii.map((r) => px(r * kx)).join(' ') + ' / ' + radii.map((r) => px(r * ky)).join(' '),
      });
      if (!inner.canvas) return;
      // Where `src` falls, from the hole's corner. A pixel of the hole that
      // `dst` covers in part belongs to the layer whole, so an edge that
      // stands inside its pixel is moved out to it.
      const edges = (at, len, from, size) => {
        const a = at - from, b = a + len;
        return [a > 0 && a < 1 ? 0 : a, b < size && b > size - 1 ? size : b];
      };
      const [x0, x1] = edges(layer.dst.x, layer.dst.w, show.x, show.w);
      const [y0, y1] = edges(layer.dst.y, layer.dst.h, show.y, show.h);
      const sx = (x1 - x0) * kx / src.w;
      const sy = (y1 - y0) * ky / src.h;
      Object.assign(inner.canvas.style, {
        position: 'absolute', maxWidth: 'none', maxHeight: 'none',
        left: px(x0 * kx - src.x * sx), top: px(y0 * ky - src.y * sy),
        width: px(inner.width * sx), height: px(inner.height * sy),
        imageRendering: layer.filter === FILTER_NEAREST ? 'pixelated' : 'auto',
      });
    }
    function layout() {
      for (const s of stack) {
        if (!holed(s)) continue;
        // The nearest picture above that has said where its surfaces are.
        const over = stack.slice(s.at + 1).find((o) => placed.has(o.id));
        const layers = over ? placed.get(over.id).layers : [];
        const order = layers.findIndex((l) => l.input === s.input);
        if (order < 0) s.el.style.visibility = 'hidden';
        else lay(s, over, layers[order], order);
      }
    }
    // The page may move the picture without a frame to say so.
    const Observer = win.ResizeObserver;
    const observer = Observer ? new Observer(layout) : null;
    if (observer) observer.observe(holder);
    win.addEventListener('resize', layout);

    return {
      frame(id, width, height) {
        const s = byId(id);
        if (!s) return;
        const canvas = s.el.querySelector('canvas');
        if (canvas === s.canvas && width === s.width && height === s.height) return;
        if (observer && !holed(s) && canvas !== s.canvas) {
          if (s.canvas) observer.unobserve(s.canvas);
          if (canvas) observer.observe(canvas);
        }
        s.canvas = canvas;
        s.width = width;
        s.height = height;
        layout();
      },
      place(m) {
        const was = placed.get(m.surface);
        placed.set(m.surface, m);
        if (!was || JSON.stringify(was) !== JSON.stringify(m)) layout();
      },
      layout,
      stop() {
        win.removeEventListener('resize', layout);
        if (observer) observer.disconnect();
      },
    };
  }

  // ── Keyboard producer (wasm_browser_keyboard) ──
  //
  // Records for `__fluxor_keyboard_queue`:
  //   a key    { kind, modifiers, flags, keyCode, scanCode }
  //   a label  { msg: KEY_MSG_LABEL, label, scanCode }
  //
  // WHICH KEY. `scanCode` is the key's place on the keyboard, whatever the
  // layout: the USB HID usage of `KeyboardEvent.code` (`keyUsage`), 0 for a
  // code that has none. A held key is known by its `code`, so the left and
  // the right Shift are two keys; an event with no `code` (some on-screen
  // keyboards send none) is known by its `keyCode`.
  //
  // RELEASES. A key goes up when its keyup comes, and every held key goes
  // up when the page loses the keyboard: on the window's blur, and when the
  // page is hidden, since no keyup reaches it from then on. A keydown that
  // is no repeat, for a key still thought held, says its keyup was missed:
  // the release goes out first and then the press.
  //
  // LABELS. What the user's layout prints on each writing key, one record a
  // key when the producer starts and again when the layout changes, from
  // `navigator.keyboard.getLayoutMap`. A browser without it, or one that
  // refuses it, sends none.
  //
  // KEYS AND TEXT, NEVER TWICE. A key whose effect arrived on `TextEvents`
  // (an insert, a deletion, a paste the mirror's text field translated)
  // carries KEY_TEXT, so the application does not apply it a second time.
  // The browser dispatches the `beforeinput` a key causes inside the
  // keydown's own task, after the keydown listeners, so each key record is
  // posted one task later: by then the mirror has said (`noteText`) whether
  // it translated that key's `beforeinput`.
  //
  // A keydown the input method owns (`isComposing`, or keyCode 229)
  // produces no key record. Held keys are reported once: the browser's
  // autorepeat is not forwarded.
  //
  // DEFAULTS. Outside the mirror the page keeps Enter, Shift, Space and
  // the arrows from scrolling or activating page chrome. In a mirror text
  // field those must type, so there the caret and focus keys are stopped
  // instead (arrows, Home, End, PageUp, PageDown, Tab, Ctrl/Meta+A): they
  // reach the application as plain keys and come back as an echoed
  // selection. A mirrored range stops the same keys, and any mirror
  // element stops Tab, which the application handles.
  const KEY_MSG_LABEL = 0x02;     // key::MSG_LABEL
  const KEY_KIND_DOWN = 1;        // key::KIND_DOWN
  const KEY_KIND_UP = 2;          // key::KIND_UP
  const KEY_FLAG_TEXT = 0x02;     // key::KEY_TEXT
  const KEYCODE_TAB = 9;
  const KEYCODE_A = 65;
  const KEYCODE_IME = 229;
  const KEYS_PAGE_DEFAULT = [13, 16, 32, 37, 38, 39, 40];
  const KEYS_CARET_AND_FOCUS = [9, 33, 34, 35, 36, 37, 38, 39, 40];
  const MIRROR_ATTR = 'data-fluxor-mirror'; // 'node' | 'edit' | 'range'

  // The USB HID usage (page 0x07, Keyboard/Keypad) of every
  // `KeyboardEvent.code` that has one, as runs of consecutive usages: the
  // first usage and the codes from there on. The names W3C lists for keys
  // off that page (media and browser keys, Fn) are in no run. The last runs
  // are second names some browsers give a key above them.
  const KEY_USAGE_RUNS = [
    [0x04, 'KeyA KeyB KeyC KeyD KeyE KeyF KeyG KeyH KeyI KeyJ KeyK KeyL KeyM'],
    [0x11, 'KeyN KeyO KeyP KeyQ KeyR KeyS KeyT KeyU KeyV KeyW KeyX KeyY KeyZ'],
    [0x1E, 'Digit1 Digit2 Digit3 Digit4 Digit5 Digit6 Digit7 Digit8 Digit9 Digit0'],
    [0x28, 'Enter Escape Backspace Tab Space Minus Equal BracketLeft BracketRight Backslash'],
    [0x33, 'Semicolon Quote Backquote Comma Period Slash CapsLock'],
    [0x3A, 'F1 F2 F3 F4 F5 F6 F7 F8 F9 F10 F11 F12'],
    [0x46, 'PrintScreen ScrollLock Pause Insert Home PageUp Delete End PageDown'],
    [0x4F, 'ArrowRight ArrowLeft ArrowDown ArrowUp NumLock'],
    [0x54, 'NumpadDivide NumpadMultiply NumpadSubtract NumpadAdd NumpadEnter'],
    [0x59, 'Numpad1 Numpad2 Numpad3 Numpad4 Numpad5 Numpad6 Numpad7 Numpad8 Numpad9 Numpad0'],
    [0x63, 'NumpadDecimal IntlBackslash ContextMenu Power NumpadEqual'],
    [0x68, 'F13 F14 F15 F16 F17 F18 F19 F20 F21 F22 F23 F24'],
    [0x74, 'Open Help'],
    [0x77, 'Select'],
    [0x79, 'Again Undo Cut Copy Paste Find AudioVolumeMute AudioVolumeUp AudioVolumeDown'],
    [0x85, 'NumpadComma'],
    [0x87, 'IntlRo KanaMode IntlYen Convert NonConvert'],
    [0x90, 'Lang1 Lang2 Lang3 Lang4 Lang5'],
    [0x9B, 'Abort'],
    [0xA3, 'Props'],
    [0xB6, 'NumpadParenLeft NumpadParenRight'],
    [0xBB, 'NumpadBackspace'],
    [0xCC, 'NumpadHash'],
    [0xD0, 'NumpadMemoryStore NumpadMemoryRecall NumpadMemoryClear NumpadMemoryAdd NumpadMemorySubtract'],
    [0xD8, 'NumpadClear NumpadClearEntry'],
    [0xE0, 'ControlLeft ShiftLeft AltLeft MetaLeft ControlRight ShiftRight AltRight MetaRight'],
    [0x55, 'NumpadStar'],
    [0x7F, 'VolumeMute VolumeUp VolumeDown'],
    [0x92, 'Katakana Hiragana'],
    [0xE3, 'OSLeft'],
    [0xE7, 'OSRight'],
  ];
  const KEY_USAGES = new Map();
  for (const [first, codes] of KEY_USAGE_RUNS) {
    codes.split(' ').forEach((code, i) => KEY_USAGES.set(code, first + i));
  }
  // The usage of a `KeyboardEvent.code`, 0 for one with none.
  function keyUsage(code) { return KEY_USAGES.get(code) || 0; }

  // What kind of mirror element `target` is or sits in; null outside the
  // mirror.
  function mirrorKindOf(target) {
    for (let el = target; el; el = el.parentNode) {
      const kind = el.getAttribute ? el.getAttribute(MIRROR_ATTR) : null;
      if (kind) return kind;
    }
    return null;
  }

  function keyModifiers(e) {
    return (e.shiftKey ? 0x01 : 0) | (e.ctrlKey ? 0x02 : 0)
      | (e.altKey ? 0x04 : 0) | (e.metaKey ? 0x08 : 0);
  }

  // `opts.target` is where the listeners go (the window by default).
  // `opts.onKey(keyCode, down)` sees every record as it is queued.
  // `opts.defer` replaces the one-task post, for a caller that drives tasks
  // itself. Returns `{ noteText, stop }`: `noteText()` is the mirror saying
  // it translated the `beforeinput` of the key in flight. A page that hands its queues to a
  // Worker installs this before it starts to, so the releases of a page
  // being hidden are in the last batch.
  function installKeyboard(win, opts) {
    opts = opts || {};
    const target = opts.target || win;
    const onKey = opts.onKey || null;
    let defer = opts.defer || null;
    let channel = null;
    if (!defer && typeof win.MessageChannel === 'function') {
      const tasks = [];
      channel = new win.MessageChannel();
      channel.port1.onmessage = () => { const task = tasks.shift(); if (task) task(); };
      defer = (task) => { tasks.push(task); channel.port2.postMessage(0); };
    }
    if (!defer) defer = (task) => win.setTimeout(task, 0);

    const held = new Map(); // `keyId` → { keyCode, scanCode }
    const pending = [];     // records waiting for their task, in order
    let inFlight = null; // the keydown record whose task may still raise a beforeinput

    function emit(rec) {
      if (inFlight === rec) inFlight = null;
      pushInput(win, 'keyboard', rec);
      if (onKey) onKey(rec.keyCode, rec.kind === KEY_KIND_DOWN);
    }
    // Emit what is pending up to and with `rec`, all of it with no `rec`.
    function flush(rec) {
      for (const r of pending.splice(0, rec ? pending.indexOf(rec) + 1 : pending.length)) emit(r);
    }
    function post(rec) {
      pending.push(rec);
      defer(() => flush(rec));
    }
    function record(kind, key, modifiers) {
      return { kind, modifiers, flags: 0, keyCode: key.keyCode & 0x7fff, scanCode: key.scanCode };
    }
    // What a held key is known by: its `code`, else its `keyCode`.
    function keyId(e, keyCode) {
      return e.code && e.code !== 'Unidentified' ? e.code : keyCode;
    }
    // A press and a release by the held keys' rules. A press answers its
    // record; a release goes through `send`.
    function press(id, key, modifiers) {
      const was = held.get(id);
      if (was) post(record(KEY_KIND_UP, was, modifiers));
      held.set(id, key);
      const rec = record(KEY_KIND_DOWN, key, modifiers);
      post(rec);
      return rec;
    }
    function release(id, modifiers, send) {
      const was = held.get(id);
      if (!was) return;
      held.delete(id);
      send(record(KEY_KIND_UP, was, modifiers));
    }
    // The keyboard has left the page: every held key goes up, at once, since
    // a hidden page runs no more tasks for a while.
    function releaseAll() {
      flush(null);
      for (const id of Array.from(held.keys())) release(id, 0, emit);
    }

    function onDown(e) {
      const code = e.keyCode || e.which || 0;
      const scanCode = keyUsage(e.code);
      if (!code && !scanCode) return;
      if (e.isComposing || code === KEYCODE_IME) return;
      const kind = mirrorKindOf(e.target);
      let stop;
      if (kind === 'edit') {
        stop = KEYS_CARET_AND_FOCUS.includes(code) || ((e.ctrlKey || e.metaKey) && code === KEYCODE_A);
      } else if (kind === 'range') {
        stop = KEYS_CARET_AND_FOCUS.includes(code);
      } else {
        stop = KEYS_PAGE_DEFAULT.includes(code) || (kind === 'node' && code === KEYCODE_TAB);
      }
      if (stop) e.preventDefault();
      const id = keyId(e, code);
      if (e.repeat && held.has(id)) return;
      const rec = press(id, { keyCode: code, scanCode }, keyModifiers(e));
      if (pending.includes(rec)) inFlight = rec;
    }
    function onUp(e) {
      release(keyId(e, e.keyCode || e.which || 0), keyModifiers(e), post);
    }

    // One label record a writing key, from the layout in use. A key the
    // layout before had a label for and this one has none for is said to
    // have none.
    const layoutKeys = win.navigator && win.navigator.keyboard;
    const labelled = new Set(); // scan codes whose label was sent
    let stopped = false;
    function sendLabels() {
      let map;
      // It throws or refuses where the page may not ask.
      try { map = Promise.resolve(layoutKeys.getLayoutMap()); } catch (_) { return; }
      map.then((layout) => {
        if (stopped || !layout) return;
        const now = new Map();
        for (const [code, legend] of layout) {
          const scanCode = keyUsage(code);
          const label = keyLabel(legend);
          if (scanCode && label) now.set(scanCode, label);
        }
        for (const scanCode of labelled) if (!now.has(scanCode)) now.set(scanCode, 0);
        labelled.clear();
        for (const [scanCode, label] of now) {
          if (label) labelled.add(scanCode);
          pushInput(win, 'keyboard', { msg: KEY_MSG_LABEL, label, scanCode });
        }
      }, () => {});
    }
    const labels = layoutKeys && typeof layoutKeys.getLayoutMap === 'function';
    const layoutEvents = labels && typeof layoutKeys.addEventListener === 'function';

    target.addEventListener('keydown', onDown);
    target.addEventListener('keyup', onUp);
    const windowEvents = typeof win.addEventListener === 'function';
    if (windowEvents) win.addEventListener('blur', releaseAll);
    const stopVisibility = watchVisibility(win, (v) => { if (v === VIS_HIDDEN) releaseAll(); });
    if (labels) sendLabels();
    if (layoutEvents) layoutKeys.addEventListener('layoutchange', sendLabels);
    return {
      noteText() { if (inFlight) inFlight.flags |= KEY_FLAG_TEXT; },
      stop() {
        stopped = true;
        target.removeEventListener('keydown', onDown);
        target.removeEventListener('keyup', onUp);
        if (windowEvents) win.removeEventListener('blur', releaseAll);
        stopVisibility();
        if (layoutEvents && typeof layoutKeys.removeEventListener === 'function') {
          layoutKeys.removeEventListener('layoutchange', sendLabels);
        }
        if (channel) { channel.port1.onmessage = null; channel.port1.close(); channel.port2.close(); }
      },
    };
  }

  // The code point a label record carries for a key's legend: one letter in
  // upper case, as it is printed on the key. 0 for a legend that is not one
  // code point a record can hold.
  function keyLabel(legend) {
    let s = String(legend || '');
    if (s.length === 1 && s.toUpperCase().length === 1) s = s.toUpperCase();
    const c = s.charCodeAt(0);
    return s.length === 1 && !(c >= 0xD800 && c <= 0xDFFF) ? c : 0;
  }

  // ── Wheel producer (wasm_browser_pointer) ─────────────────────────
  //
  // A `wheel` listener on a display surface, not passive so it can keep
  // the page from scrolling under the surface. Wheel records join the
  // pointer queue as KIND_WHEEL:
  //   { pointerId, kind: 8, buttons, modifiers, pressure: 0, x, y,
  //     wheelUnit, dx, dy }
  //
  //   deltaMode 0 (CSS pixels)  WHEEL_PIXELS, eighths of a surface pixel:
  //                             delta x surface pixels per CSS pixel x 8
  //   deltaMode 1 (lines)       WHEEL_DETENTS, 1/120 detent: 40 a line
  //                             (three lines a detent)
  //   deltaMode 2 (pages)       WHEEL_PIXELS: a page is the surface's
  //                             height down and its width across
  //
  // Signs are the W3C `WheelEvent`'s. At most one record per unit goes out
  // per animation frame, the frame's deltas summed and the last position
  // carried; a sum past what one record holds goes out as further records,
  // never clamped. A wheel event with Ctrl held is the browser's zoom (and
  // a trackpad pinch): it is neither forwarded nor stopped, and reaches
  // the application as a change of device pixel ratio.
  const POINTER_KIND_DOWN = 1;        // pointer::KIND_DOWN
  const POINTER_KIND_UP = 2;          // pointer::KIND_UP
  const POINTER_KIND_MOVE = 3;        // pointer::KIND_MOVE
  const POINTER_KIND_CANCEL = 4;      // pointer::KIND_CANCEL
  const POINTER_KIND_MOVE_REL = 7;    // pointer::KIND_MOVE_REL
  const POINTER_KIND_WHEEL = 8;       // pointer::KIND_WHEEL
  const POINTER_KIND_CAPTURE_START = 9; // pointer::KIND_CAPTURE_START
  const POINTER_KIND_CAPTURE_END = 10; // pointer::KIND_CAPTURE_END
  const POINTER_PRESSURE_MAX = 1023;  // pointer::PRESSURE_MAX
  const WHEEL_PIXELS = 0;             // pointer::WHEEL_PIXELS
  const WHEEL_DETENTS = 1;            // pointer::WHEEL_DETENTS
  const WHEEL_UNITS_PER_PIXEL = 8;    // pointer::WHEEL_UNITS_PER_PIXEL
  const WHEEL_UNITS_PER_DETENT = 120; // pointer::WHEEL_UNITS_PER_DETENT
  const WHEEL_LINES_PER_DETENT = 3;
  const WHEEL_DELTA_MAX = 32767;      // one record's delta is an i16

  // `opts.coords(ev)` replaces the mapping of an event to surface pixels
  // (`surfacePoint`); `opts.raf` replaces requestAnimationFrame.
  // Returns `{ flush, stop }`.
  function installWheel(win, el, opts) {
    opts = opts || {};
    const coords = opts.coords || ((ev) => surfacePoint(el, ev.clientX, ev.clientY));
    const raf = opts.raf
      || (win.requestAnimationFrame ? (cb) => win.requestAnimationFrame(cb) : (cb) => win.setTimeout(cb, 16));
    const sums = [null, null]; // per wheel unit: { dx, dy, x, y, buttons, modifiers }
    let scheduled = false;
    let mouseId = 1; // the mouse's pointer id, learned from its pointer events

    function flush() {
      scheduled = false;
      for (let unit = 0; unit < sums.length; unit++) {
        const s = sums[unit];
        if (!s) continue;
        // Whole units go out; the fraction waits for the next event.
        let dx = Math.trunc(s.dx);
        let dy = Math.trunc(s.dy);
        s.dx -= dx;
        s.dy -= dy;
        while (dx !== 0 || dy !== 0) {
          const cx = Math.max(-WHEEL_DELTA_MAX, Math.min(WHEEL_DELTA_MAX, dx));
          const cy = Math.max(-WHEEL_DELTA_MAX, Math.min(WHEEL_DELTA_MAX, dy));
          pushInput(win, 'pointer', {
            pointerId: mouseId, kind: POINTER_KIND_WHEEL, buttons: s.buttons,
            modifiers: s.modifiers, pressure: 0, x: s.x, y: s.y,
            wheelUnit: unit, dx: cx, dy: cy,
          });
          dx -= cx;
          dy -= cy;
        }
        if (s.dx === 0 && s.dy === 0) sums[unit] = null;
      }
    }

    function onWheel(e) {
      if (e.ctrlKey) return;
      e.preventDefault();
      const g = surfaceGeometry(el);
      let unit = WHEEL_PIXELS;
      let dx = e.deltaX || 0;
      let dy = e.deltaY || 0;
      if (e.deltaMode === 1) {
        unit = WHEEL_DETENTS;
        dx *= WHEEL_UNITS_PER_DETENT / WHEEL_LINES_PER_DETENT;
        dy *= WHEEL_UNITS_PER_DETENT / WHEEL_LINES_PER_DETENT;
      } else if (e.deltaMode === 2) {
        dx *= g.width * WHEEL_UNITS_PER_PIXEL;
        dy *= g.height * WHEEL_UNITS_PER_PIXEL;
      } else {
        dx *= g.sx * WHEEL_UNITS_PER_PIXEL;
        dy *= g.sy * WHEEL_UNITS_PER_PIXEL;
      }
      const at = coords(e);
      const s = sums[unit] || (sums[unit] = { dx: 0, dy: 0 });
      s.dx += dx;
      s.dy += dy;
      s.x = at.x;
      s.y = at.y;
      s.buttons = e.buttons & 0xFF;
      s.modifiers = keyModifiers(e);
      if (!scheduled) { scheduled = true; raf(flush); }
    }
    function onPointer(e) {
      if (e.pointerType === 'mouse') mouseId = e.pointerId & 0xFF;
    }

    el.addEventListener('wheel', onWheel, { passive: false });
    el.addEventListener('pointermove', onPointer);
    el.addEventListener('pointerdown', onPointer);
    return {
      flush,
      stop() {
        el.removeEventListener('wheel', onWheel);
        el.removeEventListener('pointermove', onPointer);
        el.removeEventListener('pointerdown', onPointer);
      },
    };
  }

  // ── Pointer producer (wasm_browser_pointer, wasm_browser_button) ──
  //
  // W3C pointer events on a display surface, as records for
  // `__fluxor_pointer_queue`:
  //   { pointerId, kind, buttons, modifiers, pressure, x, y }
  // positioned by `surfacePoint`, with the wheel's beside them
  // (`installWheel`). The same presses go to `__fluxor_button_queue` as the
  // canonical BUTTON capability: one byte an edge, 0x01 pressed and 0x00
  // released, one pair however many fingers are down. `opts.tapButton` false
  // sends none.
  //
  // CAPTURE. A browser captures the pointer only from inside the user's own
  // gesture, and by then the graph has not heard of the press. So the page
  // decides: a press that begins and ends in one node the application
  // published with a host action (`opts.hostActionAt`, the mirror's) runs
  // that action before its event returns. While the pointer is captured
  // motion goes out as KIND_MOVE_REL with the event's own deltas and no
  // KIND_MOVE does; the browser lets it go on Escape, or when the page
  // loses the focus.
  // KIND_CAPTURE_START and KIND_CAPTURE_END go into the queue when the
  // browser says the pointer was captured and let go, which is after the
  // press that asked for it: that press is reported whole before the start.
  //
  // TOUCH. iOS selects text and shows its loupe on a tap followed by a hold,
  // whatever `user-select` says, unless the `touchstart` is cancelled. So a
  // touch on the surface is, except where the browser's own answer to it is
  // wanted: on a field of the mirror, which a tap focuses, and while text is
  // being written, when a tap elsewhere ends that. The pointer events come
  // all the same; the mouse events and the click after them do not.
  //
  // `opts.hostActionAt(x, y)` answers the node with a host action at a
  // surface pixel, `{ id, action }`, or null. Returns `{ stop }`.
  const FIELD_TAGS = ['INPUT', 'TEXTAREA', 'SELECT'];
  const TEXT_INPUT_TYPES = ['text', 'search', 'password', 'number', 'email', 'url', 'tel'];
  function isField(el) { return !!el && FIELD_TAGS.includes(el.tagName); }
  // Whether text is being written in `el`. The mirror's field over the whole
  // surface does not count: it keeps the focus for as long as the page runs.
  function isWriting(el) {
    if (!isField(el) || el.hasAttribute('data-fluxor-a11y-field')) return false;
    return el.tagName === 'TEXTAREA'
      || (el.tagName === 'INPUT' && TEXT_INPUT_TYPES.includes(el.getAttribute('type') || 'text'));
  }
  function installPointer(win, el, opts) {
    opts = opts || {};
    const doc = win.document;
    const hostActionAt = opts.hostActionAt || (() => null);
    // Whether the pointer is captured on this surface: by the element
    // itself, or by its canvas.
    const captured = () => !!doc.pointerLockElement && el.contains(doc.pointerLockElement);
    const offered = new Map(); // pointer id → the node its press began in
    let wasCaptured = captured();
    let mouse = 1;             // the pointer the capture records name
    let buttons = 0;           // held, as the last event said

    function push(kind, pointerId, fields) {
      pushInput(win, 'pointer', Object.assign({
        pointerId: pointerId & 0xFF, kind, buttons: 0, modifiers: 0, pressure: 0, x: 0, y: 0,
      }, fields));
    }
    function pushEvent(e, kind) {
      const at = surfacePoint(el, e.clientX, e.clientY);
      const pressure = e.pressure || (kind === POINTER_KIND_DOWN ? 0.5 : 0);
      push(kind, e.pointerId, {
        buttons: e.buttons & 0xFF, modifiers: keyModifiers(e),
        pressure: Math.round(pressure * POINTER_PRESSURE_MAX), x: at.x, y: at.y,
      });
      return at;
    }
    function note(e) {
      buttons = e.buttons & 0xFF;
      if (e.pointerType === 'mouse') mouse = e.pointerId;
    }
    let pressed = false;
    function setButton(down) {
      if (opts.tapButton === false || down === pressed) return;
      pressed = down;
      pushInput(win, 'button', down ? 0x01 : 0x00);
    }

    function onDown(e) {
      note(e);
      const at = pushEvent(e, POINTER_KIND_DOWN);
      setButton(true);
      if (captured()) return;
      try { el.setPointerCapture(e.pointerId); } catch (_) { /* the pointer has gone, or none is real */ }
      // The primary button's press alone runs a host action.
      const node = e.button ? null : hostActionAt(at.x, at.y);
      if (node) offered.set(e.pointerId, node);
    }
    function onUp(e) {
      note(e);
      const at = pushEvent(e, POINTER_KIND_UP);
      setButton(false);
      const began = offered.get(e.pointerId);
      offered.delete(e.pointerId);
      if (captured()) return;
      // Nothing holds a pointer that went down while it was captured.
      try { el.releasePointerCapture(e.pointerId); } catch (_) { /* not held */ }
      const node = began && hostActionAt(at.x, at.y);
      if (node && node.id === began.id && node.action === began.action) runHostAction(node.action, el, win);
    }
    function onMove(e) {
      note(e);
      if (captured()) {
        const step = (v) => Math.max(-32767, Math.min(32767, v | 0));
        const x = step(e.movementX);
        const y = step(e.movementY);
        if (x || y) push(POINTER_KIND_MOVE_REL, e.pointerId, { buttons, x, y });
        return;
      }
      if (e.buttons || e.pressure > 0) pushEvent(e, POINTER_KIND_MOVE);
    }
    function onCancel(e) {
      note(e);
      offered.delete(e.pointerId);
      pushEvent(e, POINTER_KIND_CANCEL);
      setButton(false);
    }
    function onTouchStart(e) {
      if (e.cancelable && !isField(e.target) && !isWriting(doc.activeElement)) e.preventDefault();
    }
    // A right click reaches the graph as BTN_SECONDARY, not the browser's
    // menu.
    function onContextMenu(e) { e.preventDefault(); }
    function onCaptureChange() {
      const now = captured();
      if (now === wasCaptured) return;
      wasCaptured = now;
      if (now) {
        push(POINTER_KIND_CAPTURE_START, mouse, { buttons });
        return;
      }
      // Nothing is held from here on, on either queue.
      buttons = 0;
      push(POINTER_KIND_CAPTURE_END, mouse, {});
      setButton(false);
    }

    const on = [
      [el, 'pointerdown', onDown], [el, 'pointerup', onUp],
      [el, 'pointermove', onMove], [el, 'pointercancel', onCancel], [el, 'contextmenu', onContextMenu],
      [doc, 'pointerlockchange', onCaptureChange],
    ];
    for (const [target, type, fn] of on) target.addEventListener(type, fn);
    el.addEventListener('touchstart', onTouchStart, { passive: false });
    const wheel = installWheel(win, el);
    return {
      stop() {
        for (const [target, type, fn] of on) target.removeEventListener(type, fn);
        el.removeEventListener('touchstart', onTouchStart);
        wheel.stop();
      },
    };
  }

  // Ask the browser to capture the pointer on `target`. It answers later,
  // with `pointerlockchange`, or not at all: a browser that has no such
  // thing, or refuses, leaves the pointer as it is.
  function requestCapture(target) {
    if (typeof target.requestPointerLock !== 'function') return;
    try { Promise.resolve(target.requestPointerLock()).catch(() => {}); } catch (_) { /* refused */ }
  }

  // ── Host actions ──────────────────────────────────────────────────
  //
  // What the host does itself for a press in a node that asks for it
  // (`accessibility::HOST_ACTION_*`), called inside the user's gesture.
  // Each but the capture is a switch: pressed again while it is on, it goes
  // off. The browser answers later, or refuses; what is on is what the page
  // says is on (`hostActions`), never what was asked for.
  //
  // FULLSCREEN. The element shown alone is the one that holds every canvas
  // of the display (`displayStack`), with the mirror over it.
  //
  // WAKE LOCK. A browser drops the lock whenever the page is hidden. It is
  // taken again each time the page is seen, until the action switches it
  // off or the browser refuses it.
  //
  // ORIENTATION. Phones turn only a page shown fullscreen, so the display
  // goes fullscreen first, and the browser lets the screen turn again when
  // it leaves. A browser that has the call and no screen that turns says so
  // when asked; from then on the action is not offered.
  const HOST_ACTION_POINTER_CAPTURE = 1; // accessibility::HOST_ACTION_POINTER_CAPTURE
  const HOST_ACTION_FULLSCREEN = 2;      // accessibility::HOST_ACTION_FULLSCREEN
  const HOST_ACTION_WAKE_LOCK = 3;       // accessibility::HOST_ACTION_WAKE_LOCK
  const HOST_ACTION_LANDSCAPE = 4;       // accessibility::HOST_ACTION_LANDSCAPE
  const HOST_ACTION_PORTRAIT = 5;        // accessibility::HOST_ACTION_PORTRAIT
  const ORIENTATIONS = new Map([
    [HOST_ACTION_LANDSCAPE, 'landscape'], [HOST_ACTION_PORTRAIT, 'portrait'],
  ]);

  function displayStack(surface) {
    return (surface.closest && surface.closest('[data-display-stack]')) || surface;
  }
  function fullscreenElement(doc) {
    return doc.fullscreenElement || doc.webkitFullscreenElement || null;
  }
  const fullscreenCall = (el) => el.requestFullscreen || el.webkitRequestFullscreen;

  // The state of a page's host actions: what the browser does not say.
  const hostActionStates = new WeakMap();
  function hostActionState(win) {
    let state = hostActionStates.get(win);
    if (state) return state;
    state = {
      wake: false,       // the screen is to be kept on
      sentinel: null,    // the browser's lock, while the page is seen
      turned: 0,         // the orientation action in force, 0 for none
      refused: new Set(), // actions this browser has said it cannot do
    };
    hostActionStates.set(win, state);
    const doc = win.document;
    if (doc && doc.addEventListener) {
      doc.addEventListener('visibilitychange', () => {
        if (state.wake && doc.visibilityState !== 'hidden') holdAwake(win, state);
      });
      for (const type of ['fullscreenchange', 'webkitfullscreenchange']) {
        doc.addEventListener(type, () => {
          // Leaving fullscreen lets the screen turn.
          if (!fullscreenElement(doc)) state.turned = 0;
          noteConditions(win);
        });
      }
      doc.addEventListener('pointerlockchange', () => noteConditions(win));
    }
    return state;
  }
  // Something `hostActions` or the sound's state answers has changed: the
  // surface's authority looks again.
  function noteConditions(win) {
    const traits = win.__fluxor_surface_traits;
    if (traits && traits.recompute) traits.recompute();
  }

  // The host actions this page can do and those in force, a bit each
  // (`accessibility::host_action_bit`).
  function hostActions(win) {
    const doc = win.document;
    if (!doc || !doc.documentElement) return { offered: 0, held: 0 };
    const state = hostActionState(win);
    const page = doc.documentElement;
    const nav = win.navigator || {};
    const screen = win.screen || {};
    const turns = !!(screen.orientation && typeof screen.orientation.lock === 'function')
      && !!(win.matchMedia && win.matchMedia('(pointer: coarse)').matches);
    const can = new Map([
      [HOST_ACTION_POINTER_CAPTURE, typeof page.requestPointerLock === 'function'],
      [HOST_ACTION_FULLSCREEN, typeof fullscreenCall(page) === 'function'
        && !!(doc.fullscreenEnabled || doc.webkitFullscreenEnabled)],
      [HOST_ACTION_WAKE_LOCK, !!(nav.wakeLock && nav.wakeLock.request)],
      [HOST_ACTION_LANDSCAPE, turns],
      [HOST_ACTION_PORTRAIT, turns],
    ]);
    const on = new Map([
      [HOST_ACTION_POINTER_CAPTURE, !!doc.pointerLockElement],
      [HOST_ACTION_FULLSCREEN, !!fullscreenElement(doc)],
      [HOST_ACTION_WAKE_LOCK, state.wake],
      [HOST_ACTION_LANDSCAPE, state.turned === HOST_ACTION_LANDSCAPE],
      [HOST_ACTION_PORTRAIT, state.turned === HOST_ACTION_PORTRAIT],
    ]);
    let offered = 0, held = 0;
    for (const [action, able] of can) {
      if (!able || state.refused.has(action)) continue;
      offered |= 1 << action;
      if (on.get(action)) held |= 1 << action;
    }
    return { offered, held };
  }

  function enterFullscreen(surface) {
    const el = displayStack(surface);
    const call = fullscreenCall(el);
    if (typeof call !== 'function') return Promise.reject(new Error('no fullscreen'));
    try { return Promise.resolve(call.call(el, { navigationUI: 'hide' })); }
    catch (e) { return Promise.reject(e); }
  }
  function toggleFullscreen(surface, win) {
    const doc = win.document;
    if (!fullscreenElement(doc)) { enterFullscreen(surface).catch(() => {}); return; }
    const leave = doc.exitFullscreen || doc.webkitExitFullscreen;
    try { Promise.resolve(leave.call(doc)).catch(() => {}); } catch (_) { /* refused */ }
  }

  function holdAwake(win, state) {
    if (state.sentinel) return;
    let asked;
    try { asked = win.navigator.wakeLock.request('screen'); } catch (e) { asked = Promise.reject(e); }
    asked.then((sentinel) => {
      if (!state.wake || state.sentinel) { sentinel.release().catch(() => {}); return; }
      state.sentinel = sentinel;
      sentinel.addEventListener('release', () => {
        if (state.sentinel === sentinel) state.sentinel = null;
      });
    }, () => {
      // Refused while the page is seen: the screen may dim again.
      if (win.document.visibilityState === 'hidden') return;
      state.wake = false;
      noteConditions(win);
    });
  }
  function toggleWake(_surface, win) {
    const state = hostActionState(win);
    if (!(win.navigator && win.navigator.wakeLock)) return;
    state.wake = !state.wake;
    if (state.wake) holdAwake(win, state);
    else if (state.sentinel) {
      const { sentinel } = state;
      state.sentinel = null;
      sentinel.release().catch(() => {});
    }
    noteConditions(win);
  }

  function toggleOrientation(action, surface, win) {
    const state = hostActionState(win);
    const orientation = win.screen && win.screen.orientation;
    if (!orientation || typeof orientation.lock !== 'function') return;
    if (state.turned === action) {
      try { orientation.unlock(); } catch (_) { /* nothing was held */ }
      state.turned = 0;
      noteConditions(win);
      return;
    }
    const alone = fullscreenElement(win.document)
      ? Promise.resolve() : enterFullscreen(surface).catch(() => {});
    alone.then(() => orientation.lock(ORIENTATIONS.get(action))).then(() => {
      state.turned = action;
      noteConditions(win);
    }, (e) => {
      if (!e || e.name !== 'NotSupportedError') return;
      for (const each of ORIENTATIONS.keys()) state.refused.add(each);
      noteConditions(win);
    });
  }

  const HOST_ACTIONS = new Map([
    [HOST_ACTION_POINTER_CAPTURE, (surface) => requestCapture(surfaceGeometry(surface).canvas || surface)],
    [HOST_ACTION_FULLSCREEN, toggleFullscreen],
    [HOST_ACTION_WAKE_LOCK, toggleWake],
    [HOST_ACTION_LANDSCAPE, (surface, win) => toggleOrientation(HOST_ACTION_LANDSCAPE, surface, win)],
    [HOST_ACTION_PORTRAIT, (surface, win) => toggleOrientation(HOST_ACTION_PORTRAIT, surface, win)],
  ]);
  function runHostAction(action, surface, win) {
    const run = HOST_ACTIONS.get(action);
    if (run) run(surface, win);
  }

  // ── Accessibility mirror (wasm_browser_accessibility) ─────────────
  //
  // An application that draws its own controls into a raster publishes an
  // accessibility tree; this mirrors it into the page so assistive
  // technology reaches the drawn controls as ordinary DOM: one transparent
  // element per node, laid over the canvas at the node's bounds, carrying
  // the node's ARIA role, states, name and description.
  //
  // The mirror lives where the DOM is, the page. The module checks
  // every batch in the kernel (which may step in a Worker) and hands over
  // only checked batches, as the bytes of their tree records; `applyBatch`
  // carries one out in a single synchronous pass, so the page never shows
  // part of a batch.
  //
  // ELEMENTS. A node is a `<div>` with its role, never a native button or
  // link: a native button turns Enter and Space into a click, which would
  // activate a control a second time beside the key record, and a link
  // carries no URL. An editable node is an `<input>` or `<textarea>`, so an
  // input method opens beside it and a phone raises its keyboard on a tap;
  // a slider or spinbutton is a native range or number input, which is
  // what some screen readers adjust. Nothing is `opacity: 0` or
  // `visibility: hidden`, which assistive technology may skip: elements
  // are transparent, and the application draws its own focus ring.
  //
  // CONTENT. Application strings are data. They reach the page through
  // `textContent`, `value` and `setAttribute` with attribute names from the
  // fixed tables below, never as markup and never as a URL.
  //
  // SECRETS. A secret node carries no value. Its element is a password
  // field filled with one bullet per scalar of the value's stated length,
  // so offsets and deletion work and the secret is never in the page.
  //
  // TEXT. A mirror text field is controlled: the application owns its
  // value and selection, and the element changes only by echo of the
  // application's tree, except while an input method is composing. Each
  // `beforeinput` is stopped and translated into text edits for the
  // application; a composition is reported as it runs and its text
  // committed at its end. With no tree wired (`open('text')`) the mirror is
  // one text field over the surface whose edits name no node.
  //
  // What the mirror raises goes to two input queues the module
  // drains: `accessibility_action` ({ msg, id, arg }) and `text`
  // ({ kind, flags, target, a, b, text: Uint8Array of UTF-8 }).
  //
  // HOST ACTIONS. A node may name one thing the host does itself when it is
  // pressed. The mirror knows where such a node is (`hostActionAt`); the
  // pointer producer, which sees the press, runs it. A press by assistive
  // technology or by Enter or Space on the focused node reaches the mirror's
  // own element, and runs it there.

  // Roles, by wire byte: `vocabulary::ACCESS_ROLES`, each the ARIA role of
  // the same name.
  const A11Y_ROLES = [
    'generic', 'button', 'checkbox', 'radio', 'radiogroup', 'switch', 'slider',
    'spinbutton', 'textbox', 'searchbox', 'combobox', 'listbox', 'option', 'link',
    'heading', 'paragraph', 'list', 'listitem', 'img', 'group', 'region', 'dialog',
    'alertdialog', 'alert', 'status', 'menu', 'menubar', 'menuitem',
    'menuitemcheckbox', 'menuitemradio', 'tab', 'tablist', 'tabpanel', 'progressbar',
    'meter', 'toolbar', 'separator', 'scrollbar', 'table', 'row', 'cell',
    'columnheader', 'rowheader', 'grid', 'gridcell', 'tree', 'treeitem',
  ];
  // Roles ARIA forbids an author to name: their text is their content.
  const A11Y_ROLES_NAMED_BY_CONTENT = ['generic', 'paragraph'];
  // Roles that carry `aria-checked`, and roles that carry `aria-selected`
  // whether or not they are selected.
  const A11Y_ROLES_CHECKABLE = [
    'checkbox', 'radio', 'switch', 'menuitemcheckbox', 'menuitemradio', 'option', 'treeitem',
  ];
  const A11Y_ROLES_SELECTABLE = [
    'option', 'tab', 'row', 'gridcell', 'columnheader', 'rowheader', 'treeitem',
  ];

  const A11Y_HEADER = 4;                    // accessibility::HEADER
  const A11Y_NODE_FIXED = 60;               // accessibility::NODE_FIXED
  const A11Y_MSG_TREE = 0x01;               // accessibility::MSG_TREE
  const A11Y_MSG_NODE = 0x02;               // accessibility::MSG_NODE
  const A11Y_MSG_REMOVE = 0x03;             // accessibility::MSG_REMOVE
  const A11Y_MSG_FOCUS = 0x04;              // accessibility::MSG_FOCUS
  const A11Y_MSG_ANNOUNCE = 0x05;           // accessibility::MSG_ANNOUNCE
  const A11Y_MSG_APPLY = 0x06;              // accessibility::MSG_APPLY
  const A11Y_NO_NODE = 0xFFFFFFFF;          // accessibility::NO_NODE
  const A11Y_OFF_ID = 0;                    // accessibility::OFF_ID
  const A11Y_OFF_PARENT = 4;                // accessibility::OFF_PARENT
  const A11Y_OFF_ORDER = 8;                 // accessibility::OFF_ORDER
  const A11Y_OFF_ROLE = 10;                 // accessibility::OFF_ROLE
  const A11Y_OFF_LIVE = 11;                 // accessibility::OFF_LIVE
  const A11Y_OFF_STATES = 12;               // accessibility::OFF_STATES
  const A11Y_OFF_BOUNDS = 16;               // accessibility::OFF_BOUNDS
  const A11Y_OFF_VALUE_MIN = 32;            // accessibility::OFF_VALUE_MIN
  const A11Y_OFF_VALUE_MAX = 36;            // accessibility::OFF_VALUE_MAX
  const A11Y_OFF_VALUE_NOW = 40;            // accessibility::OFF_VALUE_NOW
  const A11Y_OFF_SEL_ANCHOR = 44;           // accessibility::OFF_SEL_ANCHOR
  const A11Y_OFF_SEL_FOCUS = 48;            // accessibility::OFF_SEL_FOCUS
  const A11Y_OFF_NAME_LEN = 52;             // accessibility::OFF_NAME_LEN
  const A11Y_OFF_VALUE_LEN = 54;            // accessibility::OFF_VALUE_LEN
  const A11Y_OFF_DESC_LEN = 56;             // accessibility::OFF_DESC_LEN
  const A11Y_OFF_HOST_ACTION = 58;          // accessibility::OFF_HOST_ACTION
  const A11Y_OFF_NODE_RESERVED = 59;        // accessibility::OFF_NODE_RESERVED
  const A11Y_HOST_ACTION_COUNT = 6;         // accessibility::HOST_ACTION_COUNT
  const A11Y_LIVE_POLITE = 1;               // accessibility::LIVE_POLITE
  const A11Y_LIVE_ASSERTIVE = 2;            // accessibility::LIVE_ASSERTIVE
  const A11Y_STATE_FOCUSABLE = 1 << 0;      // accessibility::STATE_FOCUSABLE
  const A11Y_STATE_DISABLED = 1 << 1;       // accessibility::STATE_DISABLED
  const A11Y_STATE_CHECKED = 1 << 2;        // accessibility::STATE_CHECKED
  const A11Y_STATE_MIXED = 1 << 3;          // accessibility::STATE_MIXED
  const A11Y_STATE_PRESSED = 1 << 4;        // accessibility::STATE_PRESSED
  const A11Y_STATE_EXPANDED = 1 << 5;       // accessibility::STATE_EXPANDED
  const A11Y_STATE_COLLAPSIBLE = 1 << 6;    // accessibility::STATE_COLLAPSIBLE
  const A11Y_STATE_SELECTED = 1 << 7;       // accessibility::STATE_SELECTED
  const A11Y_STATE_READONLY = 1 << 8;       // accessibility::STATE_READONLY
  const A11Y_STATE_REQUIRED = 1 << 9;       // accessibility::STATE_REQUIRED
  const A11Y_STATE_INVALID = 1 << 10;       // accessibility::STATE_INVALID
  const A11Y_STATE_MULTILINE = 1 << 11;     // accessibility::STATE_MULTILINE
  const A11Y_STATE_BUSY = 1 << 12;          // accessibility::STATE_BUSY
  const A11Y_STATE_MODAL = 1 << 13;         // accessibility::STATE_MODAL
  const A11Y_STATE_SECRET = 1 << 14;        // accessibility::STATE_SECRET
  const A11Y_STATE_EDITABLE = 1 << 15;      // accessibility::STATE_EDITABLE
  const A11Y_STATE_MULTISELECTABLE = 1 << 16; // accessibility::STATE_MULTISELECTABLE
  const A11Y_STATE_RANGE = 1 << 17;         // accessibility::STATE_RANGE
  const A11Y_STATE_SELECTION = 1 << 18;     // accessibility::STATE_SELECTION
  const A11Y_ACTION_SIZE = 12;              // accessibility::ACTION_SIZE
  const A11Y_ACTION_LEN = 8;                // accessibility::ACTION_LEN
  const A11Y_OFF_ACTION_LEN = 2;            // accessibility::OFF_ACTION_LEN
  const A11Y_OFF_ACTION_ID = 4;             // accessibility::OFF_ACTION_ID
  const A11Y_OFF_ACTION_ARG = 8;            // accessibility::OFF_ACTION_ARG
  const A11Y_ACTION_ACTIVATE = 0x01;        // accessibility::ACTION_ACTIVATE
  const A11Y_ACTION_FOCUS = 0x02;           // accessibility::ACTION_FOCUS
  const A11Y_ACTION_SET_VALUE = 0x03;       // accessibility::ACTION_SET_VALUE
  const TEXT_MSG_COMMIT = 0x01;             // text::MSG_COMMIT
  const TEXT_MSG_COMPOSE = 0x02;            // text::MSG_COMPOSE
  const TEXT_MSG_DELETE = 0x03;             // text::MSG_DELETE
  const TEXT_MSG_SELECT = 0x04;             // text::MSG_SELECT
  const TEXT_COMMIT_CONTINUES = 0x01;       // text::COMMIT_CONTINUES
  const TEXT_COMPOSE_START = 0x01;          // text::COMPOSE_START
  const TEXT_COMPOSE_END = 0x02;            // text::COMPOSE_END
  const TEXT_NO_TARGET = 0xFFFFFFFF;        // text::NO_TARGET
  const TEXT_MAX = 1024;                    // text::TEXT_MAX

  // State bits that are one boolean ARIA attribute on any role: present as
  // "true" when the bit is set, absent when it is clear.
  const A11Y_STATE_ATTRIBUTES = [
    [A11Y_STATE_DISABLED, 'aria-disabled'],
    [A11Y_STATE_PRESSED, 'aria-pressed'],
    [A11Y_STATE_READONLY, 'aria-readonly'],
    [A11Y_STATE_REQUIRED, 'aria-required'],
    [A11Y_STATE_INVALID, 'aria-invalid'],
    [A11Y_STATE_BUSY, 'aria-busy'],
    [A11Y_STATE_MODAL, 'aria-modal'],
    [A11Y_STATE_MULTISELECTABLE, 'aria-multiselectable'],
  ];

  // `beforeinput` types the mirror translates into an insert. Deletions
  // are every type that starts with "delete". The types an input method
  // raises while and just after composing are in neither set: a
  // composition is reported from its composition events alone, and
  // translating them too would commit its text twice.
  const A11Y_INSERT_INPUTS = [
    'insertText', 'insertReplacementText', 'insertFromPaste', 'insertFromDrop',
    'insertFromYank', 'insertLineBreak', 'insertParagraph',
  ];
  const A11Y_COMPOSITION_INPUTS = [
    'insertCompositionText', 'deleteCompositionText', 'insertFromComposition',
    'deleteByComposition',
  ];

  const A11Y_STYLE_ID = 'fluxor-a11y-style';
  const A11Y_CSS = [
    '[data-fluxor-a11y]{position:absolute;overflow:hidden;pointer-events:none;margin:0;padding:0;border:0;background:transparent;color:transparent}',
    '[data-fluxor-a11y] *{position:absolute;box-sizing:border-box;margin:0;padding:0;border:0;border-radius:0;background:transparent;color:transparent;outline:none;caret-color:transparent;font:inherit;overflow:visible;resize:none;pointer-events:none;-webkit-appearance:none;appearance:none}',
    '[data-fluxor-a11y] input,[data-fluxor-a11y] textarea{pointer-events:auto}',
    '[data-fluxor-a11y] [data-fluxor-a11y-field]{left:0;top:0;width:100%;height:100%;pointer-events:none}',
    '[data-fluxor-a11y] [data-fluxor-a11y-live]{left:0;top:0;width:1px;height:1px;overflow:hidden}',
    '[data-fluxor-a11y] ::selection{background:transparent;color:transparent}',
  ].join('\n');

  function a11yIsLowSurrogate(c) { return c >= 0xDC00 && c <= 0xDFFF; }
  function a11yPairAt(str, i) {
    const c = str.charCodeAt(i);
    return c >= 0xD800 && c <= 0xDBFF && i + 1 < str.length && a11yIsLowSurrogate(str.charCodeAt(i + 1));
  }

  // Offsets on the wire count Unicode scalar values; the DOM counts UTF-16
  // code units. These convert an offset into `str` one way and the other.
  function a11yScalarsBefore(str, utf16) {
    let n = 0;
    for (let i = 0; i < utf16 && i < str.length; n++) i += a11yPairAt(str, i) ? 2 : 1;
    return n;
  }
  function a11yUtf16At(str, scalars) {
    let i = 0;
    for (let n = 0; n < scalars && i < str.length; n++) i += a11yPairAt(str, i) ? 2 : 1;
    return i;
  }

  // `bytes` (UTF-8) in pieces of at most `max` bytes, each ending on a
  // scalar boundary.
  function a11yUtf8Pieces(bytes, max) {
    const out = [];
    let at = 0;
    while (at < bytes.length) {
      let end = Math.min(bytes.length, at + max);
      while (end > at && end < bytes.length && (bytes[end] & 0xC0) === 0x80) end--;
      if (end === at) end = Math.min(bytes.length, at + max);
      out.push(bytes.slice(at, end));
      at = end;
    }
    return out;
  }

  // Where the unit a deletion removes ends, from `at` in `value`, one way
  // or the other: a grapheme cluster (`'grapheme'`), a word (`'word'`) or
  // the rest of the line (`'line'`).
  function a11yDeletionEdge(win, value, at, unit, forward) {
    if (unit === 'line') {
      if (forward) {
        const nl = value.indexOf('\n', at);
        return nl < 0 ? value.length : (nl === at ? at + 1 : nl);
      }
      const nl = value.lastIndexOf('\n', at - 1);
      return nl < 0 ? 0 : (nl === at - 1 ? nl : nl + 1);
    }
    const Segmenter = win.Intl && win.Intl.Segmenter;
    if (Segmenter) {
      const cuts = [0];
      for (const seg of new Segmenter(undefined, { granularity: unit }).segment(value)) {
        const end = seg.index + seg.segment.length;
        // A word deletion takes the spaces between the caret and the word
        // with it: what is not a word joins the word before it when
        // deleting backward, and the word after it when deleting forward.
        if (unit === 'word' && seg.isWordLike === false) {
          if (forward) continue;
          if (cuts.length > 1) { cuts[cuts.length - 1] = end; continue; }
        }
        cuts.push(end);
      }
      if (forward) {
        for (const c of cuts) if (c > at) return c;
        return value.length;
      }
      for (let i = cuts.length - 1; i >= 0; i--) if (cuts[i] < at) return cuts[i];
      return 0;
    }
    // No segmenter: a scalar for a grapheme, a run of non-spaces (and the
    // spaces before the caret) for a word.
    if (unit === 'grapheme') {
      if (forward) return Math.min(value.length, at + (a11yPairAt(value, at) ? 2 : 1));
      return Math.max(0, at - (at >= 2 && a11yPairAt(value, at - 2) ? 2 : 1));
    }
    let i = at;
    const space = (k) => /\s/.test(value.charAt(k));
    if (forward) {
      while (i < value.length && space(i)) i++;
      while (i < value.length && !space(i)) i++;
    } else {
      while (i > 0 && space(i - 1)) i--;
      while (i > 0 && !space(i - 1)) i--;
    }
    return i;
  }

  // `opts.surface` is the display surface element the mirror goes into
  // (the element pointer positions are measured on). `opts.noteText()` is
  // called when a `beforeinput` was translated, so the keyboard producer
  // flags the key that caused it. `opts.log(text)` takes diagnostics.
  // Returns `{ open, applyBatch, handle, layout, hostActionAt, close, root }`.
  function createAccessibilityMirror(win, opts) {
    opts = opts || {};
    const doc = win.document;
    const surface = opts.surface;
    const noteText = opts.noteText || (() => {});
    const log = opts.log || (() => {});
    const encoder = new TextEncoder();
    const decoder = new TextDecoder('utf-8');
    const serial = (win.__fluxor_a11y_serial = (win.__fluxor_a11y_serial || 0) + 1);

    const nodes = new Map();      // id → node
    let focusId = A11Y_NO_NODE;   // the application's focus
    let root = null;
    let treeBox = null;           // holds the root nodes' elements
    let descBox = null;           // holds description texts, hidden
    let live = null;              // { 1: polite region, 2: assertive region }
    let field = null;             // the text-only field
    let mode = null;              // 'tree' | 'text'
    let quiet = 0;                // > 0 while the mirror itself moves focus or the DOM
    let composing = null;         // { edit, start16, preedit, hlA, hlB }
    let sawBeforeInput = false;
    let restoreOnInput = false;

    function action(msg, id, arg) {
      pushInput(win, 'accessibility_action', { msg, id: id >>> 0, arg: arg | 0 });
    }
    function edit(kind, flags, target, a, b, text) {
      pushInput(win, 'text', {
        kind, flags, target: target >>> 0, a: a >>> 0, b: b >>> 0, text: text || new Uint8Array(0),
      });
    }

    function ensureRoot() {
      if (root) return;
      if (doc.getElementById && doc.head && !doc.getElementById(A11Y_STYLE_ID)) {
        const style = doc.createElement('style');
        style.id = A11Y_STYLE_ID;
        style.textContent = A11Y_CSS;
        doc.head.appendChild(style);
      }
      root = doc.createElement('div');
      root.setAttribute('data-fluxor-a11y', '');
      // Page translation must not rewrite the application's strings.
      root.setAttribute('translate', 'no');
      treeBox = doc.createElement('div');
      descBox = doc.createElement('div');
      descBox.setAttribute('hidden', '');
      live = {};
      for (const [level, name] of [[A11Y_LIVE_POLITE, 'polite'], [A11Y_LIVE_ASSERTIVE, 'assertive']]) {
        const region = doc.createElement('div');
        region.setAttribute('data-fluxor-a11y-live', name);
        region.setAttribute('aria-live', name);
        live[level] = region;
      }
      root.appendChild(treeBox);
      root.appendChild(descBox);
      root.appendChild(live[A11Y_LIVE_POLITE]);
      root.appendChild(live[A11Y_LIVE_ASSERTIVE]);
      // The mirror is positioned over the canvas, inside the surface.
      const pos = win.getComputedStyle ? win.getComputedStyle(surface).position : '';
      if (pos === 'static' || pos === '') surface.style.position = 'relative';
      surface.appendChild(root);

      root.addEventListener('click', onClick);
      root.addEventListener('keydown', onKeyDown);
      root.addEventListener('focusin', onFocusIn);
      root.addEventListener('focusout', onFocusOut);
      root.addEventListener('beforeinput', onBeforeInput);
      root.addEventListener('input', onInput);
      root.addEventListener('compositionstart', onCompositionStart);
      root.addEventListener('compositionupdate', onCompositionUpdate);
      root.addEventListener('compositionend', onCompositionEnd);
      doc.addEventListener('selectionchange', onSelectionChange);
    }

    // ── Elements ────────────────────────────────────────────────────

    function roleOf(n) { return A11Y_ROLES[n.role] || 'generic'; }
    function has(n, bit) { return (n.states & bit) !== 0; }

    // What element a node is: 'div', an edit field ('text', 'password',
    // 'textarea') or a native range ('range', 'number').
    function shapeOf(n) {
      if (has(n, A11Y_STATE_EDITABLE)) {
        if (has(n, A11Y_STATE_SECRET)) return 'password';
        return has(n, A11Y_STATE_MULTILINE) ? 'textarea' : 'text';
      }
      const role = roleOf(n);
      if (role === 'slider') return 'range';
      if (role === 'spinbutton') return 'number';
      return 'div';
    }
    function isEdit(n) { return n.shape === 'text' || n.shape === 'password' || n.shape === 'textarea'; }
    function isRange(n) { return n.shape === 'range' || n.shape === 'number'; }

    function build(n) {
      const shape = shapeOf(n);
      let el;
      if (shape === 'div') {
        el = doc.createElement('div');
        el.setAttribute(MIRROR_ATTR, 'node');
      } else if (shape === 'textarea') {
        el = doc.createElement('textarea');
        el.setAttribute(MIRROR_ATTR, 'edit');
      } else {
        el = doc.createElement('input');
        el.setAttribute('type', shape);
        el.setAttribute(MIRROR_ATTR, shape === 'range' || shape === 'number' ? 'range' : 'edit');
      }
      el.setAttribute('data-fluxor-node', String(n.id));
      n.shape = shape;
      n.el = el;
      n.label = null;
      n.lastA = -1;
      n.lastF = -1;
    }

    function setAttr(el, name, value) {
      if (value === null) {
        if (el.hasAttribute(name)) el.removeAttribute(name);
      } else if (el.getAttribute(name) !== value) {
        el.setAttribute(name, value);
      }
    }

    // The value a mirror field holds for its node: the node's value, or
    // for a secret one bullet per scalar of the length it states.
    function fieldValue(n) {
      if (has(n, A11Y_STATE_SECRET)) return '•'.repeat(Math.max(0, Math.min(n.valueNow, 65535)));
      return n.value;
    }
    // The node's selection in the field's own (UTF-16) offsets: the one the
    // application states, else the caret at the end of the value.
    function fieldSelection(n) {
      const value = fieldValue(n);
      if (!has(n, A11Y_STATE_SELECTION)) return [value.length, value.length];
      return [a11yUtf16At(value, n.selAnchor), a11yUtf16At(value, n.selFocus)];
    }

    function applySelection(n) {
      const [a, f] = fieldSelection(n);
      n.lastA = a;
      n.lastF = f;
      const el = n.el;
      if (doc.activeElement !== el || !el.setSelectionRange) return;
      const start = Math.min(a, f);
      const end = Math.max(a, f);
      const dir = f < a ? 'backward' : 'forward';
      if (el.selectionStart !== start || el.selectionEnd !== end
        || (start !== end && el.selectionDirection !== dir)) {
        el.setSelectionRange(start, end, dir);
      }
    }

    // Bring a field to what the application says it holds. Deferred while
    // an input method composes in it: an echo must not break a composition.
    function restore(n) {
      if (composing && composing.edit.node === n) return;
      const want = fieldValue(n);
      if (n.el.value !== want) n.el.value = want;
      applySelection(n);
    }

    function sync(n) {
      const el = n.el;
      const role = roleOf(n);
      if (n.shape === 'div') setAttr(el, 'role', role === 'generic' ? null : role);
      else if (isEdit(n)) setAttr(el, 'role', role === 'textbox' ? null : role);

      // Name: content for the roles ARIA forbids naming, a label otherwise.
      const byContent = n.shape === 'div' && A11Y_ROLES_NAMED_BY_CONTENT.includes(role);
      if (byContent && n.name) {
        if (!n.label) {
          n.label = doc.createTextNode('');
          el.insertBefore(n.label, el.firstChild);
        }
        if (n.label.textContent !== n.name) n.label.textContent = n.name;
      } else if (n.label) {
        el.removeChild(n.label);
        n.label = null;
      }
      setAttr(el, 'aria-label', !byContent && n.name ? n.name : null);

      // Description: a hidden text the element points at.
      if (n.description) {
        if (!n.desc) {
          n.desc = doc.createElement('span');
          n.desc.id = 'fluxor-a11y-' + serial + '-' + n.id;
          descBox.appendChild(n.desc);
        }
        if (n.desc.textContent !== n.description) n.desc.textContent = n.description;
        setAttr(el, 'aria-describedby', n.desc.id);
      } else {
        if (n.desc) { descBox.removeChild(n.desc); n.desc = null; }
        setAttr(el, 'aria-describedby', null);
      }

      for (const [bit, name] of A11Y_STATE_ATTRIBUTES) setAttr(el, name, has(n, bit) ? 'true' : null);
      setAttr(el, 'aria-checked', A11Y_ROLES_CHECKABLE.includes(role)
        ? (has(n, A11Y_STATE_MIXED) ? 'mixed' : (has(n, A11Y_STATE_CHECKED) ? 'true' : 'false'))
        : null);
      setAttr(el, 'aria-selected', has(n, A11Y_STATE_SELECTED) ? 'true'
        : (A11Y_ROLES_SELECTABLE.includes(role) ? 'false' : null));
      setAttr(el, 'aria-expanded', has(n, A11Y_STATE_EXPANDED) ? 'true'
        : (has(n, A11Y_STATE_COLLAPSIBLE) ? 'false' : null));
      setAttr(el, 'aria-multiline', n.shape === 'div' && has(n, A11Y_STATE_MULTILINE) ? 'true' : null);
      setAttr(el, 'aria-level', role === 'heading' && n.valueNow >= 1 && n.valueNow <= 6
        ? String(n.valueNow) : null);
      setAttr(el, 'aria-live', n.live === A11Y_LIVE_POLITE ? 'polite'
        : (n.live === A11Y_LIVE_ASSERTIVE ? 'assertive' : null));

      const range = has(n, A11Y_STATE_RANGE);
      if (isRange(n)) {
        setAttr(el, 'min', range ? String(n.valueMin) : null);
        setAttr(el, 'max', range ? String(n.valueMax) : null);
        const now = String(n.valueNow);
        if (el.value !== now) el.value = now;
        setAttr(el, 'aria-valuetext', n.value ? n.value : null);
      } else if (!isEdit(n)) {
        setAttr(el, 'aria-valuemin', range ? String(n.valueMin) : null);
        setAttr(el, 'aria-valuemax', range ? String(n.valueMax) : null);
        setAttr(el, 'aria-valuenow', range ? String(n.valueNow) : null);
        setAttr(el, 'aria-valuetext', range && n.value ? n.value : null);
      }
      if (isEdit(n) || isRange(n)) {
        const fixed = has(n, A11Y_STATE_READONLY) || has(n, A11Y_STATE_DISABLED);
        setAttr(el, 'readonly', fixed ? '' : null);
      }
      if (isEdit(n)) restore(n);
    }

    // Where a node's element goes: inside the element of its nearest
    // ancestor that can hold children (a field holds none), else the tree
    // box. Answers that ancestor, or null.
    function holderOf(n) {
      let guard = nodes.size;
      for (let p = nodes.get(n.parent); p && guard-- > 0; p = nodes.get(p.parent)) {
        if (p.shape === 'div') return p;
      }
      return null;
    }

    function place(g) {
      const kx = 1 / g.sx;
      const ky = 1 / g.sy;
      for (const n of nodes.values()) {
        const holder = holderOf(n);
        const ox = holder ? holder.x : 0;
        const oy = holder ? holder.y : 0;
        const st = n.el.style;
        st.left = ((n.x - ox) / 64 * kx) + 'px';
        st.top = ((n.y - oy) / 64 * ky) + 'px';
        st.width = (Math.max(0, n.w) / 64 * kx) + 'px';
        st.height = (Math.max(0, n.h) / 64 * ky) + 'px';
      }
    }

    // Lay the mirror over the canvas as the page shows it now. CSS bounds
    // are node bounds / 64 x CSS pixels per surface pixel: the inverse of
    // the pointer mapping.
    function layout() {
      if (!root) return;
      const g = surfaceGeometry(surface);
      const outer = surface.getBoundingClientRect();
      root.style.left = (g.rect.left - outer.left) + 'px';
      root.style.top = (g.rect.top - outer.top) + 'px';
      root.style.width = g.rect.width + 'px';
      root.style.height = g.rect.height + 'px';
      place(g);
    }

    // Put every element where the tree says: under its holder, among its
    // siblings by `order` then id. Only elements out of place move, since
    // moving a focused element drops its focus.
    function arrange() {
      const groups = new Map(); // holder element → nodes
      for (const n of nodes.values()) {
        const holder = holderOf(n);
        const box = holder ? holder.el : treeBox;
        let list = groups.get(box);
        if (!list) groups.set(box, list = []);
        list.push(n);
      }
      for (const [box, list] of groups) {
        list.sort((p, q) => (p.order - q.order) || (p.id - q.id));
        let at = 0;
        for (const n of list) {
          const here = box.children[at] || null;
          if (here !== n.el) box.insertBefore(n.el, here);
          at++;
        }
      }
    }

    // The node with a host action at surface pixel (x, y), as
    // `{ id, action }`, or null: of those whose bounds hold the pixel's
    // centre the one painted last, a parent before its children and siblings
    // by `order` then id. A disabled node is not there, and one that asks
    // for nothing covers none.
    function hostActionAt(x, y) {
      let top = null;
      for (const n of nodes.values()) {
        if (!n.hostAction || has(n, A11Y_STATE_DISABLED)) continue;
        const dx = x * 64 + 32 - n.x;
        const dy = y * 64 + 32 - n.y;
        if (dx < 0 || dy < 0 || dx >= n.w || dy >= n.h) continue;
        if (!top || paintedAfter(n, top)) top = n;
      }
      return top ? { id: top.id, action: top.hostAction } : null;
    }
    // A node and its ancestors, from the root down.
    function lineOf(n) {
      const line = [];
      let guard = nodes.size;
      for (let p = n; p && guard-- > 0; p = nodes.get(p.parent)) line.unshift(p);
      return line;
    }
    function paintedAfter(p, q) {
      const a = lineOf(p);
      const b = lineOf(q);
      let i = 0;
      while (i < a.length && i < b.length && a[i] === b[i]) i++;
      if (i === a.length || i === b.length) return a.length > b.length;
      return ((a[i].order - b[i].order) || (a[i].id - b[i].id)) > 0;
    }

    function drop(n) {
      if (n.el.parentNode) n.el.parentNode.removeChild(n.el);
      if (n.desc) descBox.removeChild(n.desc);
      if (composing && composing.edit.node === n) composing = null;
      nodes.delete(n.id);
    }

    // Roving tabindex: the application's focus is the one tab stop, so Tab
    // from page chrome enters the mirror there; with nothing focused the
    // first focusable node is.
    function firstFocusable(box) {
      for (const el of Array.from(box.children)) {
        const id = el.getAttribute('data-fluxor-node');
        const n = id === null ? null : nodes.get(Number(id));
        if (!n) continue;
        if (has(n, A11Y_STATE_FOCUSABLE)) return n;
        const below = n.shape === 'div' ? firstFocusable(el) : null;
        if (below) return below;
      }
      return null;
    }
    function tabStops() {
      const stop = nodes.get(focusId) || firstFocusable(treeBox);
      for (const n of nodes.values()) {
        const want = n === stop ? '0' : (has(n, A11Y_STATE_FOCUSABLE) ? '-1' : null);
        setAttr(n.el, 'tabindex', want);
      }
    }

    // Move DOM focus to the application's focus, but only from inside the
    // mirror or from the page body: the application never takes focus away
    // from page chrome.
    function applyFocus() {
      const active = doc.activeElement || null;
      const inside = !!(active && root.contains(active));
      if (!inside && active && active !== doc.body) return;
      const n = nodes.get(focusId);
      quiet++;
      try {
        if (n) {
          if (active !== n.el) n.el.focus({ preventScroll: true });
        } else if (inside) {
          active.blur();
        }
      } finally { quiet--; }
    }

    // ── Batches ─────────────────────────────────────────────────────

    function parseNode(dv, at, len) {
      if (len < A11Y_NODE_FIXED) return null;
      const u16 = (o) => dv.getUint16(at + o, true);
      const nameLen = u16(A11Y_OFF_NAME_LEN);
      const valueLen = u16(A11Y_OFF_VALUE_LEN);
      const descLen = u16(A11Y_OFF_DESC_LEN);
      if (A11Y_NODE_FIXED + nameLen + valueLen + descLen !== len) return null;
      const hostAction = dv.getUint8(at + A11Y_OFF_HOST_ACTION);
      if (hostAction >= A11Y_HOST_ACTION_COUNT || dv.getUint8(at + A11Y_OFF_NODE_RESERVED) !== 0) return null;
      const bytes = new Uint8Array(dv.buffer, dv.byteOffset + at + A11Y_NODE_FIXED, len - A11Y_NODE_FIXED);
      const str = (from, n) => decoder.decode(bytes.subarray(from, from + n));
      return {
        id: dv.getUint32(at + A11Y_OFF_ID, true),
        parent: dv.getUint32(at + A11Y_OFF_PARENT, true),
        order: u16(A11Y_OFF_ORDER),
        role: dv.getUint8(at + A11Y_OFF_ROLE),
        live: dv.getUint8(at + A11Y_OFF_LIVE),
        states: dv.getUint32(at + A11Y_OFF_STATES, true),
        x: dv.getInt32(at + A11Y_OFF_BOUNDS, true),
        y: dv.getInt32(at + A11Y_OFF_BOUNDS + 4, true),
        w: dv.getInt32(at + A11Y_OFF_BOUNDS + 8, true),
        h: dv.getInt32(at + A11Y_OFF_BOUNDS + 12, true),
        valueMin: dv.getInt32(at + A11Y_OFF_VALUE_MIN, true),
        valueMax: dv.getInt32(at + A11Y_OFF_VALUE_MAX, true),
        valueNow: dv.getInt32(at + A11Y_OFF_VALUE_NOW, true),
        selAnchor: dv.getUint32(at + A11Y_OFF_SEL_ANCHOR, true),
        selFocus: dv.getUint32(at + A11Y_OFF_SEL_FOCUS, true),
        hostAction,
        name: str(0, nameLen),
        value: str(nameLen, valueLen),
        description: str(nameLen + valueLen, descLen),
      };
    }

    // The records of one checked batch, or null when the bytes are not
    // whole records of the contract (nothing is applied then).
    function parseBatch(bytes) {
      const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
      const ops = [];
      let at = 0;
      while (at < bytes.length) {
        if (bytes.length - at < A11Y_HEADER) return null;
        const msg = dv.getUint8(at);
        const len = dv.getUint16(at + 2, true);
        const body = at + A11Y_HEADER;
        if (body + len > bytes.length) return null;
        if (msg === A11Y_MSG_TREE) {
          ops.push({ msg });
        } else if (msg === A11Y_MSG_NODE) {
          const node = parseNode(dv, body, len);
          if (!node) return null;
          ops.push({ msg, node });
        } else if (msg === A11Y_MSG_REMOVE || msg === A11Y_MSG_FOCUS || msg === A11Y_MSG_APPLY) {
          if (len !== 4) return null;
          ops.push({ msg, id: dv.getUint32(body, true) });
        } else if (msg === A11Y_MSG_ANNOUNCE) {
          if (len < 4) return null;
          ops.push({
            msg, level: dv.getUint8(body),
            text: decoder.decode(bytes.subarray(body + 4, body + len)),
          });
        } else {
          return null;
        }
        at = body + len;
      }
      return ops;
    }

    function announce(level, text) {
      const region = live[level];
      if (!region) return;
      // The same text twice in a row is still two announcements.
      region.textContent = region.textContent === text ? text + ' ' : text;
    }

    // Carry out one checked batch as a single change to the page.
    function applyBatch(bytes) {
      const ops = parseBatch(bytes);
      if (!ops) { log('[accessibility] a batch that is not whole tree records was not applied'); return false; }
      ensureRoot();
      let stale = null;        // after TREE: the nodes the batch has not restated
      let focusMoved = false;
      // The node holding DOM focus, to give it back if the batch moves or
      // replaces its element.
      let refocus = nodeOf(doc.activeElement);
      const said = [];
      quiet++;
      try {
        for (const op of ops) {
          if (op.msg === A11Y_MSG_TREE) {
            stale = new Set(nodes.keys());
          } else if (op.msg === A11Y_MSG_NODE) {
            const next = op.node;
            if (stale) stale.delete(next.id);
            let n = nodes.get(next.id);
            if (!n) {
              n = { id: next.id, desc: null };
              nodes.set(n.id, n);
              Object.assign(n, next);
              build(n);
            } else {
              Object.assign(n, next);
              if (shapeOf(n) !== n.shape) {
                // Another kind of element takes the node's place; its
                // children join it when the tree is arranged.
                const old = n.el;
                const hadFocus = doc.activeElement === old;
                build(n);
                if (old.parentNode) old.parentNode.replaceChild(n.el, old);
                if (hadFocus) refocus = n;
              }
            }
          } else if (op.msg === A11Y_MSG_REMOVE) {
            const doomed = [];
            const under = new Set([op.id]);
            // Parents may follow children in the map: sweep until no node
            // joins the subtree.
            for (let grew = true; grew;) {
              grew = false;
              for (const n of nodes.values()) {
                if (!under.has(n.id) && under.has(n.parent)) { under.add(n.id); grew = true; }
              }
            }
            for (const id of under) { const n = nodes.get(id); if (n) doomed.push(n); }
            for (const n of doomed) drop(n);
          } else if (op.msg === A11Y_MSG_FOCUS) {
            focusId = op.id;
            focusMoved = true;
          } else if (op.msg === A11Y_MSG_ANNOUNCE) {
            said.push(op);
          }
        }
        if (stale) for (const id of stale) { const n = nodes.get(id); if (n) drop(n); }
        arrange();
        for (const n of nodes.values()) sync(n);
        tabStops();
        layout();
        if (focusMoved) applyFocus();
        else if (refocus && nodes.get(refocus.id) === refocus && doc.activeElement !== refocus.el) {
          refocus.el.focus({ preventScroll: true });
        }
        for (const s of said) announce(s.level, s.text);
      } finally { quiet--; }
      return true;
    }

    // ── What assistive technology and pointers do ───────────────────

    function nodeOf(target) {
      for (let el = target; el && el !== root; el = el.parentNode) {
        const id = el.getAttribute ? el.getAttribute('data-fluxor-node') : null;
        if (id !== null && id !== undefined) return nodes.get(Number(id)) || null;
      }
      return null;
    }

    function onClick(e) {
      // A click here is the mirror's business, not the surface's.
      e.stopPropagation();
      const n = nodeOf(e.target);
      if (!n || n.shape !== 'div' || has(n, A11Y_STATE_DISABLED)) return;
      // Assistive technology's press is the user's too.
      if (n.hostAction) runHostAction(n.hostAction, surface, win);
      action(A11Y_ACTION_ACTIVATE, n.id, 0);
    }

    // Enter or Space on a node with a host action: the key goes to the
    // application as any other, and the host does its part in the gesture.
    function onKeyDown(e) {
      if (e.repeat || (e.key !== 'Enter' && e.key !== ' ')) return;
      const n = nodeOf(e.target);
      if (n && n.shape === 'div' && n.hostAction && !has(n, A11Y_STATE_DISABLED)) {
        runHostAction(n.hostAction, surface, win);
      }
    }

    function onFocusIn(e) {
      const n = nodeOf(e.target);
      if (!n) return;
      if (isEdit(n)) applySelection(n);
      if (quiet || n.id === focusId) return;
      action(A11Y_ACTION_FOCUS, n.id, 0);
    }

    function onFocusOut(e) {
      if (quiet || mode !== 'tree') return;
      const to = e.relatedTarget;
      if (to && root.contains(to)) return;
      action(A11Y_ACTION_FOCUS, A11Y_NO_NODE, 0);
    }

    // ── Text ────────────────────────────────────────────────────────

    // The field an event belongs to: `{ el, node, target, measured }`.
    // `measured` is false for the text-only field, whose content the
    // mirror does not know: its edits carry no offsets.
    function editOf(target) {
      if (field && target === field) return { el: field, node: null, target: TEXT_NO_TARGET, measured: false };
      const n = nodeOf(target);
      if (!n || !isEdit(n)) return null;
      return { el: n.el, node: n, target: n.id, measured: true };
    }
    function valueOf(ed) { return ed.node ? fieldValue(ed.node) : ''; }
    function selectionOf(ed) { return ed.node ? fieldSelection(ed.node) : [0, 0]; }
    function locked(ed) {
      return !!ed.node && (has(ed.node, A11Y_STATE_READONLY) || has(ed.node, A11Y_STATE_DISABLED));
    }
    function restoreEdit(ed) {
      if (ed.node) restore(ed.node);
      else if (ed.el.value !== '') ed.el.value = '';
    }

    function commit(ed, str) {
      const pieces = a11yUtf8Pieces(encoder.encode(str), TEXT_MAX);
      pieces.forEach((piece, i) => {
        edit(TEXT_MSG_COMMIT, i + 1 < pieces.length ? TEXT_COMMIT_CONTINUES : 0, ed.target, 0, 0, piece);
      });
    }
    // Tell the application where the selection is, when it is not where
    // the application last put it.
    function select(ed, a16, f16) {
      if (!ed.measured) return;
      const [ma, mf] = selectionOf(ed);
      if (a16 === ma && f16 === mf) return;
      const value = valueOf(ed);
      edit(TEXT_MSG_SELECT, 0, ed.target, a11yScalarsBefore(value, a16), a11yScalarsBefore(value, f16));
      if (ed.node) { ed.node.lastA = a16; ed.node.lastF = f16; }
    }
    function elementSelection(el) {
      const start = el.selectionStart || 0;
      const end = el.selectionEnd == null ? start : el.selectionEnd;
      return el.selectionDirection === 'backward' ? [end, start] : [start, end];
    }

    function onBeforeInput(e) {
      const ed = editOf(e.target);
      if (!ed) return;
      sawBeforeInput = true;
      const type = e.inputType || '';
      if (composing || e.isComposing || A11Y_COMPOSITION_INPUTS.includes(type)) return;
      const inserts = A11Y_INSERT_INPUTS.includes(type);
      const deletes = type.indexOf('delete') === 0;
      if (!inserts && !deletes) {
        // Undo, redo and formatting are the application's: the key reaches
        // it as a plain key.
        e.preventDefault();
        return;
      }
      // Stopped when it can be; a change the browser makes anyway is
      // undone at the `input` that follows.
      if (e.cancelable) e.preventDefault(); else restoreOnInput = true;
      if (locked(ed)) return;

      const [a16, f16] = elementSelection(ed.el);
      const start = Math.min(a16, f16);
      const end = Math.max(a16, f16);
      if (inserts) {
        let str = e.data;
        if (type === 'insertLineBreak' || type === 'insertParagraph') str = '\n';
        if (str == null && e.dataTransfer) str = e.dataTransfer.getData('text/plain');
        if (!str) return;
        select(ed, a16, f16);
        commit(ed, str);
        noteText();
        return;
      }
      const forward = /Forward$/.test(type);
      const backward = /Backward$/.test(type);
      if (!ed.measured) {
        // No value to measure: one scalar either way.
        if (forward || backward) {
          edit(TEXT_MSG_DELETE, 0, ed.target, backward ? 1 : 0, forward ? 1 : 0);
          noteText();
        }
        return;
      }
      if (start !== end) {
        select(ed, a16, f16);
        edit(TEXT_MSG_DELETE, 0, ed.target, 0, 0);
        noteText();
        return;
      }
      // A caret: how far the deletion reaches is the browser's rule for
      // the input type, measured on the value the application gave.
      const value = valueOf(ed);
      const unit = /Word/.test(type) ? 'word' : (/Line/.test(type) ? 'line' : 'grapheme');
      const whole = type === 'deleteEntireSoftLine';
      const from = backward || whole ? a11yDeletionEdge(win, value, start, unit, false) : start;
      const to = forward || whole ? a11yDeletionEdge(win, value, start, unit, true) : start;
      let before = a11yScalarsBefore(value.slice(from, start), start - from);
      let after = a11yScalarsBefore(value.slice(start, to), to - start);
      if (before === 0 && after === 0) {
        // Nothing there on the value the mirror holds, which may be an
        // echo behind what the user has typed: one scalar, and the
        // application, which holds the text, deletes it or does nothing.
        if (whole) return;
        before = backward ? 1 : 0;
        after = forward ? 1 : 0;
      }
      select(ed, start, start);
      edit(TEXT_MSG_DELETE, 0, ed.target, before, after);
      noteText();
    }

    function onInput(e) {
      const n = nodeOf(e.target);
      if (n && isRange(n)) {
        // Assistive technology adjusted a native range: the application
        // decides, and its echo sets the element.
        const asked = Math.round(Number(n.el.value));
        if (!has(n, A11Y_STATE_READONLY) && !has(n, A11Y_STATE_DISABLED)
          && asked === asked && asked !== n.valueNow) {
          action(A11Y_ACTION_SET_VALUE, n.id, asked);
        }
        n.el.value = String(n.valueNow);
        return;
      }
      const ed = editOf(e.target);
      if (!ed) return;
      if (composing) {
        if (composing.edit.el === ed.el) composeHighlight();
        return;
      }
      const translated = sawBeforeInput;
      sawBeforeInput = false;
      restoreOnInput = false;
      if (!translated && !locked(ed)) {
        // The element changed with no `beforeinput` (autofill): the whole
        // value is replaced by what it now holds.
        const now = ed.el.value;
        const old = valueOf(ed);
        if (now !== old) {
          if (ed.measured) select(ed, 0, old.length);
          if (now) commit(ed, now);
          else if (ed.measured) edit(TEXT_MSG_DELETE, 0, ed.target, 0, 0);
        }
      }
      restoreEdit(ed);
    }

    function compose(flags, preedit, hlA, hlB) {
      let bytes = encoder.encode(preedit);
      if (bytes.length > TEXT_MAX) {
        // A preedit is display only: it is cut at a scalar boundary and
        // the highlight kept inside it.
        bytes = a11yUtf8Pieces(bytes, TEXT_MAX)[0];
        const kept = a11yScalarsBefore(decoder.decode(bytes), Infinity);
        hlA = Math.min(hlA, kept);
        hlB = Math.min(hlB, kept);
      }
      edit(TEXT_MSG_COMPOSE, flags, composing.edit.target, hlA, hlB, bytes);
      composing.hlA = hlA;
      composing.hlB = hlB;
    }

    // The input method's highlighted range, as the element's selection
    // inside the preedit; sent when it is not what the last record said.
    function composeHighlight() {
      const c = composing;
      const len = c.preedit.length;
      const clamp = (v) => Math.max(0, Math.min(len, v - c.start16));
      const lo = clamp(c.edit.el.selectionStart || 0);
      const hi = clamp(c.edit.el.selectionEnd == null ? lo + c.start16 : c.edit.el.selectionEnd);
      const hlA = a11yScalarsBefore(c.preedit, Math.min(lo, hi));
      const hlB = a11yScalarsBefore(c.preedit, Math.max(lo, hi));
      if (hlA !== c.hlA || hlB !== c.hlB) compose(0, c.preedit, hlA, hlB);
    }

    function onCompositionStart(e) {
      const ed = editOf(e.target);
      if (!ed || locked(ed)) return;
      const [a16, f16] = elementSelection(ed.el);
      select(ed, a16, f16);
      composing = { edit: ed, start16: Math.min(a16, f16), preedit: '', hlA: 0, hlB: 0 };
      compose(TEXT_COMPOSE_START, '', 0, 0);
    }

    function onCompositionUpdate(e) {
      if (!composing) return;
      composing.preedit = e.data || '';
      // The caret sits at the end until the element says otherwise.
      const end = a11yScalarsBefore(composing.preedit, Infinity);
      compose(0, composing.preedit, end, end);
    }

    function onCompositionEnd(e) {
      if (!composing) return;
      const ed = composing.edit;
      compose(TEXT_COMPOSE_END, '', 0, 0);
      composing = null;
      // The composition's own `beforeinput`s are behind it: an `input`
      // from here on is judged by the `beforeinput` that precedes it.
      sawBeforeInput = false;
      if (e.data) commit(ed, e.data);
      // The element ran ahead of the application while composing.
      restoreEdit(ed);
    }

    function onSelectionChange() {
      if (composing || !root) return;
      const ed = editOf(doc.activeElement);
      if (!ed || !ed.node) return;
      const [a16, f16] = elementSelection(ed.el);
      // The mirror's own echo, or a selection already reported.
      if (a16 === ed.node.lastA && f16 === ed.node.lastF) return;
      select(ed, a16, f16);
      ed.node.lastA = a16;
      ed.node.lastF = f16;
    }

    // ── Modes ───────────────────────────────────────────────────────

    function onSurfacePointerDown() {
      if (field && doc.activeElement !== field) field.focus({ preventScroll: true });
    }

    // `'tree'`: mirror the application's tree. `'text'`: no tree is wired;
    // keep one text field over the surface, focused by the first tap on
    // it, whose edits name no node.
    function open(next) {
      ensureRoot();
      mode = next;
      if (next === 'text' && !field) {
        field = doc.createElement('textarea');
        field.setAttribute(MIRROR_ATTR, 'edit');
        field.setAttribute('data-fluxor-a11y-field', '');
        field.setAttribute('aria-label', 'Text input');
        root.appendChild(field);
        surface.addEventListener('pointerdown', onSurfacePointerDown);
      }
      layout();
    }

    // A message from the module, as it crosses from a Worker:
    // `{ open: 'tree' | 'text' }` or `{ bytes: Uint8Array }`.
    function handle(m) {
      if (m.open) open(m.open);
      if (m.bytes) applyBatch(m.bytes instanceof Uint8Array ? m.bytes : new Uint8Array(m.bytes));
    }

    function close() {
      if (!root) return;
      doc.removeEventListener('selectionchange', onSelectionChange);
      surface.removeEventListener('pointerdown', onSurfacePointerDown);
      if (root.parentNode) root.parentNode.removeChild(root);
      root = null;
      field = null;
      nodes.clear();
    }

    return {
      open, applyBatch, handle, layout, hostActionAt, close,
      get root() { return root; },
    };
  }
  // ── End of the accessibility mirror ───────────────────────────────

  // ── Navigation (wasm_browser_navigate) ───────────────────────────────
  //
  // The kernel may step in a Worker, where no module reaches the page's
  // location, so a module's navigation request is followed here, on the
  // page. `m` is `{ type: 'navigate', target, url }`: target 0 opens the
  // URL in this tab, 1 in a new tab. The URL is resolved against the
  // document's; only an http or https result is followed, anything else is
  // dropped and logged. A new tab is opened `noopener`, and only while the
  // page holds a user activation (the pointer or key event that caused the
  // request, forwarded to the kernel moments before); without one, where
  // the browser would block the tab, the URL opens in this tab. `env`
  // replaces the page's own `document.baseURI`, `navigator.userActivation`,
  // `window.open`, `location.assign` and log for a test. Answers what it
  // did: 'same', 'new' or 'dropped'.
  function followNavigation(m, env) {
    const e = env || {};
    const log = e.log || ((_lvl, msg) => console.warn(msg));
    const base = e.baseURI !== undefined ? e.baseURI
      : (typeof document !== 'undefined' ? document.baseURI : undefined);
    let url;
    try {
      url = new URL(String(m && m.url), base);
    } catch (_) {
      log(2, 'navigate: dropped a URL that does not parse');
      return 'dropped';
    }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') {
      log(2, `navigate: dropped a ${url.protocol} URL; only http and https are followed`);
      return 'dropped';
    }
    const activation = e.userActivation !== undefined ? e.userActivation
      : (typeof navigator !== 'undefined' ? navigator.userActivation : undefined);
    // A browser without the User Activation API is asked; it blocks the tab
    // itself when it holds no activation.
    const active = !activation || activation.isActive;
    if (m.target === 1 && active) {
      (e.open || ((href) => window.open(href, '_blank', 'noopener')))(url.href);
      return 'new';
    }
    (e.assign || ((href) => window.location.assign(href)))(url.href);
    return 'same';
  }

  function buildHostImports(opts) {
    const o = opts || {};
    const getKernel = o.getKernel || (() => null);
    const onLog = o.onLog || ((_lvl, msg) => console.log('[wasm]', msg));
    const onPanic = o.onPanic || ((msg) => { throw new Error('wasm panic: ' + msg); });
    const onCanvasFrame = o.onCanvasFrame || (() => {});
    const onCanvasShown = o.onCanvasShown || (() => {});
    const onCanvasLayers = o.onCanvasLayers || (() => {});
    // The page's display surfaces, bottom to top. Each is where one canvas
    // sink's picture goes: an element of the page (`container`), or in a
    // Worker, which has no DOM, the OffscreenCanvas the page transferred
    // (`canvas`), or two of them for a surface that a 2D sink and a GPU sink
    // both present on; `onCanvasShown(surface, which)` says which the page is
    // to show, and the page is told of each picture `which` it is on. The
    // lowest is opaque, and so is one that shows in a hole of a picture above
    // it (`input`, the raster input that picture knows it by):
    // `video_placement`'s layers are. Any other keeps the alpha of its
    // picture, and what is under it shows through. A page with one
    // display names it `canvasContainer`, or `offscreenSurface` in a Worker,
    // and its sinks need not say which they want.
    const displays = (o.displays && o.displays.length ? o.displays
      : [{ container: o.canvasContainer, canvas: o.offscreenSurface }]).map((d, at) => ({
      id: d.id || '',
      container: d.container || null,
      offscreen: d.canvas ? [].concat(d.canvas) : null,
      over: at > 0 && (d.input === undefined || d.input === null),
      mounted: null,  // the canvas the page shows there
      swaps: 0,       // how often that has been another one, in a Worker
      picture: null,  // the raster sink's state (`rasterOn`)
      gpu: null,      // the GPU present sink's (`presentConfigure`)
    }));
    // Which of them each canvas sink asked for, by the sink's kernel index.
    const sinkDisplays = new Map();
    const sinkDisplay = () => sinkDisplays.get(callerModule) || displays[0];
    const fetchUrlOverride = o.fetchUrlOverride || null;
    // Asset bank: a Map<string, Uint8Array> of assets baked into the
    // wasm bundle via the `fluxor.assets` custom section. URLs of the
    // form `asset://<name>` are served from this map without hitting
    // window.fetch — the bundle is self-contained, no process-host runtime /
    // gallery folder / HTTP origin required at runtime. Empty map by
    // default; the shell extracts it from WebAssembly.Module
    // .customSections before instantiating and passes it in here.
    const assetBank = (o.assetBank instanceof Map) ? o.assetBank : new Map();

    function kmem() { return new Uint8Array(getKernel().exports.memory.buffer); }
    function kview(p, l) { return new Uint8Array(getKernel().exports.memory.buffer, p, l); }
    function kstr(p, l) { return new TextDecoder().decode(kview(p, l)); }
    // The memory of the module whose host binding is running: a module's
    // `host_*` import reads and writes that module's own memory, and the
    // module bridge (`host_instantiate_module`) runs each one with `caller`
    // set to it.
    let caller = null;
    // The kernel's index of the module whose host binding is running, -1
    // while none is (the kernel's own provider bindings run then).
    let callerModule = -1;
    function cbuf() { return caller.buffer; }

    // ── Module wakes from host completions ───────────────────────────
    // A module returns from its step to wait; the host wakes it when it
    // queues something the module reads: `kernel_host_event(index)` latches
    // that module's wake, then the pump's `wake()` ends a sleep.
    // The module a host call is for: the one whose binding is running, else
    // the one the kernel is serving (a provider call into the kernel's own
    // bindings), else -1.
    // No module: kernel context, or a binding made for none.
    const NO_MODULE = -1;
    function currentModule() {
      if (callerModule >= 0) return callerModule;
      const k = getKernel();
      if (!k || typeof k.exports.kernel_current_module !== 'function') return NO_MODULE;
      return k.exports.kernel_current_module() | 0;
    }
    function hostEvent(index) {
      if (!(index >= 0)) return;
      const k = getKernel();
      if (k && typeof k.exports.kernel_host_event === 'function') k.exports.kernel_host_event(index >>> 0);
      wakeScheduler();
    }
    // A host entry (a fetch, a socket, a decode job, a stream) remembers the
    // modules waiting on it: whoever opened it, and whoever was told to call
    // again. Each change to the entry wakes them all.
    function awaitEntry(entry) {
      const m = currentModule();
      if (m >= 0) (entry.waiters || (entry.waiters = new Set())).add(m);
    }
    function settleEntry(entry) {
      if (!entry || !entry.waiters) return;
      for (const m of entry.waiters) hostEvent(m);
    }
    // The module indices bound to each binding name, for host state no one
    // handle names (input queues, a page-reported audio lead).
    const modulesByName = new Map();
    function hostEventNamed(name) {
      const set = modulesByName.get(name);
      if (set) for (const m of set) hostEvent(m);
    }
    // The page's one surface became `visibility` (`pageVisibility`): the
    // kernel's operating state follows, and a local audio context with it.
    function setVisibility(visibility) {
      const k = getKernel();
      if (k && typeof k.exports.kernel_surface_visibility === 'function') {
        k.exports.kernel_surface_visibility(0, visibility >>> 0);
      }
      if (audioSched && typeof audioSched.visibility === 'function') audioSched.visibility(visibility);
      wakeScheduler();
    }
    // The audio sink's sound became audible (`on`) or fell silent.
    function setAudible(on) {
      const k = getKernel();
      const set = modulesByName.get('wasm_browser_audio');
      if (!k || !set || typeof k.exports.kernel_audio_audible !== 'function') return;
      for (const m of set) k.exports.kernel_audio_audible(m >>> 0, on ? 1 : 0);
      wakeScheduler();
    }
    // The module that drains each input class.
    const INPUT_CLASS_MODULE = {
      keyboard: 'wasm_browser_keyboard',
      pointer: 'wasm_browser_pointer',
      button: 'wasm_browser_button',
      gamepad: 'wasm_browser_gamepad',
      action: 'wasm_browser_action',
      surface_traits: 'wasm_browser_surface_traits',
      text: 'wasm_browser_accessibility',
      accessibility_action: 'wasm_browser_accessibility',
    };
    inputArrived = (cls) => {
      const name = INPUT_CLASS_MODULE[cls];
      if (name) hostEventNamed(name);
    };
    function cview(p, l) { return new Uint8Array(cbuf(), p, l); }
    function cstr(p, l) { return new TextDecoder().decode(cview(p, l)); }
    // Write a 24-byte StreamTime { consumed_units u64, queued u32, rate_q16 u32,
    // t0_micros u64 } at `ptr` in kernel memory from the audio clock: `played`
    // is `{ frames, rate }` (sample frames played and their rate; null until
    // running) and `leadUs` the audio buffered ahead of the speaker. A unit is
    // one sample frame, as the process-host and RP audio sinks count it, so
    // rate_q16 = rate << 16 and a consumer derives its own frame index as
    // consumed * fps / rate. t0_micros is nonzero once started (the
    // StreamTime "started" signal).
    function writeStreamTime(ptr, played, leadUs) {
      const started = !!played;
      const dv = new DataView(getKernel().exports.memory.buffer, ptr, 24);
      dv.setBigUint64(0, started ? BigInt(Math.floor(played.frames)) : 0n, true);
      // queued: frames of audio buffered downstream AWAITING playback (the
      // worklet ring fill). The A/V presenter pairs "video now" with "audio at
      // the speaker now" as newest - queued — the live backlog IS the A/V
      // offset, so this must be real, not 0.
      const lead = Number(leadUs || 0);
      dv.setUint32(8, started && lead > 0 ? Math.round(lead * played.rate / 1e6) : 0, true);
      dv.setUint32(12, started ? ((played.rate << 16) >>> 0) : 0, true);
      dv.setBigUint64(16, started ? 1n : 0n, true);
      return started ? 1 : 0;
    }

    // ── universal kernel imports ─────────────────────────────────────
    const universal = {
      host_now_us: () => BigInt(Math.round(performance.now() * 1000)),

      // The kernel latched a wake outside a step: end the pump's sleep.
      host_wake_scheduler: () => wakeScheduler(),

      host_csprng_fill: (ptr, len) => {
        if (!self.crypto || !self.crypto.getRandomValues) return ANSWER.UNKNOWN_OP;
        const dst = kview(ptr, len);
        const CHUNK = 65536;
        for (let off = 0; off < len; off += CHUNK) {
          self.crypto.getRandomValues(dst.subarray(off, Math.min(off + CHUNK, len)));
        }
        return 0;
      },

      host_log: (level, ptr, len) => {
        const tag = ['trace', 'debug', 'info', 'warn', 'error'][level] || ('lvl' + level);
        const msg = kstr(ptr, len);
        onLog(level, '[' + tag + '] ' + msg);
        // Mirror info/warn/error module logs (e.g. a producer's frame /
        // record counts) to the console so they show in devtools while
        // profiling — the DOM overlay alone is invisible to the profiler.
        if (level >= 2) (level >= 4 ? console.error : level >= 3 ? console.warn : console.log)('[' + tag + '] ' + msg);
      },

      host_panic: (ptr, len) => {
        const msg = kstr(ptr, len);
        onPanic(msg);
        throw new Error('wasm panic: ' + msg);
      },
    };

    // ── fetch shim (host_browser_fetch) ──────────────────────────────
    const fetches = new Map();
    let nextFetchHandle = 1;

    const fetchShim = {
      host_fetch_open: (urlPtr, urlLen) => {
        try {
          let url = cstr(urlPtr, urlLen);
          if (fetchUrlOverride) url = fetchUrlOverride(url);
          const handle = nextFetchHandle++;
          const entry = { reader: null, queue: [], eof: false, contentLength: ANSWER.RETRY, total: null, bytes: 0, consumed: 0, writeKey: null, staged: [] };
          fetches.set(handle, entry);
          awaitEntry(entry);

          // The write layer comes first. `objStore` holds everything
          // written through this shim (and everything hydrated from OPFS
          // or IndexedDB at boot), so a path written in this session or a
          // previous one reads back as itself rather than falling through
          // to fetch() and 404ing. Without this, FS_WRITE would land
          // somewhere no FS_READ could see it, which is a write that did
          // not happen as far as any program can tell.
          //
          // The key is the path as given. `fs` paths and `storage.object`
          // keys share one namespace here deliberately: they share one
          // backing store, and two names for one byte range would be a
          // way to write under one and fail to find it under the other.
          {
            const held = objStore.get(url);
            if (held) {
              entry.contentLength = entry.total = held.byteLength;
              entry.queue.push(held);
              entry.eof = true;
              entry.bytes = held.byteLength;
              entry.writeKey = url;
              return handle;
            }
          }
          entry.writeKey = url;

          // `asset://<name>` — short-circuit window.fetch. Bytes
          // come from the bundle's `fluxor.assets` custom section,
          // pre-parsed into `assetBank` by the shell. The wasm
          // kernel sees the exact same API surface (open/recv/size/
          // close) regardless of whether the bytes flew over HTTP or
          // were embedded; the runtime contract is just URL bytes.
          if (url.startsWith('asset://')) {
            const name = url.slice('asset://'.length);
            const bytes = assetBank.get(name);
            if (!bytes) {
              entry.eof = true;
              entry.contentLength = ANSWER.IO_FAILED;
              console.warn(`host_fetch: asset:// miss for "${name}"`);
              return handle;
            }
            entry.contentLength = entry.total = bytes.byteLength;
            entry.queue.push(bytes);
            entry.bytes = bytes.byteLength;
            entry.eof = true;
            return handle;
          }

          fetch(url).then(async (resp) => {
            if (!resp.ok) {
              entry.eof = true;
              entry.contentLength = ANSWER.IO_FAILED;
              console.warn(`host_fetch: HTTP ${resp.status} ${resp.statusText} for ${url}`);
              settleEntry(entry);
              return;
            }
            entry.total = bodyLength(resp);
            // `host_fetch_size` answers an i32.
            entry.contentLength = entry.total !== null && entry.total <= 0x7FFFFFFF
              ? entry.total : ANSWER.UNKNOWN_OP;
            settleEntry(entry);
            const reader = resp.body.getReader();
            entry.reader = reader;
            // Closed before its head came: nobody is to take the body.
            const open = () => fetches.get(handle) === entry;
            if (!open()) reader.cancel().catch(() => {});
            // Backpressure: cap the undelivered queue so a large
            // streamed asset never accumulates in tab memory faster
            // than the wasm consumer drains it. 32 MiB ≈ 3 s of a
            // UHD remux — enough to ride out scheduler jitter and
            // bitrate peaks without starving the decoder.
            const FETCH_QUEUE_MAX = 32 * 1024 * 1024;
            while (true) {
              while (open() && entry.bytes - entry.consumed > FETCH_QUEUE_MAX) {
                await new Promise((r) => setTimeout(r, 50));
              }
              const { done, value } = await reader.read();
              if (done) {
                entry.eof = true;
                settleEntry(entry);
                break;
              }
              entry.queue.push(new Uint8Array(value.buffer, value.byteOffset, value.byteLength));
              entry.bytes += value.byteLength;
              settleEntry(entry);
            }
          }).catch((err) => {
            entry.eof = true;
            entry.contentLength = ANSWER.IO_FAILED;
            console.error(`host_fetch: ${err.message} for ${url}`);
            settleEntry(entry);
          });
          return handle;
        } catch (err) {
          console.error(`host_fetch_open threw: ${err.message}`);
          return ANSWER.FAILED;
        }
      },
      // Bytes taken; RETRY while more is still coming; 0 at the end;
      // IO_FAILED, once every byte that did arrive is taken, when the fetch
      // failed (refused, an HTTP error, a body cut short); BAD_HANDLE for a
      // handle that is not one of these.
      host_fetch_recv: (handle, bufPtr, bufLen) => {
        const entry = fetches.get(handle);
        if (!entry) return ANSWER.BAD_HANDLE;
        if (entry.queue.length === 0) {
          if (entry.eof) return entry.contentLength === ANSWER.IO_FAILED ? ANSWER.IO_FAILED : 0;
          awaitEntry(entry);
          return ANSWER.RETRY;
        }
        if (bufLen === 0) return ANSWER.RETRY; // bytes wait: 0 would read as the end
        const chunk = entry.queue[0];
        const n = Math.min(chunk.length, bufLen);
        cview(bufPtr, n).set(chunk.subarray(0, n));
        if (n >= chunk.length) entry.queue.shift();
        else entry.queue[0] = chunk.subarray(n);
        entry.consumed += n;
        return n;
      },
      // The body's length once the head is in; RETRY before it, IO_FAILED when the
      // fetch failed, UNKNOWN_OP when the response names no length, or one past
      // an i32.
      host_fetch_size: (handle) => {
        const entry = fetches.get(handle);
        if (!entry) return ANSWER.BAD_HANDLE;
        if (entry.contentLength === ANSWER.RETRY) awaitEntry(entry);
        return entry.contentLength;
      },
      // The same length as eight little-endian bytes at `outPtr`: 8 when
      // they are written.
      host_fetch_total: (handle, outPtr) => {
        const entry = fetches.get(handle);
        if (!entry) return ANSWER.BAD_HANDLE;
        if (entry.contentLength === ANSWER.RETRY) {
          awaitEntry(entry);
          return ANSWER.RETRY;
        }
        if (entry.contentLength === ANSWER.IO_FAILED) return ANSWER.IO_FAILED;
        if (entry.total === null) return ANSWER.UNKNOWN_OP;
        const out = cview(outPtr, 8);
        new DataView(out.buffer, out.byteOffset, 8).setBigUint64(0, BigInt(entry.total), true);
        return 8;
      },
      // Append `len` bytes to the handle's staged content. Staging rather
      // than committing per call is what makes a sequence of writes one
      // file: the bytes are joined and published once, at close, so a
      // reader never observes a half-written file. Returns bytes taken.
      host_fetch_write: (handle, bufPtr, len) => {
        const entry = fetches.get(handle);
        if (!entry) return ANSWER.BAD_HANDLE;
        if (!entry.writeKey) return ANSWER.BAD_HANDLE;
        try {
          entry.staged.push(cview(bufPtr, len).slice());
          return len;
        } catch (err) {
          console.error(`host_fetch_write threw: ${err.message}`);
          return ANSWER.IO_FAILED;
        }
      },
      host_fetch_close: (handle) => {
        const entry = fetches.get(handle);
        if (!entry) return 0;
        if (entry.reader && !entry.eof) {
          try { entry.reader.cancel().catch(() => {}); } catch (_) {}
        }
        // Publish staged writes as one file, then persist behind the
        // call the way a PUT does.
        if (entry.writeKey && entry.staged.length > 0) {
          try {
            let total = 0;
            for (const c of entry.staged) total += c.length;
            const joined = new Uint8Array(total);
            let at = 0;
            for (const c of entry.staged) { joined.set(c, at); at += c.length; }
            objStore.set(entry.writeKey, joined);
            opfsPersist(entry.writeKey, joined);
          } catch (err) {
            console.error(`host_fetch_close commit threw: ${err.message}`);
          }
        }
        fetches.delete(handle);
        return 0;
      },
    };

    // ── object shim (host_object_*, storage.object range reads) ──────
    // Backs the wasm `storage.object` provider (`src/platform/wasm/
    // object.rs`). Adds bounded `Range:` reads + `HEAD` metadata on top
    // of the same fetch model as `fetchShim`. `host_object_head` and
    // `host_object_range_open` are idempotent per identity so a
    // provider call that returns RETRY and retries re-finds the same
    // in-flight request instead of issuing a duplicate fetch.
    //
    // Read layer vs. write layer: `fetch()` + `asset://` are read-only and
    // serve shipped content. `host_object_put` adds the persistent write
    // layer (save-states, imports) backed by OPFS. Writes land
    // synchronously in `objStore` (so an immediately-following read sees
    // them) and persist to OPFS in the background; `objStore` is also
    // hydrated from OPFS at boot. Reads consult `objStore` before
    // fetch(), so a PUT key reads back this session and across reloads.
    const objects = new Map(); // handle -> entry
    const headByKey = new Map(); // url -> handle
    const rangeByKey = new Map(); // `${url}\0${off}\0${len}` -> handle
    let nextObjectHandle = 1;

    // Persistent write layer: key -> Uint8Array. Source of truth for
    // reads of written/hydrated objects; OPFS is its durable backing.
    const objStore = new Map();

    // OPFS root directory handle (a promise that resolves to the handle,
    // or to null when the host has no OPFS — older browsers, Node tests
    // without a mock, private-mode quotas). All OPFS work awaits this and
    // no-ops on null, so the provider degrades to the fetch read layer.
    const opfsRootP = (typeof navigator !== 'undefined'
      && navigator.storage && typeof navigator.storage.getDirectory === 'function')
      ? Promise.resolve().then(() => navigator.storage.getDirectory()).catch((err) => {
          console.warn(`host_object: OPFS unavailable (${err && err.message}); writes are session-only`);
          return null;
        })
      : Promise.resolve(null);

    // IndexedDB fallback persistence layer. OPFS (`navigator.storage`) only
    // exists in SECURE contexts — over plain-http (a LAN-IP dev box, the
    // same constraint that forces the ScriptProcessor audio fallback) it is
    // absent entirely, so an OPFS-only write layer silently loses every blob
    // on refresh and warm-boot consumers (the shell's catalog projection)
    // cold-scan forever. IndexedDB works in insecure contexts and Workers.
    // OPFS is preferred when present; IDB enumeration (a key cursor) is
    // reliable, so it needs no side index.
    const idbOpenP = new Promise((resolve) => {
      if (typeof indexedDB === 'undefined') return resolve(null);
      try {
        const req = indexedDB.open('fluxor-objects', 1);
        req.onupgradeneeded = () => {
          try { req.result.createObjectStore('blobs'); } catch (_) { /* exists */ }
        };
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => resolve(null);
        req.onblocked = () => resolve(null);
      } catch (_) { resolve(null); }
    });
    const idbPersist = (key, bytes) => idbOpenP.then((db) => new Promise((resolve) => {
      if (!db) return resolve();
      try {
        const tx = db.transaction('blobs', 'readwrite');
        tx.objectStore('blobs').put(bytes, key);
        tx.oncomplete = () => resolve();
        tx.onerror = () => resolve();
        tx.onabort = () => resolve();
      } catch (_) { resolve(); }
    }));
    const idbForget = (key) => idbOpenP.then((db) => new Promise((resolve) => {
      if (!db) return resolve();
      try {
        const tx = db.transaction('blobs', 'readwrite');
        tx.objectStore('blobs').delete(key);
        tx.oncomplete = () => resolve();
        tx.onerror = () => resolve();
        tx.onabort = () => resolve();
      } catch (_) { resolve(); }
    }));
    const idbHydrate = () => idbOpenP.then((db) => new Promise((resolve) => {
      if (!db) return resolve();
      try {
        const cur = db.transaction('blobs', 'readonly').objectStore('blobs').openCursor();
        cur.onsuccess = () => {
          const c = cur.result;
          if (!c) return resolve();
          try {
            const k = String(c.key);
            if (!objStore.has(k)) objStore.set(k, new Uint8Array(c.value));
          } catch (_) { /* skip entry */ }
          c.continue();
        };
        cur.onerror = () => resolve();
      } catch (_) { resolve(); }
    }));

    // Resolve `key` ("a/b/c.bin") to an OPFS file handle, creating the
    // intermediate directories when `create` is set. Returns null if OPFS
    // is absent, or (for create=false) if any path segment is missing.
    const opfsResolveFile = async (key, create) => {
      const root = await opfsRootP;
      if (!root) return null;
      const parts = key.split('/').filter((s) => s.length > 0);
      if (parts.length === 0) return null;
      let dir = root;
      try {
        for (let i = 0; i < parts.length - 1; i++) {
          dir = await dir.getDirectoryHandle(parts[i], { create: !!create });
        }
        return await dir.getFileHandle(parts[parts.length - 1], { create: !!create });
      } catch (_) {
        return null; // missing segment (read) or creation denied.
      }
    };

    // Key index for hydration. Directory ENUMERATION (`entries()`) is not
    // trustworthy across realms — Chromium's worker-side enumeration has
    // been observed returning `$`-mangled segment names for entries created
    // in the same realm (`foo/x` enumerates as `$foo/$x`), so a
    // hydrate that reconstructs keys from enumerated names silently stores
    // them under the wrong key and every later lookup misses. Name
    // RESOLUTION (`get{Directory,File}Handle(name)`) round-trips reliably,
    // so persistence maintains an explicit index of PUT keys at a fixed
    // path and hydration resolves each listed key by name.
    const OPFS_INDEX_KEY = 'fluxor-object-index.json';
    // Background-persist `bytes` for `key` to OPFS (+ index update).
    // Fire-and-forget but SEQUENTIALIZED: the synchronous PUT has already
    // populated `objStore`, so a failure here only costs durability, never
    // correctness this session; the chain keeps read-modify-write index
    // updates from racing each other.
    let opfsPersistChain = Promise.resolve();
    const opfsPersist = (key, bytes) => {
      opfsPersistChain = opfsPersistChain.then(async () => {
        const root = await opfsRootP;
        if (!root) { await idbPersist(key, bytes); return; }
        const fh = await opfsResolveFile(key, true);
        if (!fh) return;
        const w = await fh.createWritable();
        await w.write(bytes);
        await w.close();
        const idxFh = await opfsResolveFile(OPFS_INDEX_KEY, true);
        if (!idxFh) return;
        let keys = [];
        try {
          const j = JSON.parse(await (await idxFh.getFile()).text());
          if (Array.isArray(j)) keys = j.filter((k) => typeof k === 'string');
        } catch (_) { /* absent/garbled index — rebuild from this key */ }
        if (!keys.includes(key)) {
          keys.push(key);
          const wi = await idxFh.createWritable();
          await wi.write(JSON.stringify(keys));
          await wi.close();
        }
      }).catch((err) => {
        console.warn(`host_object: OPFS persist failed for "${key}": ${err && err.message}`);
      });
    };

    // Remove `key` from the persistent layer: the OPFS file and its entry
    // in the key index, or the IDB record when OPFS is absent. Runs on the
    // same chain as `opfsPersist` so a delete cannot race a write of the
    // same key, and so the index read-modify-write stays serialized.
    //
    // Leaving the index entry behind would be worse than leaving the file:
    // hydration resolves every listed key by name, and a listed key whose
    // file is gone reappears as an empty object rather than as absent.
    const opfsForget = (key) => {
      opfsPersistChain = opfsPersistChain.then(async () => {
        const root = await opfsRootP;
        if (!root) { await idbForget(key); return; }
        const parts = key.split('/').filter((t) => t.length > 0);
        if (parts.length === 0) return;
        let dir = root;
        for (let i = 0; i < parts.length - 1; i++) {
          dir = await dir.getDirectoryHandle(parts[i], { create: false });
        }
        try {
          await dir.removeEntry(parts[parts.length - 1]);
        } catch (_) { /* already absent — the desired end state */ }
        const idxFh = await opfsResolveFile(OPFS_INDEX_KEY, false);
        if (!idxFh) return;
        let keys = [];
        try {
          const j = JSON.parse(await (await idxFh.getFile()).text());
          if (Array.isArray(j)) keys = j.filter((k) => typeof k === 'string');
        } catch (_) { return; }
        const next = keys.filter((k) => k !== key);
        if (next.length !== keys.length) {
          const wi = await idxFh.createWritable();
          await wi.write(JSON.stringify(next));
          await wi.close();
        }
      }).catch((err) => {
        console.warn(`host_object: OPFS delete failed for "${key}": ${err && err.message}`);
      });
    };

    // At boot, load every persisted object into `objStore` so keys
    // written in a prior session read back. Best-effort + recursive.
    // Returns the hydration promise so the host can gate module startup
    // on a complete index (see `namespaceReady` below).
    const opfsHydrate = () => {
      return opfsRootP.then(async (root) => {
        if (!root) return;
        // Index-driven: resolve each persisted key BY NAME (see the
        // OPFS_INDEX_KEY comment — enumeration is not realm-stable).
        const idxFh = await opfsResolveFile(OPFS_INDEX_KEY, false);
        if (!idxFh) return; // nothing persisted yet
        let keys = [];
        try {
          const j = JSON.parse(await (await idxFh.getFile()).text());
          if (Array.isArray(j)) keys = j.filter((k) => typeof k === 'string');
        } catch (_) { return; }
        for (const key of keys) {
          try {
            const fh = await opfsResolveFile(key, false);
            if (!fh) continue;
            const buf = new Uint8Array(await (await fh.getFile()).arrayBuffer());
            if (!objStore.has(key)) objStore.set(key, buf);
          } catch (_) { /* skip unreadable entry */ }
        }
      }).catch(() => { /* no OPFS — skip */ });
    };
    const opfsHydrateP = Promise.allSettled([opfsHydrate(), idbHydrate()]).then(() => {});

    // ── namespace index (host_ns_*, storage.namespace enumeration) ───
    // Directory enumeration over the SAME flat key space the object layer
    // writes (`objStore`, OPFS-backed) unioned with a fetched manifest of
    // shipped, immutable content. `/` is the hierarchy separator, so a
    // key "saves/one" makes LIST("") yield "saves" (namespace) and
    // LIST("saves/") yield "one" (object). Backs src/platform/wasm/
    // namespace.rs; lets `storage.namespace` consumers walk
    // a tree the browser has no POSIX readdir for.
    const manifestIndex = new Map(); // key -> { size, mtime, etag(string) }
    // 16-char etag-ObjectId form -> manifest key (see the alias comment in
    // the hydration loop below).
    const etagAlias = new Map();
    const manifestUrl = o.manifestUrl || 'fluxor-manifest.json';
    // Boot fetch of the shipped-content manifest: a JSON array of
    // { key, size, mtime?, etag? }. Absent/garbled → the namespace layer
    // serves objStore (user data) only. Returns its promise so startup can
    // wait for it.
    const manifestHydrateP = (function loadManifest() {
      if (typeof fetch !== 'function') return Promise.resolve();
      return Promise.resolve().then(() => fetch(manifestUrl))
        .then((resp) => (resp && resp.ok) ? resp.json() : null)
        .then((entries) => {
          if (!Array.isArray(entries)) return;
          for (const e of entries) {
            if (!e || typeof e.key !== 'string') continue;
            manifestIndex.set(e.key, {
              size: Number(e.size) || 0,
              mtime: Number(e.mtime) || 0,
              etag: typeof e.etag === 'string' ? e.etag : '',
            });
            // ObjectId alias: consumers that carry a 16-byte etag-packed
            // ObjectId (etag bytes truncated or zero-padded to 16) resolve it as a
            // storage.object KEY. Alias that exact 16-char form (including
            // NUL padding, which kstr preserves) back to the manifest path
            // so a dispatched handle loads the right bytes in-browser.
            if (typeof e.etag === 'string' && e.etag.length > 0) {
              const a = e.etag.length >= 16
                ? e.etag.slice(0, 16)
                : e.etag + '\0'.repeat(16 - e.etag.length);
              if (!etagAlias.has(a)) etagAlias.set(a, e.key);
            }
          }
        }).catch(() => { /* no manifest — objStore-only namespace */ });
    })();

    // Single namespace-readiness signal. The `storage.namespace` LIST/STAT
    // answers SYNCHRONOUSLY from these two in-memory sources and treats a
    // negative/empty LIST as end-of-listing (no RETRY), so a scanner that
    // runs before hydration would read a partial tree as complete and miss
    // shipped content permanently. The canonical runtime awaits this promise
    // before the kernel steps any module (see runtime.html), making the index
    // fully built by the time the first LIST can be issued. A host that omits
    // the callback keeps the old best-effort behavior (no behavioral change).
    const namespaceReady = Promise
      .allSettled([opfsHydrateP, manifestHydrateP])
      .then(() => {});
    if (typeof o.onNamespaceReady === 'function') {
      try { o.onNamespaceReady(namespaceReady); } catch (_) { /* ignore */ }
    }

    // Deterministic 16-byte object id for a key (FNV-1a, four seeded
    // 32-bit passes). Stable per key + high-entropy, which is what the
    // scanner's etag→ObjectId packing wants for objStore entries that
    // carry no server etag.
    const fnvEtag16 = (key) => {
      const bytes = new TextEncoder().encode(key);
      const out = new Uint8Array(16);
      for (let lane = 0; lane < 4; lane++) {
        let h = (0x811c9dc5 ^ (lane * 0x9e3779b1)) >>> 0;
        for (let i = 0; i < bytes.length; i++) {
          h = (h ^ bytes[i]) >>> 0;
          h = Math.imul(h, 0x01000193) >>> 0;
        }
        out[lane * 4] = h & 0xff;
        out[lane * 4 + 1] = (h >>> 8) & 0xff;
        out[lane * 4 + 2] = (h >>> 16) & 0xff;
        out[lane * 4 + 3] = (h >>> 24) & 0xff;
      }
      return out;
    };

    // A manifest etag string → 16 bytes (utf-8, truncated/zero-padded).
    const etagToBytes16 = (s) => {
      const b = new TextEncoder().encode(s);
      const out = new Uint8Array(16);
      out.set(b.subarray(0, 16));
      return out;
    };

    // Resolve a key against the union index:
    //   { kind:'object', size, mtime, etag:Uint8Array(16) } | a leaf
    //   { kind:'namespace' }   — a prefix that has children
    //   null                   — unknown
    const nsResolve = (key) => {
      const stored = objStore.get(key);
      if (stored !== undefined) {
        return { kind: 'object', size: stored.byteLength, mtime: 0, etag: fnvEtag16(key) };
      }
      const m = manifestIndex.get(key);
      if (m !== undefined) {
        return {
          kind: 'object', size: m.size, mtime: m.mtime,
          etag: m.etag ? etagToBytes16(m.etag) : fnvEtag16(key),
        };
      }
      const dirPrefix = key.endsWith('/') ? key : key + '/';
      for (const k of objStore.keys()) if (k.startsWith(dirPrefix)) return { kind: 'namespace' };
      for (const k of manifestIndex.keys()) if (k.startsWith(dirPrefix)) return { kind: 'namespace' };
      return null;
    };

    // Immediate children under `prefix`, deduped and name-sorted (stable
    // order so paging by name is deterministic). A name that is
    // both a leaf and a sub-prefix resolves to a namespace.
    const nsListChildren = (prefix) => {
      let pfx = prefix;
      if (pfx.length > 0 && !pfx.endsWith('/')) pfx = pfx + '/';
      const children = new Map(); // name -> 'object' | 'namespace'
      const consider = (key) => {
        if (!key.startsWith(pfx)) return;
        const rest = key.slice(pfx.length);
        if (rest.length === 0) return;
        const slash = rest.indexOf('/');
        if (slash < 0) {
          if (!children.has(rest)) children.set(rest, 'object');
        } else {
          children.set(rest.slice(0, slash), 'namespace'); // namespace wins
        }
      };
      for (const k of objStore.keys()) consider(k);
      for (const k of manifestIndex.keys()) consider(k);
      return [...children.entries()].sort((a, b) => (a[0] > b[0]) - (a[0] < b[0]));
    };

    // Encode [size:u64 LE][mtime:u64 LE] into a fresh 16-byte view.
    const encodeMeta = (size, mtimeSec) => {
      const meta = new Uint8Array(16);
      const dv = new DataView(meta.buffer);
      dv.setBigUint64(0, BigInt(size >>> 0 === size ? size : Math.floor(size)), true);
      dv.setBigUint64(8, BigInt(Math.max(0, Math.floor(mtimeSec))), true);
      return meta;
    };

    const objectShim = {
      host_object_head: (keyPtr, keyLen) => {
        try {
          let rawKey = kstr(keyPtr, keyLen);
          if (!objStore.has(rawKey) && !manifestIndex.has(rawKey) && etagAlias.has(rawKey)) {
            rawKey = etagAlias.get(rawKey);
          }
          // Persistent write layer first: a PUT/hydrated key serves its
          // size from memory without a HEAD round-trip. Keyed by the raw
          // PUT key, before any fetch URL override.
          const stored = objStore.get(rawKey);
          if (stored !== undefined) {
            const handle = nextObjectHandle++;
            objects.set(handle, {
              reader: null, queue: [encodeMeta(stored.byteLength, 0)],
              eof: true, bytes: 0, isHead: true,
            });
            return handle;
          }
          let url = rawKey;
          if (fetchUrlOverride) url = fetchUrlOverride(url);
          const existing = headByKey.get(url);
          if (existing !== undefined) {
            const held = objects.get(existing);
            if (held) awaitEntry(held);
            return existing;
          }

          const handle = nextObjectHandle++;
          // A HEAD stream's queue carries exactly the 16-byte meta
          // record; `recv` drains it once ready.
          const entry = { reader: null, queue: [], eof: false, bytes: 0, isHead: true };
          objects.set(handle, entry);
          headByKey.set(url, handle);
          awaitEntry(entry);

          if (url.startsWith('asset://')) {
            const bytes = assetBank.get(url.slice('asset://'.length));
            if (!bytes) { entry.eof = true; return handle; }
            entry.queue.push(encodeMeta(bytes.byteLength, 0));
            entry.eof = true;
            return handle;
          }

          fetch(url, { method: 'HEAD' }).then((resp) => {
            if (!resp.ok) { entry.eof = true; settleEntry(entry); return; }
            const cl = parseInt(resp.headers.get('content-length') || '0', 10) || 0;
            const lm = resp.headers.get('last-modified');
            const mtime = lm ? Math.floor(Date.parse(lm) / 1000) : 0;
            entry.queue.push(encodeMeta(cl, mtime));
            entry.eof = true;
            settleEntry(entry);
          }).catch((err) => {
            entry.eof = true;
            console.error(`host_object_head: ${err.message} for ${url}`);
            settleEntry(entry);
          });
          return handle;
        } catch (err) {
          console.error(`host_object_head threw: ${err.message}`);
          return ANSWER.FAILED;
        }
      },

      host_object_range_open: (keyPtr, keyLen, offset, length) => {
        try {
          let rawKey = kstr(keyPtr, keyLen);
          if (!objStore.has(rawKey) && !manifestIndex.has(rawKey) && etagAlias.has(rawKey)) {
            rawKey = etagAlias.get(rawKey);
          }
          const off = Number(offset);
          const len = Number(length);
          // Persistent write layer first: serve the window straight from
          // the in-memory blob (same windowing as the asset:// branch).
          const stored = objStore.get(rawKey);
          if (stored !== undefined) {
            const handle = nextObjectHandle++;
            const entry = { reader: null, queue: [], eof: true, bytes: 0, consumed: 0, isHead: false };
            const end = Math.min(stored.byteLength, off + len);
            if (off < end) entry.queue.push(stored.subarray(off, end));
            objects.set(handle, entry);
            return handle;
          }
          let url = rawKey;
          if (fetchUrlOverride) url = fetchUrlOverride(url);
          const idKey = `${url}\0${off}\0${len}`;
          const existing = rangeByKey.get(idKey);
          if (existing !== undefined) {
            const held = objects.get(existing);
            if (held) awaitEntry(held);
            return existing;
          }

          const handle = nextObjectHandle++;
          const entry = { reader: null, queue: [], eof: false, bytes: 0, consumed: 0, isHead: false, idKey };
          objects.set(handle, entry);
          rangeByKey.set(idKey, handle);
          awaitEntry(entry);

          if (url.startsWith('asset://')) {
            const bytes = assetBank.get(url.slice('asset://'.length));
            if (!bytes) { entry.eof = true; return handle; }
            const end = Math.min(bytes.byteLength, off + len);
            if (off < end) entry.queue.push(bytes.subarray(off, end));
            entry.eof = true;
            return handle;
          }

          // Inclusive end byte per RFC 9110 §14.1.
          const range = `bytes=${off}-${off + len - 1}`;
          fetch(url, { headers: { Range: range } }).then(async (resp) => {
            if (!resp.ok) { entry.eof = true; settleEntry(entry); return; }
            // 206 Partial Content → body IS the requested window. 200 OK
            // → the server ignored `Range` and sent the whole object from
            // byte 0, so we must skip `off` bytes and cap at `len`
            // locally; otherwise a nonzero-offset read returns the wrong
            // bytes. `remaining` also caps 206 in case a server over-sends.
            let skip = resp.status === 206 ? 0 : off;
            let remaining = len;
            const reader = resp.body.getReader();
            entry.reader = reader;
            // Closed before its head came: nobody is to take the body.
            const open = () => objects.get(handle) === entry;
            if (!open()) reader.cancel().catch(() => {});
            // Backpressure: cap the undelivered queue so a large
            // streamed asset never accumulates in tab memory faster
            // than the wasm consumer drains it. 32 MiB ≈ 3 s of a
            // UHD remux — enough to ride out scheduler jitter and
            // bitrate peaks without starving the decoder.
            const FETCH_QUEUE_MAX = 32 * 1024 * 1024;
            while (true) {
              while (open() && entry.bytes - entry.consumed > FETCH_QUEUE_MAX) {
                await new Promise((r) => setTimeout(r, 50));
              }
              const { done, value } = await reader.read();
              if (done) { entry.eof = true; break; }
              let chunk = new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
              if (skip > 0) {
                if (chunk.length <= skip) { skip -= chunk.length; continue; }
                chunk = chunk.subarray(skip);
                skip = 0;
              }
              if (chunk.length > remaining) chunk = chunk.subarray(0, remaining);
              if (chunk.length === 0) { entry.eof = true; break; }
              entry.queue.push(chunk);
              entry.bytes += chunk.length;
              remaining -= chunk.length;
              if (remaining <= 0) { entry.eof = true; try { reader.cancel().catch(() => {}); } catch (_) {} break; }
              settleEntry(entry);
            }
            settleEntry(entry);
          }).catch((err) => {
            entry.eof = true;
            console.error(`host_object_range_open: ${err.message} for ${url}`);
            settleEntry(entry);
          });
          return handle;
        } catch (err) {
          console.error(`host_object_range_open threw: ${err.message}`);
          return ANSWER.FAILED;
        }
      },

      // Bytes taken; RETRY while more is still coming; 0 at the end; BAD_HANDLE
      // for a handle that is not one of these.
      host_object_recv: (handle, bufPtr, bufLen) => {
        const entry = objects.get(handle);
        if (!entry) return ANSWER.BAD_HANDLE;
        if (entry.queue.length === 0) {
          if (entry.eof) return 0;
          awaitEntry(entry);
          return ANSWER.RETRY;
        }
        if (bufLen === 0) return ANSWER.RETRY; // bytes wait: 0 would read as the end
        const chunk = entry.queue[0];
        const n = Math.min(chunk.length, bufLen);
        kview(bufPtr, n).set(chunk.subarray(0, n));
        if (n >= chunk.length) entry.queue.shift();
        else entry.queue[0] = chunk.subarray(n);
        entry.consumed += n;
        return n;
      },

      host_object_close: (handle) => {
        const entry = objects.get(handle);
        if (!entry) return 0;
        if (entry.reader && !entry.eof) {
          try { entry.reader.cancel().catch(() => {}); } catch (_) {}
        }
        // Drop idempotency index entries so a later request re-fetches.
        if (entry.isHead) {
          for (const [k, h] of headByKey) if (h === handle) { headByKey.delete(k); break; }
        } else if (entry.idKey !== undefined) {
          rangeByKey.delete(entry.idKey);
        }
        objects.delete(handle);
        return 0;
      },

      // Write layer (OPFS). Stage the bytes synchronously so a following
      // read sees them, then persist to OPFS in the background. Returns 0
      // on acceptance, IO_FAILED on a hard failure (e.g. memory read fault).
      host_object_put: (keyPtr, keyLen, bodyPtr, bodyLen) => {
        try {
          const key = kstr(keyPtr, keyLen);
          if (key.length === 0) return ANSWER.INVALID;
          // Copy out of wasm linear memory — the buffer is reused after
          // the call returns, and OPFS persistence reads it later.
          const body = kview(bodyPtr, bodyLen).slice();
          objStore.set(key, body);
          opfsPersist(key, body);
          return 0;
        } catch (err) {
          console.error(`host_object_put threw: ${err.message}`);
          return ANSWER.IO_FAILED;
        }
      },

      // Remove a key from the write layer. Returns 0 when the key is gone
      // (including when it was already absent — that is the state the
      // caller asked for) or NOT_FOUND when the key never existed here,
      // so a caller can tell "I removed something" from "there was
      // nothing of mine to remove". Keys served only by the read layer
      // (shipped content behind fetch) are not deletable and report
      // NOT_FOUND: this provider did not put them there.
      host_object_delete: (keyPtr, keyLen) => {
        try {
          const key = kstr(keyPtr, keyLen);
          if (key.length === 0) return ANSWER.INVALID;
          const had = objStore.delete(key);
          // Drop cached read handles for the key so a later read does
          // not answer from a handle opened before the delete.
          headByKey.delete(key);
          for (const k of Array.from(rangeByKey.keys())) {
            if (k.slice(0, k.indexOf('\0')) === key) rangeByKey.delete(k);
          }
          opfsForget(key);
          return had ? 0 : ANSWER.NOT_FOUND; // this layer never held it
        } catch (err) {
          console.error(`host_object_delete threw: ${err.message}`);
          return ANSWER.IO_FAILED;
        }
      },
    };

    // storage.namespace host bindings — render the contract wire format
    // straight into the caller's buffer from the union index above.
    const NS_KIND_OBJECT = 0, NS_KIND_NAMESPACE = 1;
    const nsShim = {
      // STAT: [size:u64][mtime:u64][kind:u8][etag_len:u8][etag]. NOT_FOUND
      // when the key names neither an object nor a populated prefix; SHORT_BUFFER
      // when `outCap` cannot hold the record.
      host_ns_stat: (keyPtr, keyLen, outPtr, outCap) => {
        try {
          const res = nsResolve(kstr(keyPtr, keyLen));
          if (!res) return ANSWER.NOT_FOUND;
          const etag = res.kind === 'object' ? res.etag : new Uint8Array(0);
          const need = 8 + 8 + 1 + 1 + etag.length;
          if (outCap < need) return ANSWER.SHORT_BUFFER;
          const out = kview(outPtr, outCap);
          const dv = new DataView(out.buffer, out.byteOffset, 16);
          dv.setBigUint64(0, BigInt(res.size || 0), true);
          dv.setBigUint64(8, BigInt(res.mtime || 0), true);
          out[16] = res.kind === 'namespace' ? NS_KIND_NAMESPACE : NS_KIND_OBJECT;
          out[17] = etag.length;
          out.set(etag, 18);
          return need;
        } catch (err) {
          console.error(`host_ns_stat threw: ${err.message}`);
          return ANSWER.IO_FAILED;
        }
      },

      // LIST one page: entries [name_len:u8][kind:u8][name] then a trailing
      // [0xFF][0xFF][cursor_len:u8][cursor] record. Names are in ascending
      // byte order of their UTF-8 encoding; the cursor is the last name the
      // page returned and the page resumes strictly after the cursor name,
      // so a write behind it never shifts what follows. cursor_len=0 ends
      // the listing.
      host_ns_list: (prefixPtr, prefixLen, cursorPtr, cursorLen, outPtr, outCap) => {
        try {
          const KEY_MAX = 255;
          const enc = new TextEncoder();
          const cmp = (a, b) => {
            const n = Math.min(a.length, b.length);
            for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i] - b[i];
            return a.length - b.length;
          };
          const cursor = cursorLen > 0 ? kview(cursorPtr, cursorLen).slice() : null;
          const children = nsListChildren(kstr(prefixPtr, prefixLen))
            .map(([n, kind]) => [enc.encode(n), kind])
            .sort((x, y) => cmp(x[0], y[0]))
            // The empty name is the end-of-listing cursor, never an entry (a
            // key with an empty segment, `a//b`, would otherwise make one).
            .filter(([n]) => n.length > 0 && (cursor === null || cmp(n, cursor) > 0));
          const out = kview(outPtr, outCap);
          let w = 0;
          let last = null;
          let i = 0;
          for (; i < children.length; i++) {
            const name = children[i][0];
            // A longer name is refused, not skipped: a short page the caller
            // believes is complete is a silent loss.
            if (name.length > KEY_MAX) return ANSWER.OVERFLOW;
            // The entry and the trailer that resumes after it (3 + its name).
            if (w + 2 + name.length + 3 + name.length > outCap) break;
            out[w++] = name.length;
            out[w++] = children[i][1] === 'namespace' ? NS_KIND_NAMESPACE : NS_KIND_OBJECT;
            out.set(name, w); w += name.length;
            last = name;
          }
          const more = i < children.length;
          // A page that cannot hold the next entry made no progress.
          if (more && last === null) return ANSWER.NO_MEMORY;
          const cur = more ? last : new Uint8Array(0);
          if (w + 3 + cur.length > outCap) return ANSWER.NO_MEMORY;
          // The second 0xFF lands where an entry carries its `kind`, which is
          // never 0xFF, so a 255-byte name cannot read as the end of the page.
          out[w++] = 0xFF;
          out[w++] = 0xFF;
          out[w++] = cur.length;
          out.set(cur, w); w += cur.length;
          return w;
        } catch (err) {
          console.error(`host_ns_list threw: ${err.message}`);
          return ANSWER.IO_FAILED;
        }
      },
    };

    // ── Per-class input drains (capability-surface model) ────────────
    //
    // Each maps a browser-native input source to the matching wire
    // shape from `crates/fluxor-abi/src/contracts/input/<class>.rs`. The
    // host-side queues are exposed as globals so producer code
    // (event listeners installed by the page, or gamepad polling
    // installed by the shell) can push records into them.
    //
    //   wasm_browser_keyboard  ←  __fluxor_keyboard_queue
    //                              { kind, modifiers, flags, keyCode, scanCode }
    //                              MSG_LABEL { msg: 0x02, label, scanCode }
    //   wasm_browser_pointer   ←  __fluxor_pointer_queue
    //                              { pointerId, kind, buttons, modifiers,
    //                                pressure, x, y } and, on a wheel
    //                              record, { wheelUnit, dx, dy }
    //   wasm_browser_gamepad   ←  __fluxor_gamepad_queue
    //                              MSG_STATE      { kind: 0x01, gamepadId, connected,
    //                                buttonBits, axisLx, axisLy, axisRx, axisRy }
    //                              MSG_CONNECTION { kind: 0x02, gamepadId, connected,
    //                                mapping, vendorId, productId }
    //                              MSG_STATE_EXT  { kind: 0x03, gamepadId, connected,
    //                                buttonBitsExt, l2, r2 }

    const keyboardQueue = window.__fluxor_keyboard_queue
      || (window.__fluxor_keyboard_queue = []);
    const keyboardShim = {
      host_keyboard_pop: (bufPtr, bufLen) => {
        if (keyboardQueue.length === 0 || bufLen < 8) return 0;
        const ev = keyboardQueue.shift();
        const view = new DataView(cbuf(), bufPtr, 8);
        if (ev.msg === KEY_MSG_LABEL) {
          view.setUint32(0, KEY_MSG_LABEL, true);
          view.setUint16(4, ev.label & 0xFFFF, true);
          view.setUint16(6, ev.scanCode & 0xFFFF, true);
          return 8;
        }
        view.setUint8(0, 0x01);                  // MSG_EVENT
        view.setUint8(1, ev.kind & 0xFF);        // KIND_DOWN / KIND_UP
        view.setUint8(2, ev.modifiers & 0xFF);
        view.setUint8(3, (ev.flags | 0) & 0x03); // KEY_REPEAT | KEY_TEXT
        view.setUint16(4, ev.keyCode & 0xFFFF, true);
        view.setUint16(6, (ev.scanCode || 0) & 0xFFFF, true);
        return 8;
      },
    };

    const pointerQueue = window.__fluxor_pointer_queue
      || (window.__fluxor_pointer_queue = []);
    const pointerShim = {
      host_pointer_pop: (bufPtr, bufLen) => {
        if (pointerQueue.length === 0 || bufLen < 16) return 0;
        const ev = pointerQueue.shift();
        const view = new DataView(cbuf(), bufPtr, 16);
        view.setUint8(0, 0x01);                  // MSG_EVENT
        view.setUint8(1, ev.pointerId & 0xFF);
        view.setUint8(2, ev.kind & 0xFF);
        view.setUint8(3, ev.buttons & 0xFF);
        view.setUint8(4, ev.modifiers & 0xFF);
        // The wheel fields are zero on every kind but KIND_WHEEL.
        const wheel = (ev.kind & 0xFF) === POINTER_KIND_WHEEL;
        view.setUint8(5, wheel ? ev.wheelUnit & 0xFF : 0);
        view.setUint16(6, ev.pressure & 0xFFFF, true);
        view.setInt16(8,  ev.x | 0, true);
        view.setInt16(10, ev.y | 0, true);
        view.setInt16(12, wheel ? ev.dx | 0 : 0, true);
        view.setInt16(14, wheel ? ev.dy | 0 : 0, true);
        return 16;
      },
    };

    // The binding of `wasm_browser_button`, the wasm equivalent of
    // `flash_rp` on rp boards. The runtime shell pushes one-byte transitions
    // (0x01=pressed, 0x00=released) into this queue whenever the user taps
    // an interactive surface; the module drains it with `host_button_pop`.
    // Downstream `gesture` does click counting + FMP mapping — same chain
    // every other platform uses.
    const buttonQueue = window.__fluxor_button_queue
      || (window.__fluxor_button_queue = []);
    const buttonShim = {
      host_button_pop: (bufPtr, bufLen) => {
        if (buttonQueue.length === 0 || bufLen < 1) return 0;
        cview(bufPtr, 1)[0] = buttonQueue.shift() & 0xFF;
        return 1;
      },
    };

    const gamepadQueue = window.__fluxor_gamepad_queue
      || (window.__fluxor_gamepad_queue = []);
    const onGamepadRumble = o.onGamepadRumble || ((m) => { if (pagePads) pagePads.rumble(m); });
    const gamepadShim = {
      host_gamepad_pop: (bufPtr, bufLen) => {
        if (gamepadQueue.length === 0 || bufLen < 16) return 0;
        const ev = gamepadQueue.shift();
        const view = new DataView(cbuf(), bufPtr, 16);
        view.setUint8(0, ev.kind & 0xFF);        // MSG_STATE | MSG_CONNECTION | MSG_STATE_EXT
        view.setUint8(1, 0);
        view.setUint16(2, 0, true);
        view.setUint8(4, ev.gamepadId & 0xFF);
        view.setUint8(5, ev.connected ? 1 : 0);
        if ((ev.kind & 0xFF) === GAMEPAD_MSG_CONNECTION) {
          view.setUint8(6, ev.mapping & 0xFF);   // MAPPING_STANDARD | MAPPING_LEGACY
          view.setUint8(7, 0);
          view.setUint16(8, ev.vendorId & 0xFFFF, true);
          view.setUint16(10, ev.productId & 0xFFFF, true);
          view.setUint32(12, 0, true);
          return 16;
        }
        if ((ev.kind & 0xFF) === GAMEPAD_MSG_STATE_EXT) {
          view.setUint16(6, ev.buttonBitsExt & 0xFFFF, true);
          view.setUint16(8, ev.l2 & 0xFFFF, true);
          view.setUint16(10, ev.r2 & 0xFFFF, true);
          view.setUint32(12, 0, true);
          return 16;
        }
        view.setUint16(6, ev.buttonBits & 0xFFFF, true);
        view.setInt16(8,  ev.axisLx | 0, true);
        view.setInt16(10, ev.axisLy | 0, true);
        view.setInt16(12, ev.axisRx | 0, true);
        view.setInt16(14, ev.axisRy | 0, true);
        return 16;
      },
      // A CMD_RUMBLE the module took from its `feedback` input. The motors
      // are the page's: `onGamepadRumble({ type: 'gamepad-rumble', … })`
      // carries it there, a `postMessage` from a Worker, which the page
      // hands to its poller's `rumble`; on the page the default does.
      host_gamepad_rumble: (gamepadId, effectKind, durationMs, strong, weak) => {
        onGamepadRumble({ type: 'gamepad-rumble', gamepadId, effectKind, durationMs, strong, weak });
      },
    };

    // ACTION source — wasm_browser_action. The presentation-shell
    // overlay (browser_overlay_runtime.js) pushes one record per
    // activated media/transport/gallery control:
    //   { hash: fnv1a32(action_id), value: <number> }
    // `host_action_pop` serialises it as [hash:u32 LE][value:f32 LE]
    // (8 bytes); the module passes the hash on as the FMP command type.
    const actionQueue = window.__fluxor_action_queue
      || (window.__fluxor_action_queue = []);
    const actionShim = {
      host_action_pop: (bufPtr, bufLen) => {
        if (actionQueue.length === 0 || bufLen < 8) return 0;
        const ev = actionQueue.shift();
        const view = new DataView(cbuf(), bufPtr, 8);
        view.setUint32(0, (ev.hash >>> 0), true);
        view.setFloat32(4, Number(ev.value) || 0, true);
        return 8;
      },
    };

    // SURFACE TRAITS authority — wasm_browser_surface_traits. The browser
    // runtime publisher (installSurfaceTraits in surface_runtime.js)
    // coalesces resize / visualViewport / device-pixel-ratio / pointer-class
    // / gamepad / audio changes to at most one record per animation frame
    // and pushes:
    //   { orientation, sizeClassW, sizeClassH, viewportW, viewportH,
    //     modalities, gamepadCount, audioChannels, audioRateHz, epoch, dpr8 }
    // `dpr8` is `dpr_eighths`: surface pixels per logical pixel in eighths,
    // 1..=255 when reported.
    // `host_surface_traits_pop` serialises it to the 24-byte MSG_TRAITS
    // record (input::surface_traits.rs). authority = 0 (browser). An entry
    // with `kind: 'conditions'`,
    //   { audioState, offered, held, insetLeft, insetTop, insetRight,
    //     insetBottom, epoch }
    // is a MSG_CONDITIONS record.
    const surfaceTraitsQueue = window.__fluxor_surface_traits_queue
      || (window.__fluxor_surface_traits_queue = []);
    const surfaceTraitsShim = {
      host_surface_traits_pop: (bufPtr, bufLen) => {
        if (surfaceTraitsQueue.length === 0 || bufLen < 24) return 0;
        const ev = surfaceTraitsQueue.shift();
        const view = new DataView(cbuf(), bufPtr, 24);
        if (ev.kind === 'conditions') {
          for (let i = 0; i < 24; i += 4) view.setUint32(i, 0, true);
          view.setUint8(0, 0x02);                        // MSG_CONDITIONS
          view.setUint8(1, ev.audioState & 0xFF);
          view.setUint8(2, ev.offered & 0xFF);
          view.setUint8(3, ev.held & ev.offered & 0xFF);
          view.setUint16(4, ev.insetLeft & 0xFFFF, true);
          view.setUint16(6, ev.insetTop & 0xFFFF, true);
          view.setUint16(8, ev.insetRight & 0xFFFF, true);
          view.setUint16(10, ev.insetBottom & 0xFFFF, true);
          view.setUint32(16, (ev.epoch >>> 0), true);
          return 24;
        }
        view.setUint8(0, 0x01);                          // MSG_TRAITS
        view.setUint8(1, ev.orientation & 0xFF);
        view.setUint8(2, ev.sizeClassW & 0xFF);
        view.setUint8(3, ev.sizeClassH & 0xFF);
        view.setUint16(4, ev.viewportW & 0xFFFF, true);
        view.setUint16(6, ev.viewportH & 0xFFFF, true);
        view.setUint16(8, ev.modalities & 0xFFFF, true);
        view.setUint8(10, ev.gamepadCount & 0xFF);
        view.setUint8(11, ev.audioChannels & 0xFF);
        view.setUint32(12, (ev.audioRateHz >>> 0), true);
        view.setUint32(16, (ev.epoch >>> 0), true);
        view.setUint8(20, 0);                            // AUTHORITY_BROWSER
        view.setUint8(21, (ev.displayCount == null ? 1 : ev.displayCount) & 0xFF); // a browser always has a display
        view.setUint8(22, (ev.dpr8 || 0) & 0xFF);        // dpr_eighths; 0 = unreported
        view.setUint8(23, (ev.visibility || 0) & 0xFF);  // 0 focused, 1 visible, 2 hidden
        return 24;
      },
    };

    // ── Navigation bridge (wasm_browser_navigate) ───────────────────
    //
    // The module hands over each request it checked (target 0 or 1, a
    // UTF-8 URL within its bound). `onNavigate({ type: 'navigate', target,
    // url })` carries it to the page: a `postMessage` from a Worker, which
    // the page passes to `followNavigation`; on the page the default
    // follows it directly.
    const onNavigate = o.onNavigate
      || ((m) => followNavigation(m, { log: onLog }));
    const navigateShim = {
      host_navigate: (target, ptr, len) => {
        const url = new TextDecoder('utf-8', { fatal: false }).decode(cview(ptr, len));
        onNavigate({ type: 'navigate', target: target >>> 0, url });
      },
    };

    // ── Accessibility mirror bridge (wasm_browser_accessibility) ─────
    //
    // The module checks tree batches where the kernel steps; the
    // mirror is on the page. `onAccessibility(message)` carries what the
    // module says to the mirror — `{ type: 'a11y', open: 'tree' | 'text' }`
    // once, then `{ type: 'a11y', bytes }` per applied batch — and is a
    // direct call on the page and a `postMessage` from a Worker. What the
    // mirror raises comes back through the `accessibility_action` and
    // `text` input queues.
    const onAccessibility = o.onAccessibility || (() => {});
    let a11yStaged = [];
    const a11yActionQueue = inputQueueOf(window, 'accessibility_action');
    const a11yTextQueue = inputQueueOf(window, 'text');
    // A text edit as `wasm_browser_accessibility` reads it:
    //   [0] kind  [1] flags  [2..4] text_len  [4..8] target
    //   [8..12] a  [12..16] b  [16..] text
    const A11Y_EDIT_TEXT = 16;
    const accessibilityShim = {
      host_a11y_open: (treeWired) => {
        onAccessibility({ type: 'a11y', open: treeWired ? 'tree' : 'text' });
      },
      host_a11y_stage: (ptr, len) => { a11yStaged.push(cview(ptr, len).slice()); },
      host_a11y_commit: (apply) => {
        const parts = a11yStaged;
        a11yStaged = [];
        if (!apply || parts.length === 0) return;
        let total = 0;
        for (const part of parts) total += part.length;
        const bytes = new Uint8Array(total);
        let at = 0;
        for (const part of parts) { bytes.set(part, at); at += part.length; }
        onAccessibility({ type: 'a11y', bytes });
      },
      host_a11y_action_pop: (bufPtr, bufLen) => {
        if (a11yActionQueue.length === 0 || bufLen < A11Y_ACTION_SIZE) return 0;
        const ev = a11yActionQueue.shift();
        const view = new DataView(cbuf(), bufPtr, A11Y_ACTION_SIZE);
        view.setUint8(0, ev.msg & 0xFF);          // ACTION_*
        view.setUint8(1, 0);
        view.setUint16(A11Y_OFF_ACTION_LEN, A11Y_ACTION_LEN, true);
        view.setUint32(A11Y_OFF_ACTION_ID, ev.id >>> 0, true);
        view.setInt32(A11Y_OFF_ACTION_ARG, ev.arg | 0, true);
        return A11Y_ACTION_SIZE;
      },
      host_a11y_text_pop: (bufPtr, bufLen) => {
        while (a11yTextQueue.length > 0) {
          const ev = a11yTextQueue.shift();
          const text = ev.text || new Uint8Array(0);
          const need = A11Y_EDIT_TEXT + text.length;
          // An edit the module has no room for can never be taken.
          if (need > bufLen) continue;
          const view = new DataView(cbuf(), bufPtr, need);
          view.setUint8(0, ev.kind & 0xFF);
          view.setUint8(1, ev.flags & 0xFF);
          view.setUint16(2, text.length, true);
          view.setUint32(4, ev.target >>> 0, true);
          view.setUint32(8, ev.a >>> 0, true);
          view.setUint32(12, ev.b >>> 0, true);
          cview(bufPtr + A11Y_EDIT_TEXT, text.length).set(text);
          return need;
        }
        return 0;
      },
    };

    // ── WebSocket (wasm_browser_websocket) ───────────────────────────
    const wsSockets = new Map();
    let nextWsHandle = 1;

    const wsShim = {
      host_ws_open: (urlPtr, urlLen) => {
        try {
          let url = cstr(urlPtr, urlLen);
          if (urlLen === 0 || url.length === 0) {
            console.warn('host_ws_open: empty URL');
            return ANSWER.INVALID;
          }
          // Resolve relative URLs against the page origin so a graph
          // can declare `url: /ws` and have it work regardless of
          // host / port at runtime (split scenarios on different
          // ports, QEMU port-forwards, future static-site
          // deployments, etc.). The `WebSocket` constructor itself
          // only accepts absolute ws:/wss: URLs.
          if (url.startsWith('/')) {
            const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
            url = `${proto}//${window.location.host}${url}`;
          }
          const sock = new WebSocket(url);
          sock.binaryType = 'arraybuffer';
          const handle = nextWsHandle++;
          const entry = { socket: sock, rxQueue: [], open: false, closed: false };
          wsSockets.set(handle, entry);
          awaitEntry(entry);
          sock.addEventListener('open',  () => { entry.open = true; settleEntry(entry); });
          sock.addEventListener('close', () => {
            entry.open = false;
            entry.closed = true;
            settleEntry(entry);
          });
          sock.addEventListener('error', () => {
            console.warn(`host_ws[${handle}]: connection failed (${url})`);
            settleEntry(entry);
          });
          sock.addEventListener('message', (e) => {
            const data = e.data instanceof ArrayBuffer
              ? new Uint8Array(e.data)
              : new TextEncoder().encode(String(e.data));
            entry.rxQueue.push(data);
            settleEntry(entry);
          });
          return handle;
        } catch (err) {
          console.error(`host_ws_open threw: ${err.message}`);
          return ANSWER.FAILED;
        }
      },
      host_ws_send: (handle, dataPtr, len) => {
        const entry = wsSockets.get(handle);
        if (!entry || !entry.open) {
          return 0;
        }
        const bytes = new Uint8Array(
          cbuf().slice(dataPtr, dataPtr + len)
        );
        try {
          entry.socket.send(bytes);
          return len;
        }
        catch (e) {
          console.error(`host_ws_send threw: ${e}`);
          return ANSWER.IO_FAILED;
        }
      },
      host_ws_recv: (handle, bufPtr, bufLen) => {
        const entry = wsSockets.get(handle);
        if (!entry) return ANSWER.BAD_HANDLE;
        // A socket that ended (refused, failed or closed) answers
        // NOT_CONNECTED once every message it received has been taken.
        if (entry.rxQueue.length === 0) return entry.closed ? ANSWER.NOT_CONNECTED : 0;
        const msg = entry.rxQueue[0];
        const n = Math.min(msg.length, bufLen);
        cview(bufPtr, n).set(msg.subarray(0, n));
        if (n >= msg.length) entry.rxQueue.shift();
        else entry.rxQueue[0] = msg.subarray(n);
        return n;
      },
    };

    // ── HTTP exchange (wasm_browser_http) ────────────────────────────
    //
    // One `fetch()` per exchange, driven through the same open / poll /
    // recv / close shape as the fetch shim but reporting what an exchange
    // needs and a byte source does not: the status, the response's header
    // block, and a failure the kernel can tell from an empty body. Kept
    // apart from `fetchShim` on purpose — that one serves the written store
    // and the asset bank before the network and discards the status, which
    // is right for a file and wrong for a request.
    //
    // `host_http_status` is three-state: RETRY while the head has not
    // arrived, IO_FAILED when the transport failed, the code otherwise; BAD_HANDLE for
    // a handle that is not an exchange's. `host_http_recv` answers bytes,
    // RETRY while more is coming, 0 at the end of the body, IO_FAILED when it
    // failed; `host_http_head` answers SHORT_BUFFER when the block does not fit. A path resolves against the module's origin when it has
    // one and the page's when it does not; the browser's cross-origin
    // policy decides whether the page may make the request at all.
    const httpExchanges = new Map();
    let nextHttpHandle = 1;
    const HTTP_PENDING = ANSWER.RETRY;
    const HTTP_FAILED = ANSWER.IO_FAILED;
    const HTTP_QUEUE_MAX = 32 * 1024 * 1024;

    const httpShim = {
      host_http_open: (methodPtr, methodLen, originPtr, originLen, pathPtr, pathLen,
                       headersPtr, headersLen, bodyPtr, bodyLen) => {
        try {
          const method = cstr(methodPtr, methodLen);
          const origin = cstr(originPtr, originLen);
          const path = cstr(pathPtr, pathLen);
          const url = origin ? origin + path : path;
          const headers = new Headers();
          for (const line of cstr(headersPtr, headersLen).split('\r\n')) {
            if (!line) continue;
            const at = line.indexOf(':');
            if (at > 0) headers.append(line.slice(0, at).trim(), line.slice(at + 1).trim());
          }
          // A GET or HEAD carries no body by definition; sending one is a
          // TypeError in every browser.
          const body = (bodyLen > 0 && method !== 'GET' && method !== 'HEAD')
            ? cview(bodyPtr, bodyLen).slice()
            : undefined;
          const handle = nextHttpHandle++;
          const entry = { status: HTTP_PENDING, head: '', queue: [], eof: false, failed: false,
                          reader: null, bytes: 0, consumed: 0 };
          httpExchanges.set(handle, entry);
          awaitEntry(entry);
          fetch(url, { method, headers, body, redirect: 'follow' }).then(async (resp) => {
            let block = '';
            resp.headers.forEach((value, name) => { block += `${name}: ${value}\r\n`; });
            entry.head = block;
            entry.status = resp.status;
            if (!resp.body) {
              entry.eof = true;
              settleEntry(entry);
              return;
            }
            settleEntry(entry);
            const reader = resp.body.getReader();
            entry.reader = reader;
            // Closed before its head came: nobody is to take the body.
            const open = () => httpExchanges.get(handle) === entry;
            if (!open()) reader.cancel().catch(() => {});
            // Backpressure: the undelivered queue is capped so a large
            // response never accumulates in tab memory faster than the
            // kernel drains it.
            while (true) {
              while (open() && entry.bytes - entry.consumed > HTTP_QUEUE_MAX) {
                await new Promise((r) => setTimeout(r, 50));
              }
              const { done, value } = await reader.read();
              if (done) {
                entry.eof = true;
                settleEntry(entry);
                break;
              }
              entry.queue.push(new Uint8Array(value.buffer, value.byteOffset, value.byteLength));
              entry.bytes += value.byteLength;
              settleEntry(entry);
            }
          }).catch((err) => {
            // Before the head: the request never happened. After it: the
            // body ended early, which the kernel learns once it has taken
            // what did arrive.
            if (entry.status === HTTP_PENDING) entry.status = HTTP_FAILED;
            entry.failed = true;
            entry.eof = true;
            console.warn(`host_http: ${err.message} for ${method} ${url}`);
            settleEntry(entry);
          });
          return handle;
        } catch (err) {
          console.error(`host_http_open threw: ${err.message}`);
          return ANSWER.FAILED;
        }
      },
      host_http_status: (handle) => {
        const entry = httpExchanges.get(handle);
        if (!entry) return ANSWER.BAD_HANDLE;
        if (entry.status === HTTP_PENDING) awaitEntry(entry);
        return entry.status;
      },
      host_http_head: (handle, bufPtr, bufLen) => {
        const entry = httpExchanges.get(handle);
        if (!entry) return ANSWER.BAD_HANDLE;
        if (entry.status < 0) return entry.status;
        const bytes = new TextEncoder().encode(entry.head);
        if (bytes.length > bufLen) return ANSWER.SHORT_BUFFER;
        cview(bufPtr, bytes.length).set(bytes);
        return bytes.length;
      },
      // Bytes taken; RETRY while more is to come (and for a read with no
      // room while bytes wait); 0 at the end of the body; IO_FAILED when it failed.
      host_http_recv: (handle, bufPtr, bufLen) => {
        const entry = httpExchanges.get(handle);
        if (!entry) return ANSWER.BAD_HANDLE;
        if (entry.queue.length === 0) {
          if (!entry.eof) { awaitEntry(entry); return ANSWER.RETRY; }
          return entry.failed ? HTTP_FAILED : 0;
        }
        if (bufLen === 0) return ANSWER.RETRY;
        const chunk = entry.queue[0];
        const n = Math.min(chunk.length, bufLen);
        cview(bufPtr, n).set(chunk.subarray(0, n));
        if (n >= chunk.length) entry.queue.shift();
        else entry.queue[0] = chunk.subarray(n);
        entry.consumed += n;
        return n;
      },
      host_http_close: (handle) => {
        const entry = httpExchanges.get(handle);
        if (!entry) return 0;
        if (entry.reader && !entry.eof) {
          try { entry.reader.cancel().catch(() => {}); } catch (_) {}
        }
        httpExchanges.delete(handle);
        return 0;
      },
    };

    // ── Addressed WebSocket links (wasm_browser_ws) ──────────────────
    //
    // One socket per link, with what the tunnel shim above has no need
    // of and a connector cannot do without: message boundaries and
    // opcodes preserved on the way in, opcode chosen on the way out, and
    // the link's open / close / failure reported as events rather than
    // inferred from silence. A close is reported only after every message
    // that preceded it has been taken, so a consumer never sees "ended"
    // ahead of the last thing the peer said.
    const wsLinks = new Map();
    let nextWsLink = 1;
    const WS_LINK_OPEN = 1;
    const WS_LINK_CLOSED = 2;
    const WS_LINK_FAILED = 3;
    const WS_OP_TEXT = 1;
    const WS_OP_BINARY = 2;

    const wsLinkShim = {
      host_ws_link_open: (originPtr, originLen, pathPtr, pathLen) => {
        try {
          const origin = cstr(originPtr, originLen);
          const path = cstr(pathPtr, pathLen);
          let url;
          if (origin) {
            url = origin + path;
          } else {
            // The page's own origin, over the socket scheme that matches
            // how the page was served.
            const loc = self.location;
            const proto = loc.protocol === 'https:' ? 'wss:' : 'ws:';
            url = `${proto}//${loc.host}${path}`;
          }
          const sock = new WebSocket(url);
          sock.binaryType = 'arraybuffer';
          const handle = nextWsLink++;
          const entry = { socket: sock, rxQueue: [], events: [], opened: false };
          wsLinks.set(handle, entry);
          awaitEntry(entry);
          sock.addEventListener('open', () => {
            entry.opened = true;
            entry.events.push([WS_LINK_OPEN, 0]);
            settleEntry(entry);
          });
          sock.addEventListener('close', (e) => {
            // Which of the two it is turns on whether the link ever
            // opened: one that did has ended, one that did not never
            // opened, and a consumer waiting to send has to tell them
            // apart. 1006 is what a transport that went without a close
            // frame is called.
            entry.events.push(entry.opened ? [WS_LINK_CLOSED, e.code || 1006] : [WS_LINK_FAILED, 0]);
            settleEntry(entry);
          });
          sock.addEventListener('error', () => {
            // A close event always follows; that is where it is reported.
          });
          sock.addEventListener('message', (e) => {
            const binary = e.data instanceof ArrayBuffer;
            const data = binary ? new Uint8Array(e.data) : new TextEncoder().encode(String(e.data));
            entry.rxQueue.push({ opcode: binary ? WS_OP_BINARY : WS_OP_TEXT, data, at: 0 });
            settleEntry(entry);
          });
          return handle;
        } catch (err) {
          console.error(`host_ws_link_open threw: ${err.message}`);
          return ANSWER.FAILED;
        }
      },
      host_ws_link_event: (handle) => {
        const entry = wsLinks.get(handle);
        if (!entry || entry.events.length === 0) return 0;
        const [kind, code] = entry.events[0];
        if (kind !== WS_LINK_OPEN && entry.rxQueue.length > 0) return 0;
        entry.events.shift();
        return ((kind << 16) | (code & 0xFFFF)) >>> 0;
      },
      host_ws_link_send: (handle, opcode, dataPtr, len) => {
        const entry = wsLinks.get(handle);
        if (!entry || !entry.opened) return ANSWER.NOT_CONNECTED;
        try {
          const bytes = cview(dataPtr, len).slice();
          entry.socket.send(opcode === WS_OP_TEXT ? new TextDecoder().decode(bytes) : bytes);
          return len;
        } catch (err) {
          console.error(`host_ws_link_send threw: ${err.message}`);
          return ANSWER.IO_FAILED;
        }
      },
      host_ws_link_next: (handle) => {
        const entry = wsLinks.get(handle);
        if (!entry) return ANSWER.BAD_HANDLE;
        if (entry.rxQueue.length === 0) return ANSWER.RETRY;
        const msg = entry.rxQueue[0];
        return ((msg.opcode << 24) | ((msg.data.length - msg.at) & 0xFFFFFF)) >>> 0;
      },
      host_ws_link_recv: (handle, bufPtr, bufLen) => {
        const entry = wsLinks.get(handle);
        if (!entry) return ANSWER.BAD_HANDLE;
        if (entry.rxQueue.length === 0) return ANSWER.RETRY;
        const msg = entry.rxQueue[0];
        const n = Math.min(bufLen, msg.data.length - msg.at);
        if (n > 0) cview(bufPtr, n).set(msg.data.subarray(msg.at, msg.at + n));
        msg.at += n;
        if (msg.at >= msg.data.length) entry.rxQueue.shift();
        return n;
      },
      host_ws_link_close: (handle, code) => {
        const entry = wsLinks.get(handle);
        if (!entry) return 0;
        try {
          if (code) entry.socket.close(code);
          else entry.socket.close();
        } catch (_) {}
        // Code 0 is the kernel letting go of a link it has been told is
        // over; with a code the socket's own close event will say so.
        if (!code) wsLinks.delete(handle);
        return 0;
      },
    };

    // ── Audio sink (wasm_browser_audio) — delegates to the shared fixed-rate
    //    scheduler (createAudioScheduler, top of file), or to `o.audioOut`, an
    //    object of the same shape (`wire`, `schedule`, `ready`, `leadUs`,
    //    `played`): the
    //    Worker's, which forwards PCM to the page's scheduler, so pacing never
    //    drifts between paths.
    const audioSched = o.audioOut
      || createAudioScheduler(onLog, () => hostEventNamed('wasm_browser_audio'), (on) => setAudible(on), o.onSoundHeld);
    const audioShim = {
      host_audio_play: (ptr, len, sampleRate, channels) => {
        const i16 = new Int16Array(cbuf().slice(ptr, ptr + len));
        audioSched.schedule(i16, sampleRate, channels, len);
      },
      host_audio_ready: () => audioSched.ready() ? 1 : 0,
      host_audio_lead_us: () => audioSched.leadUs(),
    };
    // The kernel's `stream_clock` provider (stream_time.rs): the audio clock,
    // the ONE A/V clock producers and presenters read through
    // provider_query(-1, STREAM_TIME).
    const streamClockShim = {
      host_stream_time: (ptr) => writeStreamTime(ptr, audioSched.played(), audioSched.leadUs()),
    };
    // Present pacing is the app graph's job (it reads StreamTime and decides
    // when to PRESENT) — no page rAF present loop.

    // ── Display surfaces ─────────────────────────────────────────────
    //
    // Every canvas is its picture's extent in surface pixels. On the page it
    // is an element mounted in its surface's container; in a Worker it is one
    // of the OffscreenCanvases the page transferred for the surface. A canvas
    // is painted in 2D or by the GPU, never both, so a surface has two, and
    // the page shows the one the Worker names.

    // What every canvas sink asks first: the surface its `surface` param
    // names, or the lowest for none. The one display of a page that gave it
    // no name answers to any.
    const displaySurfaceShim = {
      host_display_surface: (ptr, len) => {
        const id = len > 0 ? cstr(ptr, len) : '';
        const one = displays.length === 1 && !displays[0].id;
        const at = !id || one ? displays[0] : displays.find((d) => d.id === id);
        if (!at) return ANSWER.NOT_FOUND;
        sinkDisplays.set(callerModule, at);
        return ANSWER.OK;
      },
    };

    // Show `el`, the canvas of the sink that is presenting on `d`, where the
    // page shows that surface. A surface has one picture: the canvas this
    // shows takes the place of the one before, so a surface with a canvas
    // sink and a GPU sink shows whichever presented last. The container's
    // other children (the accessibility mirror among them) stay.
    function mountCanvas(d, el) {
      if (el === d.mounted) return;
      if (d.offscreen) {
        const first = !d.mounted;
        d.mounted = el;
        const swap = ++d.swaps;
        // A sink that has presented on the other canvas since has taken the
        // surface back, and the picture here is the older one. If this canvas
        // is the newest again by then, its later picture has its own wait.
        const show = () => { if (d.swaps === swap) onCanvasShown(d.id, d.offscreen.indexOf(el)); };
        // The page has a canvas's picture once the refresh it was drawn for
        // is over: shown sooner, the canvas would be an empty one.
        if (first || typeof requestAnimationFrame !== 'function') show();
        else requestAnimationFrame(() => requestAnimationFrame(show));
        return;
      }
      const at = d.container;
      const parent = at || document.body;
      const held = d.mounted || (at && at.querySelector ? at.querySelector('canvas') : null);
      if (held === el) { d.mounted = el; return; }
      if (held && held.parentNode === parent) parent.replaceChild(el, held);
      else if (at) parent.insertBefore(el, parent.firstChild || null);
      else parent.appendChild(el);
      d.mounted = el;
    }
    // Tell the page of the picture just painted on the canvas mounted on
    // `d`, `width` x `height`, and of the surfaces under it, if it places
    // any. The picture goes first: the page places them by its canvas.
    function tellPicture(d, width, height, layers) {
      const which = d.offscreen ? d.offscreen.indexOf(d.mounted) : undefined;
      onCanvasFrame(width, height, d.id, which);
      if (layers) onCanvasLayers({ surface: d.id, which, width, height, layers });
    }
    // A canvas `w` x `h` for a sink that presents through a context of `kind`
    // ('2d' or 'webgpu').
    function displayCanvas(d, w, h, kind) {
      if (d.offscreen) {
        d.kinds = d.kinds || [];
        let at = d.kinds.indexOf(kind);
        if (at < 0) at = Math.min(d.kinds.push(kind), d.offscreen.length) - 1;
        const canvas = d.offscreen[at];
        if (canvas.width !== w) canvas.width = w;
        if (canvas.height !== h) canvas.height = h;
        return canvas;
      }
      const el = document.createElement('canvas');
      el.width = w; el.height = h;
      el.style.maxWidth = '100%';
      el.style.height = 'auto';
      return el;
    }

    // ── Canvas sink (wasm_browser_canvas) ────────────────────────────

    // The raster sink's state on `d`.
    function rasterOn(d) {
      if (!d.picture) {
        d.picture = {
          el: null, ctx: null,
          staged: [],     // regions of the frame in progress, until its last
          layers: null,   // the surfaces under it, until its last
          // RGBA scratch for a frame that is one region: painted at once, so
          // it needs no copy of its own and the buffer is kept from frame to
          // frame.
          scratch: new Uint8ClampedArray(0),
        };
      }
      return d.picture;
    }
    function ensureCanvas(d, w, h) {
      const p = rasterOn(d);
      if (!p.el || p.el.width !== w || p.el.height !== h) {
        p.el = displayCanvas(d, w, h, '2d');
        p.ctx = p.el.getContext('2d');
        if (!p.ctx) onLog(3, '[canvas] the surface has no 2D context: it already presents another way');
      }
      mountCanvas(d, p.el);
      return p.ctx;
    }

    // ── DOM scrollback terminal (wasm_browser_terminal) ──────────────
    //
    // Kernel log ring → `<pre>` widget. The terminal module calls
    // `host_terminal_emit(ptr, len)` with raw UTF-8 bytes drained
    // from the log ring; the shim appends them to the in-page
    // terminal surface (created by runtime.html when the
    // graph's presentation: block declares `role: terminal`).
    //
    // Multi-instance-safe: each terminal module instance shares the
    // same DOM widget (single per-page log surface). If a future
    // graph wires multiple terminals, the shim could honour an
    // explicit surface-id arg — for v1 a single widget is enough.
    const terminalShim = {
      host_terminal_emit: (ptr, len) => {
        if (len <= 0) return;
        const bytes = new Uint8Array(cbuf(), ptr, len);
        const text = new TextDecoder('utf-8').decode(bytes);
        const surface = document.querySelector('[data-role="terminal"]');
        if (!surface) {
          // No terminal surface in DOM — fall back to console so the
          // bytes aren't silently dropped during boot before the
          // shell has composed surfaces.
          console.log('[terminal]', text);
          return;
        }
        // Append + autoscroll. Surface is a `<div>`; for line-by-line
        // styling future revs can split on '\n' and span each line.
        surface.appendChild(document.createTextNode(text));
        surface.scrollTop = surface.scrollHeight;
      },
    };

    const CANVAS_PRESENT_FIRST = 1; // wasm_browser_canvas PRESENT_FIRST
    const CANVAS_PRESENT_LAST = 2;  // wasm_browser_canvas PRESENT_LAST
    const canvasShim = {
      ...displaySurfaceShim,
      // One region of a frame: `width` x `height` pixels at (`x`, `y`) of a
      // `surfaceW` x `surfaceH` surface. The kernel has read and checked the
      // region's header; what arrives here is pixels and a rectangle.
      // `format` is the raster format's position: 0 = RGB565 little-endian
      // (two bytes per pixel), 1 = RGBA8 in R, G, B, A byte order. The alpha
      // is straight, and is used on a surface over another; the lowest is
      // opaque, and there it is carried and ignored.
      //
      // Regions are staged and painted together at the frame's last one, so
      // a frame of several regions appears whole. A region that opens a
      // frame drops what was staged for a frame that never completed. A
      // surface of another extent takes effect when its first frame is
      // shown; until then the canvas keeps its picture.
      host_canvas_present: (ptr, len, width, height, format, x, y, surfaceW, surfaceH, flags) => {
        const d = sinkDisplay();
        const p = rasterOn(d);
        if (flags & CANVAS_PRESENT_FIRST) p.staged = [];
        const bpp = format === 1 ? 4 : 2;
        const pixels = width * height;
        if (pixels === 0 || pixels * bpp !== len) return;
        const src = cview(ptr, len);
        const whole = (flags & CANVAS_PRESENT_FIRST) && (flags & CANVAS_PRESENT_LAST);
        let dst;
        if (whole) {
          if (p.scratch.length < pixels * 4) p.scratch = new Uint8ClampedArray(pixels * 4);
          dst = p.scratch.length === pixels * 4 ? p.scratch : p.scratch.subarray(0, pixels * 4);
        } else {
          dst = new Uint8ClampedArray(pixels * 4);
        }
        if (format === 1 && d.over) {
          dst.set(src);
        } else if (format === 1) {
          for (let i = 0; i < pixels; i++) {
            const o = i * 4;
            dst[o] = src[o]; dst[o + 1] = src[o + 1]; dst[o + 2] = src[o + 2]; dst[o + 3] = 255;
          }
        } else {
          for (let i = 0; i < pixels; i++) {
            const lo = src[i * 2];
            const hi = src[i * 2 + 1];
            const v = (hi << 8) | lo;
            const o = i * 4;
            dst[o] = ((v >> 11) & 0x1F) * 255 / 31;
            dst[o + 1] = ((v >> 5) & 0x3F) * 255 / 63;
            dst[o + 2] = (v & 0x1F) * 255 / 31;
            dst[o + 3] = 255;
          }
        }
        p.staged.push({ data: dst, width, height, x, y });
        if (!(flags & CANVAS_PRESENT_LAST)) return;
        const staged = p.staged, layers = p.layers;
        p.staged = [];
        p.layers = null;
        const ctx = ensureCanvas(d, surfaceW, surfaceH);
        if (!ctx) return;
        for (const r of staged) ctx.putImageData(new ImageData(r.data, r.width, r.height), r.x, r.y);
        tellPicture(d, surfaceW, surfaceH, layers);
      },
      // The surfaces under the frame in progress, bottom to top: `len / 48`
      // records the module has checked. They go to the page with the frame.
      host_canvas_layers: (ptr, len) => {
        rasterOn(sinkDisplay()).layers = readLayers(cview(ptr, len));
      },
    };

    // ── Camera source bridge (wasm_browser_camera) ───────────────────
    // getUserMedia is the browser's only camera API, so capture is JS; the
    // decode is the qr_scan module in the graph. We start the stream lazily
    // on the first pull, draw each frame to a small offscreen canvas, and hand
    // the wasm side a luma frame framed as [w:u16 LE][h:u16 LE][luma w*h].
    const CAM_DIM = 160; // square capture; resolves a low-version token QR
    let camState = null; // { video, canvas, ctx, ready }
    // Wake module `who` at each new frame of a playing capture `st`: the
    // video's frame callback where the browser has one, else at 30 Hz.
    // Stops when the capture ends.
    function wakeOnFrames(st, who) {
      const v = st.video;
      if (typeof v.requestVideoFrameCallback === 'function') {
        const next = () => {
          if (st.ended) return;
          hostEvent(who);
          v.requestVideoFrameCallback(next);
        };
        v.requestVideoFrameCallback(next);
        return;
      }
      const timer = setInterval(() => {
        if (st.ended) { clearInterval(timer); return; }
        hostEvent(who);
      }, 33);
    }
    function startCamera() {
      const who = currentModule();
      const video = document.createElement('video');
      video.autoplay = true; video.playsInline = true; video.muted = true;
      const canvas = document.createElement('canvas');
      canvas.width = CAM_DIM; canvas.height = CAM_DIM;
      const st = { video, canvas, ctx: canvas.getContext('2d', { willReadFrequently: true }), ready: false };
      camState = st;
      navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' } })
        .then((stream) => { video.srcObject = stream; return video.play(); })
        .then(() => { st.ready = true; hostEvent(who); wakeOnFrames(st, who); })
        .catch((err) => { console.error('[camera] getUserMedia:', err && err.message); });
    }
    const cameraShim = {
      host_camera_frame: (bufPtr, bufLen) => {
        if (!camState) { startCamera(); return 0; }
        const st = camState;
        if (!st.ready || !st.video.videoWidth) return 0;
        const need = 4 + CAM_DIM * CAM_DIM;
        if (bufLen < need) return 0;
        st.ctx.drawImage(st.video, 0, 0, CAM_DIM, CAM_DIM);
        const px = st.ctx.getImageData(0, 0, CAM_DIM, CAM_DIM).data;
        const out = cview(bufPtr, need);
        out[0] = CAM_DIM & 0xFF; out[1] = (CAM_DIM >> 8) & 0xFF;
        out[2] = CAM_DIM & 0xFF; out[3] = (CAM_DIM >> 8) & 0xFF;
        for (let i = 0; i < CAM_DIM * CAM_DIM; i++) {
          out[4 + i] = (px[i * 4] * 0.30 + px[i * 4 + 1] * 0.59 + px[i * 4 + 2] * 0.11) | 0;
        }
        return need;
      },
    };

    // ── Display capture bridge (wasm_browser_display_capture) ────────
    // getDisplayMedia is the browser's only display-capture API, so capture is
    // JS; everything downstream is the graph. We ask lazily on the first pull —
    // a share dialog at boot is a dialog with no context — draw each frame to an
    // offscreen canvas, and hand the wasm side its pixels and their extent;
    // the kernel writes the raster header.
    //
    // The person stopping the share is reported once, as ENDED, and the stream
    // is not restarted. Re-calling getDisplayMedia would re-open the picker; a
    // page that did that after someone stopped sharing would be re-asking for a
    // screen they just took back.
    const DISPLAY_ENDED = ANSWER.NO_DEVICE;
    let dispState = null; // { video, canvas, ctx, ready, ended }
    function startDisplayCapture() {
      const who = currentModule();
      const video = document.createElement('video');
      video.autoplay = true; video.playsInline = true; video.muted = true;
      const canvas = document.createElement('canvas');
      const st = {
        video,
        canvas,
        ctx: canvas.getContext('2d', { willReadFrequently: true }),
        ready: false,
        ended: false,
      };
      dispState = st;
      if (!navigator.mediaDevices || !navigator.mediaDevices.getDisplayMedia) {
        st.ended = true; // no API here: report it as ended rather than as "starting" forever
        return;
      }
      navigator.mediaDevices.getDisplayMedia({ video: true, audio: false })
        .then((stream) => {
          // The browser's own "Stop sharing" ends the track without telling the
          // page anything else. This is the only notice we get, and it is the
          // notice the graph needs.
          stream.getVideoTracks().forEach((t) => { t.onended = () => { st.ended = true; hostEvent(who); }; });
          video.srcObject = stream;
          return video.play();
        })
        .then(() => { st.ready = true; hostEvent(who); wakeOnFrames(st, who); })
        // A refusal is a decision, not a failure to retry: it ends the capture.
        .catch((err) => {
          st.ended = true;
          console.warn('[display-capture] getDisplayMedia:', err && err.message);
          hostEvent(who);
        });
    }
    const displayCaptureShim = {
      // Writes one frame as RGB565 little-endian pixels, rows top to bottom,
      // into `bufLen` bytes at `bufPtr`, and the frame's width and height as
      // two u32s at `extentPtr`. Returns the pixel bytes written, 0 when no
      // frame is ready, or DISPLAY_ENDED.
      host_display_frame: (bufPtr, bufLen, extentPtr) => {
        if (!dispState) { startDisplayCapture(); return 0; }
        const st = dispState;
        if (st.ended) return DISPLAY_ENDED;
        if (!st.ready || !st.video.videoWidth) return 0;
        // The shared surface's own extent, scaled down to the room the graph
        // sized its buffer for and no larger than a raster surface can be.
        const room = Math.max(0, bufLen >> 1);
        let w = st.video.videoWidth;
        let h = st.video.videoHeight;
        const fit = Math.min(1, Math.sqrt(room / (w * h)), 65535 / w, 65535 / h);
        if (fit < 1) {
          w = Math.max(1, Math.floor(w * fit));
          h = Math.max(1, Math.floor(h * fit));
        }
        if (w * h === 0 || w * h * 2 > bufLen) return 0;
        if (st.canvas.width !== w || st.canvas.height !== h) {
          st.canvas.width = w; st.canvas.height = h;
        }
        st.ctx.drawImage(st.video, 0, 0, w, h);
        const px = st.ctx.getImageData(0, 0, w, h).data;
        const out = cview(bufPtr, w * h * 2);
        for (let i = 0, p = 0; i < w * h; i++, p += 2) {
          const o = i * 4;
          const v = ((px[o] >> 3) << 11) | ((px[o + 1] >> 2) << 5) | (px[o + 2] >> 3);
          out[p] = v & 0xFF;
          out[p + 1] = (v >> 8) & 0xFF;
        }
        const extent = new DataView(cbuf(), extentPtr, 8);
        extent.setUint32(0, w, true);
        extent.setUint32(4, h, true);
        return w * h * 2;
      },
    };

    // Result sink (wasm_browser_scan_out): stash the decoded token for the page.
    const scanOutShim = {
      host_scan_result: (ptr, len) => {
        const bytes = cview(ptr, len).slice();
        const text = new TextDecoder().decode(bytes);
        window.__fluxor_scan_result = text;
        if (typeof window.onScanResult === 'function') { try { window.onScanResult(text); } catch (e) {} }
      },
    };

    // ── Image decode (wasm_browser_image_codec, image_decode) ────────
    //
    // A port job decodes encoded image bytes to a `width`×`height` RGB565 buffer
    // with createImageBitmap + OffscreenCanvas; `recv` drains it. The bytes
    // come from the module's memory (`host_image_decode_open`, the codec) or
    // from the object store (`host_image_decode_object`, the image_decode
    // provider), so encoded images never enter wasm memory on that path.
    const imageDecodes = new Map();
    let nextImageHandle = 1;

    const decodeToRgb565 = (bytes, width, height) =>
      createImageBitmap(new Blob([bytes]), {
        resizeWidth: width, resizeHeight: height, resizeQuality: 'high',
      }).then((bitmap) => {
        const oc = new OffscreenCanvas(width, height);
        const ctx = oc.getContext('2d');
        ctx.drawImage(bitmap, 0, 0);
        bitmap.close();
        const rgba = ctx.getImageData(0, 0, width, height).data;
        const out = new Uint8Array(width * height * 2);
        for (let i = 0, p = 0; i < rgba.length; i += 4, p += 2) {
          const v = ((rgba[i] >> 3) << 11) | ((rgba[i + 1] >> 2) << 5) | (rgba[i + 2] >> 3);
          out[p] = v & 0xFF;
          out[p + 1] = (v >> 8) & 0xFF;
        }
        return out;
      });

    // Start a job over a promise of encoded bytes; answers its handle.
    const startImageJob = (source, width, height, label) => {
      const handle = nextImageHandle++;
      const job = { state: 'pending', buf: null, pos: 0, error: null };
      imageDecodes.set(handle, job);
      awaitEntry(job);
      source
        .then((bytes) => decodeToRgb565(bytes, width, height))
        .then((out) => { job.buf = out; job.state = 'ready'; settleEntry(job); })
        .catch((err) => {
          job.state = 'error';
          job.error = err.message;
          console.error(label + '[' + handle + '] failed: ' + err.message);
          settleEntry(job);
        });
      return handle;
    };

    // Bytes [off, off + len) of an object, resolved the way
    // `host_object_range_open` resolves a key: the written layer, then
    // `asset://`, then a ranged fetch of the origin. A short read rejects.
    // The Range header is built by concatenation: a host serving this file
    // through env substitution rewrites `${`.
    const readObjectRange = (key, off, len) => {
      let rawKey = key;
      if (!objStore.has(rawKey) && !manifestIndex.has(rawKey) && etagAlias.has(rawKey)) {
        rawKey = etagAlias.get(rawKey);
      }
      const exact = (bytes) => {
        if (bytes.length < len) throw new Error('short object range');
        return bytes.subarray(0, len);
      };
      const stored = objStore.get(rawKey);
      if (stored !== undefined) {
        return Promise.resolve().then(() => exact(stored.slice(off, off + len)));
      }
      let url = rawKey;
      if (fetchUrlOverride) url = fetchUrlOverride(url);
      if (url.startsWith('asset://')) {
        const bytes = assetBank.get(url.slice('asset://'.length));
        if (!bytes) return Promise.reject(new Error('no asset ' + url));
        return Promise.resolve().then(() => exact(bytes.slice(off, off + len)));
      }
      return fetch(url, { headers: { Range: 'bytes=' + off + '-' + (off + len - 1) } })
        .then((r) => {
          if (!r.ok) throw new Error('HTTP ' + r.status + ' for ' + url);
          return r.arrayBuffer().then((ab) => ({ status: r.status, ab }));
        })
        .then(({ status, ab }) => {
          // 206 carries the window; 200 is the whole object from byte 0.
          const bytes = new Uint8Array(ab);
          return exact(status === 206 ? bytes : bytes.subarray(off));
        });
    };

    // A request job (`wasm_browser_image_codec` as an exchange provider):
    // the encoded bytes arrive in pieces, then decode at the picture's
    // natural size to the `VideoRaster` format the module names. A picture
    // past the module's pixel cap, or with a side past the record's u16, is
    // `too_large`; bytes the page cannot decode are `error`.
    const IMG_FORMAT_RGB565 = 0; // video_raster::FORMAT_RGB565
    const IMG_FORMAT_RGBA8 = 1; // video_raster::FORMAT_RGBA8
    const IMG_SIDE_MAX = 0xFFFF;

    const decodeNatural = (job, format, maxPixels) =>
      createImageBitmap(new Blob(job.parts, { type: job.type }), {
        premultiplyAlpha: 'none',
      }).then((bitmap) => {
        const w = bitmap.width, h = bitmap.height;
        if (w > IMG_SIDE_MAX || h > IMG_SIDE_MAX || w * h > maxPixels) {
          bitmap.close();
          job.state = 'too_large';
          return;
        }
        const oc = new OffscreenCanvas(w, h);
        const ctx = oc.getContext('2d');
        ctx.drawImage(bitmap, 0, 0);
        bitmap.close();
        const rgba = ctx.getImageData(0, 0, w, h).data;
        let out;
        if (format === IMG_FORMAT_RGBA8) {
          out = new Uint8Array(rgba.buffer.slice(rgba.byteOffset, rgba.byteOffset + rgba.length));
        } else {
          out = new Uint8Array(w * h * 2);
          for (let i = 0, p = 0; i < rgba.length; i += 4, p += 2) {
            const v = ((rgba[i] >> 3) << 11) | ((rgba[i + 1] >> 2) << 5) | (rgba[i + 2] >> 3);
            out[p] = v & 0xFF;
            out[p + 1] = (v >> 8) & 0xFF;
          }
        }
        job.width = w;
        job.height = h;
        job.buf = out;
        job.state = 'ready';
      });

    const imageShim = {
      host_image_decode_open: (encPtr, encLen, width, height) => {
        try {
          const enc = new Uint8Array(
            cbuf().slice(encPtr, encPtr + encLen)
          );
          return startImageJob(Promise.resolve(enc), width, height, 'host_image_decode_open');
        } catch (err) {
          console.error(`host_image_decode_open threw: ${err.message}`);
          return ANSWER.FAILED;
        }
      },
      host_image_decode_object: (keyPtr, keyLen, offset, length, width, height) => {
        try {
          const key = cstr(keyPtr, keyLen);
          const source = readObjectRange(key, Number(offset), length >>> 0);
          return startImageJob(source, width, height, 'host_image_decode_object');
        } catch (err) {
          console.error(`host_image_decode_object threw: ${err.message}`);
          return ANSWER.FAILED;
        }
      },
      // A request job: a handle collecting encoded bytes.
      host_image_request_open: () => {
        const handle = nextImageHandle++;
        imageDecodes.set(handle, {
          state: 'collecting', parts: [], type: '', buf: null, pos: 0,
          width: 0, height: 0, error: null,
        });
        return handle;
      },
      host_image_request_push: (handle, ptr, len) => {
        const job = imageDecodes.get(handle);
        if (!job) return ANSWER.BAD_HANDLE;
        if (job.state !== 'collecting') return ANSWER.INVALID;
        job.parts.push(cview(ptr, len).slice());
        return 0;
      },
      // The body is whole: decode it as `type`, to `format`, refusing a
      // picture of more than `maxPixels`.
      host_image_request_decode: (handle, typePtr, typeLen, format, maxPixels) => {
        const job = imageDecodes.get(handle);
        if (!job) return ANSWER.BAD_HANDLE;
        if (job.state !== 'collecting') return ANSWER.INVALID;
        if (format !== IMG_FORMAT_RGB565 && format !== IMG_FORMAT_RGBA8) return ANSWER.INVALID;
        job.type = cstr(typePtr, typeLen);
        job.state = 'pending';
        awaitEntry(job);
        decodeNatural(job, format, maxPixels >>> 0)
          .catch((err) => {
            job.state = 'error';
            job.error = err.message;
          })
          .then(() => { job.parts = []; settleEntry(job); });
        return 0;
      },
      // The decoded extent, `[width u16][height u16]` little-endian at
      // `outPtr`: 0 when written, RETRY still decoding, TOO_BIG past the
      // cap, IO_FAILED not an image the page decodes.
      host_image_request_extent: (handle, outPtr) => {
        const job = imageDecodes.get(handle);
        if (!job) return ANSWER.BAD_HANDLE;
        if (job.state === 'collecting' || job.state === 'pending') { awaitEntry(job); return ANSWER.RETRY; }
        if (job.state === 'too_large') return ANSWER.TOO_BIG;
        if (job.state === 'error') return ANSWER.IO_FAILED;
        const out = cview(outPtr, 4);
        out[0] = job.width & 0xFF;
        out[1] = job.width >> 8;
        out[2] = job.height & 0xFF;
        out[3] = job.height >> 8;
        return 0;
      },
      host_image_decode_size: (handle) => {
        const job = imageDecodes.get(handle);
        if (!job) return ANSWER.BAD_HANDLE;
        if (job.state === 'pending') { awaitEntry(job); return ANSWER.RETRY; }
        if (job.state === 'error') return ANSWER.IO_FAILED;
        return job.buf.length;
      },
      // > 0 bytes copied, 0 drained, RETRY still decoding, IO_FAILED failed,
      // BAD_HANDLE no such job.
      host_image_decode_recv: (handle, bufPtr, bufLen) => {
        const job = imageDecodes.get(handle);
        if (!job) return ANSWER.BAD_HANDLE;
        if (job.state === 'error') return ANSWER.IO_FAILED;
        if (job.state !== 'ready') { awaitEntry(job); return ANSWER.RETRY; }
        const remaining = job.buf.length - job.pos;
        if (remaining === 0) return 0;
        const n = Math.min(remaining, bufLen);
        cview(bufPtr, n).set(job.buf.subarray(job.pos, job.pos + n));
        job.pos += n;
        return n;
      },
      host_image_decode_close: (handle) => imageDecodes.delete(handle) ? 0 : ANSWER.BAD_HANDLE,
    };

    // ── Sub-module instantiation (host_instantiate_module, ...) ──────
    //
    // The wasm kernel exports a tiny set of PIC syscalls (channel_*,
    // provider_*, kernel_heap_alloc/free); sub-modules are linked
    // against those at instantiation. The shim bridges the
    // sub-module's linear memory and the kernel's linear memory by
    // allocating in the kernel's heap and copying through. Same
    // shape as the test_harness reference shims.
    const moduleInstances = new Map();
    // The most bytes one bridged channel read or peek stages through kernel
    // scratch.
    const BRIDGE_READ_MAX = 64 * 1024;
    let nextHandle = 1;
    // The instance `rec` has run for the last time: it was unloaded, or it
    // trapped and is never called again, though the kernel frees it only with
    // its graph. Every host handle it holds ends now, and what it has on the
    // page's GPU.
    function endInstance(rec) {
      rec.handles.release();
      endOnGpu(rec.index);
    }

    // A span the module names in its own memory: refused (null) when any of
    // it lies outside that memory, never clamped to what is there.
    function childSpan(mem, ptr, len) {
      if (ptr < 0 || len < 0 || ptr + len > mem.byteLength) return null;
      return mem.subarray(ptr, ptr + len);
    }

    const moduleShim = {
      host_instantiate_module: (bytesPtr, bytesLen, namePtr, nameLen) => {
        try {
          const name = kstr(namePtr, nameLen);
          const bytes = new Uint8Array(
            getKernel().exports.memory.buffer.slice(bytesPtr, bytesPtr + bytesLen)
          );
          const mod = new WebAssembly.Module(bytes);
          let childInst = null;
          const childMem = () => new Uint8Array(childInst.exports.memory.buffer);
          const ex = () => getKernel().exports;
          // Stage `len` bytes of the module's memory at `cp` in kernel
          // scratch: the scratch address, 0 for an empty span, or a
          // negative answer (the span leaves the module's memory, or no
          // scratch) — never an address the module did not fill.
          const childToKernel = (cp, len) => {
            if (!len) return 0;
            const src = childSpan(childMem(), cp, len);
            if (!src) return ANSWER.BAD_ADDRESS;
            const k = ex().kernel_heap_alloc(len);
            if (!k) return ANSWER.NO_MEMORY;
            kmem().set(src, k);
            return k;
          };
          // Copy `len` kernel bytes back into the module's span at `cp`;
          // false when the span leaves the module's memory.
          const kernelToChild = (kp, cp, len) => {
            if (!len) return true;
            const mem = childMem();
            if (!childSpan(mem, cp, len)) return false;
            mem.set(kmem().subarray(kp, kp + len), cp);
            return true;
          };
          // A read into the module's span at `p`: the span is checked whole
          // before the kernel is asked, so nothing is consumed that cannot
          // land.
          const readInto = (read, h, p, len) => {
            // A read answers at most what the channel holds, so a module may
            // ask for more than kernel scratch can stage: it is asked for at
            // most BRIDGE_READ_MAX at a time.
            const l = Math.min(len, BRIDGE_READ_MAX);
            if (!childSpan(childMem(), p, l)) return ANSWER.BAD_ADDRESS;
            const k = ex().kernel_heap_alloc(l);
            if (!k) return ANSWER.NO_MEMORY;
            const n = read(h, k, l);
            if (n > 0) kernelToChild(k, p, n);
            ex().kernel_heap_free(k);
            return n;
          };
          const env = {
            channel_read: (h, p, len) => readInto(ex().channel_read, h, p, len),
            channel_write: (h, p, l) => {
              const k = childToKernel(p, l);
              if (k < 0) return k;
              const n = ex().channel_write(h, k, l);
              if (k) ex().kernel_heap_free(k);
              return n;
            },
            channel_poll: (h, e) => ex().channel_poll(h, e),
            channel_discard: (h, l) => ex().channel_discard(h, l),
            channel_peek: (h, p, len) => readInto(ex().channel_peek, h, p, len),
            provider_open: (c, op, p, l) => {
              const k = childToKernel(p, l);
              if (k < 0) return k;
              const r = ex().provider_open(c, op, k, l);
              if (k) ex().kernel_heap_free(k);
              return r;
            },
            provider_call: (h, op, p, l, dp, dl) => {
              // A channel lend's acquire record carries an address in the
              // KERNEL's memory, which names nothing in this module's own
              // memory, so zero-copy lends are not offered across the
              // bridge: an acquire answers WRONG_MODE with a zeroed record and
              // the module falls back to channel_read/channel_write. With
              // nothing acquirable, a release is WRONG_MODE too.
              const BUF_ACQUIRE_WRITE = 0x0110 /* registry: channel::ACQUIRE_WRITE */, BUF_ACQUIRE_READ = 0x0112 /* registry: channel::ACQUIRE_READ */;
              const BUF_ACQUIRE_INPLACE = 0x0114 /* registry: channel::ACQUIRE_INPLACE */, ACQUIRED_SIZE = 16;
              if (op >= BUF_ACQUIRE_WRITE && op <= BUF_ACQUIRE_INPLACE) {
                const acquire = op === BUF_ACQUIRE_WRITE || op === BUF_ACQUIRE_READ
                  || op === BUF_ACQUIRE_INPLACE;
                if (acquire && p) {
                  const rec = childSpan(childMem(), p, Math.min(l, ACQUIRED_SIZE));
                  if (!rec) return ANSWER.BAD_ADDRESS;
                  rec.fill(0);
                }
                return ANSWER.WRONG_MODE;
              }
              // The call's two spans: `arg` (a flat record) and `data` (bulk),
              // each staged through kernel scratch and copied back whole, so
              // whatever the provider answered in either reaches the module.
              // Both are checked before either is staged.
              if ((l && !childSpan(childMem(), p, l)) || (dl && !childSpan(childMem(), dp, dl))) {
                return ANSWER.BAD_ADDRESS;
              }
              const k = childToKernel(p, l);
              if (k < 0) return k;
              const kd = childToKernel(dp, dl);
              if (kd < 0) {
                if (k) ex().kernel_heap_free(k);
                return kd;
              }
              const r = ex().provider_call(h, op, k, l, kd, dl);
              if (l > 0) kernelToChild(k, p, l);
              if (dl > 0) kernelToChild(kd, dp, dl);
              if (k) ex().kernel_heap_free(k);
              if (kd) ex().kernel_heap_free(kd);
              return r;
            },
            provider_query: (h, key, p, l) => {
              if (l === 0 || p === 0) return ex().provider_query(h, key, 0, 0);
              if (!childSpan(childMem(), p, l)) return ANSWER.BAD_ADDRESS;
              const k = ex().kernel_heap_alloc(l);
              if (!k) return ANSWER.NO_MEMORY;
              const r = ex().provider_query(h, key, k, l);
              if (r >= 0) kernelToChild(k, p, l);
              ex().kernel_heap_free(k);
              return r;
            },
            provider_close: (h) => ex().provider_close(h),
            // The module's own panic, before it traps: its path is staged
            // into kernel scratch and the site recorded against the stepping
            // module, so the trap the invoke catches next is the module's
            // PANIC fault with its location, under its policy.
            module_panic: (p, l, line, col) => {
              const k = l > 0 ? childToKernel(p, l) : 0;
              if (k < 0) { ex().kernel_module_panic(0, 0, line, col); return; }
              ex().kernel_module_panic(k, l, line, col);
              if (k) ex().kernel_heap_free(k);
            },
          };
          // Every other import is a host function of the binding registered
          // under the module's name, run against the module's own memory and
          // holding its own host handles. A module importing one its binding
          // lacks is refused here rather than trapping at its first call.
          const handles = handleOwner();
          // The kernel instantiates a module while that module is its
          // current one: its index is what the host latches to wake it.
          const index = currentModule();
          const bound = bindModule(name, { get buffer() { return childInst.exports.memory.buffer; } }, handles, index);
          for (const imp of WebAssembly.Module.imports(mod)) {
            if (imp.module === 'env' && Object.prototype.hasOwnProperty.call(env, imp.name)) continue;
            const fn = imp.module === 'env' && imp.kind === 'function' && bound
              && Object.prototype.hasOwnProperty.call(bound, imp.name) ? bound[imp.name] : null;
            if (typeof fn !== 'function') {
              onLog(4, '[error] [host] module ' + name + ' imports ' + imp.module + '.' + imp.name
                + ', which no host binding of ' + name + ' provides');
              return ANSWER.DENIED;
            }
            env[imp.name] = fn;
          }
          childInst = new WebAssembly.Instance(mod, { env });
          const handle = nextHandle++;
          moduleInstances.set(handle, { inst: childInst, name, index, handles, faulted: false, dispatching: false });
          if (index >= 0) {
            let set = modulesByName.get(name);
            if (!set) modulesByName.set(name, set = new Set());
            set.add(index);
          }
          return handle;
        } catch (err) {
          onLog(4, '[error] [host] module instantiation failed: ' + (err && err.message || err));
          return ANSWER.NOT_EXECUTABLE;
        }
      },
      host_invoke_module: (handle, namePtr, nameLen, argsPtr, argsLen, retPtr, retCap) => {
        const rec = moduleInstances.get(handle);
        if (!rec) return ANSWER.BAD_HANDLE;
        if (rec.faulted) return ANSWER.IO_FAILED;
        const name = kstr(namePtr, nameLen);
        const fn = rec.inst.exports[name];
        if (typeof fn !== 'function') return ANSWER.UNKNOWN_OP;
        const args = [];
        const argCount = (argsLen / 4) | 0;
        if (argCount > 0) {
          const view = new DataView(getKernel().exports.memory.buffer, argsPtr, argsLen);
          for (let i = 0; i < argCount; i++) args.push(view.getInt32(i * 4, true));
        }
        let result;
        try { result = fn.apply(null, args); }
        catch (err) {
          rec.faulted = true;
          endInstance(rec);
          onLog(4, '[error] [host] module ' + rec.name + ' trapped in ' + name + ': ' + (err && err.message || err));
          return ANSWER.IO_FAILED;
        }
        if (typeof result === 'number' && retCap >= 4) {
          new DataView(getKernel().exports.memory.buffer, retPtr, 4).setInt32(0, result | 0, true);
          return 4;
        }
        return 0;
      },
      // An instance ends with every host handle it holds.
      host_destroy_module: (handle) => {
        const rec = moduleInstances.get(handle);
        if (!rec) return ANSWER.BAD_HANDLE;
        endInstance(rec);
        moduleInstances.delete(handle);
        const set = modulesByName.get(rec.name);
        if (set) set.delete(rec.index);
        return 0;
      },

      // A consumer's call to a contract a module provides: the call's two
      // spans (kernel memory) are copied into the provider module's dispatch
      // scratch, its dispatch runs on them, and both are copied back whole. A
      // provider that traps is faulted: this call and every later one answer
      // IO_FAILED, and the kernel keeps stepping. A call that arrives while the
      // provider's dispatch is running (it called, through the kernel, back
      // into itself) is BUSY: its spans would overwrite the running call's.
      host_dispatch_module: (handle, h, op, argPtr, argLen, dataPtr, dataLen) => {
        const rec = moduleInstances.get(handle);
        if (!rec) return ANSWER.BAD_HANDLE;
        if (rec.faulted) return ANSWER.IO_FAILED;
        if (rec.dispatching) return ANSWER.BUSY;
        const ex = rec.inst.exports;
        if (typeof ex.module_provider_dispatch_wasm !== 'function'
          || typeof ex.module_dispatch_scratch_wasm !== 'function') return ANSWER.UNKNOWN_OP;
        rec.dispatching = true;
        try {
          const total = argLen + dataLen;
          const scratch = total > 0 ? ex.module_dispatch_scratch_wasm(total) : 0;
          if (total > 0 && !scratch) return ANSWER.NO_MEMORY;
          const child = () => new Uint8Array(ex.memory.buffer);
          if (argLen) child().set(kview(argPtr, argLen), scratch);
          if (dataLen) child().set(kview(dataPtr, dataLen), scratch + argLen);
          const rc = ex.module_provider_dispatch_wasm(h, op,
            argLen ? scratch : 0, argLen, dataLen ? scratch + argLen : 0, dataLen);
          if (argLen) kview(argPtr, argLen).set(child().subarray(scratch, scratch + argLen));
          if (dataLen) kview(dataPtr, dataLen).set(child().subarray(scratch + argLen, scratch + total));
          return rc;
        } catch (err) {
          rec.faulted = true;
          endInstance(rec);
          onLog(4, '[error] [host] provider ' + rec.name + ' trapped in dispatch: ' + (err && err.message || err));
          return ANSWER.IO_FAILED;
        } finally {
          rec.dispatching = false;
        }
      },
    };

    // WebGPU init is asynchronous (adapter/device requests are Promises), but a
    // Wasm import is synchronous — so `host_gpu_raster_init` cannot await and return
    // the real result inline (the module would observe a coerced Promise and
    // "succeed" before the device exists). Instead init kicks off the async work
    // and records progress in `gpuInitStatus` below; the module polls
    // `host_gpu_raster_poll_init`. Status: 0 = ready, 1 = pending, 2 = not
    // started, <0 = error (UNKNOWN_OP no WebGPU, NO_DEVICE no adapter, IO_FAILED init
    // threw). Declared ahead of the device service, which starts in the not-started
    // state.
    const GPU_INIT_READY = 0;
    const GPU_INIT_PENDING = 1;
    const GPU_INIT_NOT_STARTED = 2;

    // ── Shared GPU device service ────────────────────────────────────
    //
    // ONE adapter and ONE device for the whole page, shared by every GPU
    // surface on it: the raster driver and the generic compute providers.
    //
    // WebGPU resources belong to the device that created them, so a second
    // device would be a disjoint resource world: a buffer a compute shader
    // wrote could not be bound as raster geometry without a CPU round trip at
    // every hand-off. Sharing a device does not merge the surfaces'
    // capabilities or oblige either to have a swapchain; it only makes the
    // hand-off expressible.
    //
    // Ownership is centralised here rather than spread across the shims
    // because GPU objects do not transfer across workers: whoever creates the
    // device must be the one that owns everything made from it.
    const gpuService = {
      adapter: null,
      device: null,
      status: GPU_INIT_NOT_STARTED,
      // Bumped on every device loss. A handle minted under an older epoch is
      // dead, and the consumers watch this to know their world ended.
      epoch: 1,
      lostReason: '',
      onLost: [],

      // End `device`'s epoch, once: a `lost` promise names its own device, and
      // only the one the page has is retired.
      retire(device, reason, message) {
        if (this.device !== device) return;
        console.error('[gpu] device lost (' + reason + '):', message);
        this.device = null;
        this.status = GPU_INIT_NOT_STARTED;
        this.lostReason = message || String(reason);
        this.epoch = (this.epoch + 1) >>> 0 || 1;
        for (const cb of this.onLost) { try { cb(); } catch (e) { console.error(e); } }
        settleEntry(this);
      },

      // Start acquisition once. Answers the current status; the caller polls,
      // and is woken when it settles. A failure stands until it is taken
      // (`host_gpu_service_init`).
      ensure() {
        if (this.device) return GPU_INIT_READY;
        if (this.status !== GPU_INIT_NOT_STARTED) return this.status;
        if (!navigator.gpu) {
          console.error('[gpu] WebGPU unavailable — isSecureContext:',
            typeof window !== 'undefined' ? window.isSecureContext : 'n/a');
          this.status = ANSWER.UNKNOWN_OP;
          return ANSWER.UNKNOWN_OP;
        }
        this.status = GPU_INIT_PENDING;
        (async () => {
          try {
            this.adapter = await navigator.gpu.requestAdapter({ powerPreference: 'high-performance' });
            if (!this.adapter) throw new Error('no adapter');
            // Optional features are requested only where the adapter has
            // them; the GPU service reports what the device then carries.
            const requiredFeatures = ['indirect-first-instance']
              .filter((f) => this.adapter.features && this.adapter.features.has(f));
            const device = await this.adapter.requestDevice({ requiredFeatures });
            this.device = device;
            device.lost.then((info) => {
              // A lost device invalidates every object made from it. Bumping
              // the epoch and telling each consumer is the whole recovery
              // contract: nothing minted before this is valid after it.
              this.retire(device, info.reason, info.message);
            });
            device.onuncapturederror = (e) => {
              console.error('[gpu] uncaptured:', e.error.message);
            };
            this.status = GPU_INIT_READY;
            // The adapter's identity, software or not, for whoever compares
            // this page's images with another provider's.
            const ai = this.adapter.info || {};
            const who = [ai.vendor, ai.architecture, ai.device, ai.description]
              .filter((v) => v).join(' / ') || 'unnamed';
            const fallback = !!(ai.isFallbackAdapter ?? this.adapter.isFallbackAdapter);
            console.log('[gpu] device ready (shared by every GPU surface on the page): adapter '
              + who + (fallback ? ' (fallback)' : ''));
          } catch (e) {
            console.error('[gpu] init failed:', e.message);
            this.status = ANSWER.IO_FAILED;
          }
          settleEntry(this);
        })();
        return GPU_INIT_PENDING;
      },
    };

    // ── Generic GPU raster shim (wasm_browser_gpu) ───────────────────
    //
    // Backend driver for the generic 3D raster capability surface. Holds ZERO
    // application knowledge: the render pipeline (WGSL shader, vertex layout,
    // uniform size, depth/cull flags) arrives as data via
    // `host_gpu_raster_pipeline` — see gpu.rs for the descriptor wire format.
    // A Vulkan / bare-metal driver implements the same imports unchanged.
    //
    // State is managed in JS (device, pipeline, buffers) since WebGPU
    // objects can't be serialized to WASM memory. The module calls
    // host_gpu_raster_* imports which manipulate this JS-side state.
    let gpuDevice = null;
    let gpuContext = null;
    let gpuCanvas = null;
    let gpuDisplay = null; // the display surface it is on
    let gpuFormat = null;
    // Slotted resources: pipelines and vertex buffers are
    // independent id spaces; DRAW names a (pipeline_id, buffer_slot) pair.
    //   pipeline entry: { pipeline, depth, stride, uniformBuffer, bindGroup }
    //   slot entry:     { vb, bytes, ib, indexCount, pendingVB, pendingTotal, pendingCursor }
    const gpuPipelines = new Map();
    const gpuSlots = new Map();
    // Offscreen render targets: app-created color textures the
    // scene renders into and post-process / reflection passes sample. Each holds
    //   { msaa, color, depth, view, colorView, w, h, matchCanvas, withDepth }
    // where `color` is the single-sample sampled texture the `msaa` companion
    // resolves into. Target id 0 is the swapchain (never in this map).
    const gpuTargets = new Map();
    let gpuLinearSampler = null;
    let gpuAnyDepth = false; // any registered pipeline declares depth
    const gpuSlot = (slot) => {
      let s = gpuSlots.get(slot);
      if (!s) {
        s = { vb: null, bytes: 0, ib: null, indexCount: 0,
              pendingVB: null, pendingTotal: 0, pendingCursor: 0,
              pendingIB: null, pendingITotal: 0, pendingICursor: 0 };
        gpuSlots.set(slot, s);
      }
      return s;
    };
    let gpuDepthTexture = null;
    // MSAA 4x: frames render into a multisampled color target that resolves
    // to the canvas at end of pass; depth matches the sample count and every
    // pipeline is created with multisample.count = GPU_MSAA.
    const GPU_MSAA = 4;
    let gpuMsaaTexture = null;
    let gpuEncoder = null;
    let gpuPass = null;
    let gpuInitialized = false;
    let gpuLostHooked = false;
    // Vsync throttle. The kernel pump free-runs (thousands of ticks/s), so an
    // unpaced producer can submit hundreds of frames per display refresh —
    // renders then land on canvas textures the compositor has already expired
    // and present as BLACK. Gate to one submitted frame per animation frame:
    // begin_frame refuses (RETRY) until the next rAF opens the window.
    // A module refused for this refresh waits on `gpuVsyncWait`: the next
    // animation frame wakes it, once. The frame is asked for only when one
    // was submitted: with nothing drawn, no animation frame wakes the page.
    let gpuFrameSubmittedThisVsync = false;
    const gpuVsyncWait = {};
    function gpuVsyncPump() {
      gpuFrameSubmittedThisVsync = false;
      if (gpuVsyncWait.waiters) {
        settleEntry(gpuVsyncWait);
        gpuVsyncWait.waiters = null;
      }
    }
    function gpuFrameSubmitted() {
      if (gpuFrameSubmittedThisVsync) return;
      gpuFrameSubmittedThisVsync = true;
      requestAnimationFrame(gpuVsyncPump);
    }
    let gpuInitStatus = GPU_INIT_NOT_STARTED;
    // The raster module waiting on its device: woken when init settles or
    // the device is lost.
    const gpuRasterWait = {};
    let gpuWidth = 0;
    let gpuHeight = 0;

    // Descriptor attribute format codes → WebGPU vertex formats (gpu.rs contract)
    const GPU_ATTR_FORMATS = ['float32', 'float32x2', 'float32x3', 'float32x4', 'uint32', 'unorm8x4'];

    // (Re)build a pipeline's bind group from its uniform buffer plus any bound
    // sampled-texture views. A pipeline that declares texture units draws
    // nothing until every unit has been bound (bindGroup stays null).
    function gpuRebuildBindGroup(entry) {
      if (entry.uniformSize === 0 && entry.texCount === 0) { entry.bindGroup = null; return; }
      const entries = [];
      if (entry.uniformSize > 0 && entry.uniformBuffer) {
        entries.push({ binding: 0, resource: { buffer: entry.uniformBuffer } });
      }
      for (let i = 0; i < entry.texCount; i++) {
        if (!entry.boundViews[i]) { entry.bindGroup = null; return; } // not all units bound yet
        entries.push({ binding: 1 + 2 * i, resource: entry.boundViews[i] });
        entries.push({ binding: 2 + 2 * i, resource: gpuLinearSampler });
      }
      entry.bindGroup = gpuDevice.createBindGroup({ layout: entry.bindGroupLayout, entries });
    }

    // Create/replace offscreen render target `id`. `reqW/reqH` of 0 track the
    // canvas size (recreated on resize). Color is single-sample + sampleable;
    // the MSAA companion resolves into it so sampled output is already resolved.
    function gpuCreateTarget(id, reqW, reqH, withDepth) {
      const width = reqW > 0 ? reqW : gpuCanvas.width;
      const height = reqH > 0 ? reqH : gpuCanvas.height;
      const msaa = gpuDevice.createTexture({
        size: [width, height], format: gpuFormat, sampleCount: GPU_MSAA,
        usage: GPUTextureUsage.RENDER_ATTACHMENT,
      });
      const color = gpuDevice.createTexture({
        size: [width, height], format: gpuFormat, sampleCount: 1,
        usage: GPUTextureUsage.RENDER_ATTACHMENT | GPUTextureUsage.TEXTURE_BINDING,
      });
      const depth = withDepth ? gpuDevice.createTexture({
        size: [width, height], format: 'depth24plus', sampleCount: GPU_MSAA,
        usage: GPUTextureUsage.RENDER_ATTACHMENT,
      }) : null;
      gpuTargets.set(id, {
        msaa, color, depth,
        msaaView: msaa.createView(), colorView: color.createView(),
        depthView: depth ? depth.createView() : null,
        reqW, reqH, matchCanvas: (reqW === 0 || reqH === 0), withDepth,
      });
    }

    // Begin a render pass into `targetId` (0 = swapchain). Every pass renders
    // 4x MSAA and resolves — into the canvas for the swapchain, or into a
    // target's sampleable single-sample color texture otherwise. Depth is
    // attached only when requested AND available. Returns 0 or <0.
    function gpuOpenPass(targetId, r, g, b, withDepth) {
      let colorView, resolveView, depthView;
      if (targetId === 0) {
        colorView = gpuMsaaTexture.createView();
        resolveView = gpuContext.getCurrentTexture().createView();
        depthView = withDepth ? gpuDepthTexture.createView() : null;
      } else {
        const t = gpuTargets.get(targetId);
        if (!t) return ANSWER.INVALID;
        colorView = t.msaaView;
        resolveView = t.colorView;
        depthView = (withDepth && t.depthView) ? t.depthView : null;
      }
      gpuPass = gpuEncoder.beginRenderPass({
        colorAttachments: [{
          view: colorView, resolveTarget: resolveView,
          loadOp: 'clear', storeOp: 'store', clearValue: { r: r, g: g, b: b, a: 1.0 },
        }],
        depthStencilAttachment: depthView ? {
          view: depthView, depthLoadOp: 'clear', depthStoreOp: 'store', depthClearValue: 1.0,
        } : undefined,
      });
      return 0;
    }

    const webgpuShim = {
      ...displaySurfaceShim,
      // Initialize WebGPU device and context. Returns 0 on success, <0 on error.
      // Synchronous kick-off: starts the async init and returns PENDING (1).
      // The module MUST poll `host_gpu_raster_poll_init` until it returns READY (0)
      // or an error (<0) before calling any other host_gpu_raster_* function — a
      // Wasm import cannot await, so this can't return the real device status
      // inline. Idempotent: a second call while pending just returns PENDING.
      host_gpu_raster_init: () => {
        if (gpuInitialized) return GPU_INIT_READY;
        if (gpuInitStatus === GPU_INIT_PENDING) return GPU_INIT_PENDING;
        if (!navigator.gpu) {
          console.error('[webgpu] WebGPU not supported');
          console.error('[webgpu] isSecureContext:', window.isSecureContext);
          console.error('[webgpu] protocol:', window.location.protocol);
          console.error('[webgpu] userAgent:', navigator.userAgent);
          gpuInitStatus = ANSWER.UNKNOWN_OP;
          return ANSWER.UNKNOWN_OP;
        }
        gpuInitStatus = GPU_INIT_PENDING;
        gpuDisplay = sinkDisplay();
        awaitEntry(gpuRasterWait);
        (async () => {
        try {
          // The shared device, not one of its own: a compute output can only
          // be bound as raster geometry if both surfaces are on one device.
          gpuService.ensure();
          while (gpuService.status === GPU_INIT_PENDING) {
            await new Promise((r) => setTimeout(r, 4));
          }
          if (!gpuService.device) {
            gpuInitStatus = gpuService.status < 0 ? gpuService.status : ANSWER.NO_DEVICE;
            return;
          }
          gpuDevice = gpuService.device;
          if (!gpuLostHooked) {
            gpuLostHooked = true;
            // Everything here was made from the device that ended, and none
            // of it may reach its successor. The module sees NOT_STARTED and
            // initialises again; until the app sends its pipelines, targets
            // and geometry again, commands naming them are refused.
            gpuService.onLost.push(() => {
              settleEntry(gpuRasterWait);
              gpuInitialized = false;
              gpuDevice = null;
              gpuInitStatus = GPU_INIT_NOT_STARTED;
              gpuPipelines.clear();
              gpuSlots.clear();
              gpuTargets.clear();
              gpuEncoder = null;
              gpuPass = null;
              gpuMsaaTexture = null;
              gpuDepthTexture = null;
              gpuLinearSampler = null;
              gpuAnyDepth = false;
            });
          }

          gpuCanvas = (gpuDisplay.container && gpuDisplay.container.querySelector('canvas'))
            || displayCanvas(gpuDisplay, gpuWidth || 800, gpuHeight || 600, 'webgpu');
          mountCanvas(gpuDisplay, gpuCanvas);
          gpuCanvas.width = gpuWidth || 800;
          gpuCanvas.height = gpuHeight || 600;

          gpuContext = gpuCanvas.getContext('webgpu');
          gpuFormat = navigator.gpu.getPreferredCanvasFormat();
          gpuContext.configure({
            device: gpuDevice,
            format: gpuFormat,
            alphaMode: gpuDisplay.over ? 'premultiplied' : 'opaque',
          });

          // Depth texture is created eagerly; whether a frame attaches it is
          // decided by the app's pipeline descriptor (depth flag).
          gpuMsaaTexture = gpuDevice.createTexture({
            size: [gpuCanvas.width, gpuCanvas.height],
            format: gpuFormat,
            sampleCount: GPU_MSAA,
            usage: GPUTextureUsage.RENDER_ATTACHMENT,
          });
          gpuDepthTexture = gpuDevice.createTexture({
            size: [gpuCanvas.width, gpuCanvas.height],
            format: 'depth24plus',
            sampleCount: GPU_MSAA,
            usage: GPUTextureUsage.RENDER_ATTACHMENT,
          });
          // One shared linear/clamp sampler for texture-sampling pipelines
          // (offscreen render targets read by post-process / reflection passes).
          gpuLinearSampler = gpuDevice.createSampler({
            magFilter: 'linear', minFilter: 'linear',
            addressModeU: 'clamp-to-edge', addressModeV: 'clamp-to-edge',
          });

          // No pipeline yet: it arrives from the app via host_gpu_raster_pipeline.
          gpuInitialized = true;
          gpuInitStatus = GPU_INIT_READY;
          console.log('[webgpu] Initialized', gpuCanvas.width, 'x', gpuCanvas.height);
        } catch (err) {
          console.error('[webgpu] Init failed:', err.message);
          gpuInitStatus = ANSWER.IO_FAILED;
        } finally {
          settleEntry(gpuRasterWait);
        }
        })();
        return GPU_INIT_PENDING;
      },

      // Create/replace render pipeline `id` from the app's descriptor blob
      // (little-endian; layout documented in gpu.rs):
      //   vertex_stride u32, attr_count u32,
      //   attrs: attr_count × { format u32, offset u32, location u32 },
      //   uniform_size u32,
      //   flags u32 (bit0 depth test, bit1 cull back, bit2 line-list,
      //              bit3 suppress depth write),
      //   shader_format u32, shader_len u32, shader bytes.
      host_gpu_raster_pipeline: (id, descPtr, descLen) => {
        if (!gpuInitialized || !gpuDevice) return ANSWER.NO_DEVICE;
        try {
          const view = new DataView(cbuf(), descPtr, descLen);
          let off = 0;
          const stride = view.getUint32(off, true); off += 4;
          const attrCount = view.getUint32(off, true); off += 4;
          if (attrCount > 16) return ANSWER.INVALID;
          const attributes = [];
          for (let i = 0; i < attrCount; i++) {
            const fmt = view.getUint32(off, true); off += 4;
            const attrOff = view.getUint32(off, true); off += 4;
            const loc = view.getUint32(off, true); off += 4;
            const format = GPU_ATTR_FORMATS[fmt];
            if (!format) return ANSWER.INVALID;
            attributes.push({ shaderLocation: loc, offset: attrOff, format });
          }
          const uniformSize = view.getUint32(off, true); off += 4;
          const flags = view.getUint32(off, true); off += 4;
          const shaderFormat = view.getUint32(off, true); off += 4;
          const shaderLen = view.getUint32(off, true); off += 4;
          if (off + shaderLen > descLen) return ANSWER.INVALID;
          // This driver consumes WGSL (format 0) only. SPIR-V (1) and native
          // blobs (2+) are for the Vulkan / bare-metal drivers.
          if (shaderFormat !== 0) {
            console.error('[webgpu] unsupported shader_format ' + shaderFormat + ' (WebGPU driver takes WGSL=0)');
            return ANSWER.WRONG_MODE;
          }
          const wgsl = new TextDecoder().decode(cview(descPtr + off, shaderLen));

          const wantDepth = (flags & 1) !== 0;
          const cullBack = (flags & 2) !== 0;
          const lineList = (flags & 4) !== 0;
          const noDepthWrite = (flags & 8) !== 0;
          const wantBlend = (flags & 16) !== 0;        // bit4: alpha-over blend
          const texCount = (flags >> 8) & 0xF;         // bits8-11: sampled textures

          const module = gpuDevice.createShaderModule({ code: wgsl });
          // Shader/pipeline validation is DEFERRED in WebGPU: creation returns
          // an object even when compilation failed, and the error only surfaces
          // when the pipeline is first used. Report compile diagnostics
          // explicitly so a broken app shader is visible at creation.
          module.getCompilationInfo().then((info) => {
            for (const m of info.messages) {
              const line = '[webgpu] shader ' + m.type + ' @' + m.lineNum + ':' + m.linePos + ' — ' + m.message;
              if (m.type === 'error') console.error(line); else console.warn(line);
            }
          });
          // Bind group layout: uniform at binding 0 (if any), then each sampled
          // texture unit i as texture@(1+2i) + sampler@(2+2i). A post/reflection
          // shader declares the matching bindings; a plain scene shader sets
          // texCount=0 and gets the original uniform-only layout.
          const bglEntries = [];
          if (uniformSize > 0) {
            bglEntries.push({
              binding: 0,
              visibility: GPUShaderStage.VERTEX | GPUShaderStage.FRAGMENT,
              buffer: { type: 'uniform' },
            });
          }
          for (let i = 0; i < texCount; i++) {
            bglEntries.push({
              binding: 1 + 2 * i,
              visibility: GPUShaderStage.FRAGMENT,
              texture: { sampleType: 'float', viewDimension: '2d' },
            });
            bglEntries.push({
              binding: 2 + 2 * i,
              visibility: GPUShaderStage.FRAGMENT,
              sampler: { type: 'filtering' },
            });
          }
          const bindGroupLayout = gpuDevice.createBindGroupLayout({ entries: bglEntries });
          const desc = {
            layout: gpuDevice.createPipelineLayout({ bindGroupLayouts: [bindGroupLayout] }),
            vertex: {
              module,
              entryPoint: 'vs_main',
              // A vertexless pipeline (attr_count 0, e.g. a fullscreen post pass
              // that derives position from @builtin(vertex_index)) declares no
              // vertex buffers.
              buffers: attributes.length > 0 ? [{ arrayStride: stride, attributes }] : [],
            },
            fragment: {
              module,
              entryPoint: 'fs_main',
              targets: [{
                format: gpuFormat,
                ...(wantBlend ? { blend: {
                  color: { srcFactor: 'src-alpha', dstFactor: 'one-minus-src-alpha', operation: 'add' },
                  alpha: { srcFactor: 'one', dstFactor: 'one-minus-src-alpha', operation: 'add' },
                } } : {}),
              }],
            },
            primitive: {
              topology: lineList ? 'line-list' : 'triangle-list',
              cullMode: cullBack ? 'back' : 'none',
              frontFace: 'ccw',
            },
            multisample: { count: GPU_MSAA },
          };
          if (wantDepth) {
            desc.depthStencil = {
              format: 'depth24plus',
              // Overlays test against the scene but must not occlude it —
              // lessEqual so coincident overlay geometry passes.
              depthWriteEnabled: !noDepthWrite,
              depthCompare: noDepthWrite ? 'less-equal' : 'less',
            };
          }
          const entry = {
            pipeline: gpuDevice.createRenderPipeline(desc),
            depth: wantDepth,
            stride,
            // Never destroy() a possibly in-flight resource — a prior frame's
            // submit may still reference the old pipeline's uniform buffer.
            // Replacing the map entry drops the JS references; WebGPU keeps
            // them alive until their GPU work completes.
            uniformBuffer: null,
            bindGroup: null,
            bindGroupLayout,
            uniformSize,
            texCount,
            // Sampled-texture views bound via host_gpu_raster_bind_texture,
            // one per declared unit; the bind group is (re)built once every
            // unit is filled (a post pass draws nothing until then).
            boundViews: new Array(texCount).fill(null),
          };
          if (uniformSize > 0) {
            entry.uniformBuffer = gpuDevice.createBuffer({
              size: uniformSize,
              usage: GPUBufferUsage.UNIFORM | GPUBufferUsage.COPY_DST,
            });
          }
          gpuRebuildBindGroup(entry);
          gpuPipelines.set(id, entry);
          gpuAnyDepth = [...gpuPipelines.values()].some((p) => p.depth);
          console.log('[webgpu] pipeline ' + id + ' created: stride=' + stride + ' attrs=' + attrCount +
            ' uniforms=' + uniformSize + 'B depth=' + wantDepth + ' cull=' + cullBack +
            (lineList ? ' lines' : '') + (noDepthWrite ? ' no-zwrite' : ''));
          return 0;
        } catch (e) {
          console.error('[webgpu] pipeline create failed:', e.message);
          return ANSWER.IO_FAILED;
        }
      },

      // Poll WebGPU init status: 0 = ready, 1 = pending, 2 = not started,
      // <0 = error (UNKNOWN_OP no WebGPU, NO_DEVICE no adapter, IO_FAILED init threw). The module
      // calls `host_gpu_raster_init` once, then polls this until it is not PENDING.
      host_gpu_raster_poll_init: () => {
        if (gpuInitStatus === GPU_INIT_PENDING) awaitEntry(gpuRasterWait);
        return gpuInitStatus;
      },

      // Streamed vertex upload into a buffer slot: BEGIN allocates a staging
      // buffer; CHUNK appends; when the accumulated bytes reach the declared
      // total, the staging buffer atomically becomes the slot's active
      // buffer. Draws keep using the slot's previous geometry until then.
      host_gpu_raster_vertices_begin: (slot, totalLen) => {
        if (!gpuInitialized || !gpuDevice) return ANSWER.NO_DEVICE;
        const s = gpuSlot(slot);
        if (totalLen === 0) {
          // Empty mesh: swap in immediately (no CHUNK will follow)
          s.vb = null;
          s.bytes = 0;
          s.pendingVB = null;
          return 0;
        }
        s.pendingVB = gpuDevice.createBuffer({
          size: totalLen,
          usage: GPUBufferUsage.VERTEX | GPUBufferUsage.COPY_DST,
        });
        s.pendingTotal = totalLen;
        s.pendingCursor = 0;
        return 0;
      },
      host_gpu_raster_vertices_chunk: (slot, ptr, byteLen) => {
        const s = gpuSlots.get(slot);
        if (!s || !s.pendingVB) return ANSWER.INVALID;
        if (s.pendingCursor + byteLen > s.pendingTotal) {
          console.error('[webgpu] vertices_chunk overflow: slot=' + slot + ' cursor=' + s.pendingCursor +
            ' len=' + byteLen + ' total=' + s.pendingTotal);
          return ANSWER.INVALID;
        }
        try {
          gpuDevice.queue.writeBuffer(s.pendingVB, s.pendingCursor, cview(ptr, byteLen));
        } catch (e) {
          // A driver error must never propagate into the kernel step loop.
          console.error('[webgpu] vertices_chunk failed: slot=' + slot + ' cursor=' + s.pendingCursor +
            ' len=' + byteLen + ' total=' + s.pendingTotal + ' — ' + e.message);
          s.pendingVB = null;
          return ANSWER.IO_FAILED;
        }
        s.pendingCursor += byteLen;
        if (s.pendingCursor >= s.pendingTotal) {
          // Swap in (drop the old reference — never destroy() an in-flight buffer)
          s.vb = s.pendingVB;
          s.bytes = s.pendingTotal;
          s.pendingVB = null;
          console.log('[webgpu] slot ' + slot + ' streamed upload complete: ' + s.bytes + ' bytes');
        }
        return 0;
      },

      // Single-shot vertex upload: replaces the slot's buffer. Layout is
      // opaque; vertex count derives at draw time from the pipeline's stride.
      host_gpu_raster_upload_vertices: (slot, ptr, byteLen) => {
        if (!gpuInitialized || !gpuDevice) return ANSWER.NO_DEVICE;
        try {
          const s = gpuSlot(slot);
          const data = cview(ptr, byteLen);
          // Replace, never destroy(): the old buffer may be in flight.
          s.vb = gpuDevice.createBuffer({
            size: byteLen,
            usage: GPUBufferUsage.VERTEX | GPUBufferUsage.COPY_DST,
          });
          gpuDevice.queue.writeBuffer(s.vb, 0, data);
          s.bytes = byteLen;
          return 0;
        } catch (e) {
          console.error('[webgpu] upload_vertices failed: slot=' + slot + ' len=' + byteLen + ' — ' + e.message);
          return ANSWER.IO_FAILED;
        }
      },

      // Upload index data (u32 indices) for a slot
      host_gpu_raster_upload_indices: (slot, ptr, byteLen) => {
        if (!gpuInitialized || !gpuDevice) return ANSWER.NO_DEVICE;
        try {
          const s = gpuSlot(slot);
          const data = cview(ptr, byteLen);
          // Replace, never destroy(): the old buffer may be in flight.
          s.ib = gpuDevice.createBuffer({
            size: byteLen,
            usage: GPUBufferUsage.INDEX | GPUBufferUsage.COPY_DST,
          });
          gpuDevice.queue.writeBuffer(s.ib, 0, data);
          s.indexCount = (byteLen / 4) | 0;
          return s.indexCount;
        } catch (e) {
          console.error('[webgpu] upload_indices failed: slot=' + slot + ' len=' + byteLen + ' — ' + e.message);
          return ANSWER.IO_FAILED;
        }
      },

      // Streamed index upload — same staging semantics as the vertex pair.
      host_gpu_raster_indices_begin: (slot, totalLen) => {
        if (!gpuInitialized || !gpuDevice) return ANSWER.NO_DEVICE;
        const s = gpuSlot(slot);
        if (totalLen === 0) {
          s.ib = null;
          s.indexCount = 0;
          s.pendingIB = null;
          return 0;
        }
        s.pendingIB = gpuDevice.createBuffer({
          size: totalLen,
          usage: GPUBufferUsage.INDEX | GPUBufferUsage.COPY_DST,
        });
        s.pendingITotal = totalLen;
        s.pendingICursor = 0;
        return 0;
      },
      host_gpu_raster_indices_chunk: (slot, ptr, byteLen) => {
        const s = gpuSlots.get(slot);
        if (!s || !s.pendingIB) return ANSWER.INVALID;
        if (s.pendingICursor + byteLen > s.pendingITotal) {
          console.error('[webgpu] indices_chunk overflow: slot=' + slot);
          return ANSWER.INVALID;
        }
        try {
          gpuDevice.queue.writeBuffer(s.pendingIB, s.pendingICursor, cview(ptr, byteLen));
        } catch (e) {
          console.error('[webgpu] indices_chunk failed: slot=' + slot + ' — ' + e.message);
          s.pendingIB = null;
          return ANSWER.IO_FAILED;
        }
        s.pendingICursor += byteLen;
        if (s.pendingICursor >= s.pendingITotal) {
          s.ib = s.pendingIB;
          s.indexCount = (s.pendingITotal / 4) | 0;
          s.pendingIB = null;
        }
        return 0;
      },

      // Write bytes verbatim into pipeline `id`'s uniform buffer. The layout
      // is a contract between the app's shader and the app's producer module.
      host_gpu_raster_set_uniforms: (id, ptr, byteLen) => {
        const p = gpuPipelines.get(id);
        if (!gpuInitialized || !gpuDevice || !p || !p.uniformBuffer) return ANSWER.INVALID;
        try {
          const data = cview(ptr, Math.min(byteLen, p.uniformBuffer.size));
          gpuDevice.queue.writeBuffer(p.uniformBuffer, 0, data);
          return 0;
        } catch (e) {
          console.error('[webgpu] set_uniforms failed: id=' + id + ' len=' + byteLen + ' — ' + e.message);
          return ANSWER.IO_FAILED;
        }
      },

      // Begin a frame (clear and start render pass). The depth attachment is
      // included when any registered pipeline declares depth — every pipeline
      // drawn in the pass must then declare a compatible depthStencil state
      // (that is the app's contract; overlays use the no-depth-write flag).
      host_gpu_raster_begin_frame: (r, g, b) => {
        if (!gpuInitialized || !gpuDevice || !gpuContext) {
          return ANSWER.NO_DEVICE;
        }
        if (gpuFrameSubmittedThisVsync) { awaitEntry(gpuVsyncWait); return ANSWER.RETRY; } // one frame per refresh
        gpuEncoder = gpuDevice.createCommandEncoder();
        // Single-pass form: one swapchain pass, depth iff any pipeline uses it.
        return gpuOpenPass(0, r, g, b, gpuAnyDepth && !!gpuDepthTexture);
      },

      // Create/replace offscreen render target `id` (id 0 is the swapchain and
      // is rejected). `flags` bit0 = allocate a depth attachment. w/h of 0 track
      // the canvas size. Device state — safe to call outside a frame.
      host_gpu_raster_target: (id, w, h, flags) => {
        if (!gpuInitialized || !gpuDevice) return ANSWER.NO_DEVICE;
        if (id === 0) return ANSWER.INVALID;
        try {
          gpuCreateTarget(id >>> 0, w >>> 0, h >>> 0, (flags & 1) !== 0);
          return 0;
        } catch (e) {
          console.error('[webgpu] target create failed: id=' + id + ' — ' + e.message);
          return ANSWER.IO_FAILED;
        }
      },

      // Begin a render pass into `targetId` (0 = swapchain) with a clear color.
      // `flags` bit0 = attach depth. The first begin_pass of a frame opens the
      // command encoder and takes the vsync gate (returns RETRY if a frame was
      // already submitted this refresh); a later begin_pass auto-ends the
      // previous pass. This is the multi-pass entry point; begin_frame is the
      // single-pass form. Both are ended by end_frame.
      host_gpu_raster_begin_pass: (targetId, r, g, b, flags) => {
        if (!gpuInitialized || !gpuDevice || !gpuContext) return ANSWER.NO_DEVICE;
        if (!gpuEncoder) {
          if (gpuFrameSubmittedThisVsync) { awaitEntry(gpuVsyncWait); return ANSWER.RETRY; }
          gpuEncoder = gpuDevice.createCommandEncoder();
        } else if (gpuPass) {
          gpuPass.end();
          gpuPass = null;
        }
        return gpuOpenPass(targetId >>> 0, r, g, b, (flags & 1) !== 0);
      },

      // Bind offscreen target `targetId`'s (resolved) color texture to sampled
      // unit `unit` of pipeline `pipelineId`. Rebuilds the pipeline's bind group;
      // the pipeline draws once all its declared units are bound. Device state.
      host_gpu_raster_bind_texture: (pipelineId, unit, targetId) => {
        const p = gpuPipelines.get(pipelineId);
        if (!p) return ANSWER.INVALID;
        if (unit >= p.texCount) return ANSWER.INVALID;
        const t = gpuTargets.get(targetId);
        if (!t) return ANSWER.INVALID;
        p.boundViews[unit] = t.colorView;
        try { gpuRebuildBindGroup(p); } catch (e) {
          console.error('[webgpu] bind_texture failed: ' + e.message); return ANSWER.IO_FAILED;
        }
        return 0;
      },

      // Draw a vertexless pipeline (fullscreen post/reflection pass): no vertex
      // buffer, `count` vertices from @builtin(vertex_index) — 3 for a
      // fullscreen triangle. Skips if the pipeline's textures are not all bound.
      host_gpu_raster_draw_fullscreen: (id, count) => {
        if (!gpuPass) return ANSWER.INVALID;
        const p = gpuPipelines.get(id);
        if (!p) return 0;
        if (p.texCount > 0 && !p.bindGroup) return 0; // textures not all bound yet
        gpuPass.setPipeline(p.pipeline);
        if (p.bindGroup) gpuPass.setBindGroup(0, p.bindGroup);
        gpuPass.draw(count);
        return 0;
      },

      // Draw buffer-slot geometry with pipeline `id`. Pipeline and bind group
      // are set per draw so multiple (pipeline, slot) pairs can render within
      // one frame (e.g. world mesh then highlight overlay).
      host_gpu_raster_draw: (id, slot) => {
        if (!gpuPass) return ANSWER.INVALID;
        const p = gpuPipelines.get(id);
        const s = gpuSlots.get(slot);
        if (!p || !s || !s.vb || !s.bytes) return 0; // nothing to draw yet
        gpuPass.setPipeline(p.pipeline);
        if (p.bindGroup) gpuPass.setBindGroup(0, p.bindGroup);
        gpuPass.setVertexBuffer(0, s.vb);
        if (s.ib && s.indexCount > 0) {
          gpuPass.setIndexBuffer(s.ib, 'uint32');
          gpuPass.drawIndexed(s.indexCount);
        } else {
          const count = (s.bytes / p.stride) | 0;
          if (count > 0) gpuPass.draw(count);
        }
        return 0;
      },

      // End frame and present. Ends the open pass (if any) and submits the whole
      // encoder — so a multi-pass frame (scene target → post to swapchain)
      // presents all its passes in one submit.
      host_gpu_raster_end_frame: () => {
        if (!gpuDevice || !gpuEncoder) {
          return ANSWER.NO_DEVICE;
        }
        if (gpuPass) { gpuPass.end(); gpuPass = null; }
        gpuDevice.queue.submit([gpuEncoder.finish()]);
        gpuEncoder = null;
        gpuFrameSubmitted();
        return 0;
      },
    };


    // ── Generic GPU backend (host_gpu_service_*) ─────────────────────
    //
    // The device half of the GPU contract, and only that. Every rule — handle
    // validity, view bounds, alignment, usage, rights, sealing, residency,
    // fence order, output commit, epochs — is enforced by the shared cores on
    // the wasm side before a single call reaches here. What arrives is
    // already-proved work addressed by table slot, so this shim validates
    // nothing and decides nothing.
    //
    // That is why it is short. A backend that re-checked the contract would be
    // a second implementation of it, and the two would disagree.
    //
    // A page may have several providers, each with a client of its own. They
    // share the device and nothing made on it: slots, tickets and leases are
    // numbered by the provider, so two count alike, and each finds only its
    // own here.
    const services = new Map(); // by the provider's kernel index
    function newService() {
      return {
        buffers: new Map(),   // slot -> GPUBuffer
        textures: new Map(),  // slot -> { texture, format, bpp, width, height, layers, is3d, mips }
        samplers: new Map(),  // slot -> GPUSampler
        // Depth attachments of the baseline pass are pass-local: nothing
        // outside a pass names, binds, copies or reads one back, so they are
        // kept here by extent and reused rather than allocated per pass.
        depths: new Map(),    // "w,h" -> GPUTexture
        modules: new Map(),   // slot -> { module, entry }
        pipelines: new Map(), // slot -> { pipeline | null, state, raster, stencilRef }
        tickets: new Map(),   // ticket -> { state }
        reads: new Map(),     // ticket -> { staging, span, start, end, parts, state }
        // Frames forwarded to the page's display sink, by lease ("lo:hi" of
        // the video_scanout lease token): the resource slot the lease stands
        // for, and where in it the frame is, by the byte offset in a buffer
        // or the level and layer of a texture. A slot that holds neither is of
        // a frame nothing can show. Lodged by the provider when it forwards a
        // frame and removed when the sink's outcome has come back, so a sink
        // resolves a lease only while the provider is holding the storage
        // for it.
        leases: new Map(),    // "lo:hi" -> { slot, offset, mip, layer }
      };
    }
    // The service of the provider whose binding is running.
    function svc() {
      const who = callerModule;
      if (!services.has(who)) services.set(who, newService());
      return services.get(who);
    }
    // The service of the provider a frame names, by its kernel index + 1. A
    // frame that names none (0) is of the page's one provider, and of nobody
    // where there are more.
    function svcOf(provider) {
      if (provider) return services.get(provider - 1);
      return services.size === 1 ? services.values().next().value : undefined;
    }
    // 0 pending, 1 done, <0 failed — the same three answers everywhere here,
    // so a poller has one thing to understand.
    //
    // A promise settles into the entry object it was started for, never into
    // the map by key: slots and tickets are reused, across epochs as well as
    // within one, and a late settlement must not land on the slot's next
    // occupant.
    const SVC_PENDING = 0, SVC_DONE = 1;

    // The hand-off's numbers and the contract's, as literals: JavaScript
    // cannot include Rust. Each is held equal to
    // crates/fluxor-abi/src/wire/gpu_exec_wire.rs or
    // crates/fluxor-abi/src/contracts/gpu.rs by
    // tests/harness/tests/gpu_backend_wire.rs.
    const EXEC_BIND_BUFFER = 0, EXEC_BIND_TEXTURE = 1, EXEC_BIND_STORAGE_TEXTURE = 2, EXEC_BIND_SAMPLER = 3;
    const EXEC_BIND_LEN = 24, EXEC_STREAM_LEN = 20, EXEC_COLOUR_LEN = 60, EXEC_DEPTH_LEN = 32;
    const EXEC_NO_SLOT = 0xFFFF;
    const FMT_SAMPLE = 1, FMT_FILTER = 2, FMT_RENDER = 4, FMT_BLEND = 8, FMT_STORAGE = 16, FMT_COPY = 128;
    const FACT_FORMATS = 104, FACT_LEN = 200;
    const SVC_SFRB = FMT_SAMPLE | FMT_FILTER | FMT_RENDER | FMT_BLEND;
    const SVC_SR = FMT_SAMPLE | FMT_RENDER;
    // FORMAT_* -> [WebGPU name, FMT_* facts, bytes per texel in a buffer
    // copy]. The facts are what WebGPU guarantees of the format on every
    // device without an optional feature, so they need no adapter query; a
    // format absent here is absent from the capability record. Bytes per
    // texel of zero: the format has no buffer layout a readback can use.
    const SVC_FORMATS = {
      1: ['rgba8unorm', SVC_SFRB | FMT_STORAGE | FMT_COPY, 4],
      2: ['rgba8unorm-srgb', SVC_SFRB | FMT_COPY, 4],
      3: ['bgra8unorm', SVC_SFRB | FMT_COPY, 4],
      4: ['bgra8unorm-srgb', SVC_SFRB | FMT_COPY, 4],
      5: ['depth32float', SVC_SR, 4],
      6: ['r32uint', SVC_SR | FMT_STORAGE | FMT_COPY, 4],
      7: ['r8unorm', SVC_SFRB | FMT_COPY, 1],
      8: ['r8snorm', FMT_SAMPLE | FMT_FILTER | FMT_COPY, 1],
      9: ['r8uint', SVC_SR | FMT_COPY, 1],
      10: ['r8sint', SVC_SR | FMT_COPY, 1],
      11: ['r16uint', SVC_SR | FMT_COPY, 2],
      12: ['r16sint', SVC_SR | FMT_COPY, 2],
      13: ['r16float', SVC_SFRB | FMT_COPY, 2],
      14: ['rg8unorm', SVC_SFRB | FMT_COPY, 2],
      15: ['rg8snorm', FMT_SAMPLE | FMT_FILTER | FMT_COPY, 2],
      16: ['rg8uint', SVC_SR | FMT_COPY, 2],
      17: ['rg8sint', SVC_SR | FMT_COPY, 2],
      18: ['r32sint', SVC_SR | FMT_STORAGE | FMT_COPY, 4],
      19: ['r32float', SVC_SR | FMT_STORAGE | FMT_COPY, 4],
      20: ['rg16uint', SVC_SR | FMT_COPY, 4],
      21: ['rg16sint', SVC_SR | FMT_COPY, 4],
      22: ['rg16float', SVC_SFRB | FMT_COPY, 4],
      23: ['rgba8snorm', FMT_SAMPLE | FMT_FILTER | FMT_STORAGE | FMT_COPY, 4],
      24: ['rgba8uint', SVC_SR | FMT_STORAGE | FMT_COPY, 4],
      25: ['rgba8sint', SVC_SR | FMT_STORAGE | FMT_COPY, 4],
      26: ['rgb10a2unorm', SVC_SFRB | FMT_COPY, 4],
      27: ['rg11b10ufloat', FMT_SAMPLE | FMT_FILTER | FMT_COPY, 4],
      28: ['rg32uint', SVC_SR | FMT_STORAGE | FMT_COPY, 8],
      29: ['rg32sint', SVC_SR | FMT_STORAGE | FMT_COPY, 8],
      30: ['rg32float', SVC_SR | FMT_STORAGE | FMT_COPY, 8],
      31: ['rgba16uint', SVC_SR | FMT_STORAGE | FMT_COPY, 8],
      32: ['rgba16sint', SVC_SR | FMT_STORAGE | FMT_COPY, 8],
      33: ['rgba16float', SVC_SFRB | FMT_STORAGE | FMT_COPY, 8],
      34: ['rgba32uint', SVC_SR | FMT_STORAGE | FMT_COPY, 16],
      35: ['rgba32sint', SVC_SR | FMT_STORAGE | FMT_COPY, 16],
      36: ['rgba32float', SVC_SR | FMT_STORAGE | FMT_COPY, 16],
      37: ['depth16unorm', SVC_SR | FMT_COPY, 2],
      38: ['depth24plus', SVC_SR, 0],
      39: ['depth24plus-stencil8', SVC_SR, 0],
      41: ['stencil8', SVC_SR, 1],
    };
    const svcFormatName = (id) => (SVC_FORMATS[id >>> 0] || [])[0];
    // TEXTURE_DIM_* -> view dimension.
    const SVC_VIEW_DIMS = ['2d', '2d-array', 'cube', 'cube-array', '3d'];
    // INDEX_* -> index format; INDEX_NONE has none.
    const SVC_INDEX = [undefined, 'uint16', 'uint32'];
    // DEPTH_* / COMPARE_*.
    const SVC_COMPARE = ['always', 'less', 'less-equal', 'greater', 'greater-equal', 'equal', 'not-equal', 'never'];
    // LOAD_* and STORE_*.
    const SVC_LOAD = ['load', 'clear'], SVC_STORE = ['store', 'discard'];

    // ASPECT_COLOUR = 1, ASPECT_DEPTH = 2, ASPECT_STENCIL = 4. A view or copy
    // naming one aspect of a depth-stencil format names only that aspect.
    function svcAspect(bits) {
      return bits === 2 ? 'depth-only' : bits === 4 ? 'stencil-only' : 'all';
    }

    // A texture view of the shape the hand-off carries at `at`:
    // [base_mip u8][mip_count u8][dimension u8][aspect u8][base_layer u32]
    // [layer_count u32][format u32].
    function svcView(t, dv, at) {
      return t.texture.createView({
        format: svcFormatName(dv.getUint32(at + 12, true)),
        dimension: SVC_VIEW_DIMS[dv.getUint8(at + 2)],
        aspect: svcAspect(dv.getUint8(at + 3)),
        baseMipLevel: dv.getUint8(at),
        mipLevelCount: dv.getUint8(at + 1),
        baseArrayLayer: dv.getUint32(at + 4, true),
        arrayLayerCount: dv.getUint32(at + 8, true),
      });
    }

    // `n` binding entries from `off`: [binding u32][slot u16][kind u8][pad u8]
    // [body 16], typed by `kind`. A buffer range arrives final — any dynamic
    // offset is already in it — so every bind group here is static.
    function svcBindings(dv, off, n) {
      const entries = [];
      for (let i = 0; i < n; i++, off += EXEC_BIND_LEN) {
        const binding = dv.getUint32(off, true);
        const slot = dv.getUint16(off + 4, true);
        const kind = dv.getUint8(off + 6);
        if (kind === EXEC_BIND_BUFFER) {
          const b = svc().buffers.get(slot);
          if (!b) throw new Error('unknown buffer slot ' + slot);
          entries.push({ binding, resource: {
            buffer: b,
            offset: Number(dv.getBigUint64(off + 8, true)),
            size: Number(dv.getBigUint64(off + 16, true)),
          } });
        } else if (kind === EXEC_BIND_TEXTURE || kind === EXEC_BIND_STORAGE_TEXTURE) {
          const t = svc().textures.get(slot);
          if (!t) throw new Error('unknown texture slot ' + slot);
          entries.push({ binding, resource: svcView(t, dv, off + 8) });
        } else if (kind === EXEC_BIND_SAMPLER) {
          const s = svc().samplers.get(slot);
          if (!s) throw new Error('unknown sampler slot ' + slot);
          entries.push({ binding, resource: s });
        } else {
          throw new Error('bad binding kind ' + kind);
        }
      }
      return { entries, off };
    }

    // The bound item's header and bindings — [pipeline u16][bind_count u16]
    // [bindings…] — set on `pass`. A program declaring no bindings has no
    // group 0, and asking for its layout is itself an error rather than a
    // no-op, so an empty binding list sets no group.
    function svcBind(d, dv, off, pass) {
      const pipeSlot = dv.getUint16(off, true);
      const nbind = dv.getUint16(off + 2, true);
      const { entries, off: next } = svcBindings(dv, off + 4, nbind);
      const pe = svc().pipelines.get(pipeSlot);
      if (!pe || !pe.pipeline) throw new Error('pipeline ' + pipeSlot + ' not ready');
      pass.setPipeline(pe.pipeline);
      if (pe.raster && pe.stencilRef !== undefined) pass.setStencilReference(pe.stencilRef);
      if (entries.length) {
        pass.setBindGroup(0, d.createBindGroup({ layout: pe.pipeline.getBindGroupLayout(0), entries }));
      }
      return next;
    }

    // One stream cell: [slot u16][pad u16][offset u64][size u64].
    function svcStream(dv, at) {
      return {
        slot: dv.getUint16(at, true),
        offset: Number(dv.getBigUint64(at + 4, true)),
        size: Number(dv.getBigUint64(at + 12, true)),
      };
    }

    // A draw's streams — [index_format u8][vb_count u8][pad u16][vertex
    // stream × vb_count][index stream] — set on `pass`. Vertex stream `i`
    // binds at slot `i`. Answers the index format and the offset after them.
    function svcStreams(dv, off, pass) {
      const indexFormat = SVC_INDEX[dv.getUint8(off)];
      const vbCount = dv.getUint8(off + 1);
      let at = off + 4;
      for (let i = 0; i < vbCount; i++, at += EXEC_STREAM_LEN) {
        const s = svcStream(dv, at);
        const b = svc().buffers.get(s.slot);
        if (!b) throw new Error('unknown vertex slot ' + s.slot);
        pass.setVertexBuffer(i, b, s.offset, s.size);
      }
      const ix = svcStream(dv, at);
      if (indexFormat) {
        const ib = svc().buffers.get(ix.slot);
        if (!ib) throw new Error('unknown index slot ' + ix.slot);
        pass.setIndexBuffer(ib, indexFormat, ix.offset, ix.size);
      }
      return { indexed: !!indexFormat, off: at + EXEC_STREAM_LEN };
    }

    // One side of a texture copy: a buffer layout or a texture location.
    function svcCopySide(dv, at, texture) {
      const slot = dv.getUint16(at, true);
      if (texture) {
        const t = svc().textures.get(slot);
        if (!t) throw new Error('unknown copy texture ' + slot);
        return {
          texture: t.texture,
          aspect: svcAspect(dv.getUint8(at + 2)),
          mipLevel: dv.getUint32(at + 4, true),
          origin: {
            x: dv.getUint32(at + 8, true),
            y: dv.getUint32(at + 12, true),
            z: dv.getUint32(at + 16, true),
          },
        };
      }
      const b = svc().buffers.get(slot);
      if (!b) throw new Error('unknown copy buffer ' + slot);
      // Zero leaves a field unstated: a single row needs no pitch and a
      // single image no image height.
      const bytesPerRow = dv.getUint32(at + 12, true);
      const rowsPerImage = dv.getUint32(at + 16, true);
      return {
        buffer: b,
        offset: Number(dv.getBigUint64(at + 4, true)),
        bytesPerRow: bytesPerRow || undefined,
        rowsPerImage: rowsPerImage || undefined,
      };
    }

    // End everything one provider has: the device it was made on is gone, the
    // provider starts afresh, or the provider itself is gone. Nothing of it
    // is found under a slot again, and what holds memory gives it up now;
    // work already submitted runs to its end all the same.
    function svcReset(s) {
      const held = [...s.buffers.values(), ...s.depths.values()];
      for (const t of s.textures.values()) held.push(t.texture);
      for (const r of s.reads.values()) held.push(r.staging);
      for (const map of Object.values(s)) map.clear();
      for (const each of held) {
        try { each.destroy(); } catch (e) { /* already gone with its device */ }
      }
    }
    gpuService.onLost.push(() => { for (const s of services.values()) svcReset(s); });

    // The depth attachment of the baseline pass for texture `t`, by its extent.
    const svcDepthKey = (t) => t.width + ',' + t.height;

    // Give up the texture in `slot`, and with the last one of its extent the
    // depth attachment kept for them. The client's budget counts textures and
    // not these, so none outlasts what it is counted by.
    function svcDropTexture(slot) {
      const { textures, depths } = svc();
      const t = textures.get(slot);
      if (!t) return;
      t.texture.destroy();
      textures.delete(slot);
      const key = svcDepthKey(t), depth = depths.get(key);
      if (!depth || [...textures.values()].some((o) => svcDepthKey(o) === key)) return;
      depth.destroy();
      depths.delete(key);
    }

    // A staging buffer that will never be read is released now rather than
    // left mapped until the device ends.
    function svcDropRead(key, entry) {
      svc().reads.delete(key);
      try { entry.staging.destroy(); } catch (e) { /* already gone with its device */ }
    }

    const gpuServiceShim = {
      host_gpu_service_init: () => {
        const status = gpuService.ensure();
        // Woken when the page has a device, and when it loses it: one that
        // finds a device open has only the second to wait for.
        if (status === GPU_INIT_PENDING || status === GPU_INIT_READY) awaitEntry(gpuService);
        // A failure to open one is told once: the provider asks again when it
        // has waited, and that is another attempt. A browser with no WebGPU
        // stays without.
        if (status === ANSWER.IO_FAILED) gpuService.status = GPU_INIT_NOT_STARTED;
        return status;
      },

      // Report the adapter's own limits. Read off the device rather than
      // assumed from the backend's name: what the provider advertises is what
      // this call answers, and nothing else.
      host_gpu_service_facts: (outPtr) => {
        const d = gpuService.device;
        if (!d) return ANSWER.NO_DEVICE;
        const l = d.limits;
        const dv = new DataView(cbuf(), outPtr, FACT_LEN);
        const align = Math.max(
          l.minStorageBufferOffsetAlignment || 256,
          l.minUniformBufferOffsetAlignment || 256);
        dv.setUint32(0, align, true);
        dv.setUint32(4, l.maxBindingsPerBindGroup || 8, true);
        dv.setUint32(8, l.maxComputeWorkgroupSizeX || 64, true);
        dv.setUint32(12, l.maxComputeWorkgroupSizeY || 1, true);
        dv.setUint32(16, l.maxComputeWorkgroupSizeZ || 1, true);
        dv.setUint32(20, l.maxComputeInvocationsPerWorkgroup || 64, true);
        dv.setUint32(24, l.maxComputeWorkgroupsPerDimension || 65535, true);
        let flags = 0;
        if (d.features && d.features.has('shader-f16')) flags |= 1;
        // Bit 1 is unassigned: no provider here implements timestamp queries,
        // so the adapter's support for them has no reader.
        if (d.features && d.features.has('indirect-first-instance')) flags |= 4;
        dv.setUint32(28, flags, true);
        const maxBuf = Math.min(
          Number(l.maxBufferSize || 0x10000000),
          Number(l.maxStorageBufferBindingSize || 0x8000000));
        dv.setBigUint64(32, BigInt(maxBuf), true);
        // WebGPU's guaranteed minimum where the device reports nothing.
        dv.setUint32(40, l.maxTextureDimension2D || 8192, true);
        dv.setUint32(44, l.maxTextureDimension3D || 2048, true);
        dv.setUint32(48, l.maxTextureArrayLayers || 256, true);
        dv.setUint32(52, l.maxVertexBuffers || 8, true);
        dv.setUint32(56, l.maxVertexAttributes || 16, true);
        dv.setUint32(60, l.maxVertexBufferArrayStride || 2048, true);
        dv.setUint32(64, l.maxColorAttachments || 8, true);
        dv.setUint32(68, l.maxStorageBuffersPerShaderStage || 8, true);
        dv.setUint32(72, l.maxUniformBuffersPerShaderStage || 12, true);
        dv.setUint32(76, l.maxStorageTexturesPerShaderStage || 4, true);
        dv.setUint32(80, l.maxSampledTexturesPerShaderStage || 16, true);
        dv.setUint32(84, l.maxSamplersPerShaderStage || 16, true);
        dv.setUint32(88, l.maxComputeWorkgroupStorageSize || 16384, true);
        dv.setUint32(92, l.minStorageBufferOffsetAlignment || 256, true);
        dv.setUint32(96, l.minUniformBufferOffsetAlignment || 256, true);
        dv.setUint32(100, Math.min(Number(l.maxUniformBufferBindingSize || 65536), 0xFFFFFFFF), true);
        for (let id = 0; FACT_FORMATS + id < FACT_LEN; id++) {
          const f = SVC_FORMATS[id];
          dv.setUint8(FACT_FORMATS + id, f ? f[1] : 0);
        }
        return 0;
      },

      host_gpu_service_create_buffer: (slot, size, usage) => {
        const d = gpuService.device;
        if (!d) return ANSWER.NO_DEVICE;
        try {
          let u = GPUBufferUsage.COPY_DST;
          if (usage & 1) u |= GPUBufferUsage.STORAGE;
          if (usage & 2) u |= GPUBufferUsage.UNIFORM;
          if (usage & 4) u |= GPUBufferUsage.VERTEX;
          if (usage & 8) u |= GPUBufferUsage.INDEX;
          if (usage & 16) u |= GPUBufferUsage.INDIRECT;
          // MAP_READ is deliberately not set. WebGPU admits it only
          // alongside COPY_DST and nothing else, so a buffer declared
          // readable AND storage — the ordinary shape for a compute output
          // — would be refused outright. Readback copies through a staging
          // buffer instead, which is what host_gpu_service_readback does
          // and what the native provider does for the same reason.
          if (usage & (32 | 128)) u |= GPUBufferUsage.COPY_SRC;
          const existing = svc().buffers.get(slot >>> 0);
          if (existing) existing.destroy();
          // WebGPU copies whole words, so a buffer that ends inside one could
          // not be read back to its end.
          const words = Math.max(Math.ceil((size >>> 0) / 4), 1);
          svc().buffers.set(slot >>> 0, d.createBuffer({ size: words * 4, usage: u }));
          return 0;
        } catch (e) { console.error('[gpu.service] buffer', slot, e.message); return ANSWER.IO_FAILED; }
      },

      // A texture is a texture: a buffer can be neither a render attachment
      // nor sampled, so a resource of texture kind gets a GPUTexture.
      //
      // The descriptor is the contract's own OP_CREATE_TEXTURE payload —
      // [width u32][height u32][depth_or_layers u32][format u32][usage u32]
      // [rights u32][dimension u8][mip_levels u8][sample_count u8] — and the
      // format numbers are the contract's FORMAT_* enumeration, not WebGPU's
      // names: one allocation, so a consumer can target this backend and the
      // native one with the same request.
      host_gpu_service_create_texture: (slot, descPtr, descLen) => {
        const d = gpuService.device;
        if (!d) return ANSWER.NO_DEVICE;
        if (descLen < 27) return ANSWER.INVALID;
        const b = cview(descPtr, descLen);
        const dv = new DataView(b.buffer, b.byteOffset, descLen);
        const width = dv.getUint32(0, true), height = dv.getUint32(4, true);
        const layers = dv.getUint32(8, true), format = dv.getUint32(12, true);
        const usage = dv.getUint32(16, true);
        const is3d = dv.getUint8(24) === 4; // TEXTURE_DIM_3D
        const mips = dv.getUint8(25), samples = dv.getUint8(26);
        const f = SVC_FORMATS[format];
        // A format outside the contract's enumeration is refused with the
        // number rather than substituted: a target silently created in
        // another format draws the wrong colours and reads back wrong bytes.
        if (!f) { console.error('[gpu.service] texture', slot, 'bad format', format); return ANSWER.INVALID; }
        try {
          let u = 0;
          if (usage & 64) u |= GPUTextureUsage.COPY_DST;
          if (usage & 256) u |= GPUTextureUsage.TEXTURE_BINDING;
          if (usage & 512) u |= GPUTextureUsage.RENDER_ATTACHMENT;
          if (usage & 1) u |= GPUTextureUsage.STORAGE_BINDING;
          if (usage & (32 | 128)) u |= GPUTextureUsage.COPY_SRC;
          svcDropTexture(slot >>> 0);
          const texture = d.createTexture({
            size: { width, height, depthOrArrayLayers: layers },
            dimension: is3d ? '3d' : '2d',
            mipLevelCount: mips,
            sampleCount: samples,
            format: f[0], usage: u,
          });
          svc().textures.set(slot >>> 0, {
            texture, format: f[0], bpp: f[2], width, height, layers, is3d, mips,
          });
          return 0;
        } catch (e) { console.error('[gpu.service] texture', slot, e.message); return ANSWER.IO_FAILED; }
      },

      // A sampler, from the contract's own OP_CREATE_SAMPLER payload:
      // [min u8][mag u8][mip u8][compare u8][address u, v, w u8][max_aniso u8]
      // [lod_min f32][lod_max f32][rights u32]. COMPARE_NONE (0xFF) makes an
      // ordinary sampler.
      host_gpu_service_create_sampler: (slot, descPtr, descLen) => {
        const d = gpuService.device;
        if (!d) return ANSWER.NO_DEVICE;
        if (descLen < 16) return ANSWER.INVALID;
        const b = cview(descPtr, descLen);
        const dv = new DataView(b.buffer, b.byteOffset, descLen);
        const FILTER = ['nearest', 'linear'];
        const ADDRESS = ['clamp-to-edge', 'repeat', 'mirror-repeat'];
        const compare = dv.getUint8(3);
        try {
          svc().samplers.set(slot >>> 0, d.createSampler({
            minFilter: FILTER[dv.getUint8(0)],
            magFilter: FILTER[dv.getUint8(1)],
            mipmapFilter: FILTER[dv.getUint8(2)],
            compare: compare === 0xFF ? undefined : SVC_COMPARE[compare],
            addressModeU: ADDRESS[dv.getUint8(4)],
            addressModeV: ADDRESS[dv.getUint8(5)],
            addressModeW: ADDRESS[dv.getUint8(6)],
            maxAnisotropy: dv.getUint8(7),
            lodMinClamp: dv.getFloat32(8, true),
            lodMaxClamp: dv.getFloat32(12, true),
          }));
          return 0;
        } catch (e) { console.error('[gpu.service] sampler', slot, e.message); return ANSWER.IO_FAILED; }
      },

      host_gpu_service_destroy: (slot) => {
        const b = svc().buffers.get(slot >>> 0);
        if (b) { b.destroy(); svc().buffers.delete(slot >>> 0); }
        svcDropTexture(slot >>> 0);
        // A sampler has no destroy; dropping the last reference releases it.
        svc().samplers.delete(slot >>> 0);
        return 0;
      },

      // Write bytes at `offset` of a buffer, or of a texture in the packed
      // layout `host_gpu_service_readback` answers in. They are whole words of
      // the one and whole rows of the other: the contract core admits no
      // other upload.
      host_gpu_service_upload: (slot, offset, ptr, len) => {
        const d = gpuService.device;
        const b = svc().buffers.get(slot >>> 0);
        const t = svc().textures.get(slot >>> 0);
        if (!d || (!b && !t)) return ANSWER.BAD_HANDLE;
        offset = offset >>> 0;
        // Copied out of wasm memory: the queue must not hold a view onto a
        // heap the module can grow underneath it.
        const bytes = cview(ptr, len).slice();
        if (b) {
          d.queue.writeBuffer(b, offset, bytes);
          return 0;
        }
        if (!t.bpp) return ANSWER.INVALID;
        const end = offset + bytes.length;
        let logical = 0;
        for (let m = 0; m < t.mips; m++) {
          const w = Math.max(1, t.width >> m), h = Math.max(1, t.height >> m);
          const slices = t.is3d ? Math.max(1, t.layers >> m) : t.layers;
          const rowBytes = w * t.bpp;
          for (let z = 0; z < slices; z++, logical += rowBytes * h) {
            const y0 = Math.max(0, (offset - logical) / rowBytes);
            const y1 = Math.min(h, (end - logical) / rowBytes);
            if (y0 >= y1) continue;
            d.queue.writeTexture(
              { texture: t.texture, mipLevel: m, origin: { x: 0, y: y0, z } },
              bytes,
              { offset: logical + y0 * rowBytes - offset, bytesPerRow: rowBytes, rowsPerImage: y1 - y0 },
              { width: w, height: y1 - y0, depthOrArrayLayers: 1 });
          }
        }
        return 0;
      },

      host_gpu_service_program: (slot, srcPtr, srcLen, entryPtr, entryLen) => {
        const d = gpuService.device;
        if (!d) return ANSWER.NO_DEVICE;
        try {
          const code = cstr(srcPtr, srcLen);
          const entry = cstr(entryPtr, entryLen);
          svc().modules.set(slot >>> 0, { module: d.createShaderModule({ code }), entry });
          return 0;
        } catch (e) { console.error('[gpu.service] program', slot, e.message); return ANSWER.INVALID; }
      },

      // Compilation is asynchronous — a synchronous create stalls the whole
      // device timeline while the backend compiles, queueing every later
      // submit and map behind it. The provider polls; a dispatch against a
      // pipeline that is not ready is REFUSED by the contract core, never
      // skipped and reported as success.
      host_gpu_service_pipeline: (slot, programSlot) => {
        const d = gpuService.device;
        const m = svc().modules.get(programSlot >>> 0);
        if (!d || !m) return ANSWER.BAD_HANDLE;
        const key = slot >>> 0;
        const entry = { pipeline: null, state: SVC_PENDING };
        svc().pipelines.set(key, entry);
        awaitEntry(entry);
        d.createComputePipelineAsync({
          layout: 'auto',
          compute: { module: m.module, entryPoint: m.entry },
        }).then((pipeline) => {
          entry.pipeline = pipeline;
          entry.state = SVC_DONE;
          settleEntry(entry);
        }).catch((e) => {
          console.error('[gpu.service] pipeline', key, 'failed:', e.message);
          entry.state = ANSWER.IO_FAILED;
          settleEntry(entry);
        });
        return 0;
      },
      // A raster pipeline, from the contract's RasterState blob. The wire
      // decoded and validated it before it got here — formats allocated,
      // attributes inside the stride, no duplicate locations, depth state
      // consistent with its attachment, the extension block's lists and
      // counts — so this reads it and does not re-check it. A second
      // validator would be a second thing to get wrong.
      host_gpu_service_raster_pipeline: (slot, programSlot, statePtr, stateLen) => {
        const d = gpuService.device;
        const m = svc().modules.get(programSlot >>> 0);
        if (!d || !m) return ANSWER.BAD_HANDLE;
        const key = slot >>> 0;
        try {
          const b = cview(statePtr, stateLen);
          const dv = new DataView(b.buffer, b.byteOffset, stateLen);
          const VATTR = [undefined,
            'float32', 'float32x2', 'float32x3', 'float32x4', 'uint32', 'uint32x2', 'uint32x4',
            'unorm8x4', 'uint32x3', 'sint32', 'sint32x2', 'sint32x3', 'sint32x4', 'uint8x2',
            'uint8x4', 'sint8x2', 'sint8x4', 'unorm8x2', 'snorm8x2', 'snorm8x4', 'uint16x2',
            'uint16x4', 'sint16x2', 'sint16x4', 'unorm16x2', 'unorm16x4', 'snorm16x2',
            'snorm16x4', 'float16x2', 'float16x4', 'unorm10-10-10-2'];
          const FACTOR = ['zero', 'one', 'src', 'one-minus-src', 'src-alpha', 'one-minus-src-alpha',
            'dst', 'one-minus-dst', 'dst-alpha', 'one-minus-dst-alpha', 'src-alpha-saturated'];
          const OP = ['add', 'subtract', 'reverse-subtract', 'min', 'max'];
          const STENCIL_OP = ['keep', 'zero', 'replace', 'invert', 'increment-clamp',
            'decrement-clamp', 'increment-wrap', 'decrement-wrap'];
          const colour = svcFormatName(dv.getUint32(0, true));
          const depthFmt = svcFormatName(dv.getUint32(4, true));
          const stride = dv.getUint32(8, true);
          const topology = ['', 'triangle-list', 'triangle-strip', 'line-list', 'point-list', 'line-strip'][dv.getUint8(12)];
          const strip = topology === 'triangle-strip' || topology === 'line-strip';
          const cull = ['none', 'back', 'front'][dv.getUint8(13)];
          const front = dv.getUint8(14) === 1 ? 'cw' : 'ccw';
          const compare = SVC_COMPARE[dv.getUint8(16)];
          const depthWrite = dv.getUint8(17) === 1;
          const nattr = dv.getUint16(18, true);
          const extLen = dv.getUint32(20, true);
          const attributes = [];
          for (let i = 0; i < nattr; i++) {
            const at = 24 + i * 8;
            attributes.push({
              shaderLocation: dv.getUint16(at, true),
              format: VATTR[dv.getUint16(at + 2, true)],
              offset: dv.getUint32(at + 4, true),
            });
          }
          let targets, buffers, stripIndexFormat, depthStencil, stencilRef;
          if (extLen === 0) {
            // The baseline: one colour target blended by the head, one
            // stream of the head's stride. A pipeline with no attributes
            // declares no vertex buffer at all, rather than one of stride
            // zero, so a shader generating its own positions needs no dummy
            // geometry bound.
            const blend = dv.getUint8(15) === 1 ? {
              color: { srcFactor: 'src-alpha', dstFactor: 'one-minus-src-alpha', operation: 'add' },
              alpha: { srcFactor: 'one', dstFactor: 'one-minus-src-alpha', operation: 'add' },
            } : undefined;
            targets = [{ format: colour, blend }];
            buffers = attributes.length
              ? [{ arrayStride: stride, stepMode: 'vertex', attributes }] : [];
            // The baseline draw's indices are u32.
            stripIndexFormat = strip ? 'uint32' : undefined;
            depthStencil = depthFmt
              ? { format: depthFmt, depthWriteEnabled: depthWrite, depthCompare: compare }
              : undefined;
          } else {
            // The extension block: explicit targets, streams, bias, stencil.
            const e = 24 + nattr * 8;
            const ncol = dv.getUint8(e), nvb = dv.getUint8(e + 1);
            const flags = dv.getUint8(e + 4);
            targets = [];
            let at = e + 32;
            for (let i = 0; i < ncol; i++, at += 16) {
              const blend = dv.getUint8(at + 4) === 1 ? {
                color: { srcFactor: FACTOR[dv.getUint8(at + 8)], dstFactor: FACTOR[dv.getUint8(at + 9)], operation: OP[dv.getUint8(at + 10)] },
                alpha: { srcFactor: FACTOR[dv.getUint8(at + 12)], dstFactor: FACTOR[dv.getUint8(at + 13)], operation: OP[dv.getUint8(at + 14)] },
              } : undefined;
              // WRITE_* bits are WebGPU's colour-write bits, one for one.
              targets.push({ format: svcFormatName(dv.getUint32(at, true)), blend, writeMask: dv.getUint8(at + 5) });
            }
            if (nvb === 0) {
              buffers = attributes.length
                ? [{ arrayStride: stride, stepMode: 'vertex', attributes }] : [];
            } else {
              // Each buffer owns the next `attr_count` attributes, in order.
              buffers = [];
              let next = 0;
              for (let i = 0; i < nvb; i++, at += 8) {
                const n = dv.getUint8(at + 5);
                buffers.push({
                  arrayStride: dv.getUint32(at, true),
                  stepMode: dv.getUint8(at + 4) === 1 ? 'instance' : 'vertex',
                  attributes: attributes.slice(next, next + n),
                });
                next += n;
              }
            }
            stripIndexFormat = strip ? SVC_INDEX[dv.getUint8(e + 2)] : undefined;
            if (depthFmt) {
              depthStencil = {
                format: depthFmt, depthWriteEnabled: depthWrite, depthCompare: compare,
                depthBias: dv.getInt32(e + 8, true),
                depthBiasSlopeScale: dv.getFloat32(e + 12, true),
                depthBiasClamp: dv.getFloat32(e + 16, true),
              };
              if (flags & 0x2) { // RASTER_EXT_STENCIL
                const face = (o) => ({
                  compare: SVC_COMPARE[dv.getUint8(o)],
                  failOp: STENCIL_OP[dv.getUint8(o + 1)],
                  depthFailOp: STENCIL_OP[dv.getUint8(o + 2)],
                  passOp: STENCIL_OP[dv.getUint8(o + 3)],
                });
                depthStencil.stencilFront = face(e + 20);
                depthStencil.stencilBack = face(e + 24);
                depthStencil.stencilReadMask = dv.getUint8(e + 5);
                depthStencil.stencilWriteMask = dv.getUint8(e + 6);
                // The reference is pass state in WebGPU; every draw with
                // this pipeline sets it.
                stencilRef = dv.getUint8(e + 7);
              }
            }
          }
          const entry = { pipeline: null, state: SVC_PENDING, raster: true, stencilRef };
          svc().pipelines.set(key, entry);
          awaitEntry(entry);
          d.createRenderPipelineAsync({
            layout: 'auto',
            vertex: { module: m.module, entryPoint: m.entry, buffers },
            primitive: { topology, stripIndexFormat, cullMode: cull, frontFace: front },
            depthStencil,
            // The program envelope names one entry, the vertex stage's. A
            // raster module carries exactly one `@fragment` function, and an
            // absent entry point selects it, as on the native provider. A
            // depth-only pipeline has no colour target and no fragment stage.
            fragment: targets.length ? { module: m.module, targets: targets } : undefined,
          }).then((pipeline) => {
            entry.pipeline = pipeline;
            entry.state = SVC_DONE;
            settleEntry(entry);
          }).catch((e) => {
            console.error('[gpu.service] raster pipeline', key, 'failed:', e.message);
            entry.state = ANSWER.IO_FAILED;
            settleEntry(entry);
          });
          return 0;
        } catch (e) {
          console.error('[gpu.service] raster pipeline', key, e.message);
          return ANSWER.INVALID;
        }
      },
      host_gpu_service_poll_pipeline: (slot) => {
        const e = svc().pipelines.get(slot >>> 0);
        if (!e) return ANSWER.BAD_HANDLE;
        if (e.state === SVC_PENDING) awaitEntry(e);
        return e.state;
      },
      host_gpu_service_release_pipeline: (slot) => { svc().pipelines.delete(slot >>> 0); return 0; },
      host_gpu_service_release_program: (slot) => { svc().modules.delete(slot >>> 0); return 0; },

      // Record one already-validated item list into ONE command encoder and
      // submit it. Items of every class run in the order they arrive, so a
      // dispatch that writes indirect records or geometry precedes, within
      // the same submission, the draw that reads them; WebGPU orders the
      // passes of one encoder. Sub-opcodes and field offsets are pinned
      // against crates/fluxor-abi/src/wire/gpu_exec_wire.rs by
      // tests/harness/tests/gpu_backend_wire.rs.
      //
      // Validation errors the device raises while this list is recorded and
      // submitted are captured in an error scope and fail the ticket. An
      // uncaptured error followed by a completed fence would report work
      // that never ran.
      host_gpu_service_submit: (ticket, listPtr, listLen) => {
        const d = gpuService.device;
        if (!d) return ANSWER.NO_DEVICE;
        const view = cview(listPtr, listLen);
        const dv = new DataView(view.buffer, view.byteOffset, listLen);
        d.pushErrorScope('validation');
        let off = 0, pass = null;
        const close = () => { if (pass) { pass.end(); pass = null; } };
        const computePass = () => {
          if (pass && pass.__raster) throw new Error('compute inside a render pass');
          if (!pass) pass = enc.beginComputePass();
          return pass;
        };
        const rasterPass = () => {
          if (!pass || !pass.__raster) throw new Error('draw outside a render pass');
          return pass;
        };
        const enc = d.createCommandEncoder();
        try {
          while (off < listLen) {
            const op = dv.getUint8(off); off += 1;
            if (op === 0x01) { // DISPATCH
              const p = computePass();
              off = svcBind(d, dv, off, p);
              const gx = dv.getUint32(off, true);
              const gy = dv.getUint32(off + 4, true);
              const gz = dv.getUint32(off + 8, true);
              off += 12;
              p.dispatchWorkgroups(gx, gy, gz);
            } else if (op === 0x09) { // DISPATCH_INDIRECT
              const p = computePass();
              off = svcBind(d, dv, off, p);
              const args = svc().buffers.get(dv.getUint16(off, true));
              if (!args) throw new Error('unknown indirect slot');
              // The workgroup counts are read by the device from the buffer
              // itself — never mapped here to be looked at.
              p.dispatchWorkgroupsIndirect(args, Number(dv.getBigUint64(off + 4, true)));
              off += 12;
            } else if (op === 0x02) { // COPY
              const src = dv.getUint16(off, true); off += 2;
              const dst = dv.getUint16(off, true); off += 2;
              const so = Number(dv.getBigUint64(off, true)); off += 8;
              const dof = Number(dv.getBigUint64(off, true)); off += 8;
              const len = Number(dv.getBigUint64(off, true)); off += 8;
              // A copy is not a pass operation; close the open pass so the
              // encoder can take it, preserving the caller's item order.
              close();
              const s = svc().buffers.get(src), t = svc().buffers.get(dst);
              if (!s || !t) throw new Error('unknown copy slot');
              enc.copyBufferToBuffer(s, so, t, dof, len);
            } else if (op === 0x06 || op === 0x07 || op === 0x08) { // texture copies
              close();
              const src = svcCopySide(dv, off, op !== 0x06);
              const dst = svcCopySide(dv, off + 20, op !== 0x07);
              const size = {
                width: dv.getUint32(off + 40, true),
                height: dv.getUint32(off + 44, true),
                depthOrArrayLayers: dv.getUint32(off + 48, true),
              };
              off += 52;
              if (op === 0x06) enc.copyBufferToTexture(src, dst, size);
              else if (op === 0x07) enc.copyTextureToBuffer(src, dst, size);
              else enc.copyTextureToTexture(src, dst, size);
            } else if (op === 0x03) { // BEGIN_PASS
              const target = dv.getUint16(off, true); off += 2;
              const flags = dv.getUint32(off, true); off += 4;
              const clear = dv.getUint32(off, true); off += 4;
              close();
              const t = svc().textures.get(target);
              if (!t) throw new Error('unknown target slot ' + target);
              // One RGBA8 texel, low byte red — the order FORMAT_RGBA8_UNORM
              // names. No sRGB conversion here: the target format decides
              // that, and applying it twice washes the clear out.
              const ch = (sh) => ((clear >>> sh) & 0xFF) / 255;
              let depthAttachment;
              if (flags & 0x2) { // PASS_DEPTH
                const dk = svcDepthKey(t);
                let dtex = svc().depths.get(dk);
                if (!dtex) {
                  dtex = d.createTexture({
                    size: { width: t.width, height: t.height, depthOrArrayLayers: 1 },
                    format: 'depth32float',
                    usage: GPUTextureUsage.RENDER_ATTACHMENT,
                  });
                  svc().depths.set(dk, dtex);
                }
                depthAttachment = {
                  view: dtex.createView(),
                  // Far plane. A reversed-Z consumer asks for DEPTH_GREATER
                  // and clears to the same value; the comparison is the
                  // caller's, the clear value is not.
                  depthLoadOp: (flags & 0x4) ? 'clear' : 'load',
                  depthClearValue: 1.0,
                  depthStoreOp: 'store',
                };
              }
              pass = enc.beginRenderPass({
                colorAttachments: [{
                  // The baseline attachment is the texture's first mip of
                  // its first layer.
                  view: t.texture.createView({
                    dimension: '2d', baseMipLevel: 0, mipLevelCount: 1,
                    baseArrayLayer: 0, arrayLayerCount: 1,
                  }),
                  loadOp: (flags & 0x1) ? 'clear' : 'load',
                  clearValue: { r: ch(0), g: ch(8), b: ch(16), a: ch(24) },
                  storeOp: 'store',
                }],
                depthStencilAttachment: depthAttachment,
              });
              pass.__raster = true;
            } else if (op === 0x0c) { // BEGIN_PASS_EXT
              close();
              const ncol = dv.getUint8(off);
              const passFlags = dv.getUint8(off + 1);
              off += 4;
              const colorAttachments = [];
              for (let i = 0; i < ncol; i++, off += EXEC_COLOUR_LEN) {
                const t = svc().textures.get(dv.getUint16(off, true));
                if (!t) throw new Error('unknown colour attachment');
                const rslot = dv.getUint16(off + 20, true);
                const r = rslot === EXEC_NO_SLOT ? null : svc().textures.get(rslot);
                colorAttachments.push({
                  view: svcView(t, dv, off + 4),
                  resolveTarget: r ? svcView(r, dv, off + 24) : undefined,
                  loadOp: SVC_LOAD[dv.getUint8(off + 40)],
                  storeOp: SVC_STORE[dv.getUint8(off + 41)],
                  clearValue: {
                    r: dv.getFloat32(off + 44, true), g: dv.getFloat32(off + 48, true),
                    b: dv.getFloat32(off + 52, true), a: dv.getFloat32(off + 56, true),
                  },
                });
              }
              let depthStencilAttachment;
              const dslot = dv.getUint16(off, true);
              if (dslot !== EXEC_NO_SLOT) {
                const t = svc().textures.get(dslot);
                if (!t) throw new Error('unknown depth attachment');
                depthStencilAttachment = { view: svcView(t, dv, off + 4) };
                // Load and store are stated only for the aspects the format
                // has; WebGPU refuses them for an aspect that is absent.
                if (t.format.startsWith('depth')) {
                  depthStencilAttachment.depthLoadOp = SVC_LOAD[dv.getUint8(off + 20)];
                  depthStencilAttachment.depthStoreOp = SVC_STORE[dv.getUint8(off + 21)];
                  depthStencilAttachment.depthClearValue = dv.getFloat32(off + 24, true);
                }
                if (t.format.includes('stencil')) {
                  depthStencilAttachment.stencilLoadOp = SVC_LOAD[dv.getUint8(off + 22)];
                  depthStencilAttachment.stencilStoreOp = SVC_STORE[dv.getUint8(off + 23)];
                  depthStencilAttachment.stencilClearValue = dv.getUint32(off + 28, true);
                }
              }
              off += EXEC_DEPTH_LEN;
              pass = enc.beginRenderPass({ colorAttachments, depthStencilAttachment });
              pass.__raster = true;
              if (passFlags & 0x1) { // PASS_EXT_VIEWPORT
                const f = (i) => dv.getFloat32(off + i * 4, true);
                pass.setViewport(f(0), f(1), f(2), f(3), f(4), f(5));
              }
              if (passFlags & 0x2) { // PASS_EXT_SCISSOR
                const u = (i) => dv.getUint32(off + 24 + i * 4, true);
                pass.setScissorRect(u(0), u(1), u(2), u(3));
              }
              off += 40;
            } else if (op === 0x04) { // DRAW
              const p = rasterPass();
              off = svcBind(d, dv, off, p);
              const v = svcStream(dv, off);
              const ix = svcStream(dv, off + EXEC_STREAM_LEN);
              off += 2 * EXEC_STREAM_LEN;
              const first = dv.getUint32(off, true); off += 4;
              const count = dv.getUint32(off, true); off += 4;
              const instances = dv.getUint32(off, true); off += 4;
              const vb = svc().buffers.get(v.slot);
              if (!vb) throw new Error('unknown vertex slot ' + v.slot);
              // Geometry a dispatch in an earlier submission wrote is bound
              // here directly: one buffer, both usages, no CPU detour.
              p.setVertexBuffer(0, vb, v.offset, v.size);
              if (ix.slot !== 0xFFFF) {
                const ib = svc().buffers.get(ix.slot);
                if (!ib) throw new Error('unknown index slot ' + ix.slot);
                p.setIndexBuffer(ib, 'uint32', ix.offset, ix.size);
                p.drawIndexed(count, instances, first, 0, 0);
              } else {
                p.draw(count, instances, first, 0);
              }
            } else if (op === 0x0a) { // DRAW_EXT
              const p = rasterPass();
              off = svcBind(d, dv, off, p);
              const s = svcStreams(dv, off, p);
              off = s.off;
              const first = dv.getUint32(off, true);
              const count = dv.getUint32(off + 4, true);
              const baseVertex = dv.getInt32(off + 8, true);
              const firstInstance = dv.getUint32(off + 12, true);
              const instances = dv.getUint32(off + 16, true);
              off += 20;
              // Zero vertices or instances is valid and draws nothing.
              if (count && instances) {
                if (s.indexed) p.drawIndexed(count, instances, first, baseVertex, firstInstance);
                else p.draw(count, instances, first, firstInstance);
              }
            } else if (op === 0x0b) { // DRAW_INDIRECT
              const p = rasterPass();
              off = svcBind(d, dv, off, p);
              const s = svcStreams(dv, off, p);
              off = s.off;
              const args = svc().buffers.get(dv.getUint16(off, true));
              if (!args) throw new Error('unknown indirect slot');
              const at = Number(dv.getBigUint64(off + 4, true));
              const drawCount = dv.getUint32(off + 12, true);
              const stride = dv.getUint32(off + 16, true);
              off += 20;
              // The bounded repeated form: `drawCount` records at `stride`,
              // each read by the device from the buffer itself.
              for (let k = 0; k < drawCount; k++) {
                if (s.indexed) p.drawIndexedIndirect(args, at + k * stride);
                else p.drawIndirect(args, at + k * stride);
              }
            } else if (op === 0x05) { // END_PASS
              close();
            } else {
              throw new Error('bad exec op ' + op);
            }
          }
          close();
          d.queue.submit([enc.finish()]);
        } catch (e) {
          // Refused, so no ticket: the provider fails the fence on this answer
          // and never polls it.
          d.popErrorScope().catch(() => {});
          console.error('[gpu.service] submit', ticket, 'failed:', e.message);
          return ANSWER.INVALID;
        }
        const entry = { state: SVC_PENDING };
        svc().tickets.set(ticket >>> 0, entry);
        awaitEntry(entry);
        // Conservative queue completion: the fence answers when the queue has
        // drained, which is a fact the API gives. A per-submit GPU timestamp
        // is not available here, and the provider's outcome says so rather
        // than reporting a CPU reading as one.
        const validation = d.popErrorScope();
        Promise.all([validation, d.queue.onSubmittedWorkDone()])
          .then(([err]) => {
            if (err) {
              console.error('[gpu.service] submit', ticket, 'invalid:', err.message);
              entry.state = ANSWER.IO_FAILED;
            } else {
              entry.state = SVC_DONE;
            }
            settleEntry(entry);
          })
          .catch(() => { entry.state = ANSWER.IO_FAILED; settleEntry(entry); });
        return 0;
      },
      host_gpu_service_poll_submit: (ticket) => {
        const t = svc().tickets.get(ticket >>> 0);
        if (!t) return ANSWER.BAD_HANDLE;
        if (t.state === SVC_PENDING) awaitEntry(t);
        return t.state;
      },
      host_gpu_service_release_ticket: (ticket) => { svc().tickets.delete(ticket >>> 0); return 0; },

      // Async readback of `owed` bytes from `offset`. The first call for a
      // ticket copies and maps all of them and answers RETRY — not
      // SVC_PENDING, which is 0 and indistinguishable from a zero byte count.
      // Once they are mapped, each call copies up to `len` of them from its
      // own `offset` into `outPtr` and answers the byte count; the one that
      // takes the last byte releases the mapping. Never blocks, because a
      // blocking map here would stall every other consumer of the shared
      // device.
      host_gpu_service_readback: (ticket, slot, offset, outPtr, len, owed) => {
        const d = gpuService.device;
        if (!d) return ANSWER.NO_DEVICE;
        const key = ticket >>> 0;
        offset = offset >>> 0;
        len = len >>> 0;
        const existing = svc().reads.get(key);
        if (existing) {
          if (existing.state === SVC_PENDING) { awaitEntry(existing); return ANSWER.RETRY; }
          if (existing.state < 0) { svcDropRead(key, existing); return ANSWER.IO_FAILED; }
          // Never answer more than was mapped.
          len = Math.min(len, existing.end - offset);
          if (offset < existing.start || len <= 0) return ANSWER.INVALID;
          try {
            existing.mapped ||= new Uint8Array(existing.staging.getMappedRange(0, existing.span));
            const dst = cview(outPtr, len);
            for (let wrote = 0; wrote < len;) {
              const at = offset + wrote;
              const part = existing.parts.findLast((p) => p.logical <= at);
              const row = Math.floor((at - part.logical) / part.rowBytes);
              const column = (at - part.logical) % part.rowBytes;
              const take = Math.min(len - wrote, part.rowBytes - column);
              const from = part.staged + row * part.pitch + column;
              dst.set(existing.mapped.subarray(from, from + take), wrote);
              wrote += take;
            }
          } catch (e) {
            console.error('[gpu.service] readback copy:', e.message);
            svcDropRead(key, existing);
            return ANSWER.IO_FAILED;
          }
          if (offset + len === existing.end) {
            existing.staging.unmap();
            svcDropRead(key, existing);
          }
          return len;
        }
        const b = svc().buffers.get(slot >>> 0);
        const t = svc().textures.get(slot >>> 0);
        if (!b && !t) return ANSWER.BAD_HANDLE;
        const end = offset + (owed >>> 0);
        if (end === offset) return ANSWER.INVALID;
        // Where the bytes land in the staging buffer: runs of rows, in the
        // order of the resource's own bytes.
        const parts = [];
        const copies = [];
        let span = 0;
        if (t) {
          // A texture's bytes in the contract's packed layout: mip-major,
          // then layer or depth slice, then rows of whole texels. WebGPU
          // copies rows at a 256-byte pitch, so the rows the window touches
          // are staged at that pitch and the padding removed on the way out.
          if (!t.bpp) return ANSWER.INVALID;
          let logical = 0;
          for (let m = 0; m < t.mips; m++) {
            const w = Math.max(1, t.width >> m), h = Math.max(1, t.height >> m);
            const slices = t.is3d ? Math.max(1, t.layers >> m) : t.layers;
            const rowBytes = w * t.bpp;
            const pitch = Math.ceil(rowBytes / 256) * 256;
            for (let z = 0; z < slices; z++, logical += rowBytes * h) {
              const y0 = Math.max(0, Math.floor((offset - logical) / rowBytes));
              const y1 = Math.min(h, Math.ceil((end - logical) / rowBytes));
              if (y0 >= y1) continue;
              parts.push({ logical: logical + y0 * rowBytes, rowBytes, pitch, staged: span });
              copies.push([
                { texture: t.texture, mipLevel: m, origin: { x: 0, y: y0, z } },
                { offset: span, bytesPerRow: pitch, rowsPerImage: y1 - y0 },
                { width: w, height: y1 - y0, depthOrArrayLayers: 1 },
              ]);
              span += pitch * (y1 - y0);
            }
          }
          if (end > logical) return ANSWER.INVALID;
        } else {
          // Copy offsets and sizes are 4-aligned in WebGPU; round the window
          // out and trim, so a byte-granular request still works.
          const start = offset & ~3;
          span = Math.ceil((end - start) / 4) * 4;
          parts.push({ logical: start, rowBytes: span, pitch: span, staged: 0 });
        }
        const staging = d.createBuffer({
          size: span,
          usage: GPUBufferUsage.MAP_READ | GPUBufferUsage.COPY_DST,
        });
        const enc = d.createCommandEncoder();
        if (b) enc.copyBufferToBuffer(b, parts[0].logical, staging, 0, span);
        for (const [from, to, size] of copies) {
          enc.copyTextureToBuffer(from, { buffer: staging, ...to }, size);
        }
        d.queue.submit([enc.finish()]);
        const entry = { staging, span, start: offset, end, parts, state: SVC_PENDING };
        const { reads } = svc();
        reads.set(key, entry);
        awaitEntry(entry);
        staging.mapAsync(GPUMapMode.READ, 0, span)
          .then(() => { entry.state = SVC_DONE; settleEntry(entry); })
          .catch((err) => {
            // One given up by a reset is no failure to tell of.
            if (reads.get(key) === entry) console.error('[gpu.service] readback map:', err.message);
            entry.state = ANSWER.IO_FAILED;
            settleEntry(entry);
          });
        return ANSWER.RETRY;
      },

      // Physical quiescence: the queue has drained, which is what a drain
      // must wait for. An empty channel proves nothing about a device.
      host_gpu_service_drain: (ticket) => {
        const d = gpuService.device;
        if (!d) return ANSWER.NO_DEVICE;
        const key = ticket >>> 0;
        if (svc().tickets.has(key)) {
          const held = svc().tickets.get(key);
          if (held.state === SVC_PENDING) awaitEntry(held);
          return held.state;
        }
        const entry = { state: SVC_PENDING };
        svc().tickets.set(key, entry);
        awaitEntry(entry);
        d.queue.onSubmittedWorkDone()
          .then(() => { entry.state = SVC_DONE; settleEntry(entry); })
          .catch(() => { entry.state = ANSWER.IO_FAILED; settleEntry(entry); });
        return SVC_PENDING;
      },

      // A contract reset ends what the calling provider made and nothing else.
      // The device and its epoch are the page's: every other surface goes on,
      // and the provider's next `init` finds the device open.
      host_gpu_service_reset: () => {
        if (!gpuService.device) return ANSWER.NO_DEVICE;
        svcReset(svc());
        return 0;
      },

      // The device epoch. A bump means every handle minted before it is dead;
      // the provider watches this so a loss is reported rather than silently
      // producing work against objects that no longer exist.
      host_gpu_service_epoch: () => gpuService.epoch >>> 0,

      // A forwarded frame's lease, lodged for the display sink to resolve.
      host_gpu_service_lease: (lo, hi, slot, offset, mip, layer) => {
        if (!gpuService.device) return ANSWER.NO_DEVICE;
        svc().leases.set((lo >>> 0) + ':' + (hi >>> 0),
          { slot: slot >>> 0, offset: offset >>> 0, mip: mip >>> 0, layer: layer >>> 0 });
        return 0;
      },
      host_gpu_service_lease_end: (lo, hi) => {
        svc().leases.delete((lo >>> 0) + ':' + (hi >>> 0));
        return 0;
      },
    };

    // ── GPU-resident display sink (wasm_browser_present) ─────────────
    //
    // The `display.scanout` end of the presentation hand-off. A frame names a
    // lease the provider lodged above; the frame's pixels are copied on the
    // shared page device from the leased texture (or a row-aligned buffer)
    // into the canvas's current texture. No pixel reaches CPU-visible memory:
    // the transfer is `device_copy`, and completion means queued — the
    // browser composites it at its next frame, which this cannot observe.
    //
    // A frame with a time waits here for its refresh: the browser announces
    // one to the page alone, and a module's step would come too late for it.
    //
    // The sink module owns generations; `host_present_epoch` counts what
    // ends the endpoint's configuration (the page device lost or replaced),
    // so the module can advance its generation when it changes.
    const PRESENT_HELD = 0, PRESENT_PRESENTED = 1, PRESENT_DROPPED = 3, PRESENT_REFUSED = 4;
    let presentEpoch = 0, presentHooked = false;
    // The canvas on display `at`, configured for a frame: its context, or
    // null when the canvas has none to give.
    function presentConfigure(at, d, w, h, fmt) {
      if (!presentHooked) {
        presentHooked = true;
        gpuService.onLost.push(() => {
          for (const each of displays) if (each.gpu) each.gpu.device = null;
          presentEpoch++;
        });
      }
      if (!at.gpu) {
        const canvas = displayCanvas(at, w, h, 'webgpu');
        at.gpu = { canvas, ctx: canvas.getContext('webgpu'), device: null, format: null };
      }
      const g = at.gpu;
      if (!g.ctx) return null;
      if (g.canvas.width !== w) g.canvas.width = w;
      if (g.canvas.height !== h) g.canvas.height = h;
      if (g.device !== d || g.format !== fmt) {
        g.ctx.configure({
          device: d, format: fmt, alphaMode: at.over ? 'premultiplied' : 'opaque',
          usage: GPUTextureUsage.COPY_DST | GPUTextureUsage.RENDER_ATTACHMENT,
        });
        g.device = d;
        g.format = fmt;
      }
      return g.ctx;
    }
    // Copy a frame into the canvas, out of what its provider (`from`) has,
    // and show it with its layers under it. Answers PRESENTED, DROPPED (no
    // lease, no device) or REFUSED (a format or source the canvas cannot take
    // by a device copy). One that is not shown takes the place of no picture
    // and moves no layer. But the canvas has a frame's extent before it can
    // give a texture, and a change of extent empties it: DROPPED, if that
    // fails, has the producer send its newest frame again. And PRESENTED is
    // the word of a page that knows of no loss: a device the browser has yet to
    // report lost takes a frame like any other, and the browser takes no more
    // pictures from its canvas. Nothing says which one it took last, so the
    // layers stay where such a frame moved them until the next picture.
    function presentCopy({ at, from, lo, hi, stride, format, width, height, layers }) {
      const d = gpuService.device;
      const lease = from && from.leases.get(lo + ':' + hi);
      if (!d || !lease) return PRESENT_DROPPED;
      const f = SVC_FORMATS[format];
      // A canvas holds rgba8unorm or bgra8unorm, and a texture copy keeps
      // its format: anything else would need a conversion pass this sink
      // does not claim.
      if (!f || (f[0] !== 'rgba8unorm' && f[0] !== 'bgra8unorm')) return PRESENT_REFUSED;
      const tex = from.textures.get(lease.slot);
      const buf = tex ? null : from.buffers.get(lease.slot);
      if (tex) {
        const side = (whole) => Math.max(1, whole >>> lease.mip);
        if (tex.format !== f[0] || side(tex.width) < width || side(tex.height) < height) return PRESENT_REFUSED;
      // WebGPU copies buffer rows at a 256-byte pitch.
      } else if (!buf || stride % 256 !== 0) return PRESENT_REFUSED;
      try {
        const ctx = presentConfigure(at, d, width, height, f[0]);
        if (!ctx) return PRESENT_DROPPED;
        const dst = { texture: ctx.getCurrentTexture() };
        const size = { width, height, depthOrArrayLayers: 1 };
        const enc = d.createCommandEncoder();
        if (tex) {
          const origin = { x: 0, y: 0, z: lease.layer };
          enc.copyTextureToTexture({ texture: tex.texture, mipLevel: lease.mip, origin }, dst, size);
        } else {
          enc.copyBufferToTexture(
            { buffer: buf, offset: lease.offset, bytesPerRow: stride, rowsPerImage: height }, dst, size);
        }
        d.queue.submit([enc.finish()]);
        mountCanvas(at, at.gpu.canvas);
        tellPicture(at, width, height, layers);
        return PRESENT_PRESENTED;
      } catch (e) {
        console.error('[present]', e && e.message);
        return PRESENT_DROPPED;
      }
    }

    // One sink's frames: those waiting for their refresh, in the order they
    // came, and what became of those that no longer are, for the module `who`
    // to fetch.
    //
    // Which refresh a frame goes out at. Neither the times of the frames nor
    // those a browser gives its refreshes are exact, and the two clocks
    // drift, so frames taken as soon as they are due would come out a refresh
    // early or late whenever their times fall near one. Each goes instead at
    // the refresh nearest `wait` ms after its time, which is how long the
    // ones before it waited, followed slowly. Evenly timed frames then stand
    // equally long, but for the one where the drift has used up a refresh.
    function makePresenter(who) {
      const waiting = [], settled = [];
      let wait = null, last = 0, asked = false;
      const gaps = Array(15).fill(1000 / 60); // ms between refreshes, lately
      function settle(f, disposition) {
        settled.push([f.lo, f.hi, disposition]);
        hostEvent(who);
      }
      function ask() {
        if (asked) return;
        asked = true;
        requestAnimationFrame(refresh);
      }
      function refresh(now) {
        asked = false;
        if (last) { gaps.shift(); gaps.push(now - last); }
        const period = [...gaps].sort((a, b) => a - b)[7]; // the middle one
        const after = wait === null ? period / 2 : wait;
        let next = -1, off = 0;
        waiting.forEach((f, i) => {
          const o = now - f.time - after;
          if (o >= -period / 2 && (next < 0 || Math.abs(o) < Math.abs(off))) { next = i; off = o; }
        });
        if (next >= 0) {
          for (const f of waiting.splice(0, next)) settle(f, PRESENT_DROPPED);
          const f = waiting.shift();
          settle(f, presentCopy(f));
          // Refreshes told on a clock too coarse for them are 0 apart.
          if (wait === null) wait = (now - f.time) % period || 0;
          // One that came late says nothing about the refreshes.
          else if (off < period / 2) wait += off / 8;
          if (wait < -period / 8) wait += period;
          else if (wait > period * 9 / 8) wait -= period;
        }
        last = waiting.length ? now : 0;
        if (last) ask();
      }
      return {
        // Present `f` now, or keep it for its refresh.
        frame(f) {
          if (f.time && typeof requestAnimationFrame === 'function') {
            waiting.push(f);
            ask();
            return PRESENT_HELD;
          }
          const answer = presentCopy(f);
          // It is on the screen, and so later than any still waiting.
          if (answer === PRESENT_PRESENTED) {
            for (const old of waiting.splice(0)) settle(old, PRESENT_DROPPED);
          }
          return answer;
        },
        settled,
        // Its sink is gone: what waits is neither shown nor told of.
        end() { waiting.length = 0; },
      };
    }
    const presenters = new Map(); // by the sink's kernel index
    function presenter() {
      const who = callerModule;
      if (!presenters.has(who)) presenters.set(who, makePresenter(who));
      return presenters.get(who);
    }
    // End what the module at `index` has on the page's GPU, whether it is a
    // provider or a sink: another may have the index next.
    function endOnGpu(index) {
      const service = services.get(index), sink = presenters.get(index);
      if (service) svcReset(service);
      if (sink) sink.end();
      services.delete(index);
      presenters.delete(index);
    }
    const presentShim = {
      ...displaySurfaceShim,
      // `framePtr` is one video_scanout frame, already checked by the module
      // against its generation and extent: its record, and behind it the set
      // of layers it brings, if it says what is under it. `width` x `height`
      // is the sink's extent. Answers what `presentCopy` does, or HELD for a frame
      // with a time, whose answer `host_present_settled` gives.
      //
      // A lease counts for the provider the frame names. That is looked up
      // here, so a frame that waits stays its provider's even when another
      // module has the index by then.
      host_present_frame: (framePtr, frameLen, width, height) => {
        if (frameLen < 80) return PRESENT_REFUSED;
        const b = cview(framePtr, frameLen);
        const dv = new DataView(b.buffer, b.byteOffset, frameLen);
        return presenter().frame({
          at: sinkDisplay(),
          from: svcOf(dv.getUint32(16, true)),
          lo: dv.getUint32(8, true), hi: dv.getUint32(12, true),
          stride: dv.getUint32(36, true), format: dv.getUint32(40, true),
          time: Number(dv.getBigUint64(72, true)) / 1000, width, height,
          layers: frameLen > 80 ? readLayers(b.subarray(80)) : null,
        });
      },
      // The next frame that has stopped waiting: its lease at `leasePtr`, and
      // PRESENTED, DROPPED or REFUSED. 0 when there is none.
      host_present_settled: (leasePtr) => {
        const next = presenter().settled.shift();
        if (!next) return 0;
        const b = cview(leasePtr, 8);
        const dv = new DataView(b.buffer, b.byteOffset, 8);
        dv.setUint32(0, next[0], true);
        dv.setUint32(4, next[1], true);
        return next[2];
      },
      host_present_epoch: () => presentEpoch >>> 0,
    };

    // The host binding of each module the page carries, keyed by the module's
    // name (quoted: a name, not an import): the `host_*` functions a module of
    // that name may import. A module whose
    // name is registered with FluxorHostExt gets that script's binding.
    const bindings = {
      'wasm_browser_button': buttonShim,
      'wasm_browser_keyboard': keyboardShim,
      'wasm_browser_pointer': pointerShim,
      'wasm_browser_gamepad': gamepadShim,
      'wasm_browser_action': actionShim,
      'wasm_browser_surface_traits': surfaceTraitsShim,
      'wasm_browser_accessibility': accessibilityShim,
      'wasm_browser_navigate': navigateShim,
      'wasm_browser_canvas': canvasShim,
      'wasm_browser_camera': cameraShim,
      'wasm_browser_display_capture': displayCaptureShim,
      'wasm_browser_scan_out': scanOutShim,
      'wasm_browser_terminal': terminalShim,
      'host_browser_fetch': pick(fetchShim, ['host_fetch_open', 'host_fetch_recv', 'host_fetch_total',
        'host_fetch_close']),
      'wasm_browser_http': httpShim,
      'wasm_browser_websocket': wsShim,
      'wasm_browser_ws': wsLinkShim,
      'wasm_browser_audio': audioShim,
      'wasm_browser_image_codec': pick(imageShim, ['host_image_decode_open', 'host_image_decode_size',
        'host_image_decode_recv', 'host_image_decode_close', 'host_image_request_open',
        'host_image_request_push', 'host_image_request_decode', 'host_image_request_extent']),
      'wasm_browser_image_decode': pick(imageShim, ['host_image_decode_object',
        'host_image_decode_recv', 'host_image_decode_close']),
      'wasm_browser_gpu': webgpuShim,
      'wasm_browser_compute': gpuServiceShim,
      'wasm_browser_present': presentShim,
    };
    function pick(shim, names) {
      const out = {};
      for (const name of names) out[name] = shim[name];
      return out;
    }
    function bindingFor(name) {
      if (Object.prototype.hasOwnProperty.call(bindings, name)) return bindings[name];
      if (!FluxorHostExt.has(name)) return null;
      return FluxorHostExt.create(name, {
        buffer: cbuf,
        view: cview,
        str: cstr,
        log: (level, msg) => onLog(level, msg),
      });
    }
    // The binding of the module `name` bound to `memory` (anything with a
    // `buffer`): each of its functions runs with `caller` set to it and
    // `callerModule` to the module's kernel index `index`. `null` when no
    // binding is registered under the name.
    function bindModule(name, memory, owner, index) {
      const binding = bindingFor(name);
      // The audio context exists only for a graph with an audio sink.
      if (binding && name === 'wasm_browser_audio' && audioSched.wire) audioSched.wire();
      return binding ? bindTo(binding, memory, owner || handleOwner(), index) : null;
    }
    // The kernel's memory, as a binding the kernel calls is bound to.
    const kernelMemory = { get buffer() { return getKernel().exports.memory.buffer; } };

    // Host handles belong to the binding instance that opened them. A
    // function's role (`HANDLE_ROLES`) says whether it mints a handle of a
    // family (`open`), names one in its first argument (`use`), or names and
    // ends one (`close`, or `closeIf` when its own arguments say so). A
    // handle the caller does not hold is passed on as -1, which every family
    // answers BAD_HANDLE, no such handle, so a module never reaches another
    // module's handles or the kernel's fs handles. Releasing an owner ends
    // every handle it holds, through its family's release.
    const HANDLE_ROLES = {
      host_fetch_open: ['fetch', 'open'], host_fetch_recv: ['fetch', 'use'],
      host_fetch_size: ['fetch', 'use'], host_fetch_total: ['fetch', 'use'],
      host_fetch_write: ['fetch', 'use'],
      host_fetch_close: ['fetch', 'close'],
      host_ws_open: ['ws', 'open'], host_ws_send: ['ws', 'use'], host_ws_recv: ['ws', 'use'],
      host_http_open: ['http', 'open'], host_http_status: ['http', 'use'],
      host_http_head: ['http', 'use'], host_http_recv: ['http', 'use'],
      host_http_close: ['http', 'close'],
      host_ws_link_open: ['ws_link', 'open'], host_ws_link_event: ['ws_link', 'use'],
      host_ws_link_send: ['ws_link', 'use'], host_ws_link_next: ['ws_link', 'use'],
      host_ws_link_recv: ['ws_link', 'use'],
      // Code 0 lets go of the link; a code starts a close the link's event
      // reports, after which the module lets go with 0.
      host_ws_link_close: ['ws_link', 'closeIf', (args) => !args[1]],
      host_image_decode_open: ['image', 'open'], host_image_decode_object: ['image', 'open'],
      host_image_decode_size: ['image', 'use'], host_image_decode_recv: ['image', 'use'],
      host_image_decode_close: ['image', 'close'],
      host_image_request_open: ['image', 'open'], host_image_request_push: ['image', 'use'],
      host_image_request_decode: ['image', 'use'], host_image_request_extent: ['image', 'use'],
    };
    const HANDLE_RELEASE = {
      fetch: (h) => fetchShim.host_fetch_close(h),
      ws: (h) => {
        const entry = wsSockets.get(h);
        if (!entry) return;
        try { entry.socket.close(); } catch (_) {}
        wsSockets.delete(h);
      },
      http: (h) => httpShim.host_http_close(h),
      ws_link: (h) => wsLinkShim.host_ws_link_close(h, 0),
      image: (h) => imageShim.host_image_decode_close(h),
    };
    // An owner of host handles: `family:handle` keys of what it holds.
    function handleOwner() {
      const held = new Set();
      return {
        held,
        release() {
          for (const key of held) {
            const at = key.indexOf(':');
            HANDLE_RELEASE[key.slice(0, at)](Number(key.slice(at + 1)));
          }
          held.clear();
        },
      };
    }
    const kernelHandles = handleOwner();
    function bindTo(binding, memory, owner, index) {
      const bound = {};
      const boundModule = index >= 0 ? index : NO_MODULE;
      for (const key of Object.keys(binding)) {
        const fn = binding[key];
        if (typeof fn !== 'function') continue;
        const role = HANDLE_ROLES[key];
        const run = (args) => {
          const was = caller, wasModule = callerModule;
          caller = memory;
          callerModule = boundModule;
          try { return fn(...args); } finally { caller = was; callerModule = wasModule; }
        };
        if (!role) {
          bound[key] = (...args) => run(args);
          continue;
        }
        const [family, kind, ends] = role;
        bound[key] = (...args) => {
          if (kind === 'open') {
            const h = run(args);
            if (typeof h === 'number' && h >= 0) owner.held.add(family + ':' + h);
            return h;
          }
          const name = family + ':' + args[0];
          if (!owner.held.has(name)) args[0] = -1;
          const r = run(args);
          if (kind === 'close' || (kind === 'closeIf' && ends(args))) owner.held.delete(name);
          return r;
        };
      }
      return bound;
    }

    return {
      // The kernel's own imports: time, log, panic, entropy, the module
      // bridge, and the bindings of its platform providers (`fs` over fetch,
      // `storage.object`, `storage.namespace`, `stream_clock`), which address
      // the kernel's memory.
      env: Object.assign(
        {},
        universal,
        bindTo(pick(fetchShim, ['host_fetch_open', 'host_fetch_recv', 'host_fetch_size',
          'host_fetch_write', 'host_fetch_close']), kernelMemory, kernelHandles),
        objectShim,
        nsShim,
        streamClockShim,
        moduleShim
      ),
      // The kernel's import object is `env`; `bindModule(name, memory)` is the
      // host binding a module of that name gets, as the module bridge binds it.
      bindModule,
      // Wake every instance of the module `name`: host state that arrives by
      // message (the Worker's audio-lead report) and names no handle.
      wakeModulesNamed: hostEventNamed,
      // The page's visibility (`pageVisibility`) and the audio sink's
      // audibility, which reach the kernel by message in a Worker.
      setVisibility,
      setAudible,
    };
  }

  // ── Asset bank parser ─────────────────────────────────────────────
  //
  // Walks a `fluxor.assets` custom-section payload (as returned by
  // `WebAssembly.Module.customSections(module, "fluxor.assets")[0]`)
  // and returns a Map<name, Uint8Array> the runtime shell hands to
  // `buildHostImports({ assetBank })`.
  //
  // Section body layout (must match `tools/src/asset_bank.rs`):
  //   [4]  magic "FXAB"
  //   [4]  u32 LE format_version
  //   [4]  u32 LE asset_count
  //   per entry:
  //     [4]              u32 LE name_len
  //     [4]              u32 LE byte_len
  //     [name_len bytes] UTF-8 name
  //     [byte_len bytes] asset bytes
  //
  // Throws on malformed input rather than returning a partial map —
  // a half-decoded bank is worse than a clean "no bank" state.
  function parseAssetBank(sectionBuffer) {
    if (!sectionBuffer) return new Map();
    const bytes = sectionBuffer instanceof ArrayBuffer
      ? new Uint8Array(sectionBuffer)
      : new Uint8Array(sectionBuffer.buffer, sectionBuffer.byteOffset, sectionBuffer.byteLength);
    if (bytes.byteLength < 12) {
      throw new Error(`asset bank section too short (${bytes.byteLength} B)`);
    }
    const magic = String.fromCharCode(bytes[0], bytes[1], bytes[2], bytes[3]);
    if (magic !== 'FXAB') {
      throw new Error(`asset bank magic mismatch: got "${magic}", want "FXAB"`);
    }
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const version = dv.getUint32(4, true);
    if (version !== 1) {
      throw new Error(`asset bank version ${version} unsupported (tool wants 1)`);
    }
    const count = dv.getUint32(8, true);
    let off = 12;
    const dec = new TextDecoder();
    const map = new Map();
    for (let i = 0; i < count; i++) {
      if (off + 8 > bytes.byteLength) {
        throw new Error(`asset bank truncated at entry ${i} header`);
      }
      const nameLen = dv.getUint32(off, true);     off += 4;
      const byteLen = dv.getUint32(off, true);     off += 4;
      if (off + nameLen + byteLen > bytes.byteLength) {
        throw new Error(`asset bank truncated at entry ${i} body (need ${nameLen}+${byteLen})`);
      }
      const name = dec.decode(bytes.subarray(off, off + nameLen));
      off += nameLen;
      // Slice to a fresh, contiguous Uint8Array so the underlying
      // bundle buffer can be released after instantiation without
      // freeing the asset payload that asset:// URLs serve from.
      const data = bytes.slice(off, off + byteLen);
      off += byteLen;
      if (map.has(name)) {
        throw new Error(`asset bank duplicate name "${name}"`);
      }
      map.set(name, data);
    }
    return map;
  }

  window.fluxor = window.fluxor || {};
  window.fluxor.buildHostImports = buildHostImports;
  window.fluxor.ANSWER = ANSWER;                               // the registry's statuses, for tests and pages
  window.fluxor.parseAssetBank = parseAssetBank;
  window.fluxor.createAudioScheduler = createAudioScheduler; // shared by the Worker bridge
  window.fluxor.makePump = makePump;
  window.fluxor.pageVisibility = pageVisibility;
  window.fluxor.watchVisibility = watchVisibility;
  window.fluxor.installGamepadPoller = installGamepadPoller;
  window.fluxor.pushInput = pushInput;                       // every page-side producer
  window.fluxor.noteInput = noteInput;                       // a producer that pushes itself
  window.fluxor.postInputBatch = postInputBatch;             // page → Worker
  window.fluxor.putInputQueues = putInputQueues;             // Worker side of the same
  window.fluxor.surfaceGeometry = surfaceGeometry;
  window.fluxor.surfacePoint = surfacePoint;
  window.fluxor.noteSurfaceExtent = noteSurfaceExtent;
  window.fluxor.createDisplayStack = createDisplayStack;     // several surfaces, one display
  window.fluxor.installKeyboard = installKeyboard;
  window.fluxor.keyUsage = keyUsage;                         // for a producer of its own keys
  window.fluxor.installPointer = installPointer;             // with the wheel's records
  window.fluxor.installWheel = installWheel;
  window.fluxor.createAccessibilityMirror = createAccessibilityMirror;
  window.fluxor.followNavigation = followNavigation;
  window.fluxor.hostActions = hostActions;                   // what the traits authority reports
  window.fluxor.bodyLength = bodyLength;
})();
