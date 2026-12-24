# GPU Contract

Fluxor's GPU surface is one contract with independent compute, raster and
presentation capabilities, shared resource ownership and asynchronous
completion. There is one contract and it is this one: no version field, no
negotiation, no compatibility layer. A graph wired to it runs unchanged against a
provider with no hardware, against WebGPU in a browser, and against
Vulkan on a process host — including a Raspberry Pi 5's V3D, headless.

This document is the GPU peer of `av_capability_surface.md` (presentation)
and `protocol_surfaces.md` (net).

Sources: `crates/fluxor-abi/src/contracts/gpu.rs` (the contract),
`crates/fluxor-sdk/src/gpu/` (the portable
half), `crates/fluxor-contracts/src/vocabulary.rs` (capability facts).

---

## 1. What Fluxor owns, and what it does not

Fluxor owns resource, queue and fence contracts, admission, lifecycle and
bounded execution; the backends; the generic program-pack envelope, binding
validation and artifact identity; completion telemetry; and device sharing,
isolation and recovery.

It owns no application meaning. Tensor shapes, model operators, quantisation,
token sampling, terrain and meshing algorithms, rasteriser semantics, A/V
pacing policy, kernel source and numerical tolerance all belong to the
consumer. The contract frames *generic executable work over generic
resources*: a program pack, buffers and views, a dependency-ordered
submission, a fence, and a structured outcome.

## 2. The split every provider makes

Every GPU backend has two halves.

One owns OS or browser objects: adapters, queues, command encoders, shader
modules, mapped memory. The other decides whether a request is allowed at all,
what a handle means, when an output becomes observable, what a fence is worth,
and what a failure did to the caller's data.

The second half is identical everywhere, so it lives in the shared cores and
every backend gets the same answers. That is not tidiness. The rules that are
easy to get subtly wrong — a stale handle from a dead epoch, a destroy racing
work in flight, a candidate output published after a failure, a result dropped
under backpressure and mistaken for work that never ran — are exactly the
rules that are cheapest to test with no GPU present and most expensive to
debug with one.

| Layer | File | Owns |
|---|---|---|
| Wire | `crates/fluxor-abi/src/contracts/gpu.rs` | Envelope, operations, handles, outcomes, capability and arithmetic facts |
| Hand-off | `crates/fluxor-abi/src/wire/gpu_exec_wire.rs` | Admitted work with handles resolved to table slots, as bytes for a backend across a foreign-function boundary |
| Programs | `crates/fluxor-sdk/src/gpu/pack.rs` | Pack manifest, digests, binding declarations, device fit |
| Device | `crates/fluxor-sdk/src/gpu/device.rs` | Admission, handle tables, views, sealing, residency, fences, output commit, epochs |
| Pump | `crates/fluxor-sdk/src/gpu/pump.rs` | The provider loop: fault latching, chunk assembly, outcome staging, refusal |
| Client | `crates/fluxor-sdk/src/gpu/client.rs` | The producer half: handle bookkeeping, correlation, outcome folding |
| Replay | `crates/fluxor-sdk/src/gpu/replay.rs` | A deterministic backend with no device |

## 3. Providers

| Provider | Where | Backend | Advertises |
|---|---|---|---|
| `gpu_replay` | `modules/foundation/gpu_replay` | Byte arena, fixture transformation | compute, readback, device reset, indirect dispatch, dynamic offsets, texture copies, item lists, mixed submission, catalogue |
| the host's GPU provider | `fluxor-provider-gpu`, a host provider of a process host | wgpu on Vulkan, headless | compute, raster, compute→raster, readback, device reset, indirect dispatch, dynamic offsets, texture copies, texture and storage-texture bindings, extended raster state, vertex streams, explicit attachments, item lists, mixed submission; indirect draws and a device-written first instance where the adapter executes them. A colour format whose copies do not round-trip byte for byte on the adapter is withdrawn at device open |
| `wasm_browser_compute` | `modules/platform/wasm/wasm_browser_compute/mod.rs` | WebGPU, shared page device | compute, raster, compute→raster, readback, device reset, indirect dispatch and draws, dynamic offsets, texture copies, texture and storage-texture bindings, extended raster state, stencil, vertex streams, explicit attachments, item lists, mixed submission; a device-written first instance where the device was opened with it |

None of them advertises shared surfaces or preemption, because none implements
them. A capability record is worth nothing if it reports the union of what some
backend could manage.

The host's GPU provider advertises raster because it executes it: pipelines built from the
raster state descriptor below, passes with a colour and an optional depth
attachment, indexed and non-indexed draws, and texture readback in the packed
layout the resource accounting describes. It advertises `COMPUTE_TO_RASTER`
because one buffer carrying both `USAGE_STORAGE` and `USAGE_VERTEX` is one
device buffer with both usages, so a dispatch writes the geometry a later draw
reads with no CPU detour. It advertises `DEVICE_RESET` because the reset polls
the device to quiescence before destroying anything, and reclaims the old
epoch's memory only after that poll returns — which is a demonstration, where
recreating an adapter would have been a hope.

`wasm_browser_compute` executes the same raster half on WebGPU, with texture
readback de-padded from WebGPU's 256-byte row pitch into the same packed
layout. Its device is the page's one device, shared with every other GPU
surface there, which is what makes `COMPUTE_TO_RASTER` hold. It advertises
`DEVICE_RESET` because the reset is `GPUDevice.destroy()`: WebGPU, not the
page, keeps memory alive until no submitted work can reach it, and every
object of the old epoch is gone with the device. The provider opens a
successor and reads its limits afresh, and every other consumer of the page
device sees the same loss and initialises again.

`gpu_replay` exists for two reasons. It is the correctness oracle every other
backend is held to — the same lifetime and fault corpus runs there with no
driver and no asynchronous callbacks, so a failure is a contract bug rather
than a hardware one. And it is a composition that builds on targets with no
GPU at all, so a consumer can develop and regression-test its request/result
lifecycle before any silicon exists. It runs no shaders: a `TARGET_REPLAY`
dispatch adds the program's identity constant to each byte it moves, which is
deterministic, order-sensitive and trivially mirrored by a CPU oracle.

Beyond plain compute, replay executes everything in the portable rung it can
execute without a shader: an indirect dispatch reads its grid record when it
runs and dispatches nothing on a zero dimension; a dynamic binding moves the
declared window at the view's offset plus its dynamic offset; texture copies
move whole block rows in the replay texture layout (mip-major, then layer or
depth slice, rows packed tight); retained lists run in place; and the general
queue runs compute and copies in order under one fence. Its format table marks
every uncompressed colour format copyable and nothing else, because nothing
here samples, renders or stores through a texture. Its catalogue has one
entry — the fixture transformation with constant 1 — so the catalogue path is
exercised end to end on every target.

## 4. The envelope

Every record — request and outcome alike — is a 16-byte header plus payload,
little-endian:

```text
  [0..2]   magic   u16  = 0x47F9
  [2..4]   op      u16  request op (< 0x8000) or outcome kind (>= 0x8000)
  [4..8]   len     u32  payload bytes, <= 64 KiB
  [8..16]  corr    u64  caller-chosen correlation, echoed on every outcome
```

The magic is a framing check, not a version. A port carries this contract
because the graph typed its edge `GpuCommand`; a header that fails the check
is a framing fault, and there is no other contract for it to have been.

There is deliberately no owner field. Authority comes from the granted
channel context the record arrived on; a caller-supplied owner number would be
a claim, not a grant.

64 KiB bounds one record. Larger transfers are a run of upload or readback
chunks against explicit offsets, which is what makes a step's work bounded.

## 5. Handles

A handle is opaque and meaningful only to the provider that issued it:

```text
  bits  0..16  index       slot in the provider's table
  bits 16..32  generation  bumped on retirement; never 0 when live
  bits 32..40  kind        buffer / texture / sampler / view / program / …
  bits 40..56  epoch       the device epoch it belongs to
  bits 56..64  reserved    must be zero
```

Copying the number to another process, worker or host is not access: ownership
is checked at every resolution, so a handle that reached another owner by any
route is refused. Cross-owner sharing is a grant — a view with narrower rights
over the same bytes — not a number someone passed on.

Two independent masks, because they answer different questions. **Usage** is a
property of the resource, fixed at creation: what the device was told to make
it capable of. **Rights** are a property of the handle: what this holder may
do with a resource that is already capable. Merging them would make "narrow
this grant" inexpressible.

## 6. Outcomes

Exactly one of these per request:

- `OUT_REJECTED` — terminal. Nothing was admitted; no caller-visible output
  changed, no fence was allocated, no resource was mutated.
- `OUT_ACCEPTED` — admitted, with a fence. Every admitted work request gets one,
  including those that finish at admission, so there is one completion rule
  rather than a fast path and a slow path.

An accepted request then reaches exactly one terminal fence outcome inside the
live device epoch: `COMPLETED`, `FAILED`, `CANCELLED` or `DEVICE_LOST`. That
is a per-epoch guarantee over one channel, not a distributed exactly-once
claim.

Terminal outcomes are **retained** until the consumer acknowledges them with
`RELEASE_FENCE`. When the fence pool fills, new work is refused at admission —
results are never dropped to make room, because a dropped result is
indistinguishable from work that never ran.

`RELEASE_FENCE` is the acknowledgement exception: success emits a correlated
`OUT_COMPLETED` with a null fence, without allocating a new fence or requiring
another release. Invalid releases are rejected. Output capacity is checked
before the retained result is removed, so backpressure leaves it intact.

## 7. Output commit

Accepted work may modify private candidate storage. A consumer cannot observe
it as a valid output until completion publishes it, and a failed or cancelled
request leaves its scratch exactly as unreadable as before it ran.

The rule has one careful exception. Work that *explicitly waits* on the fence
which publishes a candidate may read it: that wait is precisely how a
two-stage pipeline is expressed. Refusing it outright would make dependent
kernels impossible; allowing any reader would leak uncommitted bytes. So an
uncommitted candidate read by a submission must be covered by one of that
submission's declared waits, and readback, copy-source and presentation stay
under the strict rule.

## 8. Dependencies

A submission may only wait on fences that are already live, and its own fence
is allocated after its waits are validated. The wait graph is therefore a DAG
by construction, rather than by a cycle detector that has to be right.

Failure propagates: a fence whose dependency failed fails with
`DEPENDENCY_FAILED`; one whose dependency was cancelled is cancelled with the
`DEPENDENCY` disposition.

## 9. Programs

A pack is the only way an executable reaches a provider. It carries the
artifact plus the facts needed to refuse work the device cannot run: ISA and
revision, toolchain identity, entry point, binding declarations with access
and alignment, workgroup shape, feature and arithmetic requirements, and
memory budgets.

Three separate ideas, kept separate:

- **Artifact digest** — SHA-256 over the artifact bytes. Content identity.
- **Pack identity** — SHA-256 over the whole manifest. What a pipeline cache
  is keyed on, because two packs sharing artifact bytes but declaring
  different binding access are not interchangeable.
- **Trust** — neither. A digest proves the bytes are the bytes someone named;
  it proves nothing about what they do. Admission validates every command and
  binding independently, and a provider that cannot isolate GPU memory does
  not accept arbitrary native artifacts however well signed.

`fluxor gpu pack | inspect | validate | caps` build and check packs offline,
sharing the device's own decoder, so a pack the tool accepts is a pack that
provider accepts. `validate --caps` checks against a capability record the
device actually published, not against a hand-written description of it.

A raster pipeline's `[backend state…]` tail is the `RasterState` descriptor:
colour and depth format, vertex stride, topology, cull mode, front face,
blend, depth comparison and write, and up to sixteen vertex attributes. It is
allocated in the contract rather than per backend for the same reason the
`FORMAT_*` enumeration is — state each provider numbered for itself would make
the raster half unportable, and a consumer could not draw one scene through
two providers. Its decoder refuses what it can check: a depth format in the
colour slot, depth state with no attachment to honour it, an attribute running
past the stride, two attributes at one location, an unallocated format.

A raster program's pack entry names its vertex function. Its module carries
exactly one `@fragment` function, which every provider selects by stage
rather than by name; a module with more than one fails to build its pipeline.

A depth attachment is pass-local. Nothing outside a pass names, binds, copies
or reads one back, so `PASS_DEPTH` asks the provider to supply one against the
target's extent instead of the handle table carrying it. A provider that
cannot refuses the flag rather than drawing with the depth test quietly
absent.

WGSL is the portable browser and process-host source path. SPIR-V is not accepted by any
provider here — it needs an exact-version validation story none of them has,
so it is refused rather than half-supported. A direct V3D provider would
accept only precompiled kernel packs and never shader text.

## 10. Arithmetic facts

Four independent questions about each numeric type, because conflating them is
the specific mistake the table exists to prevent:

| Bit | Question |
|---|---|
| `ARITH_STORAGE` | Can it be stored in and loaded from a buffer? |
| `ARITH_COMPUTE` | Is arithmetic on it available in a program? |
| `ARITH_ACCUM` | Can it accumulate without a widening detour? |
| `ARITH_NATIVE` | Is execution native, or an explicitly implemented emulation? |

A u8-packed buffer says nothing about whether the device can do i8
arithmetic. "Supported" says nothing about whether the support is silicon or a
shader emulating it — and a consumer that chose a program on a cost model
emulation invalidates needs to be able to refuse.

BF16, packed INT4 and ternary are listed so they can be **declared absent**,
which is the honest answer until a path exists. On a Pi 5's V3D 7.1, f16 is
declared absent too: the adapter does not report `shader-f16`, and advertising
it because some other Vulkan device has it is exactly the union-of-backends
claim this contract forbids.

## 11. Timing

GPU completion, output publication, present queued and actual display timing
are four different events. A completion carries `COMPLETED_QUEUE_TIMED`
whenever its timing came from conservative queue completion rather than a
per-submit GPU timestamp, and `gpu_nanos` is zero rather than filled with a
CPU submit-to-poll interval. Every provider here reports queue-timed
completions.

## 12. Presentation

Optional and independent. A compute-only graph builds and runs with no canvas,
display server, swapchain, compositor or input stack, and the absence is a
capability refusal rather than a runtime branch: `EXPORT_SURFACE` against a
provider without `FEATURE_PRESENT_HANDOFF` is rejected with that fact.
Sharing a surface with another owner (`FEATURE_SHARED_SURFACE`) is a
different capability and does not admit an export.

Graph wiring selects the sink. A presenting provider has a `scanout` output
(`VideoScanout`) and a `scanout_outcomes` input (`VideoScanoutOutcome`), wired
to a `display.scanout` sink. No record names an owner, so no record can
claim a different one.

An export names the fence that produces the frame. A view that is already
published needs none (`HANDLE_NONE`); an uncommitted candidate is exportable
only behind a live fence that publishes it. The export's own fence waits on
that render fence and completes when the frame has been forwarded, so an
export is admitted before the frame is rendered and nothing polls. The two
fences are never the same fence. A view exported for direct scanout needs
`USAGE_SCANOUT`; one a sink copies on the device needs only `USAGE_COPY_SRC`.

The frame record (`crates/fluxor-abi/src/contracts/video_scanout.rs`) is
shared by this contract and the AV surface: `OUT_SURFACE` carries exactly the
record the sink is sent. It holds an opaque lease token, the provider and
device epochs, the sink generation the frame targets, extent, stride,
format, colour space, damage, sequence, presentation time, and the transfer
modes the provider can serve. It never carries the producer's view or fence
handles. The lease is of a kind no operation accepts.

An export may be made ahead of the time its frame is meant for. A sink that
can wait keeps the frame for the refresh of that time, so frames that were
ready at uneven moments are still shown evenly; one overtaken by a later frame
is dropped.

The provider's broker keeps the frame's storage retained from forwarding
until the sink's outcome naming the lease arrives. Then it returns the
outcome to the producer as `OUT_SURFACE_RETIRED`, under the export's
correlation, and lets the storage go. An outcome naming no frame now at the
sink is counted and ignored: a stale or never-minted lease, a lease of an
ended epoch, or a second answer for the same frame. Releasing a surface
still being forwarded is `REASON_IN_FLIGHT`. Once the frame is at the sink,
a release is accepted, and the slot is reclaimed when the outcome arrives.
A device reset ends every lease.

Transfer modes are demonstrated path facts: `zero_copy`, `device_copy`
(a copy on the device into sink-owned storage), `readback_copy`, or
`unproven`. The outcome reports the one mode actually used and the bytes it
moved. A frame record is never rewritten to claim what a sink later
observed. A sink advances its generation on resize, reconfiguration or
endpoint loss. It answers a frame for another generation or extent stale,
with the current ones.

`wasm_browser_compute` presents when it is wired to `wasm_browser_present`.
The sink resolves the lease on the page's one device and copies the leased
texture into its canvas: `device_copy`, completion queued. The native and
replay providers advertise no hand-off.

## 13. Budgets

Four classes, kept apart because they bind for different reasons and a single
`MAX_GPU_*` number would hide which one a workload actually hit:

| Class | What binds |
|---|---|
| R1 | Memory bytes — resident, staging, scratch |
| R2 | Identifier and table widths — handles, fences, queue depth, record payload |
| R3 | Hardware limits — allocation size, bindings, alignment, workgroup and grid shape |
| R4 | Rate and deadline — the caller's step budget, not a ledger this contract keeps |

Residency is explicit and never transparent: resident, uploading, evictable,
retired or lost. An in-flight resource is never evicted, and a workload that
cannot fit is refused so the consumer can choose another declared profile.

Every module provider reports the device's own counters as telemetry, in
one order (`fluxor_sdk::gpu::DeviceScalars::metrics`): requests admitted,
rejected, completed, failed and cancelled; device losses; upload and
readback bytes; output stalls; stray sink outcomes; and resident bytes. The
transfer counters are what show that intermediate results stayed on the
device. A fixture reads them rather than trusting the absence of a readback
request.

## 14. Faults and recovery

Cancellation before dispatch releases the reservation; after dispatch it can
only suppress publication, and the disposition says which happened.
Cancellation cannot un-run a dispatch, and reporting otherwise would be a
promise no driver here can keep.

A drain completes on physical quiescence, never on an empty channel. A reset
terminates every outstanding request with `DEVICE_LOST`, bumps the device
epoch, invalidates every handle, fence, surface and pipeline-cache reference,
and only then reclaims memory — a timeout alone frees nothing. Reset is
advertised only where reclamation follows quiescence by construction:
`gpu_replay` clears a byte arena, which has nothing in flight; the host's GPU
provider polls the device to completion before destroying anything and reports a
failed poll as a failed reset; `wasm_browser_compute` destroys the device,
which WebGPU defines as safe against work still queued. Requests after a reset
belong to the new epoch and are admitted only once the provider holds the
device that serves it.

## 15. Composition

```text
producer ──GpuCommand──▶ provider ──GpuOutcome──▶ producer
```

`gpu.compute` and `gpu.render` carry three compose-time facts — `backend`,
`readback`, `shared_surface` — chosen because they decide whether a graph can
be built at all. The numeric capability record stays a runtime
answer to `QUERY_CAPS`; a compose-time copy of allocation limits and
per-type arithmetic would be a second source of truth that drifts.

## 16. Submissions

One `SUBMIT` names a queue, the fences it waits on, and an item list. Every
item is validated before any is executed, so a submission runs whole or not
at all.

| Queue | Items | Ordering |
|---|---|---|
| `QUEUE_COMPUTE` | dispatches, copies | unordered: a resource written by one item may not be read by another |
| `QUEUE_RASTER` | passes, draws, copies | unordered, as above |
| `QUEUE_TRANSFER` | copies | unordered, as above |
| `QUEUE_GENERAL` | every class, in order | ordered: a read after the same submission's write sees it; needs `MIXED_SUBMIT` |

**Submission ceiling.** A provider publishes the distinct resources and lists
one submission may reach (`CAPS_MAX_SUBMISSION_RESOURCES`), never fewer than
the contract's 16. It is set by how much reference storage the provider
instantiates, so a larger device publishes a larger number by holding more,
not by promising more. A submission past it is refused whole with `OVERSIZE`
and the ceiling as detail.

**Binding header.** Every bound item carries
`[pipeline][bind_count][dyn_count][entries][dynamic offsets]`. A pack declares
a binding dynamic with `BIND_FLAG_DYNAMIC`; the submission then supplies one
offset per dynamic binding, in ascending slot order, aligned to the device's
storage or uniform alignment. The bound window is the declared minimum size at
the view's offset plus the dynamic offset, and must lie inside the view.

**Extended and indirect items.** `DRAW_EXT` carries every vertex stream the
pipeline declares, an optional index stream, base vertex and first instance;
`DISPATCH_INDIRECT` and `DRAW_INDIRECT` read their grid or draw records from
an indirect view at a 4-byte-aligned offset, and the repeated indirect form
reads `draw_count` records at `stride`, bounded by `max_indirect_draws`. Zero
counts are valid and do nothing. First instance, indirect draw and indexed
indirect draw are separate profiles a provider advertises only once it
executes them. Ranges are checked with checked arithmetic at admission; the
record contents an indirect item reads are the producer's, and a provider
treats out-of-range values in them as its hardware defines.

**Explicit attachments.** `BEGIN_PASS_EXT` names up to
`max_colour_attachments` colour views with load, store, clear and resolve, an
optional depth/stencil view, sample count, viewport and scissor. Draws inside
it are checked against the pipeline's declared targets.

## 17. Textures, formats and samplers

A texture has one shape — width, height, depth or layers, dimension, mip
levels, sample count — and is charged exactly what every mip of every layer
occupies, in whole blocks. Views name a mip and layer range, a dimension and
an aspect. Copies between buffers and textures name block-aligned regions;
the buffer side's row pitch is aligned to `row_pitch_align` and wide enough
for a row.

Formats are the portable WebGPU set. The capability record carries one fact
byte per format — sample, filter, render, blend, storage, multisample,
resolve, copy — and every texture use asks that table: a usage whose fact is
absent is refused with the format as detail. Compressed families (BC, ETC2,
ASTC) are facts in the second feature word. Samplers carry filtering, mip
filtering, comparison, three address modes, anisotropy and LOD clamps, and a
pack binding declares which kind of sampler and texture it expects.

## 18. Retained item lists

`CREATE_ITEM_LIST` loads an item list in chunks under a SHA-256 digest of the
whole. Nothing is executable until every declared byte has arrived and the
digest matches; a list that fails either is retired and never exposed. A list
is validated once, against the rules for its queue with two more: no pass
brackets (a raster list's draws run inside the pass that executes it) and no
nested lists. It holds its resources while it lives; the views and pipelines
it names are re-checked each time `EXECUTE_LIST` runs it, so retiring one
makes the list refuse to run rather than reach a dead object. Releasing a list
that in-flight work executes is refused with `IN_FLIGHT`.

## 19. Program catalogue

A provider that executes fixed operations rather than loading artifacts
publishes a catalogue: `QUERY_CATALOGUE` pages its entries under a
generation. A `TARGET_CATALOGUE` pack names an entry and the generation it was
built against, and loads only if its binding declarations and workgroup match
the entry exactly. Fluxor gives catalogue identities no meaning; their
publisher documents what each computes.

## 20. Portable raster conventions

Every provider follows the WGSL/WebGPU conventions, or refuses the profile:
clip-space depth in [0, 1]; homogeneous clipping; viewport origin top-left
with pixel centres at half-integers; framebuffer rows top-down for readback
and presentation; front face decided after the viewport transform; depth
cleared and compared as the pipeline's comparison says; sRGB encoded on store
and decoded on sample; texture coordinates with (0, 0) at the top-left; and
index, indirect-record and readback bytes little-endian. These define what an
operation means, not a camera or a projection.

## 21. What is not implemented

Named here so nothing above reads as more than it is.

- **Presentation beyond the browser.** Only `wasm_browser_compute` with
  `wasm_browser_present` presents. It has been exercised against a fake
  WebGPU, never a browser on real hardware. No native window, compositor or
  DRM sink exists, and nothing claims `zero_copy`.
- **Host-process telemetry.** The process-host GPU provider keeps the same
  counters but has no path to report them.
- **Direct V3D.** No bare-metal provider drives a Pi 5's V3D: the kernel
  has no GPU-visible memory arena, and there is no offline WGSL→QPU compiler
  to produce an artifact for one.
- **HDMI and bare-metal display.** No bare-metal provider programs a Pi 5's
  display.
- **SPIR-V ingestion, subgroups, preemption, dma-buf export, counted
  multi-draw, resource tables, timestamps, multisampling, depth clamp,
  read-write storage textures, compressed formats.** No provider advertises
  any of them.
- **The catalogue on a device.** Only `gpu_replay` resolves catalogue
  programs; the host and browser providers take packs only.

A framebuffer is not GPU acceleration.
