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
| the host's GPU provider | `fluxor-provider-gpu`, a host provider of a process host | wgpu on Vulkan, headless | compute, raster, compute→raster, readback, device reset, indirect dispatch, dynamic offsets, texture copies, texture and storage-texture bindings, extended raster state, vertex streams, explicit attachments, item lists, mixed submission; indirect draws and a device-written first instance where the adapter executes them. A colour format whose copies do not round-trip byte for byte on the adapter is withdrawn at device open. A copy or an upload into part of a texture is put to the driver in a form that changes no other texel: asked for it plainly, Mesa's V3D driver spoils what lies beside a part made of whole tiles, in a texture of 256 tiles (64 × 64 texels each, or half that) or more |
| `wasm_browser_compute` | `modules/platform/wasm/wasm_browser_compute/mod.rs` | WebGPU, shared page device | compute, raster, compute→raster, readback, device reset, indirect dispatch and draws, dynamic offsets, texture copies, texture and storage-texture bindings, extended raster state, stencil, vertex streams, explicit attachments, item lists, mixed submission; a device-written first instance where the device was opened with it |

None of them advertises shared surfaces or preemption, because none implements
them. A capability record is worth nothing if it reports the union of what some
backend could manage.

A provider serves one client: one stream of requests, one of outcomes, and the
handles, fences, programs and budgets that go with them. A graph with two
clients has two providers, each a module instance of its own
([section 15](#15-composition) shows one). A broken stream, a spent budget, an
outcome stream nobody reads or a reset then concerns one client alone.
[Section 14](#14-faults-and-recovery) says what two providers on one page still
have in common. `commands` takes one producer: a second client wired to it is
refused when the graph is built.

On a page every provider uses the page's one device, and the page keeps the
objects of each apart. Each instance of the host's GPU provider is a process of
its own and opens a device of its own.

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
layout. It draws and computes on the page's one device, so a buffer with both
usages is one WebGPU buffer, which is what makes `COMPUTE_TO_RASTER` hold. It
advertises `DEVICE_RESET` because the reset destroys every buffer and texture
the provider made and drops its other objects: WebGPU, not the page, keeps
memory alive until no submitted work can reach it. The device stays open, with
whatever other surfaces made on it, and the provider reads its limits afresh
before it admits anything.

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

An upload into a buffer, and a copy between two, starts at a multiple of 4 bytes
of each buffer and is a multiple of 4 bytes long. Any other is refused with
`BAD_ALIGNMENT` and 4 as the detail, so a buffer that is to be filled to its end
is a multiple of 4 bytes long itself. Both sides of such a copy are buffers, one
made with `USAGE_COPY_SRC` and one with `USAGE_COPY_DST`.

A texture's bytes are mip-major, then by layer or depth slice, with the rows
packed tight. An upload into one is whole rows of it, across layers and levels
where it is longer than one; any other is refused with `BAD_ALIGNMENT` and the
length of the row as the detail. The texture needs `USAGE_COPY_DST`, a colour
format and a single sample.

A readback starts and ends at any byte. The provider copies the whole words or
rows around the bytes asked for to a place of its own, and hands out only those.

## 5. Handles

A handle is opaque and meaningful only to the provider that issued it:

```text
  bits  0..16  index       slot in the provider's table
  bits 16..32  generation  bumped on retirement; never 0 when live
  bits 32..40  kind        buffer / texture / sampler / view / program / …
  bits 40..56  epoch       the device epoch it belongs to
  bits 56..64  reserved    must be zero
```

A handle belongs to the provider that issued it, and copying the number to
another client, process or host is not access. A provider judges every handle by
its own table, so one that another provider issued never reaches that provider's
object. It is refused, or, where it happens to equal a live handle of the
receiving provider, it names that provider's own object: a client that sends a
number it was not given can harm only itself. Within a provider ownership is
checked at every resolution, and cross-owner sharing is a grant — a view with
narrower rights over the same bytes — not a number someone passed on.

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

Requests take effect in the order they were admitted: a readback after a
submission sees what the submission wrote, and an upload after it is not seen
by it. A submission whose waits have not all ended is the exception, and
whatever is admitted after it may pass it. What has to follow one like that
waits on its fence, or is sent once it has completed.

Failure propagates: a fence whose dependency failed fails with
`DEPENDENCY_FAILED`; one whose dependency was cancelled is cancelled with the
`DEPENDENCY` disposition. Of several, the first that did not complete decides.
A dependency that has ended may be released: how it ended still counts for what
waits for it.

On a page a submission is on the device's queue before its dependencies have
ended. There is one queue, which keeps the order, and holding each stage back
for the answer to the one before would cost it a round trip. The submission
still completes only after its dependencies, and ends by the rule above: when
one did not complete, no candidate output is published. But it has run, so what
it wrote into other resources stands, as it does after a cancellation. A client
that cannot have that writes to a candidate, or submits once the dependency has
completed. A submission whose dependency has already ended without completing
does not run.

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
absent. The memory budget of section 13 does not count the texture supplied: a
provider keeps one per target extent, and it goes with the last texture of that
extent.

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
export is admitted before the frame is rendered and nothing polls. Frames go to
the sink in the order their exports were admitted: one that is drawn waits until
each before it is on its way, has failed or was cancelled. No export waits for a
request made after it, so two frames never wait for each other. The two
fences are never the same fence. A view exported for direct scanout needs
`USAGE_SCANOUT`; one a sink copies on the device needs only `USAGE_COPY_SRC`.
A frame exported by a view of a texture is the first level and first layer the
view names.

The frame record (`crates/fluxor-abi/src/contracts/video_scanout.rs`) is
shared by this contract and the AV surface: `OUT_SURFACE` carries the record the
sink is sent. It holds an opaque lease token, the provider and
device epochs, the sink generation the frame targets, extent, stride,
format, colour space, damage, sequence, presentation time, and the transfer
modes the provider can serve. It never carries the producer's view or fence
handles. The lease is of a kind no operation accepts.

A picture may leave holes for others that its display shows under it. Its export
then says where each of them shows: behind the 64 bytes of its fields come
`VideoPlacement` records (`crates/fluxor-abi/src/contracts/video_placement.rs`),
one set, 15 records and 720 bytes at most.

- The provider sends the set on behind the frame record, whose `placement` field
  is its length in bytes. `OUT_SURFACE` has that length and not the set.
- The provider does not read the records. The sink checks them, and moves the
  pictures under the frame as it shows it; a frame it does not show moves none.
  On a page the last frames before a device is reported lost are the exception:
  they may not show, and have moved them until the next picture comes.
  A page whose kernel runs in a Worker cannot tie the two to one refresh, and
  its pictures can lie beside their holes for a moment while they move
  ([worker mode](wasm_browser_host.md#worker-mode)).
- An export without a set says nothing about the pictures under it, and they
  stay where they are. One that places none brings the set that says so.
- A set that is not whole records, or is longer than the most, is refused with
  `MALFORMED`. A provider that keeps no sets refuses any with
  `UNSUPPORTED_FEATURE`: a set is sent on or refused, never dropped.

Where a sink shows a frame over other pictures, it takes the frame's alpha as
premultiplied: the colours are multiplied by it already. A sink with nothing
under the frame does not use the alpha.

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
A device reset ends every lease of its provider, and a frame of it that still
waits for its time is dropped.

Transfer modes are demonstrated path facts: `zero_copy`, `device_copy`
(a copy on the device into sink-owned storage), `readback_copy`, or
`unproven`. The outcome reports the one mode actually used and the bytes it
moved. A frame record is never rewritten to claim what a sink later
observed. A sink advances its generation on resize, reconfiguration or
endpoint loss. It answers a frame for another generation or extent stale,
with the current ones. A sink may instead follow its frames
(`fluxor_sdk::video::scanout::Sink::following`): it takes each at its own
extent, up to its largest, and a change of extent ends no generation.

`wasm_browser_compute` presents when it is wired to `wasm_browser_present`.
The sink resolves the lease on the page's one device and copies the leased
texture into its canvas: `device_copy`, completion queued. The frame's provider
epoch says which provider of the page lodged the lease, since two of them may
give out the same number. A provider has one `scanout` output, and so one
display. The replay provider advertises no hand-off.

The host's GPU provider presents when it is wired to the host's display window.
The two are processes of their own with one GPU open. The records cross the
graph. The pictures stay in GPU memory that both have open, and a
[link](host_lane.md#links) between the two says which of them holds each.

- **Pictures.** The provider makes up to three, as its frames need them. It
  copies a finished frame into a free one on the GPU, waits for that copy to
  end, and sends the record. The display gives a picture back once a newer one
  has taken its place, or with its answer when it does not show it. While none
  is free the export waits, and those admitted after it wait behind it, as does
  a [drain](#14-faults-and-recovery); other requests go on. With no room in
  `resident_mb` for another picture, and none on its way back, the export fails
  with `RESOURCE_EXHAUSTED`. Frame after frame therefore needs room for two.
- **The test picture.** Each time either process starts, the provider draws a
  picture of 64 by 64 pixels, and the display reads it back and compares every
  pixel. Only when all are right does the provider advertise
  `FEATURE_PRESENT_HANDOFF`, with `device_copy` as its transfer mode. It takes no
  request before that is settled. When a later start of the display gives
  another answer, the provider announces its device again, with `DEVICE_LOST`.
  Both need the same GPU under the same driver. A display on another refuses the
  picture, and so does one with no GPU that can draw into its window, and one that
  discards what it is sent.
- **Frames.** A frame is `rgba8unorm` or `bgra8unorm`, up to 4,096 pixels a
  side: an image of a texture, or a buffer with rows of a multiple of 256 bytes.
  Of any other the display gets the record alone, and answers it `refused`.
- **When a frame shows.** A display without a window shows each frame as it comes,
  whatever time it names. A window shows frames at its refreshes. One without a
  time shows at the next, and each of these has a refresh of its own. One with a
  time, in the kernel's microseconds, shows at the refresh nearest to it, and one
  that a later frame overtakes is answered `dropped`. A frame is answered once it
  has shown or never will, so a client that waits for its outcomes draws at the
  pace of the window.
- **A window nobody sees.** While a window is hidden, and once its user has closed
  it, no frame shows. One without a time waits until the window is seen, and one
  with a time ends `dropped` once a later one overtakes it. The display states on
  `traits` whether its surface is seen, so that a client can rest meanwhile. Some
  window systems do not tell it: the frames wait there all the same, and `traits`
  says nothing. A display whose window is closed goes on answering its provider.
- **Bytes.** The outcome names `device_copy` and the bytes of the picture, which
  the GPU copied for the display. The display counts them as its `copied_bytes`.
  What it reads back afterwards, to write a file, is its `readback_bytes` and in
  no outcome. The provider's own readback counter has only what its client reads
  back. The test picture is in none of them.

## 13. Budgets

Four classes, kept apart because they bind for different reasons and a single
`MAX_GPU_*` number would hide which one a workload actually hit:

| Class | What binds |
|---|---|
| R1 | Memory bytes — resident, staging, scratch |
| R2 | Identifier and table widths — handles, fences, queue depth, record payload |
| R3 | Hardware limits — allocation size, bindings, alignment, workgroup and grid shape |
| R4 | Rate and deadline — the caller's step budget, not a ledger this contract keeps |

The memory budget is the provider's own, and the graph sets it:

| Param | What it bounds | `wasm_browser_compute` | the host's GPU provider |
|---|---|---|---|
| `resident_mb` | buffers and textures together, in MiB | 128 | 256 |
| `staging_kb` | uploads and readbacks under way, in KiB | 8192 | 16384 |

The capability record states both, and a largest allocation that is never above
the first. `gpu_replay` has a fixed arena in place of the params. Nothing adds
up the budgets of several providers: whether the device has room for all of them
is for the graph's author to judge.

With a display on `scanout`, `resident_mb` of the host's GPU provider also
bounds the pictures the two share: up to three, each as large as a frame. Two
things are left out of the count. One is the test picture, of 64 by 64 pixels:
a client may hold the whole budget and keep its display. The other is pictures
of an earlier size, let go when a frame of another size needs their room. The
display may keep them open until newer ones take their place, at most three.

Two reasons refuse a request for memory, and a client acts differently on each:

- `OVERSIZE` is final. The request is larger than the whole budget, or than the
  largest allocation, and this provider will never admit it.
- `RESOURCE_EXHAUSTED` means not now. The request fits the budget but not what
  is left of it, and may be admitted once resources have been destroyed or
  transfers have ended.

Residency is explicit and never transparent: resident, uploading, evictable,
retired or lost. An in-flight resource is never evicted, and a workload that
cannot fit is refused so the consumer can choose another declared profile.

`DESTROY_RESOURCE` is answered at once, whether or not work still uses the
resource, and its handle is dead from then on. The storage goes with its last
user, be it accepted work or a retained list, and its bytes count against the
budget until then.

`RELEASE_PIPELINE` follows the same rule: its handle is dead at once, and work
accepted before the release still runs with that pipeline. The pipeline counts
among the device's pipelines until every submission and pipeline build accepted
before its release has ended.

Every provider reports the device's own counters as telemetry, in one order
(`fluxor_sdk::gpu::DeviceScalars::metrics`): requests admitted,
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

A drain completes on physical quiescence, never on an empty channel, once every
request accepted before it has ended. Later ones do not hold it back, and may
wait for it. An export counts like any other request, and so does a drain: while
the host's window is hidden an export may wait for a free picture, and a drain
sent after it waits as long. A drain that still waits ends at once when it is
cancelled. On a page the quiescence is that of the device's one queue, so the
work of a busy neighbour delays the answer.

A reset terminates every outstanding request with `DEVICE_LOST`, bumps the
device epoch, invalidates every handle, fence, surface and pipeline-cache
reference, and only then reclaims memory — a timeout alone frees nothing. Reset
is advertised only where reclamation follows quiescence by construction:
`gpu_replay` clears a byte arena, which has nothing in flight; the host's GPU
provider polls the device to completion before destroying anything and reports a
failed poll as a failed reset; `wasm_browser_compute` destroys its buffers and
textures, which WebGPU defines as safe against work still queued. Requests after
a reset belong to the new epoch and are admitted only once the provider holds
the device that serves it.

A reset ends what its own provider holds and nothing else. On a page the device
stays, and with it the objects of every other provider and of the raster
surface.

What providers on one page have in common is the GPU itself, one device with
one queue:

- A loss of the device is a loss for all of them. Each announces it to its own
  client, and each client rebuilds its own state.
- Work that keeps the queue busy holds up the work of every client behind it.
- A program that hangs the device hangs it for all, and a reset does not end it.
  Only the loss of the device does, which is the browser's to declare.

Each instance of the host's GPU provider opens a device and a queue of its own,
so one that ends takes no other client's state with it.

A provider with no device to give rejects every request with `DEVICE_LOST`.
Where one may come later it asks again on its own, and announces the device it
gets as it announces a loss: with `DEVICE_LOST` and a new epoch. So a consumer
keeps no timer. Whatever it was told before, `DEVICE_LOST` means that it holds
nothing and asks for the facts again. The outcome ring keeps room for the
announcement, so a client that had stopped reading finds it when it reads again.

A provider that runs in a process of its own may start again under a client that
stays. It announces every start the same way, as its first outcome, with 0 as the
epoch that ended. A client on such a provider hears `DEVICE_LOST` before it has
lost anything, and does what it does after a loss: it asks for the facts.

The host's GPU provider does not outlive its device. It ends, with the reason in
the log, when the driver reports the device lost, and when work it was given has
not ended within a minute. A reset its client asks for is no such loss. The host
starts it again after 100 ms at first, then after twice as long each time, up to
ten seconds; a start that has run for 30 seconds sets the wait back to 100 ms.
The provider hears of a loss when it next uses the device: one that strikes
while its client asks for nothing shows at the client's next request that
reaches the GPU.

After the `DEVICE_LOST` of the new start the client asks for the facts, makes its
programs and resources again, and draws again. A display wired to the provider
keeps the last picture on show until another takes its place.

The display's process may end too. It does not outlive its GPU either: it ends,
with the reason in the log, when its device is lost or does not end its work, and
is started again as the provider is. The provider answers the frames that were at
the display as `dropped`, and exports wait until a display is there again and the
test picture has passed. A new display shows nothing until a frame comes. On
`traits` it states its surface as hidden first and then as seen, by which a client
that draws only on a change can tell that it has to draw again.

A browser may refuse a page a GPU, or take the one it had, and give one a
little later. `wasm_browser_compute` asks for the page's device again after a
failure, and after a loss within ten seconds of taking the device up, at the
start or after a reset: after a second at first, then after twice as long each
time, up to a minute. A module that waits after a failure takes the page's
device up as soon as another module has opened one; after such a loss it waits
its time out. A browser with no WebGPU at all is not asked again.

## 15. Composition

```text
producer ──GpuCommand──▶ provider ──GpuOutcome──▶ producer
```

The two answer each other, so the graph sets `scheduler.accept_cycles`. Each
client has a provider, and a display where it shows something. On a page, with
`scene` and `chart` two modules of the application that draw through this
contract:

```yaml
scheduler:
  accept_cycles: true

presentation:
  surfaces:                        # the chart is shown over the scene
    - { id: scene, role: display, module: scene_out }
    - { id: chart, role: display, module: chart_out }

modules:
  - name: gpu_scene
    type: wasm_browser_compute
    resident_mb: 96
  - name: scene_out
    type: wasm_browser_present
    surface: scene
    width: 1280
    height: 720
  - name: gpu_chart
    type: wasm_browser_compute
    resident_mb: 32
  - name: chart_out
    type: wasm_browser_present
    surface: chart
    width: 1280
    height: 720

wiring:
  - { from: scene.commands, to: gpu_scene.commands }
  - { from: gpu_scene.outcomes, to: scene.outcomes }
  - { from: gpu_scene.scanout, to: scene_out.frames }
  - { from: scene_out.outcomes, to: gpu_scene.scanout_outcomes }
  - { from: chart.commands, to: gpu_chart.commands }
  - { from: gpu_chart.outcomes, to: chart.outcomes }
  - { from: gpu_chart.scanout, to: chart_out.frames }
  - { from: chart_out.outcomes, to: gpu_chart.scanout_outcomes }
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
the buffer side starts at a multiple of a block's bytes from the start of the
buffer, or of 4 for depth and stencil, and its row pitch is aligned to
`row_pitch_align` and wide enough for a row.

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

- **Presentation to a monitor outside the browser.** The host's display window
  has composed and shown a GPU provider's frames, in files and in a window, on
  Mesa's llvmpipe and on a Raspberry Pi 5's V3D 7.1 (Mesa 25.0.7). The windows
  were on display servers with no monitor. None has been shown on a monitor, or
  on another GPU. None of the frames in those windows named a time.
- **Presentation in a browser on a hardware GPU.** `fluxor ci` exercises
  `wasm_browser_compute` with `wasm_browser_present` against a fake WebGPU and,
  where Chromium and Mesa's lavapipe are installed, in a headless Chromium on a
  software adapter; it has not been shown on a hardware GPU.
- **Other sinks.** No compositor or DRM sink exists, and nothing claims
  `zero_copy`.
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
