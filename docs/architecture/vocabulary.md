# Vocabulary

One term per concept. Every Fluxor document, comment, log line and CLI
message uses these words with these meanings; a second word for the same
concept is a defect, and the table of [retired words](#retired-words) names
the replacement for each one in the way.

## The machine

| Term | Definition | Relations |
|---|---|---|
| **target** | A build descriptor: the silicon, board or host class (`targets/silicon/`, `targets/boards/`, `targets/host/`) a build is made for. Graph `target:` names one. | A target resolves to one runtime and one module ABI ([runtimes_and_abis.md](runtimes_and_abis.md)). A target is never the running machine: that is a node. |
| **node** | A running Fluxor instance: one kernel on one machine (a board, a cloud instance, a process of a host OS, a browser tab), the unit an orchestrator manages. | A node is built for one target, runs one node graph and the workloads its owners place on it, and is reached through its node agent. |
| **node agent** | A node's control endpoint: the end of the [agent protocol](agent_protocol.md) a controller talks to. | One per node. It commits workloads into the node's store; the kernel runs them. |
| **core** | A processor core of the node's machine. | A target maps each domain index to a core (`domain_cores`): on bcm2712 and uefi domain d runs on core d; on RP2350 domain 1 runs on core 1 and domains 0, 2 and 3 on core 0; on RP2040, a process host and wasm every domain runs on core 0's one thread ([concurrency.md](concurrency.md)). |
| **host** | Never bare. A **process host** is a host class whose kernel runs as a process of a host OS (`[kernel] process = true` in its target file), and its **host machine** the machine such a node runs on; a **host class** is a target under `targets/host/` (uefi, wasm, each process host); the **host-process backend** runs a workload as a process of the host OS (the workload provider, a host provider of the graph); the **build host** is the machine running `fluxor build`. | Each host's own docs are under `docs/hosts/` ([host docs](../hosts/)). |

## Execution

| Term | Definition | Relations |
|---|---|---|
| **domain** | An execution domain: one exec mode, run on the core its target maps the domain's index to, fixed at boot. A graph declares up to `MAX_DOMAINS` (4), indexed 0..3. | A node runs its domains; every module instance runs in exactly one domain. A domain runs on the core its target maps its index to. |
| **exec mode** | How a domain runs its modules: `tick` or `poll` (the cooperative family, full syscall surface), or `timer` or `irq` (the interrupt family, bridge-only, admitting only `interrupt_safe` modules). Encoded as `ExecMode` (`Tick` 0, `Poll` 1, `Timer` 2, `Irq` 3). | One per domain ([scheduler.md](scheduler.md#execution-modes)). Cadence belongs to the domain: `tick_us` for `tick`, `rate_hz` for `timer`. |
| **pre-pass** | A module attribute (`pre_pass = true`): the module is stepped, when due, at the start of a pass of its domain, before the exec order. | Legal only in a `tick` domain. Not an exec mode. |
| **domain loop** | The loop that drives the domains of one core: one per core that runs a domain, passing over that core's domains in index order. | A domain loop runs passes. |
| **pass** | One iteration of a domain loop over one of its domains, run when the domain's deadline comes or a wake ends its sleep. | A pass steps the module instances that are due; budgets and fault windows are wall-clock, not per pass. |

## Code

| Term | Definition | Relations |
|---|---|---|
| **module** | A module type: a `.fmod` (PIC) or a native module built into the kernel. | A module is instantiated as module instances. |
| **module instance** | One instantiation of a module in a module slot, with its own state, params and channels. | Belongs to one graph, one domain and one owner. |
| **stack** | A reusable composition of modules: a platform stack (`stacks/*.toml`, injected by target match) or a published stack (`packaging/stack/`, included by name) ([stacks.md](stacks.md)). | A graph includes stacks; their modules become the graph's module instances. "Protocol stack" stays plain English. |

## Graphs

| Term | Definition | Relations |
|---|---|---|
| **node graph** | The graph a node boots with and that runs for the node owner: its drivers, network, control plane and whatever else the node's own config declares. | One per node. Workload graphs are spliced in beside it. |
| **workload graph** | The graph of one workload: its modules and wiring, staged into a running node. | Runs for the workload's owner, beside the node graph. |
| **composed graph** | A graph in its wire form, the `FLXG` record the composer emits (`fluxor_contracts::graph`). | Both node graphs and workload graphs travel and are admitted as composed graphs. |
| **resident graph** | Any graph a node has admitted and is running: the node graph and every workload graph. | The pass engine steps each resident graph per domain ([scheduler.md](scheduler.md#passes)). |
| **`node_net`** | The role a workload's wiring names for the node's network: `node_net.net_out` into a module's input, a module's output into `node_net.net_in`. | The composer binds it to the net module the node's target names (the host net provider on a process host, `ip` on bare metal); each module wired to it gets a lane of its own ([network.md](network.md#lanes-for-a-workload-staged-at-runtime)). |

## Owners and workloads

| Term | Definition | Relations |
|---|---|---|
| **owner** | The party a resource, module instance or workload is held for and charged to. | Every module instance has one owner. |
| **owner uid** | An owner's durable identity, stable across restarts and nodes. | Names the owner in stores, vault realms and the agent protocol. |
| **owner slot** | An owner's local index in a node's owner table (`MAX_OWNERS`). | Local to one node and one boot; an owner uid maps to an owner slot while the owner is resident. |
| **node owner** | The owner that holds the node's own authority (`OWNER_NODE`). | Owns the node graph. A workload never runs as the node owner. |
| **workload** | An owner's unit of work on a node, run by one backend: a workload graph (the graph backend) or a host process (the host-process backend). | A node runs many workloads, each for one owner. |

## Trust

| Term | Definition | Relations |
|---|---|---|
| **trust class** | A module instance's provenance: `platform`, `verified`, `community` or `unsigned`. The instance's `trust_class`, else the graph's `default_trust_class`, else `platform`. | Sets the instance's default protection level ([module_isolation.md](module_isolation.md)). A module in a `timer` or `irq` domain runs privileged and must resolve to `platform`. |
| **trust anchors** | The certificates an endpoint verifies a peer's chain against: the tls and quic `trust` param, set to a `${file:<path>}` bundle embedded by the build, a path read at run time, or `system`, the platform's own store answered through the `trust` contract ([security.md](security.md)). | Per endpoint instance. Unrelated to the trust class: a `trust` key on a module entry is always its anchors. |

## Artefacts

An **image** is compiled and ready to admit; a **package** is the source
form a build or a run compiles.

| Term | Definition | Relations |
|---|---|---|
| **workload package** | The artefact `fluxor publish package` publishes from `packaging/`: `workload.json`, `resources.json`, the source graph and the `.fmod`s ([workload-packages.md](../guides/workload-packages.md)). | A node agent admits a workload by its package's digest; a run renders the package's graph with its params. |
| **workload image** | The artefact `fluxor build --emit=workload` writes and `fluxor publish workload` publishes: the composed graph and the `.fmod` of every module it loads. | The compiled form of one workload. Never the package. |
| **node image** | The `FXSL` image of a node graph: a header that pins it to the kernel it runs on, the module table and the compiled config ([network_boot.md](network_boot.md)). | What an RP flash slot holds, what OTA stages and activates, and what a node on a process host loads (`node.img`). `fluxor build --emit=node` writes it and `fluxor publish node` publishes it. |
| **firmware image** | The kernel with a node image appended (`fluxor build --emit=firmware`). | What a board boots or netboots; the node image it carries is the fallback an OTA stage returns to. |
| **wasm bundle** | The `.wasm` file a wasm build writes: kernel, modules and config in one web asset ([wasm_platform.md](wasm_platform.md)). | The wasm target's firmware form; "bundle" in its web sense. |

A stack ([Code](#code)) is a composition a graph includes, not an artefact a
node admits.

## Pictures and input

| Term | Definition | Relations |
|---|---|---|
| **surface** | The whole picture one display sink presents: a canvas, a window, a panel. A `VideoRaster` stream states its surface's extent and format in every record. | A consumer with frame memory holds one surface. A change of extent or format at a frame's start is a new surface. |
| **surface pixel** | A pixel of the raster a surface presents. Pointer positions, pixel wheel deltas and accessibility bounds are in surface pixels, whatever size a page or a window shows the raster at. | A producer of the raster and a consumer of input from the same surface share this space with no conversion. |
| **logical pixel** | The unit a surface's viewport is stated in (`viewport_w_px`, `viewport_h_px`; a CSS pixel in a browser). Size classes and layout key on logical pixels. | Related to surface pixels by the device pixel ratio. |
| **device pixel ratio** | Surface pixels per logical pixel, carried as `dpr_eighths` in a `SurfaceTraits` record (8 = 1x). A producer renders at `viewport x dpr_eighths / 8` for its raster to be presented 1:1. | Reported by the surface's authority; 0 means unreported ([input_capability_surface.md](input_capability_surface.md)). |
| **layer** | A picture a display shows under another one, in the hole that one leaves for it. The rasteriser that draws the upper picture says where (`VideoPlacement`). | None of its pixels passes through that rasteriser ([displays.md](../guides/displays.md#placed-surfaces)). |
| **host action** | Something the host itself does for a press on a node that asks for it: capture the pointer, go fullscreen, keep the screen on. | Named on the node (`AccessibilityTree`); which are possible and which are in force are in the `SurfaceTraits` conditions. |
| **region** | One `VideoRaster` record: a rectangle of a surface and its pixels, behind the contract's header. | A frame is one or more regions. |
| **frame** | The regions up to and including the one flagged last. A consumer with frame memory presents at the last region, so a frame appears whole. | A **damage frame** changes only its regions and the rest of the surface keeps its picture; a **tiling frame** covers the surface top to bottom in full-width regions. |
| **band** | A full-width run of rows: a region of a tiling frame, and the unit a rasteriser draws and a panel driver scans out. | `band_rows` is a `video.draw` fact ([av_capability_surface.md](av_capability_surface.md)). |
| **draw list** | A `VideoDraw` stream: resources, then frames of drawing records (rectangles, borders, pixmaps, glyph runs, clips) a consumer rasterises. | Produced by an application that draws its own interface; consumed by a rasteriser (`draw_raster`) or a driver that scans out bands. |
| **control** | Something an application named and reads: a button, a stick, a slider. It has a kind, a value on each seat, and travels as the hash of its name (`ControlEvents`). | The application says what it does. A one-off request to a module is a **command**, never a control. |
| **binding map** | An application's file of its controls and what they are bound to ([input-maps.md](../guides/input-maps.md)); compiled, the image `input_binder` runs. | One per binder. A **set** is a group of its bindings that is on or off; a **profile** replaces some of them for one game or player. |
| **device path** | One input of a device as a map names it: `key/KeyW`, `pad/south`, `screen/fire`. | Fluxor's words, about devices only. |
| **screen element** | An input a drawn document has, by its id (`ScreenEvents`): a device like any other. | Bound by the application's map as `screen/<id>`. |
| **seat** | One person's devices, 0 to 7. | What it stands for, a player or a port, is the application's. |
| **detent** | One notch of a wheel. Wheel records count 1/120 of a detent, the unit of high-resolution wheels. | How far a detent scrolls is the consumer's own metric. |
| **composition** | An input method's text in progress. Its **preedit** is the text shown while it is composed, carried in `COMPOSE` records and never inserted; what the composition produced arrives as a `COMMIT`. | `TextEvents` ([input_capability_surface.md](input_capability_surface.md)). |
| **accessibility tree** | The controls an application draws, published as nodes with roles, states, bounds, names and values (`AccessibilityTree`). | A platform's **mirror** presents the tree to assistive technology (in a browser, as page elements over the canvas) and reports what was done to it as `AccessibilityActions`. |

## Power

| Term | Definition | Relations |
|---|---|---|
| **island** | Anything a sleep state can stop: a clock, an oscillator, a PLL, a power area, a memory bank, an attached device's supply. A target names at most 64 ([power.md](power.md#1-islands)). | A set of islands is one bit each of a `u64`. A core is never an island: a state of scope `core` stops the core that enters it. |
| **sleep state** | One rung of a target's power ladder: what it stops, what can end it, how it resumes, what entering and leaving cost. Its name is the target's own, written in the target's `[power]` data. | Ordered shallowest first; state 0 is what a core does when nothing deeper qualifies. |
| **power ladder** | A target's sleep states, islands and clocks (`[power]`, `fluxor_contracts::power::Ladder`). | Data only: every target shares one selection rule ([power.md](power.md#6-selection)). |
| **resume kind** | How a core continues after a sleep state: `in_place` (execution continues), `reentry` (the core restarts at a kernel entry with memory intact), `reboot` (only the banks the state retains survive). | `reboot` and `reentry` are never `fault_policy: restart`. |
| **quiet statement** | What a quiet domain asks of the time until its next work: a deadline window, the islands of its armed wakes, a latency bound, the islands it holds, the banks to retain (`QuietStatement`). | Built at the end of a pass that left nothing to run. |
| **core statement** | The quiet statements of every domain a core runs, merged: the least deadline, the union of wakes and holds, the least latency. | What selection reads for that core. |
| **cadence** | A module's static wall-clock window (`cadence_ms`, or `cadence_param` naming a period param). | One source of a module's window; `dev_wake_at` arms a dynamic one ([scheduler.md](scheduler.md#when-a-module-is-stepped)). |
| **window** | A time range `earliest..latest`: work in it is not useful before `earliest` and is owed by `latest`. | The kernel wakes once for every window it can merge. |
| **hold** | An island a module keeps running while its core sleeps: the needs of each hardware handle it has open, from the target's block map, from open to close (`holds = "instance"`) or between its `dev_power_hold` calls (`holds = "dynamic"`); a compute module holds none. | Selection stops a held gate of no state, and picks no state that stops a held island. |
| **block map** | A target's map from each class of hardware handle and each kernel service to the islands it needs while held and those its events wake from (`[[power.blocks]]`, [power.md](power.md#9-the-block-map)). | A class it does not name needs every island. |
| **wait set** | What a sleeping core's wait can be ended by: interrupt lines on bare metal, handles a host hands the node. Its capacity, where fixed, is the target fact `wait_set_max`. | A graph's host-bound wake sources are admitted against it. |
| **wake source** | Anything that can end a sleep: a deadline, an interrupt line or handle in the wait set, a core doorbell. | A sleep returns the source that ended it. |
| **core doorbell** | The signal one core rings to end another core's sleep (`RING_CORE` raises one of its lines for a test). | Its island is in the `wakes_from` of every state it can end. |
| **completion wake** | A provider's notice that work it answered "call again" about may now succeed (`dev_notify_waiters`); it wakes every module waiting on that provider. | One of the reasons a module is stepped. |
| **wake threshold** | The unread bytes on an edge that wake its reader (`wake_bytes`), with the edge's latency bound (`latency_us`). | Set per port; defaults by rate class. |
| **imposed suspension** | Time the platform took from the node while it waited (a host suspending the process or the machine), measured, never assumed. | Deadlines that passed during it are due at once. |
| **operating state** | Which of a node's modules run: one of up to eight states of the node's policy (the built-in `foreground` and `background`, or a graph's `operating_states:`), entered on its transitions ([power.md](power.md#13-operating-states-and-visibility)). | Never a power state or an activation state, and never a field of either. |
| **withheld** | A module the current operating state does not run: not stepped, owing no window, its wakes set aside until a state that runs it is entered. | Its cadence resynchronises on return; it is never caught up. |
| **visibility** | Whether a surface is seen: `focused`, `visible` or `hidden`, as its authority reports it (SurfaceTraits byte 23). | The node is seen while any surface is focused or visible; `Seen` and `Hidden` are policy triggers. |
| **background policy** | Why a group runs while the node is not seen: `audio` (while its sink is audible), `call`, `transfer`, or `sync` (timed windows at the background floor). | A group's key; under the built-in policy a module of no such group is withheld in the background. |
| **audible** | An audio sink's sound above the floor within its silence run (`SILENCE_RELEASE_MS`). | An `audio` group runs in the background only while its sink is audible. |
| **presence** | A module's need to keep running while its node is unseen (`presence = "continuous"` in its manifest). | Refused on a target whose platform suspends its nodes when the graph's states withhold it. |
| **intermittent node** | A node that comes and goes with its surface (a browser tab, a phone application): its platform suspends it when unseen. | Continuous work it needs lives on an always-present node it reaches as a peer. |
| **asleep state** | An operating state with `asleep: true`: the board's wake inputs armed, the withheld modules holding no islands. | A background state; it is how a node reaches chip idle, the deepest sleep its inputs can end. |
| **board wake input** | A board's lid, power button or keyboard line (`[[power.inputs]]`): a name, a block class, a pin or interrupt line, how it asserts. | Armed only in chip idle. |
| **fuel gauge** | A module serving `power.battery`: charge per mille, rate, external power, time to empty, reported with `POWER_BATTERY`. | Its reports fire `low_charge` and `charged` against the graph's `low_charge_permille`. |
| **background wake** | What an intermittent node still runs while unseen: the groups its policy runs in the background, at their floor. | Measured by the browser idle gate's hidden cases. |

### Words kept apart

- *Parked* is an activation word only (a parked domain, a parked graph); a
  sleeping core is "asleep in place".
- *Standby* is only ever an operating-state name; the chip-wide sleep is
  "chip idle".
- The wasm sleep states are `timed_wait` and `event_wait`, never `timer` or
  `event`, which are an exec mode and a kernel object.
- Memory that survives a sleep is a "memory bank", never a region, which is a
  `VideoRaster` record.
- A platform's own words for how it waits stay in its platform files, its
  platform docs and the state names in its target file: each host's and
  silicon's `[vocabulary] mechanisms` lists them, and the hygiene scanner
  refuses them in the portable surface, the kernel, the power surface and
  these architecture docs.

## Retired words

The hygiene scanner refuses each of these in the source and the docs,
naming the term that replaced it; this table is the one place they stand.

<!-- vocabulary-exempt-begin: the table of retired words names them -->
| Retired | Use instead |
|---|---|
| tier, the numbered tiers (Tier 0, 1a, 1b, 1c, 2, 3), ISR tier | exec mode: `tick` (0 and 1a), `poll` (3), `timer` (1b), `irq` (2); 1c is the pre-pass attribute |
| the workload contract's Tier 1 and Tier 2 | header and options (an options entry) |
| runner, graph runner, domain runner, shared runner | domain loop |
| pre-tick (slot, budget, overrun) | pre-pass |
| `step_modules`, `step_domain_modules`, `step_resident_graphs_*` | a pass: `pass::tick_all` (every domain in index order), `pass::run(d)` (one domain) |
| `step_woken_modules`, tick pass, wake pass | a pass: there is one kind, which steps the modules that are due, woken ones among them |
| `exec_order_offset` | `exec_offset`, the domain's rotation of its exec order |
| kernel fan | a tee or merge module the composer inserts |
| built-in module, built-ins, all-builtin (of modules) | a module is code (a `.fmod`) or a host-provider module (`[host_provider]`); there is no built-in kind |
| pump, main loop (for the domain loop) | domain loop. Data movers keep their own names: the cross-domain bridge pump, the interrupt bridge pump |
| base graph, boot graph, system graph, root graph, application graph | node graph |
| system owner, `OWNER_SYSTEM` | node owner, `OWNER_NODE` |
| tenant | owner |
| pod | workload |
| `workload_uid`, `--workload-uid` | owner uid: the agent field `owner_uid`, the flag `--owner-uid` |
| target (for the running machine), `target_id`, `--target-id` | node: the node id `node_id`, the flag `--node-id` |
| domain (for a value bound: module-index domain, edge domain) | range |
| isolation domain, protection domain | isolation region |
| bundle, service bundle, applet bundle (the `packaging/` artefact); `fluxor publish bundle`, `[uses] bundles`, `kind = "bundle"`, `target/fluxor/bundles`, the agent's `--bundle`, `--bundles` and `--bundle-digest`, `desired_bundle_digest`, `BUNDLE_MISSING` | workload package: `fluxor publish package`, `[uses] packages`, `kind = "package"`, `target/fluxor/packages`, `--package`, `--packages`, `--package-digest`, `desired_package_digest`, `PACKAGE_MISSING` |
| graph image, `graph.img`, `--emit=image`, `fluxor publish image` | node image, `node.img`, `--emit=node`, `fluxor publish node` |
| boot image, combined image, `--emit=combined`, the rig's `boot_bundle` | firmware image, `--emit=firmware`, the rig's `firmware_image` |
| Tier A, Tier B (memory) | the static reservation (Tier A), the elastic region (Tier B) |
| trust tier | trust class |
| module tier (`modules/foundation`, `modules/drivers`, …) | module layer |
| `BlobTier` | `BlobKind` |
| the key vault's tier, `TIER`, `vault_tier` | custody: the `CUSTODY` op, `R_CUSTODY`, `vault_custody` |
| the metric dimension key `domain`, `DimDomain` | `kind`, `DimKind` |
| crypt_block's attachment bundle, its `bundle` port | the attachment share set, the `shares` port |
| the fs contract's write, async, byte, object-model, handle-acquisition and degraded tiers | surface: the write surface, the async surface, … |
| the OPFS read and write tiers | the read layer and the write layer |
<!-- vocabulary-exempt-end -->

## Allowed qualified phrases

<!-- vocabulary-exempt-begin: the allowed qualified phrases name the words -->
These keep "domain" or "tier" in a meaning that is not an execution domain
or a retired tier, and the scanner allows them by name:

- **failure domain**: the set of things one fault takes down.
- **trust domain**: a SPIFFE trust domain, and the scope a set of nodes trusts one root in.
- **domain separation**, **domain-separated**: a cryptographic tag that keeps two uses of one key or hash apart.
- **domain name**: DNS.
- **clock domain**: hardware that runs from one clock.
- **USB hub tier**: a hub's depth in the USB topology.
<!-- vocabulary-exempt-end -->
