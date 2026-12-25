# Fluxor Documentation

Fluxor is a composable runtime built on a deterministic module graph in
place of threads and processes. Systems are assembled as explicitly wired
position-independent modules connected by typed channels. Each execution
domain steps its modules in passes, in an order the composer fixes, under
the domain's execution mode. The runtime
distinguishes wall-clock time from stream-clock time, giving
predictable pipelines for audio, display, control, networking, storage,
consensus, and compute workloads across microcontrollers, application
processors, runs hosted as a process of a host OS, and browser-hosted WASM
bundles.

## Start Here

- [hosts/](hosts/) — each host's docs: a complete bring-up with its config embedded, and what the host realises for Fluxor's contracts
- [guides/running.md](guides/running.md) — `fluxor run`, a graph's target, and running a published service
- [architecture/pipeline.md](architecture/pipeline.md) — graphs, channels, and the execution model
- [architecture/module_architecture.md](architecture/module_architecture.md) — module contract, step semantics, composition rules
- [vision.md](vision.md) — the capability-centric argument and where the model is headed

## Architecture

How the system works. These are the authoritative references.

- [architecture/vocabulary.md](architecture/vocabulary.md) — the one term for each concept (node, domain, exec mode, graph kinds, owner, workload, artefacts) and the words they retire
- [architecture/pipeline.md](architecture/pipeline.md) — graphs, wiring, channels, FIFO and mailbox IPC, fan-out and fan-in, burst stepping
- [architecture/module_architecture.md](architecture/module_architecture.md) — module lifecycle, step contract, fault recovery, drain protocol
- [architecture/module_isolation.md](architecture/module_isolation.md) — protection levels, the gateway, MPU/MMU backends, device windows
- [architecture/scheduler.md](architecture/scheduler.md) — execution modes, passes, deadlines, workload budgets and environment, interrupt-mode admission and I/O contract
- [architecture/power.md](architecture/power.md) — power ladders: islands, sleep states and clocks as target data, the quiet statement, state selection
- [architecture/concurrency.md](architecture/concurrency.md) — what is shared, what is domain-local, and why it is safe
- [architecture/timing.md](architecture/timing.md) — stream clock vs wall clock, StreamTime, producer scheduling
- [architecture/events.md](architecture/events.md) — event objects, IRQ binding, scheduler wake, ISR safety contract
- [architecture/heap.md](architecture/heap.md) — per-module heap allocation and observability
- [architecture/reconfigure.md](architecture/reconfigure.md) — live graph reconfigure and the drain-then-reset model
- [architecture/stacks.md](architecture/stacks.md) — stacks: platform stacks injected by target match, and published stacks included by name (params, exports, include expansion, publishing and pinning)
- [architecture/hal_architecture.md](architecture/hal_architecture.md) — kernel/module split, syscall table, per-silicon HAL
- [architecture/abi_layers.md](architecture/abi_layers.md) — ABI layers, contract inventory, provider dispatch, permissions
- [architecture/runtimes_and_abis.md](architecture/runtimes_and_abis.md) — runtimes vs module ABIs: placement, shelves, store tags, CPU floors
- [architecture/abi_surface.md](architecture/abi_surface.md) — the ABI-surface digest, artefact provenance digests, and how a surface change propagates
- [architecture/limit_register.md](architecture/limit_register.md) — the register of hard capacity ceilings and their defining constants
- [architecture/capability_surface.md](architecture/capability_surface.md) — capability vocabulary, content-type registry, platform stack expansion, validation
- [architecture/storage_capability_surface.md](architecture/storage_capability_surface.md) — block, file, namespace, and object surfaces; fences; multi-volume routing
- [architecture/endpoint_capability_surface.md](architecture/endpoint_capability_surface.md) — remote presentation endpoints and the browser endpoint runtime
- [architecture/input_capability_surface.md](architecture/input_capability_surface.md) — input surfaces, payload contracts, mapper discipline
- [architecture/av_capability_surface.md](architecture/av_capability_surface.md) — audio/video surfaces, presentation groups, clock authority
- [architecture/browser_capability_surface.md](architecture/browser_capability_surface.md) — the browser as a capability provider
- [architecture/wasm_platform.md](architecture/wasm_platform.md) — the WASM target: wasm bundle format, entry points, host imports
- [architecture/wasm_browser_host.md](architecture/wasm_browser_host.md) — the browser host runtime and its native modules
- [architecture/network.md](architecture/network.md) — channel-based networking, net_proto, drivers, IP module, TLS
- [architecture/datagram_secure_transports.md](architecture/datagram_secure_transports.md) — DTLS 1.3 and QUIC v1 on the datagram surface
- [architecture/exchange.md](architecture/exchange.md) — the exchange contract: one request and its answer between any requester and provider
- [architecture/protocol_surfaces.md](architecture/protocol_surfaces.md) — datagram, packet, mux, and session-control contracts; continuity classes
- [architecture/network_boot.md](architecture/network_boot.md) — OTA graph delivery: node images, registry pull, staging, activation
- [architecture/provisioning.md](architecture/provisioning.md) — provisioned params: `${provision:<key>}`, the provisioning record, `fluxor provision`
- [architecture/mesh.md](architecture/mesh.md) — the mesh architecture: distributed objects, capability-based authority, events, leases
- [architecture/security.md](architecture/security.md) — trust root, module signing, KEY_VAULT, network hardening
- [architecture/pin_allocation.md](architecture/pin_allocation.md) — GPIO allocation, pin validation, peripheral assignments
- [architecture/owner_facts.md](architecture/owner_facts.md) — per-owner facts (`workload::OWNERS`) and how `fluxor agent status` renders them
- [architecture/agent_protocol.md](architecture/agent_protocol.md) — one request and its answer between a controller and a node's node agent
- [architecture/monitor-protocol.md](architecture/monitor-protocol.md) — the monitor record stream and its vocabularies
- [architecture/rig-backend-protocol.md](architecture/rig-backend-protocol.md) — how a rig backend executable is invoked and what it reports

## Guides

How to build and run things with the system.

- [guides/running.md](guides/running.md) — running a graph and a published service; the bring-up itself is in [hosts/](hosts/)
- [guides/project-layout.md](guides/project-layout.md) — a project's shape: what it ships under `packaging/`, references as pins, one params model, the Makefile
- [guides/workload-packages.md](guides/workload-packages.md) — workload packages (service and applet): identity, the graph's params, references and runs
- [guides/publishing.md](guides/publishing.md) — publishing artefacts into the local OCI store, consuming them downstream, and keeping the store itself (pins, quarantine, collection)
- [guides/foundation.md](guides/foundation.md) — foundation layer, driver/foundation boundary, contract patterns
- [guides/audio.md](guides/audio.md) — audio pipeline architecture and format handling
- [guides/music_player.md](guides/music_player.md) — music-player pipeline and track control model
- [guides/asset_banks.md](guides/asset_banks.md) — banks, cursors, and control mapping
- [guides/input-maps.md](guides/input-maps.md) — an application's controls and what binds them
- [guides/input_system.md](guides/input_system.md) — input actions, controls, and dispatch
- [guides/input_gestures.md](guides/input_gestures.md) — gesture recognition and command bindings
- [guides/displays.md](guides/displays.md) — display/touch configuration and pixel pipeline
- [guides/midi.md](guides/midi.md) — the MIDI transport surface and synthesis composition
- [guides/compute_heavy_modules.md](guides/compute_heavy_modules.md) — patterns for emulators, codecs, and compute-intensive workloads
- [guides/rig.md](guides/rig.md) — hardware rigs: scenarios, rig profiles, backends, and unattended test runs

## Modules

Module documentation is colocated with each module implementation under
[modules/](../modules/). Each module's `manifest.toml` declares its
ports, resources and capabilities (the loader takes a module's facts only
from its signed manifest), its `mod.rs` declares its params
(`define_params!`), and its `README.md`, where it has one, documents its
behaviour.
