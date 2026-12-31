# ABI Layers & Contracts

Every API the kernel exposes to a module belongs to exactly one of
five layers. Pick the right layer up front when adding a new API;
wrong layer = redraw before coding.

| Layer | Source | Who may reach it | Contents |
|-------|--------|------------------|----------|
| `kernel_abi` | `crates/fluxor-abi/src/kernel_abi.rs` | Every module (implicit) | Primitives the kernel owns: `SyscallTable`, channel, timer, buffer, event, log, random, arena, poll/answer, query keys, BIND_IRQ, STREAM_TIME |
| `hal` | `crates/fluxor-abi/src/contracts/hal/*.rs` | Modules that claim the hardware contract in their manifest | Privileged hardware contracts — portable abstraction of peripherals (GPIO, SPI, I2C, PIO, UART, ADC, PWM, PCIe) |
| stable module contracts | `crates/fluxor-abi/src/contracts/` (net, storage, key_vault, workload, input, telemetry, …) | Any consumer module | Portable module-provided contracts. Channel-served protocols live here too. |
| `internal` | `crates/fluxor-abi/src/internal/*.rs` | Kernel and first-party orchestrator modules only | Kernel-private orchestration: bridge, fault monitor, reconfigure, flash raw, platform MMIO/DMA/PCIe. Not public; not an extension point. |
| `platform` | `crates/fluxor-abi/src/platform/`, `src/platform/*.rs` | Chip-specific drivers in `modules/drivers/`, plus the owning platform | Chip- and host-specific raw register bridges and layout constants. Not public; not portable. |

Adding a new chip is a new `platform/<chip>/*` tree plus its hardware
drivers — no changes to the upper layers. Keep new APIs in the narrowest
layer that can own them, and do not expose `internal` or `platform`
contracts to portable application modules.

## Kernel primitives — `kernel_abi`

Source: `crates/fluxor-abi/src/kernel_abi.rs`.

Every PIC module receives a `SyscallTable` at init. Beside its `version`
word it holds exactly:

- `channel_read` / `channel_write` / `channel_poll` — direct channel I/O: one record per write, whole or not at all; reads a byte stream over the records' payload
- `channel_peek` — copy from the head of a channel without consuming: a FIFO's stream, or a mailbox's READY record (frame-aware consumers inspect a header before committing to consume)
- `channel_discard` — drop the next `len` bytes of a FIFO's stream without copying, what is buffered now and the rest as it arrives, or release a mailbox's READY record whole (the consuming half of a whole-frame read, and a whole-frame drop)
- `heap_alloc` / `heap_free` / `heap_realloc` — per-module heap
- `telemetry_enabled` — a pointer to the kernel's word that is non-zero while a telemetry consumer is subscribed (null where the module cannot read it, which means emit unconditionally)
- `provider_open` / `provider_call` / `provider_query` / `provider_close` — handle-scoped contract dispatch. `provider_call` takes six words: the handle, the op, one flat `arg` record (direction and maximum from the registry; a small answer is written back into it) and one bulk `data` span, valid for the call only; neither carries an address or a handle. A module selects one provider of a contract with `provider_open(contract, kernel::BIND, arg)`: `arg = [NAME][len][name]` names an instance-keyed layer (or `platform`, the platform's own provider beneath the graph), `[PORT][port_type][index]` the module at the other end of one of the caller's ports (an edge contract). The bound handle routes every later op to that provider, and a handle an op through it mints comes back routed to the same provider.

Everything else goes through `provider_*`. The kernel tracks each
handle's bound contract and routes calls to the contract's vtable;
contracts can delegate further to a PIC provider module registered
through the loader.

`ABI_VERSION = 1`. There is no backwards-compatibility layer — every
module is built against the current shape.

## Contracts

Contract ids are 16-bit values declared in the ABI registry
(`crates/fluxor-abi/registry/registry.toml`, generated into
`abi::registry`; the kernel's dispatchers name them through
`src/kernel/module/provider.rs::contract`). Each id corresponds to a
contract file under `crates/fluxor-abi/src/contracts/` that defines its
opcodes, arg payloads, and response semantics.

### HAL contracts — portable hardware transport

| Contract | Id | Provider | Notes |
|----------|----|----------|-------|
| `HAL_GPIO` | `0x0006` | Kernel (RP, bcm2712) | Claim, set direction, drive and read level; watch edge on RP alone |
| `HAL_SPI` | `0x0007` | PIC (`spi_pl022`) | Open with freq/mode/cs, async transfers |
| `HAL_I2C` | `0x0008` | PIC (`i2c_dw`) | Write / read / write-read with slave addr |
| `HAL_PIO` | `0x0009` | PIC (`pio_rp`) | Stream alloc, register bridge, cmd transfer |
| `HAL_UART` | `0x000A` | PIC (`uart_pl011`) | Open / configure / write / read / poll; `READ` and `WRITE` take the `io` form (bytes in `data`, no `arg`, the count moved as the answer) |
| `HAL_ADC` | `0x000B` | PIC (`adc_rp`) | Open / configure / read / poll |
| `HAL_PWM` | `0x000C` | PIC (`pwm_rp`) | Open / configure / set duty |

HAL contracts describe *what* the peripheral does, not *how* the chip
implements it. A PIC provider module owns the per-chip implementation;
portable consumer modules talk to the contract, not the chip.

### Kernel service contracts — always available

These contracts are implemented by the kernel itself. Every module
can reach them without declaring anything in its manifest.

| Contract | Id | Contents |
|----------|----|----------|
| `CHANNEL` | `0x0001` | `open` (ring size), `close`, `flush`, `set_hup`, `writable`, `record_len`, `facts`, `port`, and the mailbox record's lends `acquire_write` / `release_write` / `acquire_read` / `release_read` / `acquire_inplace`; read, write, peek, discard and poll are the syscall table's own entries |
| `TIMER` | `0x0002` | `millis`, `micros`, `create`, `set`, `cancel`, `destroy` |
| `EVENT` | `0x0004` | Signalable/pollable flags + IRQ binding |

#### Kernel service backends — platform-overridable

A kernel service contract has one *default* implementation in
`src/kernel/`, and a platform may re-register the class dispatch and
vtable at platform boot with an alternate backend. The consumer-visible
surface never changes; backends differ only in what the contract's own
discovery opcodes report.

`KEY_VAULT` is not a kernel service: it is served by the `key_vault`
module a graph composes (a module-provided contract, claimed with
`requires_contract = "key_vault"`), and hardware custody is the
`key_custody` contract that module calls, served by a host provider
([security.md](security.md#hardware-custody)).

Rules for adding a backend: it must sit behind an **existing** kernel
service contract (a backend never introduces opcodes consumers must
know about), it must advertise its honest discovery answers so consumers
can adapt, and it must be visible — documented here plus a
descriptor under `modules/platform/<platform>/<name>/` (manifest-only,
not graph-placeable) so the inventory of kernel-resident code stays
complete. A hardware token reached over a fluxor bus (e.g. a secure
element on I2C/SPI) is **not** a kernel backend — that is a PIC driver
module providing the contract.

### Stable module contracts — portable

Same shape as HAL contracts — a provider (PIC module, kernel, or
platform) implements the vtable, and consumers reach it through
`provider_*`. Consumers declare the contract in their manifest with
`requires_contract = "…"`.

| Contract | Id | Provider | Notes |
|----------|----|----------|-------|
| `FS` | `0x000D` | PIC (`fat32`, `owner_fs`), platform (the host filesystem's dispatch, node-only) | Filesystem dispatch: open/read/write/seek/stat/close. |
| `PLATFORM_NIC_RING` | `0x001D` | Kernel (platform) | NIC DMA ring management: `NIC_RING_CREATE` / `INFO` / `DESTROY`. A privileged module only. |
| `PLATFORM_DMA` | `0x001E` | Kernel (platform) | Raw DMA channel allocation. Handle = channel number. Opcodes under `dma_raw::channel::*`. |
| `PLATFORM_DMA_HANDLE` | `0x001F` | Kernel (platform) | Async DMA handle with ping-pong queuing. Opcodes under `dma_raw::handle::*`; its handle polls ready when a transfer completes. Separate contract from `PLATFORM_DMA`; see the DMA section below. |
| `PCIE_DEVICE` | `0x001C` | Kernel (platform) | Handle-scoped PCIe device binding. A privileged module only. |
| `METAL_DEVICE` | `0x0024` | Kernel (bcm2712, uefi) | Device registers, DMA memory and cache maintenance for bare-metal drivers; register access needs `metal_device.mmio`, a PCIe rescan or config access `metal_device.pcie`, DMA and cache ops `metal_device.dma`. |
| `STORAGE_NAMESPACE` | `0x000E` | PIC (platform on wasm) | Directory-like name-keyed storage surface (opcode class 0x0Exx). See [storage_capability_surface.md](storage_capability_surface.md). |
| `STORAGE_OBJECT` | `0x000F` | PIC (platform on wasm) | Whole-blob byte-addressed storage surface (opcode class 0x0Fxx). See [storage_capability_surface.md](storage_capability_surface.md). |
| `IMAGE_DECODE` | `0x002C` | Platform (wasm) / PIC | Decode a byte range of a `storage.object` object, named by key, to raw pixels at a caller-named size (opcode class 0x2Cxx): `DECODE` mints a job, `RECV` drains its pixels into `data` (`RETRY` while decoding), `CLOSE` releases it. |
| `USB_HOST` | `0x001B` | Kernel (platform) — scaffold only | Handle-scoped USB host controller binding. The id is reserved and no platform serves it. |
| `WORKLOAD` | `0x0017` | Kernel (platform backends) | Platform-neutral isolated-workload surface (opcode class 0x17xx): run an isolated workload with a declared capability envelope. |
| `STREAM_CLOCK` | `0x0013` | Kernel (platform) | Generic stream-clock capability (opcode class 0x13xx) answering the `STREAM_TIME` audio-clock query independently of PIO hardware. |
| `STREAM_SELECT` | `0x0003` | PIC (`flash_rp`, `host_asset_index`, `synth_source`) — an edge contract | Restart the stream a producer writes on one edge at a position the consumer names (opcode class 0x03xx): the consumer binds `[PORT][in][index]` to the producer at the other end of its input port and calls `SELECT`; the producer is handed its own output port ref as the handle, drops what it had pending, writes the selected item and ends it with `SET_HUP`, or with `SET_ERR` when it cannot give the item whole. A position the producer does not hold is `INVALID`. |
| `TRUST` | `0x0014` | Module (`trust_store`) | Certificate-chain verification against a host's public root store (opcode class 0x14xx): the provider answers for a chain, or refuses every chain. The composer adds `trust_store` to a host graph that names `trust = "system"`; a target that cannot hold a root store lacks `trust.system`, which is why a graph names it in `[[requires_when]]`. |
| `NET_POLICY` | `0x0015` | Kernel (platform) | Packet policy and service NAT (opcode class 0x15xx): a consumer states what traffic is allowed and where a virtual address leads, and the platform decides how — the host's packet filter on a process host, the in-graph packet filter on bare metal. Tables are replaced whole and atomically, each REPLACE advancing the table's generation. A provider that records a table it cannot act on leaves the `ENFORCED` capability bit clear rather than implying enforcement. |
| `NET_ROUTE` | `0x0016` | Kernel (platform), realized by the platform or by a registered net-identity module | Node reachability (opcode class 0x16xx): the node's segments (each a local network whose gateway the node holds), peer routes (another node's segment, reached through that node) and held addresses (answered for the node with no workload owning them). Each table is replaced whole and atomically by a single bound writer and persists across that writer's exit and graph rebuilds; `READ` reports each entry as realized, pending, fenced, refused (with a reason) or unknown, so a realization the host defeats is reported rather than lost. |

`FS` STAT output is 8 bytes, `[size:u32 LE, mtime:u32 LE]`. The
contract serves random-access file I/O; streaming workloads use channel
transport instead.

`PCIE_DEVICE` `BIND` takes a selector (board alias like `m2_primary` or
`@class=<name>`) and returns a handle; subsequent ops (`CFG_READ32` /
`WRITE32`, `BAR_MAP`, `MSI_ALLOC`, `INFO`) act on the handle. Board
topology lives in `src/platform/<chip>/pcie_aliases.rs`, not in driver
code.

`USB_HOST` opcodes (`BIND`, `OPEN_ENDPOINT`, `BULK_READ` / `WRITE`,
`INTERRUPT_POLL`, `RELEASE`) are reserved, and no platform registers a
host-controller driver, so `provider_open` answers `-UNKNOWN_OP`.
First declared consumer: `modules/foundation/usb_midi_host`.

`WORKLOAD` has two placement-resolved backends: an fmod-graph backend,
which splices the workload's subgraph into the node's own graph under an
owner and its leases, and a host-process backend (a host process in an
isolation region of its own, on a process host: the workload provider, a host provider
of the node graph bound by the name `host`). Creating and driving a workload needs the
`workload.create` grant; the node's IP stack serves workloads' network lanes
with `workload.net`.

The fmod-graph backend realizes the shared posture only. The host-process
backend realizes the shared and isolated postures, and the hardened one
where it can reduce a workload's call and privilege surface; `CAPS` says
which. The posture is the isolation: the host-process source's own
isolation flag must agree with it (`INVALID` otherwise). At every posture
each process of a host-process workload starts with only the privileges it
was granted and no means to gain more, and ends with the runtime that
started it; a privileged workload is granted more, or runs without the call
filter, only when its source says so, and never at the hardened posture.
A workload handle acts for the owner whose module created it: every op on
it, and `LOOKUP` and `DESTROY` by identity, answer another owner's caller
`DENIED`, while a caller acting with the node's authority acts on every
workload. A `CREATE` staged across calls is the owner's that began it in
the same way: another owner can neither continue, find nor abandon it, and
the workload it ends in is that owner's whoever finishes it. A workload runs
for an owner of its own: both backends refuse the null identity (`INVALID`),
since everything keyed on an owner's identity would see every such
workload as one. The graph backend refuses a subgraph any of whose modules
holds a grant that reaches past the gateway (`reach = "kernel"` in the
registry) with `DENIED`, checked before anything is allocated. One subgraph holds at most 64
modules and 192 edges (`MAX_ADD_MODULES`, `MAX_ADD_EDGES`); the build
refuses a workload past either.

A workload's `CREATE` header carries its quotas: `memory_bytes` for its
state and buffers, and `storage_bytes` for what it may hold in the node's
storage, its files and its store values, charged by the platform providers
and refused with `NO_SPACE` past the cap (0 is unlimited; see
[storage](storage_capability_surface.md#what-a-workload-reaches)).

One identity is one workload, whichever backend runs it. `CREATE` for an
identity that already has a live workload answers `EXISTS`, so a caller
that lost its handle recovers it with `LOOKUP` by identity rather than
creating a second owner. The graph backend stages a subgraph a few
modules per call (`CREATE_MODULES_PER_CALL`, 4): the first call admits
the spec, copies the subgraph into the backend's own memory, reserves the
owner, opens the channels and instantiates the first batch, then answers
`IN_PROGRESS`; the caller asks again each step with the same spec, byte
for byte, until the handle comes back, so no single call holds the
scheduler for longer than a few module loads. The backend never writes
into the spec. One `CREATE` is staged at a time: any other spec answers
`BUSY` until it is published or abandoned. `LOOKUP` on the identity being
staged answers `IN_PROGRESS`, and `DESTROY` with no handle and the
identity as its argument abandons the staged `CREATE` or destroys a live
workload. A rebuild drops a staged `CREATE` with every workload.

A workload can bring its own modules (`SOURCE_FMOD_PACK`): an FXMT module
table in the caller's memory, the SHA-256 pins its modules are admitted by,
then the subgraph. The kernel copies the table into a page-aligned region
of a code pool that is 16 MiB on a 64-bit node and absent elsewhere,
validates it as it does the boot table, and admits each module only when
its full `.fmod` bytes hash to one of the pins (the digest its OCI layer
is addressed by) or the node's signing root verifies its signature;
otherwise `CREATE` fails `DENIED`; a kernel built to enforce signatures
also requires a valid signature of a pinned module. Once admitted, the
region is sealed: on a process host it is mapped read-execute, never writable and
executable at once; on bare metal its caches are made coherent for
execution, the kernel's memory being writable and executable throughout.
The subgraph's names resolve in the pack first, the node's image second.
The code is the owner's for as long as the owner lives, freed with it, on
a rolled-back add, and on a rebuild. A node without a pool answers
`UNKNOWN_OP`, and `CAPS` advertises packs only where there is one.
`MODULE_DIGESTS` lists the node's own image, `name_hash` and SHA-256 per
module, so an orchestrator pins a workload against what the node holds.

`STREAM_CLOCK` is where hosts register a dedicated clock provider. On
bare-metal RP the clock is a property of the active PIO stream, so no
provider is registered and the query falls back to `HAL_PIO`.

`HOST_PROCESS` (`0x0018`) is host-scoped, not stable: a process host's
host-process mechanics (a workload's output, exec and terminal sessions in a
workload, the commands the node runs itself, the host-process source),
registered only by
a process host's platform, with semantic constants in that host's platform
facts (`abi::platform::<host>::host_process`). Unregistered platforms return
`UNKNOWN_OP`, which doubles as discovery. Every op names what it acts on in
the handle slot: an op on a workload takes the caller's `workload` handle
(the contract declares `accepts = ["workload"]`, so the kernel resolves
that handle for its owner and hands the provider serving both contracts
its index); a terminal session and a node command are `host_process`
handles the contract mints. A terminal session belongs to the module that
opened it, under that module's owner: any other caller is answered
`DENIED`, and the session closes when its opener's owner is released or
its workload destroyed. A node command runs with the node's authority, so
only the node and an owner acting with it spawn one; what it may run is
the operator's configuration of the host's runtime binary (its process
allow-list, none unless given).

`HOST_MOUNT` (`0x0019`) is host-scoped the same way: mounting a block
device onto a directory under the operator's mount root
(an option of the host's runtime binary) and unmounting it, with semantic
constants in the host's platform facts (`abi::platform::<host>::host_mount`). The host's volume provider (a host
provider under the `mount` privilege, never the runtime) holds the policy,
told it by the spawner — the source must be a
block device, and one this node serves itself (an export of its own) only
when the image declares it a node volume, every mount point lies under the
root, every mount is `nodev,nosuid`, no symlink under the root is followed —
and answers with the kernel's answer. An unmount identifies the mount it removes by its
id, read through the held parent directory, and removes only a mount the
class itself makes at exactly that directory; removing a tree detaches the
projections inside it through a descriptor of each mount, so a rename in
the meantime never puts another mount in its place. Mount and unmount run off the
provider's lane thread and
answer `RETRY` until a repeat of the same request finds the result; each
caller holds a bounded number of jobs, uncollected results expire, and both
operations are idempotent against the host mount table. The same class
projects files with modes, a group and an atomic `..data` swap (optionally
memory-backed, the memory bounded), removes a tree without following a link or crossing a mount
(any mount inside but a projection's is `BUSY`), gives a volume's tree a
group, and makes a directory of an exact mode — the permission model the portable `fs` contract does not carry.
Making or checking a filesystem is a userland tool and goes through the
process executor.

Plus channel-served protocols (no contract id — there's nothing to
dispatch, just message formats):

- `contracts/net/net_proto.rs` — TCP/UDP control-plane framing between IP and higher layers
- `contracts/net/peer_identity.rs` — what a TLS handshake established about
  the peer, with accessors. `tls` writes the record and every consumer reads
  it through this file, so the layout is declared once rather than counted at
  each call site
- `contracts/storage/graph_slot.rs` — OTA reconfigure FMP protocol
- `contracts/storage/runtime_params.rs` — per-module-scoped `STORE` / `DELETE` / `CLEAR_ALL`

Networking has no kernel-side contract — all of it is channel-based.
Drivers (`cyw43`, `ch9120`, `rp1_gem`, `virtio_net`) exchange Ethernet
frames with the `ip` module over channels, and `ip` exchanges
`net_proto`-framed messages with consumers (`tls`, `http`, `mqtt`, …)
over channels. Netif state transitions propagate as
`MSG_NETIF_STATE` frames on dedicated `netif_state` ports.

### DMA: two distinct public contracts

DMA access is split across two separate contracts with disjoint
handle types. Drivers declare exactly the family (or families) they
need:

| Contract | Id | Opener → handle | Opcodes | Import path |
|----------|----|-----------------|---------|-------------|
| `PLATFORM_DMA` | `0x001E` | `channel::ALLOC` → raw DMA channel number | `ALLOC` / `FREE` / `START` / `BUSY` / `ABORT` | `abi::platform::rp::dma_raw::channel` |
| `PLATFORM_DMA_HANDLE` | `0x001F` | `handle::CREATE` → a DMA handle | `CREATE` / `START` / `RESTART` / `QUEUE` / `FREE` | `abi::platform::rp::dma_raw::handle` |

Manifest:
```toml
[[resources]]
requires_contract = "platform_dma"       # raw channel family

[[resources]]
requires_contract = "platform_dma_handle"    # async handle family
```

A driver that needs only one family (`spi_pl022` — channels only;
`st7701s` — handles only) declares only that one. A driver that needs
both (`pio_rp` — channels for CMD transfers, handles for streams)
declares both.

The kernel registers separate vtable slots for each contract. Each
contract's dispatcher accepts only its own opcodes; passing a handle
or opcode from the other family routes through the wrong vtable and
fails at dispatch. On top of that, every handler validates the
incoming handle shape (`is_dma_channel_handle` and `is_dma_handle`
in [`src/platform/rp/providers.rs`](../../src/platform/rp/providers.rs))
so a raw channel number passed to a handle op — or vice versa — returns
`INVALID` at the kernel boundary, not an opaque failure downstream.

Every contract id in 0..63 is a bit of a module's first grant word, so
both DMA contracts are granted like any other and neither relies on a
special-case fallback.

## Internal orchestration — `internal` layer

Source: `crates/fluxor-abi/src/internal/`, `src/kernel/module/syscalls.rs`.

The `internal` layer is kernel-private. It holds orchestration
opcodes that are part of kernel plumbing, not a public extension
surface. First-party orchestrator modules name exactly what they need in
their manifest's `grants = [...]`.

## Grants

A module may call an op only when it holds the op's grant, and that is the
whole of the kernel's authority check (`check_grant` in
[`src/kernel/module/syscalls.rs`](../../src/kernel/module/syscalls.rs)).
The registry gives every op one of three answers:

- **nothing** (`grant = "none"`): every module may call it — logging, the
  clocks, channels, timers, events, `RANDOM_FILL`;
- **the contract's own grant**: its id's bit in the first grant word, held by
  claiming the contract in `[[resources]]` or naming it in `grants`;
- **an op-level grant**: a privileged family inside a contract, held by
  naming it in `grants`.

An op the registry does not list does not exist (`UNKNOWN_OP`); one it lists but
the caller does not hold the grant for is refused (`DENIED`); a handle that
is not the caller's is `BAD_HANDLE`. The check runs on every path into a provider
— by opcode class, by handle, by selector, by query key — and a gated
module's calls through the gateway reach the same table. No module type,
trust class or name bypasses it.

| Op-level grant | Lets a module | Typical holder |
|----------------|---------------|----------------|
| `kernel.serial` | Write raw bytes to the board's serial port | `transport_buffer` |
| `timer.discipline` | Steer the kernel clock to an external source | `sntp` |
| `net_policy.replace` | Replace or clear the node's packet policy | the node agent |
| `net_route.table` | Write the node's route table and segments | the node agent |
| `net_route.stack` | Report to and take from it as the IP stack | `ip` |
| `workload.create` | Create, run and inspect workloads | a workload manager |
| `workload.net` | Serve workloads' network lanes | `ip` |
| `host_process.exec` | Run processes and terminals on the host | a node on a process host |
| `host_mount.mount` | Mount, project and remove host trees | a mount actuator |
| `reconfigure.owner` | Add a subgraph; pause, resume or free an owner | a reconfiguration driver |
| `reconfigure.ota` | Stage an OTA image | `ota_registry` |
| `metal_device.mmio` | Read and write device registers | bare-metal drivers |
| `metal_device.pcie` | Rescan PCIe, read or write config space | `nvme`, `pcie_scan` |
| `metal_device.dma` | Allocate DMA memory and maintain its cache | DMA-owning drivers |
| `seal_key` | Derive the module's own sealing key from the platform's (`SEAL_KEY_DERIVE`) | `key_vault` with `seal: hardware` |

The kernel's own contracts are granted by name: `reconfigure`, `monitor`,
`bridge`, `flash`, `diag` and `telemetry` are contracts no provider is
selected for, so a module that calls them lists them in `grants`. A
contract a module provides (`key_vault`) is claimed, never granted: the
composer refuses a grant naming one. Every grant is the registry's (`crates/fluxor-abi/registry/registry.toml`),
which also marks the ones a gated module may not hold (`reach = "kernel"`);
the composer refuses such a module and the kernel refuses to add one as a
workload.

The RP raw register bridges (`rp_raw`) act only on a peripheral instance the
caller has claimed (`raw_claim::CLAIM`): a PIO block, a PWM slice, an SPI,
I2C or UART bus, the ADC. The first module to claim an instance holds it, a
second is refused `BUSY`, and every raw op names the claim as its handle.
Pins and DMA channels are owned the same way: a raw op configures only a pin
the caller holds and starts only a channel it allocated.

A grant says which opcodes a module may call; for the raw register
opcodes the kernel bounds the address as well. A register is named by an
aperture handle and an offset, never by an address: `MMIO_OPEN` opens one of
the machine's device apertures (on bcm2712 a gigabyte of the board's device
apertures, never DRAM or an empty hole) and answers where it lies, and
`MMIO_READ32` / `MMIO_WRITE32` reach an aligned word inside it; anything
else is refused `BAD_ADDRESS`. DMA memory is named by
the handle its allocation (`DMA_ALLOC_CONTIG`, `DMA_ALLOC_STREAMING`)
minted, never by address: cache maintenance (`CACHE_FLUSH_RANGE`,
`DMA_FLUSH`, `DMA_INVALIDATE`) names that handle and a range inside it, so
it reaches the caller's own buffer and nothing else.

**New modules should not land opcodes here.** If a new surface is
genuinely needed, it goes into `kernel_abi` (as a primitive every
module can reach) or gets its own contract id with a vtable and
manifest declaration. The `internal` layer is not an "add one more
opcode" shortcut.

### Manifest schema — grants and resources

A contract a provider in the graph serves is claimed under `[[resources]]`,
and the claim is its grant:

```toml
[[resources]]
requires_contract = "gpio"
access = "exclusive"
```

Anything else the module may call is named in the top-level `grants` list —
not inside `[[resources]]`:

```toml
version = "1.0.0"
grants = ["reconfigure", "monitor", "reconfigure.owner"]

[[resources]]
requires_contract = "gpio"
access = "exclusive"
```

`[[resources]]` rejects a grant that is not a contract a provider serves,
pointing at `grants`; `grants` rejects a name the registry does not have.
`fluxor modules build` packs both into the manifest's two grant words.

### Manifest schema — native module params (`[[params]]`)

A host-provider module (`[host_provider]`), having no `.fmod`, declares its
parameter schema directly in `manifest.toml`:

```toml
version = "1.0.0"
hardware_targets = ["<host>"]

[host_provider]
runtime = "fluxor-provider-window"
channels = [{ input = "pixels", entry = "VideoRaster:bytes:262144" }]
args = ["width"]
overload = "block"

[[ports]]
name = "pixels"
direction = "input"
content_type = "VideoRaster"

[[params]]
name = "mode"
tag = 10
type = "enum"
values = ["file", "null", "window"]
default = "file"

[[params]]
name = "width"
tag = 11
type = "u32"
default = 480
range = [1, 4096]

[[params]]
name = "path"
tag = 12
type = "str"
required = true
```

`[host_provider] privileges` names what the host grants the provider beyond
an ordinary process of its host (`network_admin`, `raw_frames`,
`low_ports`, `input`, `display`, `audio`, `isolate`, `identity`; none by
default). The build refuses any other name and carries
them in the module's implementation record, so the image pins them; the
runtime grants exactly those and no others.

`[host_provider] links` names the outputs that each lead to one other host
provider (none by default). The wiring makes the pair, the composer names the
two to each other, and the host links them ([host_lane.md](host_lane.md)).

Param types: `u8`, `u16`, `u32`, `str`, `enum`. Every param carries an
explicit tag — `tag = N` in `[[params]]`, the leading literal in a
module's `define_params!` — and the tag is the wire ABI: a param keeps
its number for life, a retired one is never reused, and declaration
order carries no meaning. The manifest and the matching tag constants
in the host platform's `<name>.rs` change together or not at all.

Validation runs at config-build time, in `fluxor build` and
`fluxor build --check` alike:

- **Unknown param**: hard error with a "did you mean…" hint
  (Levenshtein-based). A module that declares no params (no
  `define_params!`, no `[[params]]`) has the empty schema, so every key
  on its entry other than the module entry's own (`name`, `type`,
  `variant`, `domain`, `protection`, `trust_class`, `max_cycles`, `irq`,
  the restart and heap keys …) is refused. The packer's flattening
  rules are mirrored, so nested objects (`eq: { low_freq: 100 }`), the
  transparent `params: { ... }` wrapper, and `_envelope`/`_config`/
  `_settings`/`_params` suffix-stripping all resolve correctly.
- **Bounds**: `range = [min, max]` bounds a numeric param's value,
  `max = N` a numeric value or a `str`'s bytes; a PIC module states the
  same in `define_params!` (`, max N` or `, range A..=B`), and its
  schema (`fluxor_abi::wire::param_schema`) carries them, every param
  bounded (its type's ceiling when it declares none: an integer's
  largest value, a `str`'s 255 bytes, a `blob`'s 65,535). The composer
  checks the packed value — YAML, a `${file:}` source and an injected
  default alike — and fails the build naming the param; `fluxor exec`
  checks the values it rewrites, and an env bind record carries the
  bounds its binder enforces.
- **Lists**: a graph may write a YAML list where a `str` or `str_chunked`
  param is expected (`peers: [a, b, c]`). The composer joins the elements
  with the ASCII unit separator (`0x1F`, `params_tlv::LIST_SEPARATOR`)
  into one string, refuses an element that contains it, and holds the
  joined length to the param's bound; an empty list is the empty string.
  The module receives an ordinary string and splits it in place with
  `fluxor_rt::list_items`, which allocates nothing. A list of integers in
  `0..=255` is a byte array, the param's raw bytes, never a list.
- **Required**: `required = true` makes YAML omission a hard error —
  use this for params with no safe default (e.g.
  `host_asset_source.path`). Mutually exclusive with `default`.
- **Schema source-of-truth boundary**: `[[params]]` is rejected on
  non-native manifests at parse time. PIC modules carry their schema
  in the binary via `define_params!`; declaring it again in the
  manifest would create two sources of truth for the same wire layout.

The wire format is identical to `.fmod` modules — same TLV stream
(`[0xFE][0x01][len_lo][len_hi][tag][len][value]…`). The tool packs
manifest defaults explicitly so every declared param shows up in the
TLV; native modules don't re-encode defaults in code.

The header's `len` (u16) is advisory. Params have no ceiling, so a blob
past 65,535 payload bytes carries `0xFFFF` there (writers saturate, never
wrap), and every reader bounds the stream by the blob's own length (the
module entry's u32) and ends the basic section at the `0xFF 0x00`
terminator: the SDK's `parse_tlv`, the kernel's tag scans, the native-module
walkers, the runtime-override merges, the extended-entry scanners (tls,
quic) and the tools.

#### Host providers

A process host's runtime binary is one binary with no optional backend. A
display, an audio device and a GPU are host providers (under
`hosts/<host>/`), processes of their own published beside the runtime; the
modules they realise (the host's display, audio, GPU and net modules) declare
`[host_provider]`, and the build writes each instance's implementation
record. The node image pins each provider binary (the record's pin):
a project that builds the provider pins what it built, any other the one
its `fluxor.lock` names, and the runtime refuses an instance whose provider
is absent or is another binary.

## Capacity profiles — `abi::config`

Source: `crates/fluxor-abi/src/config.rs`.

Module-facing capacity tunables live in one Rust file, re-exported
through `abi::config::*` so every PIC module reads one source. The file
is organised as three `profile_*` modules, exactly one of which is
selected at compile time via `cfg(target_arch)`:

| Profile | Selected for | Sample sizes |
|---|---|---|
| `profile_host` | `target_arch = "aarch64"` (process host, bcm2712, uefi) | `TARGET_CLASS = HOST`, http `MAX_CONCURRENT_CONNS = 256`, ip `MAX_TCP_CONNS = 65536`, tls `MAX_SESSIONS = 512` |
| `profile_wasm` | `target_arch = "wasm32"` | `TARGET_CLASS = HOST`, http `MAX_CONCURRENT_CONNS = 256`, ip `MAX_TCP_CONNS = 256`, tls `MAX_SESSIONS = 64` |
| `profile_embedded` | anything else (`thumbv*`) | `TARGET_CLASS = SMALL` (rp2350) / `TINY` (rp2040), http `MAX_CONCURRENT_CONNS = 4` / `1`, ip `MAX_TCP_CONNS = 8` / `4`, tls `MAX_SESSIONS = 2` |

`TARGET_CLASS` (`abi::config::target_class::{TINY, SMALL, HOST}`) is the
coarse memory class a module scales its own buffers by: TINY for a state
arena of 64 KiB or less, SMALL for 512 KiB or less, HOST above that.

Cross-subsystem invariants are enforced at compile time at the bottom of
the same file, e.g. `http::MAX_CONCURRENT_CONNS <= ip::MAX_TCP_CONNS`.
Adding a tunable means adding it to every `profile_*` module; the
`pub use ...::*` re-export is wildcarded so no extra plumbing is
required at the call site.

### Kernel capacity is not ABI

The kernel's own capacity — state and buffer arenas, the RP override-merge
buffer, the log ring, the elastic region, heap segments, module and bridge
slots, the code-size ceiling — is NOT in this file. (Module params need no
arena: the kernel borrows them from the config blob in place.) It lives in
`src/kernel/config.rs`, one profile per shape of kernel
(`profile_process`, `profile_soc`, `profile_server`, `profile_static`,
`profile_mcu`),
selected by the kernel's memory capabilities (`process-host`, `boot-zone`
with or without `dtb`, `pool-zone`, or none), which the target TOML's
`[kernel] profile` must agree with; the arenas and the RP per-silicon
figures come from the target TOMLs through `build.rs` → the kernel facts
(`kernel::config::facts`).
Everything in `crates/fluxor-abi` is hashed into the ABI-surface digest, so
a kernel size stated here would make raising it an ABI epoch and a
workspace republish though no module reads it.

A module that needs a kernel figure asks at runtime: the module-slot
count is `internal::reconfigure::SLOT_CAPACITY` (monitor and reconfigure
size their per-slot walks by it). A tools gate (`kernel_capacity_gate`)
fails if a kernel capacity constant appears in the srcpin's file set
or in module source.

## Platform layer — not public

Chip-specific register bridges and layout constants (`platform::rp::*`,
`platform::bcm2712::*`, `platform::<host>::*`). Only drivers under
`modules/drivers/` and the owning platform may reach these. They are
not portable, and there is no stability promise — a new chip port
rewrites this layer.

## Appendix — numbers and class routing

Every ABI number is declared once, in
[`crates/fluxor-abi/registry/registry.toml`](../../crates/fluxor-abi/registry/registry.toml), and
generated into `abi::registry` by `fluxor abi-regen`. A contract's id is its
opcode class byte, its vtable index, its bit in the first grant word and the
contract field of its handles; ids are dense from `0x00`.

### Handles

Every handle a module holds is a word the kernel minted:

```
bit 31  30        24 23          15 14                    0
 +---+-------------+---------------+-----------------------+
 | 0 |  contract   |  generation   |        index          |
 +---+-------------+---------------+-----------------------+
```

The split is the registry's (`handle_contract_bits`, `handle_generation_bits`,
`handle_index_bits`; `abi::kernel_abi::handle::{encode, decode}`), so a
negative value is always an answer. A native handle — a channel, event, timer
or lend — names its slot in the kernel's own table. Every other handle names
a route: the kernel's record of which provider serves it (a module, or the
platform) and what that provider calls it. A provider — kernel, platform or
PIC module — returns and receives only its own index, a non-negative `i32`
it chooses; an op the registry marks as minting (`mints`, `scoped_mints`,
`minted_mints`) has its answer wrapped in a route. A slot's generation moves
each time it is claimed, so a handle kept past its close names nothing
(`BAD_HANDLE`), and a routed handle answers only its minter's owner. Routes are
claimed next-fit from a table sized by the boot plan (the `handles` pool: the
platform's provider tables plus a reserve for module providers' handles); a
mint past it is `NO_SPACE`, counted. `HANDLE_POLL` asks the handle's contract
(`ProviderVTable::poll`).

A provider signals the module that minted one of its handles through a
doorbell. An op the registry marks `signals` (`storage.namespace::SUBSCRIBE`,
`gpio::WATCH_EDGE`, `pcie_device::MSI_ALLOC`) mints a handle whose route owns
a kernel event slot for the minter; the kernel hands the provider the
doorbell (`kernel::BIND_DOORBELL`, `abi::kernel_abi::doorbell`), and the
provider rings it — the platform directly, even from an interrupt handler, a
module with `kernel::DOORBELL_RING`. The handle then polls `POLL_IN` once per
ring and its minter is woken; a ring after the handle closed rings nothing.

- Contract `kernel` (id `0x00`) carries the kernel primitives (LOG_WRITE,
  HANDLE_POLL, ARENA_GET, RANDOM_FILL, STREAM_TIME, …), documented in
  [`kernel_abi`](../../crates/fluxor-abi/src/kernel_abi.rs). Modules may not
  `provider_open` it.
- Contracts marked `route = "class"` in the registry (the kernel and the
  orchestration, telemetry, resource and raw-bridge surfaces) reach the kernel
  by their opcode class ahead of any handle.
- The opcode → grant mapping is the registry's (`abi::registry::op_grant`);
  an opcode the registry does not list does not exist.
- Capability discovery has one shape. A contract with capability bits has
  a `CAPS` op at low byte `0xFF`: `handle = -1` or a bound handle, no
  `data`, `arg` out exactly four bytes holding the `u32` word
  (`kernel_abi::caps_word`), answering 0. Every provider of such a contract
  implements it, so `UNKNOWN_OP` from `CAPS` means no provider; no contract has
  a separate presence probe, and a graph that needs a provider says so at
  composition (`requires_contract`, a target capability). A contract whose
  optional parts are properties of one attached device answers them in a
  description record instead (`storage.block` `DESCRIBE`).

## Provider registration

A PIC provider module (the HAL and FS providers above) says so in its
manifest and serves the contracts through one entry point:

```toml
# manifest.toml
provider_contracts = ["pwm"]
```

```rust
#[cfg_attr(not(feature = "host-test"), export_name = "module_provider_dispatch")]
#[cfg_attr(not(feature = "host-test"), link_section = ".text.module_provider_dispatch")]
pub unsafe extern "C" fn pwm_dispatch(
    state: *mut u8, handle: i32, opcode: u32,
    arg: *mut u8, arg_len: usize, data: *mut u8, data_len: usize,
) -> i32 { /* ... */ }
```

The packer writes the contracts into the signed manifest (its provides
block, at most four), and refuses a module that names contracts without
defining `module_provider_dispatch`, or defines it without naming any.
After `module_new()` returns Ready the loader registers the module for each
listed contract with the same dispatch, state and selector; the dispatch
tells them apart by the opcode's class byte. There is no runtime
registration syscall and no export to ask: a module whose manifest names
none is not a provider. Only contracts the registry marks
`module_provided` may be named (`abi::registry::module_providable`): the
HAL contracts, FS, the storage namespace/object contracts and the runtime
parameter store. The packer and the kernel both refuse any other.

A provider's manifest may say `provider_scope = "workloads"` (manifest flag
`FLAG_WORKLOAD_SCOPE`): its layers then serve every workload and not the
node, rather than its own owner. Only a node-owned module registers one,
and only for a contract the registry marks `workload_served` (`fs`); the
kernel refuses anything else `DENIED`. Inside such a layer's frame the
module may charge the caller's owner's storage line
(`resource::LEDGER_CHARGE`, grant `resource.owner_charge`).

An instance-keyed provider (a fat32 with a `volume:` param) also defines
`module_provider_selector(state) -> u32`, the selector it registers under,
computed from its own config.

## Capabilities

Source: `src/kernel/module/syscalls.rs`.

One gate, `check_grant`, decides every `provider_*` call: the op's grant
(see [Grants](#grants)) against the two grant words the caller's manifest
packs. An op answered by a handle's provider also needs that handle's
contract. A module that declares nothing holds nothing beyond the free ops:
no contract, no privileged family. This is what forces privilege to be
declared explicitly rather than inherited by default — there is no trust class and
no module type that grants anything.

## Module categories

In-repo modules live in one of four trees; app modules live in sibling
repositories. The tree enforces where a module is *allowed* to reach,
not what it *happens* to touch. `drivers/`, `foundation/`, and
`fixtures/` hold PIC modules loaded at runtime as `.fmod` artefacts;
`modules/platform/<platform>/` holds a platform's own modules: `.fmod`s
that bind its host surfaces, descriptors of the modules its host providers
serve, and the seam the runtime implements itself.

### Drivers — `modules/drivers/`

Touch hardware directly. Use HAL contracts (`HAL_SPI`, `HAL_PIO`, …)
or platform raw-register bridges. Named after what they drive
(`cyw43`, `ch9120`, `nvme`, `rp1_gem`, `st7701s`, `enc28j60`, `ena`, …).
Platform-coupled by design; not expected to be portable.

Providers for HAL contracts also live here (`spi_pl022`, `i2c_dw`,
`pio_rp`, `uart_pl011`, `adc_rp`, `pwm_rp`, `flash_rp`).

### Foundation — `modules/foundation/`

Touch stable module contracts (FS, net_proto channels), kernel
primitives, and timers/events. No direct hardware.

Examples: `ip`, `tls`, `dns`, `fat32`, `wifi`, `quic`.

A small set of **first-party orchestrator modules** under this tree
(`reconfigure`, `graph_slot`, `ota_ingest`, `monitor`) also import
from `internal::*` and `platform::*` directly — these are the modules
that implement kernel orchestration in PIC form, so they sit at the
foundation layer by location but reach downward into layers normally
reserved for drivers. They are required to name the matching grants in
their manifest's `grants = [...]`. Treat them as
kernel-adjacent, not as typical foundation modules: new foundation
modules must not take this shape.

### App — sibling repositories

Application-specific compositions. Free to consume any foundation or
driver output over channels. App modules live in sibling
repositories (grove, spectra, wave), built against the Fluxor SDK
and loaded like any other PIC module. Examples: `codec`, `drum`,
`effects`, `mixer`, `sequencer`, `synth`.

### Fixtures — `modules/fixtures/`

Probes, load generators, and protocol-surface demonstration modules —
built and loaded exactly like foundation/app PIC modules, but not
part of the stable module vocabulary and never shipped in a product
graph. Examples: `load_gen`, `test_fault`, `irq_probe`, the
`iso_*` EL0-isolation probes, the `nvme_*_probe` bring-up probes,
`synth_source`, and the `echo_anchor`/`echo_worker` continuity-role
demonstration pair. Keeping them out of `foundation/`
preserves that tree's stable-vocabulary property (shadowing a
foundation name is a build error; a fixture name carries no such
weight). Fixtures are not publishable via `fluxor publish`.

### Platform — `modules/platform/<platform>/<name>/`

A platform's host surfaces. Each is a `.fmod` (a `mod.rs` beside the
manifest), or a manifest-only descriptor of a module a host provider serves
(`[host_provider]`: the build writes the instance's implementation record,
and the host's host-provider hook runs that provider, a process of its own
under `hosts/<platform>/`). A descriptor's `manifest.toml` is read by the
config tool for validation and the provider's argument.

The platform subdirectory makes the binding explicit:

| Subtree                 | Binding                                                                                  | Examples                                                |
|-------------------------|------------------------------------------------------------------------------------------|---------------------------------------------------------|
| `modules/platform/<host>/` | A process host: the modules its host providers realise (`[host_provider]`), and `.fmod`s over its `fs` binding | the host's display, audio, GPU, net, pointer and surface-traits modules, its frame-level ethernet module and the key-custody token (served by `fluxor-provider-window`, `-playback`, `-gpu`, `-net`, `-eth`, `-hsm` and the host's input provider); PIC modules over the `fs` contract: `host_asset_source`, `host_asset_index`, `host_file_watch` |
| `modules/platform/wasm/`  | Browser APIs (Canvas, WebAudio, DOM, fetch)                                            | `wasm_browser_canvas`, `wasm_browser_audio`, `wasm_browser_keyboard`, `host_browser_fetch` |

Served vs PIC is a **deployment** distinction: a host provider holds what
a module cannot (a window system, a sound device, a terminal, a frame
socket), out of the runtime's process. Selection is orthogonal —
`stacks/*.toml` route logical surfaces (`display`, `audio`, `net`) to
either a PIC driver or a served module via board/family/platform match
keys, with no per-stack-file knowledge of the deployment shape. The
multi-platform model is documented in
[wasm_platform.md](wasm_platform.md) and
[wasm_browser_host.md](wasm_browser_host.md).

A served module's manifest carries `[host_provider]`. Its `[[params]]`
schema is read by the config tool, which states the params as words of the
provider's argument; the kernel reads only its own tags and the record.
See "Manifest schema — native module params" above for the schema
language.

## What the kernel is

The kernel moves bytes, touches registers, and wakes ISRs. It does
not know what TCP is, what TLS is, what MQTT is, what HTTP is, or
what audio looks like. Every protocol, every domain, every piece of
application logic lives in a module.

### What may live in the kernel binary

Exactly three kinds of device- or service-shaped code are allowed to
compile into the kernel binary; everything else is a PIC module:

1. **Raw register/boot bridges** behind platform contracts —
   PCIe binding, DMA, NIC rings, GPIO, MMU/GIC/boot code in
   `src/platform/<chip>/`.
2. **Kernel service contract implementations** and their
   platform-overridable backends (CHANNEL, TIMER, EVENT) — each
   backend documented above with a descriptor under
   `modules/platform/<platform>/`.
3. **Native modules** — host-API drivers that are manifest-declared
   under `modules/platform/<platform>/<name>/` and therefore visible to
   the config tool and inventory.

Anything device-shaped in the binary that is not manifest-visible or
listed in the backends table is drift by construction — it bypasses
the mechanism that keeps kernel-resident drivers accountable.

## Vocabulary admission

Fluxor owns every shared naming and numeric namespace — `CONTENT_TYPES`
wire bytes, `CAPABILITY_NAMES`, the ABI registry's contract names and ids,
grants, handle tags. Centrality is what makes cross-repo wiring
and drift-guarding possible, so the tables stay here; the question is
only what earns an entry. Apply this two-question test to every
proposed name:

1. **Does the kernel or fluxor tooling need it to route, validate, or
   gate?** A wire byte the kernel routes by, a manifest name the config
   compiler validates, a contract id with a vtable, a grant —
   central, no debate.
2. **Is it a substitution point across repo boundaries?** Could a
   producer or consumer from a *different* sibling plausibly sit on
   either end of the edge? If yes — central: surfaces exist precisely
   so siblings interoperate without depending on each other. If the
   only parties that will ever speak it are a matched pair inside one
   sibling — it stays sibling-private, riding a generic envelope.

Fail both questions and the name does not land, however useful it is
to the sibling proposing it.

**Envelope vs. payload.** Central vocabulary names the envelope — the
generic, substitutable surface. The payload schema inside it is
sibling-owned. `EventTimelineVideo` / `EventTimelineAudio` are the
canonical example: the surface declares "frame-aligned event stream,
video/audio flavour" and receivers parse the sibling-defined inner
packet; the producer's application identity never enters the table. The GPU
capabilities follow the same split (`gpu.render` / `gpu.compute` are
central; renderer-level semantics live in the sibling that owns them).
Any sibling that needs private semantics gets them this way — never by
minting a central name.

**No implementation enumerations.** A name must identify *what the
data is*, not *which implementation produced it*. Codec identity is
the standing example: encoded surfaces are the generic `AudioEncoded`
/ `VideoEncoded`, and codec identity travels in-band, in the stream's
`STREAM` record as a `vocabulary::CODECS` byte, with the codecs a port
can carry declared as a stream fact (`av_capability_surface.md` §1.1,
§2.1) — per-codec content types are rejected. The same reasoning bars
per-vendor, per-chip, or per-protocol-revision forks of any existing
surface; those are facts or in-band discriminants, not names.

**Review smell.** If evaluating a table addition requires
understanding one sibling's internals, the entry is in the wrong
place. A central name must be reviewable from its own definition:
what bytes flow, what substitutes for what, and what the kernel or
tooling does with it.

## Boundary rulings

Standing decisions on ABI vocabulary and surface placement. Code
comments may summarise these; this section is the authority. Each
ruling records the condition under which it reopens.

### Fluxor's own vocabulary at the kernel boundary

A `handle` (what a call opens and later names), an `answer` (the negative
return value: one registry row per meaning, `answer::INVALID`,
`answer::RETRY`, …) and poll flags are Fluxor's words at the kernel/module
boundary. A host's words for its own mechanisms (a descriptor, a host
`errno`) appear only in that host's binding, which translates at its
boundary (one translation in each host binding). Higher-level orchestration
vocabulary is native Fluxor (`owner`, `workload`, `lease`, `posture`,
`endpoint`, `drain`, `grant`); an orchestrator's vocabulary lives in the
orchestrator, which translates at its boundary. No user, group or mode bit
crosses the portable surface: those are the host-process platform contract's
alone, and the `tenancy-vocabulary` hygiene rule refuses them elsewhere. The
same rule holds the portable surface, `src/kernel/` and these architecture
docs to neutral words for host mechanisms (`MECHANISM_WORDS` in
`tools/src/hygiene.rs`): they say what is guaranteed, and only
`src/platform/<p>/` and `crates/fluxor-abi/src/platform/<p>/` say how one host realizes
it. A ruling that must name a backend sits inside a reasoned exempt block
(`VOCABULARY_EXEMPT_BEGIN` / `VOCABULARY_EXEMPT_END` in the same file: an HTML
comment in Markdown, a line comment in Rust).

Reopens if: a value is answered that no registry row names, or a host
word is needed outside its binding to say what a handle or an answer
means.

### Source organisation: area directories

Kernel source lives under area directories that consolidate similar
concerns: `src/kernel/{boot,exec,ipc,mem,module,pcie,security,sys,usb,workload}`.
The kernel root holds only `mod.rs` and the capacity profiles
(`config.rs`). The SDK is three crates, each organised by what it
holds: `crates/fluxor-abi` (`contracts`, `internal`, `platform`, `wire`,
the registry, and the ABI-surface pin machinery `abi_surface.rs` /
`abi_surface/srcpin.rs`, path-referenced by `tools/src/abi_pin.rs` — see
[abi_surface.md](abi_surface.md)), `crates/fluxor-sdk` (`assets`, `cores`,
`crypto`, `gpu`) and `crates/fluxor-rt` (the module runtime, one file per
concern).

### What a module links

A module links four crates: the three above and `crates/fluxor-contracts`
(`fluxor-contracts`), which the runtime depends on for the params layout
and its walk. The ABI-surface digest hashes `crates/fluxor-abi`
and `crates/fluxor-contracts/src`, so the ABI is the first and the contracts' vocabulary;
the SDK and the runtime are library code outside it. Linking the contracts
crate into a module adds nothing to the digest: it is the same source the
kernel and the tools already link, which is the point — a module that
composes a graph (`graph::plan`) and encodes it (`graph::encode_into`)
sends exactly what the kernel's admission decodes, with no second codec to
drift. The codec stays in `fluxor-contracts` rather than moving into
`fluxor-abi`: it is a host and tool vocabulary as much as a module one, and
the ABI crate carries only what a module and the kernel exchange.

A module gets the crate with `alloc` off: what returns a vector
(`graph::encode`, `plan::compose`, `plan::plan`, the owner-log records)
does not exist for it, and the allocation-free forms do. What the module's
link keeps of the crate is held to the position-independence rules; the
module guide ([module_architecture.md](module_architecture.md)) says how.

An area earns a new directory when a concern stops reading as one
of the existing areas — prefer widening an existing area over
minting a new one.

### Host-process semantics live outside the stable native surface

The stable workload contract (`0x0017`) carries only the native core
(CREATE / START / WAIT / portable SIGNAL / DESTROY / PAUSE / RESUME /
LOOKUP / MODULE_DIGESTS / OPTIONS / CAPS, the network-lane ops `LANE` /
`NET_PROVIDE` / `NET_LANE_TAKE` / `NET_LANE_ADMIT` / `NET_RESOLVER`, plus
the header). Host-process mechanics — the PROC_* opcodes (the node's own
commands), SOURCE_HOST_PROCESS and its CAPS, and the session records of a
command, a terminal or a workload's own output — live in the host-scoped
class `abi::platform::<host>::host_process`, registered only by a process
host's platform; unregistered = `UNKNOWN_OP` = discovery. A command or a terminal
joined to a workload is a session on the workload provider's lanes, named
by the workload's identity, never an op on its handle.
The workload `CAPS` word holds the postures in byte
0, the source kinds in byte 1 (bit 8 an fmod graph, bit 10 a graph with
its own modules, bit 9 the host-process source the host-process backend
defines), the optional ops in byte 2 and the network fields in byte 3. The generic kernel carries no host vocabulary: the
process executor's handles are routes to the host platform's provider like
any other.

### Container isolation: generic primitive in fluxor, OCI policy in nanocloud

The isolation mechanism is the host's workload provider. It needs host
`std` and the host's privilege, and nanocloud has no std-native code — it is
entirely no_std PIC modules run by the host's runtime binary. So the
mechanism cannot be a nanocloud module, and it is not the runtime's either:
it is a host provider process of its own, started by the spawner under the
`isolate` and `identity` privileges and enforcing the operator's policy,
reduced to a generic isolation primitive that knows no OCI format: its plan
takes explicit parameters (argv, root, isolation), its resource limits come
solely from the portable `ResourceEnvelope`, and the workload CREATE source
section carries explicit spawn params (`[flags:u8]` isolated / read-only
root / capability addition / no syscall filter, then length-prefixed root,
argv, env, cwd, user, numeric groups and, when flagged, the added
capabilities — the layout at
`abi::platform::<host>::host_process::SOURCE_HOST_PROCESS`) rather than a
workload package directory path. Nanocloud owns the OCI→params mapping — the
policy half — mirroring how the nanocloud CLI is built: a PIC fmod owning
logic plus fluxor host native modules for host facts.

What an isolated workload is confined by — its identity domain, its root
and devices, the capability and syscall limits on every process, and how a
session joins it — is the host's, and its host docs ([host docs](../hosts/))
state it.
