# Limit register

The complete list of the system's deliberate hard ceilings. Two families:

- **Identifier widths** — wire/ABI commitments. The rule: no identifier
  space may become the binding limit before a memory pool does on any
  targeted deployment class. An id-shaped ceiling found in source but
  absent here is a bug.
- **Deliberate caps** — policy ceilings and sanity bounds that are meant
  to bind (or to catch runaway), with the reason recorded.

Each row names the defining `const` and its source file; the recorded
value is the aarch64/host profile's where a constant is per-profile.
The register and the source are kept in lockstep: editing a constant
means editing its row here in the same change.

A host's own ceilings — its platform, its host providers and its target
file — are kept in a register of the same form among that host's docs
([host docs](../hosts/)), and the same gate checks them with this one.

## Profiles

The deployment classes a per-profile ceiling can belong to. Each label names the
`cfg` predicate that selects it, and the gate derives every declaration's profile
by mapping the predicates that actually guard it — composing an enclosing
`mod profile_*`'s with the declaration's own — through this table.

Declared here rather than built into the gate because these are the project's own
deployment classes; a gate that invented the names would be asserting a
vocabulary nobody agreed to. A predicate with no label FAILS, so a new silicon or
feature split cannot arrive with its limits undescribed.

A row's profile field joins labels with `+` (`embedded+rp2040`), and `*` means the
declaration is unconditional.

```limit-register-profiles
host         | target_arch = "aarch64"
wasm         | target_arch = "wasm32"
embedded     | not(any(target_arch = "aarch64", target_arch = "wasm32"))
rp2040       | fluxor_abi = "thumbv6m"
rp2350       | not(fluxor_abi = "thumbv6m")
chip-rp2040  | feature = "chip-rp2040"
rp           | feature = "rp"
mcu          | feature = "pool-zone"
non-mcu      | not(feature = "pool-zone")
non-rp       | not(feature = "rp")
rp-small     | any(feature = "chip-rp2040", feature = "chip-rp2350b")
kernel-vm    | feature = "kernel-vm"
no-kernel-vm | not(feature = "kernel-vm")
rp2350-chip  | all(feature = "rp", not(feature = "chip-rp2040"))
rp2350-abi   | fluxor_abi = "thumbv8m"
non-rp2350-abi | not(fluxor_abi = "thumbv8m")
off-host     | not(target_arch = "aarch64")
process      | feature = "process-host"
non-process  | not(fluxor_process)
soc          | all(feature = "boot-zone", feature = "dtb")
aarch64-metal | feature = "aarch64-metal"
server       | all(feature = "boot-zone", not(feature = "dtb"))
boot-sized   | any(feature = "process-host", feature = "boot-zone")
static-tables | not(any(feature = "process-host", feature = "boot-zone"))
static       | not(any(feature = "process-host", feature = "boot-zone", feature = "pool-zone"))
rp-large     | all(not(target_arch = "aarch64"),not(feature = "chip-rp2040"),not(feature = "chip-rp2350b"),)
```

## Kernel capacity is not ABI

The kernel's own capacity — `STATE_ARENA_SIZE`, `BUFFER_ARENA_SIZE`,
`CODE_REGION_SIZE`, `MAX_MODULE_CONFIG_SIZE` (RP only), `LOG_RING_CAPACITY`,
`ELASTIC_REGION_SIZE`, `HEAP_SEGMENTS`, `MAX_MODULES`, `MAX_BRIDGES`,
`MAX_MODULE_CODE_SIZE`, `PROVIDER_CHAIN_DEPTH`, `EDGE_SERVERS` — is stated in
`src/kernel/config.rs`, one profile per shape of kernel (`profile_process`,
`profile_soc`, `profile_server`, `profile_static`, `profile_mcu`), which the
kernel selects by how it gets its memory: `process-host`, `boot-zone` with or
without `dtb`, `pool-zone`, or none of them. The target TOML's `[kernel]
profile` names the same profile for the composer, and the build refuses a
target where the two disagree. Every profile's arenas come from its target
TOML's `[kernel]` section through the kernel facts (`config::facts`), which
build.rs generates, and so do the mcu profile's per-silicon figures. It is never
restated in `crates/fluxor-abi` or `crates/fluxor-contracts/src`: those trees are hashed into
the ABI-surface digest, so a kernel size there turns raising it into an ABI
epoch and a workspace republish although no module reads it. Raising one of
these is a kernel rebuild and a row edit here — nothing more: the composer
reads the profiles as data (`tools/src/capacity.rs` embeds
`src/kernel/config.rs`), so its figures follow on the tools rebuild.

A module that needs a kernel figure asks at runtime — the module-slot count is
`internal::reconfigure::SLOT_CAPACITY` — or scales its own buffers by the SDK's
coarse `abi::config::TARGET_CLASS` (`TINY`, `SMALL`, `HOST`).
A tools gate (`kernel_capacity_gate`) fails if a kernel capacity constant
appears in the srcpin's file set or in module source. The process host, bcm2712
and uefi are separate profiles, so a kernel running as a host process is not bound
to a Pi 5's linker regions; on bcm2712 `linker/memory-bcm2712.x` asserts the kernel's RAM ends
below the firmware's region at `0x2E00_0000`.

## Constraints

Values are only half of a resource envelope. `MAX_SESSIONS` being 512 and
`MAX_TCP_CONNS` being 65536 are both true, both checked above, and neither says
that the first must not exceed the second — so a tuning pass that lowered the
connection table below the session table would break an invariant no row covers.

These relations are exactly what gets missed when sizes are retuned per silicon,
because a retune moves many numbers at once and the constraint between two of
them is nobody's edit. Recording them here makes the couplings a list a reviewer
can read, and the gate checks each one is still ENFORCED — not merely still
described.

Two forms:

- `relation | <source path>` — the relation must be the CONDITION of an
  `assert!` in that file. Not its message: a coupling stated in an assert's
  failure text reads convincingly while enforcing nothing.
- `relation | derived` — for a relation no single compilation can see, where both
  sides are register rows named `NAME@path`. Two PIC modules on one channel
  cannot assert about each other's constants, so the check is that both sides
  have the same recorded right-hand side. Identical derivation is stronger than
  the inequality it stands in for.

```limit-constraints
tls::MAX_SESSIONS <= ip::MAX_TCP_CONNS | crates/fluxor-abi/src/config.rs
http::MAX_CONCURRENT_CONNS <= ip::MAX_TCP_CONNS | crates/fluxor-abi/src/config.rs
ip::MAX_DG_ENDPOINTS <= ip::MAX_TCP_CONNS | crates/fluxor-abi/src/config.rs
ip::MAX_TCP_CONNS <= 65536 | crates/fluxor-abi/src/config.rs
ip::MAX_LOCAL_ADDRS <= 4096 | crates/fluxor-abi/src/config.rs
http::ARENA_WORKING_SET_CONNS <= http::MAX_CONCURRENT_CONNS | crates/fluxor-abi/src/config.rs
tcp::MSS as usize + 14 + 20 + 20 <= MAX_FRAME_SIZE | modules/foundation/ip/mod.rs
MAX_PACKET_HOLD <= PACKET_HOLDS_MAX | modules/foundation/ip/mod.rs
HO_SRC_ENTRIES >= tcp::MAX_TCP_CONNS | modules/foundation/ip/mod.rs
TELEMETRY_RING_CAPACITY >= pstatus_round(MAX_MODULES) | src/kernel/config.rs
RETX_BUF_SIZE <= tcr::TS_SEND_MAX | modules/foundation/tls/continuity.rs
RECV_BUF_SIZE <= tcr::TS_RECV_MAX | modules/foundation/tls/continuity.rs
DELIV_CARRY_MAX + VAULT_SEAL_OVERHEAD <= tcr::TS_DELIV_BYTES | modules/foundation/tls/continuity.rs
VAULT_SEAL_OVERHEAD == tcr::TS_DELIV_SEAL | modules/foundation/tls/continuity.rs
tcp::REORDER_SLOTS <= tcr::TS_OOO_MAX | modules/foundation/ip/continuity.rs
CONT_OUT_NEED <= 64 * 1024 | modules/foundation/tls/continuity.rs
CTRL_PAYLOAD_MAX + FMP_HDR_SIZE <= CTRL_RING_BYTES | modules/foundation/link/mod.rs
MODULES_BLOB_CAPACITY <= MAX_MODULES_BLOB_SIZE | src/platform/wasm/mod.rs
```

## Identifier widths

| Id | Width | Ceiling | Symbol | Source | Value | Binds instead / notes |
|---|---|---|---|---|---|---|
| TCP/HTTP `conn_id` (net-proto wire) | u16 LE | 65535 | `MAX_TCP_CONNS` | crates/fluxor-abi/src/config.rs | 65536 | The host table is exactly the id space (ids 0..65535); 256 on wasm, 8 on rp2350, 4 on rp2040, where a listener holds one beside the streams it accepts. A record is ~6 KiB on aarch64, 2.2 KiB on rp2350 and ~0.7 KiB on rp2040, most of it the bounded reorder buffer. The host table is backed lazily (`ip/conn_arena.rs`): the first 512 records live inline in module state (~3 MiB) and further records come in 256-record chunks from the kernel elastic region as connections arrive, so a slot number is bounded by the records backed, never by the ceiling, and the whole table is never committed. Lookup is by hash index (`ip/index.rs`) whose removals close their holes and whose hash is seeded per instance, so a packet pays for the cluster it lands in rather than for the table — a miss included — and the timer sweep is sliced across its 50 ms window |
| datagram/packet `ep_id` (DG/PKT wire) | u8 | 255 | `MAX_DG_ENDPOINTS` | crates/fluxor-abi/src/config.rs | 255 | Endpoints are allocated only from the first `MAX_DG_ENDPOINTS` connection slots, so the u8 id binds the endpoint count, not the table; `0xFF` is `datagram::NO_ENDPOINT` (a refused bind's), never an id. TCP prefers the slots beyond that window and takes it only when the rest is full |
| local-address slot (`TcpConn::local_slot`) | u16 | 65535 | `MAX_LOCAL_ADDRS` | crates/fluxor-abi/src/config.rs | 4096 | `0xFFFF` is the wildcard slot. Demux is by hash index; 8 on wasm and embedded |
| decision-seam hold (`pkt_id` slot) | `PKT_SLOT_BITS` (8) | 256 | `MAX_PACKET_HOLD` | crates/fluxor-abi/src/config.rs | 32 | The profile's figure for `ip`'s declared capacity `packet_holds` (8 on wasm, 4 on embedded), which a graph turning the seam on states: none exist with the seam off, and a graph may declare more, up to the 256 slots a `pkt_id` names (refused at construction past it), held in `ip`'s heap at one full frame a slot. An arrival with every slot taken is refused and counted (`hold_refused`), never displaces a held packet |
| lane (a lane target: `ip`, the host net provider) | u8 | 255 | `LANE_CEILING` | src/kernel/workload/lanes.rs | 255 | A node module declares its lanes in its manifest (`[lanes] capacity_param`) — the node graph's, which the composer adds, and its workloads' — and `fluxor build` refuses more than 255 together, naming both; the kernel reads the param as it instantiates the module and sizes its lane tables to every target's capacity together — carved on bcm2712 and uefi, allocated on the process host — keeping `max(previous, declared)` across rebuilds; an attach past a target's capacity is `NO_SPACE`. The `u8` lane key is the ceiling; RP carves the tables from its static pool, and wasm's static profile holds `STATIC_LANES` |
| contract class (first grant word, manifest head) | u64 bit position | 64 | `MAX_CONTRACTS` | src/kernel/module/provider.rs | 64 | One number for three roles: vtable index, opcode class byte, and bit position in the first grant word. Registration past the ceiling is refused INVALID, and an op of a class the registry does not assign is refused UNKNOWN_OP by `check_grant` |
| contract-class positions consumed | — | 64 | `CONTRACTS_ASSIGNED` | crates/fluxor-abi/src/registry.rs | 47 | Generated from `crates/fluxor-abi/registry/registry.toml`, whose ids are dense from `0x00`: the next contract takes `CONTRACTS_ASSIGNED`. The ceiling is `MAX_CONTRACTS`, the width of the first grant word and of the kernel's vtable registry; the generator refuses an id at or past it |
| op-level grant (second grant word, manifest head) | u64 bit position | 64 | `MAX_GRANTS` | tools/src/abi_registry.rs | 64 | 17 of 64 bits assigned; the generator refuses a bit at or past 64 and a grant no op needs |
| module index (`ModuleId`: exec order, owners, fault ids, wire fields) | u16 | 65535 | `MAX_MODULES` | src/kernel/config.rs | 4096 | `0xFFFF` is `NO_MODULE`, the no-owner sentinel. On the process host this is the module-index range: the config's module record carries a u16 id and a `ModuleMask` holds one bit per index, while the scheduler's per-module tables are sized at boot from the graph — its modules, fans and resident workloads plus the `module_slots` reserve (`resource_ledger::plan`) — and grown a segment at a time by live adds; a plan past the range is refused at boot naming `module_slots`. On bcm2712, uefi and RP the same range, with the tables sized from the plan within it (1024 on bcm2712 and uefi, carved from the DRAM zone the machine describes; 32 on RP, from the kernel's static pool); on wasm, the static table, 48. The telemetry ring holds one PSTATUS round of it. Kernel capacity, not ABI: modules read the live slot count at runtime (`internal::reconfigure::SLOT_CAPACITY`). Asserts: `src/kernel/exec/scheduler/mod.rs` (below the sentinel) |
| channel buffer slot | i16 (−1 sentinel) | 32768 | `MAX_BUFFER_SLOTS` | src/kernel/ipc/buffer_pool.rs | — | Derived, not chosen: one slot per channel (`MAX_CHANNELS`), so the two cannot drift. `ChannelSlot.buffer_slot` holds a single id and every allocation takes its owning channel, so a slot past the channel table is unreachable and a pool short of it leaves the table's upper range unallocatable — `channel_open` refusing while slots are free. The buffer arena binds first by orders of magnitude |
| owner slot | u16 | 65535 | `MAX_OWNERS` | src/kernel/workload/owner.rs | 4096 | The owner-slot range, one on every kernel: the owner table and every per-owner table beside it (log rings on the process host — one 64 KiB ring allocated when its owner is created and released with it, held until the platform's next flush has written it —, code-pack regions, graph-workload slots, host-process sandboxes and workload slots, and, at one entry per owner slot and execution domain, the graph-local pacers and the resident-graph index) are sized at boot to the `owners` ceiling, the node owner's slot plus the resident workloads plus the owner reserve (`resource_ledger::plan`, `size_kernel_tables`), carved from the DRAM zone on bcm2712 and uefi and from the static pool on RP; a plan past the range is refused at boot naming `owners`. The domain is bound by the host-process workload index, which shares the workload handle slot space with the graph backend's above `0x0500` (`GRAPH_SLOT_BASE`), not by the `u16` slot every wire field carries. The default owner reserve (63 on the process host, bcm2712 and uefi; 0 on RP) takes only what the range leaves beside the node owner's slot and the resident workloads, so a graph that fits the range boots on the default; an explicit `capacity: { owners }` past it is refused (the composer runs the boot plan and refuses it at build). wasm's owner table is its static profile's one slot (`OWNER_TABLE_SLOTS`). Const-asserted ≤ `u16::MAX` |
| HTTP request path length | u16 | 65535 | `MAX_PATH` | crates/fluxor-abi/src/config.rs | 200 | The wire field is u16; the 200-byte budget is pure memory policy |
| content-type position | u8 append-only | 256 | — | crates/fluxor-contracts/src/lib.rs | — | Vocabulary discipline; parallel tables are locked together by const asserts |

## Deliberate caps

| Cap | Symbol | Source | Value | Reason |
|---|---|---|---|---|
| Exchange record | `RECORD_MAX` | crates/fluxor-abi/src/contracts/exchange.rs | 8192 | Policy: the largest record either side of an exchange writes, and so one channel record — what an `ExchangeRequest` or `ExchangeResponse` port declares as `max_record`. A body of any size crosses as many records under credit, so this bounds a reader's buffer, never a request or an answer. A port with a `record_limit_param` writes to the smaller bound the composer negotiates for its edge |
| Exchange collected body | `PAYLOAD_MAX` | crates/fluxor-abi/src/contracts/exchange.rs | 8192 | Policy: the largest body a provider that takes requests whole collects, and the one ceiling every provider of `stream.ordered_ack` derives from, so a requester has a number it can hold itself to. A per-provider ceiling is undiscoverable by the requester that must stay under it. A provider whose backend cannot take the full size declares the smaller number as its `max_payload` capability fact, which the build checks against the requester's own `max_payload` fact. It is also the request body a HEAD may carry inline where a provider states no `inline_body` fact |
| Exchange ordering key | `KEY_MAX` | crates/fluxor-abi/src/contracts/exchange.rs | 512 | Policy: the largest `target` a publish carries — a table or topic identifier plus a 256-byte natural key, with room for requesters whose ordering unit is wider. The key is the ordering unit and is opaque to the provider |
| Telemetry ring capacity | `TELEMETRY_RING_CAPACITY` | src/kernel/config.rs | — | Policy, per capacity profile: 4 KiB on RP2040, 8 KiB on RP2350 (from the silicon TOML's `[kernel] telemetry_ring_kb`, which `profile_mcu` re-exports), and elsewhere one PSTATUS round rounded up to a power of two and never under 32 KiB (512 KiB on the 4096-index module range of the process host, 128 KiB on the 1024 module slots of bcm2712 and uefi). A const assert holds it at or above one whole PSTATUS round — the scheduler emits a round as one uninterrupted burst, so a ring under that size drops the tail of *every* round and the high-index modules never report at all |
| Lends open at once | `MAX_LENDS` | src/kernel/ipc/lend.rs | — | Policy, sized at boot from the plan's `lends` pool (by default 64 on the process host, bcm2712 and uefi, 16 on wasm, 8 on RP): spans modules lent to the provider of one of their sessions (a block cache, a transfer buffer). An open past it is refused `NO_SPACE`, counted; at most 4096, the width of the lend handle's index |
| Isolation slots | `POOL_ISOLATED_SLOTS` | src/kernel/config.rs | — | Policy, sized at boot from the plan's `isolated_slots` pool: the node graph's isolated modules plus a reserve (32 on bcm2712, none elsewhere). A slot holds one isolated module's EL0 translation tables (84 KiB, carved from DRAM); a gated workload module takes one for its life, and an add needing more than are free is refused `NO_SPACE` at admission, never run privileged. Gated provider handles live in a table the `handles` pool's size: every one names a live route, and one that cannot be minted is closed and the open answered `NO_SPACE` |
| Endpoints one admission grants | `MAX_ADMITTED_ENDPOINTS` | crates/fluxor-abi/src/contracts/net/net_proto.rs | 8 | Policy: the `net.endpoint` grants a workload owner's admission carries — a resident workload's boot record (its `endpoints:`), or a `CREATE`'s `net`/`endpoint` options. The kernel keeps them per owner slot (`kernel::workload::endpoints`, 3 bytes each, sized with the owner table), so this is per-owner RAM on every target. A workload's lane listens only on a port its owner is granted. The composer refuses more at build and the kernel refuses more `TOO_BIG`. A committed owner plan's grants are read from the plan, not kept, and are bounded by the plan alone |
| Torn-down lenders awaiting their borrows | `MAX_QUARANTINED` | src/kernel/ipc/lend.rs | 8 | Policy: modules torn down while a provider still borrows memory they lent, whose memory is kept until the last borrow is returned. Past it the memory stays lent and is not released (a leak, never a corruption) |
| Modules serving edge contracts | `MAX_EDGE_SERVERS` | src/kernel/module/provider.rs | — | Policy, the kernel profile's `EDGE_SERVERS` (`src/kernel/config.rs`): 64 on the process, soc, server and static profiles; on mcu the silicon TOML's `[kernel] edge_servers` (8 RP2040 / 16 RP2350): modules registered as the server of an edge contract (`storage.block`, `net_tx_drain`). A registration past it is refused BUSY |
| Telemetry drain slots | `RING_CONSUMERS` | crates/fluxor-abi/src/contracts/telemetry.rs | 4 | Policy: the console exporter, one `otel` engine per export destination, and a spare. It is wire-visible — a `TLM_STATS` reply is `[head][dropped × RING_CONSUMERS]` — so a caller sizes its buffer from it and widening is an ABI change, not a tuning knob |
| Instrument dimension cardinality | `DIM_MAX_PRODUCT` | crates/fluxor-abi/src/contracts/telemetry.rs | 65534 | Policy: the product of one instrument's declared dimension ranges, enforced at build so every composite index stays below the reserved `DIM_OTHER` (`0xFFFF`). Cardinality is a declared resource bound — an instrument that would exceed it shrinks a range rather than discovering the ceiling at runtime |
| Single module code segment | `MAX_MODULE_CODE_SIZE` | src/kernel/config.rs | 1048576 | Sanity bound: catches a corrupt or runaway blob, not a budget; 393216 on RP2040. Code runs in place from flash on RP parts, so it is set by the part's flash: on the mcu profile it is the silicon TOML's `[kernel] module_code_kb`, which the packer reads too and refuses a module over |
| Whole modules blob | `MAX_MODULES_BLOB_SIZE` | src/kernel/module/loader.rs | 8388608 | Sanity bound: an image's module table past this is refused at load |
| Wasm bundle's module table | `MODULES_BLOB_TOTAL` | src/platform/wasm/mod.rs | 4194304 | Policy: the room the wasm kernel carries for a bundle's module table, its 32-byte header included: `fluxor build` refuses a table over 4,194,272 bytes. The largest browser application planned for (its own interface, a page, the document compiler, a script engine and its compiler, accessibility, audio) is 3.5 MiB by its modules' sizes. Every bundle pays for the room whatever its graph uses: zeros in the kernel `.wasm`, which compress away in what is served, and as much memory in every page. A const assert holds it within `MAX_MODULES_BLOB_SIZE`, so a table that is bundled is one the loader takes |
| Wasm bundle's boot config | `CONFIG_BLOB_TOTAL` | src/platform/wasm/mod.rs | 32768 | Policy: the room the wasm kernel carries for a bundle's boot config, its 32-byte header included; a graph's config is a few KiB. `fluxor build` refuses a larger one |
| Code region | `CODE_REGION_SIZE` | src/kernel/config.rs | — | Policy, from `[kernel] code_region_kb` of the target TOML: the room for workload packs (a pack per owner and one being staged), in 64 KiB granules — 16 MiB on the process host, bcm2712 and uefi, 0 on RP and wasm, where a stage is refused `UNKNOWN_OP`. Where the kernel takes update images (bcm2712, the process host) the plan adds two of them (`UPDATE_IMAGES` × `IMAGE_BYTES`, the live one and one being streamed, each up to the loader's `MAX_MODULES_BLOB_SIZE`). The region sits at the zone's bottom, inside the low gigabytes an isolated module's page table maps. A stage the region cannot hold is refused `NO_SPACE` |
| Module state arena | `STATE_ARENA_SIZE` | src/kernel/config.rs | — | Policy, from `[kernel] state_arena_kb` of the target TOML (1 GiB on the process host, 960 MiB bcm2712, 512 MiB uefi, 96 MiB wasm): it must hold every module of the busiest graph at once, with headroom. A node hosts workload subgraphs beside its own graph in the same pool: a bare-metal node's control plane seats ~253 MiB, and one key-value workload's state worker asks 15-23 MiB. On bcm2712 this is the figure the graph builder plans against (a 2 GB Pi 5's DRAM above 1 GB, QEMU's upper GB at `-m 2G`, less the code region and buffer arena the zone also holds); the arena itself is sized at boot from the device tree — the largest reservation-free DRAM zone above the firmware image (above 1 GB on the Pi 5, clear of the firmware's top-of-first-GB reservation and the DTB and initramfs near 0x2E00_0000), less the code region and buffer arena placed at its bottom and the kernel tables carved from its top — so a larger board gets a larger arena, all of its DRAM above the floor (the arena's free lists hold `usize` offsets, and an envelope's arena entry is exact bytes below 2 GiB and KiB past it, `resource::decode_entry`); the `ip` connection table holds its first 512 records inline (~3 MiB) and backs the rest with elastic grants, so no single module approaches the arena. On uefi it is 512 MiB, what a 2 GiB cloud instance spares beside the firmware and the kernel, and the arena itself is the largest free stretch of the firmware's memory map less the kernel tables carved from its top. On RP (240 KiB on rp2350, 64 KiB on rp2040, from the silicon TOML) it is the figure the composer admits a graph's module state against; the arena itself is what the kernel's static pool (`KERNEL_POOL_SIZE`) holds beside the graph's tables and buffer arena, at least this for every graph the composer admits, and a `capacity: { state_arena }` entry past it is refused at boot naming `state_arena`. It costs no image bytes and is never zeroed whole: on the process host a freed region is returned to zero as it is freed, so no allocation zeroes; on wasm and RP an allocation zeroes only what lies below the arena's clean mark; on bcm2712 and uefi a zeroed frontier advanced in the domains' slack (`ZERO_AHEAD_BYTES`) keeps zeroing off the module step. `fluxor build` and `fluxor build --check` charge a graph against it instance by instance, by the rule the loader carves by (`crates/fluxor-contracts/src/state_arena.rs`, which both link: each allocation is its size and a 4-byte canary, rounded up to 8 bytes): a module its manifest's state, and its heap cap where the kernel commits the heap at load (wasm and RP, or an instance marked `0xEE`: one declaring raw arena use or of a type that sizes its heap from its params), else its elastic heap's declared size — the arena its module facts declare, up to the instance's cap — which the kernel commits whole at instantiation (`first_heap_segment` with one segment); room a graph grants above the declaration (`heap.arena_bytes`) grows on demand and is not budgeted; a native module the state its manifest declares (`state_bytes_64`, emitted as `abi::platform::native::<platform>::<name>::STATE_BYTES`, which its vtable takes); on wasm, where every module runs through the module host, the host's state and scratch heap (`MODULE_HOST_STATE_BYTES`, `MODULE_HOST_SCRATCH_BYTES`) in place of the module's own; a wasm native also the module heap it seats for its instance, by the seat rule its manifest states (`[capacities] heap_seat`, scaled by its params, `state_arena::heap_seat_bytes`). An isolated module on bcm2712 is charged its state and heap rounded up to whole 4 KiB pages of their own, and its EL0 stack slab; the elastic grants' ceiling (`elastic_region`) is charged beside every module, since grants come from this arena. It prints each instance's charge, the total and the slack, and refuses a graph that does not fit — this arena, or a lower `capacity: { state_arena }` envelope; the harness tests `state_charge` and `state_charge_elastic` pin a graph's natives, and a module with an elastic heap, to that charge at load. Exhaustion is refused at module load, not at the allocation that overruns |
| Single channel ring | `MAX_RING_BYTES` | crates/fluxor-contracts/src/ring_size.rs | 4194304 | Sanity bound on one ring's share of the buffer arena. A request above it is refused, never clamped — by the composer at build, the scheduler at graph preparation and `channel_open` at runtime, all from this one definition — since a producer sized for a ring it does not get wedges under load |
| QUIC endpoint connections | `MAX_CONNS` | crates/fluxor-abi/src/config.rs | 64 | Policy: ~424 KiB of state per slot — ~26.5 MiB for the table, the dominant term in the module's footprint and paid resident, since the table is a field of the module state rather than an elastic pool; each continuity shadow (`MAX_SHADOW_SLOTS`) is one slot more. Nearly all of it is the stream buffers of `MAX_BIDI_STREAMS` and `MAX_UNI_STREAMS` and the send and handshake CRYPTO buffers, state a live connection needs, so unlike the TLS ceiling this one is not mostly scratch. A slot is taken only by a client's first Initial — a version-1 Initial in a datagram of at least 1200 bytes; anything else for no connection is dropped as stray, never a slot and never a reply — and keyed by the client's original DCID until the handshake is done, so a retransmitted or two-datagram Initial lands on the slot it opened; a handshake that never decrypts a packet ends at the idle timeout from allocation. A connection past the ceiling receives a stateless CONNECTION_REFUSED so it fails in one round trip rather than hanging, and a Closed slot recycles with a fresh ephemeral |
| TLS sessions | `MAX_SESSIONS` | crates/fluxor-abi/src/config.rs | 512 | Policy: the ceiling of the tls module's `sessions` parameter, and so on HTTPS concurrency — an accept the tls module cannot seat is closed before http sees it. The pool itself is the graph's count (the `sessions` row): the composer sizes the instance's heap for it and the module carves every seat at construction, so the ceiling costs nothing by itself. 2 on embedded (tls does not build for rp2040): a broker session and an HTTPS request on an rp2350, whose arena two seats already take a third of. Published in the profile so a consumer reads the envelope it has; `tls::MAX_SESSIONS <= ip::MAX_TCP_CONNS` is asserted at compile time |
| TLS session seats | `sessions` (param) | modules/foundation/tls/mod.rs | — | Declared input, default `SESSIONS_DEFAULT` (8 on aarch64, 1 on the MCU-class targets), at most `MAX_SESSIONS`: the sessions one instance seats, a stream or a datagram peer each, and with each its pre-computed ephemeral key, its cleartext-passthrough entry and one dial still waiting on the transport, all in the module heap the composer sizes from the count (the manifest's `[capacities] heap_per_param`, `SESSION_HEAP_BYTES` a seat: about 94 KiB on aarch64, where the receive buffer holds a whole protected record, the retransmit window a whole command and the plaintext stage four records). A Ready keep-alive connection holds its seat; an accept past the last seat is closed, a server-mode dial past the last passthrough entry is refused `NO_MEMORY`, a dial past the last waiting one `RETRY`, each on its own id, and an instance whose heap cannot hold its tables refuses to construct |
| TLS trust anchors | `anchors` (param) | modules/foundation/tls/mod.rs | — | Declared input, default `ANCHORS_DEFAULT` (8 on aarch64, 2 on the MCU-class targets), at most `MAX_ANCHORS`: the trust anchors one instance holds at once — the configured bundle, the operator's (`--ca`) and an adopted issuer (`trust_issuer`) — each a `MAX_CERT_LEN` slot in the module heap, with a staging slot beside it where credentials rotate (aarch64). A bundle past the count refuses to construct; a file past it is refused by name at install |
| HTTP/2 streams per conn | `MAX_STREAMS` | crates/fluxor-abi/src/config.rs | 4 | Policy: bounds per-connection stream state on every profile |
| HTTP route table | `MAX_ROUTES` | crates/fluxor-abi/src/config.rs | 8 | Policy: a config declaring more routes is a compose-time error |
| Provider chain depth per contract | `MAX_CHAIN_DEPTH` | src/kernel/module/provider.rs | — | Policy, the kernel profile's `PROVIDER_CHAIN_DEPTH` (`src/kernel/config.rs`): 8 on the process, soc, server and static profiles; on mcu the silicon TOML's `[kernel] provider_chain_depth` (3 RP2040 / 4 RP2350); registration past the ceiling is refused BUSY |
| Routed provider handles | `MAX_ROUTES` | src/kernel/module/provider.rs | — | Policy, sized at boot on the process host, bcm2712, uefi and RP (`handles` pool: derived from the platform's own provider tables — every handle they can hand out at once — plus the reserve, by default 128, on RP the module providers' handles the pico graphs open), the static table on wasm (`STATIC_POOLS`): every non-native handle open at once, each a route to its provider (bound handles, files, objects, subscriptions, claims, DMA handles, vault keys). A mint past it is closed at its provider and refused `NO_SPACE`, counted; claims are next-fit, so a stale handle's slot is the last reused. Routes fit the handle's index field; a plan past it is refused at boot |
| RSA modulus width | `RSA_MODULUS_BITS_MAX` | crates/fluxor-sdk/src/crypto/rsa.rs | 4096 | Policy: the widest key the core verifies or signs with. It sizes every buffer in the core and every job's step cost; no public issuer signs with more, and 8192 would double both for a key nothing presents |
| RSA public exponent width | `RSA_EXPONENT_BITS_MAX` | crates/fluxor-sdk/src/crypto/rsa.rs | 32 | Policy: the exponent a public operation walks; 65537 needs 17 bits, and a key whose exponent is wider is refused rather than exponentiated at length |
| RSA prepared moduli | `RSA_MODULUS_CACHE` | crates/fluxor-sdk/src/crypto/rsa.rs | 2 | Policy: prepared moduli a verify job remembers — a chain's intermediate and its anchor, the two keys every signature in a chain is checked under; a third is prepared again |
| fat32 open files | `MAX_OPEN_FILES` | modules/foundation/fat32/mod.rs | — | Policy, per-profile (256 aarch64 / 8 elsewhere): a multi-owner node runs several independent consumers against one volume at once, where a microcontroller's consumer set is fixed and each handle costs a scratch buffer. An open past the table is refused TOO_MANY_OPEN, with a log line naming the handles that hold it. The `max_open_per_owner` parameter adds a per-owner ceiling on top, refusing the owner that is over its share while the table still has room, so the failure lands on the workload at fault rather than on whoever asks next |
| fat32 directory-walk budget | `DIR_SCAN_BUDGET_SECTORS` | modules/foundation/fat32/mod.rs | — | Policy, per-profile (32 aarch64 / 6 elsewhere, a quarter of `CACHE_SLOTS`): cached directory sectors one `provider_call` walks before returning RETRY with its position saved; a sector not cached parks the walk on it while its read lands. A walk pins the slots it touched for the rest of its call, so the budget leaves the rest of the cache to the commit that follows. A directory with thousands of entries is not exotic — a WAL that segments per snapshot fills one — so an unbounded walk is a latent stall of every module sharing the lane, not a slow path |
| fat32 parked directory walks | `DIR_CURSOR_POOL` | modules/foundation/fat32/mod.rs | 4 | Policy: walks that ran out of budget kept beside the working cursor, so a lookup of another name in between does not restart them. With one cursor, two callers looking up different names in a directory larger than the budget restart each other on every call and neither finishes — a volume root holding a store's runs and a log's segments is such a directory. A walk that finds no free slot is not parked and restarts when asked again: a rescan, never a wrong answer. Evicting a parked walk instead would let more walkers than slots evict each other every round, while the parked ones here finish and free their slots |
| fat32 long-name length | `LFN_MAX_CHARS` | modules/foundation/fat32/mod.rs | 64 | Policy: the format allows 255, but a buffer for that is carried in the directory cursor and in every wanted-name argument, on a board whose whole module state is measured against a 240 KiB arena. A longer name is refused at creation, not clipped. Names longer than this that were written elsewhere are still preserved and retired correctly — preservation walks the companion run without decoding it, so only matching and generation are bounded |
| fat32 free-cluster scan | `FAT_SCAN_BUDGET_SECTORS` | modules/foundation/fat32/mod.rs | 32 | Policy: FAT sectors one `provider_call` reads looking for a free cluster before returning RETRY with its cursor saved. Matches `DIR_SCAN_BUDGET_SECTORS` for the same reason — a synchronous device read inside a dispatch is charged to the cooperative step budget, and the FAT of a large volume is far too big to walk in one |
| fat32 walk time | `CALL_BUDGET_US` | modules/foundation/fat32/mod.rs | 400 | Policy: microseconds one `provider_call` or step spends walking a directory or the FAT before returning RETRY, alongside the two sector budgets. A sector count alone assumes a device speed, and one sector read costs from microseconds to milliseconds by device and power state. Every walk reads at least one sector per call, so a slow device still makes progress |
| fat32 outstanding fences | `MAX_FENCES` | modules/foundation/fat32/mod.rs | — | Policy: equals `MAX_OPEN_FILES`. A fence table smaller than the handle table would let a consumer open a handle it cannot fence, which reads as a durability failure rather than a resource limit. `FSYNC_SUBMIT` past the table is refused RETRY (backpressure) |
| fat32 sector cache | `CACHE_SLOTS` | modules/foundation/fat32/mod.rs | — | Policy, per-profile (128 aarch64 = 64 KiB / 24 elsewhere = 12 KiB): metadata sectors (FAT, directory, FSINFO, the rename intent record) held in memory. Every metadata read goes through it — a miss submits the read and the operation answers RETRY — and every metadata write lands in it, to be written back in epoch order. It must hold one call's working set: a walk's budget plus the largest commit (a rename's two directory sectors, their companions, the intent record twice, two FAT sectors and their copies) plus write-back not yet done. A slot it cannot find is a miss: the transaction aborts with nothing changed |
| fat32 taken operations | `FS_OP_SLOTS` | modules/foundation/fat32/mod.rs | 4 | Policy: operations answered IN_PROGRESS and held at once (FSYNC_NAME, RENAME, TRUNCATE, PREALLOCATE; FSYNC is held per handle). A new one while all hold undecided operations is RETRY; an uncollected decision is dropped when a new one needs its slot |
| fat32 zero runs | `ZERO_RUN_SLOTS` | modules/foundation/fat32/mod.rs | 4 | Policy: sector ranges queued to be zeroed (a new directory cluster, a preallocated file's first sector), written from one zero buffer rather than through cache slots. A fifth before one completes is a miss: the operation answers RETRY |
| fat32 write-back window | `EPOCH_WINDOW` | modules/foundation/fat32/mod.rs | 56 | Policy: ordering epochs written but not yet behind the write-back at once. Below 64, so the durable-boundary bits never alias. Past it a new boundary is a miss (RETRY) until the device catches up |
| fat32 boundaries per transaction | `TX_BARRIER_MAX` | modules/foundation/fat32/mod.rs | 24 | Policy: ordering boundaries one transaction may close. Below `EPOCH_WINDOW`, so a transaction that misses on a full window always fits once the write-back drains and every transaction can commit. The largest real one (a rename that grows its directory) takes about a dozen; work that would need more — a large `clear_free_region` — runs as transactions of one FAT sector each. One that asked for more would be refused TOO_BIG, never retried for ever |
| fat32 taken-request argument | `OP_ARG_MAX` | modules/foundation/fat32/mod.rs | 512 | Policy: argument bytes a taken (IN_PROGRESS) request keeps whole, so a re-ask is matched exactly and no request is ever handed another's decision. RENAME's two length-prefixed 254-byte paths fill it; a longer argument is refused TOO_BIG at once |
| nvme channel write pipeline | `MAX_INFLIGHT` | modules/drivers/nvme/mod.rs | — | Policy, per-profile (32 aarch64 / 8 elsewhere): writes in flight per I/O queue on the channel write path, each holding one 4 KiB DMA page. The command-id layout carries the slot in `CID_SLOT_BITS`, which moves with it |
| nvme block requests in flight | `V1_SLOTS` | modules/drivers/nvme/mod.rs | 16 | Policy: `storage.block` requests one namespace holds between `SUBMIT` and `REAP`, each with its own command id and 4 KiB DMA page. It is the `queue_depth` the source reports. They share I/O queue 0 with the channel pipeline, the bulk ring and the synchronous paths, and the sum stays below `IO_Q_ENTRIES` |
| nvme preflush flushes in flight | `V1_FLUSH_SLOTS` | modules/drivers/nvme/mod.rs | 4 | Policy: Flushes the `F_PREFLUSH` requests of one namespace can have outstanding at once, each its own command identifier. Past it a preflush request is `RETRY` before anything is submitted, so a retry never reuses an identifier still on the controller |
| nvme I/O queue pairs | `MAX_IO_QUEUES` | modules/drivers/nvme/mod.rs | 4 | Policy: submission/completion queue pairs created at bring-up; the channel write pipeline stripes across them and every other path runs on queue 0 |
| nvme blocks per command | `MAX_NLB` | modules/drivers/nvme/mod.rs | 8 | Sanity bound: one PRP1 page of 512-byte sectors, so no command needs a PRP list on the channel and synchronous paths |
| nvme held completions | `HELD_MAX` | modules/drivers/nvme/mod.rs | 8 | Policy: completions a synchronous request takes off queue 0 and holds for their owner (a stream read's) to reach its own behind them; past it the request waits for the owner to consume them |
| nvme I/O queue entries | `IO_Q_ENTRIES` | modules/drivers/nvme/mod.rs | 64 | Sized, not chosen: one 4 KiB DMA page of 64-byte submission entries — each I/O submission and completion queue is a single `PAGE` allocation — programmed zero-based into Create I/O SQ/CQ and not checked against the controller's `CAP.MQES` (read at bring-up and unused). Every in-flight bound on queue 0 is held under it: its worst case (the channel pipeline, the stream read, every preflush and v1 slot) is asserted below it by the harness test `v1_queue_zero_cannot_overflow`, and the pipeline depth is clamped to one less so a full ring never reads as empty |
| nvme admin queue entries | `ADMIN_Q_ENTRIES` | modules/drivers/nvme/mod.rs | 64 | Sized, not chosen: one 4 KiB DMA page of 64-byte entries, as the I/O queues. Bring-up issues admin commands one at a time, each waited out (or failed at `ADMIN_CMD_BUDGET_MS`) before the next, so the ring never holds more than one; its depth is the page, not a demand |
| file_block requests in flight | `QUEUE_DEPTH` | modules/foundation/file_block/mod.rs | 8 | Policy: requests a `SUBMIT` has queued — waiting, running, or done and awaiting `REAP`; the queue depth the source reports. A `SUBMIT` past it is refused RETRY |
| file_block bytes per request | `MAX_REQ_BYTES` | modules/foundation/file_block/mod.rs | 16384 | Derived: half of what one pump moves through the bounce buffer (`BOUNCE` × `PUMP_CALLS` / 2), so a full-size request completes inside one step's call budget; CAPS reports it as `max_blocks` in the image's block size |
| file_block image path | `PATH_CAP` | modules/foundation/file_block/mod.rs | 96 | Policy: the longest image path the `path` parameter holds; a longer one is truncated at parse and fails to open |
| file_block fs volume name | `VOLUME_CAP` | modules/foundation/file_block/mod.rs | 16 | Policy: the longest selector the `volume` parameter holds; a longer one is refused at open (INVALID), never clipped into another provider's name |
| crypt_block authentication unit | `MAX_UNIT` | modules/foundation/crypt_block/mod.rs | 4096 | Policy: the largest authentication unit, which sizes the module's unit, ciphertext and journal-header scratch buffers |
| crypt_block lower block | `MAX_LOWER_BLOCK` | modules/foundation/crypt_block/mod.rs | 4096 | Policy: the largest lower logical block the metadata read-modify-write buffer holds; a larger lower device is refused at mount |
| crypt_block requests awaiting reap | `QUEUE_DEPTH` | modules/foundation/crypt_block/mod.rs | 8 | Policy: completions a `SUBMIT` queues for `REAP`; the queue depth the source reports |
| crypt_block journal records | `MAX_JOURNAL_RECORDS` | modules/foundation/crypt_block/mod.rs | 64 | Policy: journal records indexed in memory until they are home (half the largest journal). A full journal runs a flush cycle before the next write |
| crypt_block journal ciphertext cache | `JOURNAL_CACHE` | modules/foundation/crypt_block/mod.rs | — | Policy, per ABI (`MAX_JOURNAL_RECORDS`, so 64 units — 256 KiB of `MAX_UNIT` ciphertext — everywhere but the rp2350's `thumbv8m`, which keeps 0): journal slots whose ciphertext stays in memory once written, so a journal cycle writes it home without reading it back. A slot it does not hold is read back from the lower device — over a remote volume a round trip per unit — so nothing is refused past it; the cycle is only slower |
| crypt_block nonce reservation | `NONCE_STRIDE` | modules/foundation/crypt_block/mod.rs | 1048576 | Policy: nonce sequences reserved per superblock write. A restart abandons the unused rest of a range, so the stride trades superblock writes against wasted sequences out of 2^64 |
| crypt_block key label | `KEY_LABEL_CAP` | modules/foundation/crypt_block/mod.rs | 64 | Mirrors the vault's `MAX_LABEL` |
| crypt_block rotation batch | `MIGRATE_BATCH` | modules/foundation/crypt_block/mod.rs | 8 | Policy: units a data-key rotation re-seals, or metadata blocks its retirement scan reads, in one module step; bounds the rotation's share of a step while the volume stays mounted |
| crypt_block engine pump | `STEP_BUDGET` | modules/foundation/crypt_block/mod.rs | 4096 | Policy: lower requests and operation resumptions one pump of the lower-I/O engine runs before it yields to the next step. Above a whole upper request over a source that completes inline (a full journal cycle at one lower block per request), so `EXEC` over such a source still completes in its call; a format or erase of a large device spans steps |
| crypt_block operation nesting | `MAX_FRAMES` | modules/foundation/crypt_block/mod.rs | 5 | Implementation: resumable operations under way at once — a request, the unit write it makes, the journal cycle that write needs, the metadata write in that — with one to spare; a deeper call fails `IO_FAILED` rather than overrunning |
| nbd_serve chunks in flight | `MAX_SLOTS` | modules/foundation/nbd_serve/mod.rs | 8 | Policy: buffer slots, and so block requests one NBD client keeps in flight to the source; the `queue_depth` parameter and the source's reported depth can only lower it. Each slot is `SLOT_SIZE` of module state |
| nbd_serve chunk size | `SLOT_SIZE` | modules/foundation/nbd_serve/mod.rs | 16384 | Policy: the largest block request one NBD read or write is split into (lower when the source's `max_blocks` is). Larger NBD requests stream through the pool chunk by chunk; a source block larger than a slot is not published |
| nbd_serve NBD requests admitted | `MAX_REQUESTS` | modules/foundation/nbd_serve/mod.rs | 16 | Policy: NBD requests held between their header and their reply. A client past it is not read until one is answered, so TCP backpressure holds it |
| nbd_serve largest request | `MAX_REQUEST_BYTES` | modules/foundation/nbd_serve/mod.rs | 33554432 | Policy: ceiling on the `max_request` parameter, the NBD protocol's customary 32 MiB maximum payload. A read or write past `max_request` is refused INVALID (a write's payload is drained, not buffered) |
| nbd_serve export name | `EXPORT_NAME_CAP` | modules/foundation/nbd_serve/mod.rs | 64 | Policy: the longest `export` parameter; a client naming anything else is refused |
| nbd_serve option payload | `OPT_BUF_SIZE` | modules/foundation/nbd_serve/mod.rs | 512 | Policy: the longest handshake option parsed; a longer one is drained and refused (`ERR_TOO_BIG`, or a close for `EXPORT_NAME`, which has no error reply) |
| nbd_serve reply frame | `OUT_DATA_MAX` | modules/foundation/nbd_serve/mod.rs | 4096 | Policy: reply bytes in one `CMD_SEND`; within `nbd_serve.net_out`'s declared `max_record` and a sixteenth of the 64 KiB `net_out` buffer the manifest asks for |
| nbd_serve frames read per step | `STEP_FRAME_BUDGET` | modules/foundation/nbd_serve/mod.rs | 16 | Policy: transport frames (at most 1460 payload bytes each) one step parses, bounding the payload a step copies into slots |
| nbd_serve frames sent per step | `STEP_SEND_BUDGET` | modules/foundation/nbd_serve/mod.rs | 16 | Policy: reply frames one step writes |
| nbd_serve completions per step | `STEP_REAP_BUDGET` | modules/foundation/nbd_serve/mod.rs | 16 | Policy: completions one step reaps from the source; covers `MAX_SLOTS` twice |
| lane targets | `MAX_TARGETS` | src/kernel/workload/lanes.rs | 4 | Policy: modules of one graph that declare lanes (`[lanes]`: `ip`, the host net provider); `fluxor build` refuses a fifth, and the kernel refuses it `NO_SPACE` when it is instantiated, refusing the graph |
| static-profile lanes | `STATIC_LANES` | src/kernel/workload/lanes.rs | 16 | Policy: the lanes the kernel's static lane table holds where tables are not sized at boot (wasm); `fluxor build` refuses a graph whose targets declare more together, and the kernel refuses them `NO_SPACE`. The process host, bcm2712 and uefi size the table to what the targets declare (0 there: no static table), and so does RP, carving it from the kernel's static pool, where the figure is only the table type's unused compiled size |
| OTA registry authority | `MAX_AUTHORITY_LEN` | modules/foundation/ota_registry/mod.rs | 128 | Policy: the `host[:port]` the puller dials and sends as `Host:`. A longer one is refused at construction, naming the parameter — a truncated authority would dial a different registry |
| OTA directive record | `DIRECTIVE_RECORD_MAX` | modules/foundation/ota_registry/mod.rs | 256 | Policy: the longest signed directive record one frame carries, the counter, a tag of `MAX_TAG_LEN` and the signature with room to spare. A larger frame is dropped whole by the reader and never parsed |
| TLS/DTLS peer certificate | `MAX_CERT_LEN` | modules/foundation/tls/mod.rs | 2048 | Policy: the longest single certificate the module retains — each trust anchor, and the leaf inside a configured chain. An anchor past it refuses the instance rather than being stored truncated, because a truncated certificate is one that verifies nothing |
| TLS/DTLS presented chain | `MAX_CERT_CHAIN_BYTES` | modules/foundation/tls/mod.rs | 3072 | Policy: the leaf plus whatever issuers it needs to reach the peer's anchor, as concatenated DER. A bare leaf is the one-element case |
| TLS/DTLS identity key | `MAX_KEY_LEN` | modules/foundation/tls/mod.rs | 2400 | Policy: a PKCS#1 RSAPrivateKey of 4096 bits with its CRT fields is about 2.4 KB, and a PKCS#8 P-256 key is under 200 bytes, so this admits the largest identity the module signs with |
| TLS expected DNS identity | `MAX_EXPECTED_DNS` | modules/foundation/tls/mod.rs | 64 | Policy: a DNS name may be 253 octets, but this profile's names are service names in a configured deployment and the buffer is per-instance module state on targets that count kilobytes |
| TLS expected URI SAN | `MAX_EXPECTED_URI` | modules/foundation/tls/mod.rs | 256 | Policy: a SPIFFE ID is a trust domain plus a path and runs longer than a hostname, so it gets its own bound rather than borrowing the DNS one and silently truncating |
| TLS ALPN list | `ALPN_CFG_MAX` | modules/foundation/tls/mod.rs | 64 | Policy: the `alpn` parameter's comma-joined protocol list, the builder's bound; a handful of registered protocol names fits with room, and the list is per-instance module state |
| TLS ALPN protocol name | `ALPN_NAME_MAX` | modules/foundation/tls/mod.rs | 16 | Policy: the negotiated name is kept per session (and checkpointed) at this width, so a longer entry could be offered but never recorded; construction refuses it |
| DTLS client authority | `DTLS_AUTHORITY_MAX` | modules/foundation/tls/mod.rs | 64 | Policy: the `host[:port]` a DTLS client dials, held as text until construction judges it. Longer is refused with the parameter named, because a truncated authority is a different peer |
| DTLS handshake fragment | `DTLS_HS_FRAGMENT_MAX` | modules/foundation/tls/dtls.rs | 1024 | Policy: the longest handshake fragment one record carries, so a certificate message is split across records that each fit a datagram with room for the headers and the tag, and a lost datagram costs the peer one fragment, not the message |
| DTLS flight messages | `DTLS_FLIGHT_MSGS` | modules/foundation/tls/dtls.rs | 8 | Policy: the handshake messages one flight holds for retransmission: a server's largest flight is six (ServerHello, EncryptedExtensions, CertificateRequest, Certificate, CertificateVerify, Finished), a client's four; 8 leaves headroom for a HelloRetryRequest round |
| DTLS flight records | `DTLS_FLIGHT_RECORDS` | modules/foundation/tls/dtls.rs | 24 | Policy: the record numbers a flight's messages went out under, matched against the peer's ACK: eight messages, a chain of `MAX_CERT_CHAIN_BYTES` split to `DTLS_HS_FRAGMENT_MAX` and room for a second transmission's numbers |
| DTLS acknowledgement list | `DTLS_ACK_MAX` | modules/foundation/tls/dtls.rs | 12 | Policy: the record numbers of the peer's current flight one ACK record names, at most; a flight needs fewer than its `DTLS_FLIGHT_RECORDS` because a server never reassembles a chain it sends |
| DTLS records per transmission | `DTLS_TX_RECORDS_MAX` | modules/foundation/tls/dtls.rs | 10 | Policy: RFC 9147 §5.8.3 asks an implementation to bound the records of one transmission; a whole flight fits, and a message past the bound goes out whole on the next timer rather than in part |
| DTLS fragmented hellos | `HELLO_SLOTS` | modules/foundation/tls/dtls_hello.rs | — | Policy, per target (4 on aarch64, 2 elsewhere): the ClientHellos an instance puts together from fragments at once, before any session exists for them. A peer that has proven nothing can fill them, so they are few, fixed, given up a second after their first fragment, and the oldest goes first; a hello that arrives in one fragment needs none |
| DTLS fragmented hello body | `HELLO_BODY_MAX` | modules/foundation/tls/dtls_hello.rs | 2048 | Policy: the longest ClientHello body taken in fragments. A browser's with a post-quantum key share is about 1.5 KB; a longer one is dropped and counted |
| TLS compatibility CCS per session | `MAX_COMPAT_CCS` | modules/foundation/tls/mod.rs | 2 | Policy: a TLS 1.3 peer sends at most one, immediately after its first flight, and the second is slack for a HelloRetryRequest exchange. Beyond that a ChangeCipherSpec stream is work an unauthenticated peer can ask for |
| TLS inbound record buffer | `RECV_BUF_SIZE` | modules/foundation/tls/mod.rs | 16704 | Policy: a client-mode session pulling bulk data must buffer one full 16 KiB record or no record ever decrypts. 4096 on the small-SRAM targets, which offer the peer a matching `record_size_limit` and `max_fragment_length` so a conforming peer never sends a record they must refuse |
| ip send buffers | `POOL_BLOCKS` | modules/foundation/ip/send_pool.rs | 128 | Policy: the most send blocks `ip`'s table holds — each one connection's unacknowledged bytes (where its consumer keeps no copy) and the bytes staged behind its window: 128 on aarch64, granted on demand from the elastic region; 4 on the MCU targets, taken from the heap at construction, of which the default pool (`POOL_DEFAULT`) takes two, so a graph may give every stream of rp2040's table a block of its own. How many an instance holds is `tcp_send_pool` / `tcp_send_buf`, which the composer derives from the graph — none where no consumer of `net_out` opens a stream and no workload lane is served, one block where every stream consumer retains (`retains_send`), else the default pool; a pool past the table, or below one block, refuses the instance. A block is held only while a connection has bytes unacknowledged or staged, so the pool is sized for connections sending at once, not for the table; with none free a send stays on its lane's channel (back-pressure, never a drop) |
| ip send block | `BLOCK_DEFAULT` | modules/foundation/ip/send_pool.rs | 65536 | Policy: `tcp_send_buf` when the graph declares none — 64 KiB on aarch64, two MSS on the MCU targets, which is the least that takes the largest command the lane's channel carries (`NET_IN_PAYLOAD_MAX`) whole. In flight is the least of the block, cwnd and rwnd; a continuity checkpoint carries at most one block (16 KiB on aarch64) of unacknowledged bytes |
| ip command payload | `NET_IN_PAYLOAD_MAX` | modules/foundation/ip/mod.rs | 8192 | Policy: the largest command payload `net_in` accepts (the port's `accepts_record` less the frame header): 8 KiB on aarch64, 1600 B on the MCU targets. A frame larger than the reader's buffer is dropped whole; a send block must take one whole or a command of that size would never leave its lane's channel |
| ip lane ring | `LANE_RING_BYTES_MAX` | modules/foundation/ip/mod.rs | 16384 | Policy: the most bytes a lane's command channel can hold — the node's `net_in` ring, the largest a lane is given: 16 KiB on aarch64, 2 KiB on the MCU targets. A released connection id is handed out again only once its lane has read this much since the consumer read of the release, or its channel has run empty, so every command written for the old connection has been read (`release_told_gone`) |
| ip released id unread | `CLOSED_UNREAD_TICKS` | modules/foundation/ip/mod.rs | 1200 | Policy: the longest a released connection id waits for its consumer to read the `MSG_CLOSED` that ended it, in 50 ms ticks (60 s), before the release grace (`CLOSED_ID_GRACE_MS`) runs without that. A consumer that has read nothing for a minute has stopped, and must not keep the connection table's slots with it |
| TLS retransmission window | `RETX_BUF_SIZE` | modules/foundation/tls/mod.rs | — | Policy, per target (16 KiB on aarch64, where a record is up to 8 KiB, 4 KiB elsewhere): the encrypted frames TLS has written to `cipher_out` on a connection granted `RETX`, retained so `MSG_RETX_REQUEST` replays them without re-encryption. There `ip` keeps no copy, so once anchored by `MSG_RETX_ACK` a record the window cannot take waits (`cipher_out` backpressure); it bounds the bytes in flight. A connection without the grant holds no window |
| TLS resend unit | `RESEND_MAX` | modules/foundation/tls/mod.rs | 1460 | Policy: the retained bytes one `MSG_RETX_REQUEST` answers with (`CMD_RETX_RESEND`): one `ip` segment (`tcp::MSS`), which is all `ip` resends per request; the next hole is asked for on the partial acknowledgement |
| TLS staged records | `STAGE_RECORDS` | modules/foundation/tls/mod.rs | 4 | Policy: whole records of plaintext a stream granted `CREDIT` may have taken and not yet sealed. A consumer hears how far it may send behind whatever else waits on its lane, so with one record it would stop after each; the others are what it goes on writing meanwhile. Four of 8 KiB on aarch64, two of 1.6 KiB on the small-SRAM targets, a seat's heap either way |
| TLS staged plaintext | `STAGE_MAX` | modules/foundation/tls/mod.rs | — | Derived, not chosen: the content of `STAGE_RECORDS` full records (`WIRE_RECORD_MAX` less its header, inner type and tag). A stream granted `CREDIT` keeps up to this much taken and not yet sealed, in the space another stream keeps a stalled record in, and its consumer's limit is always this far past what has been written on; a consumer past its limit holds the lane |
| TLS kept control frame | `CLEAR_OWED_MAX` | modules/foundation/tls/mod.rs | 48 | Policy: the longest control frame kept for a full `clear_out`, one per instance: a peer report and a trace context are the longest there are (asserted), and neither lane is read while one is kept, so no answer is lost or joined by a second |
| TLS inbound frames per step | `TLS_INBOUND_DRAIN_BUDGET` | modules/foundation/tls/mod.rs | 8 | Policy: deliberately below `ip`'s 32 RX budget. A larger drain lengthens every step, which costs the latency-bound paths — single-connection keepalive throughput is 1/latency and handshakes are round-trip bound — and buys nothing once the queue is cleared each step |
| TLS output horizon queue | `WH_SLOTS` | modules/foundation/tls/mod.rs | 40 | Policy: records one session has accepted for the wire and not yet written, each tagged with the clear bytes through it so `MSG_CURSOR_HORIZON` reports exactly what the standby holds — a strict pair's hold, a stalled record and slack. Past it the session stops reporting a horizon (`lost`) rather than report one it cannot vouch for; the consumer's gate then gives nothing more, which is backpressure, never a false acknowledgement |
| QUIC peer authority | `MAX_AUTHORITY` | modules/foundation/quic/mod.rs | — | Policy: `MAX_PEER_NAME` plus `:65535`. The instance keeps one peer authority; a longer one is refused at construction |
| QUIC peer name | `MAX_PEER_NAME` | modules/foundation/quic/mod.rs | 64 | Policy: the longest DNS name a QUIC peer may be dialled by, and the SNI and `dNSName` the handshake checks, whether taken from the `authority` or given as `verify_hostname` (the param's declared `max`, refused at build). The datagram surface carries up to 253 bytes; the module sizes this for the state budget and refuses rather than truncates, because a clipped name verifies against the wrong certificate |
| QUIC peer certificate | `MAX_CERT_LEN` | modules/foundation/quic/mod.rs | 1024 | Policy: the per-certificate ceiling for the configured leaf and each trust anchor. An anchor past it, or a ninth anchor, marks the table refused and the instance declines to construct |
| QUIC configured ALPN list | `MAX_ALPN_CFG` | modules/foundation/quic/mod.rs | 64 | Policy: the comma-separated protocol tokens a graph configures (`mqtt,h3`); 64 bytes holds several names with their separators |
| QUIC ALPN protocol name | `ALPN_NAME_MAX` | modules/foundation/quic/mod.rs | 24 | Policy: the longest single protocol token an `alpn` entry may hold; an env-bound list with a longer one is refused at construction rather than truncated |
| QUIC resumption tickets | `MAX_TICKETS` | modules/foundation/quic/mod.rs | 4 | Policy: the client-side ticket cache. Each entry is bound to the authority that issued it, so the table holds a handful of recently dialled peers and the oldest is displaced rather than grown |
| QUIC ticket replay claims | `TICKET_SEEN` | modules/foundation/quic/mod.rs | 64 | Policy: resumption tickets claimed against replay (RFC 8446 §8, RFC 9001 §9.2), each held for its ticket's whole lifetime (7200 s) and never reclaimed under pressure — that window is where a replay lands. Every resumption takes a claim, not only one carrying early data, since a ticket accepted twice also correlates two connections as one client. A full store refuses the resumption and the handshake completes in full — slower, never unprotected. It bounds resumptions per ticket lifetime: more of them means a shorter lifetime, not a wider replay window |
| QUIC transparent stream read | `TRANSPARENT_READ_MAX` | modules/foundation/quic/mod.rs | 1200 | Policy: the most one read of the no-ALPN byte stream takes from `app_in`, one packet's worth. It is read only while the stream's send buffer has room for a whole read, so `app_in` backs up rather than losing bytes |
| QUIC handshake pumps per step | `HANDSHAKE_STEPS_MAX` | modules/foundation/quic/mod.rs | 64 | Policy: the session pumps one call of `drive_handshake` runs; a step calls it where it takes a handshake on, within its time budget. A handshake still in progress at the cut (or past its time budget) asks for the next pass rather than holding the step |
| DNS pending forwarded queries | `MAX_PENDING` | modules/foundation/dns/mod.rs | 8 | Policy: with every slot live and unexpired, a new query is answered SERVFAIL rather than displacing accepted work |
| DNS upstream datagram endpoints | `UPSTREAM_PORTS` | modules/foundation/dns/mod.rs | — | Policy, per-profile (`MAX_PENDING` on aarch64, 1 elsewhere): a forwarded query leaves from its pending slot's endpoint, which is closed once the slot is released and bound afresh before the next query, so each query has a source port of its own beside its transaction id. An MCU's `ip` holds a handful of datagram endpoints in all, so there every slot shares one, rebound whenever no query is in flight |
| DNS recursion allow prefixes | `MAX_ALLOW_PREFIXES` | modules/foundation/dns/mod.rs | 8 | Policy: `allow` entries past the table are ignored at parse; with none, the non-global IPv4 ranges recurse |
| DNS configured host entries | `MAX_HOSTS` | modules/foundation/dns/mod.rs | 16 | Policy: `host=` parameters past the table are ignored at parse |
| DNS upstream authority length | `UPSTREAM_AUTHORITY_MAX` | modules/foundation/dns/mod.rs | 64 | Policy: the `host[:port]` an encrypted upstream is dialled at; a longer value refuses construction rather than dialling a truncated authority |
| DoH endpoint path length | `UPSTREAM_PATH_MAX` | modules/foundation/dns/mod.rs | 64 | Policy: RFC 8484 makes the path server-specific, so it is configured; a longer one refuses construction |
| DNSSEC signed-form buffer | `DNSSEC_SIGNED_MAX` | modules/foundation/dns/mod.rs | — | Derived, per-profile (1536 on Cortex-M, 4096 elsewhere): the RRSIG RDATA without its signature, plus the RRset in canonical form, kept in each held answer while its signature verifies. An anchored answer whose signed form exceeds it cannot be checked and is refused SERVFAIL, never claimed as checked |
| DNSSEC held answers | `DNSSEC_HELD` | modules/foundation/dns/mod.rs | — | Policy, per-profile (1 on the RP2040, 2 on the RP2350, `MAX_PENDING` elsewhere): signed upstream answers held while their signatures verify a step's share at a time, in the module heap under `dnssec: validate`; with every slot taken a further signed answer is refused SERVFAIL at once rather than queued or relayed unchecked |
| DNSSEC trust anchors | `MAX_ANCHORS` | modules/foundation/dns/mod.rs | — | Policy, 4 (none in the `resolver` variant, which refuses `dnssec_anchor`): `dnssec_anchor` entries past the table are dropped at parse. Only the first anchor for a zone is consulted, so the table sizes distinct zones, not keys per zone |
| DNSSEC anchor RDATA | `MAX_ANCHOR_RDATA` | modules/foundation/dns/mod.rs | 1028 | Policy: flags, protocol and algorithm plus the key itself — wide enough for the RSA moduli in use; a longer anchor is dropped at parse |
| Dialled name length | `MAX_NAME_LEN` | crates/fluxor-abi/src/contracts/net/net_proto.rs | 253 | The RFC 1035 presentation-form ceiling on a name a `CMD_CONNECT_TO` carries (`AF_NAME`); a longer name is refused at encode and at decode, never cut. The wire form of the same name, with its length octets, is `dns_wire`'s 255 above |
| Dial give-up | `CONNECT_GIVE_UP_MS` | crates/fluxor-abi/src/contracts/net/net_proto.rs | 15000 | Policy: the longest a transport leaves a `CMD_CONNECT_TO` unanswered, counted from reading it, its name's lookup included; at this age the attempt ends and the dial is answered `TIMED_OUT`. Room for a lookup asked twice and the handshake's first retransmissions, on a path worth waiting for. A stage above a transport adds its own bounded handshake. A requester that waits longer than this knows its answer is coming, and one that gives up sooner knows a late connection by its dial's id |
| Session close flush | `SESSION_CLOSE_FLUSH_MS` | crates/fluxor-abi/src/contracts/net/mux.rs | 10000 | Policy: the longest an orderly `CMD_MUX_SESSION_CLOSE` (`STATUS_OK`) waits for the peer to acknowledge what was sent before it. A peer that keeps answering delivers the tail in a few round trips; one that has gone holds the session this long, and what it has not acknowledged is dropped. Any other status closes at once |
| Mux stream write | `MUX_QUIC_STREAM_SEND_MAX` | crates/fluxor-abi/src/contracts/net/mux.rs | 1200 | Policy: the data one `CMD_MUX_STREAM_SEND` may carry, one packet's worth. A longer write is refused whole, never cut; a consumer with more sends several |
| Mux stream delivery | `MUX_QUIC_STREAM_RX_MAX` | crates/fluxor-abi/src/contracts/net/mux.rs | 1500 | Policy: the data one `MSG_MUX_STREAM_RX` carries at most, which sizes the scratch a consumer reads one into. More of the stream comes in further messages |
| DNS domain name length | `MAX_NAME_LEN` | crates/fluxor-abi/src/contracts/net/dns_wire.rs | 255 | The RFC 1035 full-name ceiling; a longer QNAME is refused at parse. Distinct from the 63-byte per-label ceiling (`MAX_LABEL_LEN`) |
| DNS compression-pointer hops per name | `MAX_NAME_PTR_HOPS` | crates/fluxor-abi/src/contracts/net/dns_wire.rs | 16 | Sanity: pointers must also point backwards, so a cycle is refused by direction first; the hop bound is the second line. A name past it is malformed |
| DNS records examined per section | `MAX_SECTION_RRS` | crates/fluxor-abi/src/contracts/net/dns_wire.rs | 32 | Sanity: an upstream answer or UPDATE section claiming more is refused rather than walked |
| DNS64 alias hops | `MAX_CNAME_HOPS` | modules/foundation/dns/mod.rs | 4 | Policy: a CNAME chain past it is refused SERVFAIL; loops are detected within it |
| DNS64 alias-chain bytes per pending slot | `MAX_CHAIN_BYTES` | modules/foundation/dns/mod.rs | 384 | Policy: the re-encoded chain preserved into the synthesized answer; a chain that does not fit is refused SERVFAIL |
| DNS64 synthesized addresses per answer | `MAX_SYNTH_ADDRS` | modules/foundation/dns/mod.rs | 8 | Policy: A records of the terminal owner past it are not translated |
| DNS64 address exclusions | `MAX_DNS64_EXCLUDES` | modules/foundation/dns/mod.rs | 16 | Policy: `dns64_exclude` entries past the table are ignored at parse |
| DNS64 TTL without a negative SOA (seconds) | `DNS64_TTL_CAP_S` | modules/foundation/dns/mod.rs | 600 | RFC 6147 §5.1.7: the cap on the remaining A TTL when the AAAA NODATA carried no SOA |
| DNS zone records per generation | `MAX_ZONE_RRS` | modules/foundation/dns/mod.rs | — | Policy, per-profile (64 aarch64 / 16 elsewhere; none in the `resolver` variant, which serves no update zone): an UPDATE whose candidate would exceed it is refused SERVFAIL whole |
| DNS UPDATE records per section | `MAX_UPDATE_RRS` | modules/foundation/dns/mod.rs | 32 | Policy: a prerequisite or update section claiming more is REFUSED before parsing (the 512-byte UDP message binds first) |
| DNS zone owner name | `MAX_ZONE_NAME` | modules/foundation/dns/mod.rs | 128 | Policy: an add whose dotted owner name does not fit is refused SERVFAIL |
| DNS zone RDATA | `MAX_ZONE_RDATA` | modules/foundation/dns/mod.rs | 128 | Policy: an add whose uncompressed RDATA does not fit is refused SERVFAIL |
| DNS TSIG keys admitted | `MAX_UPDATE_KEYS` | modules/foundation/dns/mod.rs | — | Policy, 4 (none in the `resolver` variant, which refuses `update_allow`): `update_allow` entries past the table are ignored at parse; each lists at most `MAX_ALLOW_TYPES` (8) record types |
| DNS TSIG signing window (seconds) | `MAX_TSIG_FUDGE_S` | modules/foundation/dns/mod.rs | 300 | Policy: the widest fudge honoured whatever the request asks (RFC 8945 §5.2.3); outside it is BADTIME |
| DNS retained update transactions | `MAX_TXN_CACHE` | modules/foundation/dns/mod.rs | — | Policy, 4 (none in the `resolver` variant): a repeated authenticated transaction (same key and MAC) inside retention is answered from the cache; the oldest entry is displaced |
| DNS update-transaction retention (ms) | `TXN_RETAIN_MS` | modules/foundation/dns/mod.rs | 600000 | Derived: the span the signing window admits a message over, `MAX_TSIG_FUDGE_S` either side of its `time_signed`, so a retained transaction outlives every replay the time check would admit. Beside it each key refuses a message signed before the latest it accepted, so the cache need only retain that second's transactions |
| DNS zone-file calls per step | `MAX_ZIO_CALLS_PER_STEP` | modules/foundation/dns/mod.rs | 64 | Sanity: `fs` calls one step issues for the zone commit or recovery step machine; a run of short counts resumes on the next step rather than monopolising this one |
| DNS durable-update response echo | `PEND_Q_MAX` | modules/foundation/dns/mod.rs | — | Derived: header + the longest wire name + type and class — the zone section an UPDATE's held response repeats while its commit is undecided; a longer one (unreachable after parsing) is answered SERVFAIL at once |
| mount open handles | `MAX_OPEN` | modules/foundation/mount/mod.rs | 64 | Policy: an open past the router table is refused TOO_MANY_OPEN |
| OTA manifest nesting | `MAX_DEPTH` | modules/foundation/ota_registry/manifest_scan.rs | 16 | Policy: the deepest JSON nesting the streaming manifest reader tracks; the fields it reads sit at depth 4, and a manifest nested deeper is refused. The reader holds no part of the manifest, so neither its length nor its number of layers has a ceiling |
| QUIC continuity shadow slots | `MAX_SHADOW_SLOTS` | modules/foundation/quic/continuity.rs | 2 | Policy: connections under CT_QUIC takeover at once, one per slot. Continuity is a control-plane event, not steady state, and each shadow stages a whole connection's worth of state; a PAIR_PREPARE past the free slots is refused `STATUS_NO_CAPACITY` |
| QUIC continuity tombstones | `CONT_TOMBSTONES` | modules/foundation/quic/continuity.rs | 8 | Policy: retired flows remembered with their epoch, so a PAIR_PREPARE or ACTIVATE at or below a retired epoch is refused as stale; the oldest is forgotten past eight, four times the shadow slots |
| QUIC strict receive horizon | `CONT_RECV_HOLD` | modules/foundation/quic/connection.rs | 16 | Policy: inbound 1-RTT packet numbers a strict-continuity connection holds unacknowledged until the standby confirms the mirror, so the acknowledgement the peer sees never runs ahead of what a takeover could honour. A burst past it is not a loss: the mirror is abandoned, which the coordinator learns of, rather than the horizon silently dropping a number |
| QUIC advertised acknowledgement delay under continuity | `CONT_MAX_ACK_DELAY_MS` | modules/foundation/quic/connection.rs | — | Sized, not chosen: the `max_ack_delay` an endpoint with a continuity channel advertises — 2025 ms: `CONT_HORIZON_MS` (2000), the longest a crash-continuous pairing withholds an acknowledgement before abandoning the mirror, plus the default 25 ms for the steps around it. Without a continuity channel the endpoint advertises the default 25 ms |
| QUIC continuity checkpoint record | `CHECKPOINT_RECORD_MAX` | modules/foundation/quic/continuity.rs | 49152 | Sized, not chosen: holds the serialized connection state — the bytes each stream has in its send and receive buffers at the cut, the 1-RTT CRYPTO send buffer, the retained last-emitted packet, the sealed secret set, and the fixed header, with headroom. A cut asked for while the streams hold more bytes than fit (`CHECKPOINT_STREAM_BYTES`) answers `STATUS_NOT_READY`, for they drain. A checkpoint whose `total_len` exceeds the record is refused `STATUS_NO_CAPACITY` at CHECKPOINT_BEGIN and the shadow is discarded |
| ARP-wait handshake list | `ARP_WAIT_MAX` | modules/foundation/ip/mod.rs | 64 | Policy: handshakes remembered as waiting on neighbour resolution, so an ARP reply retries exactly those rather than walking the connection table. A full list only defers the retry to the timer sweep's next slice |
| decision-seam holds (declared) | `PACKET_HOLDS_MAX` | modules/foundation/ip/mod.rs | — | Derived, not chosen (256): the most `packet_holds` a graph may declare, the slots a `pkt_id`'s slot field names; a declaration past it is refused at construction. The holds themselves are a declared capacity in `ip`'s heap (the profile's figure is `MAX_PACKET_HOLD`; none with the seam off), and the director's ring is not a further bound: a packet arriving while it is full is held with its record owed |
| half-open source tracking | `HO_SRC_ENTRIES` | modules/foundation/ip/mod.rs | — | Derived, not chosen: the per-source half-open gauge, sized against the half-open ceiling at the 2:1 the connection index keeps — `tcp::MAX_TCP_CONNS` on tables of 4096 or more, 16 on smaller ones — because a SYN flood is distinct sources by definition, and a full table has no free entry to stop a probe at, so the gauge would go blind during exactly the flood it measures. Eight bytes an entry. Const-asserted a power of two and at least `tcp::MAX_TCP_CONNS`, twice the highest value the cookie watermark (half the backed table) can reach. A half-open connection from a source the table cannot track is still admitted, and counted in `ho_src_untracked` so the blind spot is visible |
| GEM RX descriptors | `RX_DESC_COUNT` | modules/drivers/rp1_gem/mod.rs | 192 | Policy: the burst the Pi 5 MAC absorbs between two driver steps; a step drains the whole ring. The platform DMA arena holds 256 buffers shared with the 64 TX descriptors. The rings are walked with free-running `u16` positions under a `position % count` index, and those positions wrap at the largest multiple of the ring size a `u16` holds rather than at 65,536 (`rp1_gem/ring.rs`), so the index stays continuous across the wrap and a size that does not divide 65,536 is safe |
| cyw43 TX turn | `TX_TURN_AFTER_RX` | modules/drivers/cyw43/mod.rs | 2 | Policy: F2/F3 reads the receive path takes between two frames sent while a frame waits. Past it the next bus turn is the frame's although the status still shows a packet pending, so a flood of received packets cannot hold every acknowledgement, ARP reply and lease renewal in the channel. Two, because a TCP receiver acknowledges every other segment |
| cyw43 comeback wait | `COMEBACK_MAX_MS` | modules/drivers/cyw43/wifi_ops.rs | 3000 | Sanity bound: the longest Association Comeback time (Timeout Interval IE) the driver honours. The IE arrives in an unprotected association response, so its 32-bit value is an input anyone in radio range chooses; an AP asks for about a second. The wait is this plus `COMEBACK_MARGIN_MS` |
| cyw43 comeback margin | `COMEBACK_MARGIN_MS` | modules/drivers/cyw43/wifi_ops.rs | 200 | Policy: the margin a comeback wait adds over the AP's time — the IE counts TUs (1.024 ms) and the firmware's own retry needs a moment to land |
| cyw43 association attempts | `ASSOC_RETRY_MAX` | modules/drivers/cyw43/wifi_ops.rs | 3 | Policy: association attempts one CONNECT command makes, counting every retry a join failure, a deauth, a failed handshake or a comeback wait starts. Past it the state stays where the firmware left it and the owner's next CONNECT begins again |
| cyw43 CDC answer wait | `IOCTL_BARRIER_MS` | modules/drivers/cyw43/wifi_ops.rs | 2000 | Sanity bound: the longest the connect sequence waits for the firmware's answer to the last security CDC command (matched on its CDC id) before the op fails and the control channel is read again |
| cyw43 scan wait | `SCAN_COLLECT_MS` | modules/drivers/cyw43/wifi_ops.rs | 10000 | Sanity bound: the longest a scan waits for the firmware's end-of-scan event after the escan request has gone; an escan of every 2.4 GHz channel ends within a few seconds. Past it the op fails and the control channel is read again |
| fan frames per step | `FRAMES_PER_STEP_DEFAULT` | crates/fluxor-contracts/src/graph/plan.rs | 64 | Policy: whole records a `tee` or `merge` moves in one step unless the composer says otherwise (params tag 1). A fan sits between a producer and its consumers, so this times the tick rate is the ceiling on every fanned port — `debug: to: net` fans the ip module's consumer ports, and every accept, delivery and send on that graph crosses one |
| free-slot rebuild slice | `ALLOC_SCAN_SLICE` | modules/foundation/ip/mod.rs | 256 | Policy: slots one step examines to rebuild the free stack when it is empty — the table is full, or a slot was released by a path that did not push it. Allocation is a pop; a SYN at the ceiling costs this slice once per step and is refused, never a walk of the table per SYN |
| timer-sweep slice | `SWEEP_SLICE_MAX` | modules/foundation/ip/mod.rs | 1024 | Policy: most connections one step of the sliced TCP timer sweep visits. The proportional slice visits a few hundred; after a stall the whole window is owed and this is the ceiling it meets — a full 65,536-record sweep in one step is a multi-millisecond, cache-missing step the guard would end the module for. The sweep lags a stall by at most 64 steps, and needs that many steps per 50 ms window to keep the timers on time: a tick of 780 µs or faster on the 65,536-record profile (the Pi 5 runs 100 µs) |
| TCP continuity shadow slots | `MAX_TCP_SHADOWS` | crates/fluxor-abi/src/config.rs | 8 | Policy: connections a transport-continuity pair holds in flight on one ip instance — shadows staged for import plus flows being mirrored out. Each shadow is a connection record plus its checkpoint bytes, and takeover is a control-plane event, not steady state; a PAIR_PREPARE past the free slots is refused `STATUS_NO_CAPACITY`. 2 on wasm, 1 on embedded |
| fence wire wait | `FENCE_WIRE_WAIT_MS` | modules/foundation/ip/mod.rs | 500 | Policy: how long a fence holds its event for the driver's drain answer before reporting the ring hand-off instead. Longer than any transmit ring takes to empty at line rate; short enough that a coordinator waiting on the fence is not waiting on a hung driver |
| queued control frame | `NET_OUT_FRAME_MAX` | modules/foundation/ip/mod.rs | — | Derived: the largest frame an event queue holds, the larger of the peer report (`MSG_PEER`, `net_proto::PEER_LEN`) and the trace context (`MSG_TRACE_CTX`, `stream_trace::CTX_LEN`) with the header: 30 bytes. A larger frame is refused, never truncated |
| TLS continuity shadow slots | `MAX_TLS_SHADOWS` | modules/foundation/tls/continuity.rs | 2 | Policy: sessions under CT_TLS takeover at once on one instance, one per slot (1 on wasm, 0 on the MCU-class targets, which hold no standby). A shadow is a staging record plus the decoded checkpoint — about twice `TLS_CKPT_RECORD_MAX`, in the module heap only when the continuity surface is wired (the manifest's `heap_when_wired`) — and takeover is a control-plane event, not steady state; a PAIR_PREPARE past the free slots is refused `STATUS_NO_CAPACITY` |
| ISR bridge slots | `MAX_BRIDGES` | src/kernel/config.rs | 16 | Policy: edges with an end in an interrupt-mode domain, one ring each (~2 KiB), the table sized by the boot plan to the graph's such edges (`ipc::isr_ring::size`), so a graph without one holds none. An edge past the ceiling loses its ISR routing and the graph fails at setup rather than corrupting. 8 on RP |
| TLS continuity checkpoint record | `TLS_CKPT_RECORD_MAX` | modules/foundation/tls/continuity.rs | — | Derived, not chosen: the fixed header plus the whole partial-inbound buffer (`RECV_BUF_SIZE`), the whole retransmission window (`RETX_BUF_SIZE`), the unconsumed deliveries a record may carry, sealed (`CONT_REDELIVER_WIRE_MAX`) and the sealed secret set — about 85 KiB where the receive buffer is 16 KiB, about 12.5 KiB on the 4 KiB targets. A CHECKPOINT_BEGIN whose `total_len` exceeds it is refused `STATUS_NO_CAPACITY` before any byte moves; the record is never truncated |
| TLS unconsumed deliveries tracked | `PEND_MAX` | modules/foundation/tls/continuity.rs | 16 | Policy: records a primary has handed up on a `CURSORS` connection and not yet seen consumed, each kept as its end byte and length (10 bytes) so an acknowledgement inside a record consumes only the records before it. At least `CONT_REDELIVER_COUNT` (8): a strict pair never lets more than that stand — the next record waits unopened in the receive buffer — so only an unmirrored session reaches the bound, where the oldest is counted consumed |
| TLS strict-profile send hold | `TX_HOLD_SIZE` | modules/foundation/tls/continuity.rs | — | Derived, not chosen: every record one `CMD_SEND` (`tls.clear_in`'s `accepts_record`) can produce, since the clear-side frame is consumed whole and each of its records must wait for its own send horizon — the frame's clear data plus each record's header, inner type and tag (`WIRE_RECORD_MAX - CLEAR_CHUNK_MAX`), for every record it splits into, one hold per session seat in the module heap, taken only when the continuity surface is wired. A producer past that bound is refused by the composer; one that exceeds it anyway fills the hold and the session fails rather than the record being dropped |
| QUIC 1-RTT self-grant block | `LOCAL_PN_BLOCK` | modules/foundation/quic/connection.rs | 4096 | Policy: the send packet-number block a connection self-grants in local (non-durable) mode, refilled `LOCAL_PN_REFILL_LOW` (512) values ahead of exhaustion so the reservation never stalls a healthy sender. In durable mode the `session.reservation` provider chooses the block |
| declared step cost (`[execution] max_step_us`) | `STEP_BUDGET_DEFAULT_TICK_US` | tools/src/target_facts.rs | 1000 | Policy: the scheduler's default pass budget (`DEFAULT_TICK_US`, one tick) on every silicon; a manifest whose step cannot fit one default pass on a target it names is refused at parse. Per-target in shape so a slower part can publish a smaller budget |
| early-boot log ring | `LOG_RING_CAPACITY` | src/kernel/config.rs | 65536 | Sized to cover boot until a consumer reaches its transport, and NOT raised past it: the whole ring is replayed in one burst when the consumer attaches, and on the Pi 5 rig a 256 KiB ring outran the collector's socket buffer, losing the oldest datagrams — the exact ones the replay exists to deliver. Growing this needs a paced replay first. Then per-profile because the ring is static `.bss` charged against the whole SRAM: 16 KiB on wasm, 8 KiB on the RP parts (the smallest that still holds a whole boot until a host opens the USB console), where a host-class ring is a quarter of an RP2040's linker RAM region and an eighth of an RP2350's, and on both pushes `.bss` past that region once the state and buffer arenas are placed beside it. The RP kernels take the figure from their silicon TOML (`[kernel] log_ring_kb`), which `profile_mcu` re-exports, so there is one figure. A consumer a full ring overruns is lapped: it loses its own oldest lines, counted in lines and reported where the gap falls, and no other consumer's; the producer never moves a tail |
| boot log hold | `LOG_BOOT_HOLD` | src/kernel/config.rs | — | Derived, not chosen: a quarter of `LOG_RING_CAPACITY` on every profile (16 KiB on bcm2712 and uefi, 2 KiB on the RP parts): the static part of the hold, the lines logged before the boot plan can extend it. The hold keeps the whole records the kernel logs from power-on until boot completes (`log_ring::close_hold`, after the boot record), for a consumer that attaches from the backlog after the ring has wrapped past them (`log_net` once its datagrams can leave, a console opened after boot): it is given the hold, then the ring, the lines lost between counted where they fall. So the lines boot says once (instantiation, the readiness gates, the boot record) survive a slow network |
| boot log hold per module | `LOG_HOLD_PER_MODULE` | src/kernel/config.rs | 1024 | Policy: the bytes the boot plan adds to the hold per module instance (`log_ring::size_hold`), carved from the zone: a few lines of instantiation and readiness per instance at most, so the hold covers boot to its end on a graph of any size. 1024 on the process, soc and server profiles; 0 on wasm and the RP parts, whose static pool and graphs are small and whose consumers attach early. A boot that logs past it closes the hold early and counts the lines lost |
| Capability chain length | `MAX_CHAIN_LINKS` | crates/fluxor-abi/src/contracts/mesh/capability.rs | 8 | Policy: the root's grant plus seven delegations. Every link is one Ed25519 verification and a chain is verified on every presentation, so this is what one presentation can cost a verifier. A longer chain is refused (`ChainTooLong`), never truncated |
| Capability chain bytes | `MAX_CHAIN_BYTES` | crates/fluxor-abi/src/contracts/mesh/capability.rs | 1026 | Derived, not chosen: `CHAIN_HDR + MAX_CHAIN_LINKS * LINK_LEN` — the largest chain a receiver must be able to hold |
| Capability roots per verifier | `MAX_ROOTS` | crates/fluxor-abi/src/contracts/mesh/capability.rs | 2 | Policy: the deployment's root and its successor during a rotation; a chain signed by either verifies |
| Grants per session | `MAX_SESSION_GRANTS` | crates/fluxor-abi/src/contracts/mesh/capability.rs | 8 | Policy: the verified grants one session holds at once. A presentation past it is refused (`GRANTS_FULL`) until one is withdrawn; nothing is evicted, because an evicted grant is an operation that silently starts failing |
| Capability presentation payload | `PRESENT_MAX` | crates/fluxor-abi/src/contracts/mesh/capability.rs | 1030 | Derived, not chosen: the presentation id plus `MAX_CHAIN_BYTES` |
| Capability text form | `MAX_TEXT_LEN` | crates/fluxor-abi/src/contracts/mesh/capability.rs | 1375 | Derived, not chosen: the prefix plus unpadded base64url of `MAX_CHAIN_BYTES` — what an HTTP header carrying a chain must admit. Written as its value and held to that derivation by a const assert |
| Object LIST page | `LIST_PAGE_MAX` | crates/fluxor-abi/src/contracts/storage/object.rs | 1000 | Policy: entries one `storage.object` `LIST` call may return — S3's own `MaxKeys` ceiling, and the bound on one call's work. A request outside 1..=1000 is `INVALID` |
| Storage key and entry name | `STORAGE_KEY_MAX` | crates/fluxor-abi/src/contracts/storage/handle.rs | 255 | Wire width: the `u8` `name_len` and trailing `cursor_len` of a `storage.namespace` LIST page, so it is also the longest key a store creates, the longest cursor on both listing surfaces (the cursor is the last name returned), the longest `storage.object` LIST prefix, and what the gateway's argument copy is sized to carry. A provider meeting a longer name in a range it lists refuses the page `OVERFLOW` rather than skip it. One bound for one concept: the `store` module sizes its keys by it directly |
| Namespace path | `PATH_MAX` | crates/fluxor-abi/src/contracts/storage/namespace.rs | — | Policy, 255: the longest `storage.namespace` path, prefix or bind target, equal to `STORAGE_KEY_MAX` so every name a storage contract carries has one bound and every namespace record (a RENAME's two paths, a LIST's prefix and cursor) fits a call's flat `arg` record with its fence trailer under `ARG_MAX` |
| Namespace change-feed token | `TOKEN_MAX` | crates/fluxor-abi/src/contracts/storage/namespace.rs | 320 | Policy: the longest `CHANGES` continuation token — a provider's relist cursor (a kind byte, a pinned revision and a `STORAGE_KEY_MAX` key: 264 bytes) with room for one that carries more. A request carrying a longer token does not parse, and a page is written with room reserved for a trailer token up to this length, so a page can always be finished. Contract surface, under the ABI digest |
| Private regions per gated module | `MAX_PRIVATE` | src/kernel/module/gateway.rs | 3 | Sanity bound: state, heap and stack on an MMU target; one combined region on an MPU target. A pointer a gated module passes must lie in one of them |
| Flat argument record | `ARG_MAX` | crates/fluxor-abi/src/registry.rs | 1024 | Policy, generated from `registry.toml` (`tools/src/abi_registry.rs`): the longest `arg` record any op takes, which the gateway copies into kernel memory for a gated caller (stack-resident per gated call). The generator refuses an op whose declared `arg` maximum is past it; bulk bytes travel in the call's `data` span, never copied |
| Slots a handle can name | `INDEX_LIMIT` | crates/fluxor-abi/src/registry.rs | 32768 | Derived, not chosen: `1 << handle_index_bits` (15) from `registry.toml`'s handle word `0 | contract:7 | generation:9 | index:15`. Every table a handle names (channels, events, timers, lends, routes) is planned at most this large; a boot plan past it is refused |
| Remote channels per instance | `PORT_CHANNELS` | modules/foundation/remote_channel/wire.rs | 8 | Policy: each `channels` entry is a port pair, a reassembly region, a send state and on `quic` a stream; the manifest declares eight port pairs. A longer table is refused at construction |
| Remote-channel table | `MAX_CHANNELS` | modules/foundation/remote_channel/wire.rs | 10 | Derived, not chosen: every `channels` entry (`PORT_CHANNELS`) and the exchange endpoint's two after them, which have ports of their own and take no port pair |
| Channel-table content-type name | `CT_NAME_MAX` | crates/fluxor-contracts/src/channel_table.rs | 32 | Sanity bound: longer than any name in the content-type registry; a longer name in `channels` is refused |
| Remote-channel content-type name | `CT_NAME_MAX` | modules/foundation/remote_channel/wire.rs | 32 | Derived, not chosen: the channel table's (`crates/fluxor-contracts/src/channel_table.rs`), held equal at compile time; the `HELLO` entry is sized by it |
| Remote-channel table frame | `HELLO_MAX` | modules/foundation/remote_channel/wire.rs | 489 | Derived, not chosen: the whole channel table at `MAX_CHANNELS` entries of `CT_NAME_MAX` names, the exchange endpoint's side byte, and the resume trailer (`RESUME_TRAILER_MAX`: a marker, two incarnations, a next record per channel) |
| Remote-channel resume trailer | `RESUME_TRAILER_MAX` | modules/foundation/remote_channel/wire.rs | 113 | Derived, not chosen: the `HELLO`'s resume trailer — its marker, the sender's incarnation and the one it holds, and the next record expected on each of `MAX_CHANNELS` channels |
| Remote-channel record | `MAX_RECORD` | modules/foundation/remote_channel/mod.rs | 262144 | Policy: the largest record any channel may declare — one record is reassembled whole before delivery, so this is the largest allocation a peer can make the module hold. Above a large body record with its frame (loam's 128 KiB frames). 128 KiB on wasm, 16 KiB on embedded. A larger declaration is refused at construction; a larger record is refused and counted |
| Remote-channel lossy record | `LOSSY_RECORD_MAX` | modules/foundation/remote_channel/wire.rs | 1000 | Derived, rounded down: a datagram of 1,024 bytes fits a QUIC packet of the size every path carries; its own frame (3), a WebTransport session's id (8) and the record's frame and number (12) come off that. A `lossy` channel declaring a larger `max_record` is refused at construction |
| Remote-channel reassembly | `REASSEMBLY_BYTES` | modules/foundation/remote_channel/mod.rs | 1048576 | Policy: every channel's reassembly ring (`max_record + 4`) per session, its retained window per session under `resume`, and its record stages (a `mailbox`'s two; one on every channel a listener with several sessions sends on) must fit; a table that does not is refused at construction rather than shrunk. 256 KiB on wasm, 32 KiB on embedded |
| Remote-channel fragment (`net`) | `FRAGMENT_MAX` | modules/foundation/remote_channel/mod.rs | 4096 | Policy: record bytes in one frame on a shared stream — how long one channel holds the stream before the next channel's turn |
| Remote-channel open exchanges | `OPEN_EXCHANGES_MAX` | modules/foundation/remote_channel/mod.rs | — | Policy, per target class (`abi::config::TARGET_CLASS`): 256 on host-class targets, 32 on MCUs. The exchanges a far endpoint has handed its provider without a terminal record yet — the ones it ABORTs when the session ends. A request HEAD past it is answered BUSY, marked RAISED, and never reaches the provider |
| Remote-channel sessions | `SESSIONS_MAX` | modules/foundation/remote_channel/mod.rs | — | Policy, per target class (`abi::config::TARGET_CLASS`): 8 on host-class targets, 4 on MCUs. The sessions one `net` listener serves at once (`sessions`), one per verified peer — each a send and receive state per channel and a reassembly ring per channel within `REASSEMBLY_BYTES`. A larger `sessions` is refused at construction; a peer arriving with every session in use is closed |
| Remote-channel allowed peers | `PEERS_MAX` | modules/foundation/remote_channel/mod.rs | — | Derived, not chosen: twice `SESSIONS_MAX` (16 on host-class targets, 8 on MCUs) — the `peers` entries one instance holds, so a listener can name the peers it serves and the ones that may take their place; each is a fingerprint or a principal of `peer_identity::MAX_PRINCIPAL`. A longer list is refused at construction |
| Remote-channel peer retention floor | `RETAIN_FLOOR_MS` | modules/foundation/remote_channel/mod.rs | 30000 | Policy: the least `retain_ms` derived when a graph names none (30 × the larger of `keepalive_ms` and `redial_ms`, at least this) — how long a listener serving several `resume` sessions keeps a peer with no session its slot and retained windows. Three setup timeouts, so a peer restarting or redialling finds its streams held; past it the slot is released (`peers_expired`) and the broadcast its full window held goes on. A graph may name any `retain_ms`, 0 for ever |
| Channel-table local header | `HDR_MAX` | crates/fluxor-contracts/src/channel_table.rs | 64 | Policy: the longest local header a length framing (`len16@<off>+<add>`, `len32@<off>+<add>`) names — the length field's offset and width together. A framing past it is refused at construction |
| Open-set event owed | `OWED_MAX` | crates/fluxor-contracts/src/host_lane/note.rs | 32 | Policy: the longest event an item of a dynamic lane's open set owes the lane's consumer, stated whole in every note of the item. Every failure and close of the contracts lanes carry is shorter; a contract with a longer one raises it |
| Open-set item kept | `KEPT_MAX` | crates/fluxor-contracts/src/host_lane/note.rs | 32 | Policy: what an item keeps for the next provider to take it up by, in the provider's own terms: an id, a port and its options, the handle travelling beside them |
| Dynamic-lane room for notes | `ROOM` | crates/fluxor-contracts/src/host_lane/note.rs | 16384 | Policy: what a dynamic lane's ring toward the runtime holds beyond what its events need, for notes alone: a provider notes a command before it takes it, and goes on taking them while the consumer reads nothing. About 190 of the longest notes; a command whose note finds no room waits on its own ring |
| Graph parameters | `MAX_PARAMS` | tools/src/params.rs | 64 | Policy: parameters one graph, stack or workload package may declare. A graph needing more is being configured through its internals rather than its run surface; the bound also bounds the checks every launch makes |
| Parameter value | `MAX_PARAM_STRING_BYTES` | tools/src/params.rs | 4096 | Policy: the longest string value from `--param` or `--params`; content belongs in a file the value names |
| Parameter name | `MAX_PARAM_NAME_BYTES` | tools/src/params.rs | 64 | Sanity bound on a declared parameter name |
| Parameter enumeration | `MAX_PARAM_VALUES` | tools/src/params.rs | 64 | Policy: the values a string param's `values` may list; a choice among more is a free string a module checks |
| Parameter file list | `MAX_LIST_ITEMS` | tools/src/params.rs | 16 | Policy: the files one `list: true` file param takes; each is a build step of its own (one asset a file), so the bound holds a package's build work to what its declared params name |
| Object key reference | `KEY_REF_MAX` | crates/fluxor-abi/src/contracts/storage/object.rs | 64 | Policy: the longest opaque name of a sealing key a `PUT`, `PUT_STREAMED_OPEN` or `HEAD` record carries. A longer one is `INVALID`, and `object_exchange` refuses it `400` rather than cut it, since a cut name names nothing. Contract surface, under the ABI digest |
| Grant scope | `SCOPE_MAX` | crates/fluxor-abi/src/contracts/storage/object.rs | 255 | Derived, not chosen: a scope is a key prefix, so it is bounded as keys are (`STORAGE_KEY_MAX`), held equal by a const assert. A longer scope is refused at `PRESENT` |
| Grants on a guarded store | `grants` (param) | modules/foundation/store/mod.rs | — | Declared input, default 16: capability grants presented to one `store` instance at once, each slot taken from the instance's heap (`heap_per_param`). A presentation past it is `NO_MEMORY`; none is evicted, because an evicted grant is a caller whose next operation silently starts failing |
| Staged streaming write | `stage_max` (param) | modules/foundation/store/mod.rs | — | Declared input, default 64 KiB: the bytes one `PUT_STREAMED_*` write may stage before its commit, within the instance's `value_bytes` arena (staged bytes are allocated there like values). Past either the write is `NO_SPACE`; a stream can never take more of the node than the store's declared heap |
| Store change scan | `changes_budget` (param) | modules/foundation/store/mod.rs | — | Declared input, default 1024: history entries one `CHANGES` call walks, and keys one relist page walks — the per-call budget the contract asks a provider to state. A call that spends it answers `more` with a continuation token and the caller asks again, so a long history or a wide prefix is many short calls, never one long one |
| Store held presentations | `presents` (param) | modules/foundation/store/mod.rs | — | Declared input, default 1 (1..=8): `PRESENT`s a guarded store checks at once, each held while its signer keys are hashed and its signatures verified a share of the caller's step at a time, 3,584 heap bytes each, taken only when `roots` is set. A `PRESENT` that finds every slot held is answered `RETRY` |
| Store held presentation idle bound | `PRESENT_IDLE_MS` | modules/foundation/store/object.rs | — | 2,000 ms: a held `PRESENT` whose caller has not asked again for this long, or whose caller is gone, frees its slot for another |
| Store change history | `history` (param) | modules/foundation/store/mod.rs | — | Declared input, default 4096: revisions one `store` instance retains for `CHANGES`, one 16-byte heap entry per revision. A reader further behind is answered LOST and relists rather than being handed a gap, so the figure is how long a watcher may sleep, not a ceiling on what the store holds |
| Store subscriptions | `DEFAULT_RESERVES` | src/kernel/config.rs | — | Policy, planned at build (the `store_subs` pool: what the graph's store consumers declare plus the reserve, by default 64) into the heap of the graph's `store` modules (`heap_per_demand`, 288 B a subscription): `SUBSCRIBE` watches the node's stores hold at once. A watch past what a store's heap holds is `NO_MEMORY`, counted against the pool (`LEDGER_DENY`) and named |
| Live-add subgraph modules | `MAX_ADD_MODULES` | src/kernel/exec/scheduler/splice.rs | 64 | Policy: the modules one live add (a graph-backend workload `CREATE`, a resident workload at boot) brings, mirrored by the composer's `add_subgraph::MAX_ADD_MODULES` so `fluxor build` refuses a workload past it, its fans counted among its modules. |
| Live-add subgraph edges | `MAX_ADD_EDGES` | src/kernel/exec/scheduler/splice.rs | 192 | Policy: the edges one live add brings, its fans' joining edges counted, sized past a traffic-fabric integration image (~50 modules, 182 edges). The splice reads the composed graph where it lies; what it holds is the global slot of each module, so its working set is bounded by `MAX_ADD_MODULES` indices, not by the graph. Mirrored by `add_subgraph::MAX_ADD_EDGES`; one edge past it is refused by `fluxor build` and by the kernel before the records are walked (`TOO_BIG`) |
| Live adds staged at once | `ADD_STAGES` | src/kernel/exec/scheduler/splice.rs | 2 | Policy: adds a node stages at once when its plan seats a workload owner — one for a `CREATE` staged over several calls, one for an add applied whole within a call beside it; a third concurrent add is refused `BUSY`. A node whose plan holds the node owner alone — every RP image by default — stages none, and every add and `CREATE` is refused `NO_SPACE` before it reads a byte |

## Tables, arenas and budgets

Fixed-size tables and arenas whose size is a resource decision, and the
per-step budgets that keep one module's work from becoming another's
latency.

The Value column is the constant's first definition in its Source file,
as a bare integer, because that is what the gate compares against. A
constant declared once per profile therefore shows its host value here
and names the other profiles in its Reason — the full per-profile set is
in the machine-checked block below, one row each. A row whose value
cannot be evaluated from its own file reads `—` and says why.

| Cap | Symbol | Source | Value | Reason |
|---|---|---|---|---|
| Channel buffer arena | `BUFFER_ARENA_SIZE` | src/kernel/config.rs | — | Sized, from `[kernel] buffer_arena_kb` of the target TOML (host): a node's own graph plus the workload subgraphs it hosts, at 16–128 KiB per channel; the slack the node's graph leaves is what its workloads get. `fluxor build` and `fluxor build --check` add a graph's rings up by the rule the scheduler opens them by (`crates/fluxor-contracts/src/ring_size.rs`, which the composer links: each edge at the largest of its two ports' `buffer_size` and its `buffer_bytes`, rounded up to a power of two, 8 KiB where nothing sizes it; the edges joining fanned ports to their tees and merges; a mailbox group once for its mailbox-safe members; on bcm2712 and uefi a default consumer ring per cross-domain edge), print the largest rings, the total, its share of the arena and the slack, and refuse a graph that does not fit — this arena, or a `capacity: { buffer_arena }` envelope (the kernel places the arena at the plan's ceiling, so the entry is its size, larger or smaller) — naming its largest edges; the harness test `ring_demand` pins that sum to the arena `prepare_graph` uses. 8 MiB on wasm; the wasm arena is paged lazily by `memory.grow` so it costs nothing until used. 64 KiB on rp2350 and 16 KiB on rp2040, from the silicon TOML: there the default split of the kernel's static pool (`KERNEL_POOL_SIZE`), carved per graph at the plan's `buffer_arena` ceiling, so an envelope entry moves memory between it and the state arena and one past the pool is refused at boot naming `buffer_arena`. A workload admitted later whose rings do not fit is refused at its channel open |
| RP kernel pool | `KERNEL_POOL_SIZE` | src/kernel/config.rs | — | Sized (RP only), from `[kernel] kernel_pool_kb` in the silicon TOML: 344 KiB on rp2350, 112 KiB on rp2040 — what `ram_static_max_kb` holds beside the kernel's fixed statics (~112 KiB and ~96 KiB), less ~8 KiB of slack the static-RAM gate measures. One `.bss` pool each graph's plan splits at boot (`kernel::mem::carve::begin_plan` / `place_arenas`, arithmetic in `kernel::mem::pool_plan`): the tables the plan sizes off the top (a full 32-module, 128-channel graph's take ~33 KiB), the buffer arena at its ceiling below them, the state arena the rest. A plan the pool cannot hold is refused at boot naming the pool that did not fit; `build.rs` refuses a pool that cannot hold the two default arenas side by side |
| Elastic grants | `ELASTIC_REGION_SIZE` | src/kernel/config.rs | — | Policy, from `[kernel] elastic_region_kb` of the target TOML: the state-arena bytes every elastic pool may hold at once in 64 KiB-quantum grants, a ceiling inside the state arena rather than memory of its own. Oversubscribable: `NO_SPACE` is the live granted bytes against it, and a torn-down module's grants serve any later grant. 64 MiB on the process hosts and bcm2712, 2 MiB on wasm, 0 on RP, where `ELASTIC_ALLOC` denies. A graph's `capacity: { elastic_region: 0 }` declares that it takes no grants: `ELASTIC_ALLOC` is refused `NO_SPACE` and the build charges the state arena nothing for them |
| RP override-merge buffer | `MAX_MODULE_CONFIG_SIZE` | src/kernel/config.rs | — | RP only, 16 KiB (rp2350) and 8 KiB (rp2040), from `[kernel] config_buffer_kb` in the silicon TOML, which `profile_mcu` re-exports. Module params are borrowed from the config blob in place on every platform, so no profile bounds a module's params or the config's size: the blob's mapped length is the only bound (the file on the process host, the payload window below `.bss` on a RAM-loaded aarch64 image, the gap before the module blob on QEMU virt, the embedded blob on wasm, the graph slot or the flash below the slots on RP). This buffer is the only copy of params the kernel makes: the RP flash parameter store merges a module's stored overrides over its compiled params here, and only for a module that has an override. A merge that does not fit refuses the instance with a logged error; it is never truncated. The process host merges into a buffer grown to the merge |
| Module heap segments | `HEAP_SEGMENTS` | src/kernel/config.rs | 8 | Derived, not tuned: every carve past the declared first segment is at least `cap >> (HEAP_SEGMENTS - 1)` (and the 64 KiB quantum) and at least doubles what is committed, so eight carves reach any cap and the last slot takes what is left. Above 1 a module heap commits its declared size whole at instantiation (which the build charges) and the room the graph's per-instance `heap.arena_bytes` grants above it only as the module allocates, up to that cap; growth past the cap, or past what the state arena holds, returns null, is counted (`grow_denied`) and logged. 8 on the process host, bcm2712 and uefi; 1 on wasm and RP, which commit every heap whole at instantiation as their state-arena budgets plan |
| Store read slots | `reads` (param) | modules/foundation/store/mod.rs | — | Declared input, default 8: `GET`-opened read slots one `store` instance holds at once, from its heap. A slot holds one value snapshot the caller drains by `RANGE_GET`, so the table bounds how many reads it can have in flight; an open past it is `NO_MEMORY` |
| Store streaming-write slots | `writes` (param) | modules/foundation/store/mod.rs | — | Declared input, default 2: `PUT_STREAMED_OPEN`-opened write slots one `store` instance holds at once, from its heap — one slot per operation in flight; an open past it is `NO_MEMORY` |
| Host provider channels | `MAX_CHANNELS` | crates/fluxor-contracts/src/host_provider.rs | 32 | Derived, not chosen: the channels one host-provider instance carries, one for each input and one for each output a graph edge can name (`MAX_PORT_INDEX`); the composer refuses a record naming more, and so does its decoder |
| Host provider links | `PEERS_MAX` | crates/fluxor-contracts/src/host_provider.rs | 8 | Policy: the other host providers one is linked to, each a channel its spawner makes at every start of either. The most a graph asks is a display with a GPU picture on top and four under it, five. The composer refuses a graph that links one provider to more, and so does whoever reads the list |
| Pictures per link | `PICTURES_MAX` | crates/fluxor-contracts/src/host_lane/link.rs | 3 | Policy: the pictures a drawing provider shares with the one that shows them: one on the screen, one that waits to replace it and one being filled. Each is a whole frame of GPU memory. A frame that finds none free waits for one, so the screen sets the pace; a message naming a fourth is refused |
| Workload open files | `max_open_per_owner` (param) | modules/foundation/owner_fs/mod.rs | — | Declared input, default 32: files one workload holds open through the node's workload `fs` layer at once, so no workload can take the slot table the other workloads open from; an open past it is `TOO_MANY_OPEN`-class refusal (`NO_MEMORY`) |
| HTTP concurrent connections | `MAX_CONCURRENT_CONNS` | crates/fluxor-abi/src/config.rs | 256 | Policy: the http module's own table, below `MAX_TCP_CONNS`; an accept past it is closed before any request is read. The embedded 4 is sized against the 8-slot TCP table in that profile; the one-session TLS table beneath it bounds HTTPS. 4 on embedded. |
| HTTP per-connection receive buffer | `RECV_BUF_SIZE` | crates/fluxor-abi/src/config.rs | 8192 | Policy: a whole request line, headers and a small body in one read; a request that does not fit is refused 431, not spilled 4096 on wasm, 2048 on embedded. |
| HTTP per-connection send buffer | `SEND_BUF_SIZE` | crates/fluxor-abi/src/config.rs | 4100 | Policy, deliberately 4 KiB + 4: a WebSocket frame of exactly 4096 bytes of payload plus its header fits in one write, so the RFC 6455 fragmentation path is taken only by frames that genuinely exceed it |
| Dynamic routes | `MAX_DYN_ROUTES` | crates/fluxor-abi/src/config.rs | 64 | Policy: the dynamic-route arena an ingress fills at runtime; a route past the ceiling is refused and counted in `http.routes.dropped` 8 on wasm and embedded. |
| Backends per route | `MAX_ROUTE_BACKENDS` | crates/fluxor-abi/src/config.rs | 8 | Policy: an oversized backend set is truncated by weight order and the overflow is counted, so the route keeps serving from its heaviest members 4 on wasm and embedded. |
| Route filesystem path | `MAX_FS_PATH` | crates/fluxor-abi/src/config.rs | 256 | Policy: host routes point into deep on-disk trees; embedded and wasm routes are short on-flash paths like `/web/INDEX.HTM`, and a longer path is refused at compose time 64 on wasm and embedded. |
| Body pool default | `DEFAULT_BODY_POOL_SIZE` | crates/fluxor-abi/src/config.rs | 262144 | Policy: the request-body pool an http module gets when its config names none; a body that does not fit is refused 413. 32 KiB on wasm; on the RP parts 16 KiB (rp2350) and 4 KiB (rp2040), where the pool is charged against the same SRAM the state arena is |
| Fan-in/fan-out scratch | `SCRATCH_DEFAULT` | modules/foundation/tee/fan.rs | 32768 | Sized per target family when the composer states none: the scratch a tee or merge stages one record in, from its own heap (params tag 2, which the composer sets to the largest `max_record` the fan's producers declare, or the largest ring beside the fan where one declares none), not a ring — the channels on either side of a fan are ordinary rings from the buffer arena. A record larger than it cannot cross the fan. 32768 on aarch64, 2048 on thumb, 8192 elsewhere |
| Config graph edges | `MAX_GRAPH_EDGES` | src/kernel/boot/config.rs | — | Per profile. On the process host, bcm2712 and uefi 255 × 128, the bound within which the edge and channel tables are sized at boot from the edges plus the `channels` reserve (the config's edge count is a u16; a config past the bound is refused naming it). On wasm and RP their compiled `GRAPH_EDGES` (`SMALL_GRAPH_EDGES`), their static edge tables |
| Static-profile graph edges | `GRAPH_EDGES` | src/kernel/config.rs | 128 | Policy: the wasm and RP profiles' edge slots; what their graph section holds, and so their channel-id range. wasm's channel table is this static size; RP sizes its channel table from the plan within it, from the kernel's static pool. The process host, bcm2712 and uefi have none: they size them from the graph |
| Small-profile graph edges | `SMALL_GRAPH_EDGES` | src/kernel/boot/config.rs | 128 | Policy: wasm (48 module slots) and RP (32) keep 128 edges, so their static edge tables stay small |
| Channels | `MAX_CHANNELS` | src/kernel/ipc/channel.rs | — | Derived, not chosen: the channel-id range, one per edge slot, fan expansion included. The table itself is sized at boot on the process host, bcm2712, uefi and RP (`channels` pool: the graph's edges and fans, twice each resident workload's edges and, on bcm2712 and uefi, one per cross-domain edge, plus the reserve) — on the process host growing a segment at a time on a live open, up to its ceiling — and is the static table on wasm. Every ring graph preparation opens takes a slot, the consumer side of a cross-domain edge on bcm2712 and uefi included, which the derived part counts (one per node-graph edge that crosses domains); `fluxor build` counts the rings against the plan. Not value-checked here: the gate evaluates a const against its own file and this one is written in terms of a symbol from another, so the row on `MAX_GRAPH_EDGES` is what holds the pair. |
| Hardware sections: SPI buses | `MAX_SPI_BUSES` | src/kernel/boot/config.rs | 2 | Policy: the packed hardware section carries fixed tables; a board declaring more buses of a kind is refused by the tools |
| Hardware sections: I2C buses | `MAX_I2C_BUSES` | src/kernel/boot/config.rs | 2 | Policy: the packed hardware section carries fixed tables; a board declaring more buses of a kind is refused by the tools |
| Hardware sections: UART buses | `MAX_UART_BUSES` | src/platform/rp/config.rs | 2 | Policy: the packed hardware section carries fixed tables; a board declaring more buses of a kind is refused by the tools |
| Hardware sections: PIO instances | `MAX_PIO_CONFIGS` | src/platform/rp/config.rs | 3 | Policy: RP2350B has three PIO blocks, the widest of the RP family |
| Resource planner: PIO plan entries | `MAX_PIO_ENTRIES` | src/platform/rp/config.rs | 3 | Policy: one entry per PIO role a graph plans (command, stream, receive stream), one per PIO block on RP2350B |
| Hardware sections: GPIO pins | `MAX_GPIO_CONFIGS` | src/platform/rp/config.rs | 8 | Policy: pins configured from the config blob; a driver claims the rest at runtime |
| Buffer-arena free extents | `BUFFER_FREE_EXTENTS` | src/kernel/config.rs | — | Sized at boot on the process host, bcm2712, uefi and RP (`buffer_free_list` pool, structural: one more than the channels whose buffers lie between the holes), so a free never finds it full. wasm's fixed list (`STATIC_POOLS`, `GRAPH_EDGES + 1`) holds the same bound for its static channel table |
| State-arena free extents | — | src/kernel/mem/arena.rs | — | Sized at boot on the process host, bcm2712, uefi and RP (`state_free_list` pool, structural): one more than the allocations the module slots, the elastic grants and the isolated modules' stacks can hold, so a free never finds it full. wasm's fixed list (`STATIC_POOLS`, 32) keeps its stated degradation: when it is full a freed region is leaked until the next full arena reset, counted against the pool |
| Elastic grant rows | `ELASTIC_GRANTS` | src/kernel/config.rs | — | Sized at boot (`elastic_grants` pool, structural: the elastic ceiling in whole quanta); wasm's static table holds `ELASTIC_REGION_SIZE / ELASTIC_QUANTUM` |
| Kernel events | `MAX_EVENTS` | src/kernel/ipc/event.rs | — | Policy, sized at boot on the process host, bcm2712, uefi and RP (`events` pool: no structural source, so its envelope entry, by default 32), the static table on wasm (32). Handles fit the handle's index field; a plan past it is refused at boot. A create past the ceiling is `NO_SPACE`, counted |
| Kernel provider waits | `WAITS_PER_MODULE` | src/kernel/ipc/event.rs | 2 | Policy: the providers one module waits on at once after a `BUSY`, `RETRY` or `IN_PROGRESS` answer. A wait past it becomes a next-pass wake instead, so no wait is lost; the caller just steps once more |
| Timers | `MAX_TIMERS` | src/kernel/ipc/timer.rs | — | Policy, sized at boot on the process host, bcm2712, uefi and RP (`timers` pool, by default 16), the static table on wasm (16). Handles fit the handle's index field; a plan past it is refused at boot. A create past the ceiling is `NO_SPACE`, counted |
| `net.route` cluster prefixes per segment | `MAX_CLUSTER_PREFIXES` | crates/fluxor-abi/src/contracts/net/route.rs | 8 | Protocol maximum: the cluster prefix and its service range with room for a few more; a segment carrying more is malformed (`INVALID`) |
| Kernel pool defaults | `DEFAULT_RESERVES` | src/kernel/config.rs | — | Policy, the profile's data on the process host, bcm2712, uefi and RP: each pool's live-add reserve when the config's envelope gives none (its size, for a pool the config cannot derive). Every table is sized at boot to derived + reserve (`resource_ledger::plan`) — on bcm2712 and uefi carved from the DRAM zone the machine describes, on RP from the kernel's static pool (`kernel::mem::carve`); none of these is a ceiling. RP's derived reserves are slim (4 module slots, 16 channels: an MCU graph changes by a rebuild, which plans the pool again) and its arena entries are the default split, and an ask the platform cannot hold is refused at boot naming the pool. The composer reads this table (`tools/src/capacity.rs`) and runs the same plan at build (`capacity::check_boot_plan`), refusing a ceiling past a pool's index range or static table by name and by how much; only what the platform's memory cannot hold is left to the boot |
| Kernel static pools | `STATIC_POOLS` | src/kernel/config.rs | — | Policy, the profile's data on wasm: the static size of every table the profile holds, the ceiling every boot plan must fit (refused at boot, naming the pool, past it). The composer reads this table as the profile's pool sizes (`tools/src/capacity.rs`). The process host, bcm2712, uefi and RP state none |
| Store objects | `objects` (param) | modules/foundation/store/mod.rs | — | Declared input, default 512: objects (live keys and the tombstones history still names) one `store` instance holds, 64 B of heap each beside its key and value, which come from the `value_bytes` arena (default 256 KiB). A PUT past either is `NO_MEMORY` or `NO_SPACE`, never an eviction of a live key |
| Cross-core channels | `MAX_CROSS_CHANNELS` | src/kernel/exec/domains/cross.rs | 256 | Format-bound: the ring-index range, a `CrossDomainEdge` names its ring in a `u8`. The ring and cross-edge tables are sized from the graph when it is bridged (`size_cross`: one ring and one edge entry per edge whose endpoints are in different domains) and carved; a graph past the range is refused at boot |
| Device-tree blob | `MAX_BLOB` | src/kernel/boot/dtb.rs | 2097152 | Sanity bound: a header claiming a larger tree is refused and the platform keeps its fixed map. A board's tree is ~80 KiB (the Pi 5's), QEMU's 1 MiB at most |
| Device-tree nesting | `MAX_DEPTH` | src/kernel/boot/dtb.rs | 16 | Sanity bound: node nesting the memory walk tracks (the Pi 5's tree nests 6 deep); a deeper tree is refused, not mis-read |
| Device-tree memory ranges | `MAX_MEMORY_RANGES` | src/kernel/boot/dtb.rs | 16 | Policy: `/memory` ranges kept (a board states one to a few, the Pi 5 two); past it the facts are marked incomplete and the fixed map is used |
| Device-tree reservations | `MAX_RESERVED_RANGES` | src/kernel/boot/dtb.rs | 32 | Policy: reservations kept — `/reserved-memory` children, the header block, the initramfs and the blob (the Pi 5 states about six). Past it the facts are marked incomplete and the fixed map is used, because a reservation dropped is memory the kernel would write over |
| Device-tree cell width | `MAX_CELLS` | src/kernel/boot/dtb.rs | 4 | Sanity bound: the widest `#address-cells` / `#size-cells` the memory walk reads (a PCI bus states three). A `/memory` or `/reserved-memory` `reg` under wider cells marks the facts incomplete and the platform keeps its fixed map (`[mem] src=FixedUnreadable`, with a `[mem] device tree facts incomplete` warning naming the reason); a `dma-ranges` window under wider cells is skipped, so it sets no DMA ceiling. A `/chosen` initramfs it cannot place (a bound wider than four cells, a non-zero cell above 64 bits, a length that is no whole number of cells, only one bound, or an end below its start) marks the facts incomplete the same way |
| Carve zone free extents | — | src/kernel/mem/zone.rs | — | Self-sizing (bcm2712, uefi): the blocks tables move out of and the transient blocks given back, coalesced, which a later carve takes from before it lowers the floor. Their storage is a carve that doubles when full, so a block handed back is dropped only when the zone cannot hold the larger list (counted, `[mem] leaked=`). What the extents hold is `[mem] reusable=` |
| Zeroed frontier lead | `ZERO_AHEAD_BYTES` | src/kernel/config.rs | 67108864 | Policy (bcm2712, uefi): how far the state arena's zeroed frontier runs ahead of what the arena has handed out, cleared in the domains' slack and once before a graph first steps, so a heap growing on a step finds zeroed memory. A growth past it on one step zeroes the rest synchronously and counts it (`heap_zero_step_bytes_total`) |
| Zeroing claim | `ZERO_CHUNK_BYTES` | src/kernel/config.rs | 65536 | Policy (bcm2712, uefi): bytes one slack claim zeroes between clock reads (~10 us on a Cortex-A76): the unit of bounded work a domain donates |
| Execution domains | `MAX_DOMAINS` | src/kernel/exec/scheduler/mod.rs | 4 | Policy: the scheduler's domain tables; the config declares its domains (one record each) and a config declaring more is refused naming the limit |
| Power islands | `MAX_ISLANDS` | crates/fluxor-contracts/src/power.rs | 64 | Policy: the islands one target names — its silicon's or host's, then those its board attaches — one bit each of the `u64` every sleep state's `stops`, `wakes_from` and `retains`, every quiet statement and every driver hold is a set in. The kernel build and the tools refuse a target naming more, naming its file (`[power] islands`, or a board's `islands_add`) |
| Sleep states per ladder | `MAX_SLEEP_STATES` | crates/fluxor-contracts/src/power.rs | 16 | Sanity bound: the states one target's ladder lists; a selection names its state by a `u8` index, and the deepest real ladder lists four |
| Ladder clocks | `MAX_CLOCKS` | crates/fluxor-contracts/src/power.rs | 8 | Sanity bound: the clocks one ladder lists, which its states name by a `u8` index |
| Owned deadlines per statement | `MAX_OWNED` | crates/fluxor-contracts/src/power.rs | 4 | Policy: the deadlines one quiet statement carries that lapse when the island their owner runs on stops (a watchdog's feed, a service's period); deadlines with the same islands share a slot, and one finding no slot is owed whatever runs (shallower, never late) |
| Wake sources per module | `MAX_WAKE_SOURCES` | crates/fluxor-contracts/src/graph.rs | 4 | Policy: the block classes one module record lists as the events it may arm to wake it (a driver arms one or two: its interrupt, a pin edge); a manifest declaring more is refused by the composer, a record listing more by the kernel |
| Port index per edge end | `MAX_PORT_INDEX` | crates/fluxor-contracts/src/graph.rs | 15 | Policy: the largest port index an edge names at either end, so a module has at most 16 ports of a direction; the graph codec refuses an edge naming one past it, encoding at build and decoding in the kernel. Host-provider channels (`MAX_CHANNELS`) follow from it |
| Residency groups per graph | `MAX_GROUPS` | crates/fluxor-contracts/src/graph.rs | 8 | Policy: the residency groups one graph names (`groups:`), the implicit retained group of the modules no group names included: one bit each of a module record's `resume_after` mask. A graph naming more is refused by the composer, a record naming a group past it by the kernel |
| Memory ranges per target | `MAX_MEMORY` | crates/fluxor-contracts/src/power.rs | 8 | Policy: the memory ranges one target states (`[[power.memory]]`), where the memory its reboot states keep lies: one per memory island on the parts that have them (two on RP2350). The kernel build and the tools refuse a target stating more |
| Operating points per target | `MAX_POINTS` | crates/fluxor-contracts/src/power/point.rs | 8 | Policy: the operating points one silicon lists (`[[power.points]]`), fastest first: four on RP2350. The kernel build and the tools refuse a target listing more |
| Simulated wakes per hour | `MAX_SIMULATED_WAKES` | tools/src/power_report.rs | 10000000 | Sanity bound: the wakes the power report's hour simulates before it reports the count as past the bound (a wake every 360 us); the battery gate refuses such a graph by its rule 3 whatever its board's ceiling |
| Wait-set sources | `wait_set_max` | a target's `[power]` | — | Target fact, stated where a target's wait set holds a fixed number of sources beside the kernel's own (`[power] wait_set_max`): a process host states it, and its figure, in its host register. The composer admits a graph's host-bound wake sources against it rather than losing one at run time; a bare-metal target's wait set is its interrupt controller and a browser's its event loop, and neither states one |
| Scheduler module range | `MAX_MODULES` | src/kernel/exec/scheduler/mod.rs | — | Derived, not chosen: the scheduler's name for `kernel::config::MAX_MODULES` (the module-index range on the process host, the static table elsewhere). Not value-checked here: it is written in terms of the config's symbol, whose rows hold the value |
| Scheduler edge range | `MAX_CHANNELS` | src/kernel/exec/scheduler/mod.rs | — | Derived, not chosen: the scheduler's name for `MAX_GRAPH_EDGES`, the edge-index range the per-edge tables are typed by; the tables themselves are sized at boot on the process host |
| Burst re-steps | `MAX_BURST_STEPS` | src/kernel/exec/scheduler/pass.rs | 16384 | Policy: re-steps one module may take in a tick by answering `Burst`; each step is still bounded, and the per-domain budget cuts the pass short first |
| Sub-passes per tick | `MAX_PIPELINE_PASSES` | src/kernel/exec/scheduler/pass.rs | 12 | Policy: the most passes over a graph's order in one tick while a module bursts or a forced pass is owed; each hop of a request's return path otherwise waits a tick, and the per-domain budget cuts it short first |
| Drain ceiling | `MAX_DRAIN_MS` | src/kernel/exec/scheduler/fault.rs | 30000 | Policy: the longest a reconfigure's `Draining` phase may hold the graph before the kernel force-finalises what is left |
| `timer` modules | `MAX_TIMER_MODULES` | src/kernel/exec/timer.rs | 4 | Policy: slots for modules in `timer` mode, each a hardware-timer handler the kernel runs from its interrupt; a fifth registration is refused at instantiation (`[timer] full`) and the module fails to load |
| `irq` modules | `MAX_IRQ_MODULES` | src/kernel/exec/irq.rs | 4 | Policy: slots for modules in `irq` mode, each bound to one hardware IRQ; a fifth registration is refused at instantiation (`[irq] full`) and the module fails to load |
| Step deadline cap | `STEP_BUDGET_HARD_CAP_US` | src/kernel/exec/scheduler/live.rs | 100000 | Sanity bound: the longest step or burst deadline a module may declare on a node, whatever its domain's tick; a graph declaring past it is refused at admission (`admit_step_budget`). Mirrors the build's `HARD_BURST_CAP_US` (tools/src/config/builder.rs), which refuses such a graph at `fluxor build` |
| Pre-pass modules | `MAX_PRE_PASS_PER_DOMAIN` | crates/fluxor-contracts/src/graph.rs | 4 | Policy: pre-pass modules per `tick` domain — a NIC RX drain and an ARP cache with headroom |
| Pre-pass budget share | `PRE_PASS_BUDGET_SHARE` | src/kernel/exec/scheduler/mod.rs | 20 | Policy: the pre-pass modules of a domain together may take 1/20 of its tick before the cooperative pass (5 µs of a 100 µs tick, 50 µs of a 1 ms one) |
| Buffer groups | `BUFFER_GROUPS` | src/kernel/exec/scheduler/mod.rs | — | Derived, not chosen: the `buffer_group` values the scheduler's per-group tables span (`ring_size::buffer_groups`) — the whole `u8` (256) where the edge range exceeds 128, half of it elsewhere, where those tables are on the stack. Groups 1–31 are the config's; from `RECORD_FAN_GROUP_FIRST` (32) up each is one edge around a record fan, so it bounds those edges per graph. A record fan that finds no free group fails graph preparation (`no buffer group left`); the composer's fan pass searches the same range (`fluxor_contracts::graph::plan`) |
| Secondary cores | `MAX_SECONDARIES` | src/arch/aarch64/smp.rs | 3 | Policy: cores an AArch64 kernel brings up beside the boot core, one per execution domain past domain 0 (`MAX_DOMAINS` is 4); the BCM2712 has four Cortex-A76 cores, and a machine with more runs the rest idle |
| Cross-core ring depth | `RING_SLOTS` | src/kernel/exec/domains/cross.rs | — | Policy, per capacity profile: slots in one cross-core SPSC ring, 8, and 2 on RP. On RP a ring comes out of the kernel pool, and two slots hold a frame in flight and the next behind it. A slot carries as many whole records of a channel as fit, and a producer core that finds no slot free is rung when the consumer frees one, so a short ring costs a turn between the cores and not a wait for the next deadline |
| Cross-core slot | `SLOT_DATA_SIZE` | src/kernel/exec/domains/cross.rs | — | Derived, not chosen: one channel buffer (`CHANNEL_BUFFER_SIZE`) per cross-core ring slot |
| bcm2712 DMA arenas | — | targets/silicon/bcm2712.toml | — | Hardware placement: `dma_arena_kb`, `pcie1_dma_arena_kb`, `pcie1_stream_arena_kb` (2 MiB each), `.bss` bumps below `RAM_CEILING` because PCIe1 reaches only bus addresses under 4 GiB with an identity mapping and the boot tables flip each whole 2 MB block of the coherent ones non-cacheable |
| Secondary-core stack | `STACK_BYTES` | src/arch/aarch64/smp.rs | 1048576 | Policy: each AArch64 secondary core's kernel stack, matching the boot core's `kernel_stack_kb`, since modules step on it |
| Secondary-core stack guard | `GUARD_BYTES` | src/arch/aarch64/smp.rs | 4096 | Hardware: one page, unmapped below each secondary stack |
| Provider vtables | `MAX_PROVIDERS` | src/kernel/module/provider.rs | 64 | Derived, not chosen: one vtable slot per contract id, so a contract registerable in one and not the other is impossible by construction |
| Contracts per provider module | `MAX_PROVIDES` | crates/fluxor-abi/src/wire/fmod.rs | 4 | Policy: the contracts one module's manifest may name in `provider_contracts`, all served by one provider state through one dispatch (a store owning its objects and their namespace needs two); the packer refuses more, and the loader refuses a manifest naming more |
| Parameter tag space | `PARAM_TAG_MAX` | tools/src/manifest.rs | 236 | Id width: a module parameter is addressed by a byte tag, and 0xED–0xFF are reserved for kernel, protection and policy metadata (0xED a workload's env bind record, 0xEE raw arena use, 0xEF an instance's heap cap, the voice-preset blobs, TLV magic and the terminator among them) |
| Condition param tag | `PARAM_MAX` | crates/fluxor-abi/src/wire/fmod.rs | 254 | Id width: a conditions-block entry names an instance param by its TLV tag. The field is a `u16`, but a params TLV keys both its sections by one byte and `0xFF` ends the basic section, so the packer emits and the loader accepts no tag past `0xFE`; module params sit below `PARAM_TAG_MAX` inside it |
| IPv6 seam and stack addresses | `SEAM_V6_MAX` | modules/foundation/ip/mod.rs | 4 | Policy: the IPv6 addresses `seam_v6` may name — the VIPs a director decides at one `ip` — and, separately, the ones `ip6` names for the stack itself; a longer list refuses construction |
| Transmit-side ethernet frame | `MAX_FRAME_SIZE` | modules/foundation/ip/mod.rs | 1536 | Policy: the frame ceiling every NIC driver and `ip` size their staging to — MTU plus headers, rounded to a 32-byte multiple. The link MTU every packet `ip` sends keeps within (`LINK_MTU`, 1500) is held inside it by a const assert |
| link jitter slots | `MAX_JITTER_BLOCKS` | modules/foundation/link/mod.rs | 6 | Policy: the blocks the receive jitter buffer can hold (`jitter_depth` is clamped to 2–6), each a `MAX_BLOCK_SAMPLES` block; the last slot doubles as the decode scratch. Six blocks of 512 samples is 64 ms at 48 kHz, the most reordering and arrival jitter a UART link between two boards is given |
| link audio block | `MAX_BLOCK_SAMPLES` | modules/foundation/link/mod.rs | 512 | Policy: samples per audio block (`block_size`), the figure the six jitter slots, the decode scratch and the 1200-byte wire buffer are sized to (1024 payload bytes plus header, CRC and COBS overhead). A graph asking for a larger or zero block is refused at `module_new` (`INVALID`), never clamped into a frame the wire buffer cannot hold |
| link control payload | `CTRL_PAYLOAD_MAX` | modules/foundation/link/mod.rs | 250 | Derived, not chosen: the `control` and `ctrl_fwd` rings hold 256 bytes (`CTRL_RING_BYTES`) and an FMP record is its 6-byte header and payload, so this is the largest payload one record of either ring lands whole. A control message past it is dropped whole and counted on the side that saw it (`ctrl_tx_dropped`, `ctrl_fwd_dropped`); a forwarded record is written in one `channel_write`, so the consumer never sees a header without its payload |
| Listening TCP sockets | `MAX_LISTENERS` | modules/foundation/ip/mod.rs | — | Policy, per-profile (derived from `MAX_TCP_CONNS`): a SYN is matched against the listener list, never the whole table |
| `ip` lanes | `lanes` (param) | modules/foundation/ip/mod.rs | — | Declared input, default `LANES_DEFAULT` (16 on aarch64, none on MCU-class targets) for workloads, to which the composer adds the node graph's lanes: the lanes `ip` serves, which the kernel reads as it instantiates the module (the manifest's `[lanes] capacity_param`); sizes the lane table, event queues and resolver partitions in the module heap (`LANE_HEAP_BYTES`, 1972 B each on an MCU-class target, charged by the manifest's `heap_per_param`). At most 255 (`LANE_CEILING`) |
| `ip` datagram endpoints per lane | `lane_endpoints` (param) | modules/foundation/ip/mod.rs | — | Declared input, default `LANE_ENDPOINTS_DEFAULT` (16): the quota one lane holds under the wire's 255 `ep_id`s; a bind past it is refused `TOO_MANY_OPEN`, so one workload cannot take the ids the others need |
| `ip` ARP table | `max_peers` (param) | modules/foundation/ip/mod.rs | — | Declared input: the table is `max_peers` plus `ARP_SEGMENT_ENTRIES` (16, the gateway and the segment's own neighbours), in the module heap; the ARP pending set (one outstanding request per neighbour) and, where IPv6 is served, the IPv6 peer table are the same count |
| `ip` resolver cache and queries | `dns_cache`, `dns_pending` (params) | modules/foundation/ip/mod.rs | — | Declared inputs, per owner (the node and each lane), default `DNS_CACHE_DEFAULT` / `DNS_PENDING_DEFAULT` (8 / 4 on aarch64, 2 / 2 elsewhere): each owner reads, joins and evicts only its own partition, sized for a search list's expansion. A query past an owner's partition is refused `RETRY` |
| `ip` held-address headroom | `max_held` (param) | modules/foundation/ip/mod.rs | — | Declared input: construction is refused unless the address table (`MAX_LOCAL_ADDRS`) holds the primary, one address per lane and `max_held` held addresses |
| `ip` default heap | `HEAP_DEFAULT_BYTES` | modules/foundation/ip/mod.rs | — | Policy: the heap cap `ip` asks for when the graph names none. Elastic on aarch64 (it commits what the declared tables touch), committed whole on MCU-class targets (4 KiB). A graph declaring more than it holds gives the instance `heap.arena_bytes`; construction otherwise refuses, naming the table |
| Outbound net queues | `lane_events` (param) | modules/foundation/ip/mod.rs | — | Declared input, default `LANE_EVENTS_DEFAULT` (8; at least 4): control frames `ip` holds for a lane whose consumer is not draining, in a queue per lane in the module heap, each lane's count kept on push and drain. A lane's queue fills only with its own events: its command intake pauses below two free slots, an accept is announced only with room for `MSG_ACCEPTED` and its peer report and is otherwise refused, and no lane's queue pauses receive |
| `ip` fast-path pairs per lane | `lane_pairs` (param) | modules/foundation/ip/mod.rs | — | Declared input, default `LANE_PAIRS_DEFAULT` (16): same-node stream halves one lane holds; a dial past it is refused `NO_BUFFERS` |
| `ip` datagram flows | `max_dg_flows`, `dg_flow_floor`, `dg_flow_idle_s` (params) | modules/foundation/ip/flows.rs | — | Declared inputs, default `FLOWS_DEFAULT` / `FLOOR_DEFAULT` / `IDLE_DEFAULT_S` (1024 / 16 / 30 s on aarch64, the idle timeout the flow model's `DATAGRAM_UNREPLIED_S`): the flow table and its 4× index in the module heap; a flow nobody answered lives `dg_flow_idle_s` idle, an answered one the longer of that and `DATAGRAM_REPLIED_S`; each lane (the node's included) guaranteed its floor; construction refuses unless `max_dg_flows >= (lanes + 1) x floor`. A send at the floor with the shared part spent is refused `NO_BUFFERS`, once expired flows are reclaimed and the lane's inbound-only unanswered flows evicted; a live egress flow is never evicted |
| `ip` route tables | `max_segments` (param), `max_peers`, `max_held` | modules/foundation/ip/route.rs | — | Declared inputs, default `SEGMENTS_DEFAULT` (4): the TAKE buffer and the segments, peer routes and held addresses `ip` realizes. A table written past them answers TAKE `SHORT_BUFFER`; the previous copy stays |
| `ip` packet-policy tables | `policy_tables`, `policy_bytes` (params) | modules/foundation/ip/policy.rs | — | Declared inputs, default `BYTES_DEFAULT` (8192 on aarch64): each named table held twice (a read lands whole in the spare) in the module heap, and the service index sized from them (`service.rs`, double-buffered). `policy_bytes` is declared to the store at ATTACH, so a REPLACE past it is refused `TOO_BIG`; a table past it stored before `ip` bound is enforced closed (every flow it judges refused, its services withdrawn) and reported not applied, so its `ENFORCED` is clear |
| `pkt_filter` flow table | `max_flows` (param) | modules/foundation/pkt_filter/flows.rs | — | Declared input, default `FLOWS_DEFAULT` (4096 on aarch64, 64 on MCU-class targets): the flows `pkt_filter` records in net.policy mode, in the module heap with their free stack and a hash index at least four times the table (a 20-byte record and a 2-byte free entry a flow on every target, and an index of the power of two at least four times the table, 4 bytes an entry: 152 KiB at the aarch64 default, 2.4 KiB at the MCU default). Construction is refused when the heap cannot hold it. A new flow with no free record, once expired ones are reclaimed (a whole-table sweep, at most once a millisecond), is refused: its packet is dropped and counted (`flows_refused`), and no recorded flow is evicted for it |
| `pkt_filter` default heap | `HEAP_DEFAULT_BYTES` | modules/foundation/pkt_filter/mod.rs | — | Policy, per-profile: the heap cap `pkt_filter` asks for when the graph names none — 4 MiB on aarch64, where the heap commits only what the flow table touches (room for the most `max_flows` allows), 4 KiB on MCU-class targets, where it is committed whole (the default table) |
| `pkt_filter` table held | `POLICY_BUF` | modules/foundation/pkt_filter/mod.rs | 4096 | Policy: rule bytes of its net.policy table `pkt_filter` holds (twice: a read lands whole in the spare), declared to the store at ATTACH so a REPLACE past it is refused `TOO_BIG`; a table past it stored before the module bound is enforced closed (every new flow dropped, `closed_dropped`) and reported not applied |
| `pkt_filter` fragmented datagrams | `FRAG_SLOTS` | modules/foundation/pkt_filter/mod.rs | 8 | Policy: datagrams whose first fragment passed that `pkt_filter` remembers, so their later fragments (which carry no ports) follow it. Past it the least recently used is replaced, and a later fragment of a forgotten datagram is dropped and counted (`frag_dropped`) |
| `pkt_filter` fragment admission | `FRAG_MS` | modules/foundation/pkt_filter/mod.rs | 30000 | Policy: how long a passed first fragment admits its datagram's later fragments — as long as a typical host IP stack holds fragments for reassembly (its `ipfrag_time` default) |
| `pkt_filter` static rules | `MAX_RULES` | modules/foundation/pkt_filter/mod.rs | 8 | Policy: static port rules (`rule_0` … `rule_7`) one instance holds; `rule_count` past it is held to it |
| `pkt_filter` frame | `MAX_FRAME` | modules/foundation/pkt_filter/mod.rs | 1600 | Policy: the largest frame `pkt_filter` stages, an Ethernet frame with a VLAN tag, rounded; a longer length prefix is dropped as malformed |
| Flow model: established TCP | `TCP_ESTABLISHED_S` | crates/fluxor-abi/src/contracts/net/policy.rs | 432000 | Policy, the host connection tracker's default: seconds an established TCP flow keeps its verdict with no packet, on every enforcer of the contract's flow model (`net::policy::flow`; the other TCP states' timeouts sit beside it, 10 to 120 s) |
| Flow model: unanswered UDP flow | `DATAGRAM_UNREPLIED_S` | crates/fluxor-abi/src/contracts/net/policy.rs | 30 | Policy, the host connection tracker's default: seconds a UDP flow nobody answered keeps its verdict idle (`ip`'s `dg_flow_idle_s` default, `pkt_filter`'s UDP flows) |
| Flow model: answered UDP flow | `DATAGRAM_REPLIED_S` | crates/fluxor-abi/src/contracts/net/policy.rs | 120 | Policy, the host connection tracker's default: seconds an answered UDP flow keeps its verdict idle |
| Flow model: other protocols | `GENERIC_S` | crates/fluxor-abi/src/contracts/net/policy.rs | 600 | Policy, the host connection tracker's default: seconds a flow of a protocol other than TCP, UDP and ICMP keeps its verdict idle |
| DNS record types per allow entry | `MAX_ALLOW_TYPES` | modules/foundation/dns/mod.rs | 8 | Policy: one `update_allow` entry lists the types a signer may update; more than eight is a policy written in the wrong place |
| fat32 enumeration | `MAX_FILES` | modules/foundation/fat32/mod.rs | 128 | Policy: entries one LIST returns; a larger directory is paged by the caller |
| fat32 unlink free-list | `UNLINK_FREE_SLOTS` | modules/foundation/fat32/mod.rs | 8 | Deliberate cap with a stated degradation: sized for WAL segment compaction retiring a handful of segments per snapshot; overflow degrades to orphaning clusters, which fsck reclaims |
| fat32 directory chain | `MAX_DIR_CLUSTERS` | modules/foundation/fat32/mod.rs | 65536 | Sanity bound: far past any real directory and far short of walking a cyclic chain for ever |
| fat32 resolved directories | `DIR_CACHE` | modules/foundation/fat32/mod.rs | 2 | Policy: directory components a path walk remembers, so a rename whose source and destination share a parent resolves both paths under a parent too long to walk in one call. Dropped when the parent's names change, when a rename is replayed and when the volume is formatted |
| fs_object store directory | `ROOT_MAX` | modules/foundation/fs_object/mod.rs | 96 | Policy: bytes of the `root` parameter; a longer one fails `module_new` rather than being cut to a different directory |
| fs_object read handles | `READS` | modules/foundation/fs_object/mod.rs | 8 | Policy: `GET` handles open at once, each an open file underneath; past it `GET` answers BUSY |
| fs_object listing page | `PAGE_KEYS` | modules/foundation/fs_object/mod.rs | 16 | Policy: keys one `LIST` page carries, whatever `max_keys` asks; the cursor resumes after the last |
| fs_object headers per listing call | `SCAN_OPENS_PER_CALL` | modules/foundation/fs_object/mod.rs | 8 | Budget: object headers one listing call opens before it answers RETRY and resumes on the same request; a page costs an open per object in the store |
| fs_object write chunk | `WRITE_CHUNK` | modules/foundation/fs_object/mod.rs | 4096 | Budget: bytes one `PUT` ask writes to the filesystem |
| fs_object hash chunk | `HASH_CHUNK` | modules/foundation/fs_object/mod.rs | 4096 | Budget: body bytes one `PUT` ask hashes while it computes the etag |
| fs_object abandoned request | `SUPERSEDE_AFTER` | modules/foundation/fs_object/mod.rs | 64 | Policy: refusals of other requests (BUSY for a write, RETRY for a listing) before the write or scan in flight counts as abandoned and is superseded, so a caller that stops asking cannot hold the store |
| object_exchange exchange slots | `EXCHANGE_SLOTS` | modules/foundation/object_exchange/mod.rs | — | Policy, per target class (`abi::config::TARGET_CLASS`): 16 on host-class targets, 2 on MCUs, where each slot's window-sized buffer is a large share of the state arena. A request HEAD past it is refused `503` at once, so a full table never holds back the exchanges it serves |
| object_exchange `if-match` entity tag | `ETAG_MAX` | modules/foundation/object_exchange/mod.rs | 32 | Policy: the longest entity tag a write's `if-match` may name, a SHA-256's width; a longer one is refused `400` rather than cut, since a cut tag names nothing |
| object_exchange records per step | `STEP_RECORD_BUDGET` | modules/foundation/object_exchange/mod.rs | 16 | Budget: request records one step reads and response records one step writes; the rest wait for the next step, never dropped |
| Mounts | `MAX_MOUNTS` | modules/foundation/mount/mod.rs | 8 | Policy: volumes one mount module routes; a backend registering past it fails BUSY and its mounts resolve NO_DEVICE |
| QUIC peer unidirectional stream credit | `PEER_UNI_CREDIT` | modules/foundation/quic/connection.rs | 6 | Policy, advertised as `initial_max_streams_uni` and re-granted as each finishes: HTTP/3's three critical streams with room for WebTransport's. The cumulative credit is held under the finished-stream window (64 past the lowest unfinished index) so a late frame for any index the peer may use is recognised; the stream holding the window's base ending releases it. A stream past the credit closes the connection with STREAM_LIMIT_ERROR |
| QUIC peer bidirectional stream credit | `PEER_BIDI_CREDIT` | modules/foundation/quic/connection.rs | 3 | Policy, advertised as `initial_max_streams_bidi`: as the unidirectional credit, its window included, lower because each bidirectional stream carries state in both directions |
| QUIC local unidirectional streams | `LOCAL_UNI_STREAMS` | modules/foundation/quic/connection.rs | 3 | Policy: streams of this kind the endpoint opens itself at once; an open past it is refused with `STATUS_NO_CAPACITY` |
| QUIC local bidirectional streams | `LOCAL_BIDI_STREAMS` | modules/foundation/quic/connection.rs | 3 | Policy: as the unidirectional share above |
| QUIC unidirectional stream table | `MAX_UNI_STREAMS` | modules/foundation/quic/connection.rs | 9 | Sized, not chosen: the peer's credit and the local share side by side, so a local open never takes a slot the peer was promised |
| QUIC bidirectional stream table | `MAX_BIDI_STREAMS` | modules/foundation/quic/connection.rs | 6 | Sized, not chosen: as the unidirectional table |
| QUIC connection IDs owed retirement | `RETIRE_QUEUE` | modules/foundation/quic/connection.rs | 4 | Sized, not chosen: at most two of the peer's IDs are active (`active_connection_id_limit` = 2) plus the one the previous path still uses, so no more than three can be owed at once |
| QUIC datagram frame ceiling | `QUIC_DGRAM_MAX` | modules/foundation/quic/connection.rs | 1500 | Policy: the wire layer caps a UDP datagram at one Ethernet MTU |
| QUIC DATAGRAM frame ceiling | `DATAGRAM_FRAME_MAX` | modules/foundation/quic/connection.rs | 1024 | Policy: the largest RFC 9221 DATAGRAM frame advertised, taken and sent, its type and length counted as §3 counts them, so a datagram carries at most 1021 bytes of data and a session is told that or what the peer's own limit leaves (`max_datagram`). One that fits a `SEND_DATAGRAM_MAX` packet beside its header, tag, an ACK and the credit frames a packet may carry, so a frame never straddles packets. An application's larger datagram is dropped and counted; a peer's larger frame ends the connection with PROTOCOL_VIOLATION |
| QUIC datagrams held per session | `MAX_HELD_DATAGRAMS` | modules/foundation/quic/connection.rs | 4 | Policy: datagrams under different keys that wait for the congestion window at once, 1021 bytes each. A newer one replaces the unsent one with its key; a fifth key pushes the oldest out, counted (`dgunsent=`). More places would only hold more of what is late by the time the window opens |
| QUIC datagrams read per step | `MAX_STEP_DATAGRAMS` | modules/foundation/quic/connection.rs | 64 | Policy: the datagrams one module step hands to the application, each a channel write, over every packet and connection it reads; it hands over no more once they have taken half of the room the application's channel had at the first of them, so the streams keep the rest. A packet holds one large one, dozens of small ones and hundreds of empty ones, which only a peer that means to cost a step its time sends; those past the ceiling are dropped and counted (`dgunread=`) |
| QUIC room for datagrams | `DATAGRAM_ROOM_MS` | modules/foundation/quic/connection.rs | 10000 | Policy: how long after its last datagram a session's stream data stays within half the congestion window. A loss takes the window to 7/10, so stream data within half of it leaves room for a datagram after one. Ten seconds, so a flow that reports once a second or once in a few finds the room there every time; a session that has sent none has the whole window for its streams |
| QUIC sent UDP datagram ceiling | `SEND_DATAGRAM_MAX` | modules/foundation/quic/connection.rs | 1200 | Policy, RFC 9000 §14.1: the floor every QUIC path carries, so no datagram depends on path MTU discovery to arrive. A connection sends up to the smaller of this and the peer's `max_udp_payload_size` (which may not be under 1200: a transport-parameter error); the stream and CRYPTO frames a packet carries are cut to fit it after the header and tag |
| QUIC AEAD confidentiality limit | `AEAD_CONFIDENTIALITY_LIMIT` | modules/foundation/quic/connection.rs | 8388608 | Protocol constant, RFC 9001 §6.6 for AES-GCM: packets sealed under one key before the sender must update; a connection that cannot (handshake unconfirmed, an update unacknowledged) ends with AEAD_LIMIT_REACHED |
| QUIC closing/draining period | `CLOSE_DRAIN_PTOS` | modules/foundation/quic/connection.rs | 3 | Protocol constant, RFC 9000 §10.2: probe timeouts a closed connection's slot is held — closing, so a late packet draws the CONNECTION_CLOSE again; draining, so a late packet falls on state and not on a fresh connection. A silent end (idle timeout) frees the slot at once |
| QUIC stateless reset length | `STATELESS_RESET_LEN` | modules/foundation/quic/connection.rs | 43 | Policy: a reset this endpoint sends is shaped like a short-header packet with an 8-byte connection ID and a 16-byte payload (RFC 9000 §10.3), cut further to below the datagram that drew it so two resetting endpoints converge |
| QUIC stateless reset floor | `STATELESS_RESET_MIN` | modules/foundation/quic/connection.rs | 21 | Protocol constant, RFC 9000 §10.3: five unpredictable bytes and the 16-byte token — the shortest datagram that can be a reset, so a shorter one is neither sent nor looked for |
| QUIC AEAD integrity limit | `AEAD_INTEGRITY_LIMIT` | modules/foundation/quic/connection.rs | 4503599627370496 | Protocol constant, RFC 9001 §6.6 for AES-GCM: packets failing authentication over a connection's life before it ends with AEAD_LIMIT_REACHED |
| QUIC bidirectional send buffer | `BIDI_SEND_BUF` | modules/foundation/quic/connection.rs | 16384 | Policy: each byte a bidirectional (or the transparent) stream sends is held until the peer acknowledges it, so a lost packet is sent again; the buffer bounds that stream's bytes in flight per round trip to a dozen full packets. An application write with no room is held by its session (`APP_HELD_MAX`) and a further write for that session waits at the command channel's head, never refused or truncated; a write larger than the whole buffer is refused |
| QUIC held-write pace | `HELD_WRITE_PACE_MS` | modules/foundation/quic/connection.rs | 1000 | Policy: how much of its wait one application write that found no room is forgiven once it is taken. A session whose peer keeps its writes waiting for the idle timeout in force is closed, whether over one write or a run of them; a peer that makes room at least once a second is slow, not stalled, and is never closed for it |
| QUIC reported session credit | `SESSION_CREDIT_MAX` | modules/foundation/quic/mod.rs | 2147483647 | Protocol constant: the furthest ahead of what an application has sent its session limit is told (`MSG_MUX_SESSION_CREDIT`). Offsets are modulo 2^32 and one 2^31 or more ahead reads as behind; a peer that grants more is told again as the application nears it |
| QUIC unidirectional send buffer | `UNI_SEND_BUF` | modules/foundation/quic/connection.rs | 256 | Policy: as the bidirectional buffer, for a locally-opened unidirectional stream — typically a small control or metadata channel |
| QUIC datagrams read per step | `RX_BUDGET_DEFAULT` | modules/foundation/quic/mod.rs | 32 | Policy: the `rx_budget` parameter's default — the frame budget `ip` hands up in one step, so a step reads a burst for several connections. Each datagram read is drained into its connection before the next lands on the same slot; one that cannot be (a packet parked for keys not installed) is dropped and counted (`ovr=`), never written over |
| QUIC bidirectional receive staging | `BIDI_RECV_BUF` | modules/foundation/quic/connection.rs | 32768 | Policy: how far past what the application has read a bidirectional stream takes bytes from STREAM frames: the bytes in order, handed over in `MUX_QUIC_STREAM_RX_MAX` chunks each step until the staging is empty or the channel is full, and the pieces behind a gap (`MAX_STREAM_RANGES`). One step's datagram budget for a single stream. A frame that reaches past it is not taken whole and its packet is left unacknowledged |
| QUIC unidirectional receive staging | `UNI_RECV_BUF` | modules/foundation/quic/connection.rs | 256 | Policy: as the bidirectional staging, for a unidirectional stream the peer opened — typically a small control or metadata channel |
| QUIC pieces kept per stream | `MAX_STREAM_RANGES` | modules/foundation/quic/ranges.rs | 8 | Policy: the pieces a stream keeps behind a gap in what it has received, and the pieces of its own sent bytes it owes the peer again after loss, four bytes each. A received piece past the eighth is not taken and its packet is left unacknowledged, so the peer sends it again; of owed pieces past the eighth the two with the smallest gap between them become one, so what lies between is sent again though it may have arrived |
| QUIC sent-packet ring | `SENT_PACKET_RING` | modules/foundation/quic/connection.rs | 64 | Policy: ack-eliciting packets one packet-number space tracks until they are acknowledged or declared lost (RFC 9002 §A.1), with what each 1-RTT packet carried so loss can requeue it. A live entry is never overwritten — an ACK must find it to credit `bytes_in_flight` back — so with the ring full no ack-eliciting packet is sent (a pending ACK still goes alone) until an acknowledgement or a loss frees a slot; a handshake-space probe timeout declares the oldest lost to free one. It therefore bounds packets in flight per space |
| QUIC advertised stream window | `LOCAL_STREAM_WINDOW` | modules/foundation/quic/connection.rs | 262144 | Policy: the per-stream receive credit this endpoint advertises (`initial_max_stream_data_*`), re-advanced by a whole window once the application has acknowledged half of it (`stream_ack_credit`) — the transport never grants credit the application has not freed. It is credit, not memory: RFC 9000 §2.2 asks an endpoint to hold everything it has granted, and a stream holds `BIDI_RECV_BUF` (`UNI_RECV_BUF`) of it. Bytes past that are not taken and their packet goes unacknowledged, so the peer sends them again; an application that acknowledges as it reads keeps the staging empty and never comes to it |
| QUIC advertised connection window | `LOCAL_CONN_WINDOW` | modules/foundation/quic/connection.rs | 1048576 | Policy: the connection-level receive credit (`initial_max_data`), four stream windows, advanced the same way as the application's acknowledgements come in |
| QUIC assumed peer stream window | `DEFAULT_PEER_STREAM_WINDOW` | modules/foundation/quic/connection.rs | 262144 | Policy: the send credit a stream assumes before the peer's transport parameters arrive — equal to what this endpoint advertises, so a peer on the same defaults is never under-served — and replaced by the peer's own values when they do. A stream at its credit stops and owes the peer a STREAM_DATA_BLOCKED |
| TLS checkpoint SNI | `CKPT_SNI_MAX` | modules/foundation/tls/continuity.rs | 64 | Policy, wire-visible in the checkpoint record: a session whose server name is longer is not checkpointable, and is refused rather than truncated |
| TLS checkpoint ALPN | `CKPT_ALPN_MAX` | modules/foundation/tls/continuity.rs | 16 | Policy, wire-visible in the checkpoint record: as the server-name ceiling above, for the negotiated protocol name |
| TLS continuity drain | `CONT_DRAIN_BUDGET` | modules/foundation/tls/continuity.rs | 8 | Policy: continuity frames drained per step, so a burst of deltas cannot take a step past the tick |
| TLS continuity keys | `CONT_KEYS` | modules/foundation/tls/continuity.rs | 6 | Policy (2 + 2 × `MAX_TLS_SHADOWS`: a recipient and a key per shadow, and two primaries' keys; 6 on a host): flows' sealing keys (derived from the continuity master, or unwrapped from a custody transfer) and custody recipients one instance holds as vault handles at once. A derived key nothing references is let go first, then the oldest unreferenced entry; with every one in use a seal, an attest or an unwrap is refused rather than a key dropped from under a session |
| TLS KeyUpdates derived at import | `CONT_DERIVE_MAX` | modules/foundation/tls/continuity.rs | 16 | Policy, wire-visible in the CT_TLS record: how many KeyUpdates per direction a record may be past the secret set sealed with it, each derived forward at import. A crash-continuous pair that would go further ends its pairing |
| TLS strict-profile carried plaintext | `DELIV_CARRY_MAX` | modules/foundation/tls/continuity.rs | 16384 | Policy, wire-visible in the strict RECORD_IN delta: the plaintext of an opened record it carries, sealed under the flow's key — a whole record's (2^14) where a whole record is received, which `TRANSPORT_CONTINUITY` holds as one delivery (`TS_DELIV_BYTES`); 512 off-host. Nothing longer exists, so nothing is mirrored as not carried on the host |
| TLS redeliveries a record carries | `CONT_REDELIVER_MAX` | modules/foundation/tls/continuity.rs | 65544 | Policy, wire-visible in the CT_TLS record: the unconsumed deliveries (held as `[len:2][plaintext]` each, at most eight; carried sealed and bound to their records, `CONT_REDELIVER_WIRE_MAX`) a record carries for a standby to hand its worker again — four whole records' plaintext on the host, eight of 512 bytes off-host. A record past it is not importable, refused by name at the bridge (`TCS_REDELIVER_MAX`), never truncated |
| TLS strict-mirror unacknowledged deltas | `CONT_OUT_BUDGET` | modules/foundation/tls/continuity.rs | 49152 | Policy: delta bytes a strict mirror lets stand unacknowledged on `cont_out` (three quarters of the 64 KiB channel the manifest asks for on the host; 12 KiB off-host) before it stops reading `cipher_in` — a delta the channel refuses ends the pair, and each inbound segment writes one as large as the partial record |
| TLS strict-mirror `cont_out` need | `CONT_OUT_NEED` | modules/foundation/tls/continuity.rs | — | Policy, derived (`CONT_OUT_BUDGET` + one `clear_in` record + one `CMD_SEND`'s RECORD_OUT framing + a KeyUpdate delta, ≈ 56.4 KiB on the host): the most a strict mirror leaves unread on `cont_out` — `CONT_OUT_BUDGET`, then one `CMD_SEND`'s RECORD_OUTs held for their horizon, then an owed KeyUpdate answer. `tls` measures `cont_out`'s ring at `module_new` (the channel's `WRITABLE` op) and refuses a strict PAIR_PREPARE (`STATUS_NO_CAPACITY`, logged) on a smaller one, where a delta the channel refused would end the pair; asserted within the 64 KiB the manifest asks for on the host |
| TLS lease skew | `CONT_LEASE_SKEW_MS` | modules/foundation/tls/continuity.rs | 3000 | Policy, derived (`CONT_HORIZON_MS` + 1000): how much later than `lease_ms` after the standby's last acknowledgement a strict primary whose mirror is over releases the records its horizons held, so that the directory's lease — run from the standby's last mark, made only after a delta of the primary's reached it — has lapsed first. The last such delta left within `CONT_HORIZON_MS` of the last acknowledgement; the rest covers the mark's way to the directory and the two clocks' drift. Until then, or the coordinator's verdict, the holds stand and a session that must end does so with a transport abort |
| SNTP denial hold | `KOD_DENY_HOLD_S` | modules/foundation/sntp/mod.rs | 3600 | Policy: how long a `DENY` or `RSTR` kiss-o'-death holds its server off before it is asked again. RFC 5905 §7.4 asks for no further requests, and one forged kiss (the nonce is visible on path) must not silence a server for the life of the node: the anchor goes stale after an hour, so a denied server is asked again as the clock would otherwise be lost. A `RATE` kiss holds for one poll interval. |
| SNTP servers | `MAX_SERVERS` | modules/foundation/sntp/mod.rs | 4 | Policy: servers one `sntp` instance polls each round; RFC 5905 §11.2.1 wants at least three for a majority against a falseticker, and a fourth survives one being unreachable |
| SNTP longest poll | `MAX_POLL_S` | modules/foundation/sntp/mod.rs | 1800 | Policy: half the kernel's one-hour anchor staleness (`timer::DISCIPLINE`), so one failed round never lets the clock go stale |
| SNTP retry backoff | `MAX_BACKOFF_SHIFT` | modules/foundation/sntp/mod.rs | 6 | Policy: a failed round's retry interval doubles per consecutive failure at most this many times (64× the base, never past the poll interval), so a server that is down is asked every few minutes, not every few seconds and not never |
| NBD handshake deadline | `HANDSHAKE_DEADLINE_MS` | modules/foundation/nbd_serve/mod.rs | 10000 | Policy: a client that has not finished the NBD handshake this long after connecting is dropped, so a silent connection cannot hold the export's one seat; a client in transmission is bounded by the `idle_timeout_s` param instead (0: never, since an idle mounted device sends nothing). |
| Flow eviction probe | `EVICT_PROBE` | modules/foundation/pkt_filter/flows.rs | 64 | Derived, not tuned: records examined, from the sweep cursor, for an unreplied flow to give up when the table is full. Bounded work per packet; a table a one-sided flood fills is nearly all unreplied records, so the probe finds one. |
| Rescue window idle | `RT_WINDOW_IDLE_S` | modules/foundation/rescue_tunnel/tunnel.rs | 300 | Policy: seconds a replay window nothing has opened in is kept before it is given up to another ingress host or started again for its own, which bounds how long a sender below its last sequence (its clock stepped back, or no clock) is refused after a restart. |
| Rescue ingress hosts | `RT_HOSTS` | modules/foundation/rescue_tunnel/tunnel.rs | 16 | Policy: ingress hosts a receiver holds replay windows for at once; one more takes the window idle longest (`RT_WINDOW_IDLE_S`) |
| Rescue bind retry | `BIND_RETRY_MS` | modules/foundation/rescue_tunnel/mod.rs | 250 | Policy: milliseconds after an unanswered datagram bind before it is sent again (`ip` not yet up, or the answer lost); the module sleeps until then. |
| Rescue anchors | `ANCHORS` | modules/foundation/rescue_tunnel/mod.rs | 16 | Policy: anchors a rescue tunnel endpoint serves at once (their ids, addresses and ports); a sixteenth-plus registration is refused |
| Layers under a picture | `LAYERS_MAX` | crates/fluxor-abi/src/contracts/video_placement.rs | 15 | Derived, not chosen: a drawn picture shows other pictures through holes, one for each raster input a `SURFACE` record can name, and `draw_raster` has 15. A record that names an input past them spoils its set, which then places nothing |
| Placement set of a frame | `PLACEMENT_MAX` | crates/fluxor-abi/src/contracts/video_scanout.rs | — | Derived: `LAYERS_MAX` records of 48 bytes, 720. The most a frame brings behind its own record to say what shows under it, and the `max_record` of `draw_raster`'s `placement` port. A GPU provider that presents keeps as much for each surface slot; an export that brings more is refused as malformed, and so is a frame record that states more |
| Seats | `MAX_SEATS` | crates/fluxor-abi/src/contracts/input/control.rs | 8 | Policy: the people one input graph tells apart, `0..8`. A control record names its seat in a byte, and a map, a command or an agent naming one past this is refused. A seat costs the binder one value for every control of the map, so it is the figure that multiplies everything else |
| Switches in a bank | `MAX_PINS` | crates/fluxor-abi/src/contracts/input/switches.rs | 32 | Format: a bank's state is one bit a pin in a 32-bit word; a panel with more pins is several banks |
| Banks of switches | `MAX_BANKS` | crates/fluxor-abi/src/contracts/input/switches.rs | 8 | Policy: the banks one input graph tells apart, each a `switch_bank` of its own; a bank past them is a record of no bank, ignored |
| Sets in a binding map | `MAX_SETS` | crates/fluxor-abi/src/contracts/input/binding.rs | 32 | Format: which sets are on is one bit each of a 32-bit word a seat; a map with more does not compile |
| Profiles in a binding map | `MAX_PROFILES` | crates/fluxor-abi/src/contracts/input/binding.rs | 254 | Format: a profile is one byte, whose two largest values are the map's own bindings and a loaded profile's |
| Nodes in a binding | `MAX_BINDING_NODES` | crates/fluxor-abi/src/contracts/input/binding.rs | 16 | Policy: the paths, the combinations and the changes one binding is made of, evaluated on a stack of as many values whenever one of its inputs moves; a longer one does not compile |
| Remote peers | `PEERS` | modules/foundation/input_binder/device.rs | 8 | Policy: the devices behind one `remote` input the binder tells apart, so that one leaving lets go of what it held and of nothing else; past it a peer's records are ignored and the graph's log says so once |
| Pads remembered | `AWAY` | modules/foundation/input_binder/device.rs | 8 | Policy: pads that went away whose seats are kept for them when they come back; the one gone longest is forgotten first |
| Curves in a loaded profile | `LOADED_CURVES` | modules/foundation/input_binder/engine.rs | 4 | Policy: the response curves a profile loaded while the graph runs may bring, 66 bytes each in the module heap; a profile with more is refused whole |
| Binding map files | `MAX_FILES` | modules/foundation/binding_compiler/compile.rs | 32 | Policy: the files one map is made of, its includes and the documents' element lists together; one more does not compile |
| Binding map controls | `MAX_CONTROLS` | modules/foundation/binding_compiler/compile.rs | 2048 | Policy: a row of the compiler's working table. The image is at most 65,535 bytes, a blob param's ceiling, which a map this size fills first |
| Binding map screen elements | `MAX_SCREEN` | modules/foundation/binding_compiler/compile.rs | 2048 | Policy: a row of the compiler's working table, under the same ceiling of the image |
| Binding map entries | `MAX_ITEMS` | modules/foundation/binding_compiler/compile.rs | 8192 | Policy: what sets and profiles say of their controls, over the whole map, before `include_set` and the profiles are worked out |
| Binding map bindings | `MAX_BINDINGS` | modules/foundation/binding_compiler/compile.rs | 6144 | Policy: a row of the compiler's working table, past what the image holds at 12 bytes a binding |
| Binding map nodes | `MAX_NODES` | modules/foundation/binding_compiler/compile.rs | 6144 | Policy: a row of the compiler's working table, past what the image holds at 12 bytes a node |
| Binding map curves | `MAX_CURVES` | modules/foundation/binding_compiler/compile.rs | 256 | Policy: the different curves one map draws from, 66 bytes each in the image; the same exponent twice is one curve |
| Binding map set links | `MAX_LINKS` | modules/foundation/binding_compiler/compile.rs | 64 | Policy: the `include_set` lines of one map |
| Binding map seat rows | `MAX_SEAT_ROWS` | modules/foundation/binding_compiler/compile.rs | 64 | Policy: the devices a map with fixed seats gives one to |
| Binding map nesting | `DEPTH` | modules/foundation/binding_compiler/yaml.rs | 16 | Policy: how deep a map's values nest; the deepest a map says anything with is about eight. A deeper file is refused at the line that passes it, not read on the stack |
| Binding map file size | `FILE_MAX` | modules/foundation/binding_compiler/mod.rs | 1048576 | Sanity bound: the longest file the compiler reads. A map is text a person wrote |
| Binding map values | `YAML_NODES` | modules/foundation/binding_compiler/mod.rs | 65536 | Policy: the values of all of a map's files together, in the compiler's heap |
| Binding map diagnostics | `DIAG_BYTES` | modules/foundation/binding_compiler/mod.rs | 16384 | Policy: the text of the errors one compile reports; past it the rest are left out and the compile still fails |

## Machine-checked block

The tables above carry the reasoning; prose is not parseable, so the same
ceilings are restated here in the form `fluxor ci`'s `limit-register` phase
reads: `NAME | source path | right-hand side`. The right-hand side is
compared textually after whitespace normalisation, so a row records what the
source says rather than an evaluated number — `8 * 1024 * 1024` stays
`8 * 1024 * 1024`.

A constant declared once per `cfg` profile gets one row per profile, and the
gate compares the whole set: a profile added, removed, or retuned is drift.
Matching a single declaration would leave every profile the register does not
happen to quote free to move — the per-profile constants here span three
deployment classes, so that is most of them.

Editing a constant means editing its row. The gate also requires every name
here to appear in the prose above, so the two halves cannot diverge into two
registers, and reports ceiling-shaped constants in these files that no row
covers — which is what makes "an id-shaped ceiling found in source but absent
here is a bug" a measured number rather than a sentence.

```limit-register
STATE_ARENA_SIZE | src/kernel/config.rs | facts::STATE_ARENA_SIZE | process
STATE_ARENA_SIZE | src/kernel/config.rs | facts::STATE_ARENA_SIZE | soc
STATE_ARENA_SIZE | src/kernel/config.rs | facts::STATE_ARENA_SIZE | server
STATE_ARENA_SIZE | src/kernel/config.rs | facts::STATE_ARENA_SIZE | static
STATE_ARENA_SIZE | src/kernel/config.rs | facts::STATE_ARENA_SIZE | mcu
BUFFER_ARENA_SIZE | src/kernel/config.rs | facts::BUFFER_ARENA_SIZE | process
BUFFER_ARENA_SIZE | src/kernel/config.rs | facts::BUFFER_ARENA_SIZE | soc
BUFFER_ARENA_SIZE | src/kernel/config.rs | facts::BUFFER_ARENA_SIZE | server
BUFFER_ARENA_SIZE | src/kernel/config.rs | facts::BUFFER_ARENA_SIZE | static
BUFFER_ARENA_SIZE | src/kernel/config.rs | facts::BUFFER_ARENA_SIZE | mcu
CODE_REGION_SIZE | src/kernel/config.rs | facts::CODE_REGION_SIZE | process
CODE_REGION_SIZE | src/kernel/config.rs | facts::CODE_REGION_SIZE | soc
CODE_REGION_SIZE | src/kernel/config.rs | facts::CODE_REGION_SIZE | server
CODE_REGION_SIZE | src/kernel/config.rs | facts::CODE_REGION_SIZE | static
CODE_REGION_SIZE | src/kernel/config.rs | facts::CODE_REGION_SIZE | mcu
MAX_MODULE_CONFIG_SIZE | src/kernel/config.rs | facts::MAX_MODULE_CONFIG_SIZE | mcu
KERNEL_POOL_SIZE | src/kernel/config.rs | facts::KERNEL_POOL_SIZE | mcu
HEAP_SEGMENTS | src/kernel/config.rs | 8 | process
HEAP_SEGMENTS | src/kernel/config.rs | 8 | soc
HEAP_SEGMENTS | src/kernel/config.rs | 8 | server
HEAP_SEGMENTS | src/kernel/config.rs | 1 | static
HEAP_SEGMENTS | src/kernel/config.rs | 1 | mcu
LOG_RING_CAPACITY | src/kernel/config.rs | 65536 | process
LOG_RING_CAPACITY | src/kernel/config.rs | 65536 | soc
LOG_RING_CAPACITY | src/kernel/config.rs | 65536 | server
LOG_RING_CAPACITY | src/kernel/config.rs | 16384 | static
LOG_RING_CAPACITY | src/kernel/config.rs | facts::LOG_RING_CAPACITY | mcu
LOG_BOOT_HOLD | src/kernel/config.rs | LOG_RING_CAPACITY / 4 | *
LOG_HOLD_PER_MODULE | src/kernel/config.rs | 1024 | process
LOG_HOLD_PER_MODULE | src/kernel/config.rs | 1024 | soc
LOG_HOLD_PER_MODULE | src/kernel/config.rs | 1024 | server
LOG_HOLD_PER_MODULE | src/kernel/config.rs | 0 | static
LOG_HOLD_PER_MODULE | src/kernel/config.rs | 0 | mcu
TELEMETRY_RING_CAPACITY | src/kernel/config.rs | super::telemetry_ring_for(MAX_MODULES) | process
TELEMETRY_RING_CAPACITY | src/kernel/config.rs | super::telemetry_ring_for(MAX_MODULES) | soc
TELEMETRY_RING_CAPACITY | src/kernel/config.rs | super::telemetry_ring_for(MAX_MODULES) | server
TELEMETRY_RING_CAPACITY | src/kernel/config.rs | super::telemetry_ring_for(MAX_MODULES) | static
TELEMETRY_RING_CAPACITY | src/kernel/config.rs | facts::TELEMETRY_RING_CAPACITY | mcu
ELASTIC_REGION_SIZE | src/kernel/config.rs | facts::ELASTIC_REGION_SIZE | process
ELASTIC_REGION_SIZE | src/kernel/config.rs | facts::ELASTIC_REGION_SIZE | soc
ELASTIC_REGION_SIZE | src/kernel/config.rs | facts::ELASTIC_REGION_SIZE | server
ELASTIC_REGION_SIZE | src/kernel/config.rs | facts::ELASTIC_REGION_SIZE | static
ELASTIC_REGION_SIZE | src/kernel/config.rs | facts::ELASTIC_REGION_SIZE | mcu
BUFFER_FREE_EXTENTS | src/kernel/config.rs | GRAPH_EDGES + 1 | static
ELASTIC_GRANTS | src/kernel/config.rs | ELASTIC_REGION_SIZE / ELASTIC_QUANTUM | static
MAX_MODULES | src/kernel/config.rs | 4096 | process
MAX_MODULES | src/kernel/config.rs | 1024 | soc
MAX_MODULES | src/kernel/config.rs | 1024 | server
MAX_MODULES | src/kernel/config.rs | 48 | static
MAX_MODULES | src/kernel/config.rs | 32 | mcu
MAX_BRIDGES | src/kernel/config.rs | 16 | process
MAX_BRIDGES | src/kernel/config.rs | 16 | soc
MAX_BRIDGES | src/kernel/config.rs | 16 | server
MAX_BRIDGES | src/kernel/config.rs | 16 | static
MAX_BRIDGES | src/kernel/config.rs | 8 | mcu
MAX_MODULE_CODE_SIZE | src/kernel/config.rs | 1024 * 1024 | process
MAX_MODULE_CODE_SIZE | src/kernel/config.rs | 1024 * 1024 | soc
MAX_MODULE_CODE_SIZE | src/kernel/config.rs | 1024 * 1024 | server
MAX_MODULE_CODE_SIZE | src/kernel/config.rs | 1024 * 1024 | static
MAX_MODULE_CODE_SIZE | src/kernel/config.rs | facts::MAX_MODULE_CODE_SIZE | mcu
PROVIDER_CHAIN_DEPTH | src/kernel/config.rs | 8 | process
PROVIDER_CHAIN_DEPTH | src/kernel/config.rs | 8 | soc
PROVIDER_CHAIN_DEPTH | src/kernel/config.rs | 8 | server
PROVIDER_CHAIN_DEPTH | src/kernel/config.rs | 8 | static
PROVIDER_CHAIN_DEPTH | src/kernel/config.rs | facts::PROVIDER_CHAIN_DEPTH | mcu
EDGE_SERVERS | src/kernel/config.rs | 64 | process
EDGE_SERVERS | src/kernel/config.rs | 64 | soc
EDGE_SERVERS | src/kernel/config.rs | 64 | server
EDGE_SERVERS | src/kernel/config.rs | 64 | static
EDGE_SERVERS | src/kernel/config.rs | facts::EDGE_SERVERS | mcu
MAX_TCP_CONNS | crates/fluxor-abi/src/config.rs | 65536 | host
MAX_TCP_CONNS | crates/fluxor-abi/src/config.rs | 256 | wasm
MAX_TCP_CONNS | crates/fluxor-abi/src/config.rs | 8 | embedded+rp2350
MAX_TCP_CONNS | crates/fluxor-abi/src/config.rs | 4 | embedded+rp2040
MAX_DG_ENDPOINTS | crates/fluxor-abi/src/config.rs | 255 | host
MAX_DG_ENDPOINTS | crates/fluxor-abi/src/config.rs | 255 | wasm
MAX_DG_ENDPOINTS | crates/fluxor-abi/src/config.rs | 8 | embedded+rp2350
MAX_DG_ENDPOINTS | crates/fluxor-abi/src/config.rs | 3 | embedded+rp2040
MAX_LOCAL_ADDRS | crates/fluxor-abi/src/config.rs | 4096 | host
MAX_LOCAL_ADDRS | crates/fluxor-abi/src/config.rs | 8 | wasm
MAX_LOCAL_ADDRS | crates/fluxor-abi/src/config.rs | 8 | embedded
MAX_PACKET_HOLD | crates/fluxor-abi/src/config.rs | 32 | host
MAX_PACKET_HOLD | crates/fluxor-abi/src/config.rs | 8 | wasm
MAX_PACKET_HOLD | crates/fluxor-abi/src/config.rs | 4 | embedded
LANE_CEILING | src/kernel/workload/lanes.rs | 255 | *
MAX_TARGETS | src/kernel/workload/lanes.rs | 4 | *
STATIC_LANES | src/kernel/workload/lanes.rs | 16 | static-tables
STATIC_LANES | src/kernel/workload/lanes.rs | 0 | boot-sized
MAX_ADD_MODULES | src/kernel/exec/scheduler/splice.rs | 64 | *
MAX_ADD_EDGES | src/kernel/exec/scheduler/splice.rs | 192 | *
ADD_STAGES | src/kernel/exec/scheduler/splice.rs | 2 | *
MAX_CONTRACTS | src/kernel/module/provider.rs | 64 | *
CONTRACTS_ASSIGNED | crates/fluxor-abi/src/registry.rs | 47 | *
MAX_BUFFER_SLOTS | src/kernel/ipc/buffer_pool.rs | MAX_CHANNELS | *
MAX_OWNERS | src/kernel/workload/owner.rs | 4096 | *
MAX_PATH | crates/fluxor-abi/src/config.rs | 200 | host
MAX_PATH | crates/fluxor-abi/src/config.rs | 32 | wasm
MAX_PATH | crates/fluxor-abi/src/config.rs | 32 | embedded
RECORD_MAX | crates/fluxor-abi/src/contracts/exchange.rs | 8192 | *
PAYLOAD_MAX | crates/fluxor-abi/src/contracts/exchange.rs | 8192 | *
KEY_MAX | crates/fluxor-abi/src/contracts/exchange.rs | 512 | *
RING_CONSUMERS | crates/fluxor-abi/src/contracts/telemetry.rs | 4 | *
DIM_MAX_PRODUCT | crates/fluxor-abi/src/contracts/telemetry.rs | 65534 | *
MAX_MODULES_BLOB_SIZE | src/kernel/module/loader.rs | 8 * 1024 * 1024 | *
MODULES_BLOB_TOTAL | src/platform/wasm/mod.rs | 4 * 1024 * 1024 | *
CONFIG_BLOB_TOTAL | src/platform/wasm/mod.rs | 32 * 1024 | *
MAX_PROVIDES | crates/fluxor-abi/src/wire/fmod.rs | 4 | *
MAX_RING_BYTES | crates/fluxor-contracts/src/ring_size.rs | 4 * 1024 * 1024 | *
MAX_CONNS | crates/fluxor-abi/src/config.rs | 64 | host
MAX_CONNS | crates/fluxor-abi/src/config.rs | 8 | wasm
MAX_CONNS | crates/fluxor-abi/src/config.rs | 2 | embedded
MAX_SESSIONS | crates/fluxor-abi/src/config.rs | 512 | host
MAX_SESSIONS | crates/fluxor-abi/src/config.rs | 64 | wasm
MAX_SESSIONS | crates/fluxor-abi/src/config.rs | 2 | embedded
MAX_STREAMS | crates/fluxor-abi/src/config.rs | 4 | host
MAX_STREAMS | crates/fluxor-abi/src/config.rs | 4 | wasm
MAX_STREAMS | crates/fluxor-abi/src/config.rs | 4 | embedded
MAX_ROUTES | crates/fluxor-abi/src/config.rs | 8 | host
MAX_ROUTES | crates/fluxor-abi/src/config.rs | 4 | wasm
MAX_ROUTES | crates/fluxor-abi/src/config.rs | 4 | embedded
MAX_CHAIN_DEPTH | src/kernel/module/provider.rs | crate::kernel::config::PROVIDER_CHAIN_DEPTH | *
MAX_ROUTES | src/kernel/module/provider.rs | crate::kernel::config::static_slots(crate::abi::contracts::resource::POOL_HANDLES) | *
RSA_MODULUS_BITS_MAX | crates/fluxor-sdk/src/crypto/rsa.rs | 4096 | *
RSA_EXPONENT_BITS_MAX | crates/fluxor-sdk/src/crypto/rsa.rs | 32 | *
RSA_MODULUS_CACHE | crates/fluxor-sdk/src/crypto/rsa.rs | 2 | *
MAX_OPEN_FILES | modules/foundation/fat32/mod.rs | 256 | host
MAX_OPEN_FILES | modules/foundation/fat32/mod.rs | 8 | off-host
DIR_SCAN_BUDGET_SECTORS | modules/foundation/fat32/mod.rs | 32 | host
DIR_SCAN_BUDGET_SECTORS | modules/foundation/fat32/mod.rs | 6 | off-host
DIR_CURSOR_POOL | modules/foundation/fat32/mod.rs | 4 | *
LFN_MAX_CHARS | modules/foundation/fat32/mod.rs | 64 | *
FAT_SCAN_BUDGET_SECTORS | modules/foundation/fat32/mod.rs | 32 | *
CALL_BUDGET_US | modules/foundation/fat32/mod.rs | 400 | *
MAX_FENCES | modules/foundation/fat32/mod.rs | MAX_OPEN_FILES | *
CACHE_SLOTS | modules/foundation/fat32/mod.rs | 128 | host
CACHE_SLOTS | modules/foundation/fat32/mod.rs | 24 | off-host
FS_OP_SLOTS | modules/foundation/fat32/mod.rs | 4 | *
ZERO_RUN_SLOTS | modules/foundation/fat32/mod.rs | 4 | *
EPOCH_WINDOW | modules/foundation/fat32/mod.rs | 56 | *
TX_BARRIER_MAX | modules/foundation/fat32/mod.rs | 24 | *
OP_ARG_MAX | modules/foundation/fat32/mod.rs | 512 | *
MAX_INFLIGHT | modules/drivers/nvme/mod.rs | 32 | host
MAX_INFLIGHT | modules/drivers/nvme/mod.rs | 8 | off-host
V1_SLOTS | modules/drivers/nvme/mod.rs | 16 | *
V1_FLUSH_SLOTS | modules/drivers/nvme/mod.rs | 4 | *
MAX_IO_QUEUES | modules/drivers/nvme/mod.rs | 4 | *
MAX_NLB | modules/drivers/nvme/mod.rs | 8 | *
HELD_MAX | modules/drivers/nvme/mod.rs | 8 | *
IO_Q_ENTRIES | modules/drivers/nvme/mod.rs | 64 | *
ADMIN_Q_ENTRIES | modules/drivers/nvme/mod.rs | 64 | *
QUEUE_DEPTH | modules/foundation/file_block/mod.rs | 8 | *
MAX_REQ_BYTES | modules/foundation/file_block/mod.rs | 16 * 1024 | *
PATH_CAP | modules/foundation/file_block/mod.rs | 96 | *
VOLUME_CAP | modules/foundation/file_block/mod.rs | 16 | *
MAX_UNIT | modules/foundation/crypt_block/mod.rs | 4096 | *
MAX_LOWER_BLOCK | modules/foundation/crypt_block/mod.rs | 4096 | *
QUEUE_DEPTH | modules/foundation/crypt_block/mod.rs | 8 | *
MAX_JOURNAL_RECORDS | modules/foundation/crypt_block/mod.rs | 64 | *
JOURNAL_CACHE | modules/foundation/crypt_block/mod.rs | MAX_JOURNAL_RECORDS | non-rp2350-abi
JOURNAL_CACHE | modules/foundation/crypt_block/mod.rs | 0 | rp2350-abi
NONCE_STRIDE | modules/foundation/crypt_block/mod.rs | 1 << 20 | *
KEY_LABEL_CAP | modules/foundation/crypt_block/mod.rs | 64 | *
MIGRATE_BATCH | modules/foundation/crypt_block/mod.rs | 8 | *
STEP_BUDGET | modules/foundation/crypt_block/mod.rs | 4096 | *
MAX_FRAMES | modules/foundation/crypt_block/mod.rs | 5 | *
MAX_SLOTS | modules/foundation/nbd_serve/mod.rs | 8 | *
SLOT_SIZE | modules/foundation/nbd_serve/mod.rs | 16384 | *
MAX_REQUESTS | modules/foundation/nbd_serve/mod.rs | 16 | *
MAX_REQUEST_BYTES | modules/foundation/nbd_serve/mod.rs | 32 << 20 | *
EXPORT_NAME_CAP | modules/foundation/nbd_serve/mod.rs | 64 | *
OPT_BUF_SIZE | modules/foundation/nbd_serve/mod.rs | 512 | *
OUT_DATA_MAX | modules/foundation/nbd_serve/mod.rs | 4096 | *
STEP_FRAME_BUDGET | modules/foundation/nbd_serve/mod.rs | 16 | *
STEP_SEND_BUDGET | modules/foundation/nbd_serve/mod.rs | 16 | *
STEP_REAP_BUDGET | modules/foundation/nbd_serve/mod.rs | 16 | *
MAX_AUTHORITY_LEN | modules/foundation/ota_registry/mod.rs | 128 | *
DIRECTIVE_RECORD_MAX | modules/foundation/ota_registry/mod.rs | 256 | *
MAX_CERT_LEN | modules/foundation/tls/mod.rs | 2048 | *
MAX_CERT_CHAIN_BYTES | modules/foundation/tls/mod.rs | 3072 | *
MAX_KEY_LEN | modules/foundation/tls/mod.rs | 2400 | *
MAX_EXPECTED_DNS | modules/foundation/tls/mod.rs | 64 | *
MAX_EXPECTED_URI | modules/foundation/tls/mod.rs | 256 | *
ALPN_CFG_MAX | modules/foundation/tls/mod.rs | 64 | *
ALPN_NAME_MAX | modules/foundation/tls/mod.rs | 16 | *
DTLS_AUTHORITY_MAX | modules/foundation/tls/mod.rs | 64 | *
DTLS_HS_FRAGMENT_MAX | modules/foundation/tls/dtls.rs | 1024 | *
DTLS_FLIGHT_MSGS | modules/foundation/tls/dtls.rs | 8 | *
DTLS_FLIGHT_RECORDS | modules/foundation/tls/dtls.rs | 24 | *
DTLS_ACK_MAX | modules/foundation/tls/dtls.rs | 12 | *
DTLS_TX_RECORDS_MAX | modules/foundation/tls/dtls.rs | 10 | *
HELLO_SLOTS | modules/foundation/tls/dtls_hello.rs | if cfg!(target_arch = "aarch64") { 4 } else { 2 } | *
HELLO_BODY_MAX | modules/foundation/tls/dtls_hello.rs | 2048 | *
MAX_COMPAT_CCS | modules/foundation/tls/mod.rs | 2 | *
RECV_BUF_SIZE | modules/foundation/tls/mod.rs | 16704 | host
RECV_BUF_SIZE | modules/foundation/tls/mod.rs | 4096 | off-host
RETX_BUF_SIZE | modules/foundation/tls/mod.rs | 16384 | host
RETX_BUF_SIZE | modules/foundation/tls/mod.rs | 4096 | off-host
POOL_BLOCKS | modules/foundation/ip/send_pool.rs | 128 | host
POOL_BLOCKS | modules/foundation/ip/send_pool.rs | 4 | off-host
BLOCK_DEFAULT | modules/foundation/ip/send_pool.rs | 64 * 1024 | host
BLOCK_DEFAULT | modules/foundation/ip/send_pool.rs | 2 * tcp::MSS as u32 | off-host
NET_IN_PAYLOAD_MAX | modules/foundation/ip/mod.rs | 8192 | host
NET_IN_PAYLOAD_MAX | modules/foundation/ip/mod.rs | 1600 | off-host
LANE_RING_BYTES_MAX | modules/foundation/ip/mod.rs | 16384 | host
LANE_RING_BYTES_MAX | modules/foundation/ip/mod.rs | 2048 | off-host
CLOSED_UNREAD_TICKS | modules/foundation/ip/mod.rs | 1200 | *
RESEND_MAX | modules/foundation/tls/mod.rs | 1460 | *
STAGE_RECORDS | modules/foundation/tls/mod.rs | 4 | host
STAGE_RECORDS | modules/foundation/tls/mod.rs | 2 | off-host
STAGE_MAX | modules/foundation/tls/mod.rs | STAGE_RECORDS * (WIRE_RECORD_MAX - RECORD_HEADER_LEN - AEAD_EXPANSION) | *
CLEAR_OWED_MAX | modules/foundation/tls/mod.rs | 48 | *
TLS_INBOUND_DRAIN_BUDGET | modules/foundation/tls/mod.rs | 8 | *
WH_SLOTS | modules/foundation/tls/mod.rs | 40 | *
MAX_AUTHORITY | modules/foundation/quic/mod.rs | MAX_PEER_NAME + 6 | *
MAX_PEER_NAME | modules/foundation/quic/mod.rs | 64 | *
MAX_CERT_LEN | modules/foundation/quic/mod.rs | 1024 | *
MAX_ALPN_CFG | modules/foundation/quic/mod.rs | 64 | *
ALPN_NAME_MAX | modules/foundation/quic/mod.rs | 24 | *
MAX_TICKETS | modules/foundation/quic/mod.rs | 4 | *
TICKET_SEEN | modules/foundation/quic/mod.rs | 64 | *
TRANSPARENT_READ_MAX | modules/foundation/quic/mod.rs | 1200 | *
HANDSHAKE_STEPS_MAX | modules/foundation/quic/mod.rs | 64 | *
MAX_PENDING | modules/foundation/dns/mod.rs | 8 | *
UPSTREAM_PORTS | modules/foundation/dns/mod.rs | MAX_PENDING | host
UPSTREAM_PORTS | modules/foundation/dns/mod.rs | 1 | off-host
MAX_ALLOW_PREFIXES | modules/foundation/dns/mod.rs | 8 | *
UPSTREAM_AUTHORITY_MAX | modules/foundation/dns/mod.rs | 64 | *
UPSTREAM_PATH_MAX | modules/foundation/dns/mod.rs | 64 | *
DNSSEC_SIGNED_MAX | modules/foundation/dns/mod.rs | if cfg!(target_arch = "arm") { 1536 } else { 4096 } | *
DNSSEC_HELD | modules/foundation/dns/mod.rs | if !cfg!(target_arch = "arm") { MAX_PENDING } else if ARMV6M { 1 } else { 2 } | *
MAX_ANCHORS | modules/foundation/dns/mod.rs | if RESOLVER { 0 } else { 4 } | *
MAX_ANCHOR_RDATA | modules/foundation/dns/mod.rs | 1028 | *
MAX_HOSTS | modules/foundation/dns/mod.rs | 16 | *
MAX_NAME_LEN | crates/fluxor-abi/src/contracts/net/dns_wire.rs | 255 | *
MAX_NAME_LEN | crates/fluxor-abi/src/contracts/net/net_proto.rs | 253 | *
CONNECT_GIVE_UP_MS | crates/fluxor-abi/src/contracts/net/net_proto.rs | 15_000 | *
SESSION_CLOSE_FLUSH_MS | crates/fluxor-abi/src/contracts/net/mux.rs | 10_000 | *
MUX_QUIC_STREAM_SEND_MAX | crates/fluxor-abi/src/contracts/net/mux.rs | 1200 | *
MUX_QUIC_STREAM_RX_MAX | crates/fluxor-abi/src/contracts/net/mux.rs | 1500 | *
MAX_NAME_PTR_HOPS | crates/fluxor-abi/src/contracts/net/dns_wire.rs | 16 | *
MAX_SECTION_RRS | crates/fluxor-abi/src/contracts/net/dns_wire.rs | 32 | *
MAX_CNAME_HOPS | modules/foundation/dns/mod.rs | 4 | *
MAX_CHAIN_BYTES | modules/foundation/dns/mod.rs | 384 | *
MAX_SYNTH_ADDRS | modules/foundation/dns/mod.rs | 8 | *
MAX_DNS64_EXCLUDES | modules/foundation/dns/mod.rs | 16 | *
DNS64_TTL_CAP_S | modules/foundation/dns/mod.rs | 600 | *
MAX_ZONE_RRS | modules/foundation/dns/mod.rs | if RESOLVER { 0 } else { 64 } | host
MAX_ZONE_RRS | modules/foundation/dns/mod.rs | if RESOLVER { 0 } else { 16 } | off-host
MAX_UPDATE_RRS | modules/foundation/dns/mod.rs | 32 | *
MAX_ZONE_NAME | modules/foundation/dns/mod.rs | 128 | *
MAX_ZONE_RDATA | modules/foundation/dns/mod.rs | 128 | *
MAX_UPDATE_KEYS | modules/foundation/dns/mod.rs | if RESOLVER { 0 } else { 4 } | *
MAX_TSIG_FUDGE_S | modules/foundation/dns/mod.rs | 300 | *
MAX_TXN_CACHE | modules/foundation/dns/mod.rs | if RESOLVER { 0 } else { 4 } | *
TXN_RETAIN_MS | modules/foundation/dns/mod.rs | 600_000 | *
MAX_ZIO_CALLS_PER_STEP | modules/foundation/dns/mod.rs | 64 | *
PEND_Q_MAX | modules/foundation/dns/mod.rs | DNS_HEADER_LEN + MAX_NAME_LEN + 1 + 4 | *
MAX_OPEN | modules/foundation/mount/mod.rs | 64 | *
MAX_DEPTH | modules/foundation/ota_registry/manifest_scan.rs | 16 | *
MAX_SHADOW_SLOTS | modules/foundation/quic/continuity.rs | 2 | *
CONT_TOMBSTONES | modules/foundation/quic/continuity.rs | 8 | *
CONT_RECV_HOLD | modules/foundation/quic/connection.rs | 16 | *
CONT_MAX_ACK_DELAY_MS | modules/foundation/quic/connection.rs | CONT_HORIZON_MS + DEFAULT_MAX_ACK_DELAY_MS as u64 | *
CHECKPOINT_RECORD_MAX | modules/foundation/quic/continuity.rs | 49152 | *
ARP_WAIT_MAX | modules/foundation/ip/mod.rs | 64 | *
HO_SRC_ENTRIES | modules/foundation/ip/mod.rs | if tcp::MAX_TCP_CONNS >= 4096 { tcp::MAX_TCP_CONNS } else { 16 } | *
PACKET_HOLDS_MAX | modules/foundation/ip/mod.rs | 1 << abi::contracts::net::packet::PKT_SLOT_BITS | *
RX_DESC_COUNT | modules/drivers/rp1_gem/mod.rs | 192 | *
TX_TURN_AFTER_RX | modules/drivers/cyw43/mod.rs | 2 | *
COMEBACK_MAX_MS | modules/drivers/cyw43/wifi_ops.rs | 3000 | *
COMEBACK_MARGIN_MS | modules/drivers/cyw43/wifi_ops.rs | 200 | *
ASSOC_RETRY_MAX | modules/drivers/cyw43/wifi_ops.rs | 3 | *
IOCTL_BARRIER_MS | modules/drivers/cyw43/wifi_ops.rs | 2000 | *
SCAN_COLLECT_MS | modules/drivers/cyw43/wifi_ops.rs | 10000 | *
FRAMES_PER_STEP_DEFAULT | crates/fluxor-contracts/src/graph/plan.rs | 64 | *
ALLOC_SCAN_SLICE | modules/foundation/ip/mod.rs | 256 | *
SWEEP_SLICE_MAX | modules/foundation/ip/mod.rs | 1024 | *
MAX_TCP_SHADOWS | crates/fluxor-abi/src/config.rs | 8 | host
MAX_TCP_SHADOWS | crates/fluxor-abi/src/config.rs | 2 | wasm
MAX_TCP_SHADOWS | crates/fluxor-abi/src/config.rs | 1 | embedded
FENCE_WIRE_WAIT_MS | modules/foundation/ip/mod.rs | 500 | *
NET_OUT_FRAME_MAX | modules/foundation/ip/mod.rs | NET_FRAME_HDR + if abi::contracts::net::net_proto::PEER_LEN > abi::contracts::net::stream_trace::CTX_LEN { abi::contracts::net::net_proto::PEER_LEN } else { abi::contracts::net::stream_trace::CTX_LEN } | *
MAX_TLS_SHADOWS | modules/foundation/tls/continuity.rs | 2 | host
MAX_TLS_SHADOWS | modules/foundation/tls/continuity.rs | 1 | wasm
MAX_TLS_SHADOWS | modules/foundation/tls/continuity.rs | 0 | embedded
TLS_CKPT_RECORD_MAX | modules/foundation/tls/continuity.rs | CKPT_FIXED_LEN + RECV_BUF_SIZE + RETX_BUF_SIZE + CONT_REDELIVER_WIRE_MAX + TLS_SEALED_LEN | *
DELIV_CARRY_MAX | modules/foundation/tls/continuity.rs | 16384 | host
DELIV_CARRY_MAX | modules/foundation/tls/continuity.rs | 512 | off-host
CONT_REDELIVER_MAX | modules/foundation/tls/continuity.rs | 4 * 2 + 4 * 16384 | host
CONT_REDELIVER_MAX | modules/foundation/tls/continuity.rs | 8 * 2 + 8 * 512 | off-host
CONT_OUT_BUDGET | modules/foundation/tls/continuity.rs | 48 * 1024 | host
CONT_OUT_BUDGET | modules/foundation/tls/continuity.rs | 12 * 1024 | off-host
CONT_OUT_NEED | modules/foundation/tls/continuity.rs | - | *
CONT_LEASE_SKEW_MS | modules/foundation/tls/continuity.rs | CONT_HORIZON_MS + 1000 | *
KOD_DENY_HOLD_S | modules/foundation/sntp/mod.rs | 3_600 | *
MAX_SERVERS | modules/foundation/sntp/mod.rs | 4 | *
MAX_POLL_S | modules/foundation/sntp/mod.rs | 1_800 | *
MAX_BACKOFF_SHIFT | modules/foundation/sntp/mod.rs | 6 | *
HANDSHAKE_DEADLINE_MS | modules/foundation/nbd_serve/mod.rs | 10_000 | *
EVICT_PROBE | modules/foundation/pkt_filter/flows.rs | 64 | *
RT_WINDOW_IDLE_S | modules/foundation/rescue_tunnel/tunnel.rs | 300 | *
RT_HOSTS | modules/foundation/rescue_tunnel/tunnel.rs | 16 | *
BIND_RETRY_MS | modules/foundation/rescue_tunnel/mod.rs | 250 | *
ANCHORS | modules/foundation/rescue_tunnel/mod.rs | 16 | *
CONT_KEYS | modules/foundation/tls/continuity.rs | 2 + 2 * MAX_TLS_SHADOWS | *
PEND_MAX | modules/foundation/tls/continuity.rs | 16 | *
CONT_DERIVE_MAX | modules/foundation/tls/continuity.rs | 16 | *
TX_HOLD_SIZE | modules/foundation/tls/continuity.rs | net_proto::data_capacity(CLEAR_IN_ACCEPTS_RECORD) + TX_HOLD_RECORDS * (WIRE_RECORD_MAX - CLEAR_CHUNK_MAX) | *
LOCAL_PN_BLOCK | modules/foundation/quic/connection.rs | 4096 | *
STEP_BUDGET_DEFAULT_TICK_US | tools/src/target_facts.rs | 1000 | *
MAX_FRAME_SIZE | modules/foundation/ip/mod.rs | 1536 | *
SEAM_V6_MAX | modules/foundation/ip/mod.rs | 4 | *
MAX_LISTENERS | modules/foundation/ip/mod.rs | if tcp::MAX_TCP_CONNS < 1024 { tcp::MAX_TCP_CONNS } else { 1024 } | *
MAX_ALLOW_TYPES | modules/foundation/dns/mod.rs | 8 | *
MAX_FILES | modules/foundation/fat32/mod.rs | 128 | *
UNLINK_FREE_SLOTS | modules/foundation/fat32/mod.rs | 8 | *
MAX_JITTER_BLOCKS | modules/foundation/link/mod.rs | 6 | *
MAX_BLOCK_SAMPLES | modules/foundation/link/mod.rs | 512 | *
CTRL_PAYLOAD_MAX | modules/foundation/link/mod.rs | 250 | *
MAX_DIR_CLUSTERS | modules/foundation/fat32/mod.rs | 65_536 | *
DIR_CACHE | modules/foundation/fat32/mod.rs | 2 | *
ROOT_MAX | modules/foundation/fs_object/mod.rs | 96 | *
READS | modules/foundation/fs_object/mod.rs | 8 | *
PAGE_KEYS | modules/foundation/fs_object/mod.rs | 16 | *
SCAN_OPENS_PER_CALL | modules/foundation/fs_object/mod.rs | 8 | *
WRITE_CHUNK | modules/foundation/fs_object/mod.rs | 4096 | *
HASH_CHUNK | modules/foundation/fs_object/mod.rs | 4096 | *
SUPERSEDE_AFTER | modules/foundation/fs_object/mod.rs | 64 | *
EXCHANGE_SLOTS | modules/foundation/object_exchange/mod.rs | if abi::config::TARGET_CLASS == abi::config::target_class::HOST { 16 } else { 2 } | *
ETAG_MAX | modules/foundation/object_exchange/mod.rs | 32 | *
STEP_RECORD_BUDGET | modules/foundation/object_exchange/mod.rs | 16 | *
MAX_MOUNTS | modules/foundation/mount/mod.rs | 8 | *
PEER_UNI_CREDIT | modules/foundation/quic/connection.rs | 6 | *
PEER_BIDI_CREDIT | modules/foundation/quic/connection.rs | 3 | *
LOCAL_UNI_STREAMS | modules/foundation/quic/connection.rs | 3 | *
LOCAL_BIDI_STREAMS | modules/foundation/quic/connection.rs | 3 | *
MAX_UNI_STREAMS | modules/foundation/quic/connection.rs | PEER_UNI_CREDIT + LOCAL_UNI_STREAMS | *
MAX_BIDI_STREAMS | modules/foundation/quic/connection.rs | PEER_BIDI_CREDIT + LOCAL_BIDI_STREAMS | *
RETIRE_QUEUE | modules/foundation/quic/connection.rs | 4 | *
QUIC_DGRAM_MAX | modules/foundation/quic/connection.rs | 1500 | *
DATAGRAM_FRAME_MAX | modules/foundation/quic/connection.rs | 1024 | *
MAX_HELD_DATAGRAMS | modules/foundation/quic/connection.rs | 4 | *
MAX_STEP_DATAGRAMS | modules/foundation/quic/connection.rs | 64 | *
DATAGRAM_ROOM_MS | modules/foundation/quic/connection.rs | 10_000 | *
SEND_DATAGRAM_MAX | modules/foundation/quic/connection.rs | 1200 | *
AEAD_CONFIDENTIALITY_LIMIT | modules/foundation/quic/connection.rs | 1 << 23 | *
AEAD_INTEGRITY_LIMIT | modules/foundation/quic/connection.rs | 1 << 52 | *
CLOSE_DRAIN_PTOS | modules/foundation/quic/connection.rs | 3 | *
HELD_WRITE_PACE_MS | modules/foundation/quic/connection.rs | 1_000 | *
SESSION_CREDIT_MAX | modules/foundation/quic/mod.rs | 0x7FFF_FFFF | *
STATELESS_RESET_LEN | modules/foundation/quic/connection.rs | 43 | *
STATELESS_RESET_MIN | modules/foundation/quic/connection.rs | 21 | *
BIDI_SEND_BUF | modules/foundation/quic/connection.rs | 16384 | *
BIDI_RECV_BUF | modules/foundation/quic/connection.rs | 32768 | *
UNI_RECV_BUF | modules/foundation/quic/connection.rs | 256 | *
MAX_STREAM_RANGES | modules/foundation/quic/ranges.rs | 8 | *
UNI_SEND_BUF | modules/foundation/quic/connection.rs | 256 | *
RX_BUDGET_DEFAULT | modules/foundation/quic/mod.rs | 32 | *
SENT_PACKET_RING | modules/foundation/quic/connection.rs | 64 | *
LOCAL_STREAM_WINDOW | modules/foundation/quic/connection.rs | 1 << 18 | *
LOCAL_CONN_WINDOW | modules/foundation/quic/connection.rs | 1 << 20 | *
DEFAULT_PEER_STREAM_WINDOW | modules/foundation/quic/connection.rs | 1 << 18 | *
CKPT_SNI_MAX | modules/foundation/tls/continuity.rs | 64 | *
CKPT_ALPN_MAX | modules/foundation/tls/continuity.rs | 16 | *
CONT_DRAIN_BUDGET | modules/foundation/tls/continuity.rs | 8 | *
MAX_CONCURRENT_CONNS | crates/fluxor-abi/src/config.rs | 256 | host
MAX_CONCURRENT_CONNS | crates/fluxor-abi/src/config.rs | 256 | wasm
MAX_CONCURRENT_CONNS | crates/fluxor-abi/src/config.rs | 4 | embedded+rp2350
MAX_CONCURRENT_CONNS | crates/fluxor-abi/src/config.rs | 1 | embedded+rp2040
RECV_BUF_SIZE | crates/fluxor-abi/src/config.rs | 8192 | host
RECV_BUF_SIZE | crates/fluxor-abi/src/config.rs | 4096 | wasm
RECV_BUF_SIZE | crates/fluxor-abi/src/config.rs | 2048 | embedded
SEND_BUF_SIZE | crates/fluxor-abi/src/config.rs | 4100 | host
SEND_BUF_SIZE | crates/fluxor-abi/src/config.rs | 4100 | wasm
SEND_BUF_SIZE | crates/fluxor-abi/src/config.rs | 4100 | embedded
MAX_DYN_ROUTES | crates/fluxor-abi/src/config.rs | 64 | host
MAX_DYN_ROUTES | crates/fluxor-abi/src/config.rs | 8 | wasm
MAX_DYN_ROUTES | crates/fluxor-abi/src/config.rs | 8 | embedded
MAX_ROUTE_BACKENDS | crates/fluxor-abi/src/config.rs | 8 | host
MAX_ROUTE_BACKENDS | crates/fluxor-abi/src/config.rs | 4 | wasm
MAX_ROUTE_BACKENDS | crates/fluxor-abi/src/config.rs | 4 | embedded
MAX_FS_PATH | crates/fluxor-abi/src/config.rs | 256 | host
MAX_FS_PATH | crates/fluxor-abi/src/config.rs | 64 | wasm
MAX_FS_PATH | crates/fluxor-abi/src/config.rs | 64 | embedded
DEFAULT_BODY_POOL_SIZE | crates/fluxor-abi/src/config.rs | 256 * 1024 | host
DEFAULT_BODY_POOL_SIZE | crates/fluxor-abi/src/config.rs | 32 * 1024 | wasm
DEFAULT_BODY_POOL_SIZE | crates/fluxor-abi/src/config.rs | 16 * 1024 | embedded+rp2350
DEFAULT_BODY_POOL_SIZE | crates/fluxor-abi/src/config.rs | 4 * 1024 | embedded+rp2040
MAX_GRAPH_EDGES | src/kernel/boot/config.rs | 255 * 128 | boot-sized
MAX_GRAPH_EDGES | src/kernel/boot/config.rs | crate::kernel::config::GRAPH_EDGES | static-tables
SMALL_GRAPH_EDGES | src/kernel/boot/config.rs | 128 | *
MAX_CHANNELS | src/kernel/ipc/channel.rs | MAX_GRAPH_EDGES | *
MAX_SPI_BUSES | src/kernel/boot/config.rs | 2 | *
MAX_I2C_BUSES | src/kernel/boot/config.rs | 2 | *
MAX_UART_BUSES | src/platform/rp/config.rs | 2 | *
MAX_PIO_CONFIGS | src/platform/rp/config.rs | 3 | *
MAX_PIO_ENTRIES | src/platform/rp/config.rs | 3 | *
MAX_GPIO_CONFIGS | src/platform/rp/config.rs | 8 | *
MAX_LENDS | src/kernel/ipc/lend.rs | crate::kernel::config::static_slots(POOL_LENDS) | *
MAX_QUARANTINED | src/kernel/ipc/lend.rs | 8 | *
MAX_EDGE_SERVERS | src/kernel/module/provider.rs | crate::kernel::config::EDGE_SERVERS | *
MAX_EVENTS | src/kernel/ipc/event.rs | crate::kernel::config::static_slots(crate::abi::contracts::resource::POOL_EVENTS) | *
WAITS_PER_MODULE | src/kernel/ipc/event.rs | 2 | *
MAX_TIMERS | src/kernel/ipc/timer.rs | crate::kernel::config::static_slots(crate::abi::contracts::resource::POOL_TIMERS) | *
MAX_CLUSTER_PREFIXES | crates/fluxor-abi/src/contracts/net/route.rs | 8 | *
MAX_RULES | modules/foundation/pkt_filter/mod.rs | 8 | *
POLICY_BUF | modules/foundation/pkt_filter/mod.rs | 4096 | *
FRAG_SLOTS | modules/foundation/pkt_filter/mod.rs | 8 | *
FRAG_MS | modules/foundation/pkt_filter/mod.rs | 30_000 | *
MAX_FRAME | modules/foundation/pkt_filter/mod.rs | 1600 | *
HEAP_DEFAULT_BYTES | modules/foundation/pkt_filter/mod.rs | 4 * 1024 * 1024 | host
HEAP_DEFAULT_BYTES | modules/foundation/pkt_filter/mod.rs | 4 * 1024 | off-host
FLOWS_DEFAULT | modules/foundation/pkt_filter/flows.rs | 4096 | host
FLOWS_DEFAULT | modules/foundation/pkt_filter/flows.rs | 64 | off-host
MAX_CHANNELS | crates/fluxor-contracts/src/host_provider.rs | 32 | *
PEERS_MAX | crates/fluxor-contracts/src/host_provider.rs | 8 | *
PICTURES_MAX | crates/fluxor-contracts/src/host_lane/link.rs | 3 | *
MAX_CROSS_CHANNELS | src/kernel/exec/domains/cross.rs | 256 | *
MAX_DOMAINS | src/kernel/exec/scheduler/mod.rs | 4 | *
MAX_ISLANDS | crates/fluxor-contracts/src/power.rs | 64 | *
MAX_SLEEP_STATES | crates/fluxor-contracts/src/power.rs | 16 | *
MAX_CLOCKS | crates/fluxor-contracts/src/power.rs | 8 | *
MAX_OWNED | crates/fluxor-contracts/src/power.rs | 4 | *
MAX_WAKE_SOURCES | crates/fluxor-contracts/src/graph.rs | 4 | *
MAX_GROUPS | crates/fluxor-contracts/src/graph.rs | 8 | *
MAX_PORT_INDEX | crates/fluxor-contracts/src/graph.rs | 15 | *
MAX_MEMORY | crates/fluxor-contracts/src/power.rs | 8 | *
MAX_POINTS | crates/fluxor-contracts/src/power/point.rs | 8 | *
MAX_SIMULATED_WAKES | tools/src/power_report.rs | 10_000_000 | *
MAX_MODULES | src/kernel/exec/scheduler/mod.rs | CONFIG_MAX_MODULES | *
MAX_CHANNELS | src/kernel/exec/scheduler/mod.rs | MAX_GRAPH_EDGES | *
MAX_BURST_STEPS | src/kernel/exec/scheduler/pass.rs | 16384 | *
MAX_PIPELINE_PASSES | src/kernel/exec/scheduler/pass.rs | 12 | *
MAX_DRAIN_MS | src/kernel/exec/scheduler/fault.rs | 30_000 | *
MAX_TIMER_MODULES | src/kernel/exec/timer.rs | 4 | *
MAX_IRQ_MODULES | src/kernel/exec/irq.rs | 4 | *
STEP_BUDGET_HARD_CAP_US | src/kernel/exec/scheduler/live.rs | 100_000 | *
MAX_PRE_PASS_PER_DOMAIN | crates/fluxor-contracts/src/graph.rs | 4 | *
PRE_PASS_BUDGET_SHARE | src/kernel/exec/scheduler/mod.rs | 20 | *
BUFFER_GROUPS | src/kernel/exec/scheduler/mod.rs | rings::buffer_groups(MAX_GRAPH_EDGES) | *
MAX_SECONDARIES | src/arch/aarch64/smp.rs | 3 | *
RING_SLOTS | src/kernel/exec/domains/cross.rs | 8 | non-mcu
RING_SLOTS | src/kernel/exec/domains/cross.rs | 2 | mcu
SLOT_DATA_SIZE | src/kernel/exec/domains/cross.rs | crate::abi::CHANNEL_BUFFER_SIZE | *
STACK_BYTES | src/arch/aarch64/smp.rs | 1024 * 1024 | *
GUARD_BYTES | src/arch/aarch64/smp.rs | 4096 | *
GRAPH_EDGES | src/kernel/config.rs | 128 | static
GRAPH_EDGES | src/kernel/config.rs | 128 | mcu
MAX_BLOB | src/kernel/boot/dtb.rs | 2 * 1024 * 1024 | *
MAX_DEPTH | src/kernel/boot/dtb.rs | 16 | *
MAX_MEMORY_RANGES | src/kernel/boot/dtb.rs | 16 | *
MAX_RESERVED_RANGES | src/kernel/boot/dtb.rs | 32 | *
MAX_CELLS | src/kernel/boot/dtb.rs | 4 | *
ZERO_AHEAD_BYTES | src/kernel/config.rs | 64 * 1024 * 1024 | soc
ZERO_AHEAD_BYTES | src/kernel/config.rs | 64 * 1024 * 1024 | server
ZERO_CHUNK_BYTES | src/kernel/config.rs | 64 * 1024 | soc
ZERO_CHUNK_BYTES | src/kernel/config.rs | 64 * 1024 | server
DEFAULT_RESERVES | src/kernel/config.rs | - | *
STATIC_POOLS | src/kernel/config.rs | - | *
MAX_PROVIDERS | src/kernel/module/provider.rs | MAX_CONTRACTS | *
PARAM_TAG_MAX | tools/src/manifest.rs | 0xEC | *
PARAM_MAX | crates/fluxor-abi/src/wire/fmod.rs | 0xFE | *
MAX_CHAIN_LINKS | crates/fluxor-abi/src/contracts/mesh/capability.rs | 8 | *
MAX_CHAIN_BYTES | crates/fluxor-abi/src/contracts/mesh/capability.rs | CHAIN_HDR + MAX_CHAIN_LINKS * LINK_LEN | *
MAX_ROOTS | crates/fluxor-abi/src/contracts/mesh/capability.rs | 2 | *
MAX_SESSION_GRANTS | crates/fluxor-abi/src/contracts/mesh/capability.rs | 8 | *
PRESENT_MAX | crates/fluxor-abi/src/contracts/mesh/capability.rs | 4 + MAX_CHAIN_BYTES | *
MAX_TEXT_LEN | crates/fluxor-abi/src/contracts/mesh/capability.rs | 1375 | *
LIST_PAGE_MAX | crates/fluxor-abi/src/contracts/storage/object.rs | 1000 | *
STORAGE_KEY_MAX | crates/fluxor-abi/src/contracts/storage/handle.rs | 255 | *
TOKEN_MAX | crates/fluxor-abi/src/contracts/storage/namespace.rs | 320 | *
MAX_PRIVATE | src/kernel/module/gateway.rs | 3 | *
ARG_MAX | crates/fluxor-abi/src/registry.rs | 1024 | *
INDEX_LIMIT | crates/fluxor-abi/src/registry.rs | 1 << INDEX_BITS | *
KEY_REF_MAX | crates/fluxor-abi/src/contracts/storage/object.rs | 64 | *
PORT_CHANNELS | modules/foundation/remote_channel/wire.rs | 8 | *
MAX_CHANNELS | modules/foundation/remote_channel/wire.rs | PORT_CHANNELS + 2 | *
CT_NAME_MAX | crates/fluxor-contracts/src/channel_table.rs | 32 | *
CT_NAME_MAX | modules/foundation/remote_channel/wire.rs | 32 | *
HELLO_MAX | modules/foundation/remote_channel/wire.rs | 4 + 1 + MAX_CHANNELS * HELLO_ENTRY_LEN + 1 + RESUME_TRAILER_MAX | *
RESUME_TRAILER_MAX | modules/foundation/remote_channel/wire.rs | 1 + 2 * INCARNATION_LEN + 8 * MAX_CHANNELS | *
MAX_RECORD | modules/foundation/remote_channel/mod.rs | 256 * 1024 | host
MAX_RECORD | modules/foundation/remote_channel/mod.rs | 128 * 1024 | wasm
MAX_RECORD | modules/foundation/remote_channel/mod.rs | 16 * 1024 | embedded
LOSSY_RECORD_MAX | modules/foundation/remote_channel/wire.rs | 1000 | *
REASSEMBLY_BYTES | modules/foundation/remote_channel/mod.rs | 1024 * 1024 | host
REASSEMBLY_BYTES | modules/foundation/remote_channel/mod.rs | 256 * 1024 | wasm
REASSEMBLY_BYTES | modules/foundation/remote_channel/mod.rs | 32 * 1024 | embedded
FRAGMENT_MAX | modules/foundation/remote_channel/mod.rs | 4096 | *
OPEN_EXCHANGES_MAX | modules/foundation/remote_channel/mod.rs | if abi::config::TARGET_CLASS == abi::config::target_class::HOST { 256 } else { 32 } | *
SESSIONS_MAX | modules/foundation/remote_channel/mod.rs | if abi::config::TARGET_CLASS == abi::config::target_class::HOST { 8 } else { 4 } | *
PEERS_MAX | modules/foundation/remote_channel/mod.rs | 2 * SESSIONS_MAX | *
HDR_MAX | crates/fluxor-contracts/src/channel_table.rs | 64 | *
RETAIN_FLOOR_MS | modules/foundation/remote_channel/mod.rs | 3 * SETUP_TIMEOUT_MS | *
MAX_PARAMS | tools/src/params.rs | 64 | *
MAX_PARAM_STRING_BYTES | tools/src/params.rs | 4096 | *
MAX_PARAM_NAME_BYTES | tools/src/params.rs | 64 | *
MAX_PARAM_VALUES | tools/src/params.rs | 64 | *
MAX_LIST_ITEMS | tools/src/params.rs | 16 | *
SCOPE_MAX | crates/fluxor-abi/src/contracts/storage/object.rs | 255 | *
MAX_ADMITTED_ENDPOINTS | crates/fluxor-abi/src/contracts/net/net_proto.rs | 8 | *
OWED_MAX | crates/fluxor-contracts/src/host_lane/note.rs | 32 | *
KEPT_MAX | crates/fluxor-contracts/src/host_lane/note.rs | 32 | *
ROOM | crates/fluxor-contracts/src/host_lane/note.rs | 16 << 10 | *
LAYERS_MAX | crates/fluxor-abi/src/contracts/video_placement.rs | 15 | *
PLACEMENT_MAX | crates/fluxor-abi/src/contracts/video_scanout.rs | LAYERS_MAX * RECORD_SIZE | *
MAX_SEATS | crates/fluxor-abi/src/contracts/input/control.rs | 8 | *
MAX_PINS | crates/fluxor-abi/src/contracts/input/switches.rs | 32 | *
MAX_BANKS | crates/fluxor-abi/src/contracts/input/switches.rs | 8 | *
MAX_SETS | crates/fluxor-abi/src/contracts/input/binding.rs | 32 | *
MAX_PROFILES | crates/fluxor-abi/src/contracts/input/binding.rs | 254 | *
MAX_BINDING_NODES | crates/fluxor-abi/src/contracts/input/binding.rs | 16 | *
PEERS | modules/foundation/input_binder/device.rs | 8 | *
AWAY | modules/foundation/input_binder/device.rs | 8 | *
LOADED_CURVES | modules/foundation/input_binder/engine.rs | 4 | *
MAX_FILES | modules/foundation/binding_compiler/compile.rs | 32 | *
MAX_CONTROLS | modules/foundation/binding_compiler/compile.rs | 2048 | *
MAX_SCREEN | modules/foundation/binding_compiler/compile.rs | 2048 | *
MAX_ITEMS | modules/foundation/binding_compiler/compile.rs | 8192 | *
MAX_BINDINGS | modules/foundation/binding_compiler/compile.rs | 6144 | *
MAX_NODES | modules/foundation/binding_compiler/compile.rs | 6144 | *
MAX_CURVES | modules/foundation/binding_compiler/compile.rs | 256 | *
MAX_LINKS | modules/foundation/binding_compiler/compile.rs | 64 | *
MAX_SEAT_ROWS | modules/foundation/binding_compiler/compile.rs | 64 | *
DEPTH | modules/foundation/binding_compiler/yaml.rs | 16 | *
FILE_MAX | modules/foundation/binding_compiler/mod.rs | 1024 * 1024 | *
YAML_NODES | modules/foundation/binding_compiler/mod.rs | 64 * 1024 | *
DIAG_BYTES | modules/foundation/binding_compiler/mod.rs | 16 * 1024 | *
```

The coverage report (`fluxor ci`'s `limit-register` phase) scans every file
named above for ceilings no row covers. A constant counts when its name is
shaped like one — `MAX_` first, or a capacity word (`MAX`, `CAP`,
`CAPACITY`, `LIMIT`, `BUDGET`, `SIZE`, `SLOTS`, `ENTRIES`, `WINDOW`,
`DEPTH`) as the whole name or its last part — and, whatever it is called,
when the file declares it and it alone sizes a fixed array of records on one
line (`[Sub; NAME]`, `[NO_SUB; NAME]`, `[[u8; K]; NAME]`): a preallocated
table named by a plain noun (`SUBSCRIPTIONS`, `PENDING_WRITES`) is a ceiling
too. An array of scalars (`[u8; NAME]`, `[0; NAME]`) is a buffer, sized by a
format the exemptions below name, and a computed length (`[T; A + B]`) names
no one table, so neither is counted. Only a `const` item counts: the keyword
in a raw pointer (`*const T`), a raw borrow (`&raw const SLOTS`) or a
const-generic parameter (`impl<const SLOTS: usize>`) declares nothing this
file decides, so the scan skips it rather than asking for an exemption.

Constants in these files that are shaped like ceilings but are not
resource decisions — record layouts, scratch sized from a ceiling above,
protocol constants, mirrors of a registered symbol — are excluded from
the coverage report here, each with the reason it is not a row.

```limit-register-exempt
MAX_RATE_CLASS | crates/fluxor-contracts/src/graph.rs | protocol: the largest `RateClass` byte an edge record carries, the enum's last discriminant, not a capacity
OWNER_TABLE_SLOTS | src/kernel/workload/owner.rs | derived: an owner-keyed table's compiled size, the static profile's owner figure (wasm) or MAX_OWNERS
STATUS_NO_CAPACITY | crates/fluxor-abi/src/contracts/net/session_ctrl.rs | protocol: a continuity reply's status code, not a capacity
SIG_MAX | crates/fluxor-abi/src/contracts/net/session_ctrl.rs | format: the longest custody-evidence signature (a P-256 DER signature) the evidence layout holds
EVIDENCE_MAX | crates/fluxor-abi/src/contracts/net/session_ctrl.rs | derived: the custody evidence's fixed part and SIG_MAX
CHECKPOINT_CHUNK_MAX | crates/fluxor-abi/src/contracts/net/session_ctrl.rs | format: the per-layer checkpoint chunk on the continuity wire, sized to the frames both ends assemble
ABORT_TXREC_CAP | crates/fluxor-abi/src/contracts/net/session_ctrl.rs | protocol: a pairing-abort reason code (the outbound-record cap reached), not a capacity
ABORT_REDELIVER_CAP | crates/fluxor-abi/src/contracts/net/session_ctrl.rs | protocol: a pairing-abort reason code (the redelivery cap reached), not a capacity
ABORT_HORIZON_BUDGET | crates/fluxor-abi/src/contracts/net/session_ctrl.rs | protocol: a pairing-abort reason code (the horizon budget spent), not a budget
SESSION_HEAP_BYTES | modules/foundation/tls/mod.rs | derived: the heap one `sessions` seat takes (a session, its ephemeral key, its passthrough entry, its waiting dial), asserted to the types and copied into the manifest's `[capacities]`
HELLO_HEAP_BYTES | modules/foundation/tls/mod.rs | derived: the heap a DTLS instance's HELLO_SLOTS buffers take, asserted to the type and copied into the manifest's `[capacities]`
ANCHOR_HEAP_BYTES | modules/foundation/tls/mod.rs | derived: the heap one `anchors` slot takes (a MAX_CERT_LEN slot, its length, its staging slot where credentials rotate), asserted to the types and copied into the manifest's `[capacities]`
CONT_WIRED_HEAP_BYTES | modules/foundation/tls/mod.rs | derived: the heap the wired continuity surface takes (scratch, inbox, record, redeliveries, MAX_TLS_SHADOWS shadows), asserted to the types and copied into the manifest's `heap_when_wired`
TX_HOLD_HEAP_BYTES | modules/foundation/tls/mod.rs | mirror: TX_HOLD_SIZE as a per-target figure, asserted equal, copied into the manifest's `heap_when_wired`
ID_INBOX_BYTES | modules/foundation/tls/mod.rs | derived: one `identity_cert` frame, its net_proto header and MAX_CERT_CHAIN_BYTES
ID_INBOX_HEAP_BYTES | modules/foundation/tls/mod.rs | mirror: ID_INBOX_BYTES as a figure, asserted equal, copied into the manifest's `heap_when_wired`
ISSUER_CHECK_HEAP_BYTES | modules/foundation/tls/mod.rs | derived: the heap `trust_issuer`'s issuer-path check takes, asserted to the type and copied into the manifest's `[capacities]`
DNSSEC_HEAP_BYTES | modules/foundation/dns/mod.rs | derived: the heap `dnssec: validate` takes per target, asserted to the type and copied into the manifest's `[capacities]`
RSA_JOBS | modules/foundation/tls/mod.rs | build switch: one RSA verify job where the build links RSA chain verification (`X509_RSA`), none in `stream_client`; not a capacity
DGRAM_PARTS | modules/foundation/tls/mod.rs | build switch: a session's datagram state is present (1) or compiled out of `stream_client` (0); not a capacity
MAX_BLOCK_BYTES | modules/foundation/link/mod.rs | derived: MAX_BLOCK_SAMPLES in bytes (16-bit samples)
MAX_WIRE_BUF | modules/foundation/link/mod.rs | derived: the wire frame of a MAX_BLOCK_SAMPLES block — header, payload, CRC, COBS overhead and two delimiters
RX_ACCUM_SIZE | modules/foundation/link/mod.rs | derived: the receive accumulator, one MAX_WIRE_BUF frame
BEACON_WIRE_SIZE | modules/foundation/link/mod.rs | format: the wire frame of one SYNC_PAYLOAD_SIZE beacon
LINK_HDR_SIZE | modules/foundation/link/mod.rs | format: the link frame header on the wire
LINK_CRC_SIZE | modules/foundation/link/mod.rs | format: the CRC-16 trailer on the wire
SYNC_PAYLOAD_SIZE | modules/foundation/link/mod.rs | format: a sync beacon's payload layout
FMP_HDR_SIZE | modules/foundation/link/mod.rs | format: an FMP record's header as the control rings carry it
DTLS_DATAGRAM_MAX | modules/foundation/tls/dtls.rs | mirror: the datagram contract's `PAYLOAD_MAX`, the most one `MSG_DG_RX_FROM` carries
DTLS_APP_PLAINTEXT_MAX | modules/foundation/tls/dtls.rs | derived: `DTLS_DATAGRAM_MAX` less the unified header, the inner type and the tag
DTLS_HRR_MAX | modules/foundation/tls/dtls.rs | format: the longest HelloRetryRequest the server builds, its extensions and a `DTLS_COOKIE_MAX` cookie
MAX_CONTRACTS | crates/fluxor-abi/src/registry.rs | mirror: the registry header's `max_contracts`, which the kernel's `MAX_CONTRACTS` row registers
MODULE_FLOW_BUDGET | crates/fluxor-abi/src/registry.rs | protocol: the kernel opcode that reads a module's flow budget, not a capacity
SLOT_CAPACITY | crates/fluxor-abi/src/registry.rs | protocol: the reconfigure opcode that reads the kernel's module-slot capacity, not a capacity
MODULE_SLOTS | crates/fluxor-abi/src/registry.rs | id: the accounted-pool id of the scheduler's module-slot table (`pool::MODULE_SLOTS`), not its size
ISOLATED_SLOTS | crates/fluxor-abi/src/registry.rs | id: the accounted-pool id of the isolation-slot table (`pool::ISOLATED_SLOTS`), not its size
TOP | src/kernel/exec/scheduler/pass.rs | format: the modules a `MON_BUDGET_OVERRUN` line names (the three heaviest of the pass)
REPLY_BODY_MAX | modules/foundation/tls/continuity.rs | derived: the larger of a CUT manifest body and a custody reply carrying the largest evidence
DELTA_IN_TRAILER_MAX | modules/foundation/tls/continuity.rs | derived: a strict RECORD_IN's trailer at its largest, the content type and length and DELIV_CARRY_MAX bytes of plaintext under the vault's AEAD framing
BODY_MAX | crates/fluxor-abi/src/contracts/exchange.rs | derived: one RECORD_MAX record less its 16-byte prefix
MAX_DG_ENDPOINTS | modules/foundation/ip/mod.rs | variant: the `small_table` override of the registered abi::config::ip ceiling, never above it — DHCP, a log or telemetry sink and one more, within that variant's four-slot table
CTRL_CAP | modules/foundation/nbd_serve/mod.rs | derived: the longest handshake answer, EXPORT_NAME's 134 bytes with the pad, or GO's two infos and ACK
INFO_BLOCK_SIZE | modules/foundation/nbd_serve/mod.rs | protocol: the NBD info type number for block-size constraints
NET_CMD_RECORD_CAPACITY | modules/foundation/tls/mod.rs | derived: the data one `cipher_out` record carries (`net_proto::data_capacity` of its `max_record`)
CLEAR_CHUNK_MAX | modules/foundation/tls/mod.rs | derived: the record payload budget of NET_CMD_RECORD_CAPACITY
HS_FRAGMENT_MAX | modules/foundation/tls/mod.rs | derived: the same budget less the appended ChangeCipherSpec record
SEND_RECORD_CAP | modules/foundation/tls/mod.rs | derived: CLEAR_CHUNK_MAX, on a paced core at most PACED_RECORD_CONTENT
HS_FRAGMENT_CAP | modules/foundation/tls/mod.rs | derived: HS_FRAGMENT_MAX, on a paced core at most PACED_RECORD_CONTENT
WIRE_RECORD_MAX | modules/foundation/tls/mod.rs | derived: equals NET_CMD_RECORD_CAPACITY; sizes the record staging buffers
RECORD_SIZE_LIMIT_OFFER | modules/foundation/tls/mod.rs | derived: the RFC 8449 limit this build offers, RECV_BUF_SIZE less the record header and the AEAD tag, within the TLS 1.3 ceiling
MAX_FRAGMENT_LENGTH_OFFER | modules/foundation/tls/mod.rs | derived: the RFC 6066 fragment class this build offers, the largest whose protected record fits RECV_BUF_SIZE
NET_SCRATCH_SIZE | modules/foundation/tls/mod.rs | scratch: one net frame around one TLS record
KEY_UPDATE_SEQ_LIMIT | modules/foundation/tls/mod.rs | protocol: the record sequence at which a side rotates its own keys (RFC 8446 §5.5, under the AES-GCM record limit), not a capacity
MAX_KEY_LEN | modules/foundation/quic/mod.rs | mirror of the registered tls MAX_KEY_LEN, so a key_file shared between them packs identically
BLOCK_SIZE | modules/drivers/nvme/mod.rs | format: the 512-byte sector the channel stream moves
REG_CAP | modules/drivers/nvme/mod.rs | register offset: controller capabilities
REQ_HDR_SIZE | modules/drivers/nvme/mod.rs | wire: the channel write-request header
SQE_SIZE | modules/drivers/nvme/mod.rs | format: the 64-byte NVMe submission entry, re-exported to the host-test controller model
CQE_SIZE | modules/drivers/nvme/mod.rs | format: the 16-byte NVMe completion entry, re-exported to the host-test controller model
IO_READ_BUDGET | modules/drivers/nvme/mod.rs | mirror of IO_READ_BUDGET_MS, a timeout and not a capacity, re-exported to the host-test controller model
MUX_QUIC_STREAM_RX_FRAME_MAX | crates/fluxor-abi/src/contracts/net/mux.rs | derived: the stream prefix and the registered MUX_QUIC_STREAM_RX_MAX
STATUS_NO_CAPACITY | crates/fluxor-abi/src/contracts/net/mux.rs | protocol: the status a refused open is answered with, not a capacity
MUX_DATA_MAX | modules/foundation/quic/mod.rs | derived: mux::MUX_QUIC_STREAM_RX_MAX, the contract's published bound
NET_BUF_SIZE | modules/foundation/quic/mod.rs | scratch: one net frame around one QUIC packet
ERR_STREAM_LIMIT | modules/foundation/quic/connection.rs | RFC 9000 §20.1 transport error code STREAM_LIMIT_ERROR, a protocol constant
ERR_CONNECTION_ID_LIMIT | modules/foundation/quic/connection.rs | RFC 9000 §20.1 transport error code CONNECTION_ID_LIMIT_ERROR, a protocol constant
ERR_KEY_UPDATE | modules/foundation/quic/connection.rs | RFC 9000 §20.1 transport error code KEY_UPDATE_ERROR, a protocol constant
ERR_FLOW_CONTROL | modules/foundation/quic/connection.rs | RFC 9000 §20.1 transport error code FLOW_CONTROL_ERROR, a protocol constant
ERR_FINAL_SIZE | modules/foundation/quic/connection.rs | RFC 9000 §20.1 transport error code FINAL_SIZE_ERROR, a protocol constant
FINAL_SIZE_UNKNOWN | modules/foundation/quic/connection.rs | sentinel: a receive half whose final size is not yet declared, not a capacity
ERR_AEAD_LIMIT | modules/foundation/quic/connection.rs | RFC 9000 §20.1 transport error code AEAD_LIMIT_REACHED, a protocol constant
STATE_ARENA_SIZE | src/kernel/module/loader.rs | mirror of the registered src/kernel/config.rs ceiling, re-exported for the loader
RSA_BYTES_MAX | crates/fluxor-sdk/src/crypto/rsa.rs | derived: RSA_MODULUS_BITS_MAX in bytes
RSA_LIMBS_MAX | crates/fluxor-sdk/src/crypto/rsa.rs | derived: RSA_MODULUS_BITS_MAX in limbs of the target's word
RSA_HALF_LIMBS_MAX | crates/fluxor-sdk/src/crypto/rsa.rs | derived: a CRT prime is half the modulus
BUF_SIZE | modules/drivers/rp1_gem/mod.rs | DMA scratch sized by the ring, not a policy ceiling
MAX_FRAME | modules/drivers/rp1_gem/mod.rs | Ethernet frame size, a protocol constant (MTU + headers)
STATE_SIZE | modules/drivers/rp1_gem/mod.rs | size_of the driver state, not a ceiling
NET_BUF_SIZE | modules/foundation/dns/mod.rs | scratch: one net frame around one DNS packet
MAX_LABEL_LEN | crates/fluxor-abi/src/contracts/net/dns_wire.rs | RFC 1035 label length, a protocol constant
ALPN_MAX | crates/fluxor-abi/src/contracts/net/net_proto.rs | protocol: the RFC 7301 protocol-name length, a one-byte length field
CONNECT_TO_MAX | crates/fluxor-abi/src/contracts/net/net_proto.rs | derived from CONNECT_TO_HEAD, the registered MAX_NAME_LEN and DIAL_LEN
MAX_ZONE_PATH | modules/foundation/dns/mod.rs | path scratch for the committed-generation file name
ZONE_RECORD_MAX | modules/foundation/dns/mod.rs | derived from the registered zone name and rdata ceilings
MAX_ZONE_FILE | modules/foundation/dns/mod.rs | derived from ZONE_RECORD_MAX and the registered record count
MAX_VAULT_LABEL | modules/foundation/dns/mod.rs | mirror of key_vault::MAX_LABEL
MAC_INPUT_MAX | modules/foundation/dns/mod.rs | TSIG scratch derived from the packet and name ceilings
BLOCK_SIZE | modules/foundation/fat32/mod.rs | the FAT/SD sector size, a format constant
MAX_WRITE_NLB | modules/foundation/fat32/mod.rs | write chunking so a write fits any channel without hints, not a ceiling
DIR_ENTRY_SIZE | modules/foundation/fat32/mod.rs | on-disk directory entry size, a format constant
MAX_TX_FRAME_PAYLOAD | modules/foundation/ip/mod.rs | derived: MAX_FRAME_SIZE less the length prefix
DNS_NAME_CAP | modules/foundation/ip/mod.rs | protocol: the RFC 1035 presentation-form maximum, net_proto::MAX_NAME_LEN (253) — every name a dial carries is held whole; the resolver tables are bounded by their declared entry counts
LINK_MTU | modules/foundation/ip/mod.rs | protocol: the Ethernet MTU (1500), the largest packet sent with no transmit-side fragmentation
MAX_UDP_TX_PAYLOAD | modules/foundation/ip/mod.rs | derived from LINK_MTU and the IPv4 and UDP header lengths
V6T_UDP_MAX | modules/foundation/ip/v6t.rs | derived from LINK_MTU and the IPv6 and UDP header lengths
MAX_TCP_TX_PAYLOAD | modules/foundation/ip/mod.rs | derived from MAX_TX_FRAME_PAYLOAD and the header lengths
MAX_ICMP_TX_LEN | modules/foundation/ip/mod.rs | derived from MAX_TX_FRAME_PAYLOAD and the header lengths
CONN_INDEX_SIZE | modules/foundation/ip/mod.rs | derived: the hash index is twice MAX_TCP_CONNS
ADDR_INDEX_SIZE | modules/foundation/ip/mod.rs | derived: the hash index is four times MAX_LOCAL_ADDRS
EPHEMERAL_SCAN_MAX | modules/foundation/ip/mod.rs | derived: a port scan bounded by twice MAX_TCP_CONNS
PREFIX_MAX | modules/foundation/mount/mod.rs | control-message field width, bounded by its u8 length prefix
VOLUME_MAX | modules/foundation/mount/mod.rs | control-message field width, bounded by its u8 length prefix
PATH_MAX | modules/foundation/mount/mod.rs | path scratch for prefix rewriting
PATH_MAX | crates/fluxor-abi/src/contracts/storage/namespace.rs | derived: `handle::STORAGE_KEY_MAX`, the one name bound every storage contract carries
SCRATCH_MAX | modules/foundation/mount/mod.rs | derived from PATH_MAX: two length-prefixed paths of a RENAME / LINK
CTL_MSG_MAX | modules/foundation/mount/mod.rs | derived from the control-message field widths
NET_BUF_SIZE | modules/foundation/ota_registry/mod.rs | scratch: one MSG_DATA fragment plus its framing
HDR_BUF_SIZE | modules/foundation/ota_registry/mod.rs | HTTP response header accumulator scratch
KEY_MAX | modules/foundation/ota_registry/manifest_scan.rs | key-compare scratch: the longest manifest key the reader matches; a longer key matches no field
TX_BUF_SIZE | modules/foundation/ota_registry/mod.rs | request builder scratch
MAX_REPO_LEN | modules/foundation/ota_registry/mod.rs | parameter string width
MAX_TAG_LEN | modules/foundation/ota_registry/mod.rs | parameter string width
MAX_TICKET_LEN | modules/foundation/quic/connection.rs | scratch sized to the vault-sealed ticket the client echoes
MAX_RETRY_TOKEN_LEN | modules/foundation/quic/connection.rs | scratch sized to the retry token layout, rounded up
MAX_ALPN | modules/foundation/quic/connection.rs | protocol-name field width in the connection struct
DATAGRAM_DATA_MAX | modules/foundation/quic/connection.rs | derived: `DATAGRAM_FRAME_MAX` less the frame's type and two-byte length
MAX_DATAGRAM_SIZE | modules/foundation/quic/connection.rs | the congestion controller's datagram unit, mirroring QUIC_DGRAM_MAX
APP_HELD_MAX | modules/foundation/quic/connection.rs | derived: one `CMD_MUX_STREAM_SEND` at the mux surface's largest write (`MUX_QUIC_STREAM_SEND_MAX`) with its session and stream prefix — the one write a session holds while its stream has no room
MAX_ACK_DELAY_LIMIT | modules/foundation/quic/connection.rs | RFC 9000 §18.2 bound on max_ack_delay (values at or above 2^14 are invalid), a protocol constant
ACK_DELAY_EXPONENT_MAX | modules/foundation/quic/connection.rs | RFC 9000 §18.2 bound on ack_delay_exponent (values above 20 are invalid), a protocol constant
TP_MAX_UDP_PAYLOAD_SIZE | modules/foundation/quic/connection.rs | transport-parameter wire id, named after the parameter
TP_ACTIVE_CONNECTION_ID_LIMIT | modules/foundation/quic/connection.rs | transport-parameter wire id, named after the parameter
TP_MAX_DATAGRAM_FRAME_SIZE | modules/foundation/quic/connection.rs | transport-parameter wire id, named after the parameter
CONT_SECRET_PT_MAX | modules/foundation/quic/continuity.rs | derived: the secret record's plaintext layout
MIRROR_DELTA_MAX | modules/foundation/quic/continuity.rs | derived: a delta header, a packet number and one packet
DELTA_PAYLOAD_MAX | modules/foundation/tls/continuity.rs | derived from RECV_BUF_SIZE and the delta header
CONT_SCRATCH_SIZE | modules/foundation/tls/continuity.rs | derived assembly scratch
REPLY_MAX | modules/foundation/tls/continuity.rs | derived reply assembly scratch
MAX_ID | crates/fluxor-abi/src/config.rs | the highest vocabulary id, a marker rather than a cap
MAX_CONTENT_TYPE | crates/fluxor-abi/src/config.rs | content-type string width
MAX_VARS | crates/fluxor-abi/src/config.rs | template variable table, a tuning knob
MAX_VAR_VALUE | crates/fluxor-abi/src/config.rs | template variable width, a tuning knob
MAX_CACHE | crates/fluxor-abi/src/config.rs | template cache slots, a tuning knob
HEADER_SIZE | crates/fluxor-abi/src/contracts/telemetry.rs | record layout
METRIC_SCALAR_SIZE | crates/fluxor-abi/src/contracts/telemetry.rs | record layout
METRIC_HIST_SIZE | crates/fluxor-abi/src/contracts/telemetry.rs | record layout
METRIC_HIST16_SIZE | crates/fluxor-abi/src/contracts/telemetry.rs | record layout
SPAN_SIZE | crates/fluxor-abi/src/contracts/telemetry.rs | record layout
POWER_SLEEP_SIZE | crates/fluxor-abi/src/contracts/telemetry.rs | record layout
MAX_MODULES | src/kernel/ipc/event.rs | mirror of the scheduler's MAX_MODULES
PSTATUS_STEP_SIZE | crates/fluxor-abi/src/contracts/telemetry.rs | record layout
PSTATUS_RES_SIZE | crates/fluxor-abi/src/contracts/telemetry.rs | record layout
PSTATUS_POOL_SIZE | crates/fluxor-abi/src/contracts/telemetry.rs | record layout
MAX_RECORD_SIZE | crates/fluxor-abi/src/contracts/telemetry.rs | mirror of TELEMETRY_MAX_RECORD, pinned by test
BATCH_HEADER_SIZE | crates/fluxor-abi/src/contracts/telemetry.rs | batch envelope layout
MAX_SPANS | src/platform/bcm2712/memmap.rs | derived: the zone search keeps one span per device-tree memory range plus one per reservation (dtb MAX_MEMORY_RANGES + MAX_RESERVED_RANGES)
CHANNEL_SIZE | src/platform/bcm2712/multicore.rs | a peripheral's register-block stride, hardware layout
MODULES_BLOB_CAPACITY | src/platform/wasm/mod.rs | derived: MODULES_BLOB_TOTAL less its 32-byte header
CONFIG_BLOB_CAPACITY | src/platform/wasm/mod.rs | derived: CONFIG_BLOB_TOTAL less its 32-byte header
BUFFER_SIZE | src/kernel/ipc/buffer_pool.rs | mirror of CHANNEL_BUFFER_SIZE
MODULE_STATE_SIZE | src/kernel/module/loader.rs | a parameter-name hash, not a size
MODULE_ARENA_SIZE | src/kernel/module/loader.rs | a parameter-name hash, not a size
STATE_CANARY_SIZE | src/kernel/module/loader.rs | canary layout
MANIFEST_HEADER_SIZE | tools/src/manifest.rs | manifest layout
SIGNATURE_BLOCK_SIZE | tools/src/manifest.rs | signature block layout
MAX_AUTHORITY_LEN | modules/foundation/remote_channel/mod.rs | holds the `authority` parameter as written; the provider's own name ceiling binds the dial
TABLE_TEXT_MAX | modules/foundation/remote_channel/mod.rs | holds the `channels` parameter text; MAX_CHANNELS and CT_NAME_MAX bind the table it parses to
PEERS_TEXT_MAX | modules/foundation/remote_channel/mod.rs | holds the `peers` parameter text at a string parameter's width; PEERS_MAX and peer_identity::MAX_PRINCIPAL bind the list it parses to
KEY_MAX | modules/foundation/fs_object/mod.rs | mirror of the contract's STORAGE_KEY_MAX, the longest key a listing carries
CT_MAX | modules/foundation/fs_object/mod.rs | format: the content type's u8 length prefix
ARG_MAX | crates/fluxor-abi/src/contracts/storage/object.rs | derived: one op's flat `arg` record at its longest names (`STORAGE_KEY_MAX`, u8-prefixed fields), plus the fence trailer — each under the registry's `gate::ARG_MAX`
RECORD_MAX | crates/fluxor-abi/src/contracts/storage/object.rs | derived: the longest PUT or HEAD record its u8- and u16-prefixed fields allow
PRESENT_ARG_MAX | crates/fluxor-abi/src/contracts/storage/object.rs | derived: a PRESENT record naming a scope of `grant::SCOPE_MAX`
ARG_MAX | crates/fluxor-abi/src/contracts/storage/namespace.rs | derived: one op's flat `arg` record at `PATH_MAX` paths and `changes::TOKEN_MAX` tokens, plus the fence trailer — each under the registry's `gate::ARG_MAX`
ETAG_MAX | crates/fluxor-abi/src/contracts/storage/namespace.rs | format: the STAT record's entity-tag field, a 32-byte digest at most
HDR_MAX | modules/foundation/fs_object/mod.rs | derived: the longest object header, from KEY_MAX and CT_MAX
PATH_MAX | modules/foundation/fs_object/mod.rs | derived: ROOT_MAX, a separator and an 8.3 name
NAME_MAX | modules/foundation/object_exchange/mod.rs | mirror of the contract's STORAGE_KEY_MAX, the longest object name
CT_MAX | modules/foundation/object_exchange/mod.rs | format: the content type's u8 length prefix
SCOPE_MAX | modules/foundation/object_exchange/mod.rs | mirror of the contract's grant::SCOPE_MAX, the longest scope a grant names
DMA_WINDOW | modules/drivers/nvme/mod.rs | mirror of PCI_DMA_OFFSET, the bus-address offset BAR1's inbound window maps DRAM at, re-exported to the host-test controller model — an address, not a capacity
PORT_REF_ENTRIES | modules/foundation/ip/mod.rs | derived: one bound-count per u16 port number (65536) on tables of 4096 or more, 1 elsewhere to disable the counts and keep the table scan — the port space, not a chosen size
WINDOW | modules/foundation/object_exchange/mod.rs | derived: ex::BODY_MAX, one exchange record's body — each exchange's own buffer and the credit its streamed put holds out; their count is EXCHANGE_SLOTS
CHUNKS_PER_PACKET | modules/foundation/quic/connection.rs | derived: one frame per stream slot (MAX_BIDI_STREAMS + MAX_UNI_STREAMS) plus the transparent stream and one CRYPTO frame, the most one packet can carry
INITIAL_WINDOW | modules/foundation/quic/connection.rs | protocol: RFC 9002 §7.2 initial congestion window, min(10 * max_datagram_size, max(2 * max_datagram_size, 14720)) at 1500 bytes
MINIMUM_WINDOW | modules/foundation/quic/connection.rs | protocol: RFC 9002 §7.2 kMinimumWindow, 2 * max_datagram_size — the congestion window persistent congestion collapses to
IDENTITIES | modules/foundation/remote_channel/mod.rs | derived: tls::MAX_SESSIONS, one peer-identity record per connection the transport can seat
LINKS_MAX | modules/foundation/remote_channel/mod.rs | derived: SESSIONS_MAX plus the one transport session a listener holds while it settles a peer's newer session
TAIL_MAX | modules/foundation/tls/mod.rs | derived: the generation and ALPN tail of MSG_CONNECTED/MSG_ACCEPTED, `2 + SESSION_GENERATION_LEN + 1 + ALPN_NAME_MAX`
SIZE | crates/fluxor-abi/src/contracts/net/route.rs | format: the byte length of a route-contract record (peer route, held address, entry state)
MIN_OUT_CAP | crates/fluxor-abi/src/contracts/storage/namespace.rs | derived: the TAKE_RUNG answer head and one handle, the smallest out_cap that makes progress
RSA_T_LIMBS | crates/fluxor-sdk/src/crypto/rsa.rs | derived: RSA_LIMBS_MAX plus the two limbs the CIOS Montgomery accumulator carries
RSA_WINDOW | crates/fluxor-sdk/src/crypto/rsa.rs | algorithm: exponent bits per step of the fixed-window CRT exponentiation, a speed/table-size trade inside one signing job — nothing is refused at it
RSA_TABLE | crates/fluxor-sdk/src/crypto/rsa.rs | derived: 1 << RSA_WINDOW precomputed powers of the base
SIZE | crates/fluxor-abi/src/wire/fmod.rs | format: the 64-byte module header
MODULE_HEADER_SIZE | crates/fluxor-abi/src/wire/fmod.rs | mirror: the module header's SIZE, for callers outside the header module
CODE_SIZE | crates/fluxor-abi/src/wire/fmod.rs | format: the header offset of the code-size field
DATA_SIZE | crates/fluxor-abi/src/wire/fmod.rs | format: the header offset of the data-size field
SCHEMA_SIZE | crates/fluxor-abi/src/wire/fmod.rs | format: the header offset of the schema-size field
MANIFEST_SIZE | crates/fluxor-abi/src/wire/fmod.rs | format: the header offset of the manifest-size field
HEADER_SIZE | crates/fluxor-abi/src/wire/fmod.rs | format: the 16-byte module-table header
TOTAL_SIZE | crates/fluxor-abi/src/wire/fmod.rs | format: the table-header offset of the table's total size
ENTRY_SIZE | crates/fluxor-abi/src/wire/fmod.rs | format: the 12-byte module-table entry
MANIFEST_HEADER_SIZE | crates/fluxor-abi/src/wire/fmod.rs | format: the 20-byte manifest head
FLAG_PORT_CAPACITY | crates/fluxor-abi/src/wire/fmod.rs | format: the manifest flag bit marking a port-capacity block, not a capacity
DIGEST_SIZE | crates/fluxor-abi/src/wire/fmod.rs | format: a SHA-256 digest in the manifest's integrity block
SIGNATURE_BLOCK_SIZE | crates/fluxor-abi/src/wire/fmod.rs | format: the Ed25519 signature and signer fingerprint block
RESOURCE_RECORD_SIZE | crates/fluxor-abi/src/wire/fmod.rs | format: the 4-byte resource record, `[contract][access][instance][claim]`
CONSUMERS | src/kernel/sys/telemetry_ring.rs | mirror: the kernel side of the registered RING_CONSUMERS (crates/fluxor-abi/src/contracts/telemetry.rs), held equal to it by a harness test
META_KEY_MAX | crates/fluxor-abi/src/contracts/exchange.rs | format: the longest meta key, whose length travels in one byte
HS_RECORD_CAPACITY | modules/foundation/tls/mod.rs | derived: the data one 1600-byte net_proto frame carries, which cuts every handshake record the same on each target
OPENING_MAX | modules/foundation/tls/mod.rs | format: an ACCEPTED / CONNECTED payload — its fixed part and the longest ALPN (net_proto::ALPN_MAX)
LANES_BLOCK_SIZE | crates/fluxor-abi/src/wire/fmod.rs | format: the manifest's lanes block, the capacity param's tag and its schema default
MAX | src/kernel/module/gateway.rs | derived: the handle-route table, the `handles` pool's size (`static_slots(POOL_HANDLES)`)
VAULT_HELD_MAX | modules/foundation/tls/continuity.rs | derived: the largest continuity command held for the vault, a custody WRAP (flow header, op, challenge, the vouched signer and EVIDENCE_MAX)
LED_OP_INIT_WINDOW | modules/drivers/cyw43/mod.rs | protocol: a step of the LED state machine (set the backplane window), not a ceiling
LED_OP_SEND_WINDOW | modules/drivers/cyw43/mod.rs | protocol: a step of the LED state machine (set the backplane window), not a ceiling
UPLOAD_WINDOW | modules/drivers/cyw43/mod.rs | protocol: a step of the firmware upload state machine (set the backplane window), not a ceiling
CONT_IN_PAYLOAD_MAX | modules/foundation/quic/continuity.rs | derived: the longest `cont_in` command payload, the largest of the fixed frames it carries
FRAME_MAX | modules/foundation/rescue_tunnel/mod.rs | format: one whole Ethernet frame as the tunnel carries it (1500 of payload and its headers), the wire bound, not a policy
CONT_REDELIVER_WIRE_MAX | modules/foundation/tls/continuity.rs | derived: CONT_REDELIVER_MAX's entries as the CT_TLS record carries them, each sealed and bound to its record
MAX | crates/fluxor-contracts/src/host_lane/note.rs | derived: the longest note, its head and both of an item's parts
OWNER_HANDLES_MAX | crates/fluxor-contracts/src/host_lane/link.rs | protocol: an owner fact carries the one handle of the owner's network or none, not a capacity
RECORD_SIZE | crates/fluxor-abi/src/contracts/video_placement.rs | format: the 48-byte placement record
FRAME_MAX | crates/fluxor-abi/src/contracts/video_scanout.rs | derived: one frame record and the longest set behind it, `PLACEMENT_MAX`
KIND_COUNT | crates/fluxor-abi/src/contracts/input/control.rs | protocol: how many kinds of control are allocated, not a capacity
EVENT_SIZE | crates/fluxor-abi/src/contracts/input/control.rs | format: the 16-byte control and screen record
VALUE_MAX | crates/fluxor-abi/src/contracts/input/control.rs | format: the largest value a control's field carries
EVENT_SIZE | crates/fluxor-abi/src/contracts/input/switches.rs | format: the 8-byte switch record
MAP_MAX | crates/fluxor-abi/src/contracts/input/binding.rs | derived: a blob param's ceiling, the longest map image
COMMAND_MAX | crates/fluxor-abi/src/contracts/input/binding.rs | format: the longest command's payload
CURVE_POINTS | crates/fluxor-abi/src/contracts/input/binding.rs | format: the points of one curve row
PADS | modules/foundation/input_binder/device.rs | mirror: the pads of one gamepad stream (`gamepad::MAX_GAMEPADS`)
LANES | modules/foundation/input_binder/engine.rs | derived: a bit a pad or a seat, `control::MAX_SEATS`
RECORD_MAX | modules/foundation/input_binder/mod.rs | format: the longest record a port carries, a tagged remote one
INPUTS | modules/foundation/input_binder/mod.rs | derived: the module's input ports
ELEMENTS_MAX | modules/foundation/binding_compiler/mod.rs | format: the text of the `elements` param, which `MAX_FILES` paths share
OUT_BYTES | modules/foundation/binding_compiler/mod.rs | derived: a profile's records for the longest image
MAX_PATH | modules/foundation/binding_compiler/mod.rs | format: the longest path the fs contract opens
```
