# Live Graph Reconfigure

Source: `src/kernel/exec/scheduler/live_reconfig.rs`,
`src/kernel/exec/scheduler/setup.rs`, `src/kernel/exec/scheduler/live.rs`,
`src/kernel/workload/owner.rs`, `tools/src/reconfigure.rs`

## Overview

Live graph reconfigure updates a running Fluxor graph by gracefully draining
admitted work before reset, subject to a bounded timeout. The `reconfigure`
module steps through phases:

```
RUNNING -> DRAINING -> MIGRATING -> RUNNING
```

The kernel holds two of them (`SET_PHASE`): `Draining`, which arms the drain
ceiling, and `Running`. Migrating is the module's own step, which the kernel
runs as `Running`.

## Configuration

A graph drains before it is rebuilt when it runs the `reconfigure` module:

```yaml
modules:
  - name: reconfigure
    drain_timeout_ms: 5000  # 100 to 30000 (default: 5000)
```

Any byte on its `trigger` input starts the drain. Wired to
`graph_slot.requests`, its `gs_req` output activates the staged slot before
the rebuild.

`drain_timeout_ms` is wall-clock time. At its end the modules still draining
are finished. It is the running graph's module that drains, so the running
graph's timeout applies. A graph without the module is rebuilt at once
(atomic): nothing in it drains.

## Module Classification

Each module is classified as one of:

| Status    | Criteria | During DRAINING | Across MIGRATING |
|-----------|----------|-----------------|------------------|
| Survive   | Same module + config + wiring | Normal stepping | Unchanged graph membership, re-instantiated state |
| Drain     | Changed, exports `module_drain`, the old graph runs `reconfigure` | drain() called, then normal stepping until Done | Replaced by the new definition, re-instantiated state |
| Terminate | Changed, no drain | Continues stepping, force-stopped in MIGRATING | Replaced by the new definition, re-instantiated state |

`Survive` names a property of the transition plan, not of the module
instance. A surviving module is one whose three identities are
unchanged, so it appears in the new graph with the same module,
parameters, and wiring, is not asked to drain, and is not force-stopped.
Its RAM state does not carry across: `prepare_graph` resets the state
arena, the channel and buffer registries, and the name arena for every
module in the graph, drops every provider layer a module registered, then
re-instantiates each one through `module_new` (which registers its
provider layers afresh).
The status therefore predicts what the new graph looks like, not what
the running instance keeps.

Instances are matched by name, a workload's under `<workload>/`, whatever
their order. Two with one name are compared on three identities, read from
the composed graphs, the records a kernel loads:

- **Module identity**: the artefact the instance runs and its `.fmod`'s
  digest.
- **Config identity**: its params as encoded, its domain, step budget and
  fault policy, and the content of every asset and program it is given.
- **Wiring identity**: every edge at its ports, with each end named.

A graph written another way is therefore the same graph. The modules
composition adds, a platform stack's or the `tee` and `merge` of a port
wired to several, are compared like any other. `drain()` is the running
module's, so whether a changed module drains is read from the old graph.

## Adding Drain Support to a Module

Export `module_drain` from your module:

```rust
#[no_mangle]
#[link_section = ".text.module_drain"]
pub extern "C" fn module_drain(state: *mut u8) -> i32 {
    let s = unsafe { &mut *(state as *mut MyState) };
    s.draining = 1;  // Stop accepting new work
    0
}
```

The pack tool detects this export and sets header flag bit 3 (`DRAIN`; see
[Header flags](module_architecture.md#header-flags)).
During DRAINING, the scheduler calls `module_drain()` once (in reverse
topological order), then continues calling `module_step()` normally. When
your module has no more in-flight work, return `StepReturn::Done`
from `module_step()`.

## Releasing an Owner's Resources

A provider that holds resources on a consumer's behalf — scratch objects, open
files, staged writes — is told when that consumer's owner is torn down, so it
can reclaim them instead of holding them until the next reset.

Subscribe in the manifest:

```toml
observes_owner_release = true
```

The packer carries it as header flag bit 6; the loader acts on it after provider
registration succeeds, and a module that registers no contract has no dispatch
to call and is refused. A module that does not say so is never notified, so a
provider holding nothing per consumer pays nothing.

The kernel then calls `module_provider_dispatch` with opcode `OWNER_RELEASED`
(`0x2022`) and a 24-byte argument:

```
[slot: u16 LE][reserved: u16 = 0][generation: u32 LE][uid: 16]
```

The first 8 bytes are those `query_key::CALLER_OWNER` answers, so a provider
compares an owner it stamped against the one being released without
reformatting either. Compare BOTH fields: slots are reused, and matching on the
slot alone closes the live resources of whoever replaced the dead owner. The
uid is the owner's durable identity (`query_key::CALLER_OWNER_UID`), so a
provider can remove what the owner left on media without having seen it this
boot (`owner_fs` removes its root by it); it is zero for an owner acting with
the node's authority, which holds nothing on media as itself.

The notification runs before any teardown, on the scheduler thread, inside a
provider frame — the owner handle still resolves, the provider's state is still
live, and a handler may make syscalls exactly as it would in a normal step. It
is delivered from owner teardown itself rather than from the drain driver, so
the paths that never reach the drain driver (the `KILL` and `DESTROY` workload
verbs, and admission rollback) are covered by the same edge.

Each subscriber is called once per released owner, whatever number of contracts
it serves. The return value is ignored: a provider with nothing to release may
answer `-UNKNOWN_OP`.

After the module subscribers, every platform provider registered to observe
releases (`provider::observe_owner_release`) is called through its dispatch
with the same opcode and record. On a process host that is the `workload` provider: it
closes the owner's network endpoints, its host-process workloads and the
terminals opened into them, and the host files and processes an owner acting
with the node's authority opened. The kernel keeps no table of storage
handles: each provider records which owner opened each handle and refuses it
to any other, so the notification alone is enough for nothing a workload
opened to outlive it.

## Reporting a Pool the Provider Serves

A pool can be served by module providers instead of a kernel table — the
store's subscriptions (`POOL_STORE_SUBS`), served by each `store` module
providing `storage.namespace` (`resource::module_provided_pool_contract`). The resource
ledger keeps no counters; it samples each pool from its owner, so for such a
pool it asks the provider. Opt in with a second manifest fact:

```toml
samples_pool = true
```

(header flag bit 7)

As with the owner-release fact, the loader acts on it after provider
registration succeeds, refuses it from a module that registers no contract,
and drops it with the module's provider layers. The node's servers of the pool
are the node owner's layers of its contract, keyed or not: a node may compose
several stores.

In each PSTATUS round (`resource_ledger::emit_all`) the kernel calls each such
provider that samples the pool through its `module_provider_dispatch` with `resource::POOL_SAMPLE` (`0x1125`),
`handle = -1`, `arg = [pool: u16 LE]`. Answer the pool's in-use figure in its
own unit (`>= 0`), or a negative answer when you cannot say. The pool reads the
sum of the answers; with none, it reads from its kernel table until a later
round. The handler runs on
the scheduler thread in a provider frame and must be bounded — answer a count
you keep. The ledger keeps the answer until the next round, so a refusal or a
stats read between rounds never calls back into the provider.

Count each refusal of the pool (a request answered `NO_MEMORY` for want of
capacity) with `provider_call(-1, resource::LEDGER_DENY, [pool: u16 LE])`
(`0x1124`). The kernel admits it only from one of the pool's servers
(`DENIED` from anyone else, `INVALID` for a pool no module provides); it counts
the denial and pushes the pool's `POOL` record like one of its own.

## Adding a Subgraph with the Node's Authority

Every live add is an owner of its own: it is freed, paused, charged and
released as one. Its modules run as that owner from their first
instruction: the add stamps each slot it takes before any module
instantiates, so what a module's `module_new` allocates, opens and registers
(its provider layers among them) is its owner's. While the add is
instantiating, the owner is `Reserved`: its own modules admit work for
themselves, nothing else admits work on its behalf until it is `Active`, and
only the add frees it (`FREE_OWNER` answers `-3`) by rolling itself back. A
slot a staged add holds is not free to another add, even before its module
is in.

By default an added owner is a workload: walled from the node's provider
layers, its storage rooted. A node component that places subgraphs to act on
its own behalf (an operator shell running a user's commands) sets
`ADD_FLAG_CREATOR_AUTHORITY` (`0x0001`) in the composed graph's header
`flags` (`fluxor_contracts::graph::FLAG_CREATOR_AUTHORITY`: bytes 4..6,
little-endian). The owner then acts with the node's authority: it
reaches the node's provider layers and the platform's storage as the node
does and, on a process host, spawns host processes and binds ports as the node does,
outside the lease plan, while everything it opens is still stamped with its
own owner and goes with it.
It gains nothing an add cannot carry: node param tags are refused on every
add, this one included.

The rule, enforced by the decoder and the add:

- Only `APPLY_ADD` from a module honours the flag; the calling module is the
  add's creator. The creator must itself act with the node's authority (a
  node module, or a module of an owner admitted this way); a workload creator
  is refused `DENIED` before anything is allocated, so a workload can neither
  pass on what it does not hold nor gain it through an add of its own.
- Every other path that admits a composed graph names no creator and refuses
  the flag `INVALID`: a workload `CREATE` (whose blob comes from off the node)
  and the node graph's resident workloads.
- Every undefined flag bit is refused `INVALID` on every path.

The owner holds no storage grant (no root is ever made for it), and its
authority is recorded on the owner table entry (`Authority::Node`), read
through `OwnerTable::authority_of` and `scheduler::caller_authority()`. What a
call reaches is decided by the caller's authority; what it holds is stamped
with `scheduler::caller_owner()`. `CALLER_OWNER` answers the owner, so a
provider scoping per consumer (scratch space) still scopes per subgraph.

## Modules for Workloads Staged at Runtime

A subgraph staged after boot names its modules by type, and a type resolves
only against the module table packed into the image. List the types a node's
workloads may be staged with under `workload_modules:`; they are packed
without being instantiated:

```yaml
workload_modules:
  - fat32
  - crypt_block
  - nbd_serve
```

An entry is a type name, or `{ type: <name>, variant: <variant> }` to pick a
build. Resident workloads' types are packed the same way. One image carries one
build of a type, so a variant must agree with the node graph's and every
workload's.

## Drain-Then-Reset Model

Reconfigure drains, then resets:

1. **DRAINING**: Modules with `module_drain` get a graceful shutdown period.
   In-flight requests complete. The drain has a bounded timeout.

2. **MIGRATING**: After drain completes (or times out), the scheduler performs
   a full destructive reconfigure through the same `prepare_graph()` path used
   at boot. All arenas are reset and all modules are re-instantiated.

The full reset avoids moving surviving module state blocks: modules may hold
absolute pointers into their own state, and relocating state would break
self-referential pointers without a state export/import contract. The drain
phase already provides the main value — in-flight work completes gracefully.

What this model delivers:

- **Zero in-flight request loss** for drain-capable modules (e.g., http_server)
- **Bounded drain timeout** prevents hung modules from blocking deployment
- **A/B fallback** on migration failure (full destructive reconfigure from the
  old config)
- **Build-time transition plan preview** via
  `fluxor inspect new.yaml --against old.yaml`

What reconfigure does not do:

- Preserve state for surviving modules (all state is reset)
- Preserve channels between surviving modules
- Compact arenas (selective module replacement without a full reset)
- Hand sockets off to new module instances

None of these is needed for drain-then-reset semantics; preserving state
across a reconfigure would be a different mechanism.

## CLI: Transition Plan Preview

```bash
$ fluxor inspect new_config.yaml --against old_config.yaml

Reconfigure mode: live
Drain timeout: 5000ms

ID    Module            Action        Drain
----  ----------------  ------------  --------
0     cyw43             survive       n/a
1     ip                survive       n/a
2     web               drain         graceful
3     my_handler        terminate     none

Summary: 2 survive, 1 drain, 1 terminate, 0 add, 0 remove
```

Both graphs are composed as a build composes them, their build steps run, so
every module they name must be built. `ID` is the instance's index in its
graph, or in its workload.

## Drain Ordering

1. **Stop-intake** (reverse topological): `module_drain()` called on downstream
   consumers first, then upstream producers.

2. **Drain-completion** (forward topological): Upstream modules finish draining
   first, then downstream. A module cannot reach Drained state until all
   upstream draining modules are Drained.

## Timeout and Forced Termination

If the drain deadline is exceeded, all still-draining modules are
force-terminated. Their in-flight work is lost — the same outcome those
modules would see under an atomic reconfigure.
