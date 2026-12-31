# The host lane

A host-provider module (`[host_provider]` in its manifest) is an executable
the host runs beside the runtime, reached over a **lane**. The lane is a
Fluxor contract, `fluxor_contracts::host_lane`: every host implements the
same terms and messages, each with the mechanisms its operating system
gives it. What a host chooses is its *binding*; nothing outside the host's
own platform directory, providers and target file names a binding's
mechanism. A second host is a platform directory, its providers' lane
binding and a target TOML that states `[target] host_providers = true`.

A provider consumes and produces exactly the records of the ports it
stands behind, framed as their content types frame them, and answers
exactly the ops of the contracts it serves. The lane adds transport and
lifecycle, no ABI of its own.

## Terms

| Term | What every binding provides |
|---|---|
| Lane | One provider process, one control channel and the rings of its channel table, open from the provider's `HELLO` until either side ends it. |
| Control channel | A duplex channel that keeps message boundaries: each message arrives whole, in order, up to `PACKET_MAX` (4096) bytes, and may carry handles. The provider inherits its end at start; how it finds it is the binding's. The lane is closed when the channel ends or the provider exits, whichever the binding observes first. |
| Ring | One single-producer single-consumer region of shared memory per channel direction, in the layout `host_lane::ring` states. Records are copied in and out, never shared in place; each side treats the region as hostile. Its capacity is its maker's choice within the contract's rule: at least two of the channel's largest records, and as much as the graph edge behind the port buffers, so a bulk stream crosses an edge's worth per exchange. A dynamic lane's ring toward the runtime has room for its notes besides. |
| Reading | How far a dynamic lane's own consumer has read, which is not how far its ring has been emptied: the runtime takes records off it and keeps them on the consumer's channel. The provider asks for it in the ring's header (`asked`), before the record it waits for is committed, and while it asks the runtime states there the position the consumer has read up to (`read`) and the commands' ring position by which every command written by then is on that ring (`behind`). It is how a provider learns that a consumer has read a connection's end, before it gives the connection's id again. |
| Doorbell | `RING` (port channel) or `LANE_RING` (dynamic lane), sent by the side that committed a record when the consumer marked itself waiting in the ring header, and by the side that released one when the producer, refused for want of room, marked itself waiting for room. A doorbell wakes; it never carries data. |
| Open set | What a dynamic lane's provider has open for the lane's consumer, kept by the runtime item by item ([open sets](#open-sets)). It outlives the provider. |
| Item | One thing of an open set: a service, a connection, a session, or a command taken and not yet answered. Its provider numbers it, never the same number twice. |
| Note | A record on a dynamic lane's ring toward the runtime that states one item whole. It is the runtime's alone; the consumer never sees it. |
| Handle passing | `ACCEPT` carries one handle per ring, `LANE` `ADD` two (its DOWN ring, then its UP ring), `RESUME` one for each item it says has one. Any other count is a protocol error. `KEEP` carries one, or none when the host would not give the runtime another: its item then has none. |
| Sealing | A property of every ring handed over: its size is fixed for good before the peer can map it, and the receiver verifies that and the header before it maps it. |
| Spawner | Every provider is started by the host's spawner (below), never by the runtime: the runtime names the provider's record by reference and hands over the provider's end of the control channel. |
| Execution | The spawner runs exactly the bytes it hashed: the binary whose SHA-256 is the implementation record's pin, with no window in which the file may be replaced between the hash and the run. |
| Lifetime | A provider ends with its runtime without being told (the runtime's end ends the spawner's session, and the session's end ends its providers). The runtime ends one by `STOP`, then `STOP_GRACE_MS` (500 ms), then by force, through the spawner. |
| Privilege | A provider has nothing beyond an ordinary process of its host except the named privileges its implementation record grants (`NETWORK_ADMIN`, `RAW_FRAMES`, `LOW_PORTS`, `INPUT`, `DISPLAY`, `AUDIO`, `MOUNT`, `FILE_AUTHORITY`, `ISOLATE`, `IDENTITY`, from the manifest's `[host_provider] privileges`), under an identity the spawner's policy names (never the host's most privileged one), and nothing it starts gains more. A privilege it needs and lacks makes it say `UNABLE` instead of `HELLO`. |
| Clock | A provider states times in microseconds of the runtime's monotonic clock from the origin it is told (`clock_origin_us`). |

## Messages

Every integer is little-endian; the first byte of a message is its kind.

| Kind | From | Meaning |
|---|---|---|
| `HELLO` | provider, first | `"FXLN"`, the lane protocol it speaks (`PROTOCOL_DIGEST`), this start's incarnation, what it takes beyond calls (`wants`: dynamic lanes, owner facts, ends), the contracts it serves and its channel table |
| `UNABLE` | provider, instead of `HELLO` | it cannot serve as started, and why |
| `ACCEPT` | runtime | the table matched: one ring per `(entry, dir)`, in order, and the most dynamic lanes it will add |
| `READY` | provider, once, after `ACCEPT` | the records stating how things stand as it starts (a surface's traits, a sink's format) are on its rings; the runtime waits for it as it waits for `HELLO`, and the graph's first step finds those records on their ports |
| `REFUSE` | runtime | digest, contracts or table differ, a message out of turn, or lanes the provider does not take |
| `RING`, `LANE_RING` | either | doorbells |
| `STOP` | runtime | finish and exit |
| `RELEASED` | runtime | a caller is gone: free what it holds |
| `OWNER_EVENT` | provider | the owner a call admitted for it (below) is realised (`READY`) or could not be (`FAILED`, with the reason); the runtime commits the owner or releases it through the normal path |
| `OWNER_RELEASED` | runtime, answered by the provider | the owner is freed and everything held for it goes |
| `LANE` | runtime | a dynamic lane added, removed or draining |
| `GATE` | runtime | what the owner commanding a port or a dynamic lane may claim now: open or not, and its grants |
| `KEEP`, `LETGO` | provider | a handle for the runtime to hold for an item, and the word to close it |
| `RESUME` | runtime | what an earlier provider left open on a lane, with the handles held for it |
| `RESUMED` | runtime, answered by the provider | everything left open has been handed on; it is taken up |
| `END`, `SETTLE`, `EXIT` | as `wants::ENDS` allows | a ring's last record, settle inputs once drained, and the run's exit status (from the run's terminal alone) |

The byte layout of each message, the ring header, the ring capacity rule
and the framing of a served contract's calls are in
`fluxor_contracts::host_lane`. A served contract's calls cross on a
channel of their own, each framed with the caller the kernel names (its
slot, that slot's occupancy, its owner and the owner whose authority it
acts with), the owner the kernel admitted for an op that admits one, and
the op's `data` span, and are answered resumably. Modules never see a
lane.

An op the registry marks `admits_owner` (`workload::CREATE`) creates work
for an owner. Before such a call reaches a provider other than the
kernel's own, the kernel admits the owner: the identity the call's `arg`
begins with resolved to the owner the plan allocated, or a new owner in a
`creating` state, its lease and the ledger checked. The provider checks
the call against its own policy, answers at once, and later reports the
owner realised or failed (`OWNER_EVENT`); the kernel then commits the
owner or releases it through the normal path. No call stays out while the
work is done, so nothing waits behind it. A provider that is gone takes
the owners it was admitted for with it. The admission is policy for
scheduling and accounting, never the security boundary: the provider
enforces its own policy, from the spawner.

A provider is a contract's default provider for the node's owner. A
contract the platform also serves itself is served beside it instead,
reached by name (`host_provider::keyed_by`): a provider's `fs` is the
node's volumes, bound by the name `volumes`, while the platform's own file
system stays the node's default; a provider's `workload` and
`host_process` are workloads as host processes, bound by the name `host`,
while the kernel's graph backend and the node's own commands stay the
defaults.

## The spawner

The runtime runs node modules that parse untrusted input, so the contract
assumes it may be compromised once it has started parsing. What decides
which provider runs, and with which privileges, arguments, environment and
identity, therefore never comes from the runtime. It comes from the
**spawner** (`fluxor_contracts::host_lane::spawner`): the one process of a
host that holds the privilege the node was started with.

| Term | What every binding provides |
|---|---|
| Spawner | Started by the runtime before the runtime reads any argument, file or image, as a process of its own (never a copy of the runtime's address space). It reads the operator's policy and the node image itself and starts every provider, each with exactly what its record and the policy grant, and nothing else. |
| Runtime | Once its spawner is up, and before it parses anything untrusted, the runtime gives up every host privilege for good: it becomes the node's service identity (never the host's most privileged user, never a provider's identity; a runtime started as the most privileged user with no service identity to become refuses to run), holds no capability and can gain none, and keeps no secret of the environment it was started with (it takes what it uses itself first). |
| Session | One spawner, one client: the runtime that started it, which the spawner authenticates. When the session's channel ends the spawner ends and every provider of the session with it; the runtime treats the spawner's end as fatal. The spawner ignores the interrupts a terminal or a process group delivers: the runtime's ordered stop drives it. |
| Record | What the spawner starts a provider from, whole and its own: the image's implementation record (runtime name, pin, privileges, arguments) joined with what the host's binding states for that runtime (environment names passed from the spawner's own environment, whether it serves the run's terminal, its identity) and the words the policy tells it. The runtime names it by its **record reference**, the SHA-256 of the implementation record's bytes. No field of a record crosses from the runtime. |
| Told words | The runtime may add only words that carry no authority: `clock_origin_us` and `mailbox_bytes` (`RUNTIME_TOLD`). Every other word a provider is told is the spawner's, from the operator's policy: a privileged provider enforces that policy itself (the volume provider's mount root and volume roots, and the mounts it shares with the runtime), so a compromised runtime holds the provider's authority only within it. |
| Execution | The spawner finds the binary by the record's runtime name in the policy's provider directory, refusing a path that leaves it or passes through an alias, and runs exactly the bytes it hashed against the pin. |
| Identity | No provider runs as the host's most privileged user. A provider holding a secret runs under an identity of its own that the runtime cannot inspect. |
| Child | The spawner's own name for a provider it started; `SIGNAL` and `EXITED` name children, never the host's process identifiers. |
| Records | The node image is authoritative: it came from the operator before the runtime existed, and its signature, when the host has a signing root, guards it at rest. The spawner's records are that image's, fixed for its session: a live add carries no host provider (the kernel refuses one, and so does the composer), and host providers enter with the node image, at boot or by a signed image-slot update followed by a session restart. |
| Link | A channel between two providers whose pair the image declares (`fluxor_contracts::host_lane::link`, [links](#links)). Each such provider starts with a **link channel** from the spawner beside its lane; at each start of either provider while the other runs, the spawner makes a fresh link and hands one end to each over their link channels (`PEER`), so a provider that starts again is linked again and the peer that stayed learns of it from the spawner. A link whose other end closes takes what its peer said over it with it. The runtime never holds either end of a link, nor a link channel. |

| Kind | From | Meaning |
|---|---|---|
| `IMAGE` | spawner, first | the image bytes it read, sealed (the runtime runs exactly these), or why it could not read them |
| `SPAWN` | runtime | start the provider of a record reference for a module instance, on the provider's end of its lane, told only the runtime's words |
| `SPAWNED` | spawner | started, as this child (the host's process identifier stated for logs alone) |
| `REFUSED` | spawner | not started: unknown record, told words, absent binary, pin, identity, start, handles, protocol |
| `EXITED` | spawner | a child ended, and its status |
| `SIGNAL` | runtime | end a child: `TERM` or `KILL`, nothing else |
| `PEER` | spawner, on a provider's link channel | a fresh link to one of the provider's peers, named by its place in the provider's list of them, replacing any it held to that one |

A provider that ends without being asked to — not the run's terminal, not
stopped by the runtime, not one that ended its work with its inputs — is
started again from the same record after a backoff, its lane opened anew
off the runtime's step. What the ended instance held goes with it: the
owners it was admitted for are released, and every handle it minted names
nothing (a handle bound to it by name stays and reaches the new instance).
The new instance is told every gate and carries every dynamic lane, among
them any attached while no instance ran: such a lane waits, its commands
kept in order on their channel. What a lane had open goes by its
[open set](#open-sets). A lane is closed, its events ending in error, only
when the provider cannot be handed it or is not started again, or when its
consumer falls too far behind what one provider after another leaves it.
The new instance's link is the spawner's to make. A provider whose lane
ends without the runtime's `STOP` treats it as the runtime's crash: what it
set up on the host is left for the next start's collection, as if it had
been killed with the runtime.

## Links

Two pairs of providers are linked, each declared in its own way.

**The workload provider and the network provider.** The workload provider's
`link` argument names the module whose provider is its peer. It hands that
provider each owner's host process and a handle that administers the owner's
own network, opened inside the owner's own domain.

**A provider that draws and one that shows.** A module's manifest names the
outputs that are links:

```toml
[host_provider]
channels = [{ output = "scanout", entry = "VideoScanout:len32@4+80:800" }]
links = ["scanout"]
```

The wiring makes the pair. When `scanout` of instance `scene` leads to
`frames` of instance `screen`, the composer tells the provider of `scene`
`instance=scene peers=scanout:screen` and that of `screen`
`instance=screen peers=frames:scene`. A provider with several links has a
pair for each, at most eight, and knows a peer by its place in that list. A
module with no link is told neither word, and an output of `links` that the
graph leaves unwired makes none.

The spawner reads the pairs from these words alone, so the composer refuses,
by name, an output of `links` that leads anywhere but straight to one input of
one other module a host provider realises. That excludes

- a module that is code, a tee among them, and two inputs, which would be
  given a tee;
- an input that another output feeds too;
- a second link between the same two modules, in either direction, and a
  module's link to itself.

The records still cross on the two lanes, through the graph. The link carries
only what the runtime must not hold: memory that both processes have open on
one GPU. The drawing provider makes up to three pictures and hands each over
once. After that a message says which side holds a picture, and only that side
touches it.

| Kind | From | Meaning |
|---|---|---|
| `PICTURE` | drawing provider, with one handle | a picture's size, format, bytes, GPU and driver, and its memory; the showing provider holds it |
| `FILLED` | drawing provider | the picture is the frame of this lease, or the picture that tests the path; the showing provider holds it |
| `FREE` | showing provider | the picture is the drawing provider's again |
| `REFUSED` | showing provider | the picture is forgotten, and why: another GPU or driver, a driver that cannot share, a size or format it does not show, or a test picture that arrived wrong |

Neither side waits on the other's work on the GPU. Each waits for its own
before it gives the picture away, so a side that ends keeps nobody waiting.

## Open sets

A consumer learns of a provider's end by what it means for the consumer: a
connection it had is gone, a dial it asked for failed, and a service it
opened goes on. It is told each thing once, in the terms of the contract its
lane carries, and otherwise nothing.

The provider states every item of a lane's open set in two parts, either of
which may be empty: what is **owed**, the event the consumer is told if the
provider ends while the item stands, and what is **kept**, by which the next
provider takes the item up. The runtime reads neither. For an item that can
outlive the process (a service's socket) the provider also gives the runtime
the handle to hold.

Two rules keep the set exact at whatever point the provider ends:

- a note is committed with the event it goes with, by one store, so the
  runtime has both or neither;
- a command is noted before it is taken off its ring, by a note that says how
  far the ring is then read, so a command is either still on the ring or in
  the open set, owing its answer.

When the provider ends, the runtime settles each lane:

1. The consumer gets every event the provider had written.
2. An item whose handle the runtime holds, and that has something kept,
   survives. The consumer is told nothing of it.
3. Of every other item the consumer is told what is owed, in the order of the
   items' numbers.
4. Of those, one with something kept stays, owing nothing: an id the consumer
   may still name, and that nothing else may be given yet.
5. The commands still on the ring go to the next provider, ahead of any later
   one.

The next provider is handed every lane, then what is left of each open set,
under the same item numbers, and only then any lane's gate, so nothing new
takes an id that is another's. What it is handed and cannot take up it tells
the consumer of itself.

So a service loses no caller that arrives while no provider runs: callers
wait at its socket, as many as the host queues there. A connection does not
outlive its provider, though its socket could be held as well: some of what
was read from it or was to be written to it was in the process that ended,
and a stream with a piece missing must not go on. Its consumer is told that
it is gone, and what the provider had already delivered stands.

What the runtime holds for a provider is bounded. A handle past the bound is
not held, and its item ends with the provider. A provider that ends time
after time while it takes up what it was handed may be ending of it: the next
is started with nothing handed on, and the lanes are told that what they had
open is gone. A consumer that reads nothing while one provider after another
leaves it more is waited for up to a bound, then its lane is closed. The
bounds are the binding's, in its [limit register](limit_register.md).

## The workload provider

The host's workload provider runs workloads as host
processes, under the `isolate` and `identity` privileges, and enforces a
policy the spawner tells it: the source roots a workload's root and
volumes may lie beneath, the ids its workloads run as (a slice of 65536
per sandbox), the capabilities a workload may add, whether a workload
without namespaces of its own runs at all, and the control-group subtree
it owns. Every CREATE is checked against it.

- An isolated workload runs in an identity domain of its own, whose ids are
  its sandbox slot's slice of the policy's range; its root and volumes are
  mounted mapped through that domain, so what it makes lands with the
  ids it names, and a filesystem that cannot be mounted mapped refuses the
  workload, naming the filesystem.
- CREATE is asynchronous (the admission above), and each CREATE's work
  runs on a builder of its own, up to the policy's number at once, so a
  slow one holds up no other.
- A command or a terminal joined to a workload, and a workload's own
  output, are sessions on the provider's lanes, one lane per (owner,
  consumer), multiplexed by session number with per-session credit;
  overload is declared per kind (a workload's output drops its oldest, a
  command's and a terminal's block).
- Its workloads end with it, and so do the sessions on its lanes: each is
  told that it ended, or, not yet open, that it is refused. A provider that
  starts again sweeps the control groups an earlier start left before it
  serves. It keeps each running workload's network handle, so a network
  provider that starts again is told every running owner over the fresh link.

## Versions

`host_lane::PROTOCOL_DIGEST` names the lane protocol: a hash of the
contract's sources, the channel-table codec `HELLO` carries and the words
the runtime tells a provider, written by `fluxor abi-regen` and checked by
`fluxor ci`. `HELLO` carries it, and a provider that speaks another
protocol is refused. The lane is outside the module ABI surface, so a
lane change moves no module's digest. What the records and calls on a lane
mean is the ABI's: every provider binary keeps the ABI surface digest it
was built against, and the composer refuses one built against another
surface when it pins the binary into a node image. A change of meaning
with no change of source moves neither digest; a provider ships with the
runtime it was built beside.
