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
| Ring | One single-producer single-consumer region of shared memory per channel direction, in the layout `host_lane::ring` states. Records are copied in and out, never shared in place; each side treats the region as hostile. Its capacity is its maker's choice within the contract's rule: at least two of the channel's largest records, and as much as the graph edge behind the port buffers, so a bulk stream crosses an edge's worth per exchange. |
| Doorbell | `RING` (port channel) or `LANE_RING` (dynamic lane), sent by the side that committed a record when the consumer marked itself waiting in the ring header, and by the side that released one when the producer, refused for want of room, marked itself waiting for room. A doorbell wakes; it never carries data. |
| Handle passing | `ACCEPT` carries one handle per ring, `LANE` `ADD` two (its DOWN ring, then its UP ring). Any other count is a protocol error. |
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
| Link | A channel between two providers whose pair the image declares (a record's `link` argument names its peer's module) (`fluxor_contracts::host_lane::link`). Each such provider starts with a **link channel** from the spawner beside its lane; at each start of either provider while the other runs, the spawner makes a fresh link and hands one end to each over their link channels (`PEER`), so a provider that starts again is linked again and the peer that stayed learns of it from the spawner. A link whose other end closes takes what its peer said over it with it. The workload provider hands the network provider each owner's host process and a handle that administers the owner's own network, opened inside the owner's own namespaces; the runtime never holds either end of a link, nor a link channel. |

| Kind | From | Meaning |
|---|---|---|
| `IMAGE` | spawner, first | the image bytes it read, sealed (the runtime runs exactly these), or why it could not read them |
| `SPAWN` | runtime | start the provider of a record reference for a module instance, on the provider's end of its lane, told only the runtime's words |
| `SPAWNED` | spawner | started, as this child (the host's process identifier stated for logs alone) |
| `REFUSED` | spawner | not started: unknown record, told words, absent binary, pin, identity, start, handles, protocol |
| `EXITED` | spawner | a child ended, and its status |
| `SIGNAL` | runtime | end a child: `TERM` or `KILL`, nothing else |
| `PEER` | spawner, on a provider's link channel | a fresh link to the provider's peer, replacing any it held |

A provider that ends without being asked to — not the run's terminal, not
stopped by the runtime, not one that ended its work with its inputs — is
started again from the same record after a backoff, its lane opened anew
off the runtime's step. What the ended instance held goes with it: the
owners it was admitted for are released, and every handle it minted names
nothing (a handle bound to it by name stays and reaches the new instance).
The new instance is told every gate again and carries every dynamic lane
again; its link is the spawner's to make. A provider whose lane ends
without the runtime's `STOP` treats it as the runtime's crash: what it set
up on the host is left for the next start's collection, as if it had been
killed with the runtime.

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
- Its workloads end with it; a provider that starts again sweeps the
  control groups an earlier start left before it serves. It keeps each
  running workload's network handle, so a network provider that starts
  again is told every running owner over the fresh link.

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
