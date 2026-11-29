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
| Handle passing | `ACCEPT` carries one handle per ring, `LANE` `ADD` two (its DOWN ring, then its UP ring), `OWNER` none or one. Any other count is a protocol error. |
| Sealing | A property of every ring handed over: its size is fixed for good before the peer can map it, and the receiver verifies that and the header before it maps it. |
| Execution | The runtime runs exactly the bytes it hashed: the binary whose SHA-256 is the implementation record's pin, with no window in which the file may be replaced between the hash and the run. |
| Lifetime | A provider ends with its runtime without being told. The runtime ends one by `STOP`, then `STOP_GRACE_MS` (500 ms), then by force. |
| Privilege | A provider has nothing beyond an ordinary process of its host except the named privileges its implementation record grants (`NETWORK_ADMIN`, `RAW_FRAMES`, `LOW_PORTS`, from the manifest's `[host_provider] privileges`), and nothing it starts gains more. A privilege it needs and lacks makes it say `UNABLE` instead of `HELLO`. |
| Clock | A provider states times in microseconds of the runtime's monotonic clock from the origin it is told (`clock_origin_us`). |

## Messages

Every integer is little-endian; the first byte of a message is its kind.

| Kind | From | Meaning |
|---|---|---|
| `HELLO` | provider, first | `"FXLN"`, the ABI surface digest it was built against, this start's incarnation, what it takes beyond calls (`wants`: dynamic lanes, owner facts, ends), the contracts it serves and its channel table |
| `UNABLE` | provider, instead of `HELLO` | it cannot serve as started, and why |
| `ACCEPT` | runtime | the table matched: one ring per `(entry, dir)`, in order, and the most dynamic lanes it will add |
| `READY` | provider, once, after `ACCEPT` | the records stating how things stand as it starts (a surface's traits, a sink's format) are on its rings; the runtime waits for it as it waits for `HELLO`, and the graph's first step finds those records on their ports |
| `REFUSE` | runtime | digest, contracts or table differ, a message out of turn, or lanes the provider does not take |
| `RING`, `LANE_RING` | either | doorbells |
| `STOP` | runtime | finish and exit |
| `RELEASED` | runtime | a caller is gone: free what it holds |
| `OWNER` | runtime | an owner's host process: the host's identifier of its root process (never 0), and optionally a handle that administers the owner's network |
| `OWNER_GONE`, `OWNER_RELEASED` | runtime (`OWNER_RELEASED` answered by the provider) | the owner's process is gone; the owner is freed and everything held for it goes |
| `LANE` | runtime | a dynamic lane added, removed or draining |
| `GATE` | runtime | what the owner commanding a port or a dynamic lane may claim now: open or not, and its grants |
| `END`, `SETTLE`, `EXIT` | as `wants::ENDS` allows | a ring's last record, settle inputs once drained, and the run's exit status (from the run's terminal alone) |

The byte layout of each message, the ring header and the record framing
are in `fluxor_contracts::host_lane`, with three additions the Linux lane
crate (`hosts/linux/lane`) implements as its own until the contract takes
them at the next epoch: the `READY` message (kind 17,
`fluxor_host_lane::control::READY`), the ring header's `room` word (bytes
36..40, `fluxor_host_lane::ring::OFF_ROOM`) and the ring capacity rule
(`ring::capacity_with`, `ring::capacity_ok`: at least two records, up to
16 MiB to carry the edge's buffer). Modules never see a lane, so none of
them changes anything a module reads. A served contract's calls cross on
a channel of their own, each framed with the caller the kernel names (its
slot, that slot's occupancy, its owner and the owner whose authority it
acts with) and the op's `data` span, and are answered resumably.
