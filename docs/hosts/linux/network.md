# The network on a Linux host

The hosted runtime ordinarily uses `linux_net` (host sockets) and no `ip`.
A graph that needs a stack owning its connections — the transport-continuity
surfaces checkpoint them — runs `ip` over the `linux_eth` native frame
driver instead.

[`ip`](../../../modules/foundation/ip/README.md) states what the stack does on
every target.

## linux_net

Source: `modules/platform/linux/linux_net/`. It is the host net provider of
[network.md](../../architecture/network.md#the-host-net-provider).

On the Linux target there is ordinarily no IP module in the graph. The
`linux_net` platform module presents the same lanes over the net_proto
surface and bridges them to host sockets, so the same consumer modules run
unchanged. The Linux variant of `stacks/net.toml` instantiates it. A host
provider serves it out of the runtime's process: the build realises the
instance as `fluxor-provider-net`, which also serves
`net_route` and `net_policy` and takes address control on the lane's one
static channel (`addr_ctl` / `addr_evt`). A static channel carries fixed-role
channels alone: socket traffic on one is refused at build. Every lane —
the node graph's, attached first, and each workload's — is one of the
provider's dynamic lanes, drained in attach order; records cross whole on
shared rings, and the runtime tells the provider each lane's owner and what
that owner may claim (see the module's README). A lane attached while the
provider is being started again waits for it; one that no provider will
carry is closed, its events ending in error.

The runtime holds a second descriptor of every listening socket and datagram
socket, so they stay bound when the provider's process ends: a client's
connect completes and waits in the listen backlog, and datagrams wait in the
socket's receive buffer, until the next provider takes the sockets up (100 ms
at first, up to 10 s when it keeps ending). It holds none of a connection's,
which closes with the process. A service that is closed frees its port for the
provider's next bind at once, whatever copies remain: a listening socket is
shut down as well as closed, and a closed endpoint's socket gives its port up
to that bind (`SO_REUSEADDR`, which no open endpoint has). A port that anything
else on the host has, another graph's endpoint included, is refused
`ADDRESS_IN_USE`, stream and datagram alike. One exception: in the second after an
endpoint's close the provider's next bind of its port succeeds beside a
datagram socket of another program that has taken the port meanwhile and sets
`SO_REUSEADDR` itself, and the two share it.
[network.md](../../architecture/network.md#the-host-net-provider) says what
the consumers are told.

## A user node

On a `user` node with a node namespace
([privilege modes](runtime.md#privilege-modes)) the provider serves a
graph's sockets from the host's network, as on any node: full rate, the
clients' own addresses, and the low ports its `CAP_NET_BIND_SERVICE`
grants. What it administers (the workloads' links and routes, `net_policy`
tables, the tunables) is the node namespace's network, reached from the
host's through a broker the provider forks at start: the broker entered
the node namespace and hands back the sockets and tunables the provider
administers with, and `nft` runs entering it. The node's user owns the
node namespace, so the provider holds every capability over it and over
each workload's namespace below it, and none of the host's.

The node namespace's uplink is pasta (`pasta --config-net`, a host
dependency): it takes the host's address and default route, and forwards
each host port that something listens on inside it (`-t auto`,
`-u auto`). For each port a `net_policy` DNAT publishes on the node's own
address, the provider holds a placeholder listener there; the DNAT takes
the traffic to its backend before the placeholder sees it, with the
client's address intact. A host-process workload is reached that way;
traffic through the uplink is copied through user space, so a node that
needs line rate runs `rooted`.

A workload's network declarations (`host_process::net`: its TUN or TAP
devices, routes through them, translation of what it routes) are realized
by the workload provider inside the workload's own network namespace, the
same in either mode.

## linux_eth

A graph that needs the stack itself — the transport-continuity surfaces
checkpoint connections `ip` owns, which a host socket is not — runs `ip`
over `linux_eth` instead: an Ethernet frame driver on a Linux interface,
either an `AF_PACKET` socket bound to an existing one (with no address of its
own, in a network namespace the runtime owns) or a TAP. It is the host
provider `fluxor-provider-eth`, the one process that
keeps `CAP_NET_RAW` for it; frames cross the lane as `[len:u16 LE][frame]`
records.

## Wiring linux_net in a node graph

A node graph on the Linux target names the provider by its module name: its
consumers' net commands go to `linux_net.net_in` and its events come from
`linux_net.net_out`, one pair of edges per consumer, each a lane of the node
owner. A workload's wiring does not name it: it names the role `node_net`,
which the composer binds to `linux_net` on this target.

```yaml
wiring:
  - from: linux_net.net_out
    to: front.cipher_in
  - from: front.cipher_out
    to: linux_net.net_in
```

`platform: { net: {} }` brings `linux_net` on the Linux target; `stacks/net.toml`
names it as the Linux variant.
