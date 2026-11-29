# linux_eth

Linux-only Ethernet frame driver, served by the host provider
`fluxor-provider-eth` (`hosts/linux/eth/`): the hosted runtime's counterpart
of `virtio_net` or `rp1_gem`, so `ip` runs its own TCP/IP stack on Linux
rather than `linux_net`'s host sockets. A graph needs that when it needs
the stack itself — the transport-continuity surfaces checkpoint
connections `ip` owns, and a host socket is not one.

```yaml
modules:
  - name: eth
    type: linux_eth
    ifname: eth0          # an interface in the runtime's network namespace
  - name: ip
    use_dhcp: 0
    static_ip: 172820737  # 10.77.9.1

wiring:
  - from: eth.frames_rx
    to: ip.frames_rx
  - from: ip.frames_tx
    to: eth.frames_tx
```

Frames cross both ports as `[len:u16 LE][frame]` records, the first out
being the MAC announcement `ip` waits for.

## Configuration

| Param | Tag | Type | Default | |
|---|---|---|---|---|
| `ifname` | 10 | str | required | The interface to drive. |
| `mac` | 11 | str | `""` | The stack's MAC (six hex octets); the interface's (`packet`) or one derived from `ifname` (`tap`) when unset. In `packet` mode the interface is not made promiscuous, so an override receives unicast only where the interface already accepts that address (a veth does; a hardware NIC filters it). |
| `mode` | 12 | enum | `packet` | `packet`: an `AF_PACKET` socket bound to an existing interface — a veth end with no address of its own, so the host kernel there answers nothing for the stack; needs `CAP_NET_RAW` in that namespace's user namespace, which the runtime keeps for the provider alone. `tap`: a persistent TAP opened by name; it must be one the runtime's user may attach (`ip tuntap add … user`), since the provider holds no `CAP_NET_ADMIN`. |

A packet socket reads frames as the wire carries them, so checksum offload
must be off on every link a frame crosses into it (`ethtool -K <if> tx off
rx off`); `ip` drops a segment whose checksum an offload never filled in.

A frame `frames_rx` has no room for is dropped and counted, as a NIC drops on
a full ring; so is a frame longer than 1518 bytes (no FCS, one VLAN tag)
either way, never truncated, a record to send that holds no frame (length
zero), and a transmit the interface refuses. A frame `ip` sends waits on the
lane (`overload = "block"`). An interface that cannot be opened is reported
and carries no frames.

The interface is named by the node graph, so `linux_eth` reaches what its
provider process can — the runtime's network namespace and `CAP_NET_RAW`
there — and nothing a staged workload chooses. Its descriptor is the
provider's, close-on-exec, so no host-process workload inherits it.

## Where it is used

A graph whose `ip` must own its connections — `transport_continuity` moving
a live TCP+TLS session between two runtimes, each `ip` over `linux_eth` on a
veth in an unprivileged network namespace of its own.
