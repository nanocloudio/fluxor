# fluxor-host-lane: the host lane's Linux binding

The host lane is a Fluxor contract (`fluxor_contracts::host_lane`, stated in
`docs/architecture/host_lane.md`). This crate is how Linux provides each of
its terms; another host provides the same terms with its own mechanisms.

| Contract term | Linux binding |
|---|---|
| Control channel | `socketpair(AF_UNIX, SOCK_SEQPACKET)`; the provider's end is descriptor 3, named by `FLUXOR_LANE_FD=3`; end of file is the lane closing (`control.rs`) |
| Handle passing | `SCM_RIGHTS` descriptors on the message they belong to, received close-on-exec |
| Ring | a `memfd` of `HEADER + capacity` bytes, mapped `MAP_SHARED` by both processes (`ring.rs`) |
| Sealing | `F_SEAL_SHRINK \| F_SEAL_GROW \| F_SEAL_SEAL` before the descriptor is sent; the receiver reads the seals and the size with `fcntl`/`fstat` before it maps it |
| Doorbell | the `RING`/`LANE_RING` packet on the control socket, which each side polls (`ppoll`) beside its own work (a handler's `Wake` descriptor) |
| Execution | the binary is copied into a `memfd` while it is hashed, sealed `F_SEAL_WRITE\|SHRINK\|GROW\|SEAL`, and `execveat`ed from that copy (`spawn.rs`) |
| Lifetime | `PR_SET_PDEATHSIG(SIGKILL)` in the child; `STOP`, 500 ms, then `SIGKILL` (`runtime.rs`) |
| Privilege | the runtime grants what the implementation record names (`[host_provider] privileges`); `NETWORK_ADMIN` = `CAP_NET_ADMIN`, `RAW_FRAMES` = `CAP_NET_RAW`, `LOW_PORTS` = `CAP_NET_BIND_SERVICE`; the bounding set is cut, the granted capabilities are made ambient, `no_new_privs` is set and a root runtime locks `SECBIT_NOROOT` (`privilege.rs`) |
| Owner's network handle | a `NETLINK_ROUTE` socket opened inside the owner's network namespace; the process identifier is the host pid of the namespace's init |
| Terminal | a provider that serves the run's terminal inherits stdin and stdout and stays in the runtime's process group |
| Clock | `CLOCK_MONOTONIC`, from the origin the runtime tells the provider |
