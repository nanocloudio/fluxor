# Workload isolation on a Linux host

This page states how the Linux host's workload provider isolates a
host-process workload; the portable ruling it realises is in
[ABI layers](../../architecture/abi_layers.md#container-isolation-generic-primitive-in-fluxor-oci-policy-in-nanocloud).

The isolation mechanism (`hosts/linux/workload`, the workload provider:
fork/unshare/user namespaces/cgroups/rootfs) needs host `std` and the
host's privilege, and nanocloud has no std-native code — it is entirely
no_std PIC modules run by fluxor-linux. So the mechanism cannot be a
nanocloud module, and it is not the runtime's either: it is a host
provider process of its own, started by the spawner under the `isolate`
and `identity` privileges and enforcing the operator's policy, reduced to
a generic isolation primitive that knows no OCI format:
`build_plan(argv, rootfs, isolate)` takes explicit parameters, cgroup
limits come solely from the portable `ResourceEnvelope`, and the
workload CREATE source section carries explicit spawn params
(`[flags:u8]` isolated / read-only root / capability addition / no
syscall filter, then length-prefixed rootfs, argv, env, cwd, user,
numeric groups and, when flagged, the added capabilities — the layout at
`abi::platform::linux::host_process::SOURCE_HOST_PROCESS`) rather than a
workload package directory path. Nanocloud owns the OCI→params mapping — the
policy half — mirroring how the nanocloud CLI is built: a PIC fmod
owning logic plus fluxor host native modules for host facts.

An isolated workload runs in a user namespace of its own, its ids its
sandbox slot's slice of the policy's range, its root and volumes mounted
mapped through it. The primitive confines every process of a workload by
itself (`fluxor_host_lane::confine`): `no_new_privs`, the capability
bounding set cut to the OCI default capabilities plus the source's
additions, the sets for the uid it runs as, and a seccomp allowlist
modelled on the Docker default profile (aarch64 only), installed last
before exec. An intermediate process bound to the provider with
`PR_SET_PDEATHSIG` stands between the provider and each workload's init,
relays its status exactly and delivers SIGNAL and DESTROY to the init's
process group — it alone reaps the init, so a signal never reaches a
process that took the init's pid; a provider that dies takes every
workload with it, and a shared workload's intermediate, a child subreaper,
also ends every process the workload started. A command or terminal
session of an isolated workload joins its namespaces through a pid
descriptor of the init and runs inside its pid namespace. An isolated workload with a rootfs
gets a `nodev` root and volumes, a minimal `/dev` of its own (the OCI
default devices bound from the host, a new devpts instance, a sized
`/dev/shm`) and a `/proc` of its own whose host controls are read-only and
whose host internals are masked; it is entered with `pivot_root`, never a
`chroot` a default capability could leave. The hardened posture is that
confinement whole, in an isolated workload.

On a `user` node ([privilege modes](runtime.md#privilege-modes)) the
provider runs in the node namespace: every isolated workload maps the same
ids, the node namespace's `0..65536`, and nothing is mounted mapped (an
idmapped mount of a host filesystem needs the host's root). Workloads there
are kept apart by their namespaces, not by their ids; a node that needs
both runs `rooted`.

A workload that declares a network of its own may declare what that
network needs beyond its address (`host_process::net`): TUN or TAP devices,
routes through them, and translation of the traffic it routes as it leaves
through the uplink. The provider realizes them in the workload's own
network namespace before the workload starts: the device made and owned by
the workload's uid 0, which attaches to it through the host's
`/dev/net/tun` bound into its `/dev`; the routes installed and forwarding
on; the translation one `nf_tables` table (`ip fluxor`). The workload holds
no capability for any of it, so an image never needs `CAP_NET_ADMIN`,
`CAP_NET_RAW` or `CAP_MKNOD` to set up a tunnel.
