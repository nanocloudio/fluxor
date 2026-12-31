# fluxor-host-lane: the host lane's Linux binding

The host lane is a Fluxor contract (`fluxor_contracts::host_lane`, stated in
`docs/architecture/host_lane.md`). This crate is how Linux provides each of
its terms; another host provides the same terms with its own mechanisms.

| Contract term | Linux binding |
|---|---|
| Control channel | `socketpair(AF_UNIX, SOCK_SEQPACKET)`; the provider's end is descriptor 3, named by `FLUXOR_LANE_FD=3`; end of file is the lane closing (`control.rs`). A provider that leaves the runtime no room to send for a second has its lane closed |
| Handle passing | `SCM_RIGHTS` descriptors on the message they belong to, received close-on-exec |
| Open set | the runtime's own descriptor of each socket an item is kept by, from the provider's `KEEP` (`open_set.rs`): `HELD_MAX` (1024) at most over all its lanes, and no more than half its `RLIMIT_NOFILE`; copies go to the next provider with `RESUME`. It closes one without lingering, whatever `SO_LINGER` its provider set |
| Ring | a `memfd` of `HEADER + capacity` bytes, mapped `MAP_SHARED` by both processes (`ring.rs`) |
| Sealing | `F_SEAL_SHRINK \| F_SEAL_GROW \| F_SEAL_SEAL` before the descriptor is sent; the receiver reads the seals and the size with `fcntl`/`fstat` before it maps it |
| Doorbell | the `RING`/`LANE_RING` packet on the control socket, which each side polls (`ppoll`) beside its own work (a handler's `Wake` descriptor) |
| Spawner | `fluxor-linux` opens `/proc/self/exe`, copies it into a sealed `memfd` and re-executes that copy as `fluxor-spawner --spawner <runtime pid> …` before it parses anything, with one connected `SOCK_SEQPACKET` end at descriptor 3 (`spawner.rs`, `src/platform/linux/spawner.rs`) |
| Session | the spawner checks its descriptor 3 is a connected `SOCK_SEQPACKET` socket whose `SO_PEERCRED` pid is its parent's, sets `PR_SET_PDEATHSIG(SIGKILL)` and re-checks its parent, and ignores `SIGINT`, `SIGTERM`, `SIGQUIT`, `SIGHUP`, `SIGTSTP`; the runtime polls the channel for hangup on a thread of its own and exits when it hangs up |
| Record | from the node image the spawner read (`--image`, admitted under the binary's signing root), keyed by the SHA-256 of each `FXHP` record; environment names, terminal and secret by runtime name (`spawner::binding`); told words from the command line (`--state-dir`, `--instance`, `--run-dir`, `--tunable-dir`, `--net-policy-dryrun`, beside `--plan`, after `--`; the volume provider's `--mount-root`, made by the spawner when absent and so never the provider's, its `--volume-root`s and the spawner's mount namespace `<dev>:<ino>`) |
| Execution | the spawner opens the binary with `openat2(RESOLVE_BENEATH \| RESOLVE_NO_SYMLINKS)` under `--provider-dir` (the runtime's own directory by default), copies it into a `memfd` while it is hashed, seals it `F_SEAL_WRITE\|SHRINK\|GROW\|SEAL`, and `execveat`s that copy (`spawn.rs`) |
| Lifetime | `PR_SET_PDEATHSIG(SIGKILL)` in the child toward the spawner, which dies with the runtime; `STOP`, 500 ms, then the spawner's `SIGKILL` (`runtime.rs`) |
| Child | a number the spawner issues; it signals the process it has not yet reaped (its `pidfd` watched for the exit), so a child id never names a recycled pid |
| Privilege | the spawner grants what the implementation record names (`[host_provider] privileges`); `NETWORK_ADMIN` = `CAP_NET_ADMIN`, `RAW_FRAMES` = `CAP_NET_RAW`, `LOW_PORTS` = `CAP_NET_BIND_SERVICE`, `INPUT` = group `input`, `DISPLAY` = groups `video`, `render`, `AUDIO` = group `audio`, `MOUNT` = `CAP_SYS_ADMIN`, `FILE_AUTHORITY` = `CAP_DAC_OVERRIDE`, `CAP_FOWNER`, `CAP_CHOWN`, `CAP_FSETID`, `ISOLATE` = `CAP_SYS_ADMIN`, `CAP_SYS_CHROOT`, `CAP_KILL`, `CAP_SETPCAP`, `IDENTITY` = `CAP_SETUID`, `CAP_SETGID` (a group the host lacks is skipped); the bounding set is cut, the granted capabilities are made ambient, `no_new_privs` is set and a root spawner locks `SECBIT_NOROOT` (`privilege.rs`) |
| Identity | a spawner that is the host's root (uid 0 mapped to uid 0) runs providers as `--provider-user` (default user `fluxor-provider`) and secret holders as `--secret-provider-user` (default `fluxor-secret`, never the same uid): `PR_SET_KEEPCAPS` across `setgroups`, `setresgid`, `setresuid`, then the capabilities raised ambient; none named and no such user, and the spawn is refused. A spawner that is not the host's root (an ordinary user, or uid 0 of a user namespace mapped to one) runs them as itself with its own groups. A secret holder is executed from a copy mode `0111`, unreadable to it, so the exec is non-dumpable, and it sets `PR_SET_DUMPABLE(0)` itself (`provider::hold_secret`) |
| Runtime | once its spawner is started and its command line parsed, still one thread, `fluxor-linux` finds the host's root key (`fluxor-host-root`), keeps only the environment it reads itself (the value of every other variable overwritten in place) and calls `privilege::drop_all`: securebits `NOROOT`, `NO_SETUID_FIXUP`, `NO_CAP_AMBIENT_RAISE` set and `KEEP_CAPS` off, all locked, and the bounding set emptied (with `CAP_SETPCAP`), the ambient set cleared, `setgroups([gid])`, `setresgid`, `setresuid` to `--service-user` (root default user `fluxor`; started as uid 0 with none, or naming uid 0 or the providers' user, it refuses to run), every capability set cleared, `no_new_privs`, then all of it read back and uid 0 shown out of reach. Started as another user it keeps that identity |
| Confinement | a process the node starts for a workload or as a node command (`confine.rs`): `no_new_privs`, the bounding set cut where the confiner holds `CAP_SETPCAP`, the capability sets the plan grants (a node command's all empty: `plan_empty`) and the default seccomp filter, aarch64 only; the node commands and the host-process sandboxes share it |
| Link | for a pair of records the image declares (`link=<module>` in a record's argument, or two records that name each other's `instance=` in their `peers=`), each provider's link channel from the spawner at descriptor 4, named by `FLUXOR_LINK_FD=4`; at each start of either while the other runs the spawner makes a fresh `SOCK_SEQPACKET` link pair and hands one end to each over their link channels (`PEER`, which says the peer's place in the record's list), so a provider that starts again is linked again; handles are `SCM_RIGHTS` descriptors (`link.rs`) |
| Owner's network handle | a `NETLINK_ROUTE` socket the workload provider's single-threaded helper opens after entering the owner's user and network namespaces (`setns` through its init's pid descriptor), so it administers that network alone; it crosses the link, never the runtime. The process identifier is the host pid of the owner's init |
| Control group | the workload provider's subtree, `<--cgroup-root>/workloads`, made by the spawner with the controllers enabled and handed to the provider's identity by the delegation files (the directory, `cgroup.procs`, `cgroup.subtree_control`, `cgroup.threads`); the provider is started in its `provider` leaf inside it, so its workloads' groups beside that leaf share an ancestor whose `cgroup.procs` it owns |
| Terminal | a provider that serves the run's terminal inherits stdin and stdout and stays in the runtime's process group |
| Clock | `CLOCK_MONOTONIC`, from the origin the runtime tells the provider |

## The volume provider

`fluxor-provider-volume` (`hosts/linux/volume`) serves `host_mount`, the
volumes' files as `fs`, and workload roots as `host_tree`, under `MOUNT`
and `FILE_AUTHORITY`:

- **Mount namespace.** It shares the runtime's mount namespace and its
  propagation: the spawner starts it in the namespace it shares with the
  runtime and tells it that namespace's identity (`mount_ns`), and a
  provider that finds itself in another refuses to serve. A mount it makes
  is one the runtime and its workloads see; it never changes propagation.
- **Mounting.** Beneath the mount root alone, `nodev,nosuid`, from a block
  device; a network block device, or a device stacked on one
  (`/sys/dev/block/<maj>:<min>/slaves`), is refused unless the image's
  record names it in `node_volumes`, since this node serves such devices
  itself. `mount(2)` and `umount2(2)` run on threads of their own.
- **Devices.** `NBD_ATTACH`/`NBD_DETACH` (`nbd-client` toward this node's
  loopback export, declared node volumes only), `FLUSH` (`blockdev
  --flushbufs`), `MKFS` (`mkfs -t ext2|ext3|ext4|xfs`, no discard, never
  over a signature), `FSCK` (`fsck -p`) and `PROBE` (`blkid -p`) are typed
  ops whose arguments the provider builds itself, run with an empty
  environment but `PATH=/usr/sbin:/usr/bin:/sbin:/bin` and no standard
  streams, keeping `CAP_SYS_ADMIN` (ambient) for the NBD ioctls; the
  capability-free runtime runs none of them.
- **Files.** Absolute paths beneath a volume root alone, resolved from a
  descriptor of the root with `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS
  | RESOLVE_NO_MAGICLINKS)`, on a thread that keeps only `FILE_AUTHORITY`'s
  capabilities (capabilities are per thread) and restricts itself with a
  Landlock ruleset of the roots (no executing, no device nodes). A kernel
  without Landlock leaves `openat2` alone, said once in the log.
- **Trees.** `host_tree` beneath the tree root alone (`--tree-root`,
  default `/var/lib/fluxor/trees`, disjoint from the mount root and every
  volume root, so neither `fs` nor `host_mount` reaches a tree): a build is
  made in `.<name>.build` and renamed onto `<name>` at `COMMIT` after a
  `syncfs`; directories on the way to an entry resolve with
  `openat2(RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV)` from
  the build, an entry's own name is never followed; on-disk owners are the
  entries' own ids, below 65,536. On a thread that keeps `FILE_AUTHORITY`'s
  capabilities, Landlock-confined to the tree root. Whatever leaves a tree is
  renamed to a `.<name>.trash-*` name and removed by one trash thread; the
  leftovers of a crash are queued at start.
- **Ownership.** The mount root is the spawner's (root's on a root node):
  the provider never makes it. Only a mounted filesystem's own root is the
  serving identity's to write, through `FILE_AUTHORITY`.

## Packaging

A node that runs the volume provider provides: the user `fluxor-provider`
(the provider identity), the mount root (`/var/lib/fluxor/mounts` by
default, or `--mount-root`) owned by root, mode 0755, or left for the
spawner to make; the tree root (`/var/lib/fluxor/trees`, or `--tree-root`)
owned by the provider identity, no access for others, on a filesystem
mounted `nosuid` (its trees hold setuid files owned by ids 0..65,535), or
left for the spawner to make; any `--volume-root` the operator names, existing; the
`nbd` module loaded and `nbd-client`, `blkid`, `mkfs.ext4`/`mkfs.xfs`, `fsck` and `blockdev` installed where node volumes are served, with the image's
`linux_volume` naming those devices in `node_volumes`; and Landlock enabled
in the kernel (`lsm=…,landlock`) for its second wall.

## The workload provider

`fluxor-provider-workload` (`hosts/linux/workload`) runs workloads as host
processes under `ISOLATE` and `IDENTITY`:

- **Policy.** From the spawner: `source_root` (`--workload-source-root`,
  default the mount root and the volume roots), `ids` (`--workload-ids
  <start>:<count>`, default on a root node the provider user's
  `/etc/subuid` range, cut to whole slices of 65536), `null_sandboxes`
  (`--allow-null-sandboxes`), `cap_ceiling` (`--workload-cap-ceiling`,
  capability names or numbers) and `cgroup` (beneath `--cgroup-root`).
  Every CREATE is checked against it; refusals are `DENIED`.
- **User namespaces.** An isolated workload's namespace is made by a
  helper child (`unshare(CLONE_NEWUSER)`), its maps `0 <base> 65536`
  written by the provider, `base` its sandbox slot's slice. Its root and
  each volume are cloned (`open_tree`, beneath their source root through
  no symbolic link) and mounted mapped (`mount_setattr(MOUNT_ATTR_IDMAP)`)
  in the provider's mount namespace, detached; the intermediate `setns`es
  into the user namespace and unshares mount, pid, UTS, IPC (and network)
  there; the init attaches the root over its path, becomes the namespace's
  uid 0, makes `/dev` (tmpfs, devpts, the host's device nodes bound in),
  moves the volumes in, mounts `/proc`, and pivots by descriptor. Support
  is probed on the actual mount: a filesystem that refuses an id-mapped
  mount refuses the workload (`EOPNOTSUPP`, the log naming it).
- **Ownership of the roots.** The provider resolves sources as its own
  identity, holding no `CAP_DAC_*`: a source root must be traversable by
  it (owned by the provider identity, mode 0700, or by root with search
  permission for it).
- **Sessions.** Records on its lanes (`host_process::session`); a command
  has pipes, a terminal a pseudo-terminal, each joined to the workload by
  `setns` through its init's pid descriptor (its user namespace, mount,
  UTS, IPC, pid and, when it has one of its own, network) and its control
  group.
- **Restart sweep.** Each `sandbox-<slot>` group a previous start left is
  killed (`cgroup.kill`) and removed before it serves; a slot is reused
  only once its group is gone.

## Packaging (the workload provider)

A node that runs the workload provider provides: an id range for it
(`--workload-ids`, or a `/etc/subuid` entry for the provider user, at
least 65536 ids, one slice per sandbox; `make node-users` gives
`fluxor-provider` 64 slices, ids 2000000-6194303); source roots it can traverse; for limits and PAUSE a
`--cgroup-root` with cgroup v2 and the `cpu`, `memory` and `pids`
controllers delegated to it; and a node `/proc` that is fully visible (a
node running under a masked `/proc` cannot mount one in a user
namespace).

