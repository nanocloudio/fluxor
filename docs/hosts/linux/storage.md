# Storage on a Linux host

This page states how the Linux host serves the storage surfaces of
[the storage capability surface](../../architecture/storage_capability_surface.md):
its filesystem provider, the durability its fences mean, and how a source is
published to the Linux kernel.

## The host filesystem provider

The node's `file.data` is `src/platform/linux/providers.rs`
(`linux_fs_dispatch`): libc-backed random-access file I/O on the host's
files, registered node-only (`provider::register_node_only`), so a caller
acting with an authority of its own is answered `DENIED` however it reaches
it — by class byte or a `platform` bind. It is also the `platform` volume
of `owner_fs` (a host path) and the `fs` beneath `fs_namespace`,
`file_object` and `fs_object` when a graph composes them over the host
filesystem.

It records a per-handle `Fence` on every successful op: durability-achieving
ops (`FSYNC`, durable `PREALLOCATE`, and an `FSYNC_POLL` that answers 0 with
nothing written since its submit) record
`Fence::LocalDurable { device_id: LINUX_FS_DEVICE_ID }`; every other op
(`READ` / `WRITE` / `SEEK` / `STAT` / `OPEN` / `OPENDIR` / `READDIR`)
records `Fence::Volatile`.

Byte durability is `fsync(2)` on the file descriptor. `FSYNC` and
`PREALLOCATE` call it inside the call, which holds every module of the node
until the device answers. `FSYNC_SUBMIT` queues it to threads of the
provider's own (`src/platform/linux/flush.rs`, `FLUSH_THREADS` of them,
started by the first submit), and `FSYNC_POLL` answers `IN_PROGRESS` until
it ends, which wakes the module that polled. `WRITE_ASYNC` is `WRITE`: both
copy the bytes to the page cache.

- An open file has one `fsync(2)` under way at most. Linux reports a
  write-back error once per open file, so of two that overlap one could
  answer 0 for bytes that were lost.
- A submit is covered only by an `fsync(2)` that begins after it. Every
  submit made while one runs is covered by the next.
- A failure stays with the open file until `CLOSE`. Every ticket not
  already durable, and every later `FSYNC`, `FSYNC_SUBMIT` and
  `PREALLOCATE`, answers `NO_SPACE` (a full disk) or `IO_FAILED`.
  Linux may drop the pages it could not write, so a second `fsync(2)`
  answering 0 would prove nothing. The caller opens the file again, writes
  everything since its last good fence, and fences that.
- `CLOSE` never waits. An `fsync(2)` under way keeps the descriptor until it
  ends, and then wakes nobody.

Name durability is `fsync(2)` on the parent directory (`FSYNC_NAME`) or, for
`RENAME`, `rename(2)` followed by an fsync of the destination parent and, when
it differs, the source parent. `RENAME` replaces an existing destination
atomically. Achieved fence: `LocalDurable`.

A node graph that admits workloads with storage roots `owner_fs` in a host
directory:

```yaml
  - name: owner_fs
    root: /owners          # a host directory such as /var/lib/nanocloud.io/owners
```

## Volumes: the volume provider's `fs` and device tools

The volume provider (`fluxor-provider-volume`, the host provider that
realises `linux_volume`) serves `fs` over the volume roots
(`fluxor-linux --volume-root`, default the mount root). A path is resolved
beneath its root with `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS |
RESOLVE_NO_MAGICLINKS)`. A path outside every root, or one with a `..`
component, is `DENIED`.

The provider follows a symbolic link only when no workload could have made
it. Those are a projection's own links (`host_mount` `PROJECT`: each name a
link through `..data` to a `..<timestamp>` directory, swapped by one
rename). A link is followed when all of these hold:

- the link and the directory holding it are owned by the provider's uid,
  which no workload runs as or maps;
- that directory has no group or other write bit;
- the target is relative and stays inside that directory: no `..`
  component and no leading `/`;
- it is one of at most 8 links in the path.

So a projection is read at `<dir>/<name>`, and one open file is one
projection's whole, whatever swaps in after. Any other link, on the way or
at the end, is `DENIED`. That includes a link that stays beneath the root:
the root holds every workload's volumes, and a link planted in one must not
reach another's files.

A name operation (`UNLINK`, `MKDIR`, `RMDIR`, `LINK`, `RENAME`, `READLINK`)
resolves the parent that way and acts on the last name itself, never what
it links to.

`host_mount`'s own directory operations (mount points, `PROJECT`,
`REMOVE_TREE`, `GROUP_TREE`, `MKDIR_MODE`) follow no link at all.

A call crosses the provider's host lane and waits 2 ms for its answer. Past
that it answers `RETRY`, and the identical call collects the answer on a
later step:

- `RETRY` also answers a call that was not started: the module's last call
  is still out, or the lane has no room. `BUSY` is always the provider's own
  answer, a failure of that call.
- A workload's call passes through `owner_fs`, but waits on that module's
  own calls only. Two modules making the same call each get an answer of
  their own.
- A module that gives up a call it was told to `RETRY` may have had it carried
  out. A module that gives up a `READ` or `WRITE` seeks before it goes on.
  Until the lane drops the call (1 s after it was last asked), the module's
  other calls answer `RETRY`.
- `CLOSE` answers at once and always releases the file, however busy the
  lane is.

The device ops (`NBD_ATTACH`, `NBD_DETACH`, `FLUSH`, `MKFS`, `FSCK`,
`SIGNATURE`) run host tools by their path in the tool directory
(`fluxor-linux --volume-tool-dir`, default `/usr/sbin`). The provider
checks it at start and refuses to serve otherwise; no flag waives the
check. It must be a directory only the provider's user namespace's root
may change: owned by uid 0 as the provider sees it, writable by neither
its group nor others, and every directory above it the same or, in a user
namespace, owned by a user the namespace does not map. Each tool is
checked the same way before it runs (a regular file, owned by that root,
writable by neither group nor others). In a user namespace (`unshare -U`)
the host's `/usr/sbin` is owned by a user the namespace does not map, so
the provider refuses it ("owned by an unmapped user"): a node run that way
names a tool directory of its own, as
[the runtime page](runtime.md#inside-a-user-namespace-already) describes. A `user` node with a node namespace names none and runs no device op ([privilege modes](runtime.md#privilege-modes)).

## Workload roots: `host_tree` and `image_unpack`

A host-process workload's root is a tree the volume provider builds under
its tree root (`fluxor-linux --tree-root`, default `/var/lib/fluxor/trees`,
apart from the mount root and every volume root, owned by the provider
identity with no access for others), through the `host_tree` contract
(`crates/fluxor-abi/src/platform/linux/host_tree.rs`): each entry with its
owner, group and mode — setuid, setgid and sticky kept, ids below 65,536,
written unshifted because the workload provider mounts the root mapped
through the sandbox's user namespace — symbolic and hard links and FIFOs;
directories on the way resolved inside the tree as its root resolves them,
no entry's own name ever followed; the build made in `.<name>.build`,
`syncfs`ed and renamed onto `<name>` whole at `COMMIT`; whatever leaves a
tree renamed to a `.<name>.trash-*` name at once and removed by one thread.
Device nodes are never made: the root is mounted `nodev`, and the sandbox
binds its own `/dev`.

`image_unpack` (`modules/platform/linux/image_unpack`) drives it from an
image's cached layers: every blob read through `fs` and checked against its
SHA-256 before anything is written, gzip or plain tar streamed through the
SDK's readers (`fluxor_sdk::archive`), OCI whiteouts and opaque directories
applied layer by layer, the mount points a root needs made where the image
has none. Its requests and verdicts are
`crates/fluxor-abi/src/contracts/storage/image_unpack.rs`; its README states
the verdicts and what a caller does with each.

## Publishing a source to Linux

`nbd_serve` serves a `storage.block` source over NBD, and the Linux NBD
client attaches it as `/dev/nbdN`, so a kernel filesystem, `fsck` or SQLite
runs on the source unchanged. [nbd_serve on a Linux host](nbd.md) shows the
graph and the ublk frontend's status.
