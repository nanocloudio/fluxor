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
ops (`FSYNC`, durable `PREALLOCATE`) record
`Fence::LocalDurable { device_id: LINUX_FS_DEVICE_ID }`; every other op
(`READ` / `WRITE` / `SEEK` / `STAT` / `OPEN` / `OPENDIR` / `READDIR`)
records `Fence::Volatile`.

Byte durability is `fsync(2)` on the file descriptor. Name durability is
`fsync(2)` on the parent directory (`FSYNC_NAME`) or, for `RENAME`,
`rename(2)` followed by an fsync of the destination parent and, when it
differs, the source parent. `RENAME` replaces an existing destination
atomically. Achieved fence: `LocalDurable`.

A node graph that admits workloads with storage roots `owner_fs` in a host
directory:

```yaml
  - name: owner_fs
    root: /owners          # a host directory such as /var/lib/nanocloud.io/owners
```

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
