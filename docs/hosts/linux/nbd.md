# nbd_serve on a Linux host

[`nbd_serve`](../../../modules/foundation/nbd_serve/README.md) publishes a
`storage.block` source over NBD. On a Linux host the node network is
`linux_net` (host sockets), and the Linux NBD client attaches the export as
`/dev/nbdN`, so a kernel filesystem, `fsck` or SQLite runs on the source
unchanged.

```yaml
target: linux

platform:
  net: {}

modules:
  - name: disk
    type: file_block
    params:
      path: /var/lib/fluxor/disk.img
      blocks: 262144
  - name: nbd
    type: nbd_serve
    params:
      port: 10809

wiring:
  - from: disk.blocks
    to: nbd.blocks
  - from: linux_net.net_out
    to: nbd.net_in
  - from: nbd.net_out
    to: linux_net.net_in
```

`platform.net` brings `linux_net`, which listens on every interface; the graph
wires `nbd.net_in` / `nbd.net_out` to it. Then, as
root on the client host, attach it as the module's README shows.

## ublk

ublk is the intended Linux frontend and NBD the fallback and bring-up
oracle. On the reference Pi 5 host the ublk gate is closed: kernel
6.18.33+rpt-rpi-2712 is built without `CONFIG_BLK_DEV_UBLK` (no `ublk_drv`,
no `/dev/ublk-control`), while `nbd.ko` is available and io_uring is enabled.
A ublk frontend would consume the same `storage.block` records and replace
only the transport.
