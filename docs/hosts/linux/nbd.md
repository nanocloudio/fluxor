# nbd_serve on a Linux host

[`nbd_serve`](../../../modules/foundation/nbd_serve/README.md) publishes a
`storage.block` source over NBD. On a Linux host the node network is
`linux_net` (host sockets), and the Linux NBD client attaches the export as
`/dev/nbdN`, so a kernel filesystem, `fsck` or SQLite runs on the source
unchanged.

NBD authenticates nothing, so the export is reached only through a `tls`
server that requires a client certificate: the network is wired to the
`tls` instance's cipher ports and its clear ports to `nbd`. The composer
refuses a graph that wires `linux_net` to `nbd` directly.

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
  # The export's door: a TLS server that admits only a client whose
  # certificate the CA under `trust` signed.
  - name: nbd_tls
    type: tls
    mode: 1
    verify_peer: 1
    trust: "${file:/etc/fluxor/nbd/ca.pem}"
    cert_file: "${file:/etc/fluxor/nbd/server_cert.der}"
    key_file: "${file:/etc/fluxor/nbd/server_key.der}"
  - name: nbd
    type: nbd_serve
    params:
      port: 10809

wiring:
  - from: disk.blocks
    to: nbd.blocks
  - from: linux_net.net_out
    to: nbd_tls.cipher_in
  - from: nbd_tls.cipher_out
    to: linux_net.net_in
  - from: nbd_tls.clear_out
    to: nbd.net_in
  - from: nbd.net_out
    to: nbd_tls.clear_in
```

`platform.net` brings `linux_net`, which listens on every interface. The TLS
session is the transport from the first byte — `nbd-client`'s own
`STARTTLS` is not spoken — so on the client host a local TLS tunnel holding
the client certificate fronts the plain NBD client, as root:

```sh
socat TCP-LISTEN:10809,bind=127.0.0.1,reuseaddr,fork \
  OPENSSL:<host>:10809,cert=client.pem,cafile=ca.pem &
nbd-client -N '' -b 512 127.0.0.1 10809 /dev/nbd0
```

## ublk

ublk is the intended Linux frontend and NBD the fallback and bring-up
oracle. On the reference Pi 5 host the ublk gate is closed: kernel
6.18.33+rpt-rpi-2712 is built without `CONFIG_BLK_DEV_UBLK` (no `ublk_drv`,
no `/dev/ublk-control`), while `nbd.ko` is available and io_uring is enabled.
A ublk frontend would consume the same `storage.block` records and replace
only the transport.
