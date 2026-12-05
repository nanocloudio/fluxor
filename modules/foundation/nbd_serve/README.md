# nbd_serve — a `storage.block` source published over NBD

`nbd_serve` consumes the `storage.block` v1 source wired to its `blocks`
input and serves it to an NBD client over a `net_proto` stream. `nbd-client`
attaches the export as `/dev/nbdN`, so a kernel filesystem, `fsck` or SQLite
runs on the source unchanged. Stacked over `crypt_block` it publishes the
decrypted device; over a Loam volume provider, the remote volume.

## Trust

NBD authenticates nothing: whoever reaches the stream reads and writes the
device, and an export name is at most a secret the client must know. The
module therefore speaks its stream to a `tls` server instance that requires
a client certificate (`mode: 1`, `verify_peer: 1`, the CA under `trust`),
and the node network to that instance: `net -> tls.cipher_in`,
`tls.cipher_out -> net`, `tls.clear_out -> nbd.net_in`, `nbd.net_out ->
tls.clear_in`. The composer refuses a graph that wires the network to the
export directly, or through a `tls` that does not verify its client. The
TLS session is the transport from the first byte (the NBD `STARTTLS` option
is answered `ERR_UNSUP`), so a client whose NBD tool speaks only plain TCP
reaches the export through a TLS tunnel on its own host; a worked graph and
the client side are in each process host's docs under
[docs/hosts/](../../../docs/hosts/). Then, as root on the client host:

```sh
nbd-client -N '' -b 512 127.0.0.1 10809 /dev/nbd0   # through the local tunnel
```

`-b` must be the source's logical block size (the handshake reports it to a
client that asks with `NBD_INFO_BLOCK_SIZE`).

## Parameters

| Tag | Name | Default | Meaning |
| --- | --- | --- | --- |
| 1 | `port` | 10809 | TCP port, bound through the `tls` instance below the module |
| 2 | `export` | empty | Export name a client must ask for (`LIST` then names nothing); empty accepts any name and lists the one export |
| 3 | `read_only` | 0 | 1 publishes the export read-only whatever the source supports |
| 4 | `queue_depth` | 8 | Chunks in flight to a pipelining source, at most `MAX_SLOTS` (8) and the source's own depth |
| 5 | `max_request` | 32 MiB | Largest read or write accepted, rounded down to the block size |
| 6 | `idle_timeout_s` | 0 | A client in transmission that sends nothing this long is closed in order; 0 never (an idle mounted device sends nothing). The handshake has its own deadline, `HANDSHAKE_DEADLINE_MS` (10 s) |

## Ports

| Port | Direction | Carries |
| --- | --- | --- |
| `blocks` | input | the `storage.block` source, called through the wired channel |
| `net_in` | input | `net_proto` events from the transport |
| `net_out` | output | `net_proto` commands to the transport |

## Handshake

Fixed newstyle, `NO_ZEROES` offered. Options: `EXPORT_NAME`, `GO`, `INFO`,
`LIST`, `ABORT`; anything else is answered `ERR_UNSUP` and haggling
continues. `LIST` names the export only when no name is required. `GO`/`INFO` answer `NBD_INFO_EXPORT` and, when asked,
`NBD_INFO_BLOCK_SIZE` (minimum = the source's logical block size, preferred
4 KiB or the block size, maximum = `max_request`). Replies are simple replies;
structured replies are not offered.

The export's size is `CAPS` block count × logical block size. The module
does not listen until `CAPS` answers. Transmission flags follow the source:

| Flag | When |
| --- | --- |
| `READ_ONLY` | `read_only` is set, or the source lacks `F_WRITE` |
| `SEND_FLUSH` | the source has a volatile cache (`F_FLUSH`) |
| `SEND_FUA` | writable, and the source has `F_FUA` or `F_FLUSH` |
| `SEND_TRIM` | writable, and the source has `F_DISCARD` |

## Transmission

- `READ`, `WRITE`, `TRIM` become `READ`, `WRITE`, `DISCARD` requests of at
  most one slot (16 KiB, or the source's `max_blocks` if smaller; `TRIM`
  chunks are `max_blocks`, up to 1 GiB). A larger request streams through the pool.
- The source is driven with `SUBMIT`/`REAP` when it reports `F_ASYNC`, up to
  the queue depth, and with `EXEC` otherwise. `RETRY` from either is
  retried on a later step.
- Replies leave in the order requests finish, each with its handle.
- `FLUSH` is answered after the source's `FLUSH` completes. It covers every
  write already answered, which is what NBD asks.
- `FUA` passes through as `F_FUA` when the source has it. Otherwise the
  write is followed by a `FLUSH` submitted after the write was reaped, and
  answered after that. A source without a volatile cache needs neither.
- A read is answered once all its chunks are in, with the source's error if
  one failed. A read larger than the free pool streams instead, and a chunk
  that fails after its header went out closes the connection — a simple
  reply cannot retract a success.
- Errors (a source's answer → the NBD error code): `DENIED`/`READ_ONLY`
  → `NBD_EPERM`; `NO_MEMORY` → `NBD_ENOMEM`; `INVALID` → `NBD_EINVAL`;
  `NO_SPACE` → `NBD_ENOSPC`; `OVERFLOW` → `NBD_EOVERFLOW`;
  `UNKNOWN_OP`/`WRONG_MODE` → `NBD_ENOTSUP`; everything else, `IO_FAILED`
  included → `NBD_EIO`.
  Unaligned or zero-length requests, reads past the end, requests above
  `max_request`, `TRIM` without discard and unknown commands → `NBD_EINVAL`;
  writes or trims past the end → `NBD_ENOSPC`; writes and trims on a
  read-only export → `NBD_EPERM`. A refused write's payload is drained, never buffered.
- `DISC`: requests already received are answered, then the connection
  closes.

## Connections

One client at a time: a second connection is closed as it arrives, so the
export has one writer. A client that has not finished the handshake
`HANDSHAKE_DEADLINE_MS` after connecting is dropped, so a silent connection
cannot hold the seat; one in transmission is closed after `idle_timeout_s`
of silence when the graph sets it. When the client goes, or the stream
becomes unusable, nothing more is sent; the module reaps every request
still with the source — which holds the module's buffers until then — and
only then closes the connection and accepts the next client.

## NBD and ublk

NBD is the transport; a block frontend in the client's kernel that consumed
the same `storage.block` records would replace only the transport. Each
host's frontends are in its docs under [docs/hosts/](../../../docs/hosts/).

## Limits

Registered in [limit_register.md](../../../docs/architecture/limit_register.md): `MAX_SLOTS` (8),
`SLOT_SIZE` (16 KiB), `MAX_REQUESTS` (16), `MAX_REQUEST_BYTES` (32 MiB),
`EXPORT_NAME_CAP`, `OPT_BUF_SIZE`, `OUT_DATA_MAX`, `HANDSHAKE_DEADLINE_MS`,
and the per-step frame and reap budgets. The pool and frame buffers are module state (about 140 KiB),
admitted at compose time.
