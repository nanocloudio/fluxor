# sd Module

An SD card over SPI, served as a sector stream and a `storage.block` source.

Detailed design notes are in [DESIGN.md](./DESIGN.md).

## Files

- `manifest.toml`
- `mod.rs`

## Interface

| Port | Direction | Content type | |
|---|---|---|---|
| `blocks` | output | `OctetStream` | required, serves `storage.block` |

Builds for: `rp2350`. [manifest.toml](manifest.toml) is the declaration.

## Parameters

- `spi_bus` (u8, default 0).
- `cs_pin` (u8, default 5): chip select.
- `start_block` (u32, default 0): the stream's first block.
- `block_count` (u32, default 0): blocks the stream reads before it ends; 0
  never ends it.

## Block source

`blocks` carries two things:

- a sector stream from `start_block`, restarted at a consumer's LBA by
  `storage.block` `READ_STREAM` (the stream runs on sequentially from there);
- `storage.block`: `CAPS` and one-block `READ` and `WRITE` requests through
  `SUBMIT` / `REAP`. Capacity and the device id come from the card's CSD
  register.

`CAPS` reports `F_ASYNC | F_WRITE | F_FUA | F_WRITE_COPIES`, queue depth 1,
`max_blocks` 1 — and not `F_READ_STREAM`: a filesystem reads a writable
source that offers it through its stream, and the stream does not bound a
request's `nblocks` (it runs on until restarted), so this card is read
through requests. `SUBMIT` answers `RETRY` while the card is attaching or the
one slot is taken, and `INVALID` for a refused request (a range past the card,
a buffer that does not cover the block, or a block the card cannot address).
A queued request runs as soon as the stream's block in flight finishes, ahead
of the stream's next block, and advances one bounded poll per step.

- **A read** runs on the stream's own read machine. The block is copied to
  the caller's buffer only when it arrives whole; a failed read completes
  with `IO_FAILED`.
- **A write** is copied at `SUBMIT`, so the caller's buffer is free when it
  returns. It runs `CMD24`, sends the block, reads the card's data response
  and waits out the busy line (at most 500 ms, the SD limit). In SPI mode the
  card keeps no write cache (its cache stays off unless CMD48/49 enable it,
  which this driver never does), so a completed write is on the card: it
  carries a `LocalDurable` fence, and `FUA` and `FLUSH` cost nothing. A
  rejected block or a busy line held past the limit completes with `IO_FAILED` and
  no fence.

`EXEC` is not served and answers `UNKNOWN_OP`. It must finish inside the call,
and a card transfer takes as long as the card takes, so serving it would hold
a scheduler step for that long; the contract gives `EXEC` no retryable
answer. A consumer reads this source through `SUBMIT` / `REAP`.

When the stream has read its `block_count` blocks (non-zero), `blocks`
reports end-of-stream (`POLL_HUP`) and the module keeps running, so `CAPS`,
`SUBMIT` and `REAP` are still served. A `READ_STREAM` past the end is not honoured.

## Addressing

The card's read and write commands take a 32-bit argument: a block number on a
block-addressed card (SDHC/SDXC, 2 TiB at most) and a byte offset on a
byte-addressed one (SDSC, 2 GiB at most). The address is computed in 64 bits
and a request whose argument would not fit in 32 is refused with `INVALID`
rather than wrapped onto another block; the stream stops with a read error
at such a block. `CAPS` reports the card's real block count, so a request
past it is refused before it reaches the card.
