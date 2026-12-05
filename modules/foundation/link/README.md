# link Module

Link — bidirectional audio/control transport over UART.

## Files

- `manifest.toml`
- `mod.rs`
- `params_def.rs`

## Interface

| Port | Direction | Content type | |
|---|---|---|---|
| `audio_in` | input | `AudioSample` |  |
| `audio_out` | output | `AudioSample` |  |
| `ctrl_fwd` | output | `FmpMessage` |  |
| `control` | ctrl_input | `FmpMessage` |  |

Builds for: `rp2350`. [manifest.toml](manifest.toml) is the declaration.

## Parameters

- `uart_bus` (u8, default 0): UART bus.
- `baud` (u32, default 3000000).
- `block_size` (u16, default 512): samples per audio block, at most 512
  (`MAX_BLOCK_SAMPLES`); a larger or zero value refuses construction.
- `jitter_depth` (u8, default 3, clamped to 2–6): blocks of jitter buffer.
- `pipeline_latency` (u16, default 1024): samples TX runs ahead of the master.
- `mode` (u8, default 0): 0 = TX (audio from `audio_in` to the UART), 1 = RX
  (audio from the UART to `audio_out`), 2 = both. A value above 2 reads as 0.

The module declares `deferred_ready`: TX reports Ready once its UART is
configured, RX and bidirectional mode once the jitter buffer has filled.

## Wire

Frames cross the UART as `0x00 COBS(header, payload, CRC-16/CCITT-FALSE)
0x00`. The UART is driven through the `uart` contract's `io` form (bytes in
`data`, no `arg`, the count moved as the answer); a frame the UART takes
only part of is finished before another starts, so frames never interleave.
On receive, every delimiter in what a read handed over closes the frame
before it and the scan resumes from the bytes after it, so a read holding
the end of one frame and the start of the next, or several frames, loses
none of them.

An audio block comes from `audio_in` by mailbox or FIFO; either way it
leaves as one audio frame carrying exactly the block.

A control message is one FMP record read from `control` and one link frame
on the wire; on the far side it is one FMP record (6-byte header and
payload) written whole into `ctrl_fwd`. The two rings hold 256 bytes, so a
payload is at most 250 (`CTRL_PAYLOAD_MAX`); a record past it, or one the
`ctrl_fwd` ring has no room for, is dropped whole and counted
(`ctrl_tx_dropped`, `ctrl_fwd_dropped`) — the consumer never sees a header
without its payload. The frame carries the bytes that were read, no more.

The harness suite `link_frames` pins all of this against a mock UART.
