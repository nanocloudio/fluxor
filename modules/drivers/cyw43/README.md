# cyw43 Module

Driver for the CYW43439 WiFi chip (Pico W, Pico 2 W) over gSPI on a PIO
instance. It loads the chip's firmware and CLM from the module's `.rodata`,
registers a network interface, passes Ethernet frames on `frames_tx` /
`frames_rx`, and takes `connect` / `disconnect` / `scan` commands on
`wifi_ctrl`.

## Files

- `manifest.toml`
- `mod.rs`
- `constants.rs`
- `gspi.rs`
- `wifi_ops.rs`

## Interface

| Port | Direction | Content type | |
|---|---|---|---|
| `frames_tx` | input | `EthernetFrame` |  |
| `led` | input | `FmpMessage` |  |
| `hci_tx` | input | `HciMessage` |  |
| `frames_rx` | output | `EthernetFrame` | required |
| `scan_text` | output | `OctetStream` |  |
| `scan_data` | output | `OctetStream` |  |
| `status` | output | `OctetStream` |  |
| `hci_rx` | output | `HciMessage` |  |
| `netif_state` | output | `FmpMessage` |  |
| `wifi_ctrl` | ctrl_input | `FmpMessage` |  |

Builds for: `rp2040`, `rp2350`. [manifest.toml](manifest.toml) is the declaration.

## Parameters

- `pio_idx` (enum `pio0`, `pio1`, `pio2`; default `pio1`): PIO instance.
- `dio_pin` (u8, default 24): gSPI data pin.
- `clk_pin` (u8, default 29): gSPI clock pin.
- `cs_pin` (u8, default 25): chip select.
- `pwr_pin` (u8, default 23): power control.

## Behaviour

- **Bus turns.** One gSPI transaction a step. Every F2/F3 read ends with the
  chip's status word, which is taken as the current status, so back-to-back
  packets are read without a status transaction between them. A frame to send
  waits while packets are pending, but takes the bus after `TX_TURN_AFTER_RX`
  reads since the last frame sent, so a flood of received packets cannot hold
  acknowledgements, ARP replies or lease renewals in the channel. A frame is
  read from `frames_tx` straight into the transaction buffer behind its SDPCM
  and BDC headers: one copy, then the DMA.
- **Unreadable packets.** The transaction buffers take every length the status
  word can name. A packet whose read cannot start is terminated on the chip
  (`SPI_FRAME_CONTROL`, read-frame terminate) and counted (`rx_aborted`), so
  it is not advertised again on every status word with everything behind it;
  the bring-up read of the MAC applies the same discard under its retry bound.
- **Link state.** `WLC_E_LINK` carries the link up or lost in its flags; a
  lost link, a deauth or a failed handshake (`WLC_E_PSK_SUP`) takes the
  interface down or retries the attempt. `connected` is declared once both
  the link is up and the supplicant reports the keys installed
  (`WLC_SUP_KEYED`), as the vendor driver does.
- **Association Comeback.** An AP's comeback time (Timeout Interval IE) is
  honoured up to `COMEBACK_MAX_MS` plus `COMEBACK_MARGIN_MS`; an attempt makes
  at most `ASSOC_RETRY_MAX` association tries; a new `connect` /
  `disconnect` / `scan` command pre-empts a comeback wait rather than queueing
  behind it.
- **CDC answers.** A CDC command's answer is matched on its CDC id. The
  connect sequence waits `IOCTL_BARRIER_MS` for the answer to its last
  security command, and a scan `SCAN_COLLECT_MS` for the end-of-scan event;
  past either the op fails and the control channel is read again.

The chosen limits are rows in
[docs/architecture/limit_register.md](../../../docs/architecture/limit_register.md).
