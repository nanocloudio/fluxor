# Provisioned params

One application image serves many boards. What makes one board itself — its
Wi-Fi network, the endpoints it dials, the authorities it trusts, a claim
token — is not built into the image: the graph names each such value by key,
and the board holds the values in its **provisioning record**.

## In a graph

A module param written `${provision:<key>}` takes its value on the board, at
boot:

```yaml
- name: tls_mqtt
  type: tls
  trust: ${provision:mqtt.ca}                 # PEM certificates
  verify_hostname: ${provision:mqtt.server_name}
```

A platform stack's param chain may end in a `provision:<key>` source. It
always resolves — to the reference — so it is the chain's last link. The
`net` stack's Wi-Fi params on `pico2w` and `picow` end so:

```toml
ssid     = "user:ssid|env:WIFI_SSID|host:wifi.ssid|provision:wifi.ssid"
password = "user:password|env:WIFI_PASSWORD|provision:wifi.psk"
```

A build given an SSID and password builds them in; a build given none takes
them from the board.

Keys are `[a-z0-9._-]{1,48}`. They are names, never module indexes, so a
record serves every graph whose keys it holds, whatever their module order: a
board is re-flashed with a rewired application and keeps its record.

## In the image

The builder packs each provisioned param as a **reference** in the module's
params TLV, under the reserved tag `0xEC`: the param's own tag, its kind, its
schema bounds, the key, and `<module>.<param>` for the log
(`fluxor_contracts::provision`). An integer, `str` or `str_chunked` param is
written out as its entries. A `tls`/`quic` `trust` or `cert_file` given as
`${provision:<key>}` takes PEM certificates and is written as their DER in
the extended entry a `${file:}` source is embedded as (tag 12 or 10); a
`key_file` is never provisioned, since a device key lives in the key vault.
A workload image cannot carry a reference, and a node refuses a workload add
whose params do (`0xEC` is a node tag): the record is the node's.

The image's required keys are its references. `fluxor inspect <image.uf2>`
(or a process host's `node.img`) lists them, each with the params that name
it.

## On the board

The kernel resolves a module's references while it merges the module's
params, immediately before the module is constructed, on the path the RP
parameter store's overrides take (`runtime_params`): the references are
written out from the record, then the stored overrides are merged over the
result. The merge happens in the platform's merge buffer
(`[kernel] config_buffer_kb`: 16 KiB on the RP2350, 8 KiB on the RP2040);
an 800-byte PEM CA resolves to some 550 bytes of DER.

A key the record lacks, or a value the param cannot take (not a number of
its width, outside the param's bounds, a plain string past 255 bytes, no PEM
certificate), leaves that module unconstructed. The kernel logs it once,

```text
[provision] missing mqtt.ca for tls_mqtt.trust
```

and the rest of the graph runs: the slot stays empty and is retired as a
terminated module is, so its readers see no producer, its producers no
reader, and no module waits on its readiness.

On an RP board the record is read through XIP from its own flash sector at
boot. The kernel never writes it. On a process host, `fluxor run --provision
<file>` gives the runtime the record (`--provision` on the runtime), so a
graph runs as a virtual board with a given record.

## The record

```text
[magic "FXPV" u32 LE][version u8 = 1][reserved u8 = 0][count u16 LE][body_len u32 LE]
count × [key_len u8][key][val_len u16 LE][value]
[CRC-32 of everything before it, u32 LE]
```

A key appears once; a value is UTF-8 (PEM for certificates). The record is at
most 4096 bytes. One that fails any check, its CRC included, is absent: every
provisioned module is then left unconstructed.

On an RP board it occupies the 4 KiB sector directly below the 16 KiB data
store (`flash_layout::GraphFlash::provision`; `network_boot.md` has the whole
partition). An application UF2 writes nothing at or past graph slot A — the
tool refuses to write one that would — so reflashing an application keeps the
record, the data store (the key vault) and the parameter store.

## `fluxor provision`

```text
fluxor provision (--target <board> | --image <app.uf2>)
                 [--values <file.json>]... [--set k=v]... [--set-file k=path]...
                 (-o <out> | --flash)
```

- `--values` takes a JSON document's `provision` object, a flat map of key to
  string; later files override earlier ones, and `--set`/`--set-file`
  override them all.
- `--set-file` reads a value from a file (a trailing newline dropped): a
  secret. Nothing the command prints names more of any value than its key,
  and the files it writes are readable by their owner alone.
- With `--image`, every key the image requires must be given or the command
  fails naming each missing one with the params it is for, and the output is
  one UF2 holding the image's blocks and the record's, so a first flash is a
  single copy. The board is the UF2's silicon at its default flash size;
  `--target` names a board with another.
- With `--target` alone the output is the record alone: a UF2 of the
  provisioning sector when `-o` ends in `.uf2` (re-provisioning a board: a
  new Wi-Fi password, say), otherwise the record's bytes, which `fluxor run
  --provision` takes.
- `--flash` writes the UF2 through `picotool` to a board attached in BOOTSEL.
