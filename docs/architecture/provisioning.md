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

A param written as an object takes a **default**, the value it has on a
board whose record lacks the key:

```yaml
- name: resolver
  type: dns
  upstream_port: { provision: dns.upstream_port, default: 53 }
```

A param written `${provision:<key>}` has none: its key is **required**. An
object takes `provision`, `default` and `allow` and nothing else, and is one
param value wherever it is written: on the module entry, as here, or under
its `params:`. A `trust` or
`cert_file` param has no default, and neither has a `u16_array`.

An enum param's record value is one of its names. `allow` lists the names a
node's record may give it; without one it takes every name the module
declares. A default must be a name `allow` lists:

```yaml
- name: vault
  type: key_vault
  seal: { provision: vault.seal, allow: [none, hardware] }
```

A choice that weakens a node, such as keeping a vault's records unsealed,
belongs in each node's record. Give such a param no default, so a record
without the key leaves the module out.

Keys are `[a-z0-9._-]{1,48}`. They are names, never module indexes, so a
record serves every graph whose keys it holds, whatever their module order: a
board is re-flashed with a rewired application and keeps its record.

## In the image

The builder packs each provisioned param as a **reference** in the module's
params TLV, under the reserved tag `0xEC`: the param's own tag, its kind, its
schema bounds, the key, and `<module>.<param>` for the log
(`fluxor_contracts::provision`). An enum's reference also lists the names it
may take and their values, so the kernel turns a record's name into the
param's value with no enum table of its own. A reference with a default carries a flag,
and the param's default is packed as its ordinary entries after it. Every
param type can be provisioned, within the bound its module declares (a
type's ceiling when it declares none):

| Param type | The record's value | Written as |
|------------|--------------------|------------|
| `u8`, `u16`, `u32` | decimal or `0x` hex text | its entry |
| `enum` | one of the names its reference lists, exactly | its value, one byte |
| `str`, `str_chunked` | the bytes | its entry; a plain `str` is at most 255 bytes |
| `u16_array` | integers separated by commas or spaces, at most 127 | one entry |
| `blob` | the bytes | the blob's length, then its chunks, as the builder packs one |
| `trust`, `cert_file` (PEM) | PEM certificates | their DER in the extended entry a `${file:}` source is embedded as (tag 12 or 10) |

A `key_file` is never provisioned, since a device key lives in the key vault.
A workload image cannot carry a reference, and a node refuses a workload add
whose params do (`0xEC` is a node tag): the record is the node's.

The image declares its **record bound** in the node-image header (bytes
96..100, under the signature), and where the record lies (bytes 100..108,
below): the most bytes a record answering its
references takes, from the keys and each param's maximum (an integer's text,
a string's or blob's bound, a list's longest text, the PEM text of the DER
bound). An image with no reference declares 0. The build refuses an image
whose bound its target has no room for: past the provisioning sector on an
RP board, past the RAM-loaded window on a Pi 5 or uefi image, any bound at
all on the browser runtime, which takes no record.

`fluxor inspect` of an application UF2, a firmware image or a process host's
`node.img` lists the keys, each with the params that name it and whether it
has a default, and the bound.

## On the board

The node-image header says where the record is, and nothing reads a
filesystem for it:

- On an RP board, the 4 KiB provisioning sector directly below the 16 KiB
  data store (`flash_layout::GraphFlash::provision`; `network_boot.md` has
  the whole partition), read through XIP. The header names the sector's
  address, the same from slot A, slot B or after the kernel, and the kernel
  reads no record from an image that names anywhere else. `fluxor provision
  --image` writes the record where an image's header names. An application UF2 writes nothing
  at or past graph slot A, so reflashing an application keeps the record,
  the data store (the key vault) and the parameter store.
- Everywhere else, the image's **trailer**: the record follows the node
  image's payload, at the header's `end()`, outside what the signature
  and the payload digest cover; the header's record address is 0. A Pi 5
  or uefi firmware image carries it after its node image; a process host's
  `node.img` after its config.

A reader reads at most the declared bound there. The kernel never writes the
record. It is the node's: read once at boot, it answers the node graph it boots and
every graph an update or reconfigure installs after it.

Before each module of the node's graph is constructed, the kernel checks
every reference its params carry against the record. A required key the
record lacks, or a value the param cannot take (not a number of its width,
outside the param's bounds, a string or blob past its bound, more than 127
list items, no PEM certificate, a name an enum does not list), leaves that module out of the node's graph,
with every module the wiring makes depend on it: one that reads an edge, or
a lane's events, from a module left out. The rest of the graph boots, the
network and its telemetry among it, so the node comes up and says what it
lacks. The kernel logs each key,

```text
[provision] missing mqtt.ca for tls_mqtt.trust
[provision] malformed dns.upstream_port for resolver.upstream_port
```

and the boot record names each module left out and why, at boot and again
on every heartbeat:

```text
[boot] left_out slot=3 type=tls why="provisioned param has no value"
[boot] left_out slot=4 type=mqtt why="depends on a module left out" behind=3
```

No module is half constructed. A record that fails any check, its CRC
included, is absent, so every required key is missing. The node's graph
treats every other module that does not come up the same way (one that
refuses to construct, whose resolved params exceed the merge buffer, whose
load does not complete or whose lane is refused); a live add stays all or
nothing ([Scheduler](scheduler.md)).

The references are then resolved as each module's params are merged,
immediately before it is constructed, on the path the RP parameter store's
overrides take (`runtime_params`): the references are written out from the
record, a default where the record lacks its key, then the stored overrides
are merged over the result. The merge happens in the platform's merge buffer
(`[kernel] config_buffer_kb` on the RPs: 16 KiB on the RP2350, 8 KiB on the
RP2040; 128 KiB on a Pi 5 or uefi); an 800-byte PEM CA resolves to some 550
bytes of DER.

## The record

```text
[magic "FXPV" u32 LE][version u8 = 1][reserved u8 = 0][count u16 LE][body_len u32 LE]
count × [key_len u8][key][val_len u16 LE][value]
[CRC-32 of everything before it, u32 LE]
```

A key appears once; a value is bytes (text for integers and lists, PEM for
certificates). A record has no fixed size: its reader's window bounds it,
the image's declared bound or the RP sector.

## `fluxor provision`

```text
fluxor provision (--target <board> | --image <image>)
                 [--values <file.json>]... [--set k=v]... [--set-file k=path]...
                 (-o <out> | --flash)
```

- `--values` takes a JSON document's `provision` object, a flat map of key to
  string; later files override earlier ones, and `--set`/`--set-file`
  override them all.
- `--set-file` reads a value from a file (a trailing newline dropped, except
  for a `blob` param's key, whose bytes are kept whole): a secret. Nothing
  the command prints names more of any value than its key, and the files it
  writes are readable by their owner alone.
- With `--image`, every required key must be given, every value must be one
  its params take, and the record must fit the image's bound, or the command
  fails naming each key with the params it is for.
  - An application UF2: the output is one UF2 holding the image's blocks and
    the record's sector, so a first flash is a single copy. The board is the
    UF2's silicon at its default flash size; `--target` names a board with
    another.
  - Any other node image (a process host's `node.img`, a Pi 5 or uefi
    firmware image): the output is the image with the record as its trailer.
    A trailer the image already carries is replaced.
- With `--target` alone the output is the record alone: a UF2 of the
  provisioning sector when `-o` ends in `.uf2` (re-provisioning a board: a
  new Wi-Fi password, say), otherwise the record's bytes.
- `--flash` writes the UF2 through `picotool` to an RP board attached in
  BOOTSEL.

`fluxor run --provision <file>` runs a process-host graph as a virtual board
with a given record: the file is a record, a UF2 writing one, or a node image
carrying one, and the runtime is given the built image with that record as
its trailer.
