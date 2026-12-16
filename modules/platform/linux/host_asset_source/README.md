# host_asset_source

Linux module over the `fs` contract. Streams a host file as `OctetStream`
on its output port, reading it through the node's `fs` provider. Used by hosted media examples to feed encoded bytes
(JPEG, MP3, ROM dumps, …) into a codec without an SD/FAT32 chain.

## Configuration

| Param  | Type | Default          | Notes                        |
|--------|------|------------------|------------------------------|
| `path` | str  | (required)       | Filesystem path to the asset |

`path` carries `required = true` in the manifest, so omitting it from
the YAML fails the build with a clear message — there is no useful
default for "what file to stream."

```yaml
modules:
  - name: asset
    type: host_asset_source
    path: assets/test.jpg
```

The transparent `params: { ... }` wrapper is also accepted:

```yaml
- name: asset
  type: host_asset_source
  params:
    path: assets/test.jpg
```

The schema is the module's own (`define_params!` in `mod.rs`); the
manifest marks `path` required. See `docs/architecture/abi_layers.md` for
the manifest-schema design.

## Behaviour

- Opens the file on its first step (`fs::OPEN`), then reads a chunk a
  step (`fs::READ`); bytes the channel cannot take are written first on
  the next step.
- Default chunk size: 1024 bytes (sized below the smallest channel
  ring buffer so writes never get rejected for being too large).
- On EOF: returns `Done` and stops emitting.
- On open failure or a read error: logs the file's name and returns the
  error, which faults the module. Under the default fault policy a plain run
  then exits non-zero, so a build step that reads through this module fails
  rather than giving part of its input.
