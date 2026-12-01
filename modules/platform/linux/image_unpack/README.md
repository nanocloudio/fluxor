# image_unpack Module

An image's cached layers unpacked into a workload root, as a data operation:
no host process, no shell, no tool. The tree is built by the host's volume
provider through `host_tree` (`crates/fluxor-abi/src/platform/linux/host_tree.rs`,
`docs/hosts/linux/storage.md`).

## Files

- `manifest.toml`
- `mod.rs`

## Interface

| Port | Direction | Content type | |
|---|---|---|---|
| `requests` | input | `FmpMessage` | required |
| `verdicts` | output | `FmpMessage` | required |

| Contract | Use |
|---|---|
| `fs` (read) | the blob cache: `<blobs>/<lowercase hex digest>` |
| `host_tree` (write) | the trees it builds and removes, under the provider's tree root |

The protocol is `crates/fluxor-abi/src/contracts/storage/image_unpack.rs`:

- `iu.assemble` `[cid:u32][name_len:u8][name][count:u8][digest:32]×count` —
  unpack the layers, in the manifest's order, into the tree `name` (one
  component, not beginning with `.`; at most 128 layers).
- `iu.remove` `[cid:u32][name_len:u8][name]` — remove the tree `name` and
  any build of it left behind.
- `iu.verdict` `[cid:u32][verdict:u8][layer:u8][reason:u8][0][answer:i32][entries:u32][expanded:u64][skipped:u32]`
  — one per request, in order.

## What an assembly does

1. Every layer's blob is opened and hashed. Missing, or not its digest:
   `CACHE_BAD`, and nothing is written.
2. A `host_tree` build of `name` is begun (an earlier build left
   unpublished is discarded by the provider).
3. Each layer is streamed — gzip, or plain tar; anything else (zstd
   included) is `REFUSED` — through the SDK's decoder and tar reader
   (`fluxor_sdk::archive`). Each tar entry becomes one `ENTRY`: files with
   their bytes, directories, symbolic links, hard links and FIFOs, each with
   its mode (setuid, setgid and sticky kept), owner, group and time. Names
   are made relative; a name with a `..` component is `REFUSED`, never
   clamped. `<dir>/.wh.<name>` becomes `WHITEOUT <dir>/<name>`,
   `<dir>/.wh..wh..opq` becomes `OPAQUE <dir>`, and other `.wh..wh.` names
   (another tool's layer metadata) are skipped. Device nodes are skipped
   (the root is mounted without devices; a sandbox binds its own `/dev`),
   as are xattrs and file capabilities. The layer's end is `LAYER`.
4. The blob is hashed again as it is read. A mismatch is `CACHE_BAD`
   whatever else went wrong: a refused layer's blob is read to its end to
   tell a corrupt image from a changed cache.
5. `dev`, `proc`, `sys`, `run` (`0755`) and `tmp` (`1777`) are made where
   the image has nothing at those names, owner 0.
6. The build is committed: durable, then swapped in under `name` whole.

Every request taken is answered. A failure after the build began closes
it, and the provider discards it; nothing is ever published half-built.

## Verdicts

| Verdict | Meaning | What the caller does |
|---|---|---|
| `READY` (0) | published (or, for `iu.remove`, gone) | use `<tree root>/<name>` |
| `CACHE_BAD` (1) | a layer missing or not its digest | drop and fetch the layers again |
| `REFUSED` (2) | content this node will not unpack | report; asking again gives the same answer |
| `FAILED` (3) | the node's: a provider's answer, a read of the cache | ask again later |

`reason` (`verdict::reason`) says why, `layer` which layer, `answer` the
failing call's answer. `entries` counts tar entries read, `expanded` the
decompressed bytes, `skipped` what was left out on purpose.

## Parameters

| Tag | Name | Type | Default | Meaning |
|---|---|---|---|---|
| 1 | `blobs` | str | — (required) | the blob cache's directory on `fs` |
| 2 | `max_layers` | u32 | 128 | layers one request may name |
| 3 | `max_entries` | u32 | 1,000,000 | tar entries per image, every layer counted |
| 4 | `max_expanded_mib` | u32 | 16,384 | decompressed bytes per image, MiB: the bound on a decompression bomb |
| 5 | `budget` | u32 | 16 | provider calls per step |

Past a limit the assembly is `REFUSED` (`LIMIT_*`). Names are bounded by
the module's 4,096-byte buffers (`LIMIT_PATH`); the provider bounds a path
at 4,096 bytes and 256 components, ids below 65,536, and one layer at
4,194,304 named entries.

## Memory

Constant in the layers' sizes: two 32 KiB windows, the decoder (a 32 KiB
window and its tables), the tar reader's two 4 KiB name buffers, one entry
record, a SHA-256 state.
