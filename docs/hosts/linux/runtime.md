# The Linux host runtime

This page names what the Linux process host is in Fluxor's terms: its
runtime and target, the runtime binary and its options, and the module that
realises each role the architecture docs name.

## Runtime and target

The runtime is `linux` (manifest bit `0x10`, module ABIs `aarch64` and
`x86_64`, built on aarch64; see
[runtimes and ABIs](../../architecture/runtimes_and_abis.md)). One host
target, `targets/host/linux.toml` (`[kernel] process = true`), stands for it,
and boards stand on it with `[board] host = "linux"`. A graph with no
`target:` builds for the project's `[build] target`; a graph for this host
names `target: linux` or takes it from there.

The runtime binary is `fluxor-linux`, built on Debian 13; it needs glibc 2.39
or newer, and checks the `aarch64` floor at start, refusing a CPU without it.
It runs a node image with `--image`, and takes:

| Option | Meaning |
|---|---|
| `--plan` | node-agent mode: the runtime follows the plan and writes owner facts |
| `--proc-allow` | the commands a node may run itself (`HOST_PROCESS`), none unless given |
| `--mount-root` | the directory every `HOST_MOUNT` mount point lies under |
| `--tree-root` | the directory every `host_tree` workload root is built under (default `/var/lib/fluxor/trees`), apart from the mount and volume roots |
| `--volume-tool-dir` | where the volume provider's device tools are (default `/usr/sbin`); see [Without root](#without-root-a-user-namespace) |
| `--drain-ms` | the drain deadline at a stop, default 10 s |

`fluxor run --ca <pem>` and `fluxor exec --ca <pem>` add the PEM's
certificates to the anchors of every client-mode `tls` and `quic` instance
for that run. The node seals with `FLUXOR_SEAL_KEY`.

## Without root: a user namespace

A node a rig or an end-to-end run starts without root — under `unshare -Ur`
or `unshare -Urn` — runs its volume provider in that user namespace, where
the host's `/usr/sbin` is owned by a user the namespace does not map. The
provider refuses it as its tool directory and the node does not start; no
flag waives the check. Such a rig names a tool directory of its own with
`fluxor-linux --volume-tool-dir <dir>`:

- `<dir>` is owned by the rig's user (the namespace's root) and writable by
  neither its group nor others (`0755` or tighter);
- every directory above it is writable by neither its group nor others,
  and owned by the rig's user or by a user the namespace does not map (`/`,
  `/home`): not beneath `/tmp`, nor beneath a group-writable directory;
- it holds the tools the rig's device ops run, by these names:
  `nbd-client`, `blockdev`, `blkid`, `mkfs`, `fsck`, with the
  `mkfs.<type>` and `fsck.<type>` helpers of the filesystems it makes and
  checks (a tool's only search path is this directory). Each is a regular
  file — a copy, not a link out of the directory — owned by the rig's user
  and writable by neither group nor others. A rig that runs no device op
  names an empty directory.

```sh
tools="$HOME/.local/share/fluxor-rig/tools"
(umask 022 && mkdir -p "$tools")
unshare -Urn fluxor-linux --image node.img --mount-root "$PWD/mnt" \
  --volume-tool-dir "$tools"
```

The device ops themselves still need the host's privilege (attaching a
network block device, mounting a block device's filesystem), which a user
namespace does not give: an unprivileged rig exercises everything but them.

## Modules by role

| Role in the architecture docs | Module | Served by |
|---|---|---|
| the host net provider | `linux_net` ([network](network.md)) | `fluxor-provider-net` |
| the host's frame driver | `linux_eth` | `fluxor-provider-eth` |
| the host's display window | `linux_display` | `fluxor-provider-window` |
| the host's pointer reader | `linux_pointer` (evdev) | `fluxor-provider-evdev` |
| the host's surface-traits authority | `linux_surface_traits` | `fluxor-provider-evdev` |
| the host's audio provider | `linux_audio` | `fluxor-provider-playback` |
| the host's GPU provider | `linux_gpu` (`hosts/linux/gpu/`, wgpu on Vulkan) | `fluxor-provider-gpu` |
| the host filesystem | `linux_fs_dispatch` in `src/platform/linux/providers.rs` ([storage](storage.md)) | the runtime |
| the workload provider | `linux_workload` ([isolation](isolation.md)) | `fluxor-provider-workload` |
| the host's volume provider (`HOST_MOUNT`) | `linux_volume` | `fluxor-provider-volume` |
| the key-custody token | `linux_key_custody` | `fluxor-provider-hsm` |
| the terminal (`cli_in`, `cli_out`) | `cli_in`, `cli_out` | `fluxor-provider-terminal` |

The modules live under `modules/platform/linux/`; their host providers under
`hosts/linux/`. The host platform's semantic constants are
`abi::platform::linux::host_process` and `abi::platform::linux::host_mount`,
and a native module's tag constants sit in `src/platform/linux/<name>.rs`.
MIDI has no binding on this host (the ALSA sequencer is not bound), so a graph
naming `platform.midi` here is refused.

## Facts and memory

In node-agent mode the owner-facts writer head names the runtime by its pid
and its start ticks (field 22 of `/proc/<pid>/stat`,
`abi::platform::linux::writer`). A freed state-arena region is returned to
zero by `madvise(MADV_DONTNEED)` on its whole pages and a memset of its
partial edge pages. Wall time is `adjtimex(2)`'s, reported as `network_sync`.

## Serial monitor

A serial device carrying a node's log is set up before it is read, for
example `stty -F /dev/ttyACM0 115200 raw -echo`.
