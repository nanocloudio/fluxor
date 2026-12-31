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
| `--volume-tool-dir` | where the volume provider's device tools are (default `/usr/sbin` on a `rooted` node, none on a `user` node); see [Privilege modes](#privilege-modes) |
| `--drain-ms` | the drain deadline at a stop, default 10 s |

`fluxor run --ca <pem>` and `fluxor exec --ca <pem>` add the PEM's
certificates to the anchors of every client-mode `tls` and `quic` instance
for that run.

## The root key

Everything a node seals at rest, its vault's records first, is sealed under
keys derived from one 32-byte root. The first source that is present supplies
it:

| | Source | For |
|---|---|---|
| 1 | `FLUXOR_SEAL_KEY`, 64 hex digits | CI, containers |
| 2 | `$CREDENTIALS_DIRECTORY/fluxor-root`, 32 bytes or 64 hex digits | a system service |
| 3 | `$XDG_DATA_HOME/fluxor/root.cred` (`~/.local/share/fluxor/` by default) | applets and user services |

A source that is present and unusable ends the run; the next is never tried,
since records sealed under another root would be lost. A graph that seals
nothing never opens the root.

**An account's root.** `systemd-creds --user` (systemd 256) keeps `root.cred`
encrypted to this machine and this account, with the machine's TPM where it has
one. An applet run at a terminal makes it the first time a module needs it, and
shows a recovery code once; a service never makes one.

```text
fluxor vault init                 make it now
fluxor vault init --from-env      keep the key in FLUXOR_SEAL_KEY
fluxor vault status               where it is, and whether it opens
fluxor vault recover              open it on this machine again, by its code
fluxor vault recovery-code        a new code; the old one stops working
```

A node run as a user service finds the same root its user's applets do. It
needs no unit setting: a user's service manager cannot open an encrypted
credential, so the runtime asks `systemd-creds` itself.

Making a root writes `root.cred` and then its recovery file. Cut short between
them it leaves a root with no code: `vault status`, `vault init` and every run
that opens the root say so, and `vault recovery-code` gives it one.

**A system service** started as root looks at no account's root, so its unit
hands it one, made as root:

```text
mkdir -p /etc/fluxor
key=$(head -c32 /dev/urandom | od -An -v -tx1 | tr -d ' \n')
printf %s "$key" | systemd-creds encrypt --name=fluxor-root - /etc/fluxor/root.cred
echo "$key"
```

```ini
[Service]
LoadCredentialEncrypted=fluxor-root:/etc/fluxor/root.cred
```

This root has no recovery code. Keep the key `echo` printed somewhere else: it
is the only way back to what the service sealed if the machine's own key is
lost, by encrypting it again on the new machine.

Run as root, `fluxor vault` follows the same rule: `init`, `recover` and
`recovery-code` refuse, and `import` and `identity` need the service's root.
`systemd-run` gives it to them as the unit does:

```text
systemd-run --pipe --wait -p LoadCredentialEncrypted=fluxor-root:/etc/fluxor/root.cred \
  /usr/bin/fluxor vault import --image /var/lib/fluxor/vault.img ...
```

Name the CLI and the image by absolute paths, and leave the image owned by the
account the node reads it as.

**What it protects.** A copied store, backup or home directory opens nowhere
else. Without a TPM the machine's key is a file on its disk
(`/var/lib/systemd/credential.secret`), so whoever takes the whole unencrypted
disk has both. Anything running as the account can obtain the root, so a
vault's custody here is `SOFTWARE` whatever the source.

## Privilege modes

A node decides how it runs once, as it starts, logs it (`privilege mode
user` or `rooted`) and tells every provider (`host_process::caps::ROOTED`
states it to a node agent):

| | `rooted` | `user` |
|---|---|---|
| Started as | the host's root | any other user |
| Identities | three: `--service-user`, `--provider-user`, `--secret-provider-user`, distinct | one: the runtime, the providers and the secret holders run as the starting user |
| Workload ids | a slice of 65536 per workload from the provider user's `/etc/subuid` range; roots and volumes mounted idmapped | the node namespace's `0..65536`, shared by every workload; nothing idmapped |
| Volume and workload providers | the host's mount namespace | the node namespace's user and mount namespaces |
| The net provider administers | the host's network | the node namespace's network, from the host's |
| Device ops | `/usr/sbin`'s tools, or `--volume-tool-dir` | none, unless `--volume-tool-dir` names a directory |

### The node namespace

A `user` node started in the host's own user namespace makes the node
namespace as the first provider that serves in it starts (a node with no
volume, workload or net provider makes none): a user namespace mapping

```text
0..65536   the user's /etc/subuid and /etc/subgid range (the workloads)
65536      the user itself (the node)
```

through the host's `newuidmap` and `newgidmap` (package `uidmap`), with a
mount and a network namespace it owns. The owner of a user namespace holds
every capability in it and in the namespaces below it, so the node
administers its own namespaces, its workloads' among them, without any
privilege of the host's:

- the volume and workload providers enter its user and mount namespaces
  and hold their privileges there (the workload provider also
  `CAP_SETFCAP`, which mapping the namespace's uid 0 into a workload's
  takes); both see the same mounts;
- the net provider stays in the host's namespaces, where the host sockets
  a graph's `linux_net` lanes use and `CAP_NET_BIND_SERVICE` are, and
  administers the node's network through a broker that entered it (see
  [the network](network.md#a-user-node));
- the image trees and projections the volume provider writes carry the
  workloads' ids as the node namespace numbers them.

The user needs a subordinate range of at least 65536 ids in each file. A
service manager that starts the node must leave `CAP_SETUID` and
`CAP_SETGID` in its bounding set: `newuidmap` and `newgidmap` are setuid
programs, which gain only what the bounding set allows. A node without a
range, or without the tools, makes no node namespace; it runs, and its
providers' CAPS say what it lacks (no isolated workload, no mount).

`user` shares one identity between the runtime, which parses untrusted
network input, and the secret holders, which only non-dumpability and an
unreadable executable copy keep apart. It suits a node with one owner,
not one shared between owners.

### Inside a user namespace already

A node a rig or an end-to-end run starts under `unshare -Ur` or
`unshare -Urn` is `user` too, but makes no node namespace: it runs its
providers in the namespace it was given, where the host's `/usr/sbin` is
owned by a user the namespace does not map. Such a rig names a tool
directory of its own with `fluxor-linux --volume-tool-dir <dir>` when it
runs device ops:

- `<dir>` is owned by the rig's user (the namespace's root) and writable by
  neither its group nor others (`0755` or tighter);
- every directory above it is writable by neither its group nor others,
  and owned by the rig's user or by a user the namespace does not map (`/`,
  `/home`): not beneath `/tmp`, nor beneath a group-writable directory;
- it holds the tools the rig's device ops run, by these names:
  `nbd-client`, `blockdev`, `blkid`, `mkfs`, `fsck`, with the
  `mkfs.<type>` and `fsck.<type>` helpers of the filesystems it makes and
  checks (a tool's only search path is this directory). Each is a regular
  file (a copy, not a link out of the directory) owned by the rig's user
  and writable by neither group nor others.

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
| the host's gamepads | `linux_input_gamepad` (evdev) | `fluxor-provider-evdev` |
| the host's keyboards | `linux_input_keyboard` (evdev) | `fluxor-provider-evdev` |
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

## GPU frames on the display

`linux_display` shows the frames a `linux_gpu` draws without passing them
through the processor. Wire `scanout` of the one to a GPU input of the other,
and that input's answers back:

| GPU input | Answers on | Shows |
|---|---|---|
| `frames` | `outcomes` | the picture on top |
| `frames0` to `frames3` | `outcomes0` to `outcomes3` | a layer under it, in place of `layer0` to `layer3` |

Each GPU client has a `linux_gpu` of its own, since `commands` takes one
producer. `scanout` leads straight to one input of one display, with no tee
between them. An interface that `draw_raster` draws over a scene has two, with
`app` the module that sends the draw list and `scene` the one that draws through
the GPU contract:

```yaml
target: linux

scheduler:
  accept_cycles: true              # a client and its provider answer each other

modules:
  - name: raster
    type: draw_raster
    variant: gpu
    format: rgba8
    placed: 1
    surfaces: 1
    width: 1920
    height: 1080
    band_bytes: 245760
  - name: raster_gpu
    type: linux_gpu
  - name: scene_gpu
    type: linux_gpu
    resident_mb: 64
  - name: display
    type: linux_display
    mode: file
    path: /var/tmp/shown/%04d.ppm
    width: 1920
    height: 1080

wiring:
  - { from: app.draw, to: raster.draw }
  - { from: raster.commands, to: raster_gpu.commands }
  - { from: raster_gpu.outcomes, to: raster.outcomes }
  - { from: raster_gpu.scanout, to: display.frames }
  - { from: display.outcomes, to: raster_gpu.scanout_outcomes }
  - { from: scene.commands, to: scene_gpu.commands }
  - { from: scene_gpu.outcomes, to: scene.outcomes }
  - { from: scene_gpu.scanout, to: display.frames0 }
  - { from: display.outcomes0, to: scene_gpu.scanout_outcomes }
  - { from: raster.pixels, to: display.pixels }
  - { from: raster.placement, to: display.placement }
```

- **`pixels` beside `frames`** carries what the processor draws: every frame
  until the GPU draws, and again after its device is lost. The newer picture of
  the two is on top.
- **`placement`** says where the layers show under a picture of `pixels`. A
  frame on `frames` brings its own set. A display with a layer wired needs
  `placement` or `frames`, and refuses to start without either.
- **`mode`.** `file` and `headless` show the frames as they come, whatever time
  they name. `window` shows each at a refresh of the window: one without a time at
  the next, one with a time at the refresh nearest to it. `null` refuses every
  one, as does a window that the GPU cannot draw into, so the provider advertises
  no hand-off, and `draw_raster` reads its frames back and sends them on `pixels`.
- **The window's user** may hide the window, resize it where `resizable` is 1, or
  close it. `traits` states its size and whether it is seen, though under Wayland
  not that it is minimised. While it is hidden or closed the frames wait. `closed`
  sends one record when it is closed, and the display runs on
  ([linux_display](../../../modules/platform/linux/linux_display/README.md#closing-the-window)).
- **One GPU, one driver.** `fluxor-provider-gpu` and `fluxor-provider-window`
  choose the adapter by the same rule. Both are given `VK_DRIVER_FILES`,
  `VK_ICD_FILENAMES` and `XDG_DATA_DIRS` of the runtime's environment, by which
  the Vulkan loader finds its drivers.

At each start of either process the provider logs what came of the test picture
([presentation](../../architecture/gpu_contract.md#12-presentation)):

```text
`scanout`: the display read a picture drawn here, every pixel right
`scanout`: no picture drawn here reaches the display: <why>
```

`linux_display` emits `frames_shown`, `frames_dropped`, `copied_bytes`,
`uploaded_bytes` and `readback_bytes`. A frame shown adds width × height × 4 to
`copied_bytes`; a new picture on `pixels` or a `layer` input adds to
`uploaded_bytes`; and only what is written to a file adds to `readback_bytes`,
which so stays at 0 in `window` mode, and in `headless` mode without a `path`.

A `linux_gpu` whose device is lost or hangs ends, saying
`the GPU device is lost: <why>`, and the runtime starts it again. So does a
`linux_display` whose own device is lost, or does not end its work
([faults and recovery](../../architecture/gpu_contract.md#14-faults-and-recovery)).

## Facts and memory

In node-agent mode the owner-facts writer head names the runtime by its pid
and its start ticks (field 22 of `/proc/<pid>/stat`,
`abi::platform::linux::writer`). A freed state-arena region is returned to
zero by `madvise(MADV_DONTNEED)` on its whole pages and a memset of its
partial edge pages. Wall time is `adjtimex(2)`'s, reported as `network_sync`.

## Serial monitor

A serial device carrying a node's log is set up before it is read, for
example `stty -F /dev/ttyACM0 115200 raw -echo`.
