# Runtimes and module ABIs

Two names describe where a module goes, and they answer different
questions.

- A **runtime** is where a module runs: bare-metal silicon, bare metal
  a firmware describes (UEFI), or fluxor hosted as a process. It decides
  which contracts and providers exist, so it decides which modules may be
  placed there.
- A **module ABI** is the bytes a module compiles to: an instruction
  set and a CPU-feature floor. It names the artefact shelf, the store
  tag and the `fluxor.lock` pin.

Runtimes that share an ABI share module bytes. A process host's runtime
on aarch64 loads the same `.fmod`s bare-metal Pi 5 runs, yet a module
built only for bare metal is not placed under it: sharing bytes is
not sharing contracts.

Source: `tools/src/runtime_abi.rs` (the table),
`crates/fluxor-abi/src/wire.rs` (`runtime_bit`),
`tools/src/modules_build.rs` (build), `src/kernel/module/loader.rs`
(load-time check).

## Runtimes

| Runtime | Manifest bit | Module ABIs | Status |
|---------|--------------|-------------|--------|
| `rp2350` | `0x01` | `thumbv8m` | built |
| `rp2040` | `0x02` | `thumbv6m` | built |
| `bcm2712` | `0x04` | `aarch64` | built |
| `wasm` | `0x08` | `wasm32` | built |
| the first process host ([host docs](../hosts/)) | `0x10` | `aarch64`, `x86_64` | built on aarch64 |
| `macos` | `0x20` | `aarch64`, `x86_64` | name reserved |
| `windows` | `0x40` | `aarch64`, `x86_64` | name reserved |
| `esp32` | `0x80` | `xtensa-lx6` | target validation only |
| `uefi` | `0x100` | `aarch64`, `x86_64` | built on aarch64 |

<!-- vocabulary-exempt-begin: names the uefi runtime's firmware sources, files and boot stages -->
`uefi` is bare metal on a machine its firmware describes — a cloud
instance, or QEMU with UEFI firmware. The fluxor loader
(`crates/fluxor-uefi-loader`), a firmware application on the boot disk,
reads the machine from UEFI and ACPI, places the kernel image at the
address its header names and hands it a `BootInfo`
(`crates/fluxor-contracts/src/boot.rs`) with the MMU off; the kernel then runs with no
firmware service and no knowledge of UEFI. As with a process host, one host
target (`targets/host/uefi.toml`, built for aarch64) stands for the
runtime, and boards stand on it with `[board] host = "uefi"`
(`qemu-uefi-arm64`, `ec2-arm64`). `fluxor build` for a `uefi` target
writes, beside the packed image, the disk the machine boots: GPT with one
FAT32 EFI system partition holding the loader at `EFI/BOOT/BOOTAA64.EFI` and the
image at `fluxor/fluxor.img` (`tools/src/uefi_disk.rs`).

The kernel maps the machine from the firmware's memory map, reads its ACPI
tables (`src/platform/uefi/acpi.rs`), starts its interrupt controller, timer
and cores, enumerates PCI, and runs the graph's domains as bcm2712 does: one
domain loop per core, domain d on core d (see
[concurrency.md](concurrency.md)). It reports each stage on the console UART as it reaches it —
`[boot] stage=kernel_entry`, then `mmu`, `acpi`, `irq`, `timer`,
`step_guard`, `smp`, `pcie` and `graph` — and repeats a `[boot] stages=`
summary every 10 s for as long as it runs, because a cloud console can
connect after the boot has finished. A graph carries no machine behaviour:
the composer refuses a top-level `boot:` key.
<!-- vocabulary-exempt-end -->

## Module ABIs

Each ABI has a floor: a CPU at or above it runs the modules, one below
it does not.

| ABI | Floor | Built |
|-----|-------|-------|
| `thumbv6m` | ARMv6-M (Cortex-M0+) | yes |
| `thumbv8m` | ARMv8-M Mainline with single-precision FPU (Cortex-M33) | yes |
| `aarch64` | ARMv8.0-A with AES, SHA2 and NEON | yes |
| `x86_64` | x86-64-v3 with AES-NI and PCLMULQDQ | no |
| `wasm32` | WebAssembly 1.0 (MVP) | yes |
| `xtensa-lx6` | Xtensa LX6 with single-precision FPU (ESP32) | no |

A process host's runtime checks the `aarch64` floor at start and refuses
to run on a CPU without it; its host docs state what its runtime binary
needs of the host.

## Where each name is used

| Place | Uses |
|-------|------|
| Module `hardware_targets`, and a `[[variant]]`'s own | runtimes; any other token is refused |
| Graph `target:`, workload package `[[implementation]] target` | a target, which resolves to one runtime |
| Target files (`targets/*/*.toml`) | `runtime` and `module_abi` |
| Shelf `target/fluxor/<abi>/modules` | module ABI |
| Store tag `<abi>/<module>:<version>`, `fluxor.lock` `target` | module ABI |
| Per-target manifest values (`buffer_size = { default = 2048, aarch64 = 16384 }`, capacities, capability facts) | module ABI |
| Module `cfg(fluxor_abi = "...")` | module ABI |
| Target facts and capabilities (vault suites, trusted clock, FPU/NEON/MMU) | runtime |

## Rules

- A module belongs on every ABI shelf a runtime it names loads.
  `fluxor modules build` builds each ABI once, with every such module,
  whichever target asked for the shelf; `--all` builds each ABI that
  `[ci].targets` maps to. Publish requires exactly the same set, and
  retires any module tag outside it: after a publish, a project's tags
  are the shelves it declares and the modules built for them.
- A `[[variant]]` may be for fewer targets than its module: its row states
  its own `hardware_targets`, a part of the module's, and it is then on the
  shelves of those alone, with their mask in its manifest. Left out, they are
  the module's. An empty list, a target the module does not name, and a list
  on the default variant that leaves one of the module's out are refused:
  the default variant is the plain `<module>.fmod`, on every shelf the module
  is on. Elsewhere there is no such variant: the build counts none, publish
  misses none, its `[variant.capacities]` need no value there, the composer
  does not choose it, and a graph that names it is refused with the variants
  that do run there.

  ```toml
  hardware_targets = ["rp2350", "bcm2712", "process"]

  [[variant]]
  name = "full"
  features = []
  default = true

  [[variant]]
  name = "wide"
  features = ["wide"]
  hardware_targets = ["bcm2712", "process"]
  ```
- `fluxor modules build` exits non-zero on anything it cannot build: a
  module that does not compile, a manifest whose entry file is missing, and
  a `manifest.toml` under `modules/` outside the layers, which no build would
  ever reach.
- A module naming no runtime is portable: it belongs on every shelf and
  runs under every runtime.
- Placement is checked twice: `fluxor build` refuses a graph that places
  a module under a runtime its manifest does not name, and the loader
  refuses a module whose signed runtime mask lacks its own runtime's
  bit.
- A runtime's name and bit are fixed in the table before it is
  buildable, so adding one is additive: a new build recipe and target
  file, no renames.
