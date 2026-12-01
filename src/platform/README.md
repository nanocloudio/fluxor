# Platform Layout

One directory per platform, each declaring its children with plain `mod`
(no `#[path]`, no `include!` of sibling source):

- `rp/`, `bcm2712/`, `uefi/`, `wasm/`, and one per process host

Each holds `mod.rs` (the children), `chip.rs` (facts generated from the
target TOML), `hal.rs` (the `HalOps` table) and its entry: `entry.rs` for the
boot sequence where `mod.rs` is compiled on hosts for its pure children
(`rp`, `bcm2712`, `uefi`), a process host's `main`, or the wasm
exports in `wasm/mod.rs`. `src/main.rs` links the selected platform into the
firmware image; a process host's runtime binary (`src/bin/`) calls its
platform's `main`.

Within each platform subtree, prefer concern-based files such as
`config.rs`, `flash.rs`, `io.rs`, `protection.rs`, `providers.rs`,
`net.rs` and `pcie.rs` rather than large groups of prefix-named files.

A platform file holds what is the chip's or the board's: peripherals,
the memory map, the entry sequence, the HAL table. What is the
processor's — vectors, interrupt controller, timer, cores, firmware
interface, page-table building, isolation — is `src/arch/<arch>/`, and
a platform configures it at boot rather than copying it. The test of
which side a thing belongs on: would a second board on the same
architecture, with different addresses, want the same code? Then it is
architecture, and the addresses are parameters.
