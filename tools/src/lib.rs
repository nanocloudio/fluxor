//! Library facade for `fluxor-tools`.
//!
//! Exposes the small subset of the tool's modules that integration
//! tests under `tools/tests/` and the auxiliary backend binaries under
//! `src/bin/` import. The main CLI lives in `src/main.rs`; this
//! surface is intentionally narrow.

#![allow(
    unsafe_code,
    reason = "the file lock (`file_lock`) is `flock` on a descriptor, and the tests set the process environment and zero provider state in place: calls std does not make safe"
)]
// The CLI prints subcommand output (`info`, `decode`, `inspect`, …)
// to stdout and errors / progress to stderr.
#![allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "the library's commands (`ci`, `inspect`, `modules build`) write their reports to stdout and their progress and errors to stderr"
)]

pub mod abi_pin;
pub mod abi_registry;
pub mod add_subgraph;
pub mod agent_logs;
pub mod agent_protocol;
pub mod applet_verbs;
pub mod asset_bank;
pub mod build_step;
pub mod ci;
pub mod collect;
// `fluxor.toml`'s schema, gated by `fluxor ci`'s `fluxor-toml-schema`
// phase: which keys a project must carry, which its shape forbids, and
// the one meaning each key has.
pub mod b64;
// `fluxor ci`'s `browser-idle` phase: a node in a browser tab sleeps when idle.
pub mod browser_idle;
pub mod capacity;
pub mod ci_schema;
pub mod compose;
pub mod contract_claims;
// Published outputs: a build step's bytes as a data artefact, and the
// references that pin them.
pub mod data;
pub mod deflate;
pub mod error;
pub mod file_lock;
pub mod genstore;
pub mod gpu_browser;
pub mod gpu_contract;
pub mod gpu_pack;
pub mod hash;
// What the tools ask of the operating system they run on (`hosts/`).
pub mod hosts;
pub mod hygiene;
pub mod identity_key;
// `fluxor ci`'s `irq-neon-free` phase: the AArch64 kernel's IRQ path, walked
// on the linked image, names no FP/SIMD register.
pub mod irq_neon_free;
// Published, parameterised stacks: the stack document, its typed params
// and exports, include expansion, and the store side of publishing and
// pinning one.
pub mod stack;
// `fluxor build|test|lint|clean` — the lifecycle verbs, plus the
// generated `make help` block (`fluxor help --make`). Lives in the lib
// so it can reach `ci`'s own phase runners rather than re-implementing
// them; the bin dispatches to it.
pub mod lifecycle;
pub mod limit_register;
pub mod lockfile;
// The Makefile standard as checkable text: preamble, target set, the
// canonical lifecycle recipe bodies, and §3 recipe complexity. Driven
// by `fluxor ci`'s `makefile` phase, which adds the live-CLI verb
// resolution on top.
pub mod makefile_lint;
pub mod manifest;
pub mod node_agent;
// `modules` carries the `.fmod` pack/parse primitives that
// `modules_build` calls into. Exposed here (rather than left
// main-only) so the build orchestrator can reach it from the lib
// surface.
pub mod module_resolver;
pub mod modules;
pub mod modules_build;
pub mod monitor;
pub mod observability;
// Local OCI image-layout content store for `.fmod` modules and workload
// packages. Offline-first: publish and consume both touch only the
// local store.
pub mod oci_store;
// Standalone, unit-testable validator for `presentation.shell` /
// `presentation.browser_overlay` descriptors. Dependency-light
// (serde_json + error) so it dual-compiles cleanly into both the lib
// (tests) and the bin (called from `config.rs`).
pub mod content_render;
// A project's shippables: what lives under `packaging/` and how each is
// read and checked. `fluxor publish`'s sweep and `fluxor ci` share it.
pub mod packaging;
// The one typed parameter model: `params:` declared in a graph, stack or
// package graph, `${param:<name>}` placeholders, and the values a run or a
// check renders with.
pub mod params;
// The power report and the battery gate over a composed graph.
pub mod power_report;
pub mod presentation_resolver;
pub mod presentation_shell;
pub mod project;
pub mod protection;
pub mod provider_chain;
pub mod publish;
pub mod render_template;
pub mod runtime_abi;
// Param schemas and the TLV packer, which the manifest's conditions and
// the packed-value bounds read.
pub mod schema;
// The rasteriser's pixel rules, written once in Rust, as the text a GPU runs.
pub mod shader_rules;
pub mod signing;
// The consolidated store flow: `store_publish` (the single store-write
// path), `store_resolve` (uniform `[[artifact]]` lockfile resolution),
// and `store_sync` (the one-path materialiser + `workspace publish`).
// Lib-only; the bin reaches them via `fluxor_tools::…`.
pub mod stack_depth;
// The page an application shows before its graph draws and after it stops:
// one HTML file and what it shows, folded into one document.
pub mod static_page;
pub mod store_maint;
pub mod store_pins;
pub mod store_publish;
pub mod store_remote;
pub mod store_resolve;
pub mod store_sync;
pub mod target;
// `fluxor ci`'s `target-branch` phase: src/kernel branches on capabilities only.
pub mod target_branch_gate;
pub mod target_facts;
pub mod target_power;
/// The process host a test pins as its fixture (`$HOST`, `$NET`, …), for the
/// library's and the binary's tests alike.
#[doc(hidden)]
pub mod test_host;
pub mod text_distance;
// The CLI a fluxor checkout runs: the checkout's own, built and exec'd in
// place of the store's (the launcher's rule, repeated at CLI startup).
pub mod tree_cli;
pub mod trust;
pub mod trust_anchors;
pub mod vault;
pub mod workload;
pub mod workspace;

/// Wire-format constants shared byte-for-byte with the kernel and modules.
pub use fluxor_abi::wire;

/// The `.fmod` container's signed region, the definition the kernel loader
/// verifies against, so the signer hashes exactly the bytes the loader does.
pub use fluxor_abi::wire::fmod;

/// The ABI wire-surface encoding the kernel folds into the same digest.
pub use fluxor_abi::abi_surface;

/// Reusable continuity/protocol cores — path-mounted from
/// `crates/fluxor-sdk/src/cores/` so the host test suite exercises the exact
/// logic modules `include!`. `nonce_reservation` carries the epoch
/// fencing rule that no egress counter value is ever emitted twice
/// across a takeover: a forced (unsafe) quorum recovery voids every
/// outstanding block, and emission may resume only under a strictly
/// higher epoch. Its tests are the executable, state-machine-level
/// form of that non-reuse guarantee.
pub mod continuity_cores;

/// `TRANSPORT_CONTINUITY` (`contracts/net/transport_continuity.rs`) and
/// its provider core (`cores/transport_continuity.rs`), path-mounted so the
/// host tests drive the exact provider a module includes: checkpoint and
/// delta round trips, the receive-ACK and emission horizon gate with its
/// KeyUpdate barrier, import/arm/activate against the authority's token,
/// the emission-disable hook and migrated-flow reset suppression.
pub mod transport_continuity;

/// The `transport_continuity` module's provider (`TcStack`, in the module's
/// `stack.rs`): `TRANSPORT_CONTINUITY` over `ip`'s and `tls`'s per-layer
/// continuity halves — the canonical record composed from FXTC and CT_TLS
/// and decomposed back, the planned move, the authority's verdict on the
/// rebuilt token, and what the halves cannot enforce refused by name.
pub mod transport_continuity_stack;
