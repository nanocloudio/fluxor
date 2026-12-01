# fluxor Makefile — the lifecycle only: help / build / test / lint /
# ci / publish / clean, plus `install` (this is the project that ships
# the CLI). See ../standards/make.md. Anything else is the `fluxor` CLI
# invoked directly (`fluxor modules build`, `fluxor run`, `fluxor
# update`, `fluxor sync`, …) — a make target that merely renames one CLI
# command is bloat, not convenience.
#
# Every lifecycle recipe is one delegation. The CLI verb reads the
# project's shape (root Cargo.toml, [ci.cargo] host_tools_crate,
# modules/ + [ci].targets, [ci.test] scripts, declared module
# harnesses, whether the cargo tree #[path]-mounts target/fluxor) and
# does what that shape implies — so there is no per-repo recipe body
# left to hand-write, and `make help` is generated (`fluxor help
# --make`). This is gate-enforced by `fluxor ci`'s `makefile` phase.

SHELL       := /bin/bash
.SHELLFLAGS := -euo pipefail -c
# `.cargo/config.toml` sets a bare-metal default target, so every host
# binary needs `--target` naming the build host explicitly. Asked, not
# assumed: a hard-coded triple silently cross-compiles on any other
# machine.
HOST_TRIPLE := $(shell rustc -vV | sed -n 's/^host: //p')
HOST_DIR    := target/$(HOST_TRIPLE)/release
LAUNCHER    ?= $(HOST_DIR)/fluxor-launcher
# The ARMv8 crypto extensions the aarch64 host kernel needs are declared in
# `.cargo/config.toml` under `[target.aarch64-unknown-linux-gnu]`, so that they
# reach every cargo invocation for that triple. Setting them on one of the
# lines below and not the other would make the two disagree on RUSTFLAGS —
# part of every unit's fingerprint — and each would build the shared units for
# itself.
BINDIR      ?= $(if $(CARGO_HOME),$(CARGO_HOME),$(HOME)/.cargo)/bin
# A BOARD id from targets/boards/, or a host token. Firmware is built per
# board — a board fixes the link origin, the pin map and the rig contract,
# and several boards share one die — so a silicon id is refused here.
TARGET      ?= pico2w

.DEFAULT_GOAL := build

.PHONY: help build test lint ci publish clean install node-users firmware shadow-add

# ── Lifecycle ──────────────────────────────────────────────────────────

help:
	@fluxor help --make

build:
	fluxor build

test:
	fluxor test

lint:
	fluxor lint

ci:
	fluxor ci

publish:
	fluxor publish

clean:
	fluxor clean

# ── Project-specific compositions ─────────────────────────────────────
#
# Held to standards/make.md §4: each composes build/environment
# knowledge that lives nowhere else. Their bodies are plain invocations
# (§3): the per-target dispatch and the sign loop live in the scripts,
# where a conditional is allowed to live.

# What lives on PATH is the resolving LAUNCHER: every invocation
# resolves the CLI's `:latest` store artifact and execs its blob, so an installed copy can
# never lag a publish. The only failure mode left is the launcher being
# absent entirely — `make install` is the fix. CLI changes go live via
# `fluxor publish --only runtime` (or `fluxor workspace publish`), not
# reinstall.
#
# Bootstrap ONLY — first build on an empty-store machine:
# build the tools CLI, the linux runtime, the wasm kernel and the
# launcher; publish the CLI, fluxor-linux, the host providers and fluxor.wasm into the local OCI store with the freshly built
# tools binary (publish auto-includes the CLI for fluxor); install the
# resolving launcher as ~/.cargo/bin/fluxor. After this, every publish
# supersedes the CLI in place — there is nothing to reinstall.
# The launcher builds as `fluxor-launcher` and is copied onto PATH as
# `fluxor`, so it shares the workspace target dir with the CLI without
# either uplifting over the other.
#
# The `ln -snf` lines put the rig backends on the `fluxor rig` discovery
# path (standards/dependencies.md §10a: one invariant artefact set — install
# always installs them). They point at the build outputs, so a later
# rebuild is picked up with no re-install.
install:
	cargo build --release -p fluxor-tools -p fluxor-launcher -p fluxor-rig-observers --target $(HOST_TRIPLE)
	cargo build --release --bin fluxor-linux --no-default-features --features host-linux --target $(HOST_TRIPLE)
	cargo build --release --bins -p fluxor-provider-eth -p fluxor-provider-evdev -p fluxor-provider-gpu -p fluxor-provider-hsm -p fluxor-provider-net -p fluxor-provider-playback -p fluxor-provider-terminal -p fluxor-provider-volume -p fluxor-provider-window -p fluxor-provider-workload --target $(HOST_TRIPLE)
	tools/firmware.sh wasm
	$(HOST_DIR)/fluxor publish --only runtime
	install -D -m755 $(LAUNCHER) $(BINDIR)/fluxor
	@mkdir -p $(RIG_BACKEND_DIR)
	ln -snf $(CURDIR)/$(HOST_DIR)/telemetry-monitor_udp $(RIG_BACKEND_DIR)/telemetry-monitor_udp
	ln -snf $(CURDIR)/$(HOST_DIR)/observe-https_load   $(RIG_BACKEND_DIR)/observe-https_load
	ln -snf $(CURDIR)/$(HOST_DIR)/observe-tls_load     $(RIG_BACKEND_DIR)/observe-tls_load
	ln -snf $(CURDIR)/$(HOST_DIR)/observe-udp_capture  $(RIG_BACKEND_DIR)/observe-udp_capture
	@# The mechanism backends are shadow-tracked (tools/rig/ is a bench
	@# tree, like tests/hardware/); link whichever this checkout has.
	@for b in $(CURDIR)/tools/rig/backends/*; do \
	  [ -f "$$b" ] && ln -snf "$$b" $(RIG_BACKEND_DIR)/$$(basename "$$b"); \
	done; true
	@id -u fluxor >/dev/null 2>&1 || echo "note: a node started as root needs its users (fluxor, fluxor-provider, fluxor-secret): sudo make node-users"

# The workload provider's default id range (the `fluxor-provider` user's
# subuids and subgids): one slice of host ids per sandbox slot, the slice
# being the provider's own `SLICE` (hosts/linux/workload/src/plan.rs), for
# WORKLOAD_SLOTS slots from WORKLOAD_ID_BASE. 64 slots is the node agent's
# sandbox table; the provider seats as many as the range holds.
WORKLOAD_ID_BASE = 2000000
WORKLOAD_SLOTS   = 64
WORKLOAD_SLICE   = $(shell sed -n 's/^pub const SLICE: u32 = \([0-9_]*\);/\1/p' hosts/linux/workload/src/plan.rs | tr -d _)
WORKLOAD_ID_COUNT = $(shell echo $$(( $(WORKLOAD_SLOTS) * $(WORKLOAD_SLICE) )))

# The identities a node started as root runs under (run as root, once per
# host or after the range changes; a package's postinst does the same): the
# runtime drops to `fluxor` once its spawner is up, providers run as
# `fluxor-provider` (its subuid and subgid range, WORKLOAD_ID_COUNT ids from
# WORKLOAD_ID_BASE, is the workload provider's default id range; a different
# row is replaced, an equal one left) and secret holders as `fluxor-secret`.
# None of them logs in. The runtime's own state (the `--state-dir`, the
# directory beside `--plan`, a `--param-store`) must be the `fluxor` user's;
# the mount root stays root's.
node-users:
	tools/node-users.sh $(WORKLOAD_ID_BASE) $(WORKLOAD_ID_COUNT)

RIG_BACKEND_DIR := $(if $(XDG_DATA_HOME),$(XDG_DATA_HOME),$(HOME)/.local/share)/fluxor/backends

# stage tests/ + tools/tests/ + tools/rig/ + examples/ into the shadow repo
#
# The `-f` and the exclude pathspec are both required and neither is
# memorable (standards/test-tracking.md §8): without `-f` this stages
# nothing, because `.gitignore` outranks `.git-shadow/info/exclude`;
# without the pathspec `-f` overrides that exclude too and walks
# `tests/harness/target` (42G). The same `-f` is why `__pycache__` needs
# naming: `.gitignore` covers it for the parent repo and is outranked here.
# `git shadow status` / `log` are single commands — type them.
shadow-add:
	@git shadow add -f -- tests tools/tests tools/rig examples ':(exclude)**/target/**' ':(exclude)**/__pycache__/**'

# One kernel: build + objcopy to a raw kernel image.
#   make firmware TARGET=pico2w   # a BOARD id (targets/boards/), or a host token
firmware:
	@tools/firmware.sh $(TARGET)
