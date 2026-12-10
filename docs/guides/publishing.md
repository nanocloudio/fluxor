# Publishing fluxor artefacts

This guide is for fluxor maintainers: "I just edited fluxor, how do
I get my changes into downstream projects?" A consuming project's side —
`[dependencies]`, references and pins — is in
[project-layout.md](project-layout.md).

Source: `tools/src/store_publish.rs`, `tools/src/oci_store.rs`,
`tools/src/store_sync.rs`, `tools/src/store_resolve.rs`,
`tools/src/store_remote.rs`.

## The short version

```sh
make build     # the cargo workspace (debug) and the fmods for every `[ci].targets` silicon
make publish   # fluxor publish
```

In fluxor's checkout. `fluxor publish` writes what is built into the
local OCI store in one transaction: blobs staged first, then every
`:ver` and `:latest` tag plus the project index repointed, and every
module tag the publish prepares nothing for retired — a deleted or
withheld module's, one on a shelf the project no longer declares, one
for an ABI the module is no longer built for — in a single locked
`index.json` write, so the publish lands whole or not at all. After a
publish, a project's module tags are exactly the set it prepared. It
never builds. A declared module with no
artefact on a declared ABI shelf, or one built against a stale
ABI surface, refuses the whole publish.

Runtimes are read from `target/<host-triple>/release/` and, for board
kernels, `target/<board>/`. In fluxor, `make` (`fluxor build`) builds
every one of them — the CLI, the host's runtime binary and providers, the
wasm kernel with its browser host files, each board's kernel — and
records the digest of the sources it built them from in
`target/fluxor/.runtimes.toml`. The publish refuses a runtime that is
not built, a tree with no such record, and a record whose digest is
not the tree's (an edit since the last `make`), naming `make` as the
fix; each published runtime carries that digest.
Consumers pick up the new state with `fluxor sync` (workspace
members) or `fluxor update && fluxor sync` (pinned checkouts).

## What fluxor owns and publishes

"Owned" artefacts are the ones this repo is the producer of — the
set `fluxor publish` annotates and tags, and the set the
project index (`fluxor/meta`) lists:

| Artefact | Content | Tag |
|---|---|---|
| Module crate source trees | canonical tars of `crates/fluxor-abi/**`, `crates/fluxor-sdk/**` and `crates/fluxor-rt/**`, unprefixed; `fluxor sync` extracts each to `target/fluxor/<name>/`, where `fluxor modules build` compiles it to the rlib every module links | `fluxor/src/fluxor-abi:<ver>`, `fluxor/src/fluxor-sdk:<ver>`, `fluxor/src/fluxor-rt:<ver>` |
| Contracts crate | canonical tar of `crates/fluxor-contracts/Cargo.toml` and `crates/fluxor-contracts/src/**`; `fluxor sync` extracts it to `target/fluxor/fluxor-contracts/`, where the module build compiles it and a cargo project depends on it by path | `fluxor/src/fluxor-contracts:<ver>` |
| fmod palette | compiled `.fmod` + manifest for every module this repo owns (every layer under `modules/`), per declared module ABI shelf | `<abi>/<name>:<ver>` |
| Runtimes | each process host's runtime binary and the `fluxor` CLI itself, one binary layer per host triple | `fluxor/run/<name>-<triple>:<ver>` |
| Project index | standard OCI index over the artefact manifests above; annotations carry fluxor's dependency declarations | `fluxor/meta:<ver>` |

Beyond those, a project's `fluxor publish` sweeps everything else it
ships — what lives under `packaging/`, and only that
([project-layout.md](project-layout.md)) — in dependency order, each after
what it depends on:

1. source trees;
2. fmods and runtimes (with the sources, one transaction);
3. stacks — `packaging/stack/<name>.yaml` — each recording the module
   artifacts it composes, so after the modules;
4. workload packages — `packaging/service/<name>/workload.toml` and
   `packaging/applet/<name>/workload.toml` — which may include stacks, so
   after the stacks.

One discovery finds 3 and 4; `fluxor ci`'s `packaging` phase checks exactly
those, the way the publish reads them. A subdirectory with its own
`fluxor.toml` or `.fluxor` is another project; its own `fluxor publish`
publishes what it ships. Platform stacks (`stacks/*.toml`) are fluxor's
catalog and are never swept, and example and test graphs are never
published.

Every stack and workload package is checked before anything is written. A stack that
does not parse, declares no `version`, is not at
`packaging/stack/<name>.yaml`, or composes a module that is neither the
project's own, nor pinned, nor a host-provider module, and a workload package whose source
manifest or graph does not check, refuse the publish with the reason; none
is skipped. `fluxor publish --dry-run` prints the displacement report and
lists every stack and workload package the sweep would publish, and writes nothing.
`--store <dir>` publishes the sweep into another store.

`fluxor publish --only <kind>` scopes the publish to a subset of
artefact kinds (`source`, `fmod`, `runtime`, `stack`, `package` for workload
packages). Only the
chosen kinds' tags move; the project index is rewritten over them plus the
project's other artefacts already in the store.

Only fluxor publishes runtimes; the `fluxor/run/` namespace is
reserved. A sibling "runtime" is a graph on a host's runtime binary.

One workload package publishes on its own with
`fluxor publish package <packaging/…/workload.toml | dir>`: it emits the
package, carries the `.fmod` of every module it pins, and adds it to the
project index in one transaction. Workload packages and their params are
covered in [workload-packages.md](workload-packages.md).

A publish composes every graph it ships as a check, and a graph that
builds an asset composes the asset's build-step graph. Each such
composition says what it checked in one line; its full report (boot plan,
arenas, node image) is shown only if it fails, or under `-v`. A graph you
build or run yourself reports in full.

One stack publishes on its own with `fluxor publish stack <file>`: it
checks the document, records the module artifacts it composes (the
project's own published modules, else its `fluxor.lock` pins) and adds it
to the project index as `stack/<name>:<version>`. See
[../architecture/stacks.md](../architecture/stacks.md).

A consumer never pins a stack or a workload package by hand: a graph that includes a
stack by name, and a workload package listed under `[uses] packages`, are references,
and `fluxor update` pins each from the dependency that publishes it (with a
stack's module references); a stack bound under `[uses.stacks]` is pinned
from whichever project index publishes it; an update pins exactly the
references the project makes.

A workload that brings its own modules is published the same way, on its
own. `fluxor build <graph> --emit=workload --output <dir>` takes the graph's
one `workloads:` entry — its modules and wiring written as a node graph's,
`module.port` ends and the role `node_net` for the node's network (see
[Lanes for a workload staged at runtime](../architecture/network.md#lanes-for-a-workload-staged-at-runtime))
— and writes `graph.flxa` (the subgraph as the kernel
admits it), `modules/<name>.fmod` for every module it names, and
`workload-image.json` (name, target, module ABI, ABI-surface digest,
each module's `name_hash` and SHA-256, under `env` every param bound to
the workload's environment with `{env: NAME}` — see
[A workload's environment](../architecture/scheduler.md#a-workloads-environment) —
and under `endpoints` the workload's `endpoints:`, what it listens on. The
image grants none of them: whoever creates the workload grants each as a
`CREATE` `net`/`endpoint` option, or that listen is refused).
Each module's `step_deadline_us`,
`step_deadline_burst_us` and `fault_policy` go in its module record, and the
node admits them within its own ceiling (see
[Workload step budgets](../architecture/scheduler.md#workload-step-budgets)).
`fluxor publish workload <dir>`
tags it in the local store as `<name>:latest` (or `--tag`): an OCI
artifact whose first layer is the composed graph and whose other layers are the
modules, one each. A module layer's digest is the SHA-256 of its bytes,
which is exactly the pin the node's kernel admits it by, so a node pins
what the manifest names. Its config blob
(`application/vnd.nanocloud.fluxor.workload-image.config.v1+json`) is
`{"env": [...], "endpoints": [...]}`, the `env` list of
`workload-image.json` (`name`, `module`, `param`, `required`) and its
`endpoints` (`protocol`, `port`; left out when there are none), so a puller
reads the names a workload must be given and the endpoints to grant it from
the manifest and one blob and refuses a workload missing a required name
before it asks a node; `fluxor inspect <ref>` lists them (`--json`:
`workload.env`, `workload.required_env`). `fluxor store push` serves it onward like any
other tag.

## Withholding a module

A module that builds and runs but must not ship — a licence question
still open, a provenance gate not yet cleared — declares so in its
own manifest:

```toml
[publish]
withheld = "AAC Huffman tables await provenance clearance"
```

`fluxor publish` then publishes every other module and leaves this
one out on every shelf, printing the module and its reason. Any tag
the module published earlier is **retired**: a withheld module must
not stay resolvable at a digest the project no longer vouches for.
Its input digest drops out of the staleness map too, so `fluxor ci`
and `workspace publish` do not report as stale an artefact no
publish will ever produce.

The reason is required; an empty one is a manifest error. Building,
testing, linting and local graphs are unaffected — withholding is a
distribution decision, not a build one. Delete the table to publish
the module again.

## What a manifest carries, and what it deliberately does not

A manifest records facts **derived from the artefact**:

- `io.fluxor.abi-surface` — the epoch. Consumers hard-fail on an
  artefact without it, so nothing consumable can skip a publish.
- `io.fluxor.input-digest` — token-canonical digest of the
  artefact's actual inputs (module source dir for fmods, the tree
  itself for source artefacts). This is what makes downstream
  staleness advisories exact: comment and formatting churn is
  digest-neutral. It is a *staleness* signal and not a content
  address — it does not cover the toolchain or the catalog, so two
  artefacts with different bytes can share one.
- `io.fluxor.kind`, `io.fluxor.project`, `io.fluxor.module.name`,
  `io.fluxor.module.target`.

Facts about the **publishing run** live beside the manifest, in the
store's `provenance/` table: `local-build` vs `published`, the git
revision, and the ci digest (recorded when the artefact's current
input digest matches the last green verification stamp under
`target/fluxor/` — information, never a gate). Read them with
`fluxor store ls` or `fluxor inspect`.

A publish requires a clean tree: `fluxor publish` refuses a project with a
changed tracked file or an untracked file not ignored, so the revision it
records is the one it built.

That split is what makes a publish cheap. Because the manifest is a
pure function of content and identity, **re-publishing unchanged
content produces a byte-identical manifest**: the digest does not
move, nothing is displaced, no sweep runs, and no downstream
`fluxor.lock` pin changes. `fluxor update` reports it as
`0 changed`. Were `source-rev` carried *inside* the manifest instead,
every publish would rewrite every manifest and strand every pin in
every consumer, whether or not a single module had changed — which is
why it is not.

`fluxor publish` records every project artefact as `local-build`;
only `fluxor publish package --published` records `published`.
`local-build` is ordinary dev flow: every publish is a real,
consumable store write, distinguished by its provenance record, not
by filename or a separate shelf.

## Who is holding what: the pin ledger

A `fluxor.lock` pins a manifest digest precisely so it stops moving
with the tag, which makes pins a garbage-collection root class the
store cannot see by looking at itself. It keeps a **ledger** of
them: `pins/<hash>.toml` in the store, one file per checkout,
written whenever a checkout writes its lockfile. Registration is
automatic — there is no list to maintain. Reading pins registers
nothing, so a graph run from a copy of a lockfile (a test sandbox)
holds no root; and a checkout under the system temporary directory
never registers, because it is made to be deleted and the ledger
lists what a collection must spare.

Anything any checkout pins is a root. Membership of
`~/.fluxor/workspace.toml` decides who is epoch- and
currency-checked; it has nothing to do with who is allowed to hold a
digest, so a consumer missing from it is protected all the same.

Register a checkout whose lockfile was written elsewhere — a fresh
clone:

```sh
fluxor store adopt /path/to/checkout   # or, with no argument, this one
```

A publish that displaces a manifest another checkout still pins says
so, naming the checkouts. Retiring a tag counts as displacing it. The
report is computed before anything is written:

```sh
fluxor publish --dry-run       # print the report and the tags it would retire; write nothing
fluxor publish --strict-pins   # refuse, writing nothing, rather than leave anyone's pin stale
```

A plain publish prints the report after it commits.

Symmetrically, `fluxor update` names the digests it stops holding
that somebody else still does — the moment a consumer's own
re-resolve stops being the thing keeping a manifest reachable.

## Collection: quarantine, then `gc`

A sweep can only prove it did not *find* a root, and the cost of
being wrong is an artefact nobody can rebuild to the same digest.
So a publish's sweep **moves** superseded blobs to `quarantine/`
rather than deleting them, and any read brings them straight back.

The publish sweep only ever looks at the manifest it just displaced,
so it is not a collector. That is a separate, deliberate verb:

```sh
fluxor store gc --dry-run              # what is unreachable, and how much
fluxor store gc                        # quarantine it; delete what has sat in
                                       # quarantine for 30 days
fluxor store gc --retain-days 7
fluxor store gc --forget-missing       # also drop ledger entries whose
                                       # checkout is gone (an unmounted repo
                                       # looks exactly like a deleted one, so
                                       # this is never automatic)
```

## First-time setup (per developer machine)

```sh
make install
```

Bootstrap only — the first build on an empty-store machine. It
builds the CLI and the launcher, runs that CLI's `fluxor build`
(everything a publish ships, as `make` does) and its full
`fluxor publish` (the CLI, the runtimes, the modules and the board
kernels, at one epoch), installs
the launcher at `$BINDIR/fluxor` (default `$CARGO_HOME/bin`, else
`~/.cargo/bin`; it resolves the CLI in the store and execs the
content-addressed blob), and links the rig backends under
`$XDG_DATA_HOME/fluxor/backends` (else `~/.local/share/fluxor/backends`).
After that there is no installed copy to go stale: every
`fluxor publish` repoints `:latest`, and the next invocation outside
any project is the new CLI. An empty store
reports the path back here:
``no fluxor CLI in store — run `make install` from a fluxor checkout``.

Inside a fluxor checkout the launcher does not run the store's CLI:
it builds the checkout's own (`cargo build --release -p fluxor-tools`,
incremental) and runs that, so `make`, `make ci` and `make publish`
run the CLI of the tree they build, after an ABI-surface change too.
A failed build stops there, naming the tree. The CLI makes the same
check when it starts, so a store CLI reached any other way hands off
as well. `FLUXOR_TREE_CLI=0` runs the store's CLI inside a checkout.

Inside any other project the launcher runs the CLI the project's
`fluxor.lock` pins for the host (`kind = "runtime"`, `name = "fluxor"`),
as it runs every other pinned artifact: the CLI, the host runtime and the
host providers then all speak the ABI surface the project was resolved
against, so a publish of a newer surface leaves the project building and
running unchanged. The project moves with `fluxor update` (or, for the
artifacts of workspace members, `fluxor sync`); those two verbs run the
store's `:latest` CLI, the one the new pins name, and every later launch
runs it from the pin. The project is found as the CLI finds it
(`$FLUXOR_PROJECT_ROOT`, else the nearest `fluxor.toml` or `.fluxor` at
or above the working directory). An applet launch, through its link or
`fluxor exec <name>`, runs the CLI pinned by the project the applet was
installed from, wherever it is launched, since that is the project its
launch composes for. A lock that pins no CLI for the host, and any other
launch outside a project, run `:latest`; `FLUXOR_PINNED_CLI=0`
runs `:latest` inside a project too. A pinned CLI the store no longer
holds is an error naming the lock, never a quiet fallback to another
surface. The pin ledger (`store/pins/`) keeps every pinned blob from
collection, and the launcher also runs a pinned CLI a sweep quarantined.

## Daily: keeping downstream projects current

One flow. Whether the consumer is a workspace member or a pinned
checkout changes only how it resolves, never how you publish.

```sh
# in fluxor/, after editing
make && make ci && make publish  # fluxor build, fluxor ci, fluxor publish
```

`make` rebuilds the runtimes and kernels as well, so the publish
carries every CLI, host runtime and kernel change; after an
ABI-surface change it regenerates the pin first.

- **Publish is always explicit.** Sync never builds or publishes on
  fluxor's behalf. `:latest` means "most recently published digest"
  and moves only when you run publish.
- **Workspace members** (`~/.fluxor/workspace.toml`) pick the
  change up on their next `fluxor sync`: sync repoints the artefacts
  already in the consumer's `fluxor.lock` to `:latest` and writes the
  resolved digests through, so the change is visible as an ordinary
  lockfile diff. An artefact fluxor publishes for the first time
  arrives with `fluxor update`.
- **A member's working tree is not read.** A consumer computes the ABI
  epoch from its CLI and resolves stacks, target descriptors and the
  manifests of the host-provider modules Fluxor's runtimes realise from the
  `fluxor-catalog` source it syncs (`target/fluxor/fluxor-catalog/`), so
  an edit in progress in Fluxor's checkout reaches no consumer. A module
  of another project resolves from that project's pins; no project reads
  a checkout of a project it does not depend on. To build
  against Fluxor work not yet published, name the checkout under
  `live_trees` in `~/.fluxor/workspace.toml`
  (`live_trees = ["/path/to/fluxor"]`); the epoch and the catalog then
  come from that tree, and a tree that does not parse is reported by
  name.
- **Board kernel images are runtimes.** Fluxor publishes each board's
  `firmware.elf` and `firmware.bin` it has built; sync writes them to
  `target/<board>/`, where a firmware-image build and a rig scenario read
  them, so a consumer needs no Fluxor checkout to build for a board.
- **Pinned checkouts** stay on their digests until they run
  `fluxor update`, which also pins every stack and workload package the project
  references by name.
- **SDK edits flow the same way.** Source trees are artefacts:
  editing `crates/fluxor-abi/src/lib.rs` and publishing repoints
  `fluxor/src/fluxor-abi:latest`; the consumer's next sync
  re-materialises `target/fluxor/fluxor-abi/` from the new digest.

### Where built modules are read from

Every command that loads `.fmod` artefacts (`fluxor run`, including
`--replicas`, `fluxor build`, `fluxor flash`, `fluxor modules resolve`,
workload package staging) takes its module root from one rule, first match wins:

1. `--module-root <dir>`;
2. `$FLUXOR_MODULE_ROOT` (an empty value counts as unset);
3. `target/fluxor/<abi>/modules/` under the project root, where
   `fluxor sync` and `fluxor modules build` put them.

A root named by 1 or 2 must be an existing directory holding at least
one `.fmod`; a missing or empty one is an error, never a fallback to
the next rule. Relative paths are taken against the current directory.
The root is one module ABI's directory, so a graph run for a target
on another ABI needs its own. `fluxor modules resolve --target T`
prints the answer for a target (a board resolves to its silicon's ABI
shelf), so scripts need not spell the layout.

### Forgotten-publish safety net

Sync in a consumer compares each live member artefact's current
input digest against the published annotation and warns per
artefact — e.g. `warning: module 'tls' inputs changed since publish
(fluxor)` — then proceeds. `fluxor workspace publish --dry-run` lists
the stale artefacts of every member.

### Batching: `fluxor workspace publish`

When several workspace members are stale (typically after an epoch
move, which leaves every published fmod at a stale epoch), one verb
publishes them all:

```sh
fluxor workspace publish
```

For every member with an artefact that is unpublished, has changed
inputs or carries a stale epoch, it syncs the member, runs
`fluxor modules build --all` there (modules only; runtimes are
published as found) and publishes, topologically ordered by the
members' `fluxor.toml` dependency declarations. It
aborts at the first member whose build or publish fails; the
already-published prefix stands (each member's publish is
transactional, so the prefix is a coherent store state). A member whose
tree is not clean once synced (its sync moved `fluxor.lock`, say) is
refused like any publish: commit it and run the verb again.

## Gating a publish: `fluxor ci`

`fluxor ci` runs every phase even when an earlier one fails and exits
non-zero if any failed; `fluxor ci --help` lists the phases and the
`--skip` values. Its subprocess phases (cargo, the node shims, the
project e2e scripts, the kernel link) run against the `fluxor` that is
running the gate: their `PATH` begins with a directory whose `fluxor`
is that binary, and `$FLUXOR_BIN` names it, so a stale installed CLI
never tests the wrong tool. The module build and the `host-binary`
phase run ahead of every test phase on every run (each a no-op when
current), so the tests and e2e scripts always load modules and a
host runtime binary built from the tree under test.
`--skip` is refused when `$CI` is set, and a run with any skip records
no green stamp, so a publish never records a ci digest the gate did
not cover.

## Version discipline

`[project].version` in `fluxor.toml` is a label: it becomes the
`<ver>` component of every published tag, carried for human
readability. Resolution never orders versions — `:latest` is the
only tag with semantics, and consumers pin digests. Keep the label
meaningful (bump it when you'd want the tag to read differently in
`fluxor store ls` / `fluxor inspect`), and don't expect a bump to
do anything mechanical.

## The epoch (ABI surface)

Cross-artefact compatibility is the epoch — the ABI-surface digest
annotated on every artefact — not a version number.
`fluxor abi-regen` is the epoch's single writer, and `make`
(`fluxor build`) runs it whenever the ABI surface genuinely moves (wire
structs, opcodes, contract IDs): it regenerates the pin, rebuilds the
CLI, and builds everything else under the CLI that carries the new
epoch; `make publish` then moves the whole set to it at once. Wire-stable improvements (faster crypto,
new modules, better algorithms) leave the epoch untouched and cost
consumers nothing.

An epoch move cascades by design: every published fmod's epoch goes
stale at once, `workspace publish` republishes everything, and consumers'
sync enforces epoch homogeneity across their resolved set (a
mixed-epoch lockfile is a hard error naming `fluxor update`). Live
members must additionally match the *current* surface; that hard
error names `fluxor workspace publish`.

## Naming a released set

A release is a cross-project resolved state, which no single repo's
git history can name. Snapshot it:

```sh
fluxor store snapshot <name>       # one OCI index over every tagged artefact in the store
```

Snapshots are also GC roots — everything a snapshot references is
retained. A consumer restores one with
`fluxor update --from snapshot/<name>` followed by `fluxor sync`.

## Inspecting store state

```sh
fluxor store ls                # everything in the store
fluxor inspect <ref>           # sha256:… or tag: kind, tags, epoch vs current
                               # surface, input digest, content address,
                               # every provenance record, layers
fluxor store fsck              # every pin every checkout holds: resolvable,
                               # quarantined, dangling or dead; sole-held pins;
                               # reclaimable bytes. Read-only, safe to run
                               # while others publish. --repair restores
                               # from quarantine and never deletes.
fluxor workspace status        # members, and live or pinned-only mode
```

`fsck` is the one to run when a build says an artefact is not in the
store. A **dead** pin is a loss, not a repair job: rebuilding mints a
different digest, so it is a re-pin rather than a recovery, and the
report says so.

The store is a real on-disk OCI image layout
(`$XDG_DATA_HOME/fluxor/store`, typically
`~/.local/share/fluxor/store`, override `$FLUXOR_STORE`; an empty
value counts as unset). Its blobs, manifests, indexes and tags are
standard OCI; `provenance/`, `pins/` and `quarantine/` are local side
tables.

## Sharing through a registry

The store is local; a registry is reached only by two explicit verbs:

```sh
fluxor store push <local-ref> registry.example/fluxor/x:1.0   # blobs, then the manifest
fluxor store pull registry.example/fluxor/x@sha256:<hex>      # or :<tag>; --as <local-tag>
```

Both speak plain OCI distribution v2 over HTTPS (rustls against the
webpki roots; `--ca <pem>` adds a private anchor). `http://` is used
only when the reference spells it. No credentials are sent. Redirects
are followed only within the same scheme, host and port.

A pull stores the manifest byte for byte as served, so the local
digest is the registry's, and hashes every blob against the digest
its manifest names before it lands. A `@sha256:` pull is checked
against that digest. A tag pull takes the digest the bytes hash to;
when the registry sends `Docker-Content-Digest` it must agree. Pin
the digest a tag pull reports.

## When something is wrong

- ``no fluxor CLI in store — run `make install` from a fluxor
  checkout`` — empty store or missing CLI tag; run the bootstrap.
- **fluxor's runtimes are not all built from this tree** — a runtime
  is missing, or the tree changed since the last `make`; run `make`
  (it builds every runtime and kernel), then publish.
- **Building the CLI of the fluxor tree failed** — the launcher could
  not build the checkout's CLI; fix the build, or run the store's CLI
  with `FLUXOR_TREE_CLI=0`.
- **A live member's artefact has no `:latest` tag** — the member
  has never published; the error names `fluxor publish` in that
  member.
- **A consumer errors on an artefact lacking the epoch annotation**
  — its producer must publish; the error names `fluxor publish`
  there.
- **A consumer reports a mixed-epoch lockfile** — the resolved set
  straddles an ABI-surface move; `fluxor update` in the consumer
  advances the whole set.
- **A consumer's sync reports a pinned digest missing from the
  store** (the error names `fluxor update`) — the store this machine
  uses does not hold the pinned manifest (a different `$FLUXOR_STORE`,
  a store populated from nothing, or a `fluxor store gc` that collected
  bytes no registered checkout pinned).
  `fluxor update && fluxor sync` repins to what the store holds, or
  `fluxor store pull` fetches the pinned artefact from a registry.
  `fluxor store fsck` says which pins are dead.
- **`fluxor.lock` does not parse** — `fluxor sync` and `fluxor
  update` refuse it; update will not rewrite a lock it cannot read.
  Correct it, or delete it and run `fluxor update`, which writes every
  pin again from `[dependencies]` and the project's references.
- **The module build reports an artefact name collision** — two
  module sources (a `<module>-<variant>` and a module directory of
  that literal name) would produce the same `<name>.fmod`; the
  error names both manifests. Rename one.

## Related reading

- [`../architecture/abi_layers.md`](../architecture/abi_layers.md) — what's actually in the ABI layer
