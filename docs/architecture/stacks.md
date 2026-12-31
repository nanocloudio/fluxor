# Stacks

Source: `tools/src/stack_expand.rs`, `stacks/*.toml`, `tools/src/target.rs`
(platform stacks); `tools/src/stack.rs`, `tools/src/packaging.rs`,
`tools/src/store_cli.rs` (`publish stack`), `tools/src/store_resolve.rs`
(references), `tools/src/oci_store.rs` (`prepare_stack`) (published stacks)

## Overview

A stack is a set of modules and the wiring between them that a graph takes
in whole instead of writing out. There are two ways a stack enters a graph:

| | Platform stack | Published stack |
|---|---|---|
| Owned by | fluxor | any project |
| Lives in | `stacks/<name>.toml` in fluxor's catalog | `packaging/stack/<name>.yaml` in its owner's tree |
| Enters a graph by | `platform:` naming it | `include:` naming it, with an instance name |
| Selected by | matching the board and target | a file path, or its name |
| Parameterised by | board defaults and chained param sources | typed `params:` the includer binds |
| Reached through | the ports its variant injects | its named `exports:` |
| Distributed as | part of fluxor's catalog | an OCI artifact, `stack/<name>:<version>` |

A platform stack answers "what substrate does this board need"
([Platform stacks](#platform-stacks)). A published stack answers
"how is this subsystem composed": a storage node, a store replica, a
broker, shaped once by the project that owns it and instantiated by any
graph that wants one.

A graph may use both. Includes expand first, on the parsed graph, ahead of
platform stack expansion and placement, so platform stacks and every later
pass see an ordinary graph.

## Platform stacks

A graph YAML declares a `platform:` section naming the stacks it wants
(`net`, `audio`, `display`, `storage`, `pointer`, `keyboard`, `gamepad`,
`midi`, `debug`, `cli`); each stack is a profile file under `stacks/`
containing two kinds of injection block:

- `[[variant]]` — exclusive. Exactly one is selected by a
  specificity-scored match against board and target metadata (board name,
  phy, NIC). This answers "which driver / phy shape does this board use?".
- `[[overlay]]` — additive. Every overlay whose match predicate holds is
  applied on top of the variant (debug netconsole, pcap sink, and similar
  optional layers).

A selected variant injects concrete modules, wiring, params, and services
into the config before the ordinary generation pipeline runs. The `net`
stack, for example, injects `virtio_net + conn_guard + ip` on qemu-uefi-arm64,
`cyw43 + wifi + ip` on pico2w, and `rp1_gem + conn_guard + ip` on pi5 —
three different substrate stacks under one unchanged node graph.
Board defaults (e.g. `net → {phy: wifi, nic: cyw43}`) come from the target
descriptor, so most configs need only name the stack.

Module params inside a stack resolve through `|`-chained sources:
`env:VAR` (environment), `user:KEY` (merged user platform fields),
`host:PATH` (a dotted path into the host config: `$FLUXOR_HOST_CONFIG`,
else `$XDG_CONFIG_HOME/fluxor/host.toml`, `~/.config` when that is
unset), `provision:KEY` (the board's provisioning record, at boot), or a
literal. The first source that resolves wins. `provision:KEY` always
resolves — to a `${provision:KEY}` reference the board answers
([provisioning.md](provisioning.md)) — so it is the chain's last link: the
`net` stack's Wi-Fi SSID and password end in `provision:wifi.ssid` and
`provision:wifi.psk`, so an image built without them takes them from the
board. A `required` token turns "nothing resolved" into a build-time error,
so safety-critical params cannot fall back silently; a `warn` token only
reports it.

A project may override one platform stack by carrying its own
`stacks/<name>.toml`; every other name resolves to fluxor's catalog. The
catalog (`stacks/` and `targets/`) is fluxor's own; a project's
`fluxor publish` never sweeps it.

## Published stacks

A published stack is a parameterised piece of graph: modules, the wiring
between them, typed params and named exports. One project owns it; another
project's graph includes it by name, binds its params and wires to its
exports.

Applications compose sibling subsystems: a registry composes a storage
node, a control plane composes a store replica. A stack lets the owner of
the subsystem own its shape — which modules, of which types, wired how, with
which knobs, reachable through which ports — while the includer owns the
instance: the name it is known by, its param values, where it is placed and
what its exports connect to. The composer validates the result like any
other graph; neither side edits the other's text.

| | Owned by | Lives in |
|---|---|---|
| Modules, types, variants | stack | `modules:` |
| Internal wiring | stack | `wiring:` |
| Which knobs exist, their types and bounds | stack | `params:` |
| Which ports the outside may reach | stack | `exports:` |
| Instance name | includer | `include[].as` |
| Param values | includer | `include[].params` |
| Placement | includer | `include[].node` |
| What the exports connect to | includer | the graph's `wiring:` |
| Target, platform stacks, scheduler, domains | includer | the graph |

The rest of this document describes published stacks.

## The stack document

```yaml
stack: sealed_volume             # the name; marks the file as a stack
version: 0.1.0                   # the published version
description: A file-backed block device sealed by crypt_block.

params:
  image:
    type: string
    required: true
    example: volume.img
    description: The host file holding the sealed container.
  key:
    type: string
    required: true
    example: volume
    description: The vault label of the volume's master key.
  block_size:
    type: integer
    default: 512
    min: 512
    max: 4096

exports:
  blocks: seal.blocks            # an internal port the includer may wire
  status: seal.status

modules:
  - name: disk
    type: file_block
    path: ${param:image}
    volume: platform             # the host's filesystem, not the one built on it
    block_size: ${param:block_size}
  - name: seal
    type: crypt_block
    key: ${param:key}
    block_size: ${param:block_size}

wiring:
  - from: disk.blocks
    to: seal.lower
```

A stack carries exactly these keys: `stack`, `version`,
`description`, `params`, `exports`, `media_types`, `modules`, `wiring`,
`timeout_s`. A `target`,
`platform`, `scheduler`, `services`, `execution` or any other graph-wide
setting is refused, because it belongs to the graph that includes the
stack.

### Names

`stack:` is `[a-z][a-z0-9_-]*`, at most 64 bytes. It is a store tag
component, and it is ecosystem-unique: a name another project has
published into the store is refused. `version:` is a string (quote a numeric one) and is
required to publish. It is a store tag, `[A-Za-z0-9_][A-Za-z0-9._-]*` of at
most 128 bytes, and is never `latest`, which every publish moves.

### Params

Params are declared exactly as every graph's
([workload-packages.md](../guides/workload-packages.md#the-graph-and-its-params)),
with the same rules:

| Field | Meaning |
|---|---|
| `type` | `string`, `integer`, `boolean` or `file` |
| `required` | the includer must supply it; it then declares no `default` and declares an `example` |
| `default` | the value of an optional param; every optional param has one |
| `min`, `max` | inclusive bounds, integers only |
| `description` | shown when a required value is missing |
| `example` | the value a check without an includer renders with |

A param is referenced as `${param:<name>}` inside a module entry's values or
an edge's attributes. A scalar that is exactly one placeholder takes the
value's type (`block_size: ${param:block_size}` is an integer); a
placeholder inside other text interpolates, and a boolean may not appear
there. Substitution works on the parsed document, never its text, so a value
is data: it cannot open a mapping, add a module or add an edge.

The stack's shape takes no params. A module's `name`, `type` and
`variant`, every wiring endpoint and every export are literal. Every
placeholder must be declared, and every declared param must be used.

No graph is read against the environment, a stack included: a `${VAR}`
in one is refused. What a published stack means cannot depend on the
environment of whoever builds it; a value the includer's caller has is the
includer's own param, which it forwards.

### Exports

`exports:` maps an export name (`[a-z][a-z0-9_]*`) to one internal
`module.port`, or to a non-empty list of them. The includer can wire only
exports, so everything else stays private to the stack. An export
has no direction of its own. It stands for its endpoint, and the port's
manifest decides whether it can appear on the `from` or the `to` side of an
edge. A list fans an edge out: with `feed: [left.in, right.in]`, an edge
from `src.out` to `inst.feed` becomes one edge to each endpoint, each
carrying the edge's attributes. Each expanded edge is validated on its own,
so a list mixes no directions.

Privacy holds against platform stacks too. A member of an included stack
never satisfies a platform stack's module of the same type, so a stack
carrying its own pointer driver leaves `platform: { pointer: {} }` adding
the one the graph names as `pointer`. (The host net provider is one per
graph: it serves the node's `net_route` and `net_policy`, so a second is
refused.) A module the graph declares itself does
satisfy it, and the platform's is then skipped. A platform module whose name
an included member already has is refused, which `as:` resolves.

### Modules and wiring

Modules are the graph's module entries: a mapping with a `name`, an
optional `type` and `variant`, and the module's params. A bare name is
shorthand for `{ name: <name> }`. Names are unique and carry no `.`. A
module may not carry `node:`: where a stack runs is the includer's
decision.

Wiring is the graph's edge form, `{ from, to, … }`, and names only the
stack's own modules. A port outside the stack, such as the platform net
module's `net_out`, is reached by exporting the internal port and letting
the includer wire it.

## Including a stack

```yaml
include:
  - stack: sealed_volume.yaml      # a file path, relative to this graph
    as: data                       # the instance name
    params:
      image: data.img
      key: data
  - stack: sealed_volume           # by name
    as: scratch
    params: { image: scratch.img, key: scratch, block_size: 4096 }

modules:
  - name: fs
    type: fat32
  - name: log
    type: debug

wiring:
  - from: data.blocks              # <as>.<export>
    to: fs.blocks
  - from: data.status
    to: log.data
  - from: scratch.status
    to: log.data
```

An include entry carries `stack`, `as`, and optionally `params`, `node`
and `when`; any other key is refused.

- **`stack`** is a bound name when it begins with `@`
  ([Bound names](#bound-names)). Otherwise it is a file path when it
  contains `/` or ends in `.yaml` or `.yml`, and is resolved against the
  including graph's directory. Otherwise it is a stack name: the project's own
  `packaging/stack/<name>.yaml`, else the stack its `fluxor.lock` pins
  under that name ([References](#references)).
- **`as`** is `[a-z][a-z0-9_]*`. It names the instance. It must differ from
  every other include's `as` and from every module name.
- **`params`** binds values. Every value is held to its declaration: an
  unknown name, a value of the wrong type, an out-of-bounds integer and a
  missing required value are all refused, together, naming the include. A
  `file` value is taken relative to the including graph and becomes the
  file's absolute path; the file must exist. A value that is exactly
  `${param:<x>}` forwards the including graph's own param `x`: it is
  accepted when the two are declared with the same type — integer to
  integer, string to string, boolean to boolean, file to file — and an
  integer's declared range lies inside the stack's, and it stays a
  placeholder the graph's values render. A value with a placeholder inside
  other text is a string. The forward is checked when the graph is read and
  when a workload package carrying it is emitted.
- **`node`** places the whole include (see [Placement](#placement)).
- **`when`** makes the include optional: `when: ${param:<name>}` names a
  boolean param of the including graph (a literal `true` or `false` is
  accepted too). Anything else is refused. When the value is false, the
  include contributes no modules and no edges, and an edge the graph draws
  to one of its exports is dropped. Every other check still applies: an
  edge naming an undeclared include or an export the stack does not declare
  is refused, and the include's prefixed names stay taken, so whether a
  graph composes never depends on which includes are on. A port a dropped
  edge leaves unwired is held to the rules for any unwired port.

  `when` is on an include and nowhere else, so every condition in a graph
  sits in one place. An optional part is a stack, and an optional single
  module is a stack of one. A workload's include takes `when` the same
  way, from the graph's params. Each combination of values is its own
  graph and its own image; images share module layers by digest, so an
  extra combination costs only what differs.

### Bound names

A graph that needs a capability another project provides (an HTTP
client, a file server, a store) names what it needs rather than who
provides it:

```yaml
include:
  - stack: "@http_client"
    as: web
    params: { protocol: 0 }
```

The project the graph belongs to says which stack fills the name, in
`fluxor.toml`:

```toml
[uses.stacks]
http_client = "client_stack"     # bound name = stack name
```

The name after `@` follows the stack-name rule, and the `@` is tested
before the path rule, so `@name` is never a file (a stack file whose
name begins with `@` is written `./@….yaml`). Everything else about the
include is unchanged: `as`, `params`, `node` and wiring to
`<as>.<export>`. A bound include may appear wherever an include by name
may, in a graph's `include:` and in a workload's.

At expansion the bound name resolves through the project's
`[uses.stacks]`, never through the environment, then takes the path a
stack name takes: a value naming one of the project's own stacks
resolves to its `packaging/stack/<name>.yaml`, else to the stack
`fluxor.lock` pins. An unbound name is refused, naming the line to add;
every error past the binding names the include, the bound name and the
stack it resolved to. A bound name means "a stack whose params and exports
fit this include": the composer holds the stack to the include as it holds
any stack, so a provider may declare more params, each with a default, and
more exports. Whoever writes the include documents the name; the CLI
documents the interfaces it composes against: `@file_server`
([wasm_browser_host.md](wasm_browser_host.md#serving)) and the build step
([Build-time assets](#build-time-assets)).

### Build-time assets

A build step runs a stack the project binds over a source file and keeps
what it writes. A graph uses the result in one of two ways:

- **`assets:` gives a file the module opens**: a font pack, a document, an
  image. The param carries a reference, `${asset:<name>}`.
- **`build:` on a blob param gives bytes inside the config**: a compiled
  table or program the module reads from its params, at most 65,535 bytes
  ([Bytes in a blob param](#bytes-in-a-blob-param)).

**A secret is never a build input or output.** Results lie unencrypted in
the asset cache, under `target/`, and in the images and packages that
carry them.

A graph declares the files it carries under `assets:`. An entry is a path,
relative to the graph's directory, or a map:

```yaml
assets:
  - art/logo.png                          # named by its basename
  - { path: art/font.bin, name: font }    # named explicitly
  - { path: [art/a.png, art/b.png], name: faces }  # a list: faces.0, faces.1
  - name: album_browser.doc               # built at build time
    build: "@document_compiler"
    from: ../documents/album_browser.html
```

A map takes `name` and either `path`, or `build` and `from` (and, for a
build, `params`); any other key is refused, as is a name that is not one
path segment or that two entries share. `build` is a bound name (`@<name>`, bound under `[uses.stacks]` like
any include's), and `from` is a file or a directory, relative to the graph.
`fluxor update` pins the binding as it pins every other, and refuses a
tracked graph whose asset names an unbound name, naming the file.

A build step's `params` are a map of strings, numbers and booleans that
pass to its stack beside `input` (which they cannot set). A
`${asset:<name>}` in them names an asset declared **earlier** in the list,
and resolves to that asset's file, since the step runs on the build's process host. Assets
build in the order they are declared, so a document compiler can read the
glyph packs built before it:

```yaml
assets:
  - name: sans.gpk
    build: "@font_baker"
    from: ../fonts/DejaVuSans.ttf
    params: { sizes: "16,24", scales: "1,2" }
  - name: page.doc
    build: "@document_compiler"
    from: ../documents/page.html
    params: { fonts: "${asset:sans.gpk}" }
```

**One asset per file.** A build step whose `from:` is a list builds one
asset per element, in order, each its own step with its own key: element
`i` of the entry named `<n>` is the asset `<n>.<i>`. The list is a graph
param declared `list: true` (one per file the caller gives,
[workload-packages.md](../guides/workload-packages.md), "The graph and its
params"), or written out:

```yaml
params:
  fonts: { type: file, list: true }
assets:
  - name: face.gpk
    build: "@font_baker"
    from: ${param:fonts}                  # two fonts: face.gpk.0, face.gpk.1
    params: { sizes: "16,24" }
```

An empty list builds nothing. A `path:` may be a written-out list too, each
element a file carried as it is. The entry's name names its elements
together: `${asset:face.gpk}` is each element's value joined by `,`, in
order, and `""` for an empty list, always as the whole value (inside a
longer one it is refused). In a later build step's params it is the
elements' files joined, refused when a path holds a `,`. An element is never
named on its own (`${asset:face.gpk.0}` is refused): how many there are is
the run's choice. A list holds at most 16 elements; an asset name holds no
`,`, and an entry named like an element of a list (`face.gpk.3`) is
refused.

A module param names an asset with `${asset:<name>}`:

```yaml
modules:
  - name: viewer
    document: ${asset:album_browser.doc}
```

It resolves by the graph's target family, on the parsed graph, after
`${param:}` placeholders are rendered:

| Family | `${asset:<name>}` is |
|---|---|
| `wasm` | `asset://<name>`, served from the wasm bundle's `fluxor.assets` section through the FS contract |
| a process host's | `asset://<name>`, which the node's `fs` opens as the asset's file (a path entry's file, or a built asset's `target/assets/<inputs>/<name>` under the graph's project) through the node image's asset table |
| `rp2`, `bcm`, `uefi` | `program:<slot>`: the asset is a program of the module instance, carried in the node image and read in place; a list's elements are each a program, `program:<a>,program:<b>` |
| any other | refused, naming the families that give a module an asset |

On `wasm` and a process host the placeholder may also sit inside a longer value
and anywhere in the graph. On a process host the build records each declared
asset's name and the absolute path of its file in the node image's
configuration (its `ASST` section), and the runtime's `fs` opens
`asset://<name>` by that table, read-only; `asset://<name>/<rest>` opens a
file under an asset that is a directory (a `..` segment is refused). A param
so carries a few bytes per asset wherever the project lies. A platform
other than a process host refuses an image with an asset table. On a family whose node image carries programs
the asset becomes a **program of the instance whose param names it**
([module_architecture.md](module_architecture.md), "Programs"): the build
appends `{ file: <the asset's file>, kind: <its name> }` to the instance's
`programs:` (its one `program:` becoming the first of the list), in the
order of the param names that name an asset, and the param reads
`program:<slot>`. Two params of one instance that name one asset share the
slot; two instances each carry their own copy, because every owner's
programs lie in a region of their own. There the placeholder is the whole
value of a module param and nothing else: inside a longer value, outside a
module's params, or in a workload's module (a workload image carries no
programs, and the kernel finds programs only for the node graph's own
modules) it is refused, naming the module and the param.

A param takes an asset only if its module says so. The module's manifest
marks it:

```toml
[[params]]
name = "document"
asset = true
```

and the module opens the value with `fluxor_rt::asset::open`, which tells
the three forms apart: a program it reads in place where the kernel
answers an address (flash on an RP board, the loaded node image on
aarch64), a program it reads through `PROGRAM_READ` where there is none,
or a file for the FS contract. On a host-provider module the mark is one more key
of the param's `[[params]]` entry, which must be a `str`. A graph that
gives an asset to a param not marked is refused on every family, naming
the module, the param and the manifest lines to add. The build records the
params it resolved under the module entry's `asset_params` key for that
check; the key is never written in a graph.

A param that takes a list asset is marked `asset = "list"`, and the module
reads the value with `fluxor_rt::asset::each`, which yields each asset's
value for `open`, none for an empty list. A list asset given to a param
marked `asset = true` is refused the same way, naming the manifest line to
change (the build records such params under `asset_list_params`); a param
marked `"list"` also takes a single asset, and a required one is satisfied
by an empty list.

A name `assets:` does not declare is refused, naming the graph. So is an
entry whose `path:` does not open or whose `from:` does not exist, by a
check as by a build. Resolving a placeholder never builds anything, so a
check (`fluxor build --check`, `fluxor ci`,
`fluxor run --validate-only`) renders the path a build would write
without running a build step.

**Limits on a board.** Assets count as programs: 255 a node image and 256
an instance, and the refusal names the asset that crossed. An RP node
image, assets included, fits one graph slot of the board's flash
(`flash_layout::graph_flash`; 1,120 KiB on a 4 MiB part with the RP2350
kernel reserve), and an image past it is refused naming the slot, the
image and its three largest programs. An `isolated` instance reads its
programs through one MPU region: the RP2350 draws any 32-byte-granular
span, while the RP2040 needs a power-of-two region aligned to its size, so
there the build plans the region at its address in the image and in both
graph slots and refuses one the MPU cannot draw, naming the instance, the
region and the remedies (`protection: contained`, a smaller asset, or an
RP2350 board).

**Building.** `fluxor build`, and with it `fluxor run` and a scenario's
component builds, builds every `build:` entry first, for any target. For
each, it composes a graph for the process host the build runs on, in the
graph's own project, under `target/assets/.build/<inputs>/<name>/`:

```yaml
target: <the build host's target>
platform: { cli: { files_dir: out } }   # under the work directory the step runs in
include:
  - stack: "@document_compiler"
    as: build
    params: { input: /abs/path/of/from }
wiring:
  - { from: build.output, to: cli_out.file0_in }      # each output, in name order
  - { from: build.requires, to: cli_out.file1_in }    # if the stack exports it
  - { from: build.diagnostics, to: cli_out.err_in }   # if the stack exports it
  - { from: build.exit, to: cli_out.exit_in }         # if the stack exports it
```

It builds that graph and runs it on the project's host runtime (the
host's runtime binary `fluxor sync` installs under
`target/<host triple>/release/`). Each of the stack's byte exports other
than `diagnostics` and `exit` is an output, at most eight with
`requires`: `cli_out` writes each to its file under the work directory and
puts the file in place only once its stream ended whole. The step's value
is the output its `output:` names (`output` when unwritten), kept as the
asset's file, `target/assets/<inputs>/<name>`. `<inputs>` is a digest of
what builds the asset — the bound name, `from:`, and its params with each
`${asset:}` resolved — so two graphs of one project that build one name
from different params each keep their own file, and a run on a process
host reads the bytes its own graph built. From there a built asset is a
file like any other: a wasm bundle bakes it, a module on a process host
reads it by path, and a later step builds from it (`from:
"${asset:<name>}"`). The build fails, naming the graph, the asset, the
bound name and the stack, when the runtime exits non-zero, when an output
is empty or did not end whole (its producer ended it with `SET_ERR`, or
failed: `cli_out` exits 74 and leaves the file out), so a cut output is
never kept or cached; it prints the step's diagnostics, its stderr without
the runtime's own log records (`fluxor build -v` shows the whole of it),
and removes any earlier output so a stale file cannot stand in.

Assets build in waves: each wave every asset whose `from:` and params name
only assets already built. A wave's steps are composed one after another
and run side by side, as many at once as the build host has cores; the
steps of blob params run the same way once the assets have built. Steps
alike in binding, source and params run once in a command, whichever of
their outputs each takes.

**Build context.** A step's params may name the build that runs it:
`${build:target}` is the target the graph builds for and
`${build:runtime}` that target's runtime. A stack forwards them to a
toolchain that checks or lowers for the graph's target, so a step never
assumes the build host's. They enter the step's key as any param does.

A stack's own string param may default to them, so a graph need not
name its target to each step:

```yaml
params:
  target:
    type: string
    default: "${build:runtime}"
    values: [bcm2712, rp2350, rp2040, wasm]
    example: bcm2712
```

A step that leaves such a param out takes the default rendered for the
graph that runs it, and the value is then held to the declaration like
any other. Such a default declares an `example`, which a check renders.
It can only be filled in by a build step: a graph that includes the
stack directly must give the param a value.

A step whose inputs have not changed is not run again. Its **content
key** is SHA-256 over the build-step image it composes (the bound stack as
resolved, its modules and pins, every param), the runtime that runs it,
the bytes of `from:` (for a directory: every entry's relative path, kind,
executable bit and bytes; a symbolic link is refused), and the keys of the
assets its params name. Built bytes are kept by that key in a per-user
cache, `$XDG_CACHE_HOME/fluxor/assets/` (else `~/.cache/fluxor/assets/`),
up to 2 GiB with the least recently used dropped first, so project builds
and applet launches share it. A hit still composes the step's image (the
key needs it) and copies the cached bytes to the asset's file; the build
says `from cache` and the key. An entry also stands for every file the
step read: the runtime runs the step with `--depfile`, appending each file
its `fs` opens for reading, and the cache keeps that list with each file's
digest beside the entry (`<key>.deps`). A hit needs every one of them
unchanged, so a file a param names by path, which the key holds only as a
name, misses when its bytes change. A hit holds every output the step gave, and
`requires`. A step is held to one rule: it writes the same bytes for the
same inputs. `FLUXOR_ASSET_CACHE` chooses the cache's use:
`use` (the default), `refresh` (run every step and replace its entry) or
`verify` (run every step and refuse one whose bytes differ from its
entry). `fluxor ci` runs with `verify`, so a step that is not
deterministic fails there rather than as a stale asset later.

**In a package.** A step on a blob param runs when the package is emitted,
and the package carries its bytes. So does each step under the `assets:` of a
page, a graph a launch bundles for the browser, where no step can run: the
package carries what it wrote as a file, `assets.<i>/<name>` beside the
page's graph, pinned by its digest under the implementation's `assets`, and
the graph it carries names that file in the entry's place. Each runs as in a
project build, after the assets its params name, and is refused when it
depends on a `${param:}`, which has no value until a launch
([workload-packages.md](../guides/workload-packages.md#pages)).

The steps under the `assets:` of a process host's graph run at launch, so a
workload package pins the stacks they name: emitting it resolves each `@<name>` as the emitting project
binds it and carries the stack's document (`stack.<name>.yaml`, pinned
under the implementation's `buildStacks`) and the stack's modules. A launch
of the package composes its steps from those alone, never from the
launching project's `[uses.stacks]`, and writes the assets under the
launch's own directory; the per-user cache serves it as it serves a project
build ([workload-packages.md](../guides/workload-packages.md), "Verbs and
options").

**The build-step interface.** A stack fits a `build:` name when it meets
this interface:

| Item | Kind | Meaning |
|---|---|---|
| `input` | param, `string` | absolute path of the entry's `from`, a file or a directory, or an earlier asset's file |
| the entry's `params` | params | each as given, `${asset:}` resolved to an earlier asset's file, `${build:}` to the build's target or runtime |
| `output` | export, `OctetStream` | the step's bytes, to end of stream; required unless the step names another output with `output:` |
| any other byte export | export, `OctetStream`, optional | another output, which a step takes with `output: <export>` |
| `requires` | export, `OctetStream`, optional | what each output needs of the engine that runs it: one line per capability, the output's name, `0x1F`, then the capability (an opaque word the engine defines) |
| `diagnostics` | export, `OctetStream`, optional | the step's errors, one line each (`file:line:col: error: …` reads best) |
| `exit` | export, `OctetStream`, optional | one `i32` little-endian exit code; non-zero fails the build |

A blob param a step gives carries the capabilities its output requires
beside its bytes, `{ hex: "…", requires: [<capability>, …] }`: the
composer chooses the engine's module variant from them
([capability_surface.md](capability_surface.md)).

As for any bound name, a provider may declare more params, each with a
default, and more exports. Fluxor provides `font_bake`, the usual provider of
`@font_baker` (a TrueType, OpenType CFF or CFF2, or bitmap-only colour font,
bare or in WOFF 1.0 or WOFF 2.0, in; a glyph pack out,
`abi::contracts::glyph_pack`).
Its params (`modules/foundation/font_bake/manifest.toml`): `sizes` and
`scales` name the strikes; `format` the pack's variant (`a8`, `a1`,
`rgba8`, or `picture`, a font's `COLR` drawing or else every glyph's
outline, as paths drawn at any size);
`chars` a unicode-range list and `chars_from` a UTF-8 text file whose every
character is kept, usually an earlier asset (`"${asset:page.txt}"`), so a
page's own text selects its glyphs; `raster: core` bakes `a8` through the
core rasteriser's coverage; `path_commands`, `path_edges`,
`gradient_stops`, `layer_depth` and `clip_paths` are the consumer's limits
a `picture` glyph is held to; `palettes` appends palettes derived from the
font's (`"light; 3:0=#ff0000"`, as CSS `@font-palette-values`), and an
`rgba8` bake of a `COLR` font draws in palette `palette`, its text-colour
layers in `current_color`; `variations` bakes a variable font at an
instance (`"wght=700,wdth=87.5"`, as CSS `font-variation-settings`);
`embolden` grows every outline by `ppem / embolden` pixels, right and up,
and every advance by as much (synthetic bold; 0, the default, grows none). A
provider is usually the project's own stack
(`packaging/stack/<name>.yaml`, resolved unpinned), or one it pins from
another project. Typical providers: a document compiler that turns an
application's HTML and CSS into a document image, a package packer, a
font-atlas generator.

Fluxor also provides `binding_compiler`, the usual provider of
`@binding_compiler`: an application's binding map in, the image
`input_binder` runs out ([input-maps.md](../guides/input-maps.md)). Its
params are `elements`, the files that list the input elements of the
documents the application draws, usually a second output of the step that
compiles them, and `map`, for a profile compiled apart from its map.

### Bytes in a blob param

A blob param's value is its bytes written out, `{ hex: "…" }` or
`{ bytes: [ … ] }`, or a build step that gives them:

```yaml
modules:
  - name: rules
    type: pkt_filter
    rule_0:
      build: "@rule_compiler"
      from: ../rules/web.rule
      params: { port: 80 }
```

The step takes `build`, `from`, `params`, `output` and `timeout_s`, as an
`assets:` entry does, and no other key; `from` is one path or one earlier
asset (`"${asset:<name>}"`). It runs as an asset's
step does: the same interface, cache and `FLUXOR_ASSET_CACHE` modes. The
image built is the one the same bytes written as `hex` give.

- **Where it stands.** It is the whole value of a blob param, directly on
  the module or under its `params:`, or one element of a blob list, in the
  node graph's modules or a workload's, for any target. Anywhere else
  (`data:`, `presets:`, inside another value) it is refused, as it is on a
  param of another type.
- **What `from` is relative to.** The file the step is written in: the
  graph, or the project's stack document an include brings in.
- **Placeholders.** `${param:}` in `from` and `params` is rendered as
  anywhere in a graph or stack. `${asset:}` names an asset of the graph,
  which builds first: a step builds from another step's output by naming
  it. `${build:target}` and `${build:runtime}` render to the build's own.
  Any other placeholder is refused.
- **Once per command.** Steps alike in binding, source and params run once
  in a command, however many params they give and whichever output each
  takes; steps not alike run side by side.
- **Checks.** Before any step runs, each one's binding, its `from` and its
  param's type are checked. `fluxor build --check` stops there: it runs no
  step, reads no earlier output, and checks the config with a stand-in of
  1,024 bytes, or the nearest size the param's bounds allow, and says so.
  A stack checked on its own has no target, so the param's type is read
  from every build the project has of the module. With none built, the check
  says the type was not checked.
- **Comparing graphs.** `fluxor inspect <graph> --against <graph>` builds
  the steps of both and compares the bytes
  ([reconfigure.md](reconfigure.md#module-classification)).
- **Stacks.** `fluxor update` checks and pins the binding of a step in a
  graph or in the project's own stack. A published stack carries no source
  to build from, so `fluxor publish` refuses a stack with such a step. Keep
  one outside `packaging/stack/` and include it by path.

The stack a step builds through may take steps on its own params. They are
held to the same rules before anything runs, for an `assets:` step's stack
too, and one that builds through itself is refused, naming the chain. Each
refusal names the graph, the module instance, the param, the binding and
`from`.

### What an output requires

A blob value may say which capabilities its bytes need of the module that
runs them:

```yaml
modules:
  - name: rules
    type: pkt_filter
    rule_0: { hex: "…", requires: [pkt_filter.ipv6] }
```

An `assets:` entry's step reports requirements the same way, and they count
for each module whose param names the asset (`${asset:<name>}`), a list's
elements each. A published output carries its requirements wherever it is
placed.

`requires` is a list of capability names, each a non-empty string. The
names are the engine's own (`<engine>.<feature>`, declared in its
manifest's `capabilities`); the composer keeps no list of them.

For each module type whose values require anything, the composer chooses
the build the image carries. A build is a `[[variant]]`: its capabilities
are the module's `capabilities` less its `omit_capabilities`, and its ports
the module's less its `omit_ports`. A build is a candidate when it is built
for the graph's target (its own `hardware_targets`, where it states some),
provides every capability the type's outputs require and every capability a
wired peer's port claims of it (`requires_capability`), and omits no port the
graph wires. A declared capability provides itself and each of its
parents.

- **The choice.** Of the candidates, the one no other is smaller than,
  where smaller means a subset of its capabilities and of its ports. No
  size or weight is consulted. The choice is written as the instance's
  `variant:`, and every later check sees it as written; the default build
  is written as none.
- **Ties.** Two or more such candidates, equal or not comparable, are
  refused, naming them: the graph writes `variant:`. A variant that
  differs from another only in its `features` cannot be told apart until it
  declares what it omits.
- **No candidate.** The build fails, naming the capability and the output
  (`<instance>.<param>`) or the port that asks for it, and a variant that
  would do on the targets it is built for.
- **A named variant.** A module entry that names `variant:` is checked
  against the same requirements instead.
- **One build per type.** An image carries one build of a module type, so
  the requirements of every instance of the type, in the graph and its
  workloads, are taken together and every instance gets the one choice.
- **Scope.** A type no value places requirements on keeps the variant its
  graph names, or its default.
- **Provisioned values.** A value written on the board at boot carries no
  requirements, so the choice does not see it; the module's own admission
  refuses what its build cannot run.

### Published outputs

A project publishes an output from `packaging/data/<name>.yaml`. The
document holds one build step, with the keys an inline step takes:

```yaml
build: "@baker"
from: ../../fonts/latin.ttf
params: { size: 16 }
```

What the bytes are is the stack's to say, once for every output it makes:
`media_types:` maps a byte export to a media type.

```yaml
stack: baker
exports:
  output: bake.atlas
media_types:
  output: application/x-font-atlas
```

`fluxor publish` runs the step and publishes the output it names as
`<project>/data/<name>:<version>`, at the project's version. The artefact
has two layers:

- **The bytes**, of the media type the stack declares for the export
  (`application/vnd.nanocloud.fluxor.data.v1` where it declares none).
  The manifest's annotations carry the capabilities the step said the bytes
  require, and its input digest is the step's content key.
- **Their provenance** (JSON): the stack the step was bound to and the
  export; the composed step image, each module it carries and its config
  (the params); the runtime that ran it; the step's source; the keys of the
  steps its params named; the key those parts make; and the bytes' digest.

Every build that reads the output checks its provenance: it must name the
bytes, its parts must make its key, and its key must be the manifest's
input digest. Provenance never reaches a device, which runs what its
image's signature covers. `fluxor ci` runs every such step through the
publish's dry run.

Another project names the output as a source,
`from: "@<project>/<name>:<version>"`:

- **As a blob param's whole value**, `{ from: "@fonts/latin:1.2.0" }`. The
  build writes the pinned bytes out as `{hex, requires}`, as it does for a
  step's bytes.
- **As an `assets:` entry with no `build:`**:
  `{ name: atlas, from: "@fonts/latin:1.2.0" }`. The asset's file is the
  pinned blob. A workload package carries no such file, so a package's
  graph is refused one.
- **As where a step builds from**, in an `assets:` entry or an inline step.

`fluxor update` pins every output a file of the project names, from the
tag. A build reads the bytes from the store, checked against their digest,
and runs no step for them. A project never names its own outputs: it builds
them from their steps. A published stack carries no such reference, since
its consumer would hold no pin for it.

### Module packs and pins

A workload that brings its own modules (`SOURCE_FMOD_PACK`) carries them
as a module pack, an FXMT module table, and admits each by its pin, the
SHA-256 of its `.fmod`. A module param names both by module, never by
bytes:

```yaml
modules:
  - name: churn_driver
    params:
      pack_hex: "${module_pack:churn_probe}"
      pin_hex: "${module_pin:churn_probe}"
```

| Placeholder | Renders as |
|---|---|
| `${module_pack:<type>[,<type>…]}` | the module table `fluxor build --emit=table` packs for a graph of exactly those modules, in that order, as lowercase hex |
| `${module_pin:<type>}` | the SHA-256 of the type's `.fmod`, as 64 lowercase hex digits |

Each build renders them from the modules the graph's resolver finds for its
target and module ABI, as it resolves the graph's own modules (a pin,
the project's tree, the catalog), so a graph never holds a module's bytes
or digest and neither goes stale when the module or the SDK changes. Naming
a type in a pack does not put it in the node image. The placeholder is the
whole value of a module param: inside a longer value, a type named twice, a
pin of more than one type, a type that resolves nowhere, and a native type
(no `.fmod`) are refused, naming the instance. The module that takes the
value reads it as a string; a pack is as long as its table, so the param is
a chunked string (`str_chunked`).

## Expansion

`include:` expands on the parsed graph before every other pass, ahead of
platform stack expansion and placement. Everything downstream sees an ordinary
graph:

1. Each include, in list order, loads its stack, resolves its values and
   substitutes them.
2. Each stack module is added as `<as>_<name>`, with `type:` set to its
   own type, or to its stack-local name when it had none. A name that
   collides with any module already in the graph, the graph's own or another
   include's, is refused. A `quarantine_partner` naming a stack
   module is renamed with it.
3. The stack's internal edges are added with their endpoints renamed,
   and their explicit buffer groups renumbered to the include's own
   ([Buffer groups](#buffer-groups)).
4. The graph's own edges are rewritten. An endpoint `<as>.<export>`
   becomes the export's internal endpoint or endpoints. An endpoint naming
   an export the stack does not declare is refused, listing the exports.
   An endpoint naming a stack-internal module directly
   (`data_disk.blocks`) is refused, naming the include whose export to use.
5. The `include:` key is removed.
6. An include whose `when` is `false` adds nothing in steps 2 and 3, and
   an edge to its export is dropped in step 4. One whose `when` names a
   param marks each module and edge it brings, and each graph edge to its
   exports; once the graph's values are rendered, every marked entry whose
   param is false is removed, in the graph and in each workload.

The graph's own modules come first, then each include's modules in
declaration order. The graph's own edges, rewritten in place, come first,
then each include's internal edges. Expansion is a pure function of the
graph, the stack documents and the pins, so the same inputs give the
same module ids and edge order.

The expanded edges are ordinary edges. Content types, port directions,
required inputs, ring sizing and rate classes are checked by the same
validation as a hand-written edge. A content-type mismatch across the
include boundary is reported in the expanded names
(`content type mismatch: data_seal.status produces …`). `force: true` on
the includer's edge carries to every edge it expands to.

### Buffer groups

A stack may give its internal edges explicit `buffer_group:` numbers, a
mailbox edge's or an in-place chain's, as any graph may. Its numbers are its
own: in the including graph each distinct group a stack's wiring names is
renumbered to a group no one else in the graph holds, so it never joins the
includer's groups or another include's, a second include of the same stack
included. Edges that shared a group in the stack share one after it.

- A group whose number is free keeps it. A single include of a stack
  whose numbers the graph leaves free therefore keeps them.
- The rest, in ascending order, take the highest free groups, in ascending
  order. A group is free when the graph's own wiring does not name it and no
  earlier include holds it.
- Groups are numbered 1 to 31, the 5-bit field an edge carries. Renumbered
  groups stay at the top of the range, away from the in-place chains the
  build numbers up from 1; the framed edges it groups itself, numbered down
  from 31, skip every group the wiring names.
- An include whose groups outnumber the free ones is refused, naming the
  include and the groups held, never clamped. A stack edge whose group is
  not an integer from 0 to 31 is refused.

A placed include's edges belong to the graph that instantiates it on its
node, and are numbered there.

`fluxor build --check <graph>` runs the expansion and the full validation.
`fluxor build --check <stack>` checks a stack on its own: it parses,
and it renders with its defaults and examples; the `examples` phase of
`fluxor ci` checks an example stack that way. A stack's edges to
the outside are checked by the graphs that include it.

### In a workload

A `workloads:` entry is a graph of its own: its module names are its own,
and its wiring names its own modules and the node's network (the role
`node_net`, which the composer binds to the net module the node's target
names: the host net provider on a process host, `ip` on metal), never the
node graph's. It takes an `include:` of its
own, which expands into the workload's `modules:` and `wiring:` by the
rules above, scoped to the workload:

```yaml
workloads:
  - name: directory
    include:
      - stack: clustor-directory      # by name, or a file path
        as: sd
        params: { listen_port: 18790, wal_dir: /var/lib/app/wal, meta_dir: /var/lib/app/raft }
    modules:
      - name: app
    wiring:
      - from: node_net.net_out        # the node's network: the stack's lane
        to: sd.net_in
      - from: sd.net_out
        to: node_net.net_in
      - from: app.request_out
        to: sd.requests
      - from: sd.replies
        to: app.reply_in
```

- The stack's modules become `<as>_<name>` among the workload's modules,
  after the workload's own. A collision is with the workload's own modules
  and its other includes only: the node graph and other workloads may use
  the same names.
- The workload's edges to `<as>.<export>` are rewritten onto the export's
  internal ports, and the stack's internal edges follow the workload's own.
  An end naming the node's network passes through for the workload's lane
  rule (one lane per module, one edge each way).
- An include in a workload takes no `node:` — a workload's modules run
  together, where the workload runs — and its `as` is never `node_net`,
  the network a workload's wiring names, nor the name of the net module it
  binds to.
- Errors name the workload (`workload 0: include 'sd' …`). An include by
  name is a reference `fluxor update` pins ([References](#references)),
  whether the graph or one of its workloads makes it, and a workload image
  (`fluxor build --emit=workload`) or workload package carries the workload expanded.

## Placement

`node: <name>` on an include places every module of the stack on that
node, as a placed member (`config::placement`). Each module is declared
with its `name`, `type`, `variant` and `node` only. Its params and the
stack's internal edges belong to the graph that instantiates it on that
node, and are not emitted here. The params are still resolved and checked,
because the instance is the includer's either way. An edge to a placed
include's export is refused: its members run on another node and are
reached over a remote channel, as any placed member is. Placement is
whole-include. A stack cannot split its own modules across nodes.

## Workload packages

A workload package ([workload-packages.md](../guides/workload-packages.md))
carries its graph with every include expanded. When the package is emitted,
the graph file is read as the build reads it — its includes resolved
against the graph file's own location and the project's pins — and the
expanded graph, its `params:` kept, is what `graph.yaml` holds and its digest pins. A package is
therefore whole without the stack files and pins its source tree held.

Everything read from the package reads the expanded graph: the module
references `workload.json` pins and the state sum `resources.json` carries
include the modules the includes contribute, and a run checks every module
the rendered graph loads against those references, so a stack's module
the package does not pin is refused rather than loaded unverified. A package
graph that still carries `include:` is refused. A placeholder the graph
forwards into an include survives the expansion for a run to render. A
build step on a blob param is carried as the bytes it wrote
([Bytes in a blob param](#bytes-in-a-blob-param)). A graph with neither an
include nor such a step is carried as written.

## Publishing

A project's stacks are `packaging/stack/<name>.yaml`, each named for the
stack it holds, and publish with everything else it ships
([project-layout.md](../guides/project-layout.md)):

```sh
fluxor publish                    # sources, fmods, runtimes, stacks, workload packages
fluxor publish --only stack       # just the stacks
fluxor publish --dry-run          # list what the sweep would publish
```

Stacks publish after the project's modules, whose digests they record, and
before its workload packages, which may include them. `fluxor ci`'s `packaging` phase
checks each one as the publish does. A stack document anywhere else is not
published; a graph may still include it by path. Each stack is checked
before anything is written: a document that does not parse, declares no
`version`, is not at `packaging/stack/<name>.yaml`, or composes a module
that is neither the project's own, nor pinned, nor a host-provider module
refuses the whole sweep.

One stack publishes on its own with:

```sh
fluxor publish stack packaging/stack/sealed_volume.yaml [--tag T] [--store DIR] [--published]
```

The publish:

1. Checks the document. It must be the project's
   `packaging/stack/<name>.yaml`, parse, declare a `version`, and render
   with its defaults and examples (a `file` example names a sample relative
   to the stack). A stack with a build step on a blob param is refused.
2. Resolves the stack's module references through the publishing
   project. For each distinct module type, it takes the project's own
   published modules (`<project>/meta:latest`), every target, or, failing
   that, the module pins of the project's `fluxor.lock`. A host-provider module
   needs no reference. A type that resolves neither way is refused, because
   the stack would name a module no consumer could find.
3. Publishes one OCI artifact, kind `stack`, tagged
   `stack/<name>:<version>` and `stack/<name>:latest`, under the
   project its file belongs to, joining the project index in one
   transaction. `--tag` replaces the version tag and must name the same
   stack, `stack/<name>:<tag>`.

| Layer | Media type | Content |
|---|---|---|
| `stack.yaml` | `application/vnd.nanocloud.fluxor.stack.v1+yaml` | the document, byte for byte |
| `modules.json` | `application/vnd.nanocloud.fluxor.stack.modules.v1+json` | the module references, as `fluxor.lock` `[[artifact]]` entries |

A workload package carries the `.fmod` of every module it pins. A stack carries
references to the exact module artifacts, per target, it was composed
against. A stack is target-independent and is included by graphs for
any target, while a workload package is built for one. The modules are artifacts in
their own right, already in the store.

## References

A graph a project builds that includes a stack by name, in its own
`include:` or in one of its workloads', references it.
`fluxor update` pins every referenced stack from the dependency in
`[dependencies]` that publishes it — read from its project index,
`<dep>/meta:latest` — writing, in one locked lockfile update:

- the stack's own `[[artifact]]` entry (`kind = "stack"`), and
- each module reference it carries, as an ordinary module pin. The
  consumer's own modules are skipped because it builds those itself. A
  module the consumer already pins for the same target at another digest
  keeps the consumer's pin, with a note naming both digests, because one
  image carries one build of a module type.

A stack no graph references any more has no pin after the next update. A
name no dependency publishes, or two do, is refused, naming them; a pinned
document that names a stack other than the one its tag names is refused.
A project's own stacks are never pinned: a name the project ships resolves
to its `packaging/stack/<name>.yaml`.

Every `[uses.stacks]` value is a reference too, whether or not a graph
uses it, because a CLI verb's graph is not a file in the project. It is
pinned the same way — the stack entry and its module references, every
target it carries — with one difference: its publisher need not be a
dependency. A bound stack resolves among every project index in the
store, so a binding pins one stack and its modules rather than its
publisher's whole module set; none publishing it, or more than one, is
refused, naming the binding. A stack both bound and included by name is
resolved once, the bound way. An `@name` in a graph the project versions
that `[uses.stacks]` does not bind refuses the update, naming the graph.

`fluxor update` holds the set it writes to one epoch, as `fluxor sync`
does, and names the binding an offending pin came from. In live
workspace mode the publisher of each stack a member's lock pins orders
`fluxor workspace publish` and the staleness report, as a dependency
does.

The build reads a pinned stack from the store by its digest, verifying it,
and refuses one that composes a module the lockfile does not pin for that
target. The stack's modules resolve through the ordinary module pins, so
a build uses exactly the modules the stack was composed against unless
the consumer pinned its own. `fluxor sync` checks that each pinned stack's
layers are present and intact; there is nothing to materialise.

## Limits

- Params substitute values only. An optional part is an include with
  `when:` ([Including a stack](#including-a-stack)); a single module is a
  stack of one. A variable set of keys is a different shape: publish it as
  a separate stack.
- A stack does not include other stacks, and carries no `services:`,
  `execution:` domains or other graph-wide sections. The includer sets
  those for the expanded modules by their prefixed names.
- Instance names prefix module names with `_` (`data_disk`), because `.`
  separates a module from its port in an endpoint. A collision that
  prefixing produces is refused, not renamed.
- Placement applies to a whole include.
