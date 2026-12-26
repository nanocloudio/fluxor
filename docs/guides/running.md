# Running Fluxor

`fluxor run` compiles a graph into a node image (the binary config and the
module artefacts it names) and launches the target's runtime on it. On a
process host — a target whose kernel runs as a process of a host OS — that
is the host's runtime binary, which `make` builds in a fluxor checkout
and `make publish` (or the first `make install`) publishes, for `fluxor
sync` to install everywhere else. Passing `-` as the config argument makes `fluxor run` read the YAML from
stdin. A graph with no `target:` builds for the project's `[build] target`
in `fluxor.toml`; with neither, the build refuses it, naming both places.

Source: `tools/src/cli/commands_c.rs` (the `run` command).

Each host's docs ([host docs](../hosts/)) carry a complete bring-up on that
host: the smallest useful graph, embedded, its startup log and a smoke check.

Ctrl+C in the terminal running `fluxor run` stops the runtime. Each run is
stateless; running the command again starts fresh.

## Running a wasm graph

A graph with `target: wasm` runs in a browser, so `fluxor run` serves its
page: it builds the bundle, writes the page's files into
`target/scenarios/<graph>/root`, serves them on a free port of this machine
and says where. `--open` opens the page.

```sh
fluxor run graph.yaml --open
```

What serves it is the stack the project binds as `file_server` under
`[uses.stacks]` ([project-layout.md](project-layout.md)); a project that
binds none is told so. A `scenario:` block in the graph chooses the port and
what else is served beside the page ([wasm_browser_host.md](../architecture/wasm_browser_host.md),
Serving).

## Running a published service

A service another project publishes is run by name. The consuming
project lists the publisher under `[dependencies]` and the workload package under
`[uses] packages` in its `fluxor.toml`, and `fluxor update` pins it:

```sh
fluxor update
fluxor run dns_service --param port=15353 --param answer=10.1.2.3
```

[workload-packages.md](workload-packages.md) covers the params a graph declares
and how a service is published.

## Richer graphs

The other guides in this directory cover composing larger graphs:
[foundation.md](foundation.md) describes the module palette this
graph drew on, and [publishing.md](publishing.md) covers packaging
modules for reuse. [docs/overview.md](../overview.md) indexes the
full doc set.
