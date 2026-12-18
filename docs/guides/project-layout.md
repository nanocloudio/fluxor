# Project layout

Every fluxor project has one shape. What it ships lives under `packaging/`,
and only there; what it references by name is pinned from what it depends
on; and every graph, stack and workload package declares its params the same way.

Source: `tools/src/packaging.rs`, `tools/src/store_resolve.rs`
(`references`), `tools/src/params.rs`, `tools/src/makefile_lint.rs`.

```text
<project>/
  fluxor.toml   Makefile
  modules/                        fmods
  packaging/
    stack/<name>.yaml             published stacks
    service/<name>/workload.toml  service packages (graph beside it)
    applet/<name>/workload.toml   applet (CLI) packages
  …                               anything else: never published
```

## What a project ships

`fluxor publish` publishes, in dependency order:

1. source trees (`modules/common/**`, and fluxor's SDK and contracts);
2. fmods and runtimes;
3. stacks: `packaging/stack/*.yaml`, each named for the stack it holds;
4. workload packages: `packaging/service/*/workload.toml` and
   `packaging/applet/*/workload.toml`, each directory named for its package;
5. published outputs: `packaging/data/*.yaml`, each one build step whose
   bytes publish as `<project>/data/<name>:<version>`
   ([stacks.md](../architecture/stacks.md#published-outputs)).

One discovery finds 3 to 5, and `fluxor ci` checks exactly what it finds,
the way the publish reads it: stacks render, workload packages' graphs, includes
expanded and rendered with their params' defaults and examples, pass
`fluxor build --check`, and each output's step runs. A directory with its own `fluxor.toml` or `.fluxor`
is another project and ships its own. A stack document anywhere else is not
published, though any graph can include it by path. Example and test
graphs anywhere else are checked by the `examples` phase and the project's
tests, and never published.

`fluxor publish --only source|fmod|runtime|stack|package|data` narrows the sweep;
`fluxor publish --dry-run` lists everything it would publish and writes
nothing.

## References are the pins

A graph the project builds that includes `stack: <name>` references that
stack. A workload package the project runs by name from a script, and the stack that
fills each bound name (`stack: "@<name>"`) its graphs or a CLI verb use,
are declared in `fluxor.toml`:

```toml
[dependencies]
storage = "0.1"

[uses]
packages = ["object-store"]

[uses.stacks]
file_server = "static_files"     # what `fluxor run`'s browser host includes
```

`fluxor update` resolves every reference through the projects in
`[dependencies]` — their published indexes, `<dep>/meta:latest` — and
writes the pin: the stack with the module references it carries, or the
workload package. An update pins exactly the references the project makes, so a
name it stops referencing has no pin after the next update. Stack and
workload package names are unique across the ecosystem; a name two dependencies
publish, or none does, is refused with the reason. A name the
project ships itself resolves to its own `packaging/` and is never pinned.
A published output named as `from: "@<project>/<name>:<version>"`, wherever
it stands in a file the project versions, is pinned from that project's tag
`<project>/data/<name>:<version>`. `fluxor sync` verifies and materialises
the pins. Module pins come from each dependency's index.

A `[uses.stacks]` binding is pinned whether or not a graph uses it, and its
stack resolves from whichever project in the store publishes it, not only
from `[dependencies]`: a binding pins that one stack and the modules it
composes, never the rest of its publisher's modules. Use it when the
project needs a capability for its examples, tests or a CLI verb rather
than for what it ships (see
[../architecture/stacks.md](../architecture/stacks.md#bound-names)). An
`@name` no binding names refuses the update.

## Params

A runnable graph, a stack and a workload package's graph each declare `params:` with
one schema — `type` (`string`, `integer`, `boolean`, `file`), `default`,
`required`, `min`, `max`, `description`, `example` — and name a value as
`${param:<name>}`. A package's params are its graph's.
[workload-packages.md](workload-packages.md) has the full rules.

```sh
fluxor run graph.yaml --param port=9100
fluxor build graph.yaml --param port=9100
fluxor run object-store --params store.toml
```

A graph may forward its own param into an include
(`block_size: ${param:size}`) when the two are declared with the same type,
an integer's range inside the stack's. A graph is never substituted against
the environment: `${VAR}` in a graph is refused; a value a caller has is a
`--param`.

## The Makefile

Every project, nested ones included, carries the standard Makefile, whose
lifecycle targets each delegate to the `fluxor` verb of the same name:
`make build` is `fluxor build`, `make publish` is `fluxor publish`. The
`makefile` phase of `fluxor ci` holds each one to it.
