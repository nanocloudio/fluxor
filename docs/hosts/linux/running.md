# Running Fluxor on a Linux host

This page brings up the smallest useful module graph on a Linux host
and smoke checks it. It is self-contained: the config is embedded
below and piped straight into `fluxor run` on stdin, so there is
nothing else to fetch.

Source: `tools/src/cli/commands_c.rs` (the `run` command), `src/platform/linux.rs`
(the hosted runtime), `modules/foundation/dns/mod.rs` (the module the
graph runs).

## Prerequisites

Follow the toolchain setup in the repository [README](../../../README.md),
then build and install:

```sh
make install    # once per machine: builds and publishes everything; the `fluxor` launcher on PATH
make            # the cargo workspace, the PIC modules, the release CLI, fluxor-linux and the kernels
```

## Run

The graph is one `dns` module answering on UDP port 15353, wired to
the host network surface (`platform: net` provides the native
`linux_net` module). The single entry in its host table gives a query
something to resolve. Passing `-` as the config argument makes
`fluxor run` read the YAML from stdin, so the whole bring-up is one
shell command:

```sh
fluxor run - <<'EOF'
target: linux
tick_us: 1000

scheduler:
  accept_cycles: true

platform:
  net: {}

modules:
  - name: dns
    port: 15353
    ttl: 30
    host:
      - "fluxor.test=10.11.12.13"

wiring:
  - from: linux_net.net_out
    to: dns.net_in
  - from: dns.net_out
    to: linux_net.net_in
EOF
```

`fluxor run` compiles the YAML into a node image (the binary config
and the module artefacts it names) and launches the `fluxor-linux`
runtime on it. Startup logs similar to these mean the graph is live:

```text
[... INFO fluxor_linux] [fluxor] linux platform boot
[... INFO fluxor::kernel::module::loader] [inst] loaded dns
[... INFO fluxor_linux] [inst] 2 modules
[... INFO fluxor_linux] [sched] starting domain loop, tick_us=1000
[... INFO fluxor::kernel::module::syscalls] [dns] serving
```

`linux_net` and `dns` feed each other. The composer refuses a graph with
a cycle unless `scheduler.accept_cycles` is set, and then steps the cycle's
members in module order.

## Smoke check

From another terminal, resolve the name the graph carries:

```sh
dig +short @127.0.0.1 -p 15353 fluxor.test
# 10.11.12.13
```

or, without `dig`:

```sh
nslookup -port=15353 fluxor.test 127.0.0.1
# Name:    fluxor.test
# Address: 10.11.12.13
```

The answer comes from the running graph: the query enters through
`linux_net`, the `dns` module matches it against its host table, and
the response leaves the same way.

## Stopping

Ctrl+C in the terminal running `fluxor run` stops the runtime. Each
run is stateless; running the command again starts fresh.

[Running Fluxor](../../guides/running.md) covers running a published
service and composing larger graphs.

## The scenario host graph

`fluxor run` on a scenario with a `host:` block serves the scenario's
document root from a graph on the Linux host
([wasm_browser_host.md](../../architecture/wasm_browser_host.md)):

```yaml
target: linux
platform:
  net: {}
scheduler:
  accept_cycles: true              # the net_in/net_out pair is a 2-cycle
include:
  - stack: "@file_server"
    as: web
    params:
      port: 9876                   # the scenario's host.port
      root: /abs/path/target/scenarios/<name>/root
wiring:
  - from: linux_net.net_out
    to: web.net_in
  - from: web.net_out
    to: linux_net.net_in
```
