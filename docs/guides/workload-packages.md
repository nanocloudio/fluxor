# Workload packages

A workload package is the source form of a workload, published from
`packaging/`. A service package is a published `role = "service"`
workload: a graph, the `.fmod` of every module it loads, and the graph's
typed params. A consumer references it by name, and runs it with values,
without wiring or reading its graph. An applet package (`role = "cli"`) is the same artifact for a
program that takes argv instead of params; it may declare verbs, whose
options the fluxor CLI turns into its graph's params before composing it,
and a verb may serve a web page ([Pages](#pages)).

Source: `tools/src/packaging.rs`, `tools/src/params.rs`,
`tools/src/applet_verbs.rs`, `tools/src/workload_src.rs`,
`tools/src/store_sync.rs`.

## Where a package lives

A project ships each package from its own directory under `packaging/`
([project-layout.md](project-layout.md)):

```text
packaging/service/<name>/workload.toml   role = "service"
packaging/applet/<name>/workload.toml    role = "cli"
```

The directory is named for the package, and its role matches the directory
it sits in. `fluxor publish` publishes exactly these and `fluxor ci`
checks exactly these.

## The source manifest

`workload.toml` carries identity only: the package's name, version and
role, and one `[[implementation]]` per target naming the graph beside it.

```toml
[workload]
name = "dns_service"
version = "0.1.0"
role = "service"

[[implementation]]
target = "<target>"     # a target name
graph = "service.yaml"
```

The workload name is ASCII letters, digits, `.`, `_` and `-`, starting
with a letter or digit, at most 64 bytes: it becomes a directory name and a
store tag. A workload that keeps state composes a `store` module in its
graph and names its directory with the `store` instance's `dir` param (a
`${param:<name>}` when a run chooses it); nothing in the environment moves it.
`[[export]]`, `[resources]`, `[health]` and `[host_process]` declare what
the graph cannot: an endpoint's binding, a capacity override, the health
signals, the host commands its modules run. Unknown keys anywhere in the
manifest are refused. A `[params]` table is refused too: a package's params
are its graph's. An applet's `[[verb]]` tables are the one exception to
"identity only" ([Verbs and options](#verbs-and-options)).

## Host commands

A module that runs a command on its host (`host_process::PROC_SPAWN`,
grant `host_process.exec`) runs only the commands its package declares:

```toml
[host_process]
allow = ["find", "git"]
```

Each entry is a bare command name the host finds on its `PATH` (ASCII
letters, digits, `.`, `_`, `+` or `-`, starting with a letter or digit, at
most 64 bytes), named once; a path is refused. The list is carried in the
package's `workload.json` as `hostProcess.allow`, so it is read and pinned
with the package, and `fluxor run` and `fluxor exec` give the runtime
exactly that list (`--proc-allow`). A package that declares none runs none:
its spawns are refused. A declaration in a package none of whose modules
holds `host_process.exec` is refused when the package is built, and again
when it is launched. The working directory a command runs in is the
directory the run was started in, and how long it may run is the runtime's
(120 s); neither is the package's to declare. A command runs confined: it
holds no capability and gains none (`no_new_privs`), under the default
system-call filter, with an empty standard input and none of the runtime's
descriptors.

## The graph and its params

The graph declares its params under `params:`, with the schema every graph
and stack uses, and names a value as `${param:<name>}`:

```yaml
params:
  port:
    type: integer          # string | integer | boolean | file
    default: 15353
    min: 1                 # integer only, inclusive
    max: 65535
    description: UDP port the resolver answers on
  answer:
    type: string
    required: true
    example: 10.11.12.13   # required when the param is required
    description: IPv4 address served for service.test

modules:
  - name: dns
    port: ${param:port}                    # whole value: an integer node
    host:
      - "service.test=${param:answer}"     # inside text: interpolated
```

| Field | Meaning |
|---|---|
| `type` | `string`, `integer`, `boolean` or `file` |
| `list` | `true` on a `file`: any number of files, at most 16 |
| `required` | a caller must supply it; it then declares no `default` and declares an `example` |
| `default` | the value of an optional param; every optional param has one |
| `min`, `max` | inclusive bounds, integers only |
| `values` | a string's enumeration: the only values it takes, at most 64 |
| `description` | shown when a required value is missing |
| `example` | the value a check renders with |

A `file` param is a path to a file the caller supplies — a CA bundle, a
certificate, a private key. It is always required and has no default: the
file is the caller's. Its `example` names a sample relative to the graph,
and the checks build with that sample. It renders as the file's absolute
path and goes where a module takes a path (`cert_file: ${param:cert}`,
`trust: ${param:ca}`; on a target that embeds credentials at build,
`trust: "${file:${param:ca}}"`). A `file` param is checked on the build host
that renders the graph; a credential a module on a process host reads where it runs —
from a volume lent to a workload, say — is a `string` param holding its absolute path, or
an `{env: NAME}` binding in a workload image.

A `file` param declared `list: true` takes any number of files, at most 16,
each held to a file's rules, and renders as the sequence of their absolute
paths. A graph names it only as the whole `from:` of a build step in
`assets:`, which builds one asset per file (see
[stacks.md](../architecture/stacks.md), "Build-time assets"); anywhere else
it is refused, naming where it stands, and a stack declares none. An
optional list declares no default and is empty when no value is given; a
required one takes at least one file and declares an example list, whose
paths are relative to the graph. A check renders an optional list with its
example when it declares one, else empty.

Param names are `[a-z][a-z0-9_]*`, at most 64 bytes. A default or example
of the wrong type or outside `min`/`max` or `values`, bounds on a
non-integer, `values` on a non-string, `min > max`, more than 64 params,
and strings over 4096 bytes or holding a NUL byte are refused. A value
outside a param's `values` is refused, naming them. Every placeholder is declared and every declared
param is referenced. Placeholders in mapping keys are refused.

Substitution runs on the parsed graph, never on its text. A scalar that is
exactly one placeholder becomes a typed node; a placeholder inside other
text is interpolated, and a boolean param may not appear there.
A value cannot add YAML structure, and a value is substituted once and
never rescanned. A graph is never read against the environment: a
`${VAR}` or `${VAR:-default}` in a graph is refused, naming `params:`.

An applet's graph declares no params unless the applet declares verbs:
its values are its argv.

`workload.json` carries `role` and the params. A graph that includes stacks
is carried with its includes expanded, its `params:` kept and every
placeholder it forwards into an include left for a run to render, so its
module references and state sum cover the stacks' modules
([stacks.md](../architecture/stacks.md#workload-packages)). A built-in the
graph names (`cli_in`, `cli_out`, the host net provider, …) is part of every
runtime — a host provider beside the runtime (`cli_in`'s and `cli_out`'s
`fluxor-provider-terminal`, the host net provider's `fluxor-provider-net`): the package
pins no `.fmod` for it, and the project that runs it pins the provider in its
`fluxor.lock`.

## Verbs and options

An applet may declare verbs: one graph topology per first argument, with
typed options and operands that become the chosen graph's params, and
selecting options that choose among whole graphs.

```toml
[workload]
name = "spectra"
version = "0.2.0"
role = "cli"
default_verb = "convert"

[[verb]]
name = "convert"
summary = "Convert a media file to another codec or container"
operand = [{ name = "input", type = "file", required = true, example = "in.mkv", param = "input" }]
option = [
  { long = "output", short = "o", type = "string", required = true, example = "out.mp4", param = "output" },
  { long = "format", short = "f", type = "string", values = ["mp4", "webm"], default_from = { option = "output", by = "extension" }, selects = true },
  { long = "codec", type = "string", values = ["h264", "vp8"], default = "h264", selects = true, param = "codec" },
  { long = "crf", type = "integer", default = 23, min = 0, max = 51, param = "quality" },
]

[[implementation]]
target = "<target>"
verb = "convert"
when = { format = "mp4", codec = "h264" }
graph = "convert_mp4.yaml"

[[implementation]]
target = "<target>"
verb = "convert"
when = { format = "webm", codec = "vp8" }
graph = "convert_webm.yaml"
```

- **Verbs** are an applet's alone, `[a-z][a-z0-9-]*` of at most 32 bytes,
  at most 32 of them. In a verb package every process host `[[implementation]]`
  names its `verb`; a `wasm` one that names a verb is a page
  ([Pages](#pages)); one for another target is named, not emitted, and may
  omit it. `default_verb` is the verb an argv whose first token names none
  runs. `forward = "all"` on a verb gives every token after it to the
  program as it is, for a module that parses its own argv; such a verb
  declares no options.
- **Options** have a `long` (`[a-z][a-z0-9-]*`), an optional one-character
  `short` and at most 4 `aliases`; **operands** have a `name` and are taken
  in order, required ones first. Every name is unique within a verb;
  `--help` and `--print-graph` are reserved, `-h` is not; a long `no-<x>`
  is refused where `<x>` is a boolean, whose `--no-<x>` sets it false.
  `type`, `required`, `default`, `min`, `max`, `values`, `description` and
  `example` mean what they mean for a param, with its checks; a `file` has
  no default (the file is the caller's). An optional `file` binds its param
  only when given: absent, the implementation chosen must not declare it
  (`missing --font: the --font-kind=none implementation reads it`), which a
  selecting option derived from it (`default_from`) arranges. At most 64
  options and operands per verb.
- **`multiple = true`** on a `file` option makes it repeatable: given once
  per file (`--font a.ttf -f b.otf`), at most 16 times, it binds a list
  param (`list: true`) with the files in the order given, and absent it
  binds an empty list, so one graph serves any number of files, none
  included. Values are never split on a separator. An operand is not
  `multiple`, and no `default_from` derives from a `multiple` option. Help
  marks it repeatable.
- **`urls = ["http", "https"]`** on a `file` option or operand names the
  URL schemes its value may also be (lowercase, never `file`). A value
  `<scheme>://…` of one of them, the scheme matched without regard to
  case, reaches the graph as it is: it is neither made absolute nor checked
  for a file. Any other value is a path, so a missing local file, and a URL
  of a scheme not named (`ftp://…`), stay usage errors. Help shows
  `a path, or a URL (http, https)`.
- **`param`** names the graph param an option binds. Every param a verb's
  graph declares is bound or set (`sets`) by exactly one option or operand
  of that verb,
  every binding names a param one of the verb's graphs declares, and a
  binding obeys the forward rule: the same type, an integer's range and a
  string's `values` inside the param's. A param name has one declaration
  across the package's graphs; graphs of one verb may declare different
  subsets of them.
- **Selecting options** (`selects = true`, a boolean or a string with
  `values`, at most 4 per verb) choose the implementation: its `when` names
  the value of each it is for, and a key it omits matches any value. Two
  implementations of one target and verb that no `when` key both name
  tells apart overlap, and are refused, as is a `when` key that is not a
  selecting option or a value outside its `values`. At most 128
  implementations per package. A selection is a whole literal graph, its
  includes expanded and its modules pinned at emit: an option never picks a
  stack. Where one graph serves every value, prefer a param to a selection.
- **`default_from`** `{ option = "<long>", by = "extension" }` gives an
  option without a value on argv the extension of another option's value:
  the text after the last `.` of its final path component, lowercased,
  which must be one of the option's `values`. `-o out.mp4` chooses the mp4
  graph; `-o -` has none, and the refusal names `-f`. When argv does not
  give the named option, the option takes its own `default`, so an optional
  `--font` with `--font-kind` (`values = ["ttf", "otf", "none"]`,
  `default = "none"`) runs the graph that reads no font when `--font` is
  absent.
  `by = "scheme"` gives instead the scheme of a `file` option or operand
  with `urls`: the URL's scheme for such a URL, else `file`. Its `values`
  hold `file` and every scheme of the named `urls`, so
  `{ long = "source", type = "string", values = ["file", "http", "https"],
  default_from = { option = "input", by = "scheme" }, selects = true }`
  runs a `render` verb's URL graph for `https://h/x.html` and its file
  graph for `./x.html`.
- **`sets`** lets one value of a string option with `values` give several
  graph params their values:
  `sets = { apng = { container = "apng", pixel = "rgba8" }, gif = { container = "gif", pixel = "indexed8" } }`.
  Every value of the option has an entry, every entry names the same
  params, and each literal passes the param's own checks (type, range,
  `values`); a `file` param is never set (the file is the caller's), and a
  set param is bound by nothing else. The option's final value (argv's,
  `default_from`'s or its default) picks the entry, so `--format apng`
  renders the graph with `container: apng`. Help lists each value's
  settings. Where the values need different graphs, select instead.

**Who parses argv.** In a verb package the fluxor CLI owns every applet
token before the first `--`, and the program's `cli_in` gets only the tokens
after it, later `--` included; options reach the graph as params, never as
argv. `--help` and `--print-graph` are taken anywhere before the first `--`;
the verb is the first other token, and one that names no verb starts the
default verb's parse at that token (`spectra -o x.mp4 in.mkv`). Then
`--long=v`, `--long v`, `-s v` and `-sv` set an option, and a value-taking
option takes the next token whatever it is (`-o -`, `--crf -1`); `-abc` is
a bundle of boolean flags only; longs match exactly, never by prefix; every
other token, a lone `-` included, is the next operand. An unknown option, a
missing value, a surplus or missing operand, a repeated option, a value
outside its type, bounds or `values`, a missing combination
(`no implementation for --format=webm --codec=h264 (have: …)`), an option
given for a graph that does not declare its param, and a `file` value naming
no readable file (other than a URL its `urls` take) are usage errors; a defaulted option a graph does not
declare is ignored. The parse reads only the argv and the package: never the
environment, a directory or a file's content, so one argv, package,
runtime, installing project and working directory compose one graph (a
relative `file` value becomes absolute). A package without verbs is
unchanged: its whole argv, `--` and `--help` included, goes to `cli_in`.

**Help and `--print-graph`.** `<applet> --help` lists the verbs, their
summaries and the default; `<applet> <verb> --help` lists each option's
type, values, default, `default_from`, `sets`, bounds and description, and the
combinations implemented. Help goes to stdout, exits 0, composes nothing,
and wins over every usage error in the same argv. `--print-graph` prints the
graph the argv runs — selected, rendered and expanded — on stdout and exits
0 without composing; `${applet:data_dir}` stays as written, so `<applet>
--print-graph … | fluxor run - -- <tail>` runs the same graph within the
installing project unless the graph names it.

**Exit codes**, for busybox dispatch, `fluxor exec` and `fluxor run` of
any applet, verbs or none:

| Code | Meaning |
|---|---|
| the run's | the applet ran; its status, verbatim |
| 2 | usage: the launcher refused the argv (`<applet> <verb>: <message>` and a `--help` hint on stderr) |
| 69 | the applet could not be composed or launched: unknown, a missing runtime, a pin mismatch, a composition or build-step error |

`--param` and `--params` are refused for any applet (2): its values are its
argv.

**The package.** `workload.json` carries `verbs` and `defaultVerb`, each
implementation's `verb`, `when` and `params` (the names its graph declares),
and every declared param in the top-level `params`, one declaration per
name. A CLI that predates verbs refuses a `cli` package with params, so it
refuses a verb package rather than running its first graph. A target with
more than one implementation carries each one's graph and resource profile
as `graph.<i>.yaml` and `resources.<i>.json`, `<i>` its index in
`workload.json`, and one layer each in the store, each held to its pin when
the package is published, materialised and launched; a target with one
implementation keeps `graph.yaml` and `resources.json`, byte for byte.

A graph's build steps run at one of two times, by where they stand and what
the graph is for ([stacks.md](../architecture/stacks.md#build-time-assets)):

| Form | Runs | The package carries |
|---|---|---|
| `build:` on a blob param | when the package is emitted or published | the bytes, as `{ hex: … }` in its `graph.yaml` |
| `assets:` with `build:`, in a process host's graph | at each launch | the stack it builds through, pinned |
| `assets:` with `build:`, in a [page](#pages)'s graph | when the package is emitted or published | the file the step wrote, pinned |

A page of the application's own (`presentation.static_page`) is carried the
same way as the first: its HTML, stylesheets and pictures folded into one
document, as `{ hex: … }` in the package's `graph.yaml`.

Use `build:` on a blob param for bytes fixed when the package is made. Use
`assets:` for a file the module opens and, outside a page, for anything built
from a param the launch gives.

A step on a blob param leaves nothing else in the package: no source, stack
or module, and no `buildStacks` entry. One whose `from` or `params` depends
on a `${param:}` is refused when the package is emitted, naming the param,
because its value is known only at launch. A secret is never a build input
or output: the bytes lie unencrypted in the asset cache and the package.

A package carries none of its sources, so a relative `path:` or
`from:` under `assets:` is refused when the package is emitted. Take the
file as a `file` param (`from: ${param:document}`). A page's build steps are
the exception: they read their sources as the package is emitted, so a
relative `from:` is relative to the graph, as in a project build.

The steps under a process host's `assets:` run in the launch's composition
and write the assets they build under the launch's private directory, never
the installing project's `target/assets/`: concurrent runs with different
inputs each get their own. The stacks they build through are pinned in the
package: emitting it resolves each `@<name>` a graph's build steps name as
the emitting project binds it, and the package carries the stack's document
as `stack.<name>.yaml` beside the graph, pinned under the implementation's
`buildStacks` (`binding`, `stack`, `digest`), any step on a blob param of its
own already replaced by its bytes, with the stack's modules among
the implementation's `modules`. In the store the document is a layer of
media type `application/vnd.nanocloud.fluxor.stack.v1+yaml` titled with its
file. A launch holds each document to its pin and composes its steps from
those documents and the package's modules alone, so an installed applet
builds its assets wherever it is launched, whatever the launching project
binds. A step whose output the asset cache holds for the same inputs is not
run (`docs/architecture/stacks.md`, Build-time assets).

## Pages

A verb may serve a web page. An implementation for the `wasm` target that
names its verb is a **page**: its graph runs in the browser, and a launch
bundles it with argv's values, serves the bundle from this machine and
prints its address.

```toml
[workload]
name = "player"
version = "0.1.0"
role = "cli"

[[verb]]
name = "serve"
operand = [{ name = "game", type = "file", required = true, example = "sample.bin", param = "game" }]

[[implementation]]
target = "wasm"
verb = "serve"
graph = "serve.wasm.yaml"
```

```yaml
# serve.wasm.yaml, its modules and wiring left out
target: wasm
params:
  game: { type: file, required: true, example: sample.bin }
scenario:
  name: player
  host: { port: 9876 }
  bindings:
    - serve: main
assets:
  - { path: "${param:game}", name: game.bin }
  - name: sans.gpk
    build: "@font_baker"
    from: ../fonts/DejaVuSans.ttf
    params: { sizes: "16,24" }
  - name: menu.doc
    build: "@document_compiler"
    from: menu.html
    params: { fonts: "${asset:sans.gpk}" }
```

```console
$ player serve chess.bin
http://localhost:9876/ (Ctrl-C to stop)
```

**The graph.** It says how it is served in its inline `scenario:` block, the
one `fluxor run <graph>` reads
([wasm_browser_host.md](../architecture/wasm_browser_host.md#serving)). A
package carries no scenario file or page shell, so the block holds `name`,
`bindings` with one `serve: main` at `/`, and `host` with its `port`;
anything else is refused when the package is emitted. A page may show
one of its own while its bundle downloads and after its graph stops
([wasm_browser_host.md](../architecture/wasm_browser_host.md#the-static-page)).

**Its assets.** Each is a file one of its params names, or one a build step
makes. No step runs in the browser, nor at a launch: each runs when the
package is emitted or published, in the order the entries are declared, and
the package carries what it wrote as a file of the page. `${asset:<name>}`
then names that file, and the bundle of every launch holds it, so an
installed applet needs neither the step's stack nor its sources. A step may
build from an earlier one's file (`${asset:sans.gpk}` above). One that
depends on a `${param:}`, itself or through an asset a param names, is
refused when the package is emitted, naming the asset and the param: take
the built file as a `file` param instead. A list `from:` carries one file for
each element, `<name>.<i>`. What a step's output requires of the module
that opens it is settled at the same time, and written in the graph the
package carries as that module's `variant:`.

**What serves it.** The stack the emitting project binds as `@file_server`
([stacks.md](../architecture/stacks.md#bound-names)), run by this machine's
process host. The package pins that stack and its modules, so an installed
applet serves its page whatever the launching project binds, and emitting
the package checks that the two compose. A page's files lie under `wasm/`,
its server's modules apart from its own, because one module name may be
built for both sides:

```text
wasm/
  graph.<i>.yaml  resources.<i>.json
  assets.<i>/<name>           # what its build steps wrote
  modules/                    # the page's, built for the browser
  stack.file_server.yaml
  host-modules/               # the file server's, built for the process host
```

In `workload.json` the implementation pins the stack under `buildStacks`,
bound to `file_server`, the process host and those modules under
`pageHost` (`target`, `modules`), and each built asset under `assets`
(`name`, `digest`); the graph names an asset's file by its path beside it.
In the store that file is a layer of media type
`application/vnd.nanocloud.fluxor.data.v1` titled with its path. A launch
considers a page where its `pageHost` is this machine's.

**A launch** holds every file to its pin, then composes the bundle and its
server in the launch's private directory, with the browser host files of the
project the applet was installed from. It prints the address, the one line on
stdout, once the server has bound the port, and lasts until it is stopped:
Ctrl-C ends the server, removes the directory and ends the launch by that
signal. A port something already listens on is a launch error (69), found
before anything is composed. The address is `localhost`, which a browser treats
as secure: WebGPU and `AudioWorklet` are missing from a page opened by the
machine's plain-HTTP address.

The program runs in the browser, so nothing of the terminal reaches it:
arguments after `--` are a usage error (2), `--ca` is refused, and the graph
is given no client identity, no data directory and no `${launch:…}` value.

## Publish, reference, run

```sh
# producer
fluxor publish                    # every package under packaging/, with the rest
fluxor publish package packaging/service/dns_service/workload.toml

# consumer: fluxor.toml
#   [dependencies]
#   dns-producer = "0.1"
#   [uses]
#   packages = ["dns_service"]
fluxor update
fluxor run dns_service --param port=15353 --param answer=10.1.2.3
fluxor run dns_service --params dns.toml --param port=15400
```

A package a project runs by name from a script — which no graph names — is
declared under `[uses] packages` in `fluxor.toml`. That name is a reference:
`fluxor update` pins the package from the dependency in `[dependencies]` that
publishes it; a name the list does not hold has no pin after the next update. A name
two dependencies publish is refused as ambiguous. `fluxor sync` materialises
a pinned package, digest-verified, to:

```text
target/fluxor/packages/<name>/
  workload.json  graph.yaml  resources.json
  modules/<module>.fmod  modules/<module>.toml
  wasm/                       # its pages, when it has any
  .fluxor-sync-stamp
```

Each module comes with the `manifest.toml` it was published with
(`<module>.toml`), taken from the store's module artefact that carries those
bytes, so a run of the package resolves its modules from the package alone:
never from the `fluxor.lock` or tree of the project it is run in. The
package holds every module its graph is composed of: those the graph names,
those its `platform:` brings, and the `tee` or `merge` of a port wired more
than once. A module the host itself provides is not among them.

`fluxor run <name>` runs the project's own `packaging/` package of that name
when it ships one, else the package its `fluxor.lock` pins (materialising it
if `sync` has not). It also takes a package directory or a source manifest
path. The graph is rendered with the run's values and built against the
package's own `modules/`, which every emitted and materialised package
carries; every module the package pins is checked against its digest first,
and a rendered graph that loads a module the package does not pin is
refused. An installed applet is composed for the project it was installed
from (its signing key, target definition and Fluxor catalog), whichever
directory it is run in. Every run composes the image it runs
this way, against the runtime it runs: the image pins the host providers
beside that binary. The rendered graph and image live in a private per-user
directory (`$XDG_RUNTIME_DIR/fluxor-run/`, else `fluxor-run-<uid>` in the
system temporary directory), never in a project's tree, and are removed when
the run ends. Its exit code is the run's.

`fluxor install <name>` registers an applet the same way: the project's
own, else the one it pins.

## What `fluxor exec` gives an applet

An applet's graph is checked when its package is emitted, and every
`fluxor exec` composes its image as `fluxor run` does. Both of the applet's
streams are the program's: the composition (its asset lines included)
prints nothing unless it fails, `-v` asks or `FLUXOR_LOG` is set, and then
on stderr; `fluxor run` of an applet's package does the same. What belongs to the operator running it is
given to this run's copy of the image, never to the package:

- **A client identity.** Every client-mode `tls` that names no identity of
  its own (no `cert_file`, `key_file` or `identity_label`) is given the
  operator's: `--identity CERT,KEY` (DER files), else
  `$HOME/.config/<name>/client.der` and `client.key.der` when both exist.
  The key is taken by the key vault, so the applet's graph composes
  `key_vault` beside such a `tls`; one that does not is refused when the
  package is built, naming the instance.
- **A data directory.** A string param whose value is `${applet:data_dir}`,
  or begins with `${applet:data_dir}/`, is given the applet's own data
  directory: `$XDG_DATA_HOME/<name>` when that is an absolute path, else
  `$HOME/.local/share/<name>`, with no trailing separator. It is made, readable
  by its owner alone, the first time a run needs it; one that exists is kept
  as it is. `<name>` is the name the applet is executed under (its
  `fluxor install` name, else its package name). It is how an applet keeps
  state across runs, for example a `store` with
  `dir: "${applet:data_dir}/store"`. The resolved value must still fit what
  the module takes (`store` refuses a `dir` over 96 bytes when it is
  constructed).

`${applet:data_dir}` is the one applet placeholder, and only an applet's
graph may name it: built from a `role = "cli"` package's `workload.toml`
(`fluxor build`, `fluxor install`, `fluxor exec` or the publish that emits
it). A graph built any other way — a service, an example, the applet's graph
file built on its own — that names it is refused at build.

### What a launch tells a graph

Any graph, and so any stack, may ask two things of the launch it is run by.
`fluxor exec` and `fluxor run` of a package give them to that run's copy of the
image; the package is unchanged.

- `${launch:app}`, as a whole string param, is the package's name. An applet
  installed under another name keeps its package's.
- `${launch:user_data}/<project>`, or that and a further path, is a directory
  of the person running it: `$XDG_DATA_HOME/<project>` when that is an absolute
  path, else `$HOME/.local/share/<project>`. `<project>` is made, readable by
  its owner alone, the first time a run names it; what is under it is the
  module's to make. It names the project that keeps the data, not the
  application, so a stack several applications include finds one place.

A stack uses them to need no configuration from the graph that includes it. Any
other `${launch:` is refused at build. An image run some other way keeps the
text as it stands, so a module that takes either refuses a value beginning
`${`.

## Values

`--param name=value` is parsed by the declared type and may be repeated;
`--params <file.toml>` is one flat TOML table of `name = value` with typed
values, a list param's an array. A `--param` overrides the file. A list
param takes `--param` once per file, in order, and those replace the
file's array. A file param's path is relative to
the working directory when given by `--param`, and to the values file when
given in `--params`. Before anything is built, the run refuses an unknown
param (listing the declared ones), every missing required param (each
named), a type or range error, a file param naming no readable file, a
repeated `--param` for a param that is not a list, and any value given to a
graph that declares no params.

The same flags run and build a plain graph: `fluxor run <graph.yaml>
--param k=v` and `fluxor build <graph.yaml> --param k=v` render the graph's
own `params:`, and a build given no values renders each default and refuses
a missing required param. A graph carrying an inline `scenario:` block is
still that graph and takes its values the same way; a `kind: scenario` file
composes graphs and takes none. `fluxor build --check` renders every param
with its default, else its example, and takes no values.

## The ci gate

`fluxor ci`'s `packaging` phase checks every package where the publish finds
it: its whole source manifest and its place, and the graph of each implementation it emits read as
the publish reads it — includes expanded, rendered with its params' defaults and examples —
through `fluxor build --check`. A verb package is checked whole: its verbs,
every `(verb, when)` implementation's graph, and each binding of a param by
an option. A project shipping services can list a
service e2e script in `[ci.test] scripts` that publishes, references, syncs
and runs the package against an isolated store and asserts the refusals;
`fluxor ci` hands every such script the CLI under test as `$FLUXOR_BIN`.
