#[derive(Parser)]
#[command(name = "fluxor")]
#[command(about = "Fluxor Config Tool - Build and extract configuration for Fluxor firmware")]
#[command(version)]
// `help` is a real subcommand here: it carries `--make`, which emits the
// canonical `make help` block for the checkout. It still forwards to
// clap's rendering for `fluxor help [COMMAND]`, so the built-in shape is
// preserved — only the owner changes.
#[command(disable_help_subcommand = true)]
struct Cli {
    /// Verbose mode - show detailed output
    #[arg(short, long, global = true)]
    verbose: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Source → artefacts, at two scopes: the whole project (no
    /// argument) or one named config (a path).
    ///
    /// With no argument this is **the lifecycle build**, what `make
    /// build` delegates to: stage `target/fluxor` when the tree mounts
    /// it, build the cargo tree, then build this project's PIC modules.
    /// In the fluxor checkout it also brings the ABI-surface pin current
    /// first and builds every runtime `fluxor publish` ships last (the
    /// CLI, the host runtimes and providers, the wasm and board kernels).
    ///
    /// With a config file or directory: build that config into its
    /// artefacts. `--check` validates against target constraints and
    /// writes nothing; `--emit` selects a specific device encoding.
    ///
    /// The two forms are the same stage at two scopes — the whole
    /// project, or one named config — and are told apart by the
    /// presence of the argument. Every flag below belongs to the
    /// config form.
    ///
    /// Emit forms (flash/deploy encodings — never store artifacts):
    ///   uf2       config UF2 for drag-drop flashing
    ///   bin       raw config binary
    ///   firmware  firmware image: firmware + node image in one UF2. Dev-flash
    ///             convenience only: the node image placed after the
    ///             firmware is NOT an OTA path — OTA devices update
    ///             runtime modules exclusively through `--emit=node`.
    ///   node      node image (modules + config + header): the
    ///             packaged deployable graph — what an RP flash A/B
    ///             graph slot holds and what an OTA device pulls;
    ///             excludes firmware. The ONLY sanctioned
    ///             module-delivery path for OTA devices; its header
    ///             pins kernel and graph to each other by the
    ///             ABI-surface digest.
    ///   table     module table blob from the modules the config names
    ///   workload  the graph's workload as the artefacts a node runs
    ///   graph     the graph resolved: includes expanded and every build
    ///             step's bytes written out, needing no source, stack or
    ///             toolchain of its steps
    Build {
        /// Config file (YAML) or directory containing YAML files.
        /// Omit for the lifecycle build.
        path: Option<PathBuf>,
        /// Output file (default: auto-derived from target; required
        /// for --emit=firmware|node|table).
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Emit a form: uf2|bin|firmware|node|table|workload|graph.
        #[arg(long)]
        emit: Option<String>,
        /// Validate the config against target constraints and exit
        /// without building anything.
        #[arg(long)]
        check: bool,
        /// --emit=firmware: the firmware UF2 to combine with.
        #[arg(long)]
        firmware: Option<PathBuf>,
        /// Directory holding the `.fmod` modules to use, instead of the
        /// project's `target/fluxor/<abi>/modules`. Falls back to
        /// `$FLUXOR_MODULE_ROOT`, then that default. A root given here
        /// or by the variable must be an existing directory containing
        /// at least one `.fmod`; it is never silently replaced.
        #[arg(long, value_name = "DIR")]
        module_root: Option<PathBuf>,
        /// Target override (--check / --emit=node; default: read from
        /// the config's `target:` field).
        #[arg(short, long)]
        target: Option<String>,
        /// --emit=node: epoch to embed in the image header. Must
        /// exceed the live image's epoch for activation to succeed.
        #[arg(long, default_value = "1")]
        epoch: u64,
        /// --emit=node: sign the image with this key -- a 32-byte Ed25519
        /// seed file, as `fluxor modules keygen --key <file>` makes and
        /// whose public key it prints. The signature covers the header's
        /// signed bytes (epoch, regions, payload digest, ABI pin, where the
        /// provisioning record lies and its bound); a
        /// device whose kernel image carries that public key as its signing
        /// root (`--root`) accepts only images it verifies.
        #[arg(long)]
        sign_key: Option<PathBuf>,
        /// The signing root to write into the kernel image this build packs:
        /// the 64-hex-digit public key modules and node images must be
        /// signed by. Without it the image takes the public key of the
        /// workspace's signing key (`$FLUXOR_SIGNING_KEY`, `[signing] key`),
        /// and without one it carries no root and verifies nothing.
        #[arg(long, value_name = "PUBKEY_HEX")]
        root: Option<String>,
        /// One param value, typed by the graph's declared `params:`.
        /// Repeatable; overrides `--params`. Without values a build renders
        /// each param's default and refuses a missing required one.
        #[arg(long = "param", value_name = "NAME=VALUE")]
        params: Vec<String>,
        /// A values file — one flat TOML table of `name = value`, typed
        /// values checked against the declared `params:`.
        #[arg(long = "params", value_name = "FILE")]
        params_file: Option<PathBuf>,
    },
    /// Recompute and rewrite the ABI-surface pin in all checked-in sites
    /// (`abi_surface/srcpin.rs` src-hash + digest, the `tools/src/hash.rs`
    /// lock, and the harness lock). Run after any `crates/fluxor-abi` edit — it is
    /// the single writer, so the sites can never drift. `--check` verifies
    /// they are current (CI) and writes nothing.
    AbiRegen {
        /// Verify the pins are current and exit non-zero if stale; do not write.
        #[arg(long)]
        check: bool,
    },
    /// Build and run a config (process host or QEMU targets), or run a
    /// deployment scenario (`kind: scenario`), or — with `--replicas`
    /// — render a `__KEY__` template N times and spawn N processes
    /// side-by-side (local multi-replica bring-up: Raft clusters,
    /// partition experiments, …).
    ///
    /// Scenario flags:
    ///   --print-synthesised      dump the synthesised host graph YAML
    ///                            and exit (no spawning).
    ///   --print-merged <comp>    dump the named component's config as
    ///                            the run builds it and exit.
    ///   --validate-only          parse, validate, exit (CI-friendly).
    ///   --list [dir]             enumerate scenario files in `dir`
    ///                            (or CWD) and exit. `<config>` may be
    ///                            omitted.
    ///   --graph                  emit Graphviz DOT of the scenario
    ///                            (nodes = components, edges = bindings).
    ///
    /// Replica mode: the template should use the conventional
    /// placeholder set __SELF_ID__, __LISTEN_PORT__ (base_port +
    /// self_id), __PEER<i>_PORT__ (base_port + i), __HTTP_PORT__
    /// (listen_port + http_offset); anything else via `--var`.
    Run {
        /// Config file (YAML), or `-` to read the config from stdin
        /// (heredoc-friendly; works with `--replicas` templates too); a
        /// workload package (source manifest or package dir); or a package
        /// name — the project's own `packaging/` package, else one its
        /// `fluxor.lock` pins. Optional only when `--list` is given.
        config: Option<PathBuf>,
        /// Scenario only: dump the synthesised host graph YAML and exit.
        #[arg(long)]
        print_synthesised: bool,
        /// Scenario only: dump the named component's config as the run
        /// builds it (its `runtime_override:` applied) and exit.
        #[arg(long, value_name = "COMPONENT")]
        print_merged: Option<String>,
        /// Scenario only: parse + validate the scenario, exit without
        /// spawning anything.
        #[arg(long)]
        validate_only: bool,
        /// Scenario only: emit Graphviz DOT of the scenario.
        #[arg(long)]
        graph: bool,
        /// List scenarios in the given directory (default: CWD) and
        /// exit.  When set, `<config>` is ignored.
        #[arg(long, value_name = "DIR", num_args = 0..=1, default_missing_value = ".")]
        list: Option<PathBuf>,
        /// Scenario only: after the readiness probe fires, launch the
        /// system browser (`xdg-open`, or `open` on macOS) on
        /// the synthesised-host URL.
        #[arg(long)]
        open: bool,
        /// Spawn N replicas from a `__KEY__` template config instead
        /// of running it once, tailing their stderr until Ctrl+C.
        #[arg(short = 'r', long)]
        replicas: Option<u8>,
        /// Replica mode: base wire (`peer_router.listen_port`) port.
        /// Replica i listens on `base_port + i`.
        #[arg(short = 'b', long, default_value = "9090")]
        base_port: u16,
        /// Replica mode: offset added to `LISTEN_PORT` to derive
        /// `HTTP_PORT`. Default 10000 matches the diagnostic-surface
        /// convention.
        #[arg(long, default_value = "10000")]
        http_offset: u16,
        /// Replica mode: extra `KEY=VALUE` placeholder substitutions,
        /// applied uniformly to every replica. Repeat for multiple.
        #[arg(long = "var", value_name = "KEY=VALUE")]
        vars: Vec<String>,
        /// One param value, typed by the graph's (or package's) declared
        /// `params:`. Repeatable; overrides `--params`.
        #[arg(long = "param", value_name = "NAME=VALUE")]
        params: Vec<String>,
        /// A values file — one flat TOML table of `name = value`, typed
        /// values checked against the declared `params:`.
        #[arg(long = "params", value_name = "FILE")]
        params_file: Option<PathBuf>,
        /// Append the certificates in this PEM file to the trust anchors
        /// of every CLIENT-MODE `tls` / `quic` instance for this run. A
        /// server instance is never widened, whether or not it verifies
        /// its clients. Under `trust: system` they add to the platform's
        /// store. A process host's graph or a package only — not a scenario and not
        /// `--replicas`; there is no environment-variable form.
        #[arg(long, value_name = "PEM")]
        ca: Option<PathBuf>,
        /// The provisioning record the graph's `${provision:<key>}` params
        /// resolve from: a record, a UF2 writing one or a node image
        /// carrying one, as `fluxor provision` writes them. A process host's
        /// graph only: the run's image carries it as its trailer, so the
        /// run is a node with that record.
        #[arg(long, value_name = "FILE")]
        provision: Option<PathBuf>,
        /// Directory holding the `.fmod` modules to use (graph, scenario or
        /// `--replicas` runs; every replica gets the same root), instead of the
        /// project's `target/fluxor/<abi>/modules`. Falls back to
        /// `$FLUXOR_MODULE_ROOT`, then that default. A root given here
        /// or by the variable must be an existing directory containing
        /// at least one `.fmod`; it is never silently replaced.
        #[arg(long, value_name = "DIR")]
        module_root: Option<PathBuf>,
        /// One flag for the runtime this run starts, as the runtime
        /// takes it (`--runtime-flag=--plan=<path>`, `--runtime-flag
        /// --drain-ms=300`): the plan, state and registry directories, the
        /// node's command grant (the runtime's `--help`). Repeatable. A
        /// process host's graph only.
        #[arg(long = "runtime-flag", value_name = "FLAG", allow_hyphen_values = true)]
        runtime_flags: Vec<String>,
        /// Program argv, after `--`. Forwarded to the graph's or package's
        /// `cli_in` exactly as `fluxor exec` forwards an applet's, so a
        /// program that takes arguments can be run from its source as well
        /// as installed. A process host's graphs and packages only: nothing else has
        /// an argv.
        #[arg(last = true)]
        args: Vec<String>,
    },
    /// Run an installed applet: resolve <NAME> through the applet catalogue
    /// (or the project's `target/fluxor/<NAME>/` package) and exec its
    /// cached package, passing everything after `--` to the app — to its
    /// verbs and options first when the package declares verbs. Exits with
    /// the app's status, 2 for an argv the launcher refuses and 69 for an
    /// applet that could not be composed or launched.
    Exec {
        /// Applet name.
        name: String,
        /// Append the certificates in this PEM file to the trust anchors
        /// of every CLIENT-MODE `tls` / `quic` instance for this run. A
        /// server instance is never widened. The cached package is not
        /// modified.
        #[arg(long, value_name = "PEM")]
        ca: Option<PathBuf>,
        /// The operator's client identity for this run, `CERT,KEY` (DER
        /// certificate chain, leaf first, and DER private key), given to
        /// every CLIENT-MODE `tls` instance that names no identity of its
        /// own. Without it, `$HOME/.config/<NAME>/client.der` and
        /// `client.key.der` are used when both exist. A published applet
        /// carries no operator credential; each run brings its operator's.
        #[arg(long, value_name = "CERT,KEY")]
        identity: Option<String>,
        /// App argv, after `--`.
        #[arg(last = true)]
        args: Vec<String>,
    },
    /// Compose the node image one launch of a package runs: the rendered
    /// graph, against the runtime that launch runs. A launch runs this as
    /// its own child, so the composer's report is the launch's to show or
    /// keep.
    #[command(hide = true)]
    ComposeLaunch {
        /// The rendered graph.
        graph: PathBuf,
        /// Where the image is written.
        #[arg(long)]
        output: PathBuf,
        /// The package's verified modules, each `.fmod` beside its
        /// manifest: the only modules the graph resolves besides native ones.
        #[arg(long, value_name = "DIR")]
        package_modules: PathBuf,
        /// The package's verified build-step stacks: the only stacks the
        /// graph's build steps compose around.
        #[arg(long, value_name = "DIR")]
        package_stacks: PathBuf,
        /// The process host runtime the launch runs; its providers are pinned.
        #[arg(long)]
        runtime: PathBuf,
        /// The applet whose graph this is, for an applet package.
        #[arg(long)]
        applet: Option<String>,
        /// Where the graph's build steps write the assets they build: the
        /// launch's own directory.
        #[arg(long, value_name = "DIR")]
        assets_dir: Option<PathBuf>,
    },
    /// Register an applet: map a name to a workload package. Accepts
    /// an applet name (the project's own `packaging/applet/<name>/`,
    /// else the package `fluxor.lock` pins under that name), a built
    /// package dir, or a source manifest (`workload.toml` — emitted
    /// first).
    Install {
        /// Applet name, package dir, or workload.toml.
        package: PathBuf,
        /// Applet name (default: the package's workload name).
        #[arg(long)]
        name: Option<String>,
        /// Also drop a busybox symlink `<DIR>/<name> -> fluxor` so the
        /// applet dispatches by argv[0].
        #[arg(long, value_name = "DIR")]
        link: Option<PathBuf>,
    },
    /// Installed applets: the runtime's log records from their runs.
    Applet {
        #[command(subcommand)]
        action: AppletAction,
    },
    /// Build and flash a config to hardware
    Flash {
        /// Config file (YAML)
        config: PathBuf,
        /// Directory holding the `.fmod` modules to use, instead of the
        /// project's `target/fluxor/<abi>/modules`. Falls back to
        /// `$FLUXOR_MODULE_ROOT`, then that default. A root given here
        /// or by the variable must be an existing directory containing
        /// at least one `.fmod`; it is never silently replaced.
        #[arg(long, value_name = "DIR")]
        module_root: Option<PathBuf>,
    },
    /// Write a node's provisioning record: the values an image's
    /// `${provision:<key>}` params take on the node.
    ///
    /// `--values` takes a JSON document's `provision` object (key to
    /// string); `--set k=v` and `--set-file k=path` add or override one key,
    /// a later source overriding an earlier one and `--set`/`--set-file`
    /// overriding every `--values`. A `--set-file` value is a secret (a
    /// Wi-Fi password): nothing printed names more of any value than its
    /// key.
    ///
    /// With `--image`, the record is checked against the image: every key
    /// it requires must be given, every value one its param takes, and the
    /// record within the bound the image declares, or the command fails
    /// naming each key. An RP application UF2 gives ONE UF2 holding the
    /// image and the record, so a first flash is a single copy; its board
    /// is the silicon the UF2 is for, at that silicon's flash size, and
    /// `--target` names a board with another. Any other node image (a
    /// process host's graph file, a bcm2712 or uefi firmware image) gives
    /// the image with the record as its trailer. With `--target` alone the
    /// output is the record alone: a UF2 of the provisioning sector when
    /// `-o` ends in `.uf2`, else the record's bytes (what `fluxor run
    /// --provision` takes on a process host).
    Provision {
        /// The board the record is for.
        #[arg(long)]
        target: Option<String>,
        /// The image (`fluxor build`) the record is checked against and
        /// goes with: an RP application UF2, a process host's graph file or
        /// a firmware image.
        #[arg(long, value_name = "IMAGE")]
        image: Option<PathBuf>,
        /// A JSON document whose `provision` object holds values.
        /// Repeatable, later files overriding earlier ones.
        #[arg(long = "values", value_name = "FILE.JSON")]
        values: Vec<PathBuf>,
        /// One value, `KEY=VALUE`. Repeatable.
        #[arg(long = "set", value_name = "KEY=VALUE")]
        set: Vec<String>,
        /// One value read from a file, `KEY=PATH`: a secret. Repeatable.
        #[arg(long = "set-file", value_name = "KEY=PATH")]
        set_file: Vec<String>,
        /// Where to write the UF2, the image with its trailer, or the raw
        /// record.
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Write it to a board attached in BOOTSEL, through picotool.
        #[arg(long)]
        flash: bool,
    },
    /// Render a YAML config template by substituting `__KEY__`
    /// placeholders with `--var KEY=VALUE` pairs. Writes the
    /// rendered text to stdout (or `--output`).
    ///
    /// Fails if any `__KEY__` placeholder remains unresolved after
    /// substitution — the common failure mode is a typo in a var
    /// name and surfacing it at render time beats a confusing parse
    /// error at `fluxor run` time.
    ///
    /// Example — render the per-node yaml of a 3-replica template:
    ///   fluxor render-template configs/multi-3node.yaml \
    ///       --var SELF_ID=0 --var LISTEN_PORT=9090 \
    ///       --var PEER0_PORT=9090 --var PEER1_PORT=9091 \
    ///       --var PEER2_PORT=9092 --var HTTP_PORT=19090
    RenderTemplate {
        /// Template file (YAML, JSON, or any text format using
        /// `__KEY__` placeholders).
        template: PathBuf,
        /// `KEY=VALUE` pair. Keys are uppercase ASCII letters,
        /// digits, and underscores. Repeat for every placeholder.
        #[arg(long = "var", value_name = "KEY=VALUE")]
        vars: Vec<String>,
        /// Write rendered output to this path instead of stdout.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Node-agent operations (reconcile/commit/publish plans)
    Agent(agent_cli::AgentArgs),
    /// Hardware-rig orchestration (`rig test --scenario …`, `rig power`,
    /// `rig monitor`, …). The contract is board-agnostic: a board declares
    /// which deploy, console, observe and power capabilities it offers, a
    /// scenario asks for the ones it needs, and backends on the discovery
    /// path supply them. Which board is attached and how it is reached is a
    /// rig profile, held outside the repository in
    /// `~/.config/fluxor/labs/<lab>/rigs/<rig>.toml`.
    #[command(subcommand_value_name = "RIG_SUBCOMMAND")]
    Rig(rig::cli::RigArgs),

    /// THE read-only verb, polymorphic over its subject:
    ///   (nothing)      project info — root (and how it was
    ///                  discovered), available targets, stacks, rig,
    ///                  scenarios. The diagnostic surface for "is
    ///                  fluxor pointed at the right tree?"
    ///   config.yaml    the above plus the resolved target, expanded
    ///                  stack modules, and module search paths
    ///   firmware.uf2   UF2 block/family/trailer info;
    ///                  `--emit-config` decodes and prints the
    ///                  embedded config
    ///   store ref      tag, `sha256:…` digest, or unambiguous digest
    ///                  prefix — shows kind, tags, epoch vs the
    ///                  current ABI surface, input digest, ci digest,
    ///                  provenance, source rev, and layers
    ///
    /// A subject naming an existing file wins over a store reference;
    /// `--store` forces the store interpretation. `--against OLD`
    /// shows the live-reconfigure transition plan from OLD to the
    /// subject config.
    Inspect {
        /// Config / UF2 path, store reference, or nothing (project
        /// info only).
        subject: Option<String>,
        /// Emit machine-readable JSON instead of the default
        /// human-friendly text. For project/config subjects the shape
        /// is stable: a top-level object with `project_root`,
        /// `install_root`, `targets`, `stacks`, `rig`, `scenarios`
        /// keys (plus `config` when a config subject is supplied).
        #[arg(long)]
        json: bool,
        /// UF2 subject: decode and print the embedded config instead
        /// of block info.
        #[arg(long)]
        emit_config: bool,
        /// Output format for --emit-config (yaml or json).
        #[arg(short, long, default_value = "yaml")]
        format: String,
        /// Config subject: old config to show the live-reconfigure
        /// transition plan against (old → subject).
        #[arg(long, value_name = "OLD_CONFIG")]
        against: Option<PathBuf>,
        /// Target override for --against (default: read from the
        /// subject config's `target:` field, fallback: pico2w).
        #[arg(short, long)]
        target: Option<String>,
        /// Force store-reference interpretation of <SUBJECT>.
        #[arg(long)]
        store: bool,
    },

    /// The source-tree lint suite — one rule per subcommand, or the
    /// lifecycle lint with no subcommand.
    ///
    /// With no subcommand this is **the lifecycle lint**, what `make
    /// lint` delegates to: `cargo fmt --all -- --check` and one `cargo
    /// clippy --all-targets --all-features -- -D warnings` at the cargo
    /// site (the host-tools crate, else the workspace root) where a cargo
    /// tree exists, then `fluxor lint hygiene`. The gate's other lint
    /// phases — the module fmt and clippy sweeps over every PIC source and
    /// the kernel workspace's per-target clippy matrix — stay `fluxor ci`
    /// phases.
    Lint {
        #[command(subcommand)]
        action: Option<LintAction>,
        /// Project root override (lifecycle form).
        #[arg(long)]
        project_root: Option<PathBuf>,
    },

    /// The lifecycle test stage — what `make test` delegates to.
    ///
    /// Runs whichever of these a project has, as the gate runs them:
    /// `[ci.setup] scripts`, the cargo unit tests, the integration suites
    /// (`tests/harness/`, a root `tests/`), and the `[ci.test] scripts`
    /// globs through `fluxor ci`'s own project-e2e runner. Fails fast,
    /// unlike the gate.
    Test {
        /// Project root override.
        #[arg(long)]
        project_root: Option<PathBuf>,
    },

    /// The lifecycle clean stage — what `make clean` delegates to.
    ///
    /// Removes this project's module artefacts and runs `cargo clean` in
    /// every cargo workspace the other verbs build in (the root, a
    /// standalone host-tools crate, `tests/harness/`). The staged source
    /// trees under `target/fluxor/<name>/` are store-materialised, not
    /// build output, and survive.
    Clean {
        /// Project root override.
        #[arg(long)]
        project_root: Option<PathBuf>,
    },

    /// Show CLI help, or — with `--make` — this checkout's `make help`
    /// block.
    ///
    /// `--make` emits lifecycle lines, the CLI commands that are
    /// deliberately not make targets, every script under `tools/` and
    /// `scripts/` (marked `(ci)` when `[ci.test] scripts` runs it), and
    /// the one-time setup line. A Makefile's `help:` recipe is
    /// `@fluxor help --make`, so the text cannot drift from the tree.
    Help {
        /// Emit the `make help` block for this project instead of CLI help.
        #[arg(long)]
        make: bool,
        /// Project root override (with `--make`).
        #[arg(long)]
        project_root: Option<PathBuf>,
        /// Show help for this subcommand instead of the top-level help.
        command: Option<String>,
    },

    /// PIC module build orchestration (`build`, `clean`, `list`,
    /// `resolve`) plus the module-artefact verbs (`pack`, `sign`,
    /// `keygen`). In-process discovery + compile + pack pipeline; flags
    /// are documented per subcommand.
    Modules {
        #[command(subcommand)]
        action: ModulesAction,
    },

    /// A built kernel image's signing root: the public key its loader
    /// verifies modules and node images against. `fluxor build` writes it
    /// into the bare-metal images it packs; these verbs read and write it in
    /// any kernel image, a process host's runtime binary among them.
    Image {
        #[command(subcommand)]
        action: ImageAction,
    },

    /// The host's root key, and `key_vault` store images sealed under it.
    ///
    /// Every vault on a process host seals its records under a key derived
    /// from the root. `init`, `status`, `recover` and `recovery-code` keep
    /// it; `import` and `identity` provision a store image off the device,
    /// exactly as the vault files a key it made.
    Vault {
        #[command(subcommand)]
        action: VaultAction,
    },

    /// Offline GPU program packs: build, inspect, validate.
    ///
    /// A pack is the only way an executable reaches a GPU provider, and a
    /// provider refuses one whose identity, target, bindings or requirements
    /// it cannot honour. These verbs move that refusal from load time on a
    /// device to build time on a host.
    Gpu {
        #[command(subcommand)]
        action: GpuAction,
    },

    /// Full CI gate. Phases run in this order, each only where the project
    /// has what it checks: setup (`[ci.setup] scripts`), fmt-check and
    /// clippy (the cargo workspace, then the PIC module sources with the
    /// strict-build flags), workspace-lint-opt-in,
    /// hygiene, observability, presentation, makefile, fluxor-toml-schema,
    /// template-render, version-skew, lockfile-consistency, catalog-drift,
    /// sdk-materialisation, live-staleness, limit-register,
    /// abi-surface-pin, modules-build (strict), host-binary, cargo unit
    /// tests, wasm-host-shims (node), gpu-native, gpu-browser, browser-idle, examples,
    /// packaging, kernel-link (rp), irq-neon-free, project-e2e, and the cargo
    /// integration tests.
    /// Every phase runs even when an earlier one fails; the summary lists
    /// every phase and the exit status is non-zero if any failed. A
    /// warning does not fail the run.
    ///
    /// Subprocess phases run against THIS `fluxor`, not whichever one is
    /// installed: their PATH begins with a directory whose `fluxor` is the
    /// running binary, and `$FLUXOR_BIN` names it. The modules and the
    /// process host's runtime are built ahead of every test suite and
    /// e2e script (incrementally, so a no-op when current), so no test runs
    /// against an artefact built from another tree, and a failed build fails
    /// the run.
    Ci {
        /// Skip phases for local iteration (comma-separated or repeated):
        /// `cargo` (unit, integration, node, host-binary and project-e2e
        /// tests), `modules` (strict module build), `lint` (fmt-check,
        /// clippy, workspace-lint-opt-in, presentation, makefile, examples,
        /// packaging),
        /// `hygiene` (hygiene, observability), `templates`
        /// (template-render), `kernel` (kernel-link). Rejected when
        /// `$CI` is set, so production CI always runs the full set; a run
        /// with any skip does not record a green stamp.
        #[arg(long, value_delimiter = ',')]
        skip: Vec<String>,
        /// Project root override.
        #[arg(long)]
        project_root: Option<PathBuf>,
    },

    /// Publish this project's artifacts into the local OCI store —
    /// the single store-write verb. Every artifact is annotated with
    /// its epoch (ABI-surface digest) and token-canonical input digest,
    /// and its provenance, source rev and ci digest are filed beside the
    /// manifest; tags and the project index repoint in one transactional
    /// index swap. Publishing writes what is built and never builds. In the fluxor repo, `runtime`
    /// includes the CLI itself (the launcher resolves it on the next
    /// invocation).
    ///
    /// Bare `publish` sweeps everything the project ships, in dependency
    /// order: its sources; its fmods and runtimes; its stacks
    /// (`packaging/stack/<name>.yaml`), which record the module digests
    /// they compose; and its packages (`packaging/service/<name>/` and
    /// `packaging/applet/<name>/`, which the `fluxor ci` packaging phase
    /// checks), which may include those stacks. Every stack and package is
    /// checked first, so one that cannot be published refuses the sweep
    /// before anything is written.
    ///
    /// `publish stack <file>` and `publish package <manifest>` publish one
    /// of each on its own.
    Publish {
        #[command(subcommand)]
        action: Option<PublishAction>,
        /// Restrict the publish sweep to artifact kinds:
        /// `source` (aliases: abi, sdk, common), `fmod`, `runtime`,
        /// `stack`, `package`, `data`. Repeat or comma-separate. Empty = everything
        /// publishable. Rejected alongside a subcommand (which already
        /// names the kinds).
        #[arg(long, value_delimiter = ',')]
        only: Vec<String>,
        /// Store directory for the sweep (default: $XDG_DATA_HOME/fluxor/store,
        /// override with $FLUXOR_STORE). Rejected alongside a subcommand,
        /// which takes its own `--store`.
        #[arg(long)]
        store: Option<PathBuf>,
        /// Project root override. Defaults to the directory resolved
        /// by `fluxor inspect`.
        #[arg(long)]
        project_root: Option<PathBuf>,
        /// Print the displacement report — which manifests this publish
        /// would move off their tags, and which checkouts on this
        /// machine still pin them — and the stacks and packages the sweep
        /// would publish, and write nothing.
        #[arg(long)]
        dry_run: bool,
        /// Refuse the publish if it would displace a manifest another
        /// checkout pins. Their pins stay resolvable either way; this is
        /// for a release publish that wants no stale consumers at all.
        #[arg(long)]
        strict_pins: bool,
    },

    /// Advance `fluxor.lock` pins: resolve every declared
    /// `[dependencies]` project against the store's project indexes
    /// (`<dep>/meta:latest`) and rewrite the `[[artifact]]` pin set —
    /// the dependencies' modules, sources and runtimes, plus every stack
    /// a graph includes by name (with the module references it carries)
    /// and every package `[uses] packages` lists. The deliberate "take
    /// upstream's new state" verb — `sync` only re-resolves workspace
    /// members.
    Update {
        #[arg(long)]
        project_root: Option<PathBuf>,
        /// Set the pins from a store snapshot instead of the deps'
        /// latest published state: `--from snapshot/<name>` (the
        /// `snapshot/` prefix is optional).
        #[arg(long, value_name = "SNAPSHOT")]
        from: Option<String>,
    },

    /// Materialise `fluxor.lock` into the tree from the OCI store:
    /// fmods → `target/fluxor/<abi>/modules/`, source trees →
    /// `target/fluxor/<name>/`, runtimes → `target/<triple>/release/`,
    /// packages → `target/fluxor/packages/<name>/`; a pinned stack, which
    /// the build reads from the store, is checked present and intact.
    /// Workspace members' pins re-resolve `:latest` (write-through);
    /// everyone else's pins replay verbatim. Digest- and
    /// epoch-verified; per-artifact staleness advisories warn and
    /// never block.
    Sync {
        #[arg(long)]
        project_root: Option<PathBuf>,
        /// Don't copy — list what would change.
        #[arg(long)]
        dry_run: bool,
    },

    /// Maintain the local OCI artifact store
    /// (`$XDG_DATA_HOME/fluxor/store`, override `$FLUXOR_STORE`):
    /// `ls`, `rm`, `snapshot`, `push`, `pull`, `adopt`, `fsck`,
    /// `gc`. Modules, stacks and workload packages publish into it as OCI
    /// artifacts; consume paths read only from it (offline-first), and
    /// `push`/`pull` are the only verbs that touch the network.
    /// Read-only artifact display lives on `fluxor inspect <ref>`.
    Store(store_cli::StoreArgs),

    /// Export a graph's observability id-table as JSON: instrument names,
    /// per-instrument kinds / histogram bounds / dimension ranges, and the
    /// table digest carried by the FXTL batch envelope. `fluxor-collect`
    /// loads this file to resolve id-interned telemetry records; a digest
    /// mismatch there refuses resolution rather than reporting wrong names.
    IdTable {
        /// Graph config YAML — module index = position in `modules:`.
        config: PathBuf,
        /// Output path (defaults to stdout).
        #[arg(long, short)]
        out: Option<PathBuf>,
    },

    /// Live-workspace policy surface (`~/.fluxor/workspace.toml`).
    ///
    /// Workspace membership is the whole live/pinned distinction:
    /// `sync` write-through-resolves `:latest` for members and
    /// replays pins for everyone else. `status` shows the state,
    /// `publish` republishes every dirty member in dependency order,
    /// `add`/`rm` edit the member list.
    Workspace {
        #[command(subcommand)]
        action: WorkspaceAction,
    },
}

#[derive(Subcommand)]
enum PublishAction {
    /// Publish source-tree artifacts (alias of `--only source`; in
    /// the fluxor repo that is `fluxor-abi` + `fluxor-contracts`).
    Abi {
        #[arg(long)]
        project_root: Option<PathBuf>,
    },
    /// Publish source-tree artifacts (alias of `--only source`).
    Sdk {
        #[arg(long)]
        project_root: Option<PathBuf>,
    },
    /// Publish source-tree artifacts (alias of `--only source`; in a
    /// sibling repo that is `<project>-common`).
    Common {
        #[arg(long)]
        project_root: Option<PathBuf>,
    },
    /// Publish every built `.fmod` this project owns, across every
    /// built target shelf.
    Fmod {
        #[arg(long)]
        project_root: Option<PathBuf>,
    },
    /// Publish the `[project].runtimes` binaries (plus, in the fluxor
    /// repo, the CLI itself) as runtime artifacts.
    Runtime {
        #[arg(long)]
        project_root: Option<PathBuf>,
    },
    /// Publish a built node image (`fluxor build --emit=node`) as a
    /// device artifact: the packaged deployable graph a device pulls
    /// from a registry (`fluxor store push` serves it onward). Target,
    /// epoch and ABI pin are read from the FXSL header and mirrored as
    /// annotations for pre-fetch admission. By default the image is
    /// EXPLODED into layers (skeleton + one layer per fmod + config,
    /// offsets annotated) so registries deduplicate module content and
    /// devices fetch only what changed; `--packed` keeps the single
    ///-blob form (the RP flash-slot path's shape).
    Node {
        /// The node image file.
        file: PathBuf,
        /// Publish as one packed blob instead of exploded layers.
        #[arg(long)]
        packed: bool,
        /// Artifact name (default: file stem).
        #[arg(long)]
        name: Option<String>,
        /// Target id annotation (e.g. pi5, rp2350).
        #[arg(long)]
        target: String,
        /// Tag (default: `<name>:latest`).
        #[arg(long)]
        tag: Option<String>,
        /// Store directory (default: $XDG_DATA_HOME/fluxor/store,
        /// override with $FLUXOR_STORE).
        #[arg(long)]
        store: Option<PathBuf>,
    },
    /// Publish a firmware image (e.g. Pi 5 `kernel_2712.img`) as a device
    /// artifact for staging hosts (TFTP root, SD writers) to pull.
    Firmware {
        /// The firmware image file.
        file: PathBuf,
        /// Artifact name (default: file stem).
        #[arg(long)]
        name: Option<String>,
        /// Target id annotation (e.g. pi5).
        #[arg(long)]
        target: String,
        /// Tag (default: `<name>:latest`).
        #[arg(long)]
        tag: Option<String>,
        /// Store directory (default: $XDG_DATA_HOME/fluxor/store,
        /// override with $FLUXOR_STORE).
        #[arg(long)]
        store: Option<PathBuf>,
    },
    /// Publish a workload package into the local OCI store, under the
    /// project its tree belongs to. Takes a source manifest
    /// (`packaging/<service|applet>/<name>/workload.toml`, checked and
    /// emitted first) or a package directory. The package
    /// carries the `.fmod` bytes of every module `workload.json` pins.
    Package {
        /// Source manifest or package directory.
        package: PathBuf,
        /// Store directory (default: $XDG_DATA_HOME/fluxor/store,
        /// override with $FLUXOR_STORE).
        #[arg(long)]
        store: Option<PathBuf>,
        /// Tag override (default: `<name>:<version>` from workload.json).
        #[arg(long)]
        tag: Option<String>,
        /// Annotate provenance=published instead of local-build.
        #[arg(long)]
        published: bool,
    },
    /// Publish a stack: a reusable, parameterised piece of graph
    /// (modules, wiring, typed params, exports) other projects' graphs
    /// include by name. The document is the project's
    /// `packaging/stack/<name>.yaml`, tagged `stack/<name>:<version>` under
    /// the project. The stack carries its module references — the
    /// module artifacts, per target, it composes — resolved through this
    /// project's own published modules and its `fluxor.lock`.
    Stack {
        /// The stack document.
        stack: PathBuf,
        /// Store directory (default: $XDG_DATA_HOME/fluxor/store,
        /// override with $FLUXOR_STORE).
        #[arg(long)]
        store: Option<PathBuf>,
        /// Tag (default: `stack/<name>:<version>`); a given tag is
        /// `stack/<name>:<t>`, under the stack's own name.
        #[arg(long)]
        tag: Option<String>,
        /// Annotate provenance=published instead of local-build.
        #[arg(long)]
        published: bool,
    },
    /// Publish a workload image (`fluxor build <graph> --emit=workload -o
    /// <dir>`): a workload that brings its own modules, as a node pulls it.
    /// One layer per `.fmod`, so a module's layer digest is the sha256 pin
    /// the kernel admits it by, plus the composed graph; target, module ABI
    /// and ABI-surface pin are annotations for pre-fetch admission.
    /// `fluxor store push` serves it onward.
    Workload {
        /// The workload image directory.
        dir: PathBuf,
        /// Tag (default: `<name>:latest`, the name from workload-image.json).
        #[arg(long)]
        tag: Option<String>,
        /// Store directory (default: $XDG_DATA_HOME/fluxor/store,
        /// override with $FLUXOR_STORE).
        #[arg(long)]
        store: Option<PathBuf>,
    },
}

/// Offline GPU program packs (`crates/fluxor-sdk/src/gpu/pack.rs`).
///
/// Shares the device's own decoder, so a pack this accepts is a pack that
/// provider accepts — not one that passes a second implementation of the
/// same rules.
#[derive(Subcommand)]
enum GpuAction {
    /// Build a program pack from a compiled artifact and a manifest.
    ///
    /// The manifest is the point: the artifact bytes alone say nothing about
    /// which ISA they are, what bindings they expect, or what they cost. A
    /// provider refuses a pack whose declarations it cannot honour, and
    /// declaring them here is what makes that refusal a build-time answer.
    Pack {
        /// Compiled artifact — WGSL source, a SPIR-V module, a QPU pack.
        artifact: PathBuf,
        /// Output pack path.
        #[arg(short, long)]
        output: PathBuf,
        /// Entry-point name inside the artifact.
        #[arg(short, long, default_value = "main")]
        entry: String,
        /// Target ISA: wgsl|spirv|v3d|replay.
        #[arg(short, long, default_value = "wgsl")]
        target: String,
        /// Target revision the artifact was built for (e.g. 0x0701 for V3D
        /// 7.1). Zero means "any revision the device accepts".
        #[arg(long, default_value_t = 0)]
        target_rev: u32,
        /// Toolchain identity: 32 hex characters, or a version string to be
        /// hashed into one. Recorded so a pack can be traced to the compiler
        /// that produced it.
        #[arg(long)]
        toolchain: Option<String>,
        /// Workgroup shape, e.g. `64x1x1`.
        #[arg(long, default_value = "64x1x1")]
        workgroup: String,
        /// Alignment every bound view's offset must satisfy.
        #[arg(long, default_value_t = 64)]
        min_align: u32,
        /// A declared binding: `slot:kind:access:min_size:align`, where kind
        /// is storage|uniform|texture|sampler|vertex|index and access is
        /// r|w|rw. Repeat per binding.
        #[arg(short, long = "binding")]
        bindings: Vec<String>,
        /// Resident bytes the program needs.
        #[arg(long, default_value_t = 0)]
        budget_resident: u64,
        /// Scratch bytes the program needs.
        #[arg(long, default_value_t = 0)]
        budget_scratch: u64,
    },
    /// Print a pack's manifest: target, entry, bindings, budgets, and both
    /// digests — the artifact's content identity and the whole-manifest
    /// identity a pipeline cache is keyed on.
    Inspect {
        /// Pack to read.
        pack: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Write a provider's capability record to a file.
    ///
    /// `validate` needs a device's published facts, and the replay
    /// provider is the one device every checkout has. For any other backend,
    /// capture the `OUT_CAPS` record it answers with.
    Caps {
        /// Provider whose facts to emit. Only `replay` can be stated without
        /// a device present.
        #[arg(long, default_value = "replay")]
        provider: String,
        /// Output path for the capability record.
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Check a pack against a device's published capability record.
    ///
    /// `--caps` takes the 152 bytes a provider answers `QUERY_CAPS` with, so
    /// the check is against facts the device published rather than against a
    /// hand-written description of it that has gone stale.
    Validate {
        /// Pack to check.
        pack: PathBuf,
        /// File holding the device's capability record.
        #[arg(long)]
        caps: PathBuf,
    },
}

#[derive(Subcommand)]
enum WorkspaceAction {
    /// Print the current workspace state: file location, members,
    /// CWD, and whether live-mode resolution applies to this
    /// invocation.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// For every member whose input digests differ from its published
    /// artifacts, run its module build and publish it — topologically
    /// ordered by the members' `fluxor.toml` dependency declarations.
    /// Aborts at the first failed member; the published prefix stands.
    Publish {
        /// Report what would publish without building or publishing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Add a project checkout to the workspace member list (creates
    /// `~/.fluxor/workspace.toml` if absent).
    Add {
        /// Path to the project checkout.
        path: PathBuf,
    },
    /// Remove a project checkout from the workspace member list.
    Rm {
        /// Path to the project checkout.
        path: PathBuf,
    },
}

#[derive(Subcommand)]
pub enum AppletAction {
    /// The runtime's log records from an applet's latest run: what the
    /// kernel and platform said while the program ran. These records go to
    /// the runtime's own log store, never to the program's stderr, so the
    /// applet's output stays exactly what the applet itself wrote.
    Logs {
        /// Applet name.
        name: String,
        /// Lines from the end of each run; 0 for the whole run.
        #[arg(long, default_value = "50")]
        tail: usize,
        /// Every kept run, oldest first, rather than the latest.
        #[arg(long)]
        all: bool,
    },
}

#[derive(Subcommand)]
enum LintAction {
    /// AST-based hygiene scanner. Bans inline tests in the directories listed
    /// in `fluxor.toml::[ci.hygiene].forbid_inline_tests` and
    /// requires `reason = "..."` on every `#[allow(...)]`. Reports
    /// every violation in one pass.
    Hygiene {
        /// Project root override. Defaults to the directory resolved
        /// by `fluxor inspect` (env > marker walk > CWD).
        #[arg(long)]
        project_root: Option<PathBuf>,
        /// Emit machine-readable JSON instead of human-friendly text.
        #[arg(long)]
        json: bool,
    },
    /// Observability instrumentation-contract check: every data-moving module declares
    /// `[observability]` metrics/spans or an `exempt` reason, and instrument
    /// names are dotted lowercase. Reports the uninstrumented-module gap list;
    /// fails only on malformed names.
    Observability {
        /// Project root override (defaults to the resolved project root).
        #[arg(long)]
        project_root: Option<PathBuf>,
        /// Emit machine-readable JSON instead of human-friendly text.
        #[arg(long)]
        json: bool,
        /// Enforcement mode (CI): treat any data-moving module that is neither
        /// instrumented nor `exempt` as a hard error, not just a warning. The
        /// `fluxor ci` observability phase runs with this on.
        #[arg(long)]
        strict: bool,
    },
    /// Presentation placement check: runs the placement resolver over every
    /// config's `presentation.shell` against the surface it targets, and fails
    /// on any `essential` control that cannot be surfaced there (no
    /// chrome/content plane and no `bind_physical`). Catches "this control is
    /// dead on this device" at build time.
    Presentation {
        /// Project root override (defaults to the resolved project root).
        #[arg(long)]
        project_root: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum ImageAction {
    /// The signing root a kernel image carries.
    Root {
        #[command(subcommand)]
        action: ImageRootAction,
    },
}

/// Where a vault's image sits in its file.
#[derive(clap::Args)]
struct VaultImageArgs {
    /// The image file a graph wires to the vault's `blocks`.
    #[arg(long)]
    image: PathBuf,
    /// The vault's `image` param: bytes per slot.
    #[arg(long, default_value_t = fluxor_tools::vault::DEFAULT_IMAGE_SIZE)]
    image_size: usize,
    /// The vault's `start_sector` param (512-byte sectors).
    #[arg(long, default_value_t = 0)]
    start_sector: u64,
}

#[derive(Subcommand)]
enum VaultAction {
    /// Make this account's root key, kept encrypted to this machine and
    /// account by `systemd-creds`, and print its recovery code, once.
    Init {
        /// Keep the key in `FLUXOR_SEAL_KEY` instead of a new one: records
        /// are already sealed under it.
        #[arg(long)]
        from_env: bool,
    },
    /// Say where the root key comes from and whether it opens.
    Status,
    /// Make the root key open on this machine again. Reads the recovery code
    /// from standard input.
    Recover,
    /// Print a new recovery code; the one before it opens nothing any more.
    RecoveryCode,
    /// File a 32-byte symmetric key for a module type under a label: a
    /// secret another party also holds (a TSIG key, a shared AEAD key).
    Import {
        #[command(flatten)]
        at: VaultImageArgs,
        /// The module type that opens the key.
        #[arg(long)]
        module: String,
        #[arg(long)]
        label: String,
        /// `hmac-sha256` or `aead-key`.
        #[arg(long)]
        suite: String,
        /// The key, 64 hex digits.
        #[arg(long = "key-hex")]
        key_hex: String,
        /// `yes` adds `WRAP` to an `aead-key`'s uses.
        #[arg(long, default_value = "no")]
        wrap: String,
    },
    /// Print the P-256 signing identity a module type opens under a label,
    /// generating and filing it first when it does not exist.
    Identity {
        #[command(flatten)]
        at: VaultImageArgs,
        #[arg(long)]
        module: String,
        #[arg(long)]
        label: String,
    },
}

#[derive(Subcommand)]
enum ImageRootAction {
    /// Print the image's signing root (`none` for a rootless image).
    Show {
        /// The kernel image: an ELF, a raw binary, a PE image or a UF2.
        image: PathBuf,
    },
    /// Write a signing root into the image, in place.
    Set {
        /// The kernel image: an ELF, a raw binary, a PE image or a UF2.
        image: PathBuf,
        /// The 64-hex-digit public key, as `fluxor modules keygen` prints
        /// it, or `none` to clear the root.
        root: String,
    },
}

#[derive(Subcommand)]
enum ModulesAction {
    /// Build PIC / wasm modules. `--target T` builds a single target;
    /// `--all` reads the list from `fluxor.toml::[ci].targets`.
    /// `--strict` enables `rustc -D warnings` (CI mode); `--lenient`
    /// (default) keeps warnings as warnings except for unfulfilled
    /// `#[expect(...)]` which always fails.
    Build {
        /// Single target to build (e.g. `bcm2712`, `rp2350`, `rp2040`, `wasm`).
        /// Mutually exclusive with `--all`.
        #[arg(long, conflicts_with = "all")]
        target: Option<String>,
        /// Build every target from `[ci].targets`. Mutually exclusive
        /// with `--target`.
        #[arg(long, conflicts_with = "target")]
        all: bool,
        /// Build only this module (repeatable): a module type, which takes
        /// every variant of it, or one variant's name (`<type>-<variant>`).
        /// The rest are left as they are.
        #[arg(long = "module", value_name = "NAME")]
        modules: Vec<String>,
        /// Output root for `<abi>/modules/<name>.fmod`. Defaults
        /// to `target/fluxor`. A consumer reads artefacts from another
        /// root through `--module-root <out>/<abi>/modules` (or
        /// `$FLUXOR_MODULE_ROOT`).
        #[arg(long, default_value = "target/fluxor")]
        out: PathBuf,
        /// `rustc -D warnings` mode. Required for `fluxor ci`.
        #[arg(long, conflicts_with = "lenient")]
        strict: bool,
        /// `rustc -W warnings` mode. Default when neither flag is
        /// given — but `unfulfilled_lint_expectations` stays denied
        /// so `#[expect]` is honest in either mode.
        #[arg(long, conflicts_with = "strict")]
        lenient: bool,
        /// Sign every module with this key -- a 32-byte Ed25519 seed file.
        /// Without it the workspace's signing key signs them
        /// (`$FLUXOR_SIGNING_KEY`, `fluxor.toml` `[signing] key`), and
        /// without one they are built unsigned.
        #[arg(long)]
        sign_key: Option<PathBuf>,
        /// Project root override.
        #[arg(long)]
        project_root: Option<PathBuf>,
    },
    /// Remove module artefacts under the resolved output root.
    Clean {
        /// Output root to clean (defaults match `build`'s default).
        #[arg(long, default_value = "target/fluxor")]
        out: PathBuf,
    },
    /// Inventory every module discovered under the layer directories —
    /// `<layer>/<name>/manifest.toml`.
    ///
    /// A `[host_provider]` manifest — a module a host provider realises,
    /// with no PIC artefact to build — is marked `entry=<host provider>` in
    /// the text output and carries `host_provider: true` in `--json`.
    List {
        #[arg(long)]
        project_root: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Print the module root for a target: `--module-root`, else
    /// `$FLUXOR_MODULE_ROOT`, else `<out>/<abi>/modules` (the module
    /// ABI the target loads, so a board resolves to its silicon's
    /// shelf). Lets Makefiles and harness scripts refer to the
    /// artefact dir without hard-coding the layout.
    Resolve {
        /// Target whose modules directory to print (silicon, host or
        /// board).
        #[arg(long)]
        target: String,
        /// Output root the default location is under, matching
        /// `modules build --out`.
        #[arg(long, default_value = "target/fluxor")]
        out: PathBuf,
        /// Directory holding the `.fmod` modules to use, instead of the
        /// project's `target/fluxor/<abi>/modules`. Falls back to
        /// `$FLUXOR_MODULE_ROOT`, then that default. A root given here
        /// or by the variable must be an existing directory containing
        /// at least one `.fmod`; it is never silently replaced.
        #[arg(long, value_name = "DIR")]
        module_root: Option<PathBuf>,
    },
    /// Pack an ELF object file into the `.fmod` module format.
    Pack {
        /// Input ELF object file (.o or .a)
        input: PathBuf,
        /// Output .fmod file
        #[arg(short, long)]
        output: PathBuf,
        /// Module name (default: derived from filename)
        #[arg(short, long)]
        name: Option<String>,
        /// Module type: 1=Source, 2=Transformer, 3=Sink, 4=EventHandler, 5=Protocol
        #[arg(short = 't', long, default_value = "2")]
        module_type: u8,
        /// Path to manifest.toml (default: auto-detect next to input)
        #[arg(short = 'm', long)]
        manifest: Option<PathBuf>,
    },
    /// Sign a packed .fmod module with an Ed25519 private key.
    ///
    /// Overwrites the module's manifest with one carrying an Ed25519
    /// signature over the module's signing envelope plus the signer's
    /// public-key fingerprint. The module's code/data/export
    /// sections are unchanged.
    Sign {
        /// Input .fmod file (modified in place unless --output is given)
        input: PathBuf,
        /// Path to a 32-byte raw Ed25519 seed (private key) file.
        /// Generate with `fluxor modules keygen -k key.raw`.
        #[arg(short = 'k', long)]
        key: PathBuf,
        /// Output path (default: overwrite input in place)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Generate / inspect an Ed25519 signing keypair.
    ///
    /// Prints the 64-hex-char PUBLIC key to stdout (a kernel image's signing
    /// root, `fluxor build --root`)
    /// and ensures the 32-byte private seed exists at `--key` (generated 0600
    /// from the OS RNG if absent). The matching seed is what
    /// `fluxor modules sign` and `fluxor build --emit=node --sign-key`
    /// consume. Idempotent:
    /// re-running with an existing key just re-prints its pubkey (use
    /// `--force` to rotate).
    Keygen {
        /// Path to the 32-byte Ed25519 seed (private key). Created if absent.
        #[arg(short = 'k', long)]
        key: PathBuf,
        /// Overwrite an existing key with a freshly-generated one (rotate).
        #[arg(long)]
        force: bool,
    },
    /// Issue and check mesh capability chains, signed with `keygen` seeds.
    ///
    /// The codec and chain rules are the SDK's mesh capability contract, the
    /// same source every verifying module links. A key's public half (what
    /// `keygen` prints) is a root's verifiers' trust anchor.
    Cap {
        #[command(subcommand)]
        action: CapAction,
    },
}

/// `fluxor modules cap` actions. A time is unix seconds, `now`, `now+N` or
/// `now-N`; an object is 32 hex digits or a UUID; permissions are a comma
/// list of `read_state subscribe send_command configure admin delegate`; a
/// chain is its text form, `fxcap1.…`.
#[derive(Subcommand)]
enum CapAction {
    /// Grant permissions on an object. Prints the chain.
    Mint {
        /// The issuing key's seed.
        #[arg(short = 'k', long)]
        key: PathBuf,
        /// The object granted on: 32 hex digits or a UUID.
        #[arg(long, conflicts_with = "scope", required_unless_present = "scope")]
        object: Option<String>,
        /// A storage scope granted on instead: a key prefix ending `/`
        /// (`photos/`), as a store's `PRESENT` names it.
        #[arg(long)]
        scope: Option<String>,
        #[arg(long)]
        perms: String,
        #[arg(long)]
        not_before: String,
        #[arg(long)]
        not_after: String,
        /// The chain that authorises the issuing key; omitted for a root.
        #[arg(long)]
        chain: Option<String>,
    },
    /// Authorise another key to grant within the given permissions, which
    /// must include `delegate`. Prints the chain.
    Delegate {
        /// The issuing key's seed.
        #[arg(short = 'k', long)]
        key: PathBuf,
        /// The delegate's public key, 64 hex digits.
        #[arg(long)]
        to: String,
        #[arg(long)]
        perms: String,
        #[arg(long)]
        not_before: String,
        #[arg(long)]
        not_after: String,
        /// The chain that authorises the issuing key; omitted for a root.
        #[arg(long)]
        chain: Option<String>,
    },
    /// Verify a chain under a root for one operation, against this host's
    /// clock. Exits non-zero with the refusal on any failure.
    Verify {
        /// The root public key, 64 hex digits.
        #[arg(long)]
        root: String,
        #[arg(long)]
        object: String,
        #[arg(long)]
        perms: String,
        chain: String,
    },
    /// Print every link of a chain.
    Inspect { chain: String },
}
