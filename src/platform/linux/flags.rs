//! The runtime's settings: its command line, parsed once at boot and held
//! for the process's life.
//!
//! What the runtime is given — the node image, the node agent's plan, the
//! directories it keeps state in, the policy its host-process grants carry —
//! is a flag of `fluxor-linux`, never an environment variable: one typed
//! surface, refused whole when a flag is unknown or malformed. The spawner
//! (`spawner.rs`) parses the same command line itself, before the runtime
//! does, and takes from it what decides how providers start: the image,
//! the provider directory and identities, and the directories and words a
//! provider is told. The
//! environment keeps only what is the operating system's (`HOME`,
//! `XDG_STATE_HOME`, `PATH`), the log filter (`FLUXOR_LOG`) and secrets
//! (`FLUXOR_SEAL_KEY` where one is given, and what a provider's own allowlist passes it), which
//! a command line would show to every process on the host. The spawner
//! keeps its copy of the environment for the providers it starts; the
//! runtime takes its sealing key and then keeps only what it reads itself
//! (`service`).

use std::path::PathBuf;
use std::sync::OnceLock;

/// What `fluxor-linux` was started with.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuntimeFlags {
    /// `--image`: the node image `fluxor build` writes.
    pub image: String,
    /// `--plan`: the owner plan the node agent publishes and re-publishes;
    /// node-agent mode. The owner facts and per-owner logs land beside it.
    pub plan: Option<PathBuf>,
    /// `--state-dir`: this instance's state directory, held exclusively.
    pub state_dir: Option<PathBuf>,
    /// `--instance`: this instance's name on its host, for the network
    /// provider's host registry.
    pub instance: Option<String>,
    /// `--run-dir`: where the host registry runtimes share lies.
    pub run_dir: Option<PathBuf>,
    /// `--tunable-dir`: where the host's network tunables are written.
    pub tunable_dir: Option<PathBuf>,
    /// `--net-policy-dryrun`: render network policy into this directory
    /// instead of installing it.
    pub net_policy_dryrun: Option<PathBuf>,
    /// `--mount-root`: where every host mount, projection and volume tree
    /// lies. Read by the spawner, which makes it and tells the volume and
    /// workload providers; the runtime reads it to keep its own `fs` off
    /// every volume (`volume_paths`).
    pub mount_root: Option<PathBuf>,
    /// `--volume-root` (repeatable): the trees whose files the volume
    /// provider serves as `fs`; the mount root alone when none is named.
    /// Read by the spawner.
    pub volume_roots: Vec<PathBuf>,
    /// `--tree-root`: where the volume provider builds workload roots
    /// (`host_tree`), apart from the mount root and every volume root.
    /// Read by the spawner, which makes it and tells the volume and
    /// workload providers; the runtime keeps its own `fs` off it.
    pub tree_root: Option<PathBuf>,
    /// `--volume-tool-dir`: where the volume provider runs its device
    /// tools from (`nbd-client`, `blockdev`, `blkid`, `mkfs`, `fsck`); a
    /// directory only this user namespace's root may change (in a user
    /// namespace, the rig's own, since the host's `/usr/sbin` is owned by
    /// an unmapped user there). Read by the spawner.
    pub volume_tool_dir: Option<PathBuf>,
    /// `--cgroup-root`: the control group whose `workloads` subtree the
    /// spawner hands the workload provider (its own leaf and its
    /// workloads' groups inside); none, and workloads run without limits.
    /// Read by the spawner.
    pub cgroup_root: Option<PathBuf>,
    /// `--workload-source-root` (repeatable): where a workload's root and
    /// its volumes' sources may lie; the mount root and the volume roots
    /// when none is named. Read by the spawner.
    pub workload_source_roots: Vec<PathBuf>,
    /// `--workload-ids <start>:<count>`: the host ids workloads run as, a
    /// slice of 65536 per sandbox; on a root node the provider user's
    /// `/etc/subuid` range when absent. Read by the spawner.
    pub workload_ids: Option<String>,
    /// `--allow-null-sandboxes`: a workload without namespaces of its own
    /// may run (within its slice of the ids). Read by the spawner.
    pub allow_null_sandboxes: bool,
    /// `--workload-cap-ceiling`: the capabilities (numbers or `CAP_*`
    /// names, comma-separated) a workload may add, inside its own user
    /// namespace. Read by the spawner.
    pub workload_cap_ceiling: Vec<String>,
    /// `--workload-builders`: how many workloads the workload provider
    /// realises at once, each on a builder of its own. Read by the spawner.
    pub workload_builders: Option<u32>,
    /// `--param-store`: the file of runtime parameter overrides.
    pub param_store: Option<PathBuf>,
    /// `--provision`: the file holding the provisioning record the graph's
    /// `${provision:<key>}` params resolve from (`fluxor run --provision`
    /// extracts it from a UF2).
    pub provision: Option<PathBuf>,
    /// `--drain-ms`: how long a stop signal's drain waits.
    pub drain_ms: Option<u64>,
    /// `--depfile`: where the runtime appends the absolute path of every
    /// file its `fs` opens for reading, each ended by a NUL: what a build
    /// step read, for the asset cache to key on (`depfile`).
    pub depfile: Option<PathBuf>,
    /// `--proc-root`: the directory the node's commands run in.
    pub proc_root: Option<PathBuf>,
    /// `--proc-allow`: the commands the node may run, comma-separated.
    pub proc_allow: Vec<String>,
    /// `--proc-env`: the environment names a node command inherits,
    /// comma-separated.
    pub proc_env: Option<Vec<String>>,
    /// `--proc-timeout-ms`: the longest a node command runs.
    pub proc_timeout_ms: Option<u64>,
    /// `--exec <applet>`: exec mode, the applet whose log directory the
    /// records go to; fd 2 is the program's.
    pub exec: Option<String>,
    /// `--exec-log-stderr`: in exec mode, every record to stderr as well.
    pub exec_log_stderr: bool,
    /// `--provider-dir`: where host-provider binaries are found; the
    /// runtime's own directory when absent. Read by the spawner.
    pub provider_dir: Option<PathBuf>,
    /// `--provider-user`: the user (name, uid or `uid:gid`) host providers
    /// run under. Read by the spawner.
    pub provider_user: Option<String>,
    /// `--secret-provider-user`: the user secret-holding host providers run
    /// under. Read by the spawner.
    pub secret_provider_user: Option<String>,
    /// `--service-user`: the user (name, uid or `uid:gid`) the runtime
    /// becomes once its spawner is up (`service`); started as root, the
    /// user `fluxor` when none is named.
    pub service_user: Option<String>,
    /// After `--`: the application's own arguments.
    pub app_args: Vec<String>,
}

static FLAGS: OnceLock<RuntimeFlags> = OnceLock::new();

/// The mount root when `--mount-root` names none.
pub const DEFAULT_MOUNT_ROOT: &str = "/var/lib/fluxor/mounts";

/// The mount root: `--mount-root`, or [`DEFAULT_MOUNT_ROOT`].
pub fn mount_root_of(f: &RuntimeFlags) -> PathBuf {
    f.mount_root
        .clone()
        .unwrap_or_else(|| PathBuf::from(DEFAULT_MOUNT_ROOT))
}

/// The tree root when `--tree-root` names none.
pub const DEFAULT_TREE_ROOT: &str = "/var/lib/fluxor/trees";

/// The tree root: `--tree-root`, or [`DEFAULT_TREE_ROOT`].
pub fn tree_root_of(f: &RuntimeFlags) -> PathBuf {
    f.tree_root
        .clone()
        .unwrap_or_else(|| PathBuf::from(DEFAULT_TREE_ROOT))
}

/// Hold `flags` for the process's life. The first call wins; whether this
/// one did.
pub fn install(flags: RuntimeFlags) -> bool {
    FLAGS.set(flags).is_ok()
}

/// The runtime's flags; all absent before [`install`].
pub fn get() -> &'static RuntimeFlags {
    FLAGS.get_or_init(RuntimeFlags::default)
}

fn list(v: &str) -> Vec<String> {
    v.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

/// The usage `--help` prints.
pub const USAGE: &str = "\
Usage: fluxor-linux --image <node.img> [options] [-- <app args>]

  -i, --image <path>          The node image `fluxor build` writes (node.img)
      --plan <path>           The node agent's owner plan (node-agent mode)
      --state-dir <dir>       This instance's state directory, held exclusively
      --instance <name>       This instance's name on its host
      --run-dir <dir>         The host registry runtimes share
      --tunable-dir <dir>     Where the host's network tunables are written
      --net-policy-dryrun <dir>
                              Render network policy here instead of installing it
      --mount-root <dir>      Where host mounts, projections and volumes lie
                              (default: /var/lib/fluxor/mounts)
      --volume-root <dir>     A tree whose files the volume provider serves
                              (repeatable; default: the mount root)
      --tree-root <dir>       Where workload roots are built from image layers
                              (default: /var/lib/fluxor/trees)
      --volume-tool-dir <dir> Where the volume provider's device tools are
                              (default: /usr/sbin)
      --cgroup-root <dir>     The cgroup host-process sandboxes are made under
      --workload-source-root <dir>
                              Where a workload's root and volumes may lie
                              (repeatable; default: the mount and volume roots)
      --workload-ids <start>:<count>
                              The host ids workloads run as, 65536 per sandbox
                              (root default: the provider user's /etc/subuid)
      --allow-null-sandboxes  A workload without namespaces of its own may run
      --workload-cap-ceiling <a,b,..>
                              The capabilities a workload may add
      --workload-builders <n> Workloads realised at once (default: 4)
      --param-store <path>    The runtime parameter override file
      --provision <path>      The provisioning record the graph's provisioned
                              params resolve from
      --drain-ms <ms>         How long a stop signal's drain waits
      --depfile <path>        Append each file `fs` opens for reading, NUL-ended
      --proc-root <dir>       The directory node commands run in
      --proc-allow <a,b,..>   The commands the node may run
      --proc-env <A,B,..>     The environment a node command inherits
      --proc-timeout-ms <ms>  The longest a node command runs
      --exec <applet>         Exec mode: records go to the applet's log directory
      --exec-log-stderr       In exec mode, every record to stderr as well
      --provider-dir <dir>    Where host-provider binaries are (default: beside this runtime)
      --provider-user <user>  The user host providers run under (root default: fluxor-provider)
      --secret-provider-user <user>
                              The user secret-holding providers run under
                              (root default: fluxor-secret)
      --service-user <user>   The user the runtime runs as (root default: fluxor)
  -h, --help                  Show this help
";

/// Parse a command line (without the program name). `Ok(None)` for
/// `--help`. A flag takes its value as the next argument or after `=`.
pub fn parse(args: &[String]) -> Result<Option<RuntimeFlags>, String> {
    let mut f = RuntimeFlags::default();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            f.app_args = args[i + 1..].to_vec();
            break;
        }
        let (name, inline) = match arg.split_once('=') {
            Some((n, v)) if n.starts_with("--") => (n, Some(v.to_string())),
            _ => (arg, None),
        };
        let mut value = |what: &str| -> Result<String, String> {
            if let Some(v) = inline.clone() {
                return Ok(v);
            }
            i += 1;
            args.get(i)
                .cloned()
                .ok_or_else(|| format!("{what} requires a value"))
        };
        let ms = |v: String, what: &str| {
            v.parse::<u64>()
                .map_err(|_| format!("{what} is not a number of milliseconds: {v:?}"))
        };
        match name {
            "--help" | "-h" => return Ok(None),
            "--image" | "-i" => f.image = value(name)?,
            "--plan" => f.plan = Some(value(name)?.into()),
            "--state-dir" => f.state_dir = Some(value(name)?.into()),
            "--instance" => f.instance = Some(value(name)?),
            "--run-dir" => f.run_dir = Some(value(name)?.into()),
            "--tunable-dir" => f.tunable_dir = Some(value(name)?.into()),
            "--net-policy-dryrun" => f.net_policy_dryrun = Some(value(name)?.into()),
            "--mount-root" => f.mount_root = Some(value(name)?.into()),
            "--tree-root" => f.tree_root = Some(value(name)?.into()),
            "--volume-root" => f.volume_roots.push(value(name)?.into()),
            "--volume-tool-dir" => f.volume_tool_dir = Some(value(name)?.into()),
            "--cgroup-root" => f.cgroup_root = Some(value(name)?.into()),
            "--workload-source-root" => f.workload_source_roots.push(value(name)?.into()),
            "--workload-ids" => f.workload_ids = Some(value(name)?),
            "--allow-null-sandboxes" if inline.is_none() => f.allow_null_sandboxes = true,
            "--workload-cap-ceiling" => f.workload_cap_ceiling = list(&value(name)?),
            "--workload-builders" => {
                let v = value(name)?;
                f.workload_builders = Some(
                    v.parse::<u32>()
                        .ok()
                        .filter(|n| (1..=64).contains(n))
                        .ok_or_else(|| format!("--workload-builders is not 1..=64: {v:?}"))?,
                );
            }
            "--param-store" => f.param_store = Some(value(name)?.into()),
            "--provision" => f.provision = Some(value(name)?.into()),
            "--drain-ms" => f.drain_ms = Some(ms(value(name)?, name)?),
            "--depfile" => f.depfile = Some(value(name)?.into()),
            "--proc-root" => f.proc_root = Some(value(name)?.into()),
            "--proc-allow" => f.proc_allow = list(&value(name)?),
            "--proc-env" => f.proc_env = Some(list(&value(name)?)),
            "--proc-timeout-ms" => f.proc_timeout_ms = Some(ms(value(name)?, name)?),
            "--exec" => f.exec = Some(value(name)?).filter(|a| !a.is_empty()),
            "--exec-log-stderr" if inline.is_none() => f.exec_log_stderr = true,
            "--provider-dir" => f.provider_dir = Some(value(name)?.into()),
            "--provider-user" => f.provider_user = Some(value(name)?),
            "--secret-provider-user" => f.secret_provider_user = Some(value(name)?),
            "--service-user" => f.service_user = Some(value(name)?),
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    if f.image.is_empty() {
        return Err("--image is required".into());
    }
    Ok(Some(f))
}
