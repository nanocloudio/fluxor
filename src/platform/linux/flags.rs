//! The runtime's settings: its command line, parsed once at boot and held
//! for the process's life.
//!
//! What the runtime is given — the node image, the node agent's plan, the
//! directories it keeps state in, the policy its host-process grants carry —
//! is a flag of `fluxor-linux`, never an environment variable: one typed
//! surface, refused whole when a flag is unknown or malformed. The
//! environment keeps only what is the operating system's (`HOME`,
//! `XDG_STATE_HOME`, `PATH`), the log filter (`FLUXOR_LOG`) and secrets
//! (`FLUXOR_SEAL_KEY`, and what a provider's own allowlist passes it), which
//! a command line would show to every process on the host.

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
    /// lies.
    pub mount_root: Option<PathBuf>,
    /// `--cgroup-root`: the cgroup host-process sandboxes are made under;
    /// the runtime's own cgroup when absent.
    pub cgroup_root: Option<PathBuf>,
    /// `--param-store`: the file of runtime parameter overrides.
    pub param_store: Option<PathBuf>,
    /// `--drain-ms`: how long a stop signal's drain waits.
    pub drain_ms: Option<u64>,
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
    /// After `--`: the application's own arguments.
    pub app_args: Vec<String>,
}

static FLAGS: OnceLock<RuntimeFlags> = OnceLock::new();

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
      --cgroup-root <dir>     The cgroup host-process sandboxes are made under
      --param-store <path>    The runtime parameter override file
      --drain-ms <ms>         How long a stop signal's drain waits
      --proc-root <dir>       The directory node commands run in
      --proc-allow <a,b,..>   The commands the node may run
      --proc-env <A,B,..>     The environment a node command inherits
      --proc-timeout-ms <ms>  The longest a node command runs
      --exec <applet>         Exec mode: records go to the applet's log directory
      --exec-log-stderr       In exec mode, every record to stderr as well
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
            "--cgroup-root" => f.cgroup_root = Some(value(name)?.into()),
            "--param-store" => f.param_store = Some(value(name)?.into()),
            "--drain-ms" => f.drain_ms = Some(ms(value(name)?, name)?),
            "--proc-root" => f.proc_root = Some(value(name)?.into()),
            "--proc-allow" => f.proc_allow = list(&value(name)?),
            "--proc-env" => f.proc_env = Some(list(&value(name)?)),
            "--proc-timeout-ms" => f.proc_timeout_ms = Some(ms(value(name)?, name)?),
            "--exec" => f.exec = Some(value(name)?).filter(|a| !a.is_empty()),
            "--exec-log-stderr" if inline.is_none() => f.exec_log_stderr = true,
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    if f.image.is_empty() {
        return Err("--image is required".into());
    }
    Ok(Some(f))
}
