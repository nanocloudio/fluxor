//! What the provider is told of the node it serves: the runtime's settings
//! it acts on, set once at start and held for the process's life.
//!
//! Started on a lane, the runtime tells them as its second argument
//! (`fluxor_host_lane::provider::told`, from `fluxor-linux`'s flags); run by
//! hand (`reclaim`), they are its own flags. Never the environment.

use std::path::PathBuf;
use std::sync::OnceLock;

use fluxor_host_lane::spawner::PrivilegeMode;

/// The node's settings this provider acts on.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Settings {
    /// The instance's state directory: when given, the node keeps state,
    /// so this provider realizes on the host.
    pub state_dir: Option<PathBuf>,
    /// The instance's name on its host.
    pub instance: Option<String>,
    /// Where the host registry runtimes share lies.
    pub run_dir: Option<PathBuf>,
    /// Where the host's network tunables are written.
    pub tunable_dir: Option<PathBuf>,
    /// Render policy into this directory instead of installing it.
    pub net_policy_dryrun: Option<PathBuf>,
    /// Where the bound-endpoint report is written (node-agent mode).
    pub facts_dir: Option<PathBuf>,
    /// How the node runs; `None` when no mode was told (run by hand).
    pub privilege: Option<PrivilegeMode>,
    /// The node namespace's holder (`node_ns`, a pid), whose network
    /// namespace this provider administers ([`crate::domain`]); `None` for
    /// its own.
    pub node_ns: Option<i32>,
}

impl Settings {
    /// The settings `words` state (`key=value`, as told or as flags read);
    /// an empty value is none.
    pub fn from_words(words: &[(String, String)]) -> Result<Settings, String> {
        let mut s = Settings::default();
        for (k, v) in words {
            let v = (!v.is_empty()).then(|| v.clone());
            match k.as_str() {
                "state_dir" => s.state_dir = v.map(PathBuf::from),
                "instance" => s.instance = v,
                "run_dir" => s.run_dir = v.map(PathBuf::from),
                "tunable_dir" => s.tunable_dir = v.map(PathBuf::from),
                "net_policy_dryrun" => s.net_policy_dryrun = v.map(PathBuf::from),
                "facts_dir" => s.facts_dir = v.map(PathBuf::from),
                PrivilegeMode::WORD => {
                    let w = v.unwrap_or_default();
                    s.privilege = Some(
                        PrivilegeMode::parse(&w)
                            .ok_or_else(|| format!("privilege `{w}` is not user or rooted"))?,
                    );
                }
                "node_ns" => {
                    let w = v.unwrap_or_default();
                    s.node_ns = Some(
                        w.parse::<i32>()
                            .ok()
                            .filter(|p| *p > 0)
                            .ok_or_else(|| format!("node_ns `{w}` is not a pid"))?,
                    );
                }
                "clock_origin_us" => {}
                other => return Err(format!("unknown setting `{other}`")),
            }
        }
        Ok(s)
    }
}

static SETTINGS: OnceLock<Settings> = OnceLock::new();

/// Hold `settings` for the process's life. The first call wins; whether this
/// one did.
pub fn install(settings: Settings) -> bool {
    SETTINGS.set(settings).is_ok()
}

/// The provider's settings; all absent before [`install`].
pub fn get() -> &'static Settings {
    SETTINGS.get_or_init(Settings::default)
}
