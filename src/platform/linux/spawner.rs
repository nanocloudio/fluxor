//! `fluxor-linux --spawner`: the node's spawner (the lane contract's
//! `host_lane::spawner`, bound by `fluxor_host_lane::spawner`).
//!
//! The runtime starts it first thing, before it parses any argument, file
//! or image ([`start`]): a sealed copy of this binary, executed afresh with
//! the runtime's whole command line, environment and stdio and the
//! spawner's end of one channel. The spawner then reads, itself, what
//! decides how providers start:
//!
//! - the operator's policy flags: `--provider-dir` (the runtime's own
//!   directory when absent), `--provider-user`, `--secret-provider-user`,
//!   and the settings a provider is told (`--state-dir`, `--instance`,
//!   `--run-dir`, `--tunable-dir`, `--net-policy-dryrun`, the owner facts
//!   directory beside `--plan`, the volume provider's `--mount-root`,
//!   `--volume-root`s, `--tree-root`, `--volume-tool-dir` and this process's mount
//!   namespace, the workload provider's `--workload-*` and `--cgroup-root`
//!   policy, the
//!   application's arguments after `--`, the log filter
//!   `--exec`/`--exec-log-stderr` choose);
//! - the node image named by `--image`, admitted as the runtime admits it
//!   (ABI pin, and under this binary's signing root its signature and
//!   digest); every host-provider record its node graph carries becomes a
//!   record of the allow-list, under the SHA-256 of its bytes.
//!
//! It hands the runtime the image bytes it read, sealed, so both see one
//! image, then serves the session until the runtime ends it. Its records
//! are the image's, fixed for the session: a live add carries no host
//! provider. Where the image declares a pair (a record's `link` argument
//! naming another's module), it links them at each start of either while
//! the other runs, handing the peer that stayed its new end itself; the
//! workload provider's control-group subtree it makes and hands to the
//! provider's identity.

#![allow(
    clippy::print_stderr,
    reason = "the spawner's refusal to serve is its process's own stderr output"
)]

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use fluxor_contracts::host_provider;
use fluxor_host_lane::spawner::{self as sp, Policy, Record, Records};

use super::flags::{self, RuntimeFlags};

/// Whether this process was started as the spawner: its first argument is
/// `--spawner`.
pub fn is_spawner(args: &[OsString]) -> bool {
    args.get(1).is_some_and(|a| a == sp::SPAWNER_ARG)
}

/// Start this runtime's spawner, before anything is parsed: the runtime's
/// own directory (the default provider directory) and its whole command
/// line go to it. A runtime whose spawner cannot start ends.
pub fn start(args: &[OsString]) -> sp::Client {
    let dir = std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(Path::to_path_buf))
        .unwrap_or_default();
    let mut to = vec![dir.into_os_string()];
    to.extend(args.iter().skip(1).cloned());
    match sp::start_session("fluxor-spawner", &to) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: the spawner did not start: {e}");
            std::process::exit(1);
        }
    }
}

/// The spawner's process: `args` is `[argv0, --spawner, <runtime pid>,
/// <runtime dir>, <the runtime's arguments>…]`. Never returns.
pub fn main(args: Vec<OsString>) -> ! {
    let runtime: u32 = args
        .get(2)
        .and_then(|a| a.to_str())
        .and_then(|a| a.parse().ok())
        .unwrap_or(0);
    let ctl = match sp::enter_session(sp::SESSION_FD, runtime) {
        Ok(c) => c,
        Err(why) => {
            eprintln!("error: fluxor-spawner refuses to serve: {why}");
            std::process::exit(2);
        }
    };
    let runtime_dir = PathBuf::from(args.get(3).cloned().unwrap_or_default());
    let rest: Vec<String> = args
        .iter()
        .skip(4)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    // A command line the runtime refuses is the runtime's to say; the
    // spawner then starts nothing.
    let flags = flags::parse(&rest).ok().flatten();
    let (image, records) = match &flags {
        Some(f) => read_image(f),
        None => (
            Err("the command line names no image".to_string()),
            Records::new(),
        ),
    };
    let sent = match &image {
        Ok(bytes) => sp::sealed_bytes(c"fluxor-node-image", bytes)
            .map_err(|e| format!("the image could not be sealed: {e}"))
            .and_then(|fd| {
                ctl.send(&[sp::IMAGE], &[std::os::fd::AsRawFd::as_raw_fd(&fd)])
                    .map_err(|e| e.to_string())
            }),
        Err(why) => {
            let mut p = vec![sp::IMAGE];
            p.extend_from_slice(why.as_bytes());
            p.truncate(fluxor_contracts::host_lane::PACKET_MAX);
            ctl.send(&p, &[]).map_err(|e| e.to_string())
        }
    };
    if sent.is_err() {
        std::process::exit(2);
    }
    let f = flags.unwrap_or_default();
    let policy = Policy::new(
        f.provider_dir.clone().unwrap_or(runtime_dir),
        f.provider_user.as_deref(),
        f.secret_provider_user.as_deref(),
    );
    let links = links_of(&records);
    sp::Spawner::new(policy, std::sync::Arc::new(std::sync::Mutex::new(records)))
        .with_links(std::sync::Arc::new(std::sync::Mutex::new(links)))
        .serve(ctl);
    std::process::exit(0);
}

/// The image `f` names, and the records of the providers it carries. An
/// image the runtime will refuse (unread, malformed, another ABI, not
/// signed by the root) yields no record; its bytes, when read, still go to
/// the runtime, which says why it refuses them.
fn read_image(f: &RuntimeFlags) -> (Result<Vec<u8>, String>, Records) {
    let bytes = match std::fs::read(&f.image) {
        Ok(b) => b,
        Err(e) => return (Err(e.to_string()), Records::new()),
    };
    let root = crate::kernel::security::root::image_root();
    let told = told_of(f);
    let mut records = Records::new();
    if let Ok(carried) = image_records(&bytes, root.as_ref()) {
        for fxhp in carried {
            records.insert(sp::record_ref(&fxhp), bind(f, &told, &fxhp));
        }
    }
    (Ok(bytes), records)
}

/// The host-provider implementation records the node graph of `image`
/// carries, once the image is admitted under `root`.
fn image_records(image: &[u8], root: Option<&[u8; 32]>) -> Result<Vec<Vec<u8>>, String> {
    use crate::kernel::boot::node_image;
    let header = node_image::admit_under(image, &node_image::own_abi_pin(), root)
        .map_err(|r| format!("the image is refused: {}", r.reason()))?;
    let bc = fluxor_contracts::boot_config::decode(header.config(image))
        .map_err(|e| format!("the image's configuration does not decode: {e:?}"))?;
    Ok(bc
        .graph()
        .composed()
        .modules()
        .filter(|m| m.host_provider)
        .filter_map(|m| host_provider::find_in_params(m.params).map(<[u8]>::to_vec))
        .collect())
}

/// What the spawner tells a provider of the operator's policy, by runtime
/// name; `Err` for a setting a provider cannot be told (its argument is
/// text).
struct Told {
    net: Result<Vec<(String, String)>, String>,
    volume: Result<Vec<(String, String)>, String>,
    workload: Result<Vec<(String, String)>, String>,
    terminal: Vec<(String, String)>,
}

fn told_of(f: &RuntimeFlags) -> Told {
    // Every host provider of the node's own learns the node's privilege
    // mode, decided once as the node started.
    let mode = (
        sp::PrivilegeMode::WORD.to_string(),
        sp::PrivilegeMode::of_this_process().name().to_string(),
    );
    let with_mode = |words: Result<Vec<(String, String)>, String>| {
        words.map(|mut w| {
            w.push(mode.clone());
            w
        })
    };
    Told {
        net: with_mode(net_told(f)),
        volume: with_mode(volume_told(f)),
        workload: with_mode(workload_told(f)),
        terminal: vec![("argv".to_string(), f.app_args.join("\0"))],
    }
}

/// The volume provider's policy: the mount root, the volume roots (the
/// mount root alone when none is named), this process's mount namespace,
/// which the provider must share with the runtime, and the device tools'
/// directory when the operator names one.
fn volume_told(f: &RuntimeFlags) -> Result<Vec<(String, String)>, String> {
    use std::os::unix::fs::MetadataExt;
    let text = |flag: &str, p: &Path| -> Result<String, String> {
        if !p.is_absolute() {
            return Err(format!("{flag} {} is not an absolute path", p.display()));
        }
        p.to_str().map(str::to_string).ok_or_else(|| {
            format!(
                "{flag} {} is not UTF-8, which a provider is told in",
                p.display()
            )
        })
    };
    let root = flags::mount_root_of(f);
    let mut words = vec![("mount_root".to_string(), text("--mount-root", &root)?)];
    for v in &f.volume_roots {
        words.push(("volume_root".to_string(), text("--volume-root", v)?));
    }
    words.push((
        "tree_root".to_string(),
        text("--tree-root", &flags::tree_root_of(f))?,
    ));
    let ns = std::fs::metadata("/proc/self/ns/mnt")
        .map_err(|e| format!("this process's mount namespace: {e}"))?;
    words.push(("mount_ns".to_string(), format!("{}:{}", ns.dev(), ns.ino())));
    if let Some(d) = &f.volume_tool_dir {
        words.push(("tool_dir".to_string(), text("--volume-tool-dir", d)?));
    }
    Ok(words)
}

/// The workload provider's policy ([`fluxor-provider-workload`'s
/// `policy`]): the source roots (the mount root and the volume roots when
/// none is named), the ids workloads run as (on a root node the provider
/// user's `/etc/subuid` range when none is named), whether a null sandbox
/// may run, the capability ceiling, the control-group subtree beneath
/// `--cgroup-root`, and how many workloads it realises at once.
fn workload_told(f: &RuntimeFlags) -> Result<Vec<(String, String)>, String> {
    let text = |flag: &str, p: &Path| -> Result<String, String> {
        if !p.is_absolute() {
            return Err(format!("{flag} {} is not an absolute path", p.display()));
        }
        p.to_str().map(str::to_string).ok_or_else(|| {
            format!(
                "{flag} {} is not UTF-8, which a provider is told in",
                p.display()
            )
        })
    };
    let mut words = Vec::new();
    if f.workload_source_roots.is_empty() {
        words.push((
            "source_root".to_string(),
            text("--mount-root", &flags::mount_root_of(f))?,
        ));
        for v in &f.volume_roots {
            words.push(("source_root".to_string(), text("--volume-root", v)?));
        }
        words.push((
            "source_root".to_string(),
            text("--tree-root", &flags::tree_root_of(f))?,
        ));
    } else {
        for v in &f.workload_source_roots {
            words.push((
                "source_root".to_string(),
                text("--workload-source-root", v)?,
            ));
        }
    }
    let ids = match &f.workload_ids {
        Some(v) => Some(v.clone()),
        None if sp::host_root() => subuid_range(
            f.provider_user
                .as_deref()
                .unwrap_or(sp::DEFAULT_PROVIDER_USER),
        ),
        None => None,
    };
    if let Some(ids) = ids {
        words.push(("ids".to_string(), ids));
    }
    for uid in node_uids(f) {
        words.push(("node_uid".to_string(), uid.to_string()));
    }
    if f.allow_null_sandboxes {
        words.push(("null_sandboxes".to_string(), "allow".to_string()));
    }
    let mut ceiling = 0u64;
    for c in &f.workload_cap_ceiling {
        let n = capability_number(c)
            .ok_or_else(|| format!("--workload-cap-ceiling names no capability `{c}`"))?;
        ceiling |= 1u64 << n;
    }
    if ceiling != 0 {
        words.push(("cap_ceiling".to_string(), format!("{ceiling:#x}")));
    }
    if let Some(root) = &f.cgroup_root {
        words.push((
            "cgroup".to_string(),
            text("--cgroup-root", &root.join(WORKLOAD_CGROUP))?,
        ));
    }
    if let Some(n) = f.workload_builders {
        words.push(("builders".to_string(), n.to_string()));
    }
    Ok(words)
}

/// The uids the node's own processes run as: the runtime's, the
/// providers' and the secret holders'. No workload runs as one of them or
/// maps one, since the volume provider tells its own files from a
/// workload's by owner. An identity that does not resolve is left out here:
/// the runtime refuses to start under it anyway.
fn node_uids(f: &RuntimeFlags) -> Vec<u32> {
    // SAFETY: getuid has no preconditions.
    let own = unsafe { libc::getuid() };
    let root = sp::host_root();
    let service = match (&f.service_user, root) {
        (Some(spec), _) => sp::resolve_user(spec).ok().map(|i| i.uid),
        (None, true) => sp::resolve_user(super::service::DEFAULT_SERVICE_USER)
            .ok()
            .map(|i| i.uid),
        (None, false) => Some(own),
    };
    let policy = Policy::new(
        PathBuf::new(),
        f.provider_user.as_deref(),
        f.secret_provider_user.as_deref(),
    );
    let of = |id: &Result<Option<sp::Ident>, String>| match id {
        Ok(Some(i)) => Some(i.uid),
        Ok(None) => Some(own),
        Err(_) => None,
    };
    let mut out: Vec<u32> = [service, of(&policy.provider), of(&policy.secret)]
        .into_iter()
        .flatten()
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// The workload provider's control-group subtree beneath `--cgroup-root`.
const WORKLOAD_CGROUP: &str = "workloads";

/// The `/etc/subuid` range of `user` (a name or a uid), as `<start>:<count>`
/// with the count cut to whole slices of 65536; `None` when it has none.
fn subuid_range(user: &str) -> Option<String> {
    let uid = sp::resolve_user(user).ok().map(|i| i.uid.to_string());
    let text = std::fs::read_to_string("/etc/subuid").ok()?;
    text.lines().find_map(|l| {
        let mut f = l.split(':');
        let (who, start, count) = (f.next()?, f.next()?, f.next()?);
        if who != user && Some(who) != uid.as_deref() {
            return None;
        }
        let count = count.trim().parse::<u32>().ok()? / 65536 * 65536;
        (count > 0).then(|| format!("{}:{count}", start.trim()))
    })
}

/// The number of capability `name` (`CAP_NET_ADMIN`, `net_admin`, or the
/// number itself).
fn capability_number(name: &str) -> Option<u32> {
    const NAMES: [&str; 41] = [
        "CHOWN",
        "DAC_OVERRIDE",
        "DAC_READ_SEARCH",
        "FOWNER",
        "FSETID",
        "KILL",
        "SETGID",
        "SETUID",
        "SETPCAP",
        "LINUX_IMMUTABLE",
        "NET_BIND_SERVICE",
        "NET_BROADCAST",
        "NET_ADMIN",
        "NET_RAW",
        "IPC_LOCK",
        "IPC_OWNER",
        "SYS_MODULE",
        "SYS_RAWIO",
        "SYS_CHROOT",
        "SYS_PTRACE",
        "SYS_PACCT",
        "SYS_ADMIN",
        "SYS_BOOT",
        "SYS_NICE",
        "SYS_RESOURCE",
        "SYS_TIME",
        "SYS_TTY_CONFIG",
        "MKNOD",
        "LEASE",
        "AUDIT_WRITE",
        "AUDIT_CONTROL",
        "SETFCAP",
        "MAC_OVERRIDE",
        "MAC_ADMIN",
        "SYSLOG",
        "WAKE_ALARM",
        "BLOCK_SUSPEND",
        "AUDIT_READ",
        "PERFMON",
        "BPF",
        "CHECKPOINT_RESTORE",
    ];
    if let Ok(n) = name.parse::<u32>() {
        return (n < 64).then_some(n);
    }
    let upper = name.to_ascii_uppercase();
    let bare = upper.strip_prefix("CAP_").unwrap_or(&upper);
    NAMES.iter().position(|n| *n == bare).map(|n| n as u32)
}

/// The provider-to-provider links the image declares: a record whose
/// argument names `link=<module>` is the peer of the record of that module
/// (its `module_type` word), each pair once; the spawner links them afresh
/// at each start of either while the other runs.
fn links_of(records: &Records) -> sp::Links {
    let module_of = |r: &Record| -> Option<String> {
        fluxor_contracts::provider_args::parse(&r.args)
            .ok()?
            .into_iter()
            .find(|(k, _)| k == fluxor_contracts::provider_args::MODULE)
            .map(|(_, v)| v)
    };
    let mut links = sp::Links::new();
    for (a, rec) in records {
        let Ok(rec) = rec else { continue };
        let Some(peer) = fluxor_contracts::provider_args::parse(&rec.args)
            .ok()
            .and_then(|w| w.into_iter().find(|(k, _)| k == "link").map(|(_, v)| v))
        else {
            continue;
        };
        let Some(b) = records.iter().find_map(|(b, r)| {
            r.as_ref()
                .ok()
                .filter(|r| module_of(r).as_deref() == Some(peer.as_str()))
                .map(|_| *b)
        }) else {
            eprintln!("warning: fluxor-spawner: `{}` links to `{peer}`, which the image carries no provider of", rec.runtime);
            continue;
        };
        if links.contains_key(a) || links.contains_key(&b) {
            continue;
        }
        if let Err(e) = links.declare(*a, b) {
            eprintln!(
                "warning: fluxor-spawner: the link of `{}` to `{peer}` was not made: {e}",
                rec.runtime
            );
        }
    }
    links
}

/// The network provider's settings: the directories and instance name it
/// acts on and, in node-agent mode, the directory the owner facts land in
/// (beside `--plan`), where it writes its bound-endpoint report.
fn net_told(f: &RuntimeFlags) -> Result<Vec<(String, String)>, String> {
    let path = |flag: &str, p: &Option<PathBuf>| match p {
        None => Ok(None),
        Some(p) => p.to_str().map(|s| Some(s.to_string())).ok_or_else(|| {
            format!(
                "{flag} {} is not UTF-8, which a provider is told in",
                p.display()
            )
        }),
    };
    let mut words = Vec::new();
    for (k, v) in [
        ("state_dir", path("--state-dir", &f.state_dir)?),
        ("instance", f.instance.clone()),
        ("run_dir", path("--run-dir", &f.run_dir)?),
        ("tunable_dir", path("--tunable-dir", &f.tunable_dir)?),
        (
            "net_policy_dryrun",
            path("--net-policy-dryrun", &f.net_policy_dryrun)?,
        ),
    ] {
        if let Some(v) = v {
            words.push((k.to_string(), v));
        }
    }
    if let Some(plan) = &f.plan {
        let dir = match plan.parent() {
            Some(d) if !d.as_os_str().is_empty() => d,
            _ => Path::new("."),
        };
        let dir = std::path::absolute(dir)
            .map_err(|e| format!("the owner facts directory beside --plan: {e}"))?;
        let dir = path("the owner facts directory", &Some(dir))?.unwrap_or_default();
        words.push(("facts_dir".to_string(), dir));
    }
    Ok(words)
}

/// Make the mount root when it is absent, mode 0755: it is the spawner's
/// (root's on a root node), never the volume provider's, which mounts and
/// makes trees beneath it but never owns it.
fn make_mount_root(f: &RuntimeFlags) -> Result<(), String> {
    use std::os::unix::fs::DirBuilderExt;
    let root = flags::mount_root_of(f);
    if root.is_dir() {
        return Ok(());
    }
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(&root)
        .map_err(|e| format!("the mount root {}: {e}", root.display()))
}

/// Make the tree root when it is absent: mode 0700, and on a root node
/// handed to the provider identity, which builds the trees beneath it and,
/// as the workload provider, reaches them with no other privilege. One the
/// operator made is left as it is (the volume provider refuses to build
/// under one others may reach).
fn make_tree_root(f: &RuntimeFlags) -> Result<(), String> {
    use std::os::unix::fs::DirBuilderExt;
    let root = flags::tree_root_of(f);
    if root.is_dir() {
        return Ok(());
    }
    if let Some(parent) = root.parent() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(parent)
            .map_err(|e| format!("the tree root's parent {}: {e}", parent.display()))?;
    }
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&root)
        .map_err(|e| format!("the tree root {}: {e}", root.display()))?;
    if sp::host_root() {
        let id = sp::resolve_user(
            f.provider_user
                .as_deref()
                .unwrap_or(sp::DEFAULT_PROVIDER_USER),
        )?;
        std::os::unix::fs::chown(&root, Some(id.uid), Some(id.gid))
            .map_err(|e| format!("the tree root {}: {e}", root.display()))?;
    }
    Ok(())
}

/// The log filter (`FLUXOR_LOG`) every provider runs with. Its stderr is
/// the runtime's, so it takes the runtime's filter; in an applet run, where
/// the runtime's own records reach stderr only as errors and the rest go to
/// the run's file, which a provider does not write, it logs errors only,
/// unless the person asked to see every record (`--exec-log-stderr`).
fn provider_log(f: &RuntimeFlags) -> Option<OsString> {
    if f.exec.is_some() && !f.exec_log_stderr {
        return Some(OsString::from("error"));
    }
    std::env::var_os("FLUXOR_LOG")
}

/// The record of implementation record `fxhp`: the binding's environment
/// names from this process's environment, the log filter, and the words
/// the policy tells its runtime.
fn bind(f: &RuntimeFlags, told: &Told, fxhp: &[u8]) -> Result<Record, String> {
    let runtime = host_provider::decode(fxhp)
        .map(|r| r.runtime.to_string())
        .unwrap_or_default();
    let words = match runtime.as_str() {
        "fluxor-provider-net" => told.net.clone()?,
        "fluxor-provider-volume" => {
            make_mount_root(f)?;
            make_tree_root(f)?;
            told.volume.clone()?
        }
        "fluxor-provider-workload" => told.workload.clone()?,
        _ if sp::binding(&runtime).terminal => told.terminal.clone(),
        _ => Vec::new(),
    };
    let log: Vec<(OsString, OsString)> = provider_log(f)
        .map(|v| (OsString::from("FLUXOR_LOG"), v))
        .into_iter()
        .collect();
    let mut rec = Record::bind(fxhp, &|n| std::env::var_os(n), &log, words)?;
    if runtime == "fluxor-provider-workload" {
        rec.cgroup = f.cgroup_root.as_ref().map(|r| r.join(WORKLOAD_CGROUP));
    }
    Ok(rec)
}
