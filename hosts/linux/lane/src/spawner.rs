//! The Linux binding of the lane contract's spawner
//! (`fluxor_contracts::host_lane::spawner`): the one process of a node that
//! starts providers, and the runtime's client of it.
//!
//! | Spawner term | Linux binding |
//! |---|---|
//! | Spawner | `fluxor-linux` re-executed from a sealed `memfd` copy of its own binary, before the runtime parses anything (`--spawner`), as a process of its own: own address space, ASLR and stack canary ([`start_session`]) |
//! | Control channel | one connected `AF_UNIX SOCK_SEQPACKET` end at descriptor 3 of the spawner; [`enter_session`] refuses any other |
//! | Client authentication | the socket's `SO_PEERCRED` names the runtime, which is the spawner's parent |
//! | Session lifetime | the spawner sets `PR_SET_PDEATHSIG(SIGKILL)` toward the runtime and re-checks its parent after; it ignores `SIGINT`, `SIGTERM`, `SIGQUIT`, `SIGHUP` and `SIGTSTP` (the runtime's ordered stop drives it); providers die with the spawner by their own `PR_SET_PDEATHSIG`; the runtime watches the channel and ends when it ends ([`Client::watch`]) |
//! | Record reference | SHA-256 of the `FXHP` record's bytes ([`record_ref`]) |
//! | Execution | the provider binary is opened by the spawner beneath the policy's provider directory with `openat2(RESOLVE_BENEATH \| RESOLVE_NO_SYMLINKS)`, hashed into a sealed `memfd` and `execveat`ed from it |
//! | Identity | [`Policy`]: a root spawner starts providers under a named non-root user (`PR_SET_KEEPCAPS` across `setgroups`/`setresgid`/`setresuid`, then the record's capabilities made ambient) with the groups of its privileges ([`crate::privilege`]); a secret-holding provider under a user of its own, executed from a copy it cannot read, so it is non-dumpable from its first instruction |
//! | Child | a number the spawner issues; `SIGNAL` reaches the process through the spawner's own `pidfd`/unreaped child, never a pid the runtime names |
//! | Records | the image the spawner read, fixed for its session: no message adds one |
//! | Link | for each pair of records the image declares ([`Links::of`]), each provider's link channel at its descriptor 4 (a `SOCK_SEQPACKET` pair whose other end the spawner keeps while it runs), and at each start of either while the other runs a fresh `SOCK_SEQPACKET` link pair, one end to each over their link channels (`PEER`) ([`Links`], [`crate::link`]) |
//! | Control group | a subtree the policy gives a provider (the workload provider's), made by the spawner, owned by the provider's identity, the provider started in its `provider` leaf ([`prepare_cgroup`]) |

use std::collections::{BTreeMap, HashMap};
use std::ffi::{CString, OsString};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

pub use fluxor_contracts::host_lane::spawner::{
    handles, refused, signal, told_admissible, Exited, Refused, Signal, Spawn, Spawned, EXITED,
    IMAGE, REFUSED, RUNTIME_TOLD, SIGNAL, SPAWN, SPAWNED,
};

use crate::control::{Control, Recv, PACKET_MAX};
use crate::privilege::{group_names, ChildIdentity, Privilege};
use crate::spawn::{self, Launch};

/// A record reference: the SHA-256 of an implementation record's bytes as
/// the image carries them.
pub type RecordRef = [u8; 32];

/// The descriptor the spawner finds its control channel at.
pub const SESSION_FD: RawFd = 3;

/// The argument that makes `fluxor-linux` the spawner; it must be the
/// first.
pub const SPAWNER_ARG: &str = "--spawner";

/// The user providers run under on a root node that names none: packaging
/// creates it.
pub const DEFAULT_PROVIDER_USER: &str = "fluxor-provider";

/// The user secret-holding providers run under on a root node that names
/// none: packaging creates it, distinct from [`DEFAULT_PROVIDER_USER`].
pub const DEFAULT_SECRET_USER: &str = "fluxor-secret";

/// The reference of the implementation record `fxhp`.
pub fn record_ref(fxhp: &[u8]) -> RecordRef {
    let mut h = fluxor_sdk::crypto::sha256::Sha256::new();
    h.update(fxhp);
    h.finalize()
}

/// What the binding states for a provider by its runtime name: the
/// environment names it is passed from the spawner's own environment
/// (what its own libraries need and secrets, which never ride in an
/// image), whether it serves the run's terminal, and whether it holds a
/// secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Binding {
    pub env: &'static [&'static str],
    pub terminal: bool,
    pub secret: bool,
}

/// The binding of runtime `name`.
pub fn binding(name: &str) -> Binding {
    let env: &'static [&'static str] = match name {
        "fluxor-provider-hsm" => &["FLUXOR_HSM_USER_PIN", "SOFTHSM2_CONF"],
        // The search path its rule tool is found on.
        "fluxor-provider-net" => &["PATH"],
        // The window system's sockets and the session's authority; and what
        // the GPU provider is passed, so that both open the same driver.
        "fluxor-provider-window" => &[
            "DISPLAY",
            "WAYLAND_DISPLAY",
            "XDG_RUNTIME_DIR",
            "XAUTHORITY",
            "VK_ICD_FILENAMES",
            "VK_DRIVER_FILES",
            "XDG_DATA_DIRS",
        ],
        // The sound server a device library may route through, and where
        // its per-user configuration lies.
        "fluxor-provider-playback" => &["XDG_RUNTIME_DIR", "HOME"],
        // Where the Vulkan loader finds its drivers.
        "fluxor-provider-gpu" => &["VK_ICD_FILENAMES", "VK_DRIVER_FILES", "XDG_DATA_DIRS"],
        _ => &[],
    };
    Binding {
        env,
        terminal: name == "fluxor-provider-terminal",
        secret: name == "fluxor-provider-hsm",
    }
}

/// A runtime name names one file in the provider directory, and nothing
/// else.
pub fn runtime_name_ok(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

/// What the spawner starts a provider from, whole and its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// The binary's name in the provider directory.
    pub runtime: String,
    pub pin: [u8; 32],
    /// The named privileges (`host_provider::privilege` bits).
    pub privileges: u16,
    /// The provider's own parameter string.
    pub args: String,
    /// The whole environment it starts with.
    pub env: Vec<(OsString, OsString)>,
    /// The words the spawner tells it from the operator's policy.
    pub told: Vec<(String, String)>,
    pub terminal: bool,
    pub secret: bool,
    /// The control-group subtree the policy gives it, which the spawner
    /// makes and hands to its identity ([`prepare_cgroup`]).
    pub cgroup: Option<PathBuf>,
}

impl Record {
    /// The record of implementation record `fxhp`: its runtime name, pin,
    /// privileges and arguments, the binding's environment names read
    /// through `env_of` (plus `extra_env`, given to every provider), and
    /// `told`.
    pub fn bind(
        fxhp: &[u8],
        env_of: &dyn Fn(&str) -> Option<OsString>,
        extra_env: &[(OsString, OsString)],
        told: Vec<(String, String)>,
    ) -> Result<Record, String> {
        let r = fluxor_contracts::host_provider::decode(fxhp)
            .map_err(|e| format!("the implementation record is malformed: {e:?}"))?;
        if !runtime_name_ok(r.runtime) {
            return Err(format!(
                "runtime `{}` does not name one binary in the provider directory",
                r.runtime
            ));
        }
        let pin = r.pin.ok_or(
            "the record pins no provider binary: the node image pins the provider it runs",
        )?;
        let b = binding(r.runtime);
        let mut env: Vec<(OsString, OsString)> = b
            .env
            .iter()
            .filter_map(|&n| env_of(n).map(|v| (OsString::from(n), v)))
            .collect();
        env.extend(extra_env.iter().cloned());
        Ok(Record {
            runtime: r.runtime.to_string(),
            pin,
            privileges: r.privileges,
            args: r.args.to_string(),
            env,
            told,
            terminal: b.terminal,
            secret: b.secret,
            cgroup: None,
        })
    }
}

/// The records a spawner starts providers from, by reference: a record
/// the binding could not build is kept with the reason, which a `SPAWN`
/// naming it is refused with.
pub type Records = HashMap<RecordRef, Result<Record, String>>;

/// The provider-to-provider links of a session: the pairs of records the
/// image declares, and the spawner's end of each running provider's link
/// channel.
///
/// A record has a list of peers, one at each of its places. Each start of a
/// record with peers gets a link channel of its own; for each peer that runs
/// then (its channel is held), the spawner makes a fresh link and hands one
/// end to each over their channels (`PEER`, with the place the other stands
/// at), so a provider that restarts is linked again and the peer that stayed
/// is told so by the spawner. A record whose peer is not running gets that
/// link when the peer starts. Both ends are handed before the runtime is
/// answered that the provider started, so a link is there to be read before
/// any record that either sends the other through the runtime.
#[derive(Default)]
pub struct Links {
    /// Each record's list: at each place, the peer and the place this record
    /// has in the peer's list.
    peers: HashMap<RecordRef, BTreeMap<u8, (RecordRef, u8)>>,
    /// The spawner's end of the link channel of each record that runs, with
    /// the child it was made for (`None`: a peer outside the session, held
    /// until the session ends).
    channels: HashMap<RecordRef, (Option<u32>, Control)>,
}

/// The longest the spawner waits to hand a link to a provider that does not
/// read its link channel: a stopped provider holds up no other's start.
const HAND_WAIT: Duration = Duration::from_millis(1);

/// What a record of the image says of its links, by the words of its
/// argument.
struct Declared<'a> {
    record: RecordRef,
    runtime: &'a str,
    words: Vec<(String, String)>,
    /// Its `peers`, `(port, instance)` each.
    peers: Vec<(String, String)>,
}

impl Declared<'_> {
    fn word(&self, name: &str) -> Option<&str> {
        let (_, v) = self.words.iter().find(|(k, _)| k == name)?;
        Some(v)
    }

    /// The place the peer called `instance` has in the list, which names no
    /// peer twice.
    fn place_of(&self, instance: &str) -> Option<u8> {
        let at = self.peers.iter().position(|(_, peer)| peer == instance)?;
        u8::try_from(at).ok()
    }
}

impl Links {
    pub fn new() -> Links {
        Links::default()
    }

    /// The links the `records` of an image declare, and for each that could
    /// not be made, why. A pair is declared in one of two ways:
    ///
    /// - each of the two names the other's instance: its own in its
    ///   `instance` word, the other's in its `peers` word, and it stands in
    ///   the other's list where that list names it;
    /// - one names the other's module in its `link` word, the module being
    ///   what the other's `module_type` word says: each is the first in the
    ///   other's list, and has no other peer.
    pub fn of(records: &Records) -> (Links, Vec<String>) {
        use fluxor_contracts::provider_args::{self, INSTANCE, MODULE, PEERS};
        let mut links = Links::new();
        let mut unmade = Vec::new();
        let mut all = Vec::new();
        for (record, r) in records {
            let Ok(r) = r else { continue };
            let Ok(words) = provider_args::parse(&r.args) else {
                continue;
            };
            let peers = words
                .iter()
                .find(|(k, _)| k == PEERS)
                .map_or(Ok(Vec::new()), |(_, v)| provider_args::peers(v));
            all.push(Declared {
                record: *record,
                runtime: &r.runtime,
                words,
                peers: peers.unwrap_or_else(|why| {
                    unmade.push(format!("`{}` is linked to no peer: {why}", r.runtime));
                    Vec::new()
                }),
            });
        }
        let called = |instance: &str| {
            let mut found = all.iter().filter(|d| d.word(INSTANCE) == Some(instance));
            match (found.next(), found.next()) {
                (Some(d), None) => Some(d),
                _ => None,
            }
        };
        for a in &all {
            for (port, peer) in &a.peers {
                let made = a
                    .word(INSTANCE)
                    .filter(|&me| called(me).is_some())
                    .ok_or_else(|| "it has no instance name of its own".to_string())
                    .and_then(|me| {
                        let b = called(peer.as_str())
                            .ok_or("the image carries no one provider of that instance")?;
                        let (Some(at_a), Some(at_b)) = (a.place_of(peer), b.place_of(me)) else {
                            return Err("that one does not name this one as a peer".to_string());
                        };
                        // Met from both sides, and declared from one.
                        if me > peer.as_str() {
                            return Ok(());
                        }
                        links.declare(a.record, at_a, b.record, at_b)
                    });
                if let Err(why) = made {
                    unmade.push(format!(
                        "the link of `{}` from its port `{port}` to `{peer}` was not made: {why}",
                        a.runtime
                    ));
                }
            }
        }
        for a in &all {
            let Some(module) = a.word("link") else {
                continue;
            };
            let Some(b) = all.iter().find(|b| b.word(MODULE) == Some(module)) else {
                unmade.push(format!(
                    "`{}` links to `{module}`, which the image carries no provider of",
                    a.runtime
                ));
                continue;
            };
            if links.contains_key(&a.record) || links.contains_key(&b.record) {
                continue;
            }
            let owners = crate::link::OWNERS;
            if let Err(why) = links.declare(a.record, owners, b.record, owners) {
                unmade.push(format!(
                    "the link of `{}` to `{module}` was not made: {why}",
                    a.runtime
                ));
            }
        }
        (links, unmade)
    }

    /// Declare records `a` and `b` peers: `b` stands at `at_a` in `a`'s
    /// list, and `a` at `at_b` in `b`'s. `Err` for a record and itself, for
    /// two that are peers already, and for a place that is taken or that a
    /// list does not have.
    pub fn declare(
        &mut self,
        a: RecordRef,
        at_a: u8,
        b: RecordRef,
        at_b: u8,
    ) -> Result<(), String> {
        use fluxor_contracts::host_lane::link::PEERS_MAX;
        if a == b {
            return Err("a record is no peer of itself".into());
        }
        for (r, at, peer) in [(&a, at_a, &b), (&b, at_b, &a)] {
            if usize::from(at) >= PEERS_MAX {
                return Err(format!(
                    "place {at} is past the {PEERS_MAX} peers a record has"
                ));
            }
            let Some(list) = self.peers.get(r) else {
                continue;
            };
            if list.contains_key(&at) {
                return Err(format!("a record has one peer at place {at}"));
            }
            if list.values().any(|(p, _)| p == peer) {
                return Err("two records have one link".into());
            }
        }
        self.peers.entry(a).or_default().insert(at_a, (b, at_b));
        self.peers.entry(b).or_default().insert(at_b, (a, at_a));
        Ok(())
    }

    /// Whether `r` has a peer.
    pub fn contains_key(&self, r: &RecordRef) -> bool {
        self.peers.contains_key(r)
    }

    /// A link channel for a start of `r`, when `r` has a peer: the
    /// spawner's end, which is held once the start is [`Links::started`],
    /// and the end the provider is given.
    pub fn channel_for(&self, r: &RecordRef) -> std::io::Result<Option<(Control, OwnedFd)>> {
        if !self.peers.contains_key(r) {
            return Ok(None);
        }
        let (ours, theirs) = Control::pair()?;
        ours.limit_sends(HAND_WAIT)?;
        Ok(Some((ours, theirs)))
    }

    /// `r`'s start as `child` holds the link channel `ours`: link it to
    /// each of its peers that runs. A peer that cannot be told (gone, and
    /// not yet [`Links::ended`]) leaves the two unlinked until it starts
    /// again.
    pub fn started(&mut self, r: RecordRef, child: Option<u32>, ours: Control) {
        let Some(list) = self.peers.get(&r) else {
            return;
        };
        for (&at, (peer, its_at)) in list {
            let Some((_, theirs)) = self.channels.get(peer) else {
                continue;
            };
            // The peer first: when it takes nothing, `r` is handed no link
            // whose other end has closed already. Both ends are closed here
            // once sent, so each side sees the other's close.
            let made = crate::link::pair().and_then(|(a, b)| {
                crate::link::send_peer(theirs, *its_at, &b)?;
                crate::link::send_peer(&ours, at, &a)
            });
            if let Err(e) = made {
                crate::info!(
                    "[spawner] a provider is not linked to its peer at {at} until that one \
                     starts again: {e}"
                );
            }
        }
        self.channels.insert(r, (child, ours));
    }

    /// `child`, a start of `r`, has ended: its link channel goes, unless a
    /// later start of `r` holds the record's channel now.
    pub fn ended(&mut self, r: &RecordRef, child: u32) {
        if self.channels.get(r).is_some_and(|(c, _)| *c == Some(child)) {
            self.channels.remove(r);
        }
    }
}

/// A user and its primary group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ident {
    pub uid: u32,
    pub gid: u32,
}

/// `spec` as an identity: a user name, a uid, or `uid:gid`.
pub fn resolve_user(spec: &str) -> Result<Ident, String> {
    if let Some((u, g)) = spec.split_once(':') {
        let uid = u.parse().map_err(|_| format!("`{spec}`: not uid:gid"))?;
        let gid = g.parse().map_err(|_| format!("`{spec}`: not uid:gid"))?;
        return Ok(Ident { uid, gid });
    }
    if let Ok(uid) = spec.parse::<u32>() {
        let gid = user_by(None, Some(uid)).map_or(uid, |(_, gid)| gid);
        return Ok(Ident { uid, gid });
    }
    user_by(Some(spec), None)
        .map(|(uid, gid)| Ident { uid, gid })
        .ok_or_else(|| format!("no user `{spec}` on this host"))
}

/// `(uid, gid)` of the user named `name`, or of uid `uid`.
fn user_by(name: Option<&str>, uid: Option<u32>) -> Option<(u32, u32)> {
    // SAFETY: a zeroed passwd is a valid out-parameter.
    let mut pw: libc::passwd = unsafe { core::mem::zeroed() };
    let mut out: *mut libc::passwd = core::ptr::null_mut();
    let mut buf = vec![0u8; 16 * 1024];
    let rc = match (name, uid) {
        (Some(n), _) => {
            let c = CString::new(n).ok()?;
            // SAFETY: a NUL-terminated name and buffers live for the call.
            unsafe {
                libc::getpwnam_r(
                    c.as_ptr(),
                    &mut pw,
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    &mut out,
                )
            }
        }
        // SAFETY: buffers live for the call.
        (None, Some(u)) => unsafe {
            libc::getpwuid_r(u, &mut pw, buf.as_mut_ptr().cast(), buf.len(), &mut out)
        },
        _ => return None,
    };
    (rc == 0 && !out.is_null()).then_some((pw.pw_uid, pw.pw_gid))
}

/// The gid of group `name`, when the host has one.
pub fn group_id(name: &str) -> Option<u32> {
    let c = CString::new(name).ok()?;
    // SAFETY: a zeroed group is a valid out-parameter.
    let mut gr: libc::group = unsafe { core::mem::zeroed() };
    let mut out: *mut libc::group = core::ptr::null_mut();
    let mut buf = vec![0u8; 64 * 1024];
    // SAFETY: a NUL-terminated name and buffers live for the call.
    let rc = unsafe {
        libc::getgrnam_r(
            c.as_ptr(),
            &mut gr,
            buf.as_mut_ptr().cast(),
            buf.len(),
            &mut out,
        )
    };
    (rc == 0 && !out.is_null()).then_some(gr.gr_gid)
}

/// Whether this process is the host's root: uid 0 in a user namespace that
/// maps it to uid 0 of its parent. A uid 0 that maps to another user (a
/// user namespace an ordinary user made) is that user.
pub fn host_root() -> bool {
    // SAFETY: integer return only.
    let euid = unsafe { libc::geteuid() };
    euid == 0 && uid0_is_host_root()
}

/// How a node runs on this host, decided once when it starts and never
/// changed while it runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrivilegeMode {
    /// Never root: one identity runs the runtime, the providers and the
    /// secret holders.
    User,
    /// Started as the host's root, whose power is split at once across the
    /// runtime's, the providers' and the secret holders' identities.
    Rooted,
}

impl PrivilegeMode {
    /// The told word a provider learns the mode by.
    pub const WORD: &'static str = "privilege";

    /// The mode of a node started as this process was: `Rooted` when any
    /// of its uids is 0 in a user namespace that maps uid 0 to the host's
    /// root. A uid 0 that maps to another user (a namespace an ordinary
    /// user made) is that user, so the node is `User`.
    pub fn of_this_process() -> PrivilegeMode {
        let (mut r, mut e, mut s) = (0, 0, 0);
        // SAFETY: three writable ids for the call.
        unsafe { libc::getresuid(&mut r, &mut e, &mut s) };
        if (r == 0 || e == 0 || s == 0) && uid0_is_host_root() {
            PrivilegeMode::Rooted
        } else {
            PrivilegeMode::User
        }
    }

    /// Its name, as logged and told.
    pub fn name(self) -> &'static str {
        match self {
            PrivilegeMode::User => "user",
            PrivilegeMode::Rooted => "rooted",
        }
    }

    /// The mode a told word names.
    pub fn parse(word: &str) -> Option<PrivilegeMode> {
        match word {
            "user" => Some(PrivilegeMode::User),
            "rooted" => Some(PrivilegeMode::Rooted),
            _ => None,
        }
    }
}

/// Whether uid 0 in this process's user namespace is the host's root: the
/// namespace maps it to uid 0 of its parent.
pub fn uid0_is_host_root() -> bool {
    let map = std::fs::read_to_string("/proc/self/uid_map").unwrap_or_default();
    map.lines().any(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        f.len() == 3 && f[0] == "0" && f[1] == "0"
    })
}

/// What the operator's policy says of starting providers.
#[derive(Clone, Debug)]
pub struct Policy {
    /// Where provider binaries are found, by their runtime names.
    pub provider_dir: PathBuf,
    /// The identity providers run under: `None` for the spawner's own (a
    /// spawner that is not the host's root and was named none), `Err` for
    /// none the policy allows.
    pub provider: Result<Option<Ident>, String>,
    /// The identity secret-holding providers run under, as `provider`.
    pub secret: Result<Option<Ident>, String>,
}

impl Policy {
    /// The policy of provider directory `dir` and the named identities:
    /// providers run under `provider_user` and secret holders under
    /// `secret_user` (each a user name, a uid or `uid:gid`); unnamed, a
    /// spawner that is the host's root runs them as [`DEFAULT_PROVIDER_USER`]
    /// and [`DEFAULT_SECRET_USER`], and one that is not runs them as
    /// itself. No provider runs as uid 0 by name, and on a root node a
    /// secret holder never shares the providers' user.
    pub fn new(dir: PathBuf, provider_user: Option<&str>, secret_user: Option<&str>) -> Policy {
        let root = host_root();
        let pick = |named: Option<&str>, default: &str, flag: &str| match named {
            Some(spec) => resolve_user(spec).and_then(|id| {
                if id.uid == 0 {
                    Err(format!("{flag} names uid 0, and no provider runs as root"))
                } else {
                    Ok(Some(id))
                }
            }),
            None if root => resolve_user(default).map(Some).map_err(|_| {
                format!(
                    "this node runs as root and names no {flag}: packaging creates the user \
                     `{default}`, or {flag} names one"
                )
            }),
            None => Ok(None),
        };
        let provider = pick(provider_user, DEFAULT_PROVIDER_USER, "--provider-user");
        let mut secret = pick(secret_user, DEFAULT_SECRET_USER, "--secret-provider-user");
        if root {
            if let (Ok(Some(p)), Ok(Some(s))) = (&provider, &secret) {
                if p.uid == s.uid {
                    secret = Err(format!(
                        "the secret-holding providers' user (uid {}) is the providers' user: a \
                         secret holder runs under a user of its own",
                        s.uid
                    ));
                }
            }
        }
        Policy {
            provider_dir: dir,
            provider,
            secret,
        }
    }
}

/// Open `name` beneath `dir`: no path that leaves the directory, and no
/// symbolic link on the way, the last component included.
fn open_beneath(dir: &OwnedFd, name: &str) -> std::io::Result<OwnedFd> {
    let c = CString::new(name).map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: a zeroed open_how is valid; its fields are set below.
    let mut how: libc::open_how = unsafe { core::mem::zeroed() };
    how.flags = (libc::O_RDONLY | libc::O_CLOEXEC) as u64;
    how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS;
    // SAFETY: a NUL-terminated name and an open_how of the size passed.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dir.as_raw_fd(),
            c.as_ptr(),
            &raw const how,
            core::mem::size_of::<libc::open_how>(),
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: a descriptor just returned to us.
    let fd = unsafe { OwnedFd::from_raw_fd(fd as RawFd) };
    let meta = std::fs::File::from(fd.try_clone()?).metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::from_raw_os_error(libc::EISDIR));
    }
    Ok(fd)
}

fn open_dir(dir: &Path) -> std::io::Result<OwnedFd> {
    let c = CString::new(dir.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: a NUL-terminated path, live for the call.
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: a descriptor just returned to us.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Whether `fd` is a connected `SOCK_SEQPACKET` socket.
pub fn is_connected_seqpacket(fd: RawFd) -> bool {
    let mut ty: libc::c_int = 0;
    let mut len = core::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `ty`/`len` are writable for the call.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&raw mut ty).cast(),
            &mut len,
        )
    };
    if rc != 0 || ty != libc::SOCK_SEQPACKET {
        return false;
    }
    // SAFETY: a zeroed sockaddr_storage is a valid out-parameter.
    let mut addr: libc::sockaddr_storage = unsafe { core::mem::zeroed() };
    let mut alen = core::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    // SAFETY: `addr`/`alen` are writable for the call.
    unsafe { libc::getpeername(fd, (&raw mut addr).cast(), &mut alen) == 0 }
}

/// The process that made the other end of socket `fd` (`SO_PEERCRED`).
fn peer_pid(fd: RawFd) -> Option<u32> {
    // SAFETY: a zeroed ucred is a valid out-parameter.
    let mut cred: libc::ucred = unsafe { core::mem::zeroed() };
    let mut len = core::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `cred`/`len` are writable for the call.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast(),
            &mut len,
        )
    };
    (rc == 0).then_some(cred.pid as u32)
}

/// A sealed `memfd` holding `bytes`, executable and mappable for
/// execution, sealed against every change.
pub fn sealed_bytes(name: &std::ffi::CStr, bytes: &[u8]) -> std::io::Result<OwnedFd> {
    use std::io::Write;
    let flags = libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING;
    // SAFETY: a NUL-terminated name, live for the call; integer flags.
    let mut raw = unsafe { libc::memfd_create(name.as_ptr(), flags | libc::MFD_EXEC) };
    if raw < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::InvalidInput {
        // SAFETY: as above.
        raw = unsafe { libc::memfd_create(name.as_ptr(), flags) };
    }
    if raw < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `raw` was just made and is owned by nothing else.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    std::fs::File::from(fd.try_clone()?).write_all(bytes)?;
    let seals = libc::F_SEAL_WRITE | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
    // SAFETY: integer arguments on a descriptor this function owns.
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_ADD_SEALS, seals) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(fd)
}

/// The bytes of `fd`, which must be sealed against writes and size
/// changes: what is verified is what stays.
pub fn read_sealed(fd: &OwnedFd) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let need = libc::F_SEAL_WRITE | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW;
    // SAFETY: integer arguments on a live descriptor.
    let seals = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GET_SEALS) };
    if seals < 0 || seals & need != need {
        return Err(std::io::Error::from_raw_os_error(libc::EPERM));
    }
    let mut f = std::fs::File::from(fd.try_clone()?);
    use std::io::Seek;
    f.seek(std::io::SeekFrom::Start(0))?;
    let mut out = Vec::new();
    f.read_to_end(&mut out)?;
    Ok(out)
}

struct Running {
    id: u32,
    record: RecordRef,
    child: Child,
    pidfd: Option<OwnedFd>,
}

/// The spawner's side of a session.
pub struct Spawner {
    policy: Policy,
    dir: Result<OwnedFd, String>,
    records: Arc<Mutex<Records>>,
    /// The links the image declares, and the link channels of the providers
    /// that run.
    links: Arc<Mutex<Links>>,
    children: Vec<Running>,
    next_child: u32,
    /// The node namespace a `user` node makes ([`crate::node_ns`]) when a
    /// provider first serves in it: unset until then, `None` where the
    /// node makes none, `Some(Err)` where it should and could not.
    node: std::cell::OnceCell<Option<Result<crate::node_ns::NodeNamespace, String>>>,
}

fn records_of(r: &Mutex<Records>) -> std::sync::MutexGuard<'_, Records> {
    r.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Spawner {
    /// A spawner of `policy` that starts providers from `records`.
    pub fn new(policy: Policy, records: Arc<Mutex<Records>>) -> Spawner {
        let dir = open_dir(&policy.provider_dir).map_err(|e| {
            format!(
                "the provider directory {} does not open: {e}",
                policy.provider_dir.display()
            )
        });
        Spawner {
            policy,
            dir,
            records,
            links: Arc::new(Mutex::new(Links::new())),
            children: Vec::new(),
            next_child: 1,
            node: std::cell::OnceCell::new(),
        }
    }

    /// Link the records `links` declares at each of their starts.
    pub fn with_links(mut self, links: Arc<Mutex<Links>>) -> Spawner {
        self.links = links;
        self
    }

    /// Serve the session on `ctl` until it ends; then end every provider of
    /// it.
    pub fn serve(mut self, ctl: Control) {
        let mut buf = vec![0u8; PACKET_MAX];
        loop {
            let mut fds = vec![libc::pollfd {
                fd: ctl.raw(),
                events: libc::POLLIN,
                revents: 0,
            }];
            for r in &self.children {
                if let Some(p) = &r.pidfd {
                    fds.push(libc::pollfd {
                        fd: p.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    });
                }
            }
            // SAFETY: `fds` is a live array of its length.
            unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, 200) };
            self.reap(&ctl);
            loop {
                match ctl.try_recv(&mut buf) {
                    Ok(Recv::Packet(n, handed)) => self.on_message(&ctl, &buf[..n], handed),
                    Ok(Recv::Empty) => break,
                    Ok(Recv::Closed) | Err(_) => {
                        self.end();
                        return;
                    }
                }
            }
        }
    }

    /// Every provider of the session ends with it.
    fn end(&mut self) {
        for r in &mut self.children {
            let _ = r.child.kill();
            let _ = r.child.wait();
        }
        self.children.clear();
    }

    fn reap(&mut self, ctl: &Control) {
        let mut i = 0;
        while i < self.children.len() {
            match self.children[i].child.try_wait() {
                Ok(Some(st)) => {
                    use std::os::unix::process::ExitStatusExt;
                    let status = st
                        .code()
                        .unwrap_or_else(|| -st.signal().unwrap_or(libc::SIGKILL));
                    let r = self.children.swap_remove(i);
                    self.links
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .ended(&r.record, r.id);
                    let _ = ctl.send(
                        &Exited {
                            child: r.id,
                            status,
                        }
                        .encode(),
                        &[],
                    );
                }
                _ => i += 1,
            }
        }
    }

    fn on_message(&mut self, ctl: &Control, p: &[u8], handed: Vec<OwnedFd>) {
        let request = p
            .get(1..5)
            .map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
        let answer = match p.first() {
            Some(&SPAWN) => self.spawn(p, handed),
            Some(&SIGNAL) => {
                if let Some(s) = Signal::parse(p) {
                    self.signal(s);
                }
                return;
            }
            _ => Err((
                refused::PROTOCOL,
                "a message the spawner does not take".into(),
            )),
        };
        let msg = match answer {
            Ok(a) => a,
            Err((reason, why)) => Refused {
                request,
                reason,
                why: why.into_bytes(),
            }
            .encode(),
        };
        let _ = ctl.send(&msg, &[]);
    }

    fn signal(&mut self, s: Signal) {
        let Some(r) = self.children.iter().find(|r| r.id == s.child) else {
            return;
        };
        let sig = if s.signal == signal::KILL {
            libc::SIGKILL
        } else {
            libc::SIGTERM
        };
        // The child is not reaped until `reap` sees it gone, so its pid is
        // still its own.
        // SAFETY: integer arguments only.
        unsafe { libc::kill(r.child.id() as libc::pid_t, sig) };
    }

    fn spawn(&mut self, p: &[u8], handed: Vec<OwnedFd>) -> Result<Vec<u8>, (u8, String)> {
        let m = Spawn::parse(p).ok_or((refused::PROTOCOL, "a malformed SPAWN".to_string()))?;
        if handed.len() != handles::SPAWN || !is_connected_seqpacket(handed[0].as_raw_fd()) {
            return Err((
                refused::HANDLES,
                "a SPAWN carries the provider's end of its lane, one connected channel".into(),
            ));
        }
        let told = core::str::from_utf8(&m.told)
            .ok()
            .filter(|t| told_admissible(t))
            .ok_or_else(|| {
                (
                    refused::TOLD,
                    format!(
                        "the runtime may tell a provider {RUNTIME_TOLD:?} alone; the record \
                         states the rest"
                    ),
                )
            })?;
        let rec =
            match records_of(&self.records).get(&m.record) {
                None => return Err((
                    refused::UNKNOWN,
                    "no record by that reference: the image this spawner read carries none, and a \
                     live add carries no host provider"
                        .into(),
                )),
                Some(Err(why)) => return Err((refused::UNKNOWN, why.clone())),
                Some(Ok(r)) => r.clone(),
            };
        let ident = if rec.secret {
            &self.policy.secret
        } else {
            &self.policy.provider
        };
        let ident = ident.clone().map_err(|why| (refused::IDENTITY, why))?;
        let identity = ident.map(|id| ChildIdentity {
            uid: id.uid,
            gid: id.gid,
            groups: group_names(rec.privileges)
                .into_iter()
                .filter_map(group_id)
                .collect(),
        });
        let dir = self
            .dir
            .as_ref()
            .map_err(|why| (refused::ABSENT, why.clone()))?;
        let binary = open_beneath(dir, &rec.runtime).map_err(|e| {
            (
                refused::ABSENT,
                format!(
                    "no provider `{}` in {} ({e})",
                    rec.runtime,
                    self.policy.provider_dir.display()
                ),
            )
        })?;
        let cgroup = match &rec.cgroup {
            None => None,
            Some(subtree) => Some(
                prepare_cgroup(subtree, ident.map(|i| (i.uid, i.gid)))
                    .map_err(|why| (refused::START, why))?,
            ),
        };
        let channel = self
            .links
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .channel_for(&m.record)
            .map_err(|e| (refused::START, format!("the provider's link channel: {e}")))?;
        let (ours, link) = match channel {
            Some((ours, theirs)) => (Some(ours), Some(theirs)),
            None => (None, None),
        };
        let mut words: Vec<(String, String)> = rec.told.clone();
        words.extend(
            fluxor_contracts::provider_args::parse(told).map_err(|why| (refused::TOLD, why))?,
        );
        let enter = self.node_words(rec.privileges, &mut words)?;
        let launch = Launch {
            binary: self.policy.provider_dir.join(&rec.runtime),
            pin: rec.pin,
            args: rec.args.clone(),
            told: fluxor_contracts::provider_args::encode(
                words.iter().map(|(k, v)| (k.as_str(), v.as_str())),
            ),
            env: rec.env.clone(),
            privilege: if enter.is_some() {
                Privilege::in_node_namespace(rec.privileges)
            } else {
                Privilege::of(rec.privileges)
            },
            identity,
            secret: rec.secret,
            terminal: rec.terminal,
            link,
            cgroup,
            enter,
        };
        let child = spawn::start(launch, &binary, &handed[0]).map_err(|e| match e.kind() {
            std::io::ErrorKind::InvalidData => (
                refused::PIN,
                format!(
                    "the provider binary {} is not the one the node image pins",
                    self.policy.provider_dir.join(&rec.runtime).display()
                ),
            ),
            _ => (refused::START, format!("the provider did not start: {e}")),
        })?;
        let process = child.id();
        // SAFETY: integer arguments only.
        let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, process as libc::pid_t, 0) };
        // SAFETY: a descriptor just returned to us.
        let pidfd = (pidfd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(pidfd as RawFd) });
        let id = self.next_child;
        self.next_child = self.next_child.wrapping_add(1).max(1);
        if let Some(ours) = ours {
            self.links
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .started(m.record, Some(id), ours);
        }
        self.children.push(Running {
            id,
            record: m.record,
            child,
            pidfd,
        });
        Ok(Spawned {
            request: m.request,
            child: id,
            process,
        }
        .encode()
        .to_vec())
    }
}

impl Spawner {
    /// A provider of `privileges` on a node with a node namespace: one
    /// that mounts, holds file authority, isolates or maps ids enters the
    /// node's user and mount namespaces (the descriptors returned), told
    /// the mount namespace it serves in and, when it isolates, that its
    /// workloads share the node namespace's ids (`node_namespace`, the
    /// node's own id there), in place of the host's (`mount_ns`, `ids`,
    /// `node_uid`); one that administers the network is told the holder
    /// (`node_ns`), whose network namespace it administers from its own.
    /// Each is told the node is `user`.
    fn node_words(
        &self,
        privileges: u16,
        words: &mut Vec<(String, String)>,
    ) -> Result<Option<(RawFd, RawFd)>, (u8, String)> {
        use crate::privilege::named;
        let enters = named::MOUNT | named::FILE_AUTHORITY | named::ISOLATE | named::IDENTITY;
        if privileges & (enters | named::NETWORK_ADMIN) == 0 {
            return Ok(None);
        }
        let node = match self.node.get_or_init(make_node_namespace) {
            None => return Ok(None),
            Some(Err(why)) => {
                return Err((
                    refused::START,
                    format!("this user node has no node namespace: {why}"),
                ))
            }
            Some(Ok(ns)) => ns,
        };
        // Only a `user` node makes a node namespace: a provider that serves
        // in it learns so from the spawner that made it.
        words.retain(|(k, _)| k != PrivilegeMode::WORD);
        words.push((
            PrivilegeMode::WORD.into(),
            PrivilegeMode::User.name().into(),
        ));
        if privileges & named::NETWORK_ADMIN != 0 {
            words.push(("node_ns".into(), node.holder.to_string()));
        }
        if privileges & enters == 0 {
            return Ok(None);
        }
        let (dev, ino) = node
            .mnt_id()
            .map_err(|e| (refused::START, format!("the node mount namespace: {e}")))?;
        let told_mount_ns = words.iter().any(|(k, _)| k == "mount_ns");
        words.retain(|(k, _)| !matches!(k.as_str(), "mount_ns" | "ids" | "node_uid"));
        if told_mount_ns {
            words.push(("mount_ns".into(), format!("{dev}:{ino}")));
        }
        if privileges & (named::ISOLATE | named::IDENTITY) != 0 {
            words.push(("node_namespace".into(), crate::node_ns::NODE_ID.to_string()));
        }
        Ok(Some((node.user.as_raw_fd(), node.mnt.as_raw_fd())))
    }
}

/// The node namespace of this node, made as the first provider that serves
/// in it starts: `None` where the node makes none ([`crate::node_ns::plan`]
/// says why), `Err` where it should and could not.
fn make_node_namespace() -> Option<Result<crate::node_ns::NodeNamespace, String>> {
    let plan = match crate::node_ns::plan() {
        Ok(plan) => plan,
        Err(why) => {
            crate::debug!("[spawner] no node namespace: {why}");
            return None;
        }
    };
    let made = crate::node_ns::NodeNamespace::create(plan);
    match &made {
        Ok(ns) => crate::debug!(
            "[spawner] node namespace: ids 0..{} are the host's {}.., the node is {} (holder {})",
            crate::node_ns::WORKLOAD_IDS,
            plan.subuid,
            crate::node_ns::NODE_ID,
            ns.holder
        ),
        Err(why) => crate::error!("[spawner] no node namespace: {why}"),
    }
    Some(made)
}

/// The leaf a provider whose policy gives it the control-group subtree
/// `subtree` starts in: the spawner makes the subtree (with the
/// controllers its parent offers enabled for it, one at a time, so one
/// that is missing leaves the others) and its `provider` leaf, and hands
/// both to the provider's identity `owner` (`(uid, gid)`; `None` keeps the
/// spawner's) by the cgroup v2 delegation files — the directory,
/// `cgroup.procs`, `cgroup.subtree_control` and `cgroup.threads`. The
/// provider then makes its workloads' groups beside its own leaf, inside
/// the subtree it owns: a process moves between two groups only by a
/// writer of their common ancestor's `cgroup.procs`, which is the
/// subtree's own. `Err` says what could not be made.
pub fn prepare_cgroup(subtree: &Path, owner: Option<(u32, u32)>) -> Result<PathBuf, String> {
    use std::os::unix::fs::DirBuilderExt;
    let leaf = subtree.join("provider");
    for d in [subtree, leaf.as_path()] {
        if !d.is_dir() {
            std::fs::DirBuilder::new()
                .mode(0o755)
                .create(d)
                .map_err(|e| format!("the control group {}: {e}", d.display()))?;
        }
    }
    for c in ["+cpu", "+memory", "+pids"] {
        if let Some(parent) = subtree.parent() {
            let _ = std::fs::write(parent.join("cgroup.subtree_control"), c);
        }
        let _ = std::fs::write(subtree.join("cgroup.subtree_control"), c);
    }
    if let Some((uid, gid)) = owner {
        for d in [subtree, leaf.as_path()] {
            for f in [
                "",
                "cgroup.procs",
                "cgroup.subtree_control",
                "cgroup.threads",
            ] {
                let p = if f.is_empty() {
                    d.to_path_buf()
                } else {
                    d.join(f)
                };
                std::os::unix::fs::chown(&p, Some(uid), Some(gid))
                    .map_err(|e| format!("the control group {}: {e}", p.display()))?;
            }
        }
    }
    Ok(leaf)
}

/// The spawner's process, entered from `--spawner`: refuse to serve unless
/// `fd` is a connected `SOCK_SEQPACKET` channel whose other end the runtime
/// `runtime` (this process's parent) made; die with the runtime; ignore
/// the interrupts a terminal or a process group delivers.
pub fn enter_session(fd: RawFd, runtime: u32) -> Result<Control, String> {
    for sig in [
        libc::SIGINT,
        libc::SIGTERM,
        libc::SIGQUIT,
        libc::SIGHUP,
        libc::SIGTSTP,
    ] {
        // SAFETY: integer arguments only.
        unsafe { libc::signal(sig, libc::SIG_IGN) };
    }
    // SAFETY: integer arguments only.
    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) } != 0 {
        return Err(format!(
            "PR_SET_PDEATHSIG: {}",
            std::io::Error::last_os_error()
        ));
    }
    // The runtime may have gone before the death signal was set.
    // SAFETY: no arguments.
    if unsafe { libc::getppid() } as u32 != runtime {
        return Err("its runtime is not its parent, or is gone".into());
    }
    if !is_connected_seqpacket(fd) {
        return Err(format!(
            "descriptor {fd} is not a connected SOCK_SEQPACKET channel: a spawner serves only \
             the runtime that started it"
        ));
    }
    if peer_pid(fd) != Some(runtime) {
        return Err("its channel's other end is not its runtime's".into());
    }
    // SAFETY: PR_SET_NAME reads a NUL-terminated name of at most 16 bytes.
    unsafe { libc::prctl(libc::PR_SET_NAME, c"fluxor-spawner".as_ptr()) };
    // SAFETY: `fd` is the inherited channel, owned by nothing else here.
    unsafe { Control::adopt(fd) }.map_err(|e| format!("the channel: {e}"))
}

/// Start the spawner of this runtime's session: a sealed copy of this
/// process's own binary, executed as `argv0 --spawner <runtime pid> args…`
/// with the spawner's end of a new channel at [`SESSION_FD`], the whole
/// environment, and stdio. Call first in `main`, before any thread starts
/// and before anything is parsed.
pub fn start_session(argv0: &str, args: &[OsString]) -> std::io::Result<Client> {
    let exe = spawn::open_binary(Path::new("/proc/self/exe"))?;
    let (_, sealed) = spawn::sealed_copy(&exe)?;
    drop(exe);
    let (ctl, theirs) = Control::pair()?;
    // SAFETY: no arguments.
    let me = unsafe { libc::getpid() };
    let cstr =
        |b: &[u8]| CString::new(b).map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL));
    let mut argv = vec![
        cstr(argv0.as_bytes())?,
        cstr(SPAWNER_ARG.as_bytes())?,
        cstr(me.to_string().as_bytes())?,
    ];
    for a in args {
        argv.push(cstr(a.as_bytes())?);
    }
    let mut envp = Vec::new();
    for (k, v) in std::env::vars_os() {
        let mut kv = k.as_bytes().to_vec();
        kv.push(b'=');
        kv.extend_from_slice(v.as_bytes());
        envp.push(cstr(&kv)?);
    }
    let ptrs = |v: &[CString]| {
        v.iter()
            .map(|c| c.as_ptr())
            .chain(std::iter::once(core::ptr::null()))
            .collect::<Vec<_>>()
    };
    let argv_ptrs = ptrs(&argv);
    let envp_ptrs = ptrs(&envp);
    struct Ptrs(Vec<*const libc::c_char>, Vec<*const libc::c_char>);
    // SAFETY: the pointers address `argv`/`envp`, which outlive the spawn
    // and are not changed; only the forked child reads them.
    unsafe impl Send for Ptrs {}
    // SAFETY: as above.
    unsafe impl Sync for Ptrs {}
    let held = Ptrs(argv_ptrs, envp_ptrs);
    let sock_fd = theirs.as_raw_fd();
    let bin_fd = sealed.as_raw_fd();
    let mut cmd = Command::new(argv0);
    // SAFETY: the hook runs between fork and exec in the child and calls
    // only async-signal-safe system calls; it allocates nothing.
    unsafe {
        cmd.pre_exec(move || {
            let held = &held;
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::getppid() != me {
                return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
            }
            spawn::sweep_inherited()?;
            if sock_fd == SESSION_FD {
                if libc::fcntl(SESSION_FD, libc::F_SETFD, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            } else if libc::dup2(sock_fd, SESSION_FD) != SESSION_FD {
                return Err(std::io::Error::last_os_error());
            }
            libc::syscall(
                libc::SYS_execveat,
                bin_fd,
                c"".as_ptr(),
                held.0.as_ptr(),
                held.1.as_ptr(),
                libc::AT_EMPTY_PATH,
            );
            Err(std::io::Error::last_os_error())
        });
    }
    let child = cmd.spawn()?;
    drop(theirs);
    Ok(Client::new(ctl, Some(child)))
}

/// Why the spawner did not start a provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpawnError {
    /// It refused ([`refused`]), and why.
    Refused(u8, String),
    /// The session is over, or did not answer in time.
    Session(&'static str),
}

impl std::fmt::Display for SpawnError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SpawnError::Refused(_, why) => write!(f, "the spawner refused: {why}"),
            SpawnError::Session(why) => write!(f, "the spawner: {why}"),
        }
    }
}

enum Answer {
    Spawned(Spawned),
    Refused(u8, String),
}

#[derive(Default)]
struct ClientState {
    next: u32,
    answers: HashMap<u32, Answer>,
    exits: HashMap<u32, i32>,
    image: Option<Result<OwnedFd, String>>,
    lost: bool,
}

/// The runtime's side of a session.
pub struct Client {
    ctl: Control,
    state: Mutex<ClientState>,
    _session: Option<Child>,
}

static CLIENT: OnceLock<Client> = OnceLock::new();

/// Make `c` the process's spawner client. The first call wins; whether
/// this one did.
pub fn install(c: Client) -> bool {
    CLIENT.set(c).is_ok()
}

/// The process's spawner client, once one is installed.
pub fn installed() -> Option<&'static Client> {
    CLIENT.get()
}

impl Client {
    /// The client of the session on `ctl`; `session` is the spawner's
    /// process, when this process started it.
    pub fn new(ctl: Control, session: Option<Child>) -> Client {
        Client {
            ctl,
            state: Mutex::new(ClientState {
                next: 1,
                ..ClientState::default()
            }),
            _session: session,
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, ClientState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Take every message waiting, without blocking.
    fn pump(&self, st: &mut ClientState) {
        let mut buf = vec![0u8; PACKET_MAX];
        while !st.lost {
            match self.ctl.try_recv(&mut buf) {
                Ok(Recv::Packet(n, mut fds)) => {
                    let p = &buf[..n];
                    match p.first() {
                        Some(&IMAGE) if st.image.is_none() => {
                            st.image = Some(match fds.pop() {
                                Some(fd) if fds.is_empty() => Ok(fd),
                                _ => Err(String::from_utf8_lossy(&p[1..]).into_owned()),
                            });
                        }
                        Some(&SPAWNED) => {
                            if let Some(s) = Spawned::parse(p) {
                                st.answers.insert(s.request, Answer::Spawned(s));
                            }
                        }
                        Some(&REFUSED) => {
                            if let Some(r) = Refused::parse(p) {
                                let why = String::from_utf8_lossy(&r.why).into_owned();
                                st.answers.insert(r.request, Answer::Refused(r.reason, why));
                            }
                        }
                        Some(&EXITED) => {
                            if let Some(e) = Exited::parse(p) {
                                st.exits.insert(e.child, e.status);
                            }
                        }
                        _ => {}
                    }
                }
                Ok(Recv::Empty) => return,
                Ok(Recv::Closed) | Err(_) => st.lost = true,
            }
        }
    }

    /// Whether the session is over: the spawner is gone.
    pub fn lost(&self) -> bool {
        let mut st = self.state();
        self.pump(&mut st);
        st.lost
    }

    /// Wait for `request`'s answer up to `timeout`.
    fn answer(&self, request: u32, timeout: Duration) -> Result<Answer, SpawnError> {
        let deadline = Instant::now() + timeout;
        loop {
            {
                let mut st = self.state();
                self.pump(&mut st);
                if let Some(a) = st.answers.remove(&request) {
                    return Ok(a);
                }
                if st.lost {
                    return Err(SpawnError::Session("the session is over"));
                }
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(SpawnError::Session("no answer in time"));
            }
            self.ctl
                .wait((deadline - now).min(Duration::from_millis(50)));
        }
    }

    fn request(&self) -> u32 {
        let mut st = self.state();
        let r = st.next;
        st.next = st.next.wrapping_add(1).max(1);
        r
    }

    /// Ask for the provider of `record` for module instance `instance`, on
    /// `lane` (the provider's end of its control channel), telling it
    /// `told` (words of [`RUNTIME_TOLD`] alone). `(child, process)`.
    pub fn spawn(
        &self,
        record: RecordRef,
        instance: u16,
        told: &str,
        lane: &OwnedFd,
        timeout: Duration,
    ) -> Result<Spawned, SpawnError> {
        let request = self.request();
        let msg = Spawn {
            request,
            instance,
            record,
            told: told.as_bytes().to_vec(),
        }
        .encode()
        .ok_or(SpawnError::Refused(
            refused::TOLD,
            "the told words do not fit".into(),
        ))?;
        self.ctl
            .send(&msg, &[lane.as_raw_fd()])
            .map_err(|_| SpawnError::Session("the session is over"))?;
        match self.answer(request, timeout)? {
            Answer::Spawned(s) => Ok(s),
            Answer::Refused(r, why) => Err(SpawnError::Refused(r, why)),
        }
    }

    /// Ask the spawner to end `child`.
    pub fn signal(&self, child: u32, sig: u8) {
        let _ = self.ctl.send(&Signal { child, signal: sig }.encode(), &[]);
    }

    /// `child`'s status once it has ended; `Some(-1)` once the session is
    /// over (every provider of it ended with it).
    pub fn exited(&self, child: u32) -> Option<i32> {
        let mut st = self.state();
        self.pump(&mut st);
        st.exits.get(&child).copied().or(st.lost.then_some(-1))
    }

    /// Wait up to `timeout` for `child` to end; its status.
    pub fn wait_exit(&self, child: u32, timeout: Duration) -> Option<i32> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(s) = self.exited(child) {
                return Some(s);
            }
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            self.ctl
                .wait((deadline - now).min(Duration::from_millis(10)));
        }
    }

    /// Drop what is kept of `child`.
    pub fn forget(&self, child: u32) {
        self.state().exits.remove(&child);
    }

    /// The image the spawner read, sealed, as its first message says; or
    /// why it has none.
    pub fn take_image(&self) -> Result<OwnedFd, String> {
        loop {
            {
                let mut st = self.state();
                self.pump(&mut st);
                if let Some(img) = st.image.take() {
                    st.image = Some(Err("taken".into()));
                    return img;
                }
                if st.lost {
                    return Err("the spawner ended before it read the image".into());
                }
            }
            self.ctl.wait(Duration::from_millis(100));
        }
    }

    /// Run `on_lost` on a thread of its own once the session is over (the
    /// spawner's end of the channel has gone). The runtime treats that as
    /// fatal.
    pub fn watch(&'static self, on_lost: impl FnOnce() + Send + 'static) {
        let fd = self.ctl.raw();
        let _ = std::thread::Builder::new()
            .name("spawner-watch".into())
            .spawn(move || loop {
                let mut p = libc::pollfd {
                    fd,
                    events: 0,
                    revents: 0,
                };
                // SAFETY: one live pollfd; `events` 0 reports hangup and
                // error alone, so this never takes a message.
                let rc = unsafe { libc::poll(&mut p, 1, -1) };
                if rc > 0 && p.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
                    on_lost();
                    return;
                }
            });
    }
}

/// An in-process spawner for test rigs: a thread of the calling process
/// serving a session whose records the rig states itself, in place of a
/// node image. Never part of a runtime.
#[cfg(feature = "local-spawner")]
pub mod local {
    use super::*;

    struct Local {
        records: Arc<Mutex<Records>>,
        links: Arc<Mutex<Links>>,
    }

    static LOCAL: OnceLock<Local> = OnceLock::new();

    /// Start the local spawner (once per process), with its providers in
    /// `provider_dir`, and install it as the process's client. A process
    /// that is the host's root runs its providers as `nobody`.
    pub fn start(provider_dir: &Path) {
        LOCAL.get_or_init(|| {
            let (ours, theirs) = Control::pair().expect("the local session's channel");
            let theirs = Control::from_fd(theirs);
            let records = Arc::new(Mutex::new(Records::new()));
            let (p, s) = if host_root() {
                (Some("65534:65534"), Some("65533:65533"))
            } else {
                (None, None)
            };
            let policy = Policy::new(provider_dir.to_path_buf(), p, s);
            let served = Arc::clone(&records);
            let links = Arc::new(Mutex::new(Links::new()));
            let linked = Arc::clone(&links);
            std::thread::Builder::new()
                .name("lane-spawner".into())
                .spawn(move || {
                    Spawner::new(policy, served)
                        .with_links(linked)
                        .serve(theirs)
                })
                .expect("the local spawner thread starts");
            install(Client::new(ours, None));
            Local { records, links }
        });
    }

    /// Start a further local spawner session, sharing the first's records
    /// and links, whose spawner thread runs `prepare` before it serves (a
    /// suite enters a network namespace there, so the providers it starts
    /// run inside it), and answer its client, for
    /// [`crate::runtime::Lane::open_via`]. It serves for the process's
    /// life.
    pub fn start_in(
        provider_dir: &Path,
        prepare: impl FnOnce() + Send + 'static,
    ) -> &'static Client {
        start(provider_dir);
        let l = LOCAL.get().expect("local::start first");
        let (ours, theirs) = Control::pair().expect("the session's channel");
        let theirs = Control::from_fd(theirs);
        let (p, s) = if host_root() {
            (Some("65534:65534"), Some("65533:65533"))
        } else {
            (None, None)
        };
        let policy = Policy::new(provider_dir.to_path_buf(), p, s);
        let records = Arc::clone(&l.records);
        let links = Arc::clone(&l.links);
        std::thread::Builder::new()
            .name("lane-spawner-in".into())
            .spawn(move || {
                prepare();
                Spawner::new(policy, records)
                    .with_links(links)
                    .serve(theirs)
            })
            .expect("the local spawner thread starts");
        Box::leak(Box::new(Client::new(ours, None)))
    }

    /// Admit `record` under `r`.
    pub fn admit_as(r: RecordRef, record: Record) {
        let l = LOCAL.get().expect("local::start first");
        records_of(&l.records).insert(r, Ok(record));
    }

    /// Declare the records `a` and `b` peers, each the first in the other's
    /// list: each start of either while the other runs links them afresh.
    pub fn link(a: RecordRef, b: RecordRef) {
        link_at(a, 0, b, 0);
    }

    /// Declare the records `a` and `b` peers, `b` at `at_a` of `a`'s list
    /// and `a` at `at_b` of `b`'s ([`Links::declare`]).
    pub fn link_at(a: RecordRef, at_a: u8, b: RecordRef, at_b: u8) {
        let l = LOCAL.get().expect("local::start first");
        l.links
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .declare(a, at_a, b, at_b)
            .expect("one peer at each place");
    }

    /// Make the rig the first peer of record `r`: answer the rig's link
    /// channel, on which the spawner hands it a fresh link at each start of
    /// `r` ([`crate::link::Link::from_channel`]).
    pub fn give_link(r: RecordRef) -> crate::link::Link {
        give_link_at(r, 0)
    }

    /// As [`give_link`], the rig at `at` of `r`'s list, and `r` the first
    /// of the rig's.
    pub fn give_link_at(r: RecordRef, at: u8) -> crate::link::Link {
        let l = LOCAL.get().expect("local::start first");
        let mut rig = [0u8; 32];
        assert!(crate::fill_random(&mut rig), "a fresh reference");
        let mut links = l
            .links
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        links
            .declare(r, at, rig, 0)
            .expect("one peer at each place");
        let (ours, theirs) = links
            .channel_for(&rig)
            .expect("a link channel")
            .expect("the rig has a peer");
        links.started(rig, None, ours);
        crate::link::Link::from_channel(Control::from_fd(theirs))
    }

    /// Admit `record` under a fresh reference, and answer it.
    pub fn admit(record: Record) -> RecordRef {
        let mut r = [0u8; 32];
        assert!(crate::fill_random(&mut r), "a fresh reference");
        admit_as(r, record);
        r
    }
}
