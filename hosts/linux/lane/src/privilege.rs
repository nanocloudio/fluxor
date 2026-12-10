//! The Linux binding of a provider's privilege
//! (`fluxor_contracts::host_provider::privilege`) and identity: each named
//! privilege is a set of capabilities and a set of supplementary groups,
//! and a provider runs under an identity the spawner's policy names.
//!
//! | privilege | capabilities | groups |
//! |---|---|---|
//! | `network_admin` | `CAP_NET_ADMIN` | — |
//! | `raw_frames` | `CAP_NET_RAW` | — |
//! | `low_ports` | `CAP_NET_BIND_SERVICE` | — |
//! | `input` | — | `input` |
//! | `display` | — | `video`, `render` |
//! | `audio` | — | `audio` |
//! | `mount` | `CAP_SYS_ADMIN` | — |
//! | `file_authority` | `CAP_DAC_OVERRIDE`, `CAP_FOWNER`, `CAP_CHOWN`, `CAP_FSETID` | — |
//! | `isolate` | `CAP_SYS_ADMIN`, `CAP_SYS_CHROOT`, `CAP_KILL`, `CAP_SETPCAP` | — |
//! | `identity` | `CAP_SETUID`, `CAP_SETGID`; in the node namespace also `CAP_SETFCAP` ([`Privilege::in_node_namespace`]) | — |
//!
//! The spawner starts every provider with the capabilities its
//! [`Privilege`] names and no others: the bounding set is cut to them
//! (where the spawner may cut it), they are the provider's permitted,
//! effective, inheritable and ambient sets, and nothing it execs can gain
//! more — `no_new_privs` is set, and a spawner running as root sets
//! `SECBIT_NOROOT` (locked) so that an exec as root does not regain every
//! capability. Ambient capabilities do pass to an ordinary binary the
//! provider execs (a helper such as `nft` keeps `CAP_NET_ADMIN`); which
//! helpers a provider execs is the provider's code, not a system filter.
//!
//! **Identity.** A spawner that can change identity (root, or holding
//! `CAP_SETUID`/`CAP_SETGID`) starts each provider under the identity its
//! policy names ([`ChildIdentity`]): with `PR_SET_KEEPCAPS` held across
//! `setgroups`, `setresgid` and `setresuid`, the supplementary groups are
//! exactly those of the record's privileges that exist on the host (a group
//! the host does not have owns no device, so it grants nothing), and the
//! capabilities are then raised into the ambient set. A spawner that cannot
//! change identity starts the provider as itself, with the groups it has.
//!
//! A capability the spawner does not hold itself cannot be granted: the
//! provider then starts without it, finds it missing ([`require`]) and says
//! `UNABLE` with the reason instead of `HELLO`, so the lane fails closed
//! and the reason reaches the runtime's log.

pub use fluxor_contracts::host_provider::privilege as named;

/// Capability numbers (`linux/capability.h`).
pub mod cap {
    pub const CHOWN: u32 = 0;
    pub const DAC_OVERRIDE: u32 = 1;
    pub const DAC_READ_SEARCH: u32 = 2;
    pub const FOWNER: u32 = 3;
    pub const FSETID: u32 = 4;
    pub const KILL: u32 = 5;
    pub const SETGID: u32 = 6;
    pub const SETUID: u32 = 7;
    pub const SETPCAP: u32 = 8;
    pub const NET_BIND_SERVICE: u32 = 10;
    pub const NET_ADMIN: u32 = 12;
    pub const NET_RAW: u32 = 13;
    pub const SYS_MODULE: u32 = 16;
    pub const SYS_RAWIO: u32 = 17;
    pub const SYS_CHROOT: u32 = 18;
    pub const SYS_PTRACE: u32 = 19;
    pub const SYS_PACCT: u32 = 20;
    pub const SYS_ADMIN: u32 = 21;
    pub const SYS_BOOT: u32 = 22;
    pub const SYS_NICE: u32 = 23;
    pub const SYS_TIME: u32 = 25;
    pub const SYS_TTY_CONFIG: u32 = 26;
    pub const MKNOD: u32 = 27;
    pub const AUDIT_WRITE: u32 = 29;
    pub const SETFCAP: u32 = 31;
    pub const SYSLOG: u32 = 34;
    pub const PERFMON: u32 = 38;
    pub const BPF: u32 = 39;

    /// The name of `c`, for a stated reason.
    pub fn name(c: u32) -> &'static str {
        match c {
            SETPCAP => "CAP_SETPCAP",
            NET_BIND_SERVICE => "CAP_NET_BIND_SERVICE",
            NET_ADMIN => "CAP_NET_ADMIN",
            NET_RAW => "CAP_NET_RAW",
            SYS_ADMIN => "CAP_SYS_ADMIN",
            DAC_OVERRIDE => "CAP_DAC_OVERRIDE",
            FOWNER => "CAP_FOWNER",
            CHOWN => "CAP_CHOWN",
            SYS_CHROOT => "CAP_SYS_CHROOT",
            KILL => "CAP_KILL",
            SETUID => "CAP_SETUID",
            SETGID => "CAP_SETGID",
            _ => "a capability",
        }
    }
}

/// The capabilities a named privilege is on Linux.
pub const fn caps_of(bit: u16) -> &'static [u32] {
    match bit {
        named::NETWORK_ADMIN => &[cap::NET_ADMIN],
        named::RAW_FRAMES => &[cap::NET_RAW],
        named::LOW_PORTS => &[cap::NET_BIND_SERVICE],
        named::MOUNT => &[cap::SYS_ADMIN],
        named::FILE_AUTHORITY => &[cap::DAC_OVERRIDE, cap::FOWNER, cap::CHOWN, cap::FSETID],
        named::ISOLATE => &[cap::SYS_ADMIN, cap::SYS_CHROOT, cap::KILL, cap::SETPCAP],
        named::IDENTITY => &[cap::SETUID, cap::SETGID],
        _ => &[],
    }
}

/// The supplementary groups a named privilege is on Linux, by name: the
/// groups that own the devices it reaches.
pub const fn groups_of(bit: u16) -> &'static [&'static str] {
    match bit {
        named::INPUT => &["input"],
        named::DISPLAY => &["video", "render"],
        named::AUDIO => &["audio"],
        _ => &[],
    }
}

/// The group names of every privilege in `bits`, each once.
pub fn group_names(bits: u16) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    for b in 0..16 {
        for &g in groups_of(bits & (1 << b)) {
            if !out.contains(&g) {
                out.push(g);
            }
        }
    }
    out
}

/// The identity a provider is started under when the spawner changes it:
/// its user, its primary group and its supplementary groups.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChildIdentity {
    pub uid: u32,
    pub gid: u32,
    pub groups: Vec<u32>,
}

/// The capabilities a provider keeps, as a bit mask over capability
/// numbers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Privilege {
    pub keep: u64,
}

impl Privilege {
    /// Nothing beyond an ordinary process.
    pub const NONE: Privilege = Privilege { keep: 0 };

    /// The capabilities of the named privileges `bits` for a provider in
    /// the node namespace ([`crate::node_ns`]), where each reaches that
    /// namespace and those below it alone: [`Privilege::of`], and with
    /// `identity` `CAP_SETFCAP`, which mapping the namespace's own uid 0
    /// into a workload's takes (the workloads' ids start at it). On the
    /// host's own namespace it would set capabilities on the host's files,
    /// so `identity` never carries it there.
    pub const fn in_node_namespace(bits: u16) -> Privilege {
        let mut p = Privilege::of(bits);
        if bits & named::IDENTITY != 0 {
            p.keep |= 1 << cap::SETFCAP;
        }
        p
    }

    /// The capabilities of the named privileges `bits`
    /// (`host_provider::privilege`).
    pub const fn of(bits: u16) -> Privilege {
        let mut keep = 0u64;
        let mut b = 0;
        while b < 16 {
            let caps = caps_of(bits & (1 << b));
            let mut i = 0;
            while i < caps.len() {
                keep |= 1u64 << caps[i];
                i += 1;
            }
            b += 1;
        }
        Privilege { keep }
    }
}

const VERSION_3: u32 = 0x2008_0522;
const SECBIT_NOROOT: libc::c_ulong = 1 << 0;
const SECBIT_NOROOT_LOCKED: libc::c_ulong = 1 << 1;
const SECBIT_NO_SETUID_FIXUP: libc::c_ulong = 1 << 2;
const SECBIT_NO_SETUID_FIXUP_LOCKED: libc::c_ulong = 1 << 3;
const SECBIT_KEEP_CAPS_LOCKED: libc::c_ulong = 1 << 5;
const SECBIT_NO_CAP_AMBIENT_RAISE: libc::c_ulong = 1 << 6;
const SECBIT_NO_CAP_AMBIENT_RAISE_LOCKED: libc::c_ulong = 1 << 7;

/// The securebits a process that gave up its privilege ([`drop_all`])
/// holds, every one locked: uid 0 grants no capability on exec
/// (`NOROOT`), a change of uid neither adds nor removes one
/// (`NO_SETUID_FIXUP`), `KEEP_CAPS` stays off, and nothing can be raised
/// ambient (`NO_CAP_AMBIENT_RAISE`).
pub const DROPPED_SECUREBITS: libc::c_ulong = SECBIT_NOROOT
    | SECBIT_NOROOT_LOCKED
    | SECBIT_NO_SETUID_FIXUP
    | SECBIT_NO_SETUID_FIXUP_LOCKED
    | SECBIT_KEEP_CAPS_LOCKED
    | SECBIT_NO_CAP_AMBIENT_RAISE
    | SECBIT_NO_CAP_AMBIENT_RAISE_LOCKED;

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: libc::c_int,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

/// `(effective, permitted, inheritable)` of this thread.
/// Async-signal-safe.
fn get() -> Option<(u64, u64, u64)> {
    let mut h = CapHeader {
        version: VERSION_3,
        pid: 0,
    };
    let mut d = [CapData::default(); 2];
    // SAFETY: a version-3 header and two data words, live for the call.
    let rc = unsafe { libc::syscall(libc::SYS_capget, &mut h, d.as_mut_ptr()) };
    if rc != 0 {
        return None;
    }
    let join = |lo: u32, hi: u32| u64::from(lo) | (u64::from(hi) << 32);
    Some((
        join(d[0].effective, d[1].effective),
        join(d[0].permitted, d[1].permitted),
        join(d[0].inheritable, d[1].inheritable),
    ))
}

/// The capabilities this process holds effective now.
pub fn effective() -> u64 {
    get().map_or(0, |(e, _, _)| e)
}

/// Whether this process holds capability `c` effective now.
pub fn holds(c: u32) -> bool {
    effective() & (1u64 << c) != 0
}

/// The capability sets of a process, one bit per capability.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CapSets {
    pub bounding: u64,
    pub effective: u64,
    pub permitted: u64,
    pub inheritable: u64,
    pub ambient: u64,
}

/// The sets this process holds now; a set the kernel will not state reads
/// as empty.
pub fn sets() -> CapSets {
    let (effective, permitted, inheritable) = get().unwrap_or_default();
    let mut bounding = 0u64;
    let mut ambient = 0u64;
    for c in 0..64u32 {
        // SAFETY: integer arguments; EINVAL (-1) past the last capability.
        if unsafe { libc::prctl(libc::PR_CAPBSET_READ, c as libc::c_ulong, 0, 0, 0) } == 1 {
            bounding |= 1u64 << c;
        }
        // SAFETY: integer arguments; EINVAL (-1) past the last capability.
        let amb = unsafe {
            libc::prctl(
                libc::PR_CAP_AMBIENT,
                libc::PR_CAP_AMBIENT_IS_SET as libc::c_ulong,
                c as libc::c_ulong,
                0,
                0,
            )
        };
        if amb == 1 {
            ambient |= 1u64 << c;
        }
    }
    CapSets {
        bounding,
        effective,
        permitted,
        inheritable,
        ambient,
    }
}

/// Whether `no_new_privs` is set on this process.
pub fn no_new_privs() -> bool {
    // SAFETY: integer arguments only.
    unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1 }
}

/// The provider's side: every named privilege in `bits` is held, or the
/// reason it cannot serve.
pub fn require(bits: u16) -> Result<(), String> {
    let eff = effective();
    for b in 0..16 {
        let bit = bits & (1 << b);
        if bit == 0 {
            continue;
        }
        let caps = caps_of(bit);
        // A privilege of groups alone is the identity's, and nothing a
        // provider holds says whether it was given; one the binding maps
        // to nothing cannot be granted.
        if caps.is_empty() && !groups_of(bit).is_empty() {
            continue;
        }
        if Privilege::of(bit).keep & !eff != 0 || caps.is_empty() {
            let held_as: Vec<&str> = caps.iter().map(|&c| cap::name(c)).collect();
            return Err(format!(
                "needs {} ({}) and was started without it (the runtime does not hold it)",
                named::name(bit),
                held_as.join(", ")
            ));
        }
    }
    Ok(())
}

/// Reduce the calling (child, pre-exec) process to `p`, under identity `id`
/// when one is given. Async-signal-safe: system calls only, nothing
/// allocated. `Err` where going on would start the provider with more than
/// `p` and `id` name, or under another identity.
pub fn apply_in_child(p: Privilege, id: Option<&ChildIdentity>) -> std::io::Result<()> {
    let Some((eff, permitted, _)) = get() else {
        return Err(std::io::Error::last_os_error());
    };
    // The bounding set needs CAP_SETPCAP to cut; without it this process
    // holds no capability to lose, and no_new_privs below keeps it so.
    if eff & (1u64 << cap::SETPCAP) != 0 {
        for c in 0..64u32 {
            if p.keep & (1u64 << c) == 0 {
                // SAFETY: integer arguments; EINVAL past the last capability.
                unsafe { libc::prctl(libc::PR_CAPBSET_DROP, c as libc::c_ulong, 0, 0, 0) };
            }
        }
    }
    // SAFETY: integer arguments only.
    let root = unsafe { libc::getuid() == 0 || libc::geteuid() == 0 };
    if root {
        // SAFETY: integer arguments only.
        let rc = unsafe {
            libc::prctl(
                libc::PR_SET_SECUREBITS,
                SECBIT_NOROOT | SECBIT_NOROOT_LOCKED,
                0,
                0,
                0,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    if let Some(id) = id {
        become_identity(id)?;
    }
    let keep = p.keep & permitted;
    let lo = keep as u32;
    let hi = (keep >> 32) as u32;
    let mut h = CapHeader {
        version: VERSION_3,
        pid: 0,
    };
    let d = [
        CapData {
            effective: lo,
            permitted: lo,
            inheritable: lo,
        },
        CapData {
            effective: hi,
            permitted: hi,
            inheritable: hi,
        },
    ];
    // SAFETY: a version-3 header and two data words, live for the call.
    if unsafe { libc::syscall(libc::SYS_capset, &mut h, d.as_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    for c in 0..64u32 {
        if keep & (1u64 << c) != 0 {
            // SAFETY: integer arguments. A refusal leaves the capability
            // out of the ambient set; the provider then finds it missing.
            unsafe {
                libc::prctl(
                    libc::PR_CAP_AMBIENT,
                    libc::PR_CAP_AMBIENT_RAISE as libc::c_ulong,
                    c as libc::c_ulong,
                    0,
                    0,
                )
            };
        }
    }
    // SAFETY: integer arguments only.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Take on `id` keeping the permitted capabilities: `PR_SET_KEEPCAPS`
/// across the change, which clears the effective set (restored by the
/// caller's `capset`). Async-signal-safe.
fn become_identity(id: &ChildIdentity) -> std::io::Result<()> {
    let fail = || Err(std::io::Error::last_os_error());
    // SAFETY: integer arguments only.
    if unsafe { libc::prctl(libc::PR_SET_KEEPCAPS, 1, 0, 0, 0) } != 0 {
        return fail();
    }
    // SAFETY: `groups` is a live slice of gids for the call.
    if unsafe { libc::setgroups(id.groups.len(), id.groups.as_ptr()) } != 0 {
        return fail();
    }
    // SAFETY: integer arguments only.
    if unsafe { libc::setresgid(id.gid, id.gid, id.gid) } != 0 {
        return fail();
    }
    // SAFETY: integer arguments only.
    if unsafe { libc::setresuid(id.uid, id.uid, id.uid) } != 0 {
        return fail();
    }
    // The change took: nothing of the old identity is left to regain.
    // SAFETY: integer arguments only.
    let (r, e) = unsafe { (libc::getuid(), libc::geteuid()) };
    if r != id.uid || e != id.uid {
        return Err(std::io::Error::from_raw_os_error(libc::EPERM));
    }
    // SAFETY: integer arguments only.
    if unsafe { libc::prctl(libc::PR_SET_KEEPCAPS, 0, 0, 0, 0) } != 0 {
        return fail();
    }
    Ok(())
}

/// What [`drop_all`] gave up, beyond the capability sets and
/// `no_new_privs`, which it always clears and sets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Dropped {
    /// The identity changed to the one named.
    pub identity: bool,
    /// The securebits are [`DROPPED_SECUREBITS`], locked.
    pub securebits: bool,
    /// The bounding set is empty.
    pub bounding: bool,
}

/// This process's securebits.
pub fn securebits() -> libc::c_ulong {
    // SAFETY: integer arguments only.
    let bits = unsafe { libc::prctl(libc::PR_GET_SECUREBITS, 0, 0, 0, 0) };
    libc::c_ulong::try_from(bits).unwrap_or(0)
}

/// The number of threads this process runs.
fn threads() -> Option<u32> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    status
        .lines()
        .find_map(|l| l.strip_prefix("Threads:"))
        .and_then(|n| n.trim().parse().ok())
}

/// Give up, for the process's life, every host privilege it holds, and
/// become `to` when one is named: a process that parses untrusted input
/// after this holds nothing to lose. In order, each step while the
/// capability it needs is still held:
///
/// 1. the permitted set is made effective (what is held is usable for the
///    steps below);
/// 2. with `CAP_SETPCAP`: the securebits become [`DROPPED_SECUREBITS`],
///    locked — before the change of uid, which needs no fix-up of the
///    capability sets with `NO_SETUID_FIXUP` set, as they are cleared
///    whole below — and every capability leaves the bounding set;
/// 3. the ambient set is cleared;
/// 4. under `to`: the supplementary groups become `to`'s group alone, then
///    the real, effective, saved and filesystem gids, then the uids;
/// 5. the effective, permitted and inheritable sets are cleared;
/// 6. `no_new_privs` is set.
///
/// Then it is checked: every capability set empty (the bounding set too
/// when step 2 ran), `no_new_privs` set, the securebits as step 2 made
/// them, every id `to`'s, the groups `to`'s alone, and uid 0 out of reach.
/// A process without `CAP_SETPCAP` cannot change its securebits or its
/// bounding set, and says so in [`Dropped`]; one without `CAP_SETUID` or
/// `CAP_SETGID` cannot become another identity, and `Err`s when `to` names
/// one.
///
/// A capability set and `no_new_privs` are a thread's, so this runs while
/// the process has one thread, before it starts any other; `Err` when it
/// has more. `Err` names the step that failed: going on would leave the
/// process holding what it was to give up.
pub fn drop_all(to: Option<&ChildIdentity>) -> Result<Dropped, String> {
    let os = |what: &str| format!("{what}: {}", std::io::Error::last_os_error());
    match threads() {
        Some(1) => {}
        Some(n) => {
            return Err(format!(
                "the process runs {n} threads, and a capability set is one thread's: the drop \
                 comes before any other thread starts"
            ))
        }
        None => return Err("the process's thread count cannot be read".into()),
    }
    let (_, permitted, inheritable) = get().ok_or_else(|| os("capget"))?;
    set_caps(permitted, permitted, inheritable)
        .map_err(|_| os("capset (permitted made effective)"))?;
    let mut done = Dropped::default();
    if permitted & (1u64 << cap::SETPCAP) != 0 {
        if securebits() != DROPPED_SECUREBITS {
            // SAFETY: integer arguments only.
            let rc = unsafe { libc::prctl(libc::PR_SET_SECUREBITS, DROPPED_SECUREBITS, 0, 0, 0) };
            if rc != 0 {
                return Err(os("PR_SET_SECUREBITS"));
            }
        }
        for c in 0..=crate::confine::last_cap() {
            // SAFETY: integer arguments only.
            if unsafe { libc::prctl(libc::PR_CAPBSET_DROP, c as libc::c_ulong, 0, 0, 0) } != 0 {
                return Err(os(&format!("PR_CAPBSET_DROP {c}")));
            }
        }
        done.securebits = true;
        done.bounding = true;
    }
    // SAFETY: integer arguments only.
    let rc = unsafe {
        libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL as libc::c_ulong,
            0,
            0,
            0,
        )
    };
    if rc != 0 {
        return Err(os("PR_CAP_AMBIENT_CLEAR_ALL"));
    }
    if let Some(id) = to {
        let groups = [id.gid];
        // SAFETY: `groups` is a live slice of one gid for the call.
        if unsafe { libc::setgroups(groups.len(), groups.as_ptr()) } != 0 {
            return Err(os("setgroups"));
        }
        // SAFETY: integer arguments only.
        if unsafe { libc::setresgid(id.gid, id.gid, id.gid) } != 0 {
            return Err(os("setresgid"));
        }
        // SAFETY: integer arguments only.
        if unsafe { libc::setresuid(id.uid, id.uid, id.uid) } != 0 {
            return Err(os("setresuid"));
        }
        done.identity = true;
    }
    set_caps(0, 0, 0).map_err(|_| os("capset (every set cleared)"))?;
    // SAFETY: integer arguments only.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(os("PR_SET_NO_NEW_PRIVS"));
    }
    check_dropped(to, done)?;
    Ok(done)
}

/// Set this thread's effective, permitted and inheritable sets.
fn set_caps(effective: u64, permitted: u64, inheritable: u64) -> std::io::Result<()> {
    let mut h = CapHeader {
        version: VERSION_3,
        pid: 0,
    };
    let d = [
        CapData {
            effective: effective as u32,
            permitted: permitted as u32,
            inheritable: inheritable as u32,
        },
        CapData {
            effective: (effective >> 32) as u32,
            permitted: (permitted >> 32) as u32,
            inheritable: (inheritable >> 32) as u32,
        },
    ];
    // SAFETY: a version-3 header and two data words, live for the call.
    if unsafe { libc::syscall(libc::SYS_capset, &mut h, d.as_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// What [`drop_all`] promises, read back from the kernel.
fn check_dropped(to: Option<&ChildIdentity>, done: Dropped) -> Result<(), String> {
    let s = sets();
    if s.effective | s.permitted | s.inheritable | s.ambient != 0 {
        return Err(format!(
            "a capability set is not empty after the drop: {s:?}"
        ));
    }
    if done.bounding && s.bounding != 0 {
        return Err(format!(
            "the bounding set is not empty after the drop: {:#x}",
            s.bounding
        ));
    }
    if !no_new_privs() {
        return Err("no_new_privs is not set after the drop".into());
    }
    if done.securebits && securebits() != DROPPED_SECUREBITS {
        return Err(format!(
            "the securebits are {:#x} after the drop, not {DROPPED_SECUREBITS:#x}",
            securebits()
        ));
    }
    if let Some(id) = to {
        let (mut r, mut e, mut sv) = (0, 0, 0);
        // SAFETY: three writable ids for the call.
        unsafe { libc::getresuid(&mut r, &mut e, &mut sv) };
        if [r, e, sv] != [id.uid; 3] {
            return Err(format!(
                "the uids are {r}/{e}/{sv} after the drop, not {}",
                id.uid
            ));
        }
        // SAFETY: three writable ids for the call.
        unsafe { libc::getresgid(&mut r, &mut e, &mut sv) };
        if [r, e, sv] != [id.gid; 3] {
            return Err(format!(
                "the gids are {r}/{e}/{sv} after the drop, not {}",
                id.gid
            ));
        }
        let mut groups = [0 as libc::gid_t; 8];
        // SAFETY: `groups` is writable for its length.
        let n = unsafe { libc::getgroups(groups.len() as libc::c_int, groups.as_mut_ptr()) };
        if n != 1 || groups[0] != id.gid {
            return Err(format!(
                "the supplementary groups are not the group {} alone after the drop",
                id.gid
            ));
        }
    }
    // SAFETY: integer return only.
    let euid = unsafe { libc::geteuid() };
    if euid == 0 {
        // Kept uid 0 (no identity named): only a user namespace that maps it
        // to another user makes that unprivileged; the host's root is not.
        if crate::spawner::uid0_is_host_root() {
            return Err("the process is still the host's root after the drop".into());
        }
        return Ok(());
    }
    // SAFETY: integer arguments only. A process that holds nothing cannot
    // take uid 0 back; if it could, the drop did not hold and the caller
    // ends.
    if unsafe { libc::setresuid(0, 0, 0) } == 0 {
        return Err("uid 0 is still within reach after the drop".into());
    }
    Ok(())
}
