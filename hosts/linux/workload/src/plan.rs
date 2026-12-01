//! A workload's spawn, planned before the fork: everything the child needs,
//! built in the provider, so the forked child only issues system calls.
//!
//! The plan is made of explicit parameters — never an on-disk bundle or OCI
//! format: the argv, an optional root, the isolation flag, the resource
//! envelope, the volumes and the process ([`ProcessParams`]: the whole
//! environment, the working directory, the user, the groups, the
//! confinement). The only files read are the user databases of the
//! workload's own root, each opened beneath it.

use std::ffi::CString;

/// The prepared, fork-safe spawn plan — everything the post-fork child needs,
/// built entirely in the parent (no allocation happens in the child).
pub struct SpawnPlan {
    /// Owns the CStrings that `argv_ptrs` points into — must outlive the fork.
    /// Never read by name; kept alive so the raw pointers stay valid.
    pub(crate) _argv: Vec<CString>,
    pub(crate) argv_ptrs: Vec<*const libc::c_char>,
    pub(crate) rootfs: Option<CString>,
    pub(crate) isolate: bool,
    /// Make the root read-only, last, before the identity change.
    pub(crate) root_read_only: bool,
    /// Unshare NEWNET so the workload gets its own network domain
    /// (`SRC_OWN_NETWORK`).
    pub(crate) own_netns: bool,
    /// cgroup.v2 resource limits from the portable `ResourceEnvelope`, applied
    /// best-effort by the parent after the container pid is known. Verbatim
    /// interface-file values: bytes for `memory.max`, a count for `pids.max`,
    /// `"quota period"` for `cpu.max`. Absent → that controller is left
    /// unlimited.
    pub(crate) mem_max: Option<String>,
    pub(crate) pids_max: Option<String>,
    pub(crate) cpu_max: Option<String>,
    /// Bind mounts, resolved against the rootfs BEFORE the fork: the child
    /// only issues syscalls, it never allocates.
    pub(crate) binds: Vec<PlannedBind>,
    /// The process: its environment, cwd and credentials ([`plan_process`]).
    /// Empty until planned — a plan nobody gave an environment runs with
    /// none, never with the runtime's.
    pub(crate) proc: ProcCtx,
    /// `proc.envp` as the NULL-terminated pointer array execve takes.
    pub(crate) envp_ptrs: Vec<*const libc::c_char>,
    /// The runtime's pid, which the first child must still see as its
    /// parent once it has bound itself to it (`confine::bind_to_parent`).
    pub(crate) parent: i32,
    /// The workload's `/dev` (an isolated sandbox with a rootfs): its
    /// sizes as the `fsconfig` strings the child hands the kernel.
    pub(crate) dev: DevPlan,
    /// An isolated workload's user namespace (`-1` until made), which the
    /// intermediate enters before it takes the other namespaces.
    pub(crate) userns: i32,
    /// The rootfs, cloned and mounted mapped through the user namespace in
    /// the provider's own mount namespace, detached (`-1` for none): the
    /// init attaches it over the rootfs path and pivots into it.
    pub(crate) root_tree: i32,
}

/// A workload's own `/dev`, sized before the fork ([`DEV_SIZE`],
/// [`DEV_INODES`], and `/dev/shm` at [`DEV_SHM_DEFAULT`] or the memory quota
/// when that is smaller).
pub(crate) struct DevPlan {
    pub(crate) size: CString,
    pub(crate) inodes: CString,
    pub(crate) shm_size: CString,
}

impl DevPlan {
    pub(crate) fn for_memory(memory_bytes: u64) -> DevPlan {
        let shm = if memory_bytes > 0 {
            memory_bytes.min(DEV_SHM_DEFAULT)
        } else {
            DEV_SHM_DEFAULT
        };
        let c = |v: u64| CString::new(v.to_string()).unwrap_or_default();
        DevPlan {
            size: c(DEV_SIZE),
            inodes: c(DEV_INODES),
            shm_size: c(shm),
        }
    }
}

/// The bytes a workload's `/dev` memory filesystem may hold: it holds the
/// device nodes' mount points and links, none of which takes a block, so
/// this bounds only what a workload writes there itself.
pub const DEV_SIZE: u64 = 64 << 10;
/// The files and directories a workload's `/dev` may hold.
pub const DEV_INODES: u64 = 1024;
/// The bytes a workload's `/dev/shm` may hold, unless its memory quota is
/// smaller (then the quota). What a workload writes there is charged to its
/// own cgroup's memory, so it counts against that quota too.
pub const DEV_SHM_DEFAULT: u64 = 64 << 20;

/// The process of a workload, as it will be exec'd: built before the fork
/// (the child only reads it) and kept on the slot for EXEC and TTY sessions.
pub struct ProcCtx {
    /// The whole environment, `NAME=VALUE` each.
    pub(crate) envp: Vec<CString>,
    /// Where a bare argv[0] is looked up: the env's `PATH`, else
    /// [`DEFAULT_SEARCH_PATH`]. None until planned.
    pub(crate) search: Option<CString>,
    /// Where the process starts, as the child sees the filesystem.
    pub(crate) cwd: Option<CString>,
    /// The directories to create, outermost first, when `cwd` is missing
    /// inside an isolated rootfs (the workload's own; never on the host).
    pub(crate) cwd_dirs: Vec<CString>,
    /// Who it runs as; None = the runtime's own identity.
    pub(crate) cred: Option<Cred>,
    /// Its capabilities, `no_new_privs` and system-call filter
    /// (`confine.rs`); a process nobody planned does not exec.
    pub(crate) confine: fluxor_host_lane::confine::Confine,
}

pub(crate) const PROC_EMPTY: ProcCtx = ProcCtx {
    envp: Vec::new(),
    search: None,
    cwd: None,
    cwd_dirs: Vec::new(),
    cred: None,
    confine: fluxor_host_lane::confine::Confine::UNPLANNED,
};

impl ProcCtx {
    /// The environment as the NULL-terminated array execve takes; it borrows
    /// `envp`, so it is valid while this context is.
    pub(crate) fn envp_ptrs(&self) -> Vec<*const libc::c_char> {
        let mut v: Vec<*const libc::c_char> = self.envp.iter().map(|c| c.as_ptr()).collect();
        v.push(core::ptr::null());
        v
    }
}

/// The search path a bare argv[0] is looked up on when the workload's
/// environment names no `PATH` — the one container runtimes default to.
pub const DEFAULT_SEARCH_PATH: &str =
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// A workload's identity: the uid and gid it runs as, and its supplementary
/// groups (the primary first).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cred {
    pub uid: u32,
    pub gid: u32,
    pub groups: Vec<u32>,
}

/// The process half of a spawn (see the module header): the environment,
/// the working directory and the user, each as the orchestrator states it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProcessParams {
    /// `NAME=VALUE` entries — the whole environment.
    pub env: Vec<String>,
    /// Absolute; empty is `/`.
    pub cwd: String,
    /// `uid[:gid]` or `name[:group]`; empty is the runtime's own identity.
    pub user: String,
    /// Numeric supplementary groups, added to the user's.
    pub groups: Vec<u32>,
    /// The primary gid and `groups` only: none from the root's group file
    /// (nor, for the runtime's own identity, the runtime's own).
    pub groups_strict: bool,
    /// The root is read-only (an isolated sandbox only).
    pub root_read_only: bool,
    /// Capabilities granted beyond the defaults (`confine.rs`), one bit per
    /// capability number.
    pub cap_add: u64,
    /// No system-call filter.
    pub no_syscall_filter: bool,
    /// The hardened posture: an isolated sandbox, confined with no
    /// addition and no opt-out.
    pub hardened: bool,
}

/// A user resolved against a root: who to run as (None = the runtime's own
/// identity, unchanged), and that user's home.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedUser {
    pub cred: Option<Cred>,
    pub home: String,
}

/// The largest user database this backend parses. A larger one is refused
/// whole (`TOO_BIG`), never read in part: a cut drops every entry past it and
/// can shorten the member list it falls in, so `alice` reads as `ali`.
pub const USER_DB_MAX: u64 = 4 << 20;

/// The bytes of `rel` (`etc/passwd`, `etc/group`) in the workload's root,
/// resolved inside it: `openat2` with `RESOLVE_IN_ROOT`, so `..` and an
/// absolute symlink stop at the root and the host's own file is never read
/// for the workload's. Only a regular file is read (a FIFO would block, a
/// device has no user database). Empty when there is none; `TOO_BIG` when it
/// holds more than [`USER_DB_MAX`] bytes and `IO_FAILED` when it cannot be read to
/// its end (the read's own errno), each with a log line, so resolution never rests on part of it.
fn read_in_root(root: &str, rel: &core::ffi::CStr) -> Result<Vec<u8>, i32> {
    use std::io::Read as _;
    use std::os::fd::{FromRawFd, OwnedFd};
    let Ok(root_c) = CString::new(root) else {
        return Ok(Vec::new());
    };
    // SAFETY: a NUL-terminated path; the descriptor is owned below.
    let rfd = unsafe {
        libc::open(
            root_c.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if rfd < 0 {
        return Ok(Vec::new());
    }
    // SAFETY: a descriptor just returned by open, owned by nobody else.
    let rfd = unsafe { OwnedFd::from_raw_fd(rfd) };
    let fd = openat2_raw(
        std::os::fd::AsRawFd::as_raw_fd(&rfd),
        rel.as_ptr(),
        libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC,
        libc::RESOLVE_IN_ROOT | libc::RESOLVE_NO_MAGICLINKS,
    );
    if fd < 0 {
        return Ok(Vec::new());
    }
    // SAFETY: a descriptor just returned by openat2, owned by nobody else.
    let file = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    if !file.metadata().is_ok_and(|m| m.is_file()) {
        return Ok(Vec::new());
    }
    let what = rel.to_string_lossy();
    // One byte past the cap tells a database at the cap from one beyond it,
    // whatever its size claimed when it was opened.
    let mut bytes = Vec::new();
    if let Err(e) = file.take(USER_DB_MAX + 1).read_to_end(&mut bytes) {
        log::warn!("[host_process] {root}/{what} cannot be read ({e}); user resolution refused");
        return Err(fluxor_host_lane::answer::answer_of_io(&e));
    }
    if bytes.len() as u64 > USER_DB_MAX {
        log::warn!(
            "[host_process] {root}/{what} is larger than {USER_DB_MAX} bytes; user resolution \
             refused rather than read in part"
        );
        return Err(fluxor_abi::answer::TOO_BIG);
    }
    Ok(bytes)
}

/// The lines of a user database that are UTF-8, split on `\n`. A line that
/// is not is skipped and counted, so one bad entry cannot empty the whole
/// database; the count is logged.
fn user_db_lines<'a>(root: &str, what: &str, bytes: &'a [u8]) -> Vec<&'a str> {
    let mut skipped = 0usize;
    let lines = bytes
        .split(|&b| b == b'\n')
        .filter_map(|l| match core::str::from_utf8(l) {
            Ok(s) => Some(s.strip_suffix('\r').unwrap_or(s)),
            Err(_) => {
                skipped += 1;
                None
            }
        })
        .collect();
    if skipped > 0 {
        log::warn!("[host_process] {root}/{what}: {skipped} line(s) that are not UTF-8 skipped");
    }
    lines
}

/// `openat2(dirfd, path, how)` with `flags` and `resolve`: the descriptor,
/// or the host's errno negated (never an answer:
/// `fluxor_host_lane::answer::answer_of` makes one). The descriptor is always close-on-exec, whatever
/// `flags` says: nothing this runtime opens may reach a child it spawns.
/// Async-signal-safe (one system call on a stack `open_how`), so a forked
/// child may use it.
pub(crate) fn openat2_raw(dirfd: i32, path: *const libc::c_char, flags: i32, resolve: u64) -> i32 {
    // SAFETY: open_how is plain integers; all-zero is its empty value.
    let mut how: libc::open_how = unsafe { core::mem::zeroed() };
    how.flags = (flags | libc::O_CLOEXEC) as u64;
    how.resolve = resolve;
    // SAFETY: `how` is a live open_how of the size passed; the caller passes
    // a NUL-terminated path and an open (or AT_FDCWD) directory.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dirfd,
            path,
            &how as *const libc::open_how,
            core::mem::size_of::<libc::open_how>(),
        )
    };
    if rc < 0 {
        -fluxor_host_lane::answer::last_host_errno()
    } else {
        rc as i32
    }
}

/// One `/etc/passwd` entry: name, uid, gid, home.
fn passwd_entries(root: &str) -> Result<Vec<(String, u32, u32, String)>, i32> {
    let bytes = read_in_root(root, c"etc/passwd")?;
    Ok(user_db_lines(root, "etc/passwd", &bytes)
        .into_iter()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            if f.len() < 7 || l.starts_with('#') {
                return None;
            }
            Some((
                f[0].to_string(),
                f[2].parse().ok()?,
                f[3].parse().ok()?,
                f[5].to_string(),
            ))
        })
        .collect())
}

/// One `/etc/group` entry: name, gid, members.
fn group_entries(root: &str) -> Result<Vec<(String, u32, Vec<String>)>, i32> {
    let bytes = read_in_root(root, c"etc/group")?;
    Ok(user_db_lines(root, "etc/group", &bytes)
        .into_iter()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            if f.len() < 4 || l.starts_with('#') {
                return None;
            }
            let members = f[3]
                .split(',')
                .filter(|m| !m.is_empty())
                .map(str::to_string)
                .collect();
            Some((f[0].to_string(), f[2].parse().ok()?, members))
        })
        .collect())
}

/// The id `setresuid`/`setresgid` read as "leave this one unchanged" (and
/// `setgroups` refuses): never an identity a workload can be given.
pub(crate) const UNCHANGED_ID: u32 = u32::MAX;

fn all_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// Resolve an OCI user string against `root` (the workload's root: its
/// rootfs, or `/` for a workload without one). `uid` alone takes the gid of
/// that uid's passwd entry, or 0 when it has none (as OCI runtimes do); a
/// name must be in the root's passwd (`root` is uid 0 even without one), a
/// group name in its group file (NOT_FOUND otherwise); a malformed one is
/// INVALID, and so is the id 4294967295, which the id-setting calls read as
/// "leave unchanged" (from the string or from the root's databases).
/// Supplementary groups are the primary plus every group the user's name is
/// a member of. An empty user is uid 0 of the workload's own identities,
/// with gid 0. A user database larger than
/// [`USER_DB_MAX`] is TOO_BIG and one that cannot be read is the read's errno:
/// no identity is resolved from part of one.
pub fn resolve_user(user: &str, root: &str) -> Result<ResolvedUser, i32> {
    use fluxor_abi::answer;
    let pw = passwd_entries(root)?;
    if user.is_empty() {
        let home = pw
            .iter()
            .find(|e| e.1 == 0)
            .map(|e| e.3.clone())
            .unwrap_or_else(|| "/".into());
        return Ok(ResolvedUser {
            cred: Some(Cred {
                uid: 0,
                gid: 0,
                groups: vec![0],
            }),
            home,
        });
    }
    let (u, g) = match user.split_once(':') {
        Some((u, g)) => (u, Some(g)),
        None => (user, None),
    };
    if u.is_empty() || g.is_some_and(str::is_empty) {
        return Err(answer::INVALID);
    }
    let entry = if all_digits(u) {
        let uid: u32 = u.parse().map_err(|_| answer::INVALID)?;
        pw.iter()
            .find(|e| e.1 == uid)
            .cloned()
            .unwrap_or((String::new(), uid, 0, "/".into()))
    } else {
        match pw.iter().find(|e| e.0 == u) {
            Some(e) => e.clone(),
            // `root` is uid 0 in any root, with a user database or without
            // (a `FROM scratch` image saying `USER root`).
            None if u == "root" => ("root".into(), 0, 0, "/root".into()),
            None => return Err(answer::NOT_FOUND),
        }
    };
    let groups_db = group_entries(root)?;
    let gid = match g {
        None => entry.2,
        Some(g) if all_digits(g) => g.parse().map_err(|_| answer::INVALID)?,
        Some(g) => groups_db
            .iter()
            .find(|e| e.0 == g)
            .map(|e| e.1)
            .ok_or(answer::NOT_FOUND)?,
    };
    if entry.1 == UNCHANGED_ID || gid == UNCHANGED_ID {
        return Err(answer::INVALID);
    }
    let mut groups = vec![gid];
    if !entry.0.is_empty() {
        for (_, id, members) in groups_db.iter().filter(|e| e.1 != UNCHANGED_ID) {
            if members.contains(&entry.0) && !groups.contains(id) {
                groups.push(*id);
            }
        }
    }
    let home = if entry.3.is_empty() {
        "/".into()
    } else {
        entry.3.clone()
    };
    Ok(ResolvedUser {
        cred: Some(Cred {
            uid: entry.1,
            gid,
            groups,
        }),
        home,
    })
}

/// The identities a workload's ids name. Each workload's are one slice of
/// [`SLICE`] ids of the policy's range, the slice its sandbox slot names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ids {
    /// An isolated workload's: the ids of its own user namespace, whose
    /// `0..SLICE` are its slice on the host.
    Namespace,
    /// A null sandbox's: it runs in the host's namespaces, so its id `n` is
    /// the host's `base + n`.
    Slice { base: u32 },
}

/// The ids one workload has: a user namespace's 65536, or as many of the
/// host's.
pub const SLICE: u32 = 65536;

/// Plan the process half of a spawn into `plan`: the environment (with
/// `HOME` when it has none), the search path, the working directory as the
/// child will see it, and the identity, among `ids`. INVALID for an entry
/// that is not `NAME=VALUE`, a relative cwd, one that could leave a
/// non-isolated rootfs, or the id 4294967295; NOT_FOUND for a user the root
/// does not have; TOO_BIG for a user database larger than [`USER_DB_MAX`];
/// DENIED for a uid, gid or group of [`SLICE`] or more, which no workload
/// has. The confinement's own refusals (`confine::plan_holding`): INVALID
/// for a capability number past the host's or a hardened process without
/// isolation or with an opt-out, DENIED for a capability the process will
/// not hold, UNKNOWN_OP for a hardened process where no filter can be built.
pub fn plan_process(plan: &mut SpawnPlan, p: &ProcessParams, ids: Ids) -> Result<(), i32> {
    use fluxor_abi::answer;
    let rootfs = plan
        .rootfs
        .as_ref()
        .map(|c| c.to_string_lossy().into_owned())
        .filter(|r| !r.is_empty());
    let root = rootfs.as_deref().unwrap_or("/");
    if (p.root_read_only || p.hardened) && !plan.isolate {
        return Err(answer::INVALID);
    }
    if plan.isolate != (ids == Ids::Namespace) {
        return Err(answer::INVALID);
    }
    plan.root_read_only = p.root_read_only;
    let resolved = resolve_user(&p.user, root)?;
    let mut c = resolved.cred.unwrap_or(Cred {
        uid: 0,
        gid: 0,
        groups: vec![0],
    });
    if p.groups.contains(&UNCHANGED_ID) {
        return Err(answer::INVALID);
    }
    if p.groups_strict {
        c.groups = vec![c.gid];
    }
    for g in &p.groups {
        if !c.groups.contains(g) {
            c.groups.push(*g);
        }
    }
    if c.uid >= SLICE || c.gid >= SLICE || c.groups.iter().any(|&g| g >= SLICE) {
        return Err(answer::DENIED);
    }
    // The confinement, for the uid the process ends up with: in a user
    // namespace of its own the process holds every capability there until
    // it confines itself; in the host's it holds what the provider holds.
    let (root_uid, held) = match ids {
        Ids::Namespace => (
            c.uid == 0,
            fluxor_host_lane::confine::held_in_own_namespace(),
        ),
        Ids::Slice { base } => {
            c.uid += base;
            c.gid += base;
            for g in &mut c.groups {
                *g += base;
            }
            (false, fluxor_host_lane::privilege::sets())
        }
    };
    let cred = Some(c);
    let mut envp = Vec::with_capacity(p.env.len() + 1);
    let mut path = None;
    let mut has_home = false;
    for e in &p.env {
        let Some((name, value)) = e.split_once('=') else {
            return Err(answer::INVALID);
        };
        if name.is_empty() {
            return Err(answer::INVALID);
        }
        if name == "PATH" {
            path = Some(value.to_string());
        }
        has_home |= name == "HOME";
        envp.push(CString::new(e.as_str()).map_err(|_| answer::INVALID)?);
    }
    if !has_home {
        envp.push(CString::new(format!("HOME={}", resolved.home)).map_err(|_| answer::INVALID)?);
    }
    let search = path.unwrap_or_else(|| DEFAULT_SEARCH_PATH.to_string());
    let cwd = if p.cwd.is_empty() {
        "/"
    } else {
        p.cwd.as_str()
    };
    if !cwd.starts_with('/') {
        return Err(answer::INVALID);
    }
    let mut cwd_dirs = Vec::new();
    let child_cwd = match (rootfs.as_deref(), plan.isolate) {
        // Pivoted: the path is the workload's own, created when missing.
        (Some(_), true) => {
            let mut acc = String::new();
            for seg in cwd.split('/').filter(|s| !s.is_empty()) {
                acc.push('/');
                acc.push_str(seg);
                cwd_dirs.push(CString::new(acc.clone()).map_err(|_| answer::INVALID)?);
            }
            cwd.to_string()
        }
        // Not pivoted: the rootfs is only a directory, so the path is
        // joined under it and may not climb out of it.
        (Some(r), false) => {
            if cwd.split('/').any(|s| s == "..") {
                return Err(answer::INVALID);
            }
            format!(
                "{}{}",
                r.trim_end_matches('/'),
                if cwd == "/" { "" } else { cwd }
            )
        }
        (None, _) => cwd.to_string(),
    };
    let confine = fluxor_host_lane::confine::plan_holding(
        &fluxor_host_lane::confine::Request {
            cap_add: p.cap_add,
            no_syscall_filter: p.no_syscall_filter,
            hardened: p.hardened,
        },
        root_uid,
        held,
    )?;
    plan.proc = ProcCtx {
        envp,
        search: Some(CString::new(search).map_err(|_| answer::INVALID)?),
        cwd: Some(CString::new(child_cwd).map_err(|_| answer::INVALID)?),
        cwd_dirs,
        cred,
        confine,
    };
    plan.envp_ptrs = plan.proc.envp_ptrs();
    Ok(())
}

/// A volume the workload sees at `dst` inside its root: the host path `src`
/// bind-mounted there (`workload` options entry `mount`/`bind`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolumeBind {
    pub src: String,
    pub dst: String,
    pub ro: bool,
}

/// A bind, ready for the child, which only issues system calls with it: the
/// mount point below the rootfs, and the source's tree.
pub struct PlannedBind {
    /// One step per component of the mount point below the rootfs: the
    /// directory holding it (`.` for the rootfs itself) and its name.
    pub(crate) steps: Vec<(CString, CString)>,
    /// The mount point, relative to the rootfs.
    pub(crate) target: CString,
    /// The source is not a directory: the mount point is a file.
    pub(crate) file: bool,
    /// An isolated workload's: the source cloned and mounted mapped through
    /// its user namespace in the provider's mount namespace, detached
    /// (`-1` until made).
    pub(crate) tree: i32,
}

/// The source root of the policy's `roots` that `path` lies beneath, and
/// the path beneath it (`.` for the root itself); `None` for a path beneath
/// none of them.
pub fn beneath<'a>(
    path: &str,
    roots: &'a [std::path::PathBuf],
) -> Option<(&'a std::path::Path, std::path::PathBuf)> {
    let p = std::path::Path::new(path);
    roots.iter().find_map(|r| {
        p.strip_prefix(r).ok().map(|rel| {
            let rel = if rel.as_os_str().is_empty() {
                std::path::PathBuf::from(".")
            } else {
                rel.to_path_buf()
            };
            (r.as_path(), rel)
        })
    })
}

/// Resolve `binds` against `rootfs`. Refuses (INVALID) a relative path, a `..`
/// segment, a mount point of `/`, or a bind without a rootfs to bind into — a
/// volume that would land somewhere other than inside the workload's own root
/// is not a volume — and (DENIED) a source beneath none of the policy's
/// source `roots`. The source is opened beneath its root through no symbolic
/// link at all, as the trees are made, so a source that cannot be fails here
/// with its errno: NOT_FOUND when it is missing, INVALID when a component is a
/// symbolic link.
pub fn plan_binds_in(
    rootfs: Option<&str>,
    binds: &[VolumeBind],
    roots: &[std::path::PathBuf],
) -> Result<Vec<PlannedBind>, i32> {
    use fluxor_abi::answer;
    use std::os::unix::ffi::OsStrExt;
    if binds.is_empty() {
        return Ok(Vec::new());
    }
    if rootfs.is_none_or(str::is_empty) {
        return Err(answer::INVALID);
    }
    let clean = |p: &str| p.starts_with('/') && !p.split('/').any(|s| s == "..");
    let cstr = |b: &[u8]| CString::new(b).map_err(|_| answer::INVALID);
    let mut out = Vec::new();
    for b in binds {
        let segs: Vec<&str> = b
            .dst
            .split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .collect();
        if !clean(&b.src) || !clean(&b.dst) || segs.is_empty() {
            return Err(answer::INVALID);
        }
        let Some((root, rel)) = beneath(&b.src, roots) else {
            return Err(answer::DENIED);
        };
        let src_beneath = Some((
            cstr(root.as_os_str().as_bytes())?,
            cstr(rel.as_os_str().as_bytes())?,
        ));
        let src = cstr(b.src.as_bytes())?;
        // SAFETY: NUL-terminated strings owned here.
        let fd = unsafe { open_bind_source(&src, src_beneath.as_ref()) };
        if fd < 0 {
            return Err(fluxor_host_lane::answer::answer_of(fd.saturating_neg()));
        }
        // SAFETY: a descriptor just opened, closed once read.
        let file = unsafe {
            let mut st: libc::stat = core::mem::zeroed();
            let ok = libc::fstat(fd, &mut st) == 0;
            libc::close(fd);
            if !ok {
                return Err(answer::FAILED);
            }
            st.st_mode & libc::S_IFMT != libc::S_IFDIR
        };
        let mut steps = Vec::with_capacity(segs.len());
        let mut parent = String::from(".");
        for s in &segs {
            steps.push((cstr(parent.as_bytes())?, cstr(s.as_bytes())?));
            parent.push('/');
            parent.push_str(s);
        }
        out.push(PlannedBind {
            steps,
            target: cstr(parent.as_bytes())?,
            file,
            tree: -1,
        });
    }
    Ok(out)
}

/// Open a bind's source as an `O_PATH` descriptor: below the mount root
/// through no symlink at all (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`),
/// elsewhere without following a symlink at the last component. Returns the
/// descriptor, or the host's errno negated (ENOENT; EINVAL for a symlink),
/// which the caller answers through `fluxor_host_lane::answer::answer_of`.
/// Async-signal-safe.
///
/// # Safety
/// The strings are NUL-terminated.
pub(crate) unsafe fn open_bind_source(
    src: &core::ffi::CStr,
    beneath: Option<&(CString, CString)>,
) -> i32 {
    let flags = libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let fd = match beneath {
        Some((root, rel)) => {
            let rfd = libc::open(
                root.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
            );
            if rfd < 0 {
                return -fluxor_host_lane::answer::last_host_errno();
            }
            let fd = openat2_raw(
                rfd,
                rel.as_ptr(),
                flags,
                libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS,
            );
            libc::close(rfd);
            fd
        }
        None => openat2_raw(
            libc::AT_FDCWD,
            src.as_ptr(),
            flags,
            libc::RESOLVE_NO_MAGICLINKS,
        ),
    };
    if fd == -libc::ELOOP {
        return -libc::EINVAL;
    }
    if fd < 0 {
        return fd;
    }
    // `O_PATH | O_NOFOLLOW` opens a symlink itself rather than failing.
    let mut st: libc::stat = core::mem::zeroed();
    if libc::fstat(fd, &mut st) == 0 && st.st_mode & libc::S_IFMT != libc::S_IFLNK {
        return fd;
    }
    libc::close(fd);
    -libc::EINVAL
}

/// Build the fork-safe plan from explicit spawn parameters. The caller (the
/// `workload` provider) supplies argv, an optional rootfs path, and the isolate
/// flag directly — this backend is a generic isolation primitive and does not
/// know any bundle/OCI on-disk format. cgroup limits arrive separately via the
/// `ResourceEnvelope` and are filled in by [`hp_spawn`].
pub fn build_plan(
    argv_tokens: &[&str],
    rootfs: Option<&str>,
    isolate: bool,
) -> Result<SpawnPlan, i32> {
    let mut argv: Vec<CString> = Vec::new();
    for tok in argv_tokens {
        argv.push(CString::new(*tok).map_err(|_| fluxor_abi::answer::INVALID)?);
    }
    if argv.is_empty() {
        return Err(fluxor_abi::answer::INVALID);
    }
    let mut argv_ptrs: Vec<*const libc::c_char> = argv.iter().map(|c| c.as_ptr()).collect();
    argv_ptrs.push(core::ptr::null());

    let rootfs = rootfs
        .filter(|p| !p.is_empty())
        .map(|p| CString::new(p).map_err(|_| fluxor_abi::answer::INVALID))
        .transpose()?;

    Ok(SpawnPlan {
        _argv: argv,
        argv_ptrs,
        rootfs,
        isolate,
        root_read_only: false,
        own_netns: false,
        binds: Vec::new(),
        mem_max: None,
        pids_max: None,
        cpu_max: None,
        proc: PROC_EMPTY,
        envp_ptrs: vec![core::ptr::null()],
        parent: 0,
        dev: DevPlan::for_memory(0),
        userns: -1,
        root_tree: -1,
    })
}

/// The cgroup.v2 interface-file writes for a sandbox's resource limits. Pure
/// (no I/O) so the limit→file mapping is unit-testable without root or a
/// cgroup mount. Only present limits produce a write.
pub fn cgroup_writes(plan: &SpawnPlan) -> Vec<(&'static str, &str)> {
    let mut w = Vec::new();
    if let Some(m) = plan.mem_max.as_deref() {
        w.push(("memory.max", m));
    }
    if let Some(p) = plan.pids_max.as_deref() {
        w.push(("pids.max", p));
    }
    if let Some(c) = plan.cpu_max.as_deref() {
        w.push(("cpu.max", c));
    }
    w
}

/// Portable header resource intents from the `workload` header (0 = unset).
/// Named for the intent, never the cgroup file — the mapping to cgroup.v2 lives
/// in `envelope_cgroup_values`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResourceEnvelope {
    /// Milli core-equivalents (500 = half a core). Maps to `cpu.max`.
    pub compute_milli: u32,
    /// Memory quota in bytes. Maps to `memory.max`.
    pub memory_bytes: u64,
    /// Max concurrent tasks. Maps to `pids.max`.
    pub max_tasks: u32,
}

impl ResourceEnvelope {
    /// No limits — every field 0. The `workload` provider always builds a real
    /// envelope from the spec header; this one is for direct callers.
    pub const UNSET: ResourceEnvelope = ResourceEnvelope {
        compute_milli: 0,
        memory_bytes: 0,
        max_tasks: 0,
    };
}

/// Map the portable envelope to cgroup.v2 interface-file values
/// `(memory.max, pids.max, cpu.max)`; `None` where the intent is unset. Pure so
/// the intent→file translation is unit-testable without root. `cpu.max` uses a
/// fixed 100 ms period: quota = compute_milli * period / 1000 = compute_milli *
/// 100, so 1000 milli (one core) → `"100000 100000"`.
pub fn envelope_cgroup_values(
    env: &ResourceEnvelope,
) -> (Option<String>, Option<String>, Option<String>) {
    let mem = (env.memory_bytes > 0).then(|| env.memory_bytes.to_string());
    let pids = (env.max_tasks > 0).then(|| env.max_tasks.to_string());
    let cpu = (env.compute_milli > 0).then(|| format!("{} 100000", env.compute_milli as u64 * 100));
    (mem, pids, cpu)
}
