// ============================================================================
// Linux host-process backend for the `workload` contract (class `workload`)
// ============================================================================
//
// The namespace/cgroup isolation MECHANISM behind the `workload` host-process
// backend — not a consumer-facing surface. The `workload` provider
// (`workload.rs`) admits and owner/lease-binds a workload, then drives the
// primitives here: `hp_spawn` (fork, unshare, `/` made private, the rootfs
// bound onto itself, `pivot_root`, a create/start barrier, and a
// non-blocking stdout/stderr drain), and `hp_start` / `hp_read` /
// `hp_signal` / `hp_wait` / `hp_destroy`. This backend is owner-agnostic; the
// owner↔handle↔slot mapping lives in the provider.
//
// Namespaces: an isolated sandbox unshares MOUNT, UTS, IPC and PID (and NET
// when asked) in the forked intermediate, whose own child — the container
// init — is PID 1 of the new pid namespace. A **null sandbox** (the caller's
// `isolate` param is false) unshares nothing but, when asked, the network
// domain — the unprivileged path; a namespaced spawn needs CAP_SYS_ADMIN, and
// one the host refuses fails CREATE with the kernel's errno. The mount work
// needs `open_tree`, `move_mount`, `fsopen`/`fsmount` and `mount_setattr`
// (Linux 5.12), a join needs `setns` on a pid descriptor (5.8): a kernel
// without them fails an isolated spawn rather than run it weaker.
//
// Confinement (`confine.rs`), for every process of every workload — the
// container, an EXEC, a TTY session — just before its exec: `no_new_privs`,
// the capability bounding set cut to the OCI defaults plus what the source
// adds, the effective/permitted/inheritable/ambient sets for the uid it runs
// as (with `PR_SET_KEEPCAPS` across the identity change), and last the
// default system-call filter, built before the fork. The source may add
// capabilities or skip the filter; the hardened posture takes neither.
//
// Lifetime: every sandbox has an intermediate (`hp_child`) between the
// runtime and the container init. It blocks the signals it waits on and
// takes them one at a time (`supervise`), so none is lost between two
// waits: its parent-death signal (`PR_SET_PDEATHSIG(SIGUSR1)`, acted on only
// once `getppid` is no longer the runtime's pid — so a dispatch thread
// ending is not the runtime ending — and checked once after the bind, since
// a parent gone before it would never send the signal) kills the init; a
// child ending is reaped; and a request from the runtime (`relay`, a queued
// real-time signal carrying the signal number) is delivered to the init's
// process group. SIGNAL and DESTROY go through it because it alone may reap
// the init: the pid it signals is always still the init's, alive or a
// zombie, never a process that took the pid since. The init binds itself to
// the intermediate (`SIGKILL`) through a lifeline pipe only the intermediate
// writes (its `getppid` reads 0 inside its pid namespace); its identity
// change clears that binding, so it binds again after it. Isolated, the
// init is PID 1 of its pid namespace and takes every process in it along.
// In a null sandbox the intermediate is a child subreaper: once the init
// has ended it kills and reaps every orphan of the workload until none is
// left (`kill_descendants`). Either way it exits with the init's own status
// (`relay_status`). An EXEC or TTY session of an isolated workload joins its
// namespaces through the init's pid descriptor and forks once more, so the
// process that execs is inside its pid namespace (`enter_pid_namespace`),
// and is bound to the runtime's dispatch thread.
//
// Network: when the source asks for a network namespace of its own
// (`SRC_OWN_NETWORK`), NEWNET joins the unshare set, and `lo` is brought up
// inside it before START releases the barrier ([`own_netns_ready`]); the
// workload's address is the node's net provider's to give it, through the
// `NETLINK_ROUTE` socket the runtime opens in that namespace
// (`host_lane::owner_facts`).
//
// Spawn inputs are EXPLICIT parameters, never an on-disk bundle/OCI format —
// this backend is a generic isolation primitive. `build_plan` takes:
//   argv     command + args (required, non-empty)
//   rootfs   container root to pivot into (optional)
//   isolate  unshare MOUNT|UTS|IPC|PID (needs CAP_SYS_ADMIN)
// and [`ProcessParams`] the process itself (`plan_process`):
//   env      the WHOLE environment, `NAME=VALUE` each. Nothing of the
//            runtime's own environment reaches a workload: the runtime holds
//            secrets in its (a node's seal key), and a workload is not it.
//            `HOME` is added when absent, as OCI runtimes do: the user's home
//            in the root's /etc/passwd, else `/`. A bare argv[0] is looked up
//            on the env's own `PATH` (or a default search path when it has
//            none — never the runtime's), in the root the process runs in
//   cwd      where it starts, absolute, in its own view of the filesystem
//            (`/` when empty); created inside an isolated rootfs, as an OCI
//            runtime creates a missing working directory
//   user     who it runs as, the OCI spelling: `uid[:gid]`, or a name (and
//            group) resolved in the root's /etc/passwd and /etc/group — the
//            only files this backend reads, and only the workload's own: each
//            is opened beneath the root (a symlink in it resolves inside the
//            root, never out to the host's) and read only when it is a
//            regular file. A name the root does not have refuses the spawn
//            (ENOENT); the id 4294967295 (the kernel's "unchanged") is EINVAL.
//            Applied in the child with setgroups/setresgid/setresuid before
//            exec. Changing the uid needs CAP_SETUID and changing the gid or
//            the groups CAP_SETGID: a runtime without them REFUSES (EACCES)
//            an identity it cannot assume rather than run the workload as
//            itself — the same fail-closed rule as `isolate`
//   groups   numeric supplementary groups added to the user's; `strict`
//            keeps only the primary and these (no /etc/group membership).
//            Without CAP_SETGID they run only when the runtime already holds
//            them (strict: exactly that set) — refused (EACCES) otherwise
//   root_read_only  with `isolate`: the root mount is made read-only in
//            the child LAST — after the volumes, the fresh /proc and the
//            working directory — that mount alone, so every volume keeps its
//            own access
//   cap_add, no_syscall_filter, hardened  the confinement (above): the
//            capabilities granted beyond the defaults, the filter skipped,
//            the hardened posture (isolated, neither of the two)
// An isolated sandbox with a rootfs is bound onto itself and made `nodev`
// throughout before anything is mounted into it, and gets a `/dev` of its
// own (`make_dev`): a sized memory filesystem holding the host's null,
// zero, full, random, urandom and tty bound in, a new devpts instance, a
// sized `/dev/shm`, and the standard links; then the volumes, and a
// `/proc` of its own (`mount_proc`) with the host's controls — sysctls, the
// SysRq trigger, irq, bus and fs settings — read-only and the host's memory,
// keyrings and timer internals masked, so a uid 0 in it changes nothing of
// the host's through `/proc`. Every mount is made detached and attached by
// descriptor; no host path is written to. Every place such a workload can
// write is `nodev` (its root, volumes, `/dev`, `/dev/shm`; `devpts` makes
// no node), so the default MKNOD capability makes no node that opens a
// device. An isolated sandbox without a rootfs shares the host's
// filesystem and `/proc`: it is isolated in its namespaces and cgroup only.
// Volumes ([`VolumeBind`], an isolated sandbox with a rootfs only) are bound
// in the child before the pivot, from descriptors: the source is opened
// without following a symlink at its last component (and below the mount
// root, `--mount-root`, where workloads write, through no symlink at
// all); the mount point is resolved inside the rootfs (`RESOLVE_IN_ROOT`, so
// an image's symlink can never point it at the host), each missing
// directory on its path made there — an image's symlink on the way is
// followed inside the root, and one naming a directory the root lacks
// fails the spawn; the tree is cloned (`open_tree`), made `nodev` and,
// when asked, read-only recursively (`mount_setattr`), and moved onto the
// mount point (`move_mount`). Every mount lands in the sandbox's own private
// mount namespace and goes with it.
// Descriptors: every pipe is created close-on-exec, and each child (the
// workload, an EXEC, a TTY session) closes everything but the handful it
// needs (stdio, the start barrier, the pid relay) before exec, so a workload
// starts holding only what it was granted — never a runtime listener, store
// file or device. Its stdin is the host's `/dev/null`, opened before the
// pivot. Each child also starts from default signal dispositions and an
// empty signal mask, whatever the runtime's are.
// cgroup.v2 limits come from the portable `ResourceEnvelope` (mapped in
// `hp_spawn`), not from any file. The orchestrator owns the mapping from its
// container/OCI world to these parameters.
//
// A library module (`fluxor::platform::linux::host_backend`); the `workload`
// provider in the sibling module composes it.

use crate::platform::linux::state_cell::{StateCell, StateGuard};
use std::ffi::CString;

// Terminal-state byte reported by `hp_wait`.
const HP_STATE_RUNNING: u8 = 0;
const HP_STATE_EXITED: u8 = 1;
const HP_STATE_SIGNALLED: u8 = 2;
// Live, not terminal: frozen via PAUSE.
const HP_STATE_PAUSED: u8 = 3;

/// The sandbox-index RANGE, not a table size. The table holds a sandbox
/// for every workload of the host-process backend, a finished one included
/// until it is destroyed: an orchestrator keeps a terminated workload's exit
/// status and logs for as long as the workload it belongs to exists. Each is
/// a workload with an owner of its own, so the table is sized at boot to the
/// plan's `sandboxes` ceiling, whose derived part is the owner table's
/// workload slots (`size_kernel_tables`): every workload owner has a sandbox
/// slot, and the reserve on top seats finished sandboxes, by default only as
/// far as this domain leaves room. What this bounds is what an index may be at all: the
/// workload provider's slot space below the graph backend's
/// (`workload::GRAPH_SLOT_BASE`). A plan past it is refused at boot naming
/// `sandboxes`. The target TOML's `[kernel] sandbox_range`.
pub const MAX_SANDBOXES: usize = crate::platform::chip::MAX_SANDBOXES;
const _: () = assert!(
    MAX_SANDBOXES >= crate::kernel::workload::owner::MAX_OWNERS,
    "the sandbox domain must seat every owner"
);

struct HpSlot {
    in_use: bool,
    /// The pid to waitpid for exit: the intermediate (`hp_child`), whose
    /// exit relays the container init's status.
    pid: i32,
    /// The container init's host pid: the intermediate's child (PID 1 in
    /// the new pid ns when isolated). Used while the init is known to be
    /// alive (its cgroup and network domain, before START); a signal goes
    /// through the intermediate (`relay`), which alone may reap the init and
    /// so alone knows the pid is still its.
    container_pid: i32,
    /// A pid descriptor of the init (isolated only, else -1): what an EXEC
    /// or a TTY session joins the namespaces of, so a join can never reach
    /// a process that took the init's pid after it ended.
    pidfd: i32,
    /// Write end of the start-barrier pipe; the init blocks reading the read
    /// end until `HP_START` writes here. -1 once started.
    start_w: i32,
    /// Read end of the merged stdout/stderr pipe.
    out_r: i32,
    started: bool,
    /// Cached exit once WAIT observed it (so repeat WAITs are stable).
    reaped: bool,
    /// Whether CREATE unshared namespaces — HP_EXEC setns-joins them only then.
    isolated: bool,
    /// Whether CREATE created a cgroup for this sandbox — DESTROY rmdir's it.
    cgrouped: bool,
    /// Whether the container was actually moved into that cgroup — the PAUSE
    /// gate. `cgrouped` alone is not enough: an unprivileged run can create
    /// the dir yet fail the `cgroup.procs` move (the cgroup2 common-ancestor
    /// rule), and freezing an EMPTY cgroup would report success while the
    /// workload kept running — a lying PAUSE.
    contained: bool,
    /// Frozen via PAUSE (`cgroup.freeze` = 1). Live, not terminal; WAIT
    /// reports [`HP_STATE_PAUSED`] while set and the child has not exited.
    paused: bool,
    exit_state: u8,
    exit_code: i32,
    /// What a process of this workload is — its environment, where it
    /// starts, who it runs as: the spawn's, so an EXEC or a TTY session runs
    /// as the workload does and never as the runtime.
    proc: ProcCtx,
}

const HP_EMPTY: HpSlot = HpSlot {
    in_use: false,
    pid: -1,
    container_pid: -1,
    pidfd: -1,
    start_w: -1,
    out_r: -1,
    started: false,
    reaped: false,
    isolated: false,
    cgrouped: false,
    contained: false,
    paused: false,
    exit_state: HP_STATE_RUNNING,
    exit_code: 0,
    proc: PROC_EMPTY,
};

type Sandboxes = crate::kernel::mem::table::Table<HpSlot, MAX_SANDBOXES>;

static LINUX_SANDBOXES: StateCell<Sandboxes> = StateCell::new(
    "LINUX_SANDBOXES",
    crate::boot_table!(MAX_SANDBOXES, HP_EMPTY),
);

/// One live sandbox slot, the table held for as long as it lives.
struct HpRef {
    slots: StateGuard<'static, Sandboxes>,
    idx: usize,
}

impl core::ops::Deref for HpRef {
    type Target = HpSlot;
    fn deref(&self) -> &HpSlot {
        &self.slots[self.idx]
    }
}

impl core::ops::DerefMut for HpRef {
    fn deref_mut(&mut self) -> &mut HpSlot {
        &mut self.slots[self.idx]
    }
}

/// Reserve the sandbox table's ceiling, `n` slots; slots are committed a
/// segment at a time as spawns need them.
///
/// # Safety
/// Graph-preparation context: no reference into the table is live.
pub unsafe fn size_sandboxes(n: usize) -> Result<(), crate::kernel::mem::table::TableError> {
    if n > MAX_SANDBOXES {
        return Err(crate::kernel::mem::table::TableError::Ceiling);
    }
    LINUX_SANDBOXES.lock().reserve(n)
}

/// Sandboxes the table may hold: its ceiling.
pub fn sandbox_capacity() -> usize {
    LINUX_SANDBOXES.lock().ceiling()
}

/// Sandboxes held, finished ones awaiting destroy included.
pub fn sandboxes_in_use() -> usize {
    LINUX_SANDBOXES.lock().iter().filter(|s| s.in_use).count()
}

/// The first free slot of `table`, committing another segment when every
/// committed one is taken. `None` past the ceiling, counted against `pool`.
fn free_slot<T, const N: usize>(
    table: &crate::kernel::mem::table::Table<T, N>,
    in_use: impl Fn(&T) -> bool,
    pool: u16,
) -> Option<usize> {
    if let Some(i) = table.iter().position(|s| !in_use(s)) {
        return Some(i);
    }
    let next = table.len();
    if table.grow(next + 1).is_err() {
        crate::kernel::sys::resource_ledger::deny(pool);
        return None;
    }
    Some(next)
}

/// The prepared, fork-safe spawn plan — everything the post-fork child needs,
/// built entirely in the parent (no allocation happens in the child).
pub struct SpawnPlan {
    /// Owns the CStrings that `argv_ptrs` points into — must outlive the fork.
    /// Never read by name; kept alive so the raw pointers stay valid.
    #[allow(dead_code, reason = "owns the CStrings argv_ptrs points into")]
    argv: Vec<CString>,
    argv_ptrs: Vec<*const libc::c_char>,
    rootfs: Option<CString>,
    isolate: bool,
    /// Make the root read-only, last, before the identity change.
    root_read_only: bool,
    /// Unshare NEWNET so the workload gets its own network domain
    /// (`SRC_OWN_NETWORK`).
    own_netns: bool,
    /// cgroup.v2 resource limits from the portable `ResourceEnvelope`, applied
    /// best-effort by the parent after the container pid is known. Verbatim
    /// interface-file values: bytes for `memory.max`, a count for `pids.max`,
    /// `"quota period"` for `cpu.max`. Absent → that controller is left
    /// unlimited.
    mem_max: Option<String>,
    pids_max: Option<String>,
    cpu_max: Option<String>,
    /// Bind mounts, resolved against the rootfs BEFORE the fork: the child
    /// only issues syscalls, it never allocates.
    binds: Vec<PlannedBind>,
    /// The process: its environment, cwd and credentials ([`plan_process`]).
    /// Empty until planned — a plan nobody gave an environment runs with
    /// none, never with the runtime's.
    proc: ProcCtx,
    /// `proc.envp` as the NULL-terminated pointer array execve takes.
    envp_ptrs: Vec<*const libc::c_char>,
    /// The runtime's pid, which the first child must still see as its
    /// parent once it has bound itself to it (`confine::bind_to_parent`).
    parent: i32,
    /// The workload's `/dev` (an isolated sandbox with a rootfs): its
    /// sizes as the `fsconfig` strings the child hands the kernel.
    dev: DevPlan,
}

/// A workload's own `/dev`, sized before the fork ([`DEV_SIZE`],
/// [`DEV_INODES`], and `/dev/shm` at [`DEV_SHM_DEFAULT`] or the memory quota
/// when that is smaller).
struct DevPlan {
    size: CString,
    inodes: CString,
    shm_size: CString,
}

impl DevPlan {
    fn for_memory(memory_bytes: u64) -> DevPlan {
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
    envp: Vec<CString>,
    /// Where a bare argv[0] is looked up: the env's `PATH`, else
    /// [`DEFAULT_SEARCH_PATH`]. None until planned.
    search: Option<CString>,
    /// Where the process starts, as the child sees the filesystem.
    cwd: Option<CString>,
    /// The directories to create, outermost first, when `cwd` is missing
    /// inside an isolated rootfs (the workload's own; never on the host).
    cwd_dirs: Vec<CString>,
    /// Who it runs as; None = the runtime's own identity.
    cred: Option<Cred>,
    /// Its capabilities, `no_new_privs` and system-call filter
    /// (`confine.rs`); a process nobody planned does not exec.
    confine: super::confine::Confine,
}

const PROC_EMPTY: ProcCtx = ProcCtx {
    envp: Vec::new(),
    search: None,
    cwd: None,
    cwd_dirs: Vec::new(),
    cred: None,
    confine: super::confine::Confine::UNPLANNED,
};

impl ProcCtx {
    /// The environment as the NULL-terminated array execve takes; it borrows
    /// `envp`, so it is valid while this context is.
    fn envp_ptrs(&self) -> Vec<*const libc::c_char> {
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

/// The supplementary groups this process holds now.
fn held_groups() -> Vec<u32> {
    // SAFETY: a size query, then a buffer of that size.
    unsafe {
        let n = libc::getgroups(0, core::ptr::null_mut());
        if n <= 0 {
            return Vec::new();
        }
        let mut v = vec![0 as libc::gid_t; n as usize];
        let got = libc::getgroups(n, v.as_mut_ptr());
        v.truncate(got.max(0) as usize);
        v
    }
}

/// Capability bits (`capabilities(7)`).
const CAP_SETGID: u32 = 6;
const CAP_SETUID: u32 = 7;
const CAP_SYS_ADMIN: u32 = 21;

/// Whether this process holds capability `bit` in its effective set.
fn holds_cap(bit: u32) -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("CapEff:"))
                .and_then(|v| u64::from_str_radix(v.trim(), 16).ok())
        })
        .is_some_and(|caps| caps & (1u64 << bit) != 0)
}

/// host_process `CAPS`: what this runtime realizes of the source. A
/// read-only root needs the mount privilege (it is realized only in an
/// isolated sandbox, which needs it too); groups need the privilege to set
/// them; a capability addition the privilege to shape a process's sets; the
/// system-call filter an architecture and kernel that have one.
pub fn hp_caps() -> u32 {
    use crate::abi::platform::linux::host_process::caps;
    let mut c = 0;
    if holds_cap(CAP_SYS_ADMIN) {
        c |= caps::ROOT_READ_ONLY;
    }
    if holds_cap(CAP_SETGID) {
        c |= caps::GROUPS | caps::GROUPS_STRICT;
    }
    if holds_cap(super::confine::cap::SETPCAP) {
        c |= caps::CAP_ADD;
    }
    if super::confine::filter_available() {
        c |= caps::SYSCALL_FILTER;
    }
    c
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
/// whole (`E2BIG`), never read in part: a cut drops every entry past it and
/// can shorten the member list it falls in, so `alice` reads as `ali`.
pub const USER_DB_MAX: u64 = 4 << 20;

/// The bytes of `rel` (`etc/passwd`, `etc/group`) in the workload's root,
/// resolved inside it: `openat2` with `RESOLVE_IN_ROOT`, so `..` and an
/// absolute symlink stop at the root and the host's own file is never read
/// for the workload's. Only a regular file is read (a FIFO would block, a
/// device has no user database). Empty when there is none; `E2BIG` when it
/// holds more than [`USER_DB_MAX`] bytes and `EIO` when it cannot be read to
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
        crate::warn!("[host_process] {root}/{what} cannot be read ({e}); user resolution refused");
        return Err(-e.raw_os_error().unwrap_or(libc::EIO));
    }
    if bytes.len() as u64 > USER_DB_MAX {
        crate::warn!(
            "[host_process] {root}/{what} is larger than {USER_DB_MAX} bytes; user resolution \
             refused rather than read in part"
        );
        return Err(crate::kernel::sys::errno::E2BIG);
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
        crate::warn!("[host_process] {root}/{what}: {skipped} line(s) that are not UTF-8 skipped");
    }
    lines
}

/// `openat2(dirfd, path, how)` with `flags` and `resolve`: the descriptor,
/// or the negative errno. The descriptor is always close-on-exec, whatever
/// `flags` says: nothing this runtime opens may reach a child it spawns.
/// Async-signal-safe (one system call on a stack `open_how`), so a forked
/// child may use it.
fn openat2_raw(dirfd: i32, path: *const libc::c_char, flags: i32, resolve: u64) -> i32 {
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
        // SAFETY: errno of the call just made.
        -unsafe { *libc::__errno_location() }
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
const UNCHANGED_ID: u32 = u32::MAX;

fn all_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// Resolve an OCI user string against `root` (the workload's root: its
/// rootfs, or `/` for a workload without one). `uid` alone takes the gid of
/// that uid's passwd entry, or 0 when it has none (as OCI runtimes do); a
/// name must be in the root's passwd (`root` is uid 0 even without one), a
/// group name in its group file (ENOENT otherwise); a malformed one is
/// EINVAL, and so is the id 4294967295, which the id-setting calls read as
/// "leave unchanged" (from the string or from the root's databases).
/// Supplementary groups are the primary plus every group the user's name is
/// a member of. An empty user is the runtime's own identity (`cred: None`),
/// its home looked up by the runtime's uid. A user database larger than
/// [`USER_DB_MAX`] is E2BIG and one that cannot be read is the read's errno:
/// no identity is resolved from part of one.
pub fn resolve_user(user: &str, root: &str) -> Result<ResolvedUser, i32> {
    use crate::kernel::sys::errno;
    let pw = passwd_entries(root)?;
    if user.is_empty() {
        // SAFETY: geteuid has no preconditions.
        let me = unsafe { libc::geteuid() };
        let home = pw
            .iter()
            .find(|e| e.1 == me)
            .map(|e| e.3.clone())
            .unwrap_or_else(|| "/".into());
        return Ok(ResolvedUser { cred: None, home });
    }
    let (u, g) = match user.split_once(':') {
        Some((u, g)) => (u, Some(g)),
        None => (user, None),
    };
    if u.is_empty() || g.is_some_and(str::is_empty) {
        return Err(errno::EINVAL);
    }
    let entry = if all_digits(u) {
        let uid: u32 = u.parse().map_err(|_| errno::EINVAL)?;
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
            None => return Err(errno::ENOENT),
        }
    };
    let groups_db = group_entries(root)?;
    let gid = match g {
        None => entry.2,
        Some(g) if all_digits(g) => g.parse().map_err(|_| errno::EINVAL)?,
        Some(g) => groups_db
            .iter()
            .find(|e| e.0 == g)
            .map(|e| e.1)
            .ok_or(errno::ENOENT)?,
    };
    if entry.1 == UNCHANGED_ID || gid == UNCHANGED_ID {
        return Err(errno::EINVAL);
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

/// Plan the process half of a spawn into `plan`: the environment (with
/// `HOME` when it has none), the search path, the working directory as the
/// child will see it, and the identity. EINVAL for an entry that is not
/// `NAME=VALUE`, a relative cwd, one that could leave a non-isolated rootfs,
/// or the id 4294967295; ENOENT for a user the root does not have; E2BIG for
/// a user database larger than [`USER_DB_MAX`]; EACCES for an identity the
/// runtime cannot assume — another uid without CAP_SETUID, another gid or
/// other groups without CAP_SETGID. The confinement's own refusals
/// (`confine::plan`): EINVAL for a capability number past the host's or a
/// hardened process without isolation or with an opt-out, EACCES for a
/// capability the runtime does not hold, ENOSYS for a hardened process
/// where no filter can be built, EPERM for one the runtime cannot cut the
/// bounding set of.
pub fn plan_process(plan: &mut SpawnPlan, p: &ProcessParams) -> Result<(), i32> {
    use crate::kernel::sys::errno;
    let rootfs = plan
        .rootfs
        .as_ref()
        .map(|c| c.to_string_lossy().into_owned())
        .filter(|r| !r.is_empty());
    let root = rootfs.as_deref().unwrap_or("/");
    if (p.root_read_only || p.hardened) && !plan.isolate {
        return Err(errno::EINVAL);
    }
    plan.root_read_only = p.root_read_only;
    let resolved = resolve_user(&p.user, root)?;
    let mut cred = resolved.cred;
    // SAFETY: the id getters have no preconditions.
    let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
    let explicit = !p.groups.is_empty() || p.groups_strict;
    if p.groups.contains(&UNCHANGED_ID) {
        return Err(errno::EINVAL);
    }
    if explicit {
        let mut c = cred.take().unwrap_or_else(|| Cred {
            uid: euid,
            gid: egid,
            groups: core::iter::once(egid).chain(held_groups()).collect(),
        });
        if p.groups_strict {
            c.groups = vec![c.gid];
        }
        for g in &p.groups {
            if !c.groups.contains(g) {
                c.groups.push(*g);
            }
        }
        cred = Some(c);
    }
    if let Some(c) = &cred {
        if c.uid != euid && !holds_cap(CAP_SETUID) {
            return Err(errno::EACCES);
        }
        if !holds_cap(CAP_SETGID) {
            // It cannot change its gid or its groups, so it runs as itself
            // or not at all: the gid must be its own and the groups it asks
            // for ones it already holds (strict: exactly those). Without any
            // asked for it keeps its own. A uid it could change with its
            // own groups kept would carry the runtime's groups: refused.
            let held: Vec<u32> = core::iter::once(egid).chain(held_groups()).collect();
            let ok = c.uid == euid
                && c.gid == egid
                && (!explicit
                    || if p.groups_strict {
                        held.iter().all(|g| c.groups.contains(g))
                            && c.groups.iter().all(|g| held.contains(g))
                    } else {
                        p.groups.iter().all(|g| held.contains(g))
                    });
            if !ok {
                return Err(errno::EACCES);
            }
            cred = None;
        }
    }
    let mut envp = Vec::with_capacity(p.env.len() + 1);
    let mut path = None;
    let mut has_home = false;
    for e in &p.env {
        let Some((name, value)) = e.split_once('=') else {
            return Err(errno::EINVAL);
        };
        if name.is_empty() {
            return Err(errno::EINVAL);
        }
        if name == "PATH" {
            path = Some(value.to_string());
        }
        has_home |= name == "HOME";
        envp.push(CString::new(e.as_str()).map_err(|_| errno::EINVAL)?);
    }
    if !has_home {
        envp.push(CString::new(format!("HOME={}", resolved.home)).map_err(|_| errno::EINVAL)?);
    }
    let search = path.unwrap_or_else(|| DEFAULT_SEARCH_PATH.to_string());
    let cwd = if p.cwd.is_empty() {
        "/"
    } else {
        p.cwd.as_str()
    };
    if !cwd.starts_with('/') {
        return Err(errno::EINVAL);
    }
    let mut cwd_dirs = Vec::new();
    let child_cwd = match (rootfs.as_deref(), plan.isolate) {
        // Pivoted: the path is the workload's own, created when missing.
        (Some(_), true) => {
            let mut acc = String::new();
            for seg in cwd.split('/').filter(|s| !s.is_empty()) {
                acc.push('/');
                acc.push_str(seg);
                cwd_dirs.push(CString::new(acc.clone()).map_err(|_| errno::EINVAL)?);
            }
            cwd.to_string()
        }
        // Not pivoted: the rootfs is only a directory, so the path is
        // joined under it and may not climb out of it.
        (Some(r), false) => {
            if cwd.split('/').any(|s| s == "..") {
                return Err(errno::EINVAL);
            }
            format!(
                "{}{}",
                r.trim_end_matches('/'),
                if cwd == "/" { "" } else { cwd }
            )
        }
        (None, _) => cwd.to_string(),
    };
    // The confinement, for the uid the process ends up with.
    let root = cred.as_ref().map_or(euid, |c| c.uid) == 0;
    let confine = super::confine::plan(
        &super::confine::Request {
            cap_add: p.cap_add,
            no_syscall_filter: p.no_syscall_filter,
            hardened: p.hardened,
        },
        root,
    )?;
    plan.proc = ProcCtx {
        envp,
        search: Some(CString::new(search).map_err(|_| errno::EINVAL)?),
        cwd: Some(CString::new(child_cwd).map_err(|_| errno::EINVAL)?),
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
/// source as the child opens it, and the mount point below the rootfs.
pub struct PlannedBind {
    /// The host path of the source.
    src: CString,
    /// Set when the source lies below the mount root: the root, and the path
    /// beneath it, resolved through no symlink at all (workloads write
    /// there, and could plant one).
    src_beneath: Option<(CString, CString)>,
    /// One step per component of the mount point below the rootfs: the
    /// directory holding it (`.` for the rootfs itself) and its name.
    steps: Vec<(CString, CString)>,
    /// The mount point, relative to the rootfs.
    target: CString,
    /// The source is not a directory: the mount point is a file.
    file: bool,
    ro: bool,
}

/// Resolve `binds` against `rootfs`, with the source policy of the mount
/// root the host-mount provider serves ([`plan_binds_in`]).
pub fn plan_binds(rootfs: Option<&str>, binds: &[VolumeBind]) -> Result<Vec<PlannedBind>, i32> {
    plan_binds_in(rootfs, binds, super::host_mount::mount_root())
}

/// Resolve `binds` against `rootfs`. Refuses (EINVAL) a relative path, a `..`
/// segment, a mount point of `/`, or a bind without a rootfs to bind into — a
/// volume that would land somewhere other than inside the workload's own root
/// is not a volume. The source is opened as the child will open it, so a
/// source the child would refuse fails here with its errno: ENOENT when it is
/// missing, EINVAL when its last component is a symlink or, below
/// `mount_root`, any component is.
pub fn plan_binds_in(
    rootfs: Option<&str>,
    binds: &[VolumeBind],
    mount_root: &std::path::Path,
) -> Result<Vec<PlannedBind>, i32> {
    use crate::kernel::sys::errno;
    use std::os::unix::ffi::OsStrExt;
    if binds.is_empty() {
        return Ok(Vec::new());
    }
    if rootfs.is_none_or(str::is_empty) {
        return Err(errno::EINVAL);
    }
    let clean = |p: &str| p.starts_with('/') && !p.split('/').any(|s| s == "..");
    let cstr = |b: &[u8]| CString::new(b).map_err(|_| errno::EINVAL);
    let mut out = Vec::new();
    for b in binds {
        let segs: Vec<&str> = b
            .dst
            .split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .collect();
        if !clean(&b.src) || !clean(&b.dst) || segs.is_empty() {
            return Err(errno::EINVAL);
        }
        let src_beneath = match std::path::Path::new(&b.src).strip_prefix(mount_root) {
            Ok(rel) if !mount_root.as_os_str().is_empty() => {
                let rel = rel.as_os_str().as_bytes();
                Some((
                    cstr(mount_root.as_os_str().as_bytes())?,
                    cstr(if rel.is_empty() { b"." } else { rel })?,
                ))
            }
            _ => None,
        };
        let src = cstr(b.src.as_bytes())?;
        // SAFETY: NUL-terminated strings owned here.
        let fd = unsafe { open_bind_source(&src, src_beneath.as_ref()) };
        if fd < 0 {
            return Err(fd);
        }
        // SAFETY: a descriptor just opened, closed once read.
        let file = unsafe {
            let mut st: libc::stat = core::mem::zeroed();
            let ok = libc::fstat(fd, &mut st) == 0;
            libc::close(fd);
            if !ok {
                return Err(errno::ERROR);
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
            src,
            src_beneath,
            steps,
            target: cstr(parent.as_bytes())?,
            file,
            ro: b.ro,
        });
    }
    Ok(out)
}

/// Open a bind's source as an `O_PATH` descriptor: below the mount root
/// through no symlink at all (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`),
/// elsewhere without following a symlink at the last component. Returns the
/// descriptor, or a negative errno (ENOENT; EINVAL for a symlink).
/// Async-signal-safe.
///
/// # Safety
/// The strings are NUL-terminated.
unsafe fn open_bind_source(src: &core::ffi::CStr, beneath: Option<&(CString, CString)>) -> i32 {
    use crate::kernel::sys::errno;
    let flags = libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let fd = match beneath {
        Some((root, rel)) => {
            let rfd = libc::open(
                root.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
            );
            if rfd < 0 {
                return -*libc::__errno_location();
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
        return errno::EINVAL;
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
    errno::EINVAL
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
        argv.push(CString::new(*tok).map_err(|_| crate::kernel::sys::errno::EINVAL)?);
    }
    if argv.is_empty() {
        return Err(crate::kernel::sys::errno::EINVAL);
    }
    let mut argv_ptrs: Vec<*const libc::c_char> = argv.iter().map(|c| c.as_ptr()).collect();
    argv_ptrs.push(core::ptr::null());

    let rootfs = rootfs
        .filter(|p| !p.is_empty())
        .map(|p| CString::new(p).map_err(|_| crate::kernel::sys::errno::EINVAL))
        .transpose()?;

    Ok(SpawnPlan {
        argv,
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
#[derive(Clone, Copy)]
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

/// The base cgroup directory under which per-sandbox cgroups are created:
/// `--cgroup-root` if given, else the runtime's own cgroup (from
/// `/proc/self/cgroup`) beneath the cgroup2 mount. None if it can't be resolved.
pub fn cgroup_base() -> Option<std::path::PathBuf> {
    if let Some(p) = &super::flags::get().cgroup_root {
        return Some(p.clone());
    }
    let content = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    // Unified hierarchy line: "0::/user.slice/...".
    let rel = content.lines().find_map(|l| l.strip_prefix("0::"))?;
    Some(std::path::PathBuf::from("/sys/fs/cgroup").join(rel.trim_start_matches('/')))
}

/// Best-effort: create the sandbox's cgroup, enable the controllers, write the
/// limits, and move the container into it. Returns `(created, contained)`:
/// `created` iff the cgroup dir was created (so DESTROY should rmdir it),
/// `contained` iff the container was actually moved into it (the freezer
/// gate — see `HpSlot::contained`). NEVER fatal — a container runs
/// unlimited if the cgroup fs is unavailable/undelegated (every step ignores
/// its error). Enforcement therefore depends on the runtime's cgroup being
/// delegated with the cpu/memory/pids controllers available.
fn hp_apply_cgroup(idx: usize, container_pid: i32, plan: &SpawnPlan) -> (bool, bool) {
    let writes = cgroup_writes(plan);
    if writes.is_empty() {
        return (false, false);
    }
    let Some(base) = cgroup_base() else {
        return (false, false);
    };
    // Make the controllers available to child cgroups. Enable each ONE AT A
    // TIME: a single `"+memory +pids +cpu"` write is rejected atomically when
    // any one controller is unavailable (e.g. the memory controller is off by
    // default on Raspberry Pi OS), which would silently drop the cpu/pids
    // limits too. Per-controller writes degrade gracefully — an unavailable
    // controller's limit is skipped, the others still apply. (Best-effort;
    // also fails with EBUSY on an internal-process parent.)
    let subtree = base.join("cgroup.subtree_control");
    for ctl in ["+memory", "+pids", "+cpu"] {
        let _ = std::fs::write(&subtree, ctl.as_bytes());
    }
    let dir = base.join(format!("fluxor.hostproc.{idx}"));
    if std::fs::create_dir_all(&dir).is_err() {
        return (false, false);
    }
    for (file, value) in writes {
        let _ = std::fs::write(dir.join(file), value.as_bytes());
    }
    // Move the container into the cgroup (host pid; cgroups are orthogonal to
    // the pid namespace). This is the step an unprivileged run typically
    // fails (cgroup2 requires write access on the source/destination COMMON
    // ANCESTOR's cgroup.procs) — track it so PAUSE never freezes an empty
    // cgroup.
    let procs = dir.join("cgroup.procs");
    let pid_bytes = container_pid.to_string();
    let mut contained = std::fs::write(&procs, pid_bytes.as_bytes()).is_ok();
    if !contained {
        // Under a THREADED ROOT base (one of its children was made threaded),
        // a fresh child is "domain invalid" and refuses processes (EOPNOTSUPP).
        // Switching the child to threaded makes it a valid member; threaded
        // cgroups still freeze (cgroup.freeze is core surface), only domain
        // controllers (memory) stop applying — consistent with best-effort.
        if std::fs::write(dir.join("cgroup.type"), b"threaded").is_ok() {
            contained = std::fs::write(&procs, pid_bytes.as_bytes()).is_ok();
        }
    }
    (true, contained)
}

/// Write a sandbox cgroup's `cgroup.freeze` ("1" freeze / "0" thaw). True on
/// success. The freezer is core cgroup2 surface (present on every v2 cgroup
/// since Linux 5.2), not a controller — no subtree_control dance needed.
fn hp_freeze_write(idx: usize, freeze: bool) -> bool {
    let Some(base) = cgroup_base() else {
        return false;
    };
    std::fs::write(
        base.join(format!("fluxor.hostproc.{idx}"))
            .join("cgroup.freeze"),
        if freeze { b"1".as_slice() } else { b"0" },
    )
    .is_ok()
}

/// Remove a sandbox's cgroup (once the container has exited so cgroup.procs is
/// empty and rmdir can succeed). Best-effort.
fn hp_remove_cgroup(idx: usize) {
    if let Some(base) = cgroup_base() {
        let _ = std::fs::remove_dir(base.join(format!("fluxor.hostproc.{idx}")));
    }
}

/// Write `-errno` (the calling child's last error) up the pid relay, so the
/// parent answers CREATE with it, then exit with `code`. Async-signal-safe.
unsafe fn relay_errno_and_exit(pid_w: i32, code: i32) -> ! {
    let e = -*libc::__errno_location();
    let b = e.to_ne_bytes();
    libc::write(pid_w, b.as_ptr() as *const libc::c_void, 4);
    libc::_exit(code);
}

/// The intermediate child — runs after the provider's fork. MUST be
/// async-signal-safe: only libc calls against pointers prepared in the parent,
/// no allocation. It takes the workload's namespaces (an isolated sandbox:
/// MOUNT, UTS, IPC and PID — NEWPID affects its children, so the init it
/// forks is PID 1 in the new pid ns; a null sandbox: the network domain
/// alone when the spec asks for one), forks the container init, relays the
/// init's host pid up `pid_w`, delivers the signals the runtime asks it to
/// ([`relay`]), and exits with the init's status exactly as its own
/// ([`relay_status`]). A namespace the host refuses is relayed up `pid_w` as
/// `-errno`, and CREATE answers it; any later failure `_exit`s a distinct
/// code so the parent's WAIT surfaces it.
///
/// Parent death: this child is bound to the runtime process (see
/// [`watch_runtime`]) and the init to this child, so a runtime that dies
/// takes every workload with it. Isolated, the init is PID 1 of its pid
/// namespace, and its death ends every process in it. In a null sandbox
/// this child is a child subreaper: every process the workload starts that
/// is orphaned is reparented to it, so when the init ends — by itself, by
/// SIGNAL or DESTROY, or because the runtime died — it kills and reaps every
/// one that is left ([`kill_descendants`]) before it exits.
unsafe fn hp_child(plan: &SpawnPlan, start_r: i32, out_w: i32, pid_w: i32) -> ! {
    watch_runtime(plan.parent);
    // Everything the runtime holds goes, but what this child needs: stdio
    // (replaced below), the barrier, the out pipe and the pid relay.
    close_all_but(&[
        libc::STDIN_FILENO,
        libc::STDOUT_FILENO,
        libc::STDERR_FILENO,
        start_r,
        out_w,
        pid_w,
    ]);
    // The intermediate lives exactly as long as the container init, whose
    // status it relays: a stop request meant for the runtime (a terminal's
    // Ctrl-C reaches its whole process group) is not one for it.
    for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT] {
        libc::signal(sig, libc::SIG_IGN);
    }
    if plan.isolate {
        // Isolated sandbox (privileged). Unshare PID + MOUNT|UTS|IPC (+ NET
        // when the spec asks for an own network domain). NEWPID takes effect
        // for our children, so the grandchild we fork becomes PID 1 in the
        // new pid namespace; MOUNT|UTS|IPC (and the netns) apply to us and
        // are inherited by it.
        let mut ns_mask =
            libc::CLONE_NEWPID | libc::CLONE_NEWNS | libc::CLONE_NEWUTS | libc::CLONE_NEWIPC;
        if plan.own_netns {
            ns_mask |= libc::CLONE_NEWNET;
        }
        if libc::unshare(ns_mask) != 0 {
            relay_errno_and_exit(pid_w, 125);
        }
    } else {
        // Null sandbox. Own-netns is orthogonal to isolate: unshare just the
        // network domain when the spec asks. Orphans of the workload come
        // to this process, which ends them with the init.
        if plan.own_netns && libc::unshare(libc::CLONE_NEWNET) != 0 {
            relay_errno_and_exit(pid_w, 121);
        }
        if libc::prctl(
            libc::PR_SET_CHILD_SUBREAPER,
            1 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        ) != 0
        {
            relay_errno_and_exit(pid_w, 120);
        }
    }
    // The init's lifeline: this process holds the only write end, so its
    // end of file is this process gone (the init's `getppid` reads 0 from
    // inside its pid namespace, whatever its parent).
    let mut life = [0i32; 2];
    if libc::pipe2(life.as_mut_ptr(), libc::O_CLOEXEC) != 0 {
        relay_errno_and_exit(pid_w, 120);
    }
    let init = libc::fork();
    if init < 0 {
        relay_errno_and_exit(pid_w, 120);
    }
    if init == 0 {
        // Grandchild = container init (PID 1 when isolated). It does the
        // mount surgery (so /proc reflects the new pid namespace) and execs.
        libc::close(life[1]);
        super::confine::bind_to_parent_by(life[0]);
        libc::close(pid_w);
        hp_container_body(plan, start_r, out_w, life[0]);
    }
    libc::close(life[0]);
    // Intermediate: relay the container init's host pid up to the provider, then
    // relay its exit status as our own.
    let pb = init.to_ne_bytes();
    libc::write(pid_w, pb.as_ptr() as *const libc::c_void, 4);
    libc::close(pid_w);
    libc::close(start_r); // the grandchild holds its own copy for the barrier
    libc::close(out_w); // only the grandchild should hold the stdout write end
    let status = supervise(plan.parent, init);
    if !plan.isolate {
        kill_descendants();
    }
    relay_status(status);
}

/// The signals an intermediate takes synchronously ([`supervise`]): a child
/// ended, the runtime's parent-death signal, and the runtime's request to
/// signal the init ([`relay`]). Async-signal-safe.
unsafe fn intermediate_signals() -> libc::sigset_t {
    let mut set: libc::sigset_t = core::mem::zeroed();
    libc::sigemptyset(&mut set);
    libc::sigaddset(&mut set, libc::SIGCHLD);
    libc::sigaddset(&mut set, libc::SIGUSR1);
    libc::sigaddset(&mut set, relay_signal());
    set
}

/// The signal that carries the runtime's request to an intermediate: the
/// first real-time signal, queued, so no request is merged with another.
fn relay_signal() -> libc::c_int {
    libc::SIGRTMIN()
}

/// Bind the intermediate to the runtime process `parent`. The signals of
/// [`intermediate_signals`] are blocked first, so each one stays pending
/// until [`supervise`] takes it, whenever it comes; then the parent-death
/// signal is `SIGUSR1`, and the parent is checked once, since a runtime gone
/// before the binding was made would never send it (this child then exits at
/// once). The signal also comes when merely the thread that forked this
/// child exits and it is handed to another thread of the runtime, so
/// [`supervise`] acts on it only when the parent is no longer `parent`: a
/// thread's end alone ends no workload; the runtime's end does.
/// Async-signal-safe.
unsafe fn watch_runtime(parent: i32) {
    let set = intermediate_signals();
    libc::sigprocmask(libc::SIG_BLOCK, &set, core::ptr::null_mut());
    // A child that ends must stay waitable whatever the runtime's own
    // disposition: an ignored SIGCHLD reaps children unseen.
    libc::signal(libc::SIGCHLD, libc::SIG_DFL);
    if libc::prctl(
        libc::PR_SET_PDEATHSIG,
        libc::SIGUSR1 as libc::c_ulong,
        0 as libc::c_ulong,
        0 as libc::c_ulong,
        0 as libc::c_ulong,
    ) != 0
        || libc::getppid() != parent
    {
        libc::_exit(110);
    }
}

/// Wait for the init to end, taking the intermediate's signals one at a
/// time: every child that has ended is reaped (in a null sandbox, orphans of
/// the workload); the runtime's end kills the init; a request from the
/// runtime is delivered to the init's process group ([`signal_init`]).
/// Returns the init's wait status. Every request is handled before the init
/// is reaped, so the pid it is delivered to is still the init's — alive, or
/// a zombie only this process can reap. Async-signal-safe.
unsafe fn supervise(parent: i32, init: i32) -> libc::c_int {
    let set = intermediate_signals();
    let relay = relay_signal();
    loop {
        let mut st: libc::c_int = 0;
        let r = libc::waitpid(-1, &mut st, libc::WNOHANG);
        if r == init {
            return st;
        }
        if r > 0 {
            continue; // an orphan of the workload, reaped
        }
        if r < 0 && *libc::__errno_location() != libc::EINTR {
            libc::_exit(119);
        }
        // Nothing has ended: wait for the next signal.
        let mut info: libc::siginfo_t = core::mem::zeroed();
        let sig = libc::sigwaitinfo(&set, &mut info);
        if sig == libc::SIGUSR1 && libc::getppid() != parent {
            libc::kill(init, libc::SIGKILL);
        } else if sig == relay && info.si_pid() == parent {
            signal_init(init, info.si_value().sival_ptr as usize as libc::c_int);
        }
    }
}

/// Deliver `signo` to the init's process group — the container body makes
/// the init a group leader (`setpgid(0, 0)`) before it execs, so its
/// children hear the signal too — or to the init alone while that group
/// does not exist yet. A number that is no signal is ignored.
/// Async-signal-safe.
unsafe fn signal_init(init: i32, signo: libc::c_int) {
    if !(1..=64).contains(&signo) {
        return;
    }
    if libc::kill(-init, signo) != 0 && *libc::__errno_location() == libc::ESRCH {
        libc::kill(init, signo);
    }
}

/// Ask the intermediate `pid` — a child of this process not yet reaped, so
/// the pid is still its — to deliver `signo` to its workload's init
/// ([`supervise`]). False when the request could not be queued.
///
/// # Safety
/// `pid` is an unreaped child of this process.
unsafe fn relay(pid: i32, signo: i32) -> bool {
    let value = libc::sigval {
        sival_ptr: signo as usize as *mut libc::c_void,
    };
    libc::sigqueue(pid, relay_signal(), value) == 0
}

/// Exit with `status` as the child it came from did: its exit code, or the
/// same terminating signal (raised on this process with its default action,
/// no core dumped), so a waiter reads one status whichever process it
/// waits for. Async-signal-safe.
unsafe fn relay_status(status: libc::c_int) -> ! {
    if libc::WIFEXITED(status) {
        libc::_exit(libc::WEXITSTATUS(status));
    }
    if libc::WIFSIGNALED(status) {
        let sig = libc::WTERMSIG(status);
        let none = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        libc::setrlimit(libc::RLIMIT_CORE, &none);
        libc::prctl(
            libc::PR_SET_DUMPABLE,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        );
        libc::signal(sig, libc::SIG_DFL);
        let mut set: libc::sigset_t = core::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, sig);
        libc::sigprocmask(libc::SIG_UNBLOCK, &set, core::ptr::null_mut());
        libc::kill(libc::getpid(), sig);
        libc::_exit(128 + sig);
    }
    libc::_exit(118);
}

/// Kill and reap every child of this process (a child subreaper) until it
/// has none: each round kills every child it has now ([`kill_children`]) and
/// reaps one, and a killed child's own children are reparented here for the
/// next round, so the whole tree goes whatever its process groups and
/// sessions. A pid killed is always one this process has not reaped, so it
/// is never a stranger's. Allocation-free. Async-signal-safe.
unsafe fn kill_descendants() {
    loop {
        kill_children();
        let mut st: libc::c_int = 0;
        let r = libc::waitpid(-1, &mut st, 0);
        if r < 0 && *libc::__errno_location() == libc::ECHILD {
            return;
        }
    }
}

/// `SIGKILL` every child of this process: those
/// `/proc/thread-self/children` names, or, on a kernel without that file
/// (`CONFIG_PROC_CHILDREN`), every process whose `/proc/<pid>/stat` names
/// this one its parent. Allocation-free. Async-signal-safe.
unsafe fn kill_children() {
    let fd = libc::open(
        c"/proc/thread-self/children".as_ptr(),
        libc::O_RDONLY | libc::O_CLOEXEC,
    );
    if fd < 0 {
        kill_children_by_scan();
        return;
    }
    let mut buf = [0u8; 512];
    let mut pid: i32 = 0;
    loop {
        let n = libc::read(fd, buf.as_mut_ptr().cast(), buf.len());
        if n <= 0 {
            break;
        }
        for &c in &buf[..n as usize] {
            if c.is_ascii_digit() {
                pid = pid.saturating_mul(10).saturating_add(i32::from(c - b'0'));
            } else {
                if pid > 0 {
                    libc::kill(pid, libc::SIGKILL);
                }
                pid = 0;
            }
        }
    }
    if pid > 0 {
        libc::kill(pid, libc::SIGKILL);
    }
    libc::close(fd);
}

/// [`kill_children`] by a walk of `/proc`: each numeric entry's `stat`
/// read, its parent (the field after the parenthesised command) compared
/// with this process. Allocation-free. Async-signal-safe.
unsafe fn kill_children_by_scan() {
    let me = libc::getpid();
    let dir = libc::open(
        c"/proc".as_ptr(),
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
    );
    if dir < 0 {
        return;
    }
    let mut ents = [0u8; 4096];
    loop {
        let n = libc::syscall(libc::SYS_getdents64, dir, ents.as_mut_ptr(), ents.len());
        if n <= 0 {
            break;
        }
        let mut off = 0usize;
        while off + 19 < n as usize {
            // `linux_dirent64`: ino:u64, off:i64, reclen:u16, type:u8, name.
            let reclen = u16::from_ne_bytes([ents[off + 16], ents[off + 17]]) as usize;
            if reclen == 0 {
                break;
            }
            let name = &ents[off + 19..off + reclen];
            let len = name.iter().position(|&b| b == 0).unwrap_or(name.len());
            let pid = decimal(&name[..len]);
            if pid > 0 && parent_in_stat(dir, &name[..len]) == me {
                libc::kill(pid, libc::SIGKILL);
            }
            off += reclen;
        }
    }
    libc::close(dir);
}

/// The parent pid in `/proc/<name>/stat`, read through the `/proc`
/// directory `proc`; 0 when it cannot be read. Async-signal-safe.
unsafe fn parent_in_stat(proc: i32, name: &[u8]) -> i32 {
    let mut path = [0u8; 32];
    if name.len() + 6 > path.len() {
        return 0;
    }
    path[..name.len()].copy_from_slice(name);
    path[name.len()..name.len() + 5].copy_from_slice(b"/stat");
    let fd = libc::openat(proc, path.as_ptr().cast(), libc::O_RDONLY | libc::O_CLOEXEC);
    if fd < 0 {
        return 0;
    }
    let mut buf = [0u8; 512];
    let n = libc::read(fd, buf.as_mut_ptr().cast(), buf.len());
    libc::close(fd);
    if n <= 0 {
        return 0;
    }
    let text = &buf[..n as usize];
    // `pid (comm) state ppid …`: the command may itself hold `)`.
    let Some(close) = text.iter().rposition(|&b| b == b')') else {
        return 0;
    };
    let mut fields = text[close + 1..]
        .split(|&b| b == b' ')
        .filter(|f| !f.is_empty());
    let _state = fields.next();
    decimal(fields.next().unwrap_or(&[]))
}

/// `b` as a decimal pid; 0 when it is empty or holds anything but digits.
/// Async-signal-safe.
fn decimal(b: &[u8]) -> i32 {
    let mut n: i32 = 0;
    for &c in b {
        if !c.is_ascii_digit() {
            return 0;
        }
        n = n.saturating_mul(10).saturating_add(i32::from(c - b'0'));
    }
    n
}

/// In a child that joined an isolated workload's namespaces (an EXEC, a
/// TTY session): fork once more, so the process that execs is inside the
/// workload's pid namespace — joining one places only a process's children
/// there. This process keeps nothing open but the inner one's lifeline,
/// waits for it, and exits with its status exactly ([`relay_status`]); it
/// returns only in the inner one, with the lifeline's read end, which binds
/// it to this one ([`super::confine::bind_to_parent_by`]). Async-signal-safe.
unsafe fn enter_pid_namespace() -> i32 {
    let mut life = [0i32; 2];
    if libc::pipe2(life.as_mut_ptr(), libc::O_CLOEXEC) != 0 {
        libc::_exit(125);
    }
    let inner = libc::fork();
    if inner < 0 {
        libc::_exit(125);
    }
    if inner == 0 {
        libc::close(life[1]);
        super::confine::bind_to_parent_by(life[0]);
        return life[0];
    }
    libc::close(life[0]);
    close_all_but(&[life[1]]);
    for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT] {
        libc::signal(sig, libc::SIG_IGN);
    }
    let mut status: libc::c_int = 0;
    loop {
        let r = libc::waitpid(inner, &mut status, 0);
        if r == inner {
            break;
        }
        if r < 0 && *libc::__errno_location() == libc::EINTR {
            continue;
        }
        libc::_exit(119);
    }
    relay_status(status);
}

/// Every signal back to its default disposition and none blocked: a child
/// starts from what a fresh process has, not from the runtime's state (it
/// ignores SIGPIPE, and an ignored signal stays ignored across exec).
/// Async-signal-safe.
unsafe fn reset_signals() {
    let mut sa: libc::sigaction = core::mem::zeroed();
    sa.sa_sigaction = libc::SIG_DFL;
    libc::sigemptyset(&mut sa.sa_mask);
    // Linux numbers signals 1..=64 (SIGKILL and SIGSTOP refuse; harmless).
    for sig in 1..=64 {
        libc::sigaction(sig, &sa, core::ptr::null_mut());
    }
    let mut none: libc::sigset_t = core::mem::zeroed();
    libc::sigemptyset(&mut none);
    libc::sigprocmask(libc::SIG_SETMASK, &none, core::ptr::null_mut());
}

/// Point stdin at the host's `/dev/null` and stdout and stderr at `out_w`
/// (closed after). False when `/dev/null` cannot be opened: the child must
/// then not run, since its stdin would still be the runtime's.
/// Async-signal-safe.
unsafe fn wire_stdio(out_w: i32) -> bool {
    let nfd = libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
    if nfd < 0 || libc::dup2(nfd, libc::STDIN_FILENO) < 0 {
        return false;
    }
    if nfd > 2 {
        libc::close(nfd);
    }
    if libc::dup2(out_w, libc::STDOUT_FILENO) < 0 || libc::dup2(out_w, libc::STDERR_FILENO) < 0 {
        return false;
    }
    if out_w > 2 {
        libc::close(out_w);
    }
    true
}

/// The container-process body — stdio, mounts (isolated), the create/start
/// barrier, the working directory, the confinement and the identity, then
/// exec. Runs as the container init (grandchild) in an isolated sandbox, or
/// as the direct child in a null sandbox; its namespaces are already
/// unshared by the caller in the isolated case. `lifeline` is the init's
/// read end of its parent's lifeline (`hp_child`).
unsafe fn hp_container_body(plan: &SpawnPlan, start_r: i32, out_w: i32, lifeline: i32) -> ! {
    // Become a process-group leader so SIGNAL/DESTROY can deliver to the
    // whole group (`kill(-pgid)`) and children of the container init hear a
    // SIGTERM too. Fork inherits the parent's pgid, so the double-fork alone
    // does not make one. No controlling terminal to detach here (stdio is the
    // out pipe), so setpgid suffices; the TTY session path does its own
    // setsid.
    libc::setpgid(0, 0);
    reset_signals();
    // stdio first, while `/dev/null` is still the host's: a rootfs need not
    // have one, and one it has is the image's.
    if !wire_stdio(out_w) {
        libc::_exit(113);
    }
    if plan.isolate {
        // Make `/` a private recursive mount so our mount changes don't
        // propagate to the host — the first step, before any mount.
        let slash = c"/".as_ptr();
        let none = c"none".as_ptr();
        if libc::mount(
            none,
            slash,
            core::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            core::ptr::null(),
        ) != 0
        {
            libc::_exit(124);
        }
        if let Some(rootfs) = plan.rootfs.as_ref() {
            // The host's device nodes, before the pivot leaves its `/dev`
            // behind; then the root bound onto itself and made `nodev`
            // throughout, so no node the workload makes in its root or a
            // volume opens a device; then its own `/dev`, and the volumes
            // (which may land in it). The mount namespace is already
            // private, so none of this propagates back to the host.
            let mut devs = [-1i32; DEV_NODES.len()];
            if !clone_host_devices(&mut devs) {
                libc::_exit(112);
            }
            if !bind_root(rootfs) {
                libc::_exit(123);
            }
            let rfd = libc::open(
                rootfs.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
            );
            if rfd < 0 || !make_dev(rfd, &devs, &plan.dev) {
                libc::_exit(112);
            }
            for d in devs {
                if d >= 0 {
                    libc::close(d);
                }
            }
            if !bind_volumes(rfd, &plan.binds) {
                libc::_exit(121);
            }
            // A fresh /proc — mounted by the init, so it shows the new pid
            // namespace with the init as PID 1 — with the host's controls in
            // it read-only or masked.
            if !mount_proc(rfd) {
                libc::_exit(117);
            }
            libc::close(rfd);
            if hp_pivot_into(rootfs.as_ptr()) != 0 {
                libc::_exit(123);
            }
        }
    }
    // A null sandbox with a rootfs is not rooted in it (no mount namespace to
    // pivot in): it only STARTS there — `proc.cwd` is joined under it.

    // The create/start barrier: block until HP_START releases us.
    let mut b = [0u8; 1];
    loop {
        let n = libc::read(start_r, b.as_mut_ptr() as *mut libc::c_void, 1);
        if n == 1 {
            break;
        }
        if n < 0 && *libc::__errno_location() == libc::EINTR {
            continue;
        }
        // Parent closed the pipe without releasing (create aborted) → exit.
        libc::_exit(122);
    }
    libc::close(start_r);

    // Where it starts: missing inside an isolated rootfs, it is created
    // there (the workload's own filesystem) and entered again.
    let cwd = plan.proc.cwd.as_ref().map_or(c"/".as_ptr(), |c| c.as_ptr());
    if libc::chdir(cwd) != 0 {
        for d in &plan.proc.cwd_dirs {
            libc::mkdir(d.as_ptr(), 0o755);
        }
        if libc::chdir(cwd) != 0 {
            libc::_exit(116);
        }
    }
    // The root read-only, after everything that writes to it (the volume
    // mount points, /proc, the working directory) and before the identity
    // change takes the privilege.
    if plan.root_read_only && !set_mount_attr(c"/", libc::MOUNT_ATTR_RDONLY, false) {
        libc::_exit(114);
    }
    // Who it runs as and what it may do, last: the mounts and the cwd above
    // may need the runtime's privilege. The identity change clears the
    // parent-death binding, so it is made again after it.
    if !plan.proc.confine.enter() {
        libc::_exit(111);
    }
    if let Some(c) = plan.proc.cred.as_ref() {
        if !apply_cred(c) {
            libc::_exit(115);
        }
    }
    super::confine::bind_to_parent_by(lifeline);
    if !plan.proc.confine.settle() {
        libc::_exit(111);
    }
    exec_with(&plan.argv_ptrs, &plan.envp_ptrs, &plan.proc);
}

/// `RESOLVE_*` for a path inside a workload's rootfs: `..` and absolute
/// symlinks stop at the root, and no `/proc` magic link leads out of it.
const IN_ROOT: u64 = libc::RESOLVE_IN_ROOT | libc::RESOLVE_NO_MAGICLINKS;

/// `move_mount(2)` flags (`<linux/mount.h>`): the source and the target are
/// the descriptors themselves.
const MOVE_MOUNT_F_EMPTY_PATH: libc::c_uint = 0x0000_0004;
const MOVE_MOUNT_T_EMPTY_PATH: libc::c_uint = 0x0000_0040;

/// Bind every planned volume into the rootfs `rfd` (see the module
/// header). False on the first one that cannot be bound. Async-signal-safe.
unsafe fn bind_volumes(rfd: i32, binds: &[PlannedBind]) -> bool {
    binds.iter().all(|b| bind_volume(rfd, b))
}

/// The device nodes of a workload's `/dev`, bound from the host's (the OCI
/// default devices).
const DEV_NODES: [&core::ffi::CStr; 6] = [c"null", c"zero", c"full", c"random", c"urandom", c"tty"];
/// The same nodes on the host.
const DEV_HOST: [&core::ffi::CStr; 6] = [
    c"/dev/null",
    c"/dev/zero",
    c"/dev/full",
    c"/dev/random",
    c"/dev/urandom",
    c"/dev/tty",
];
/// The links of a workload's `/dev`: name, target.
const DEV_LINKS: [(&core::ffi::CStr, &core::ffi::CStr); 5] = [
    (c"fd", c"/proc/self/fd"),
    (c"stdin", c"/proc/self/fd/0"),
    (c"stdout", c"/proc/self/fd/1"),
    (c"stderr", c"/proc/self/fd/2"),
    (c"ptmx", c"pts/ptmx"),
];

/// `fsconfig(2)` commands and the `fsopen`/`fsmount` close-on-exec flags
/// (`<linux/mount.h>`).
const FSCONFIG_SET_STRING: libc::c_uint = 1;
const FSCONFIG_CMD_CREATE: libc::c_uint = 6;
const FSOPEN_CLOEXEC: libc::c_uint = 1;
const FSMOUNT_CLOEXEC: libc::c_uint = 1;

/// Clone each host device node of [`DEV_HOST`] as a detached mount of that
/// one file, into `out` (-1 for a node the host lacks). False on any other
/// failure. Async-signal-safe.
unsafe fn clone_host_devices(out: &mut [i32; DEV_NODES.len()]) -> bool {
    for (i, path) in DEV_HOST.iter().enumerate() {
        let t = libc::syscall(
            libc::SYS_open_tree,
            libc::AT_FDCWD,
            path.as_ptr(),
            libc::OPEN_TREE_CLONE | libc::OPEN_TREE_CLOEXEC,
        ) as i32;
        if t < 0 {
            if *libc::__errno_location() == libc::ENOENT {
                continue;
            }
            return false;
        }
        out[i] = t;
    }
    true
}

/// A new, detached mount of a fresh `fstype` filesystem configured with
/// `opts` and the `MOUNT_ATTR_*` `attrs`: the mount's descriptor, or -1.
/// Async-signal-safe.
unsafe fn new_fs(
    fstype: &core::ffi::CStr,
    opts: &[(&core::ffi::CStr, &core::ffi::CStr)],
    attrs: u64,
) -> i32 {
    let fs = libc::syscall(libc::SYS_fsopen, fstype.as_ptr(), FSOPEN_CLOEXEC) as i32;
    if fs < 0 {
        return -1;
    }
    let mut ok = true;
    for (k, v) in opts {
        ok = ok
            && libc::syscall(
                libc::SYS_fsconfig,
                fs,
                FSCONFIG_SET_STRING,
                k.as_ptr(),
                v.as_ptr(),
                0,
            ) == 0;
    }
    ok = ok
        && libc::syscall(
            libc::SYS_fsconfig,
            fs,
            FSCONFIG_CMD_CREATE,
            core::ptr::null::<libc::c_char>(),
            core::ptr::null::<libc::c_void>(),
            0,
        ) == 0;
    let m = if ok {
        libc::syscall(
            libc::SYS_fsmount,
            fs,
            FSMOUNT_CLOEXEC,
            attrs as libc::c_uint,
        ) as i32
    } else {
        -1
    };
    libc::close(fs);
    m
}

/// Attach the detached mount `m` onto the directory `name` in `dir` (made
/// when absent), resolved without following a symlink. Closes `m`.
/// Async-signal-safe.
unsafe fn attach_at(m: i32, dir: i32, name: &core::ffi::CStr) -> bool {
    if m < 0 {
        return false;
    }
    libc::mkdirat(dir, name.as_ptr(), 0o755);
    let at = libc::openat(
        dir,
        name.as_ptr(),
        libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
    );
    let ok = at >= 0 && move_mount_to(m, at);
    if at >= 0 {
        libc::close(at);
    }
    libc::close(m);
    ok
}

/// Give the rootfs `rfd` a `/dev` of its own, the OCI default one: a memory
/// filesystem (`0755`, `nosuid`, `noexec`, `nodev`, sized by `dev`) at
/// `/dev`, resolved inside the root; the host's [`DEV_NODES`] bound onto
/// files in it (`devs`, a node the host lacks left out); `/dev/pts` a new
/// `devpts` instance (`ptmxmode=0666`, `mode=0620`, `gid=5`); `/dev/shm` a
/// memory filesystem (`1777`, `nosuid`, `nodev`, `noexec`) sized by `dev`;
/// and the [`DEV_LINKS`]. Every mount is made detached and attached by
/// descriptor, and everything inside is created through the new
/// filesystem's own descriptor, so no path is looked up twice.
/// Async-signal-safe.
unsafe fn make_dev(rfd: i32, devs: &[i32; DEV_NODES.len()], dev: &DevPlan) -> bool {
    libc::mkdirat(rfd, c"dev".as_ptr(), 0o755);
    let at = openat2_raw(
        rfd,
        c"dev".as_ptr(),
        libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        IN_ROOT,
    );
    if at < 0 {
        return false;
    }
    let m = new_fs(
        c"tmpfs",
        &[
            (c"mode", c"755"),
            (c"size", &dev.size),
            (c"nr_inodes", &dev.inodes),
        ],
        libc::MOUNT_ATTR_NOSUID | libc::MOUNT_ATTR_NOEXEC | libc::MOUNT_ATTR_NODEV,
    );
    let attached = m >= 0 && move_mount_to(m, at);
    libc::close(at);
    if !attached {
        if m >= 0 {
            libc::close(m);
        }
        return false;
    }
    // `m` is the new filesystem's root, attached: everything below is made
    // through it.
    let mut ok = true;
    for (name, &src) in DEV_NODES.iter().zip(devs.iter()) {
        if src < 0 || !ok {
            continue;
        }
        let f = libc::openat(
            m,
            name.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o666 as libc::c_uint,
        );
        if f < 0 {
            ok = false;
            continue;
        }
        libc::close(f);
        let t = libc::openat(
            m,
            name.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        );
        ok = t >= 0 && move_mount_to(src, t);
        if t >= 0 {
            libc::close(t);
        }
    }
    ok = ok
        && attach_at(
            new_fs(
                c"devpts",
                &[(c"ptmxmode", c"0666"), (c"mode", c"0620"), (c"gid", c"5")],
                libc::MOUNT_ATTR_NOSUID | libc::MOUNT_ATTR_NOEXEC,
            ),
            m,
            c"pts",
        );
    ok = ok
        && attach_at(
            new_fs(
                c"tmpfs",
                &[(c"mode", c"1777"), (c"size", &dev.shm_size)],
                libc::MOUNT_ATTR_NOSUID | libc::MOUNT_ATTR_NOEXEC | libc::MOUNT_ATTR_NODEV,
            ),
            m,
            c"shm",
        );
    for (name, to) in DEV_LINKS {
        ok = ok && libc::symlinkat(to.as_ptr(), m, name.as_ptr()) == 0;
    }
    libc::close(m);
    ok
}

/// Bind the rootfs onto itself (recursively, so what the image has mounted
/// inside comes along) and make the whole bound tree `nodev`: what the
/// workload makes in its root, with the device-node capability or not,
/// opens no device. Async-signal-safe.
unsafe fn bind_root(rootfs: &core::ffi::CStr) -> bool {
    libc::mount(
        rootfs.as_ptr(),
        rootfs.as_ptr(),
        core::ptr::null(),
        libc::MS_BIND | libc::MS_REC,
        core::ptr::null(),
    ) == 0
        && set_mount_attr(rootfs, libc::MOUNT_ATTR_NODEV, true)
}

/// `mount_setattr(2)`: add the `MOUNT_ATTR_*` `attr` to the mount at `path`
/// — it alone, or with `recursive` every mount beneath it too — keeping
/// every other attribute it has. Async-signal-safe.
unsafe fn set_mount_attr(path: &core::ffi::CStr, attr: u64, recursive: bool) -> bool {
    mount_setattr(
        libc::AT_FDCWD,
        path.as_ptr(),
        if recursive { libc::AT_RECURSIVE } else { 0 },
        attr,
    )
}

/// `mount_setattr(2)` on `dirfd`/`path` with `flags`, adding `attr`.
/// Async-signal-safe.
unsafe fn mount_setattr(
    dirfd: i32,
    path: *const libc::c_char,
    flags: libc::c_int,
    attr: u64,
) -> bool {
    let a = libc::mount_attr {
        attr_set: attr,
        attr_clr: 0,
        propagation: 0,
        userns_fd: 0,
    };
    libc::syscall(
        libc::SYS_mount_setattr,
        dirfd,
        path,
        flags as libc::c_uint,
        &a as *const libc::mount_attr,
        core::mem::size_of::<libc::mount_attr>(),
    ) == 0
}

/// Move the detached mount `m` onto the mount point `dst`, both
/// descriptors. Async-signal-safe.
unsafe fn move_mount_to(m: i32, dst: i32) -> bool {
    libc::syscall(
        libc::SYS_move_mount,
        m,
        c"".as_ptr(),
        dst,
        c"".as_ptr(),
        MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH,
    ) == 0
}

/// Bind one volume: its source opened as planning opened it (and of the same
/// kind), its mount point made and resolved inside the rootfs `rfd`, the
/// source's tree cloned, made read-only when asked, and moved there.
/// Async-signal-safe.
unsafe fn bind_volume(rfd: i32, b: &PlannedBind) -> bool {
    let src = open_bind_source(&b.src, b.src_beneath.as_ref());
    if src < 0 {
        return false;
    }
    let mut st: libc::stat = core::mem::zeroed();
    let same_kind =
        libc::fstat(src, &mut st) == 0 && (st.st_mode & libc::S_IFMT == libc::S_IFDIR) != b.file;
    let dst = if same_kind { mount_point(rfd, b) } else { -1 };
    let ok = dst >= 0 && attach(src, dst, b);
    if dst >= 0 {
        libc::close(dst);
    }
    libc::close(src);
    ok
}

/// Make `b`'s mount point inside the rootfs `rfd` — every missing directory
/// on the way (mode 0755) and, for a file, an empty file — each step's
/// directory resolved inside the root, so no symlink of the image's places
/// any of it on the host. Returns an `O_PATH` descriptor of the mount point
/// (of the source's kind), or -1. Async-signal-safe.
unsafe fn mount_point(rfd: i32, b: &PlannedBind) -> i32 {
    let last = b.steps.len().saturating_sub(1);
    for (i, (parent, name)) in b.steps.iter().enumerate() {
        let pfd = openat2_raw(
            rfd,
            parent.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
            IN_ROOT,
        );
        if pfd < 0 {
            return -1;
        }
        // Either call fails harmlessly on a name that exists (a symlink
        // included: neither follows one); the resolution below decides.
        if i < last || !b.file {
            libc::mkdirat(pfd, name.as_ptr(), 0o755);
        } else {
            let fd = libc::openat(
                pfd,
                name.as_ptr(),
                libc::O_RDONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o644,
            );
            if fd >= 0 {
                libc::close(fd);
            }
        }
        libc::close(pfd);
    }
    let dir = if b.file { 0 } else { libc::O_DIRECTORY };
    let dfd = openat2_raw(
        rfd,
        b.target.as_ptr(),
        libc::O_PATH | libc::O_CLOEXEC | dir,
        IN_ROOT,
    );
    if dfd < 0 {
        return -1;
    }
    let mut st: libc::stat = core::mem::zeroed();
    if b.file && (libc::fstat(dfd, &mut st) != 0 || st.st_mode & libc::S_IFMT == libc::S_IFDIR) {
        libc::close(dfd);
        return -1;
    }
    dfd
}

/// Clone the tree at `src` (recursively, as a bind does), make it `nodev`
/// throughout — and read-only throughout when `b.ro` — before it is
/// reachable, so a volume with mounts inside is so all the way down and a
/// device node made in it opens no device, and move it onto the mount point
/// `dst`. Async-signal-safe.
unsafe fn attach(src: i32, dst: i32, b: &PlannedBind) -> bool {
    let tree = libc::syscall(
        libc::SYS_open_tree,
        src,
        c"".as_ptr(),
        libc::OPEN_TREE_CLONE
            | libc::OPEN_TREE_CLOEXEC
            | libc::AT_RECURSIVE as libc::c_uint
            | libc::AT_EMPTY_PATH as libc::c_uint,
    ) as i32;
    if tree < 0 {
        return false;
    }
    let attr = libc::MOUNT_ATTR_NODEV | if b.ro { libc::MOUNT_ATTR_RDONLY } else { 0 };
    let ok = mount_setattr(
        tree,
        c"".as_ptr(),
        libc::AT_EMPTY_PATH | libc::AT_RECURSIVE,
        attr,
    ) && move_mount_to(tree, dst);
    libc::close(tree);
    ok
}

/// Close every descriptor of this process except `keep` (at most eight;
/// negatives ignored). For a forked child before exec: async-signal-safe —
/// the keep-set is sorted on the stack, the gaps between its members are
/// closed with `close_range`, and a kernel without it gets a raw `close`
/// loop up to the descriptor limit. Nothing is allocated and /proc is not
/// read.
unsafe fn close_all_but(keep: &[i32]) {
    let mut k = [0u32; 8];
    let mut n = 0;
    for &fd in keep {
        if fd >= 0 && n < k.len() {
            k[n] = fd as u32;
            n += 1;
        }
    }
    let mut i = 1;
    while i < n {
        let mut j = i;
        while j > 0 && k[j - 1] > k[j] {
            k.swap(j - 1, j);
            j -= 1;
        }
        i += 1;
    }
    let mut lo: u32 = 0;
    for &fd in k.iter().take(n) {
        if fd > lo {
            close_span(lo, fd - 1);
        }
        lo = lo.max(fd.saturating_add(1));
    }
    close_span(lo, u32::MAX);
}

/// Close descriptors `lo..=hi`: `close_range`, else a `close` loop bounded by
/// `RLIMIT_NOFILE` (a descriptor is always below the limit it was opened
/// under). Async-signal-safe.
unsafe fn close_span(lo: u32, hi: u32) {
    if libc::syscall(libc::SYS_close_range, lo, hi, 0u32) == 0 {
        return;
    }
    let mut rl = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let limit = if libc::syscall(
        libc::SYS_prlimit64,
        0,
        libc::RLIMIT_NOFILE,
        core::ptr::null::<libc::rlimit>(),
        &mut rl as *mut libc::rlimit,
    ) == 0
    {
        // The kernel's own ceiling on any process's table (`fs.nr_open`'s
        // maximum) bounds an unlimited soft limit.
        rl.rlim_cur.min(1 << 30)
    } else {
        1 << 20
    };
    let end = (u64::from(hi) + 1).min(limit);
    let mut fd = u64::from(lo);
    while fd < end {
        libc::syscall(libc::SYS_close, fd as libc::c_long);
        fd += 1;
    }
}

/// Become `c`: supplementary groups, then gid, then uid (all three ids of
/// each, so nothing can be regained). Raw syscalls: they change this thread
/// only, which in a forked child is the process — glibc's wrappers would
/// try to broadcast to threads the child does not have. False on any
/// refusal.
unsafe fn apply_cred(c: &Cred) -> bool {
    libc::syscall(libc::SYS_setgroups, c.groups.len(), c.groups.as_ptr()) == 0
        && libc::syscall(libc::SYS_setresgid, c.gid, c.gid, c.gid) == 0
        && libc::syscall(libc::SYS_setresuid, c.uid, c.uid, c.uid) == 0
}

/// A process joining a live workload (EXEC, TTY): into its cwd (it stays at
/// the root it entered when that is gone), then its confinement and its
/// identity — a refused one exits (115 the identity, 111 the confinement)
/// rather than run as the runtime — bound to `parent`, the runtime, again
/// after the identity change.
unsafe fn enter_as_workload(proc: &ProcCtx, parent: i32, lifeline: i32) {
    if let Some(c) = proc.cwd.as_ref() {
        libc::chdir(c.as_ptr());
    }
    if !proc.confine.enter() {
        libc::_exit(111);
    }
    if let Some(c) = proc.cred.as_ref() {
        if !apply_cred(c) {
            libc::_exit(115);
        }
    }
    if lifeline >= 0 {
        super::confine::bind_to_parent_by(lifeline);
    } else {
        super::confine::bind_to_parent(parent);
    }
    if !proc.confine.settle() {
        libc::_exit(111);
    }
}

/// execve `argv` with exactly `envp` — never the runtime's environment. A
/// bare argv[0] is looked up on the workload's own search path, in its own
/// root, by execvp's rules (an empty entry is the cwd; a hit that is not
/// executable is remembered, the search goes on). Exits 127 when nothing
/// was found, 126 when something was but could not be run. Async-signal-
/// safe: the candidate path is built on the stack.
unsafe fn exec_with(
    argv: &[*const libc::c_char],
    envp: &[*const libc::c_char],
    proc: &ProcCtx,
) -> ! {
    // The system-call filter, last before the exec.
    if !proc.confine.seal() {
        libc::_exit(111);
    }
    let file = argv[0];
    let flen = libc::strlen(file);
    if flen == 0 {
        libc::_exit(127);
    }
    if !libc::strchr(file, b'/' as libc::c_int).is_null() {
        libc::execve(file, argv.as_ptr(), envp.as_ptr());
        let e = *libc::__errno_location();
        libc::_exit(if e == libc::ENOENT || e == libc::ENOTDIR {
            127
        } else {
            126
        });
    }
    // A plan given no environment still searches the default path, never
    // the runtime's.
    const DEFAULT: &core::ffi::CStr =
        c"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
    let search = proc
        .search
        .as_deref()
        .unwrap_or(DEFAULT)
        .as_ptr()
        .cast::<u8>();
    let mut buf = [0u8; 4096];
    let mut found = false;
    let mut p = search;
    loop {
        let mut q = p;
        while *q != 0 && *q != b':' {
            q = q.add(1);
        }
        let seg = q.offset_from(p) as usize;
        let (dir, dlen) = if seg == 0 {
            (b".".as_ptr(), 1)
        } else {
            (p, seg)
        };
        if dlen + 1 + flen < buf.len() {
            core::ptr::copy_nonoverlapping(dir, buf.as_mut_ptr(), dlen);
            buf[dlen] = b'/';
            core::ptr::copy_nonoverlapping(file.cast::<u8>(), buf.as_mut_ptr().add(dlen + 1), flen);
            buf[dlen + 1 + flen] = 0;
            libc::execve(
                buf.as_ptr() as *const libc::c_char,
                argv.as_ptr(),
                envp.as_ptr(),
            );
            let e = *libc::__errno_location();
            if e != libc::ENOENT
                && e != libc::ENOTDIR
                && e != libc::ESTALE
                && e != libc::ELOOP
                && e != libc::ENAMETOOLONG
            {
                found = true;
            }
        }
        if *q == 0 {
            break;
        }
        p = q.add(1);
    }
    libc::_exit(if found { 126 } else { 127 });
}

/// pivot_root into `new_root`, already bound onto itself ([`bind_root`]),
/// and detach the old root, so nothing of the host's tree is left reachable.
/// A root `pivot_root(2)` refuses (the initial ramfs) refuses the workload:
/// moving the new root over it and `chroot`ing would leave the old root
/// reachable to a process holding `CAP_SYS_CHROOT`, a default capability.
/// Returns 0 on success, -1 on failure. Async-signal-safe.
unsafe fn hp_pivot_into(new_root: *const libc::c_char) -> i32 {
    if libc::chdir(new_root) != 0 {
        return -1;
    }
    // put_old = "." (the new root's cwd); pivot_root(".", ".") stacks the
    // old root on "/", where it is detached.
    let dot = c".".as_ptr();
    if libc::syscall(libc::SYS_pivot_root, dot, dot) != 0 {
        return -1;
    }
    if libc::umount2(c"/".as_ptr(), libc::MNT_DETACH) != 0 {
        return -1;
    }
    0
}

/// The entries of a workload's `/proc` made read-only: the host's controls
/// a uid 0 could otherwise write — sysctls, the magic SysRq key, interrupt
/// affinity, bus and filesystem settings (the Docker defaults).
const PROC_READ_ONLY: [&core::ffi::CStr; 5] = [c"bus", c"fs", c"irq", c"sys", c"sysrq-trigger"];
/// The entries of a workload's `/proc` masked — the host's `/dev/null` over
/// a file, an empty read-only memory filesystem over a directory: the host's memory,
/// keyrings and kernel timing internals (the Docker defaults).
const PROC_MASKED: [&core::ffi::CStr; 9] = [
    c"acpi",
    c"asound",
    c"kcore",
    c"keys",
    c"latency_stats",
    c"sched_debug",
    c"scsi",
    c"timer_list",
    c"timer_stats",
];

/// Mount the workload's own `/proc` (a new instance, `nosuid,nodev,noexec`,
/// showing the calling process's pid namespace) at `/proc` of the rootfs
/// `rfd`, resolved inside it and made when absent, then make each of
/// [`PROC_READ_ONLY`] read-only and mask each of [`PROC_MASKED`]; an entry
/// this kernel lacks is skipped. Made before the pivot, while the host's own
/// `/proc` is in view: a kernel admits a new proc instance in a user
/// namespace only beside a fully visible one. Every mount is made detached
/// and attached by descriptor. False on any other failure.
/// Async-signal-safe.
unsafe fn mount_proc(rfd: i32) -> bool {
    libc::mkdirat(rfd, c"proc".as_ptr(), 0o555);
    let at = openat2_raw(
        rfd,
        c"proc".as_ptr(),
        libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        IN_ROOT,
    );
    if at < 0 {
        return false;
    }
    let m = new_fs(
        c"proc",
        &[],
        libc::MOUNT_ATTR_NOSUID | libc::MOUNT_ATTR_NOEXEC | libc::MOUNT_ATTR_NODEV,
    );
    let attached = m >= 0 && move_mount_to(m, at);
    libc::close(at);
    if !attached {
        if m >= 0 {
            libc::close(m);
        }
        return false;
    }
    let ok = PROC_READ_ONLY.iter().all(|name| proc_read_only(m, name))
        && PROC_MASKED.iter().all(|name| proc_mask(m, name));
    libc::close(m);
    ok
}

/// Bind `name` of the attached `/proc` `m` onto itself read-only (and
/// `nosuid,nodev,noexec`), everything beneath it included. True as well
/// when the kernel has no such entry. Async-signal-safe.
unsafe fn proc_read_only(m: i32, name: &core::ffi::CStr) -> bool {
    let tree = libc::syscall(
        libc::SYS_open_tree,
        m,
        name.as_ptr(),
        libc::OPEN_TREE_CLONE
            | libc::OPEN_TREE_CLOEXEC
            | libc::AT_RECURSIVE as libc::c_uint
            | libc::AT_SYMLINK_NOFOLLOW as libc::c_uint,
    ) as i32;
    if tree < 0 {
        return *libc::__errno_location() == libc::ENOENT;
    }
    let dst = libc::openat(
        m,
        name.as_ptr(),
        libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
    );
    let ok = dst >= 0
        && mount_setattr(
            tree,
            c"".as_ptr(),
            libc::AT_EMPTY_PATH | libc::AT_RECURSIVE,
            libc::MOUNT_ATTR_RDONLY
                | libc::MOUNT_ATTR_NOSUID
                | libc::MOUNT_ATTR_NODEV
                | libc::MOUNT_ATTR_NOEXEC,
        )
        && move_mount_to(tree, dst);
    if dst >= 0 {
        libc::close(dst);
    }
    libc::close(tree);
    ok
}

/// Mask `name` of the attached `/proc` `m`: the host's `/dev/null` bound
/// over a file, an empty read-only memory filesystem over a directory. True
/// as well when the kernel has no such entry. Async-signal-safe.
unsafe fn proc_mask(m: i32, name: &core::ffi::CStr) -> bool {
    let mut st: libc::stat = core::mem::zeroed();
    if libc::fstatat(m, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) != 0 {
        return *libc::__errno_location() == libc::ENOENT;
    }
    let over = if st.st_mode & libc::S_IFMT == libc::S_IFDIR {
        new_fs(
            c"tmpfs",
            &[(c"mode", c"555"), (c"size", c"4096"), (c"nr_inodes", c"1")],
            libc::MOUNT_ATTR_RDONLY
                | libc::MOUNT_ATTR_NOSUID
                | libc::MOUNT_ATTR_NODEV
                | libc::MOUNT_ATTR_NOEXEC,
        )
    } else {
        libc::syscall(
            libc::SYS_open_tree,
            libc::AT_FDCWD,
            c"/dev/null".as_ptr(),
            libc::OPEN_TREE_CLONE | libc::OPEN_TREE_CLOEXEC,
        ) as i32
    };
    if over < 0 {
        return false;
    }
    let dst = libc::openat(
        m,
        name.as_ptr(),
        libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
    );
    let ok = dst >= 0 && move_mount_to(over, dst);
    if dst >= 0 {
        libc::close(dst);
    }
    libc::close(over);
    ok
}

/// Spawn a sandbox from explicit params (`argv`, optional `rootfs`, `isolate`):
/// fork the container onto the start barrier, apply cgroup limits, realize the
/// network domain, and record the slot. Returns the slot index (>= 0) or a
/// negative errno. The core of the `workload` host-process backend;
/// owner-binding is the caller's concern (the `workload` provider records it).
/// `env` carries the portable resource intents from a `workload` spec — the
/// sole source of cgroup limits (this backend reads no files). With
/// `own_netns` the container gets its own network namespace, `lo` up; a
/// failure to make it fails the spawn.
/// # Safety
/// Single-threaded platform dispatch only: mutates the process-global
/// sandbox slot table without synchronization, and forks — no other
/// thread may touch the table (or hold locks the child would inherit).
pub unsafe fn hp_spawn(
    argv_tokens: &[&str],
    rootfs: Option<&str>,
    isolate: bool,
    env: &ResourceEnvelope,
    own_netns: bool,
) -> i32 {
    hp_spawn_with_binds(
        argv_tokens,
        rootfs,
        isolate,
        env,
        own_netns,
        &[],
        &ProcessParams::default(),
    )
}

/// [`hp_spawn`] with volumes and the process: each [`VolumeBind`] is
/// bind-mounted into the rootfs before the pivot, and the workload runs with
/// exactly `proc`'s environment, in its cwd, as its user ([`plan_process`]).
/// A bind needs an isolated sandbox with a rootfs (EINVAL otherwise) —
/// without its own mount namespace the mount would land on the host.
///
/// # Safety
/// As [`hp_spawn`].
#[allow(
    clippy::too_many_arguments,
    reason = "one spawn: the plan's parts as the provider parsed them"
)]
pub unsafe fn hp_spawn_with_binds(
    argv_tokens: &[&str],
    rootfs: Option<&str>,
    isolate: bool,
    env: &ResourceEnvelope,
    own_netns: bool,
    binds: &[VolumeBind],
    proc: &ProcessParams,
) -> i32 {
    use crate::kernel::sys::errno;

    let mut plan = match build_plan(argv_tokens, rootfs, isolate) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if let Err(e) = plan_process(&mut plan, proc) {
        return e;
    }
    if !binds.is_empty() && !isolate {
        return errno::EINVAL;
    }
    plan.binds = match plan_binds(rootfs, binds) {
        Ok(b) => b,
        Err(e) => return e,
    };
    plan.own_netns = own_netns;
    // cgroup limits come solely from the portable resource envelope (the
    // orchestrator's intent); this backend has no on-disk bundle to read.
    let (mem, pids, cpu) = envelope_cgroup_values(env);
    plan.mem_max = mem;
    plan.pids_max = pids;
    plan.cpu_max = cpu;
    plan.dev = DevPlan::for_memory(env.memory_bytes);
    plan.parent = libc::getpid();

    let mut slots = LINUX_SANDBOXES.lock();
    let idx = match free_slot(
        &slots,
        |s| s.in_use,
        crate::abi::contracts::resource::POOL_SANDBOXES,
    ) {
        Some(i) => i,
        None => return errno::ENOMEM,
    };

    // Pipes: out (child→parent stdio), start (parent→child barrier), pid
    // (child→parent relay of the container init's host pid — used when the
    // isolated double-fork makes the container a grandchild).
    let mut out_fds = [0i32; 2];
    let mut start_fds = [0i32; 2];
    let mut pid_fds = [0i32; 2];
    // Close-on-exec from creation: another thread's fork+exec never inherits
    // them. The child's own uses are all before its exec (or are the stdio
    // `dup2`, which clears the flag on the copy).
    if libc::pipe2(out_fds.as_mut_ptr(), libc::O_CLOEXEC) != 0 {
        return errno::ERROR;
    }
    if libc::pipe2(start_fds.as_mut_ptr(), libc::O_CLOEXEC) != 0 {
        libc::close(out_fds[0]);
        libc::close(out_fds[1]);
        return errno::ERROR;
    }
    if libc::pipe2(pid_fds.as_mut_ptr(), libc::O_CLOEXEC) != 0 {
        for fd in [out_fds[0], out_fds[1], start_fds[0], start_fds[1]] {
            libc::close(fd);
        }
        return errno::ERROR;
    }
    let (out_r, out_w) = (out_fds[0], out_fds[1]);
    let (start_r, start_w) = (start_fds[0], start_fds[1]);
    let (pid_r, pid_w) = (pid_fds[0], pid_fds[1]);

    let pid = libc::fork();
    if pid < 0 {
        libc::close(out_r);
        libc::close(out_w);
        libc::close(start_r);
        libc::close(start_w);
        libc::close(pid_r);
        libc::close(pid_w);
        return errno::ERROR;
    }
    if pid == 0 {
        // Child: keep out_w + start_r + pid_w; close the parent ends.
        libc::close(out_r);
        libc::close(start_w);
        libc::close(pid_r);
        hp_child(&plan, start_r, out_w, pid_w);
        // unreachable
    }
    // Parent: keep out_r + start_w; close the child ends. Make out_r
    // non-blocking so HP_READ never blocks the scheduler.
    libc::close(out_w);
    libc::close(start_r);
    libc::close(pid_w);
    // out_r/start_w live in the slot table across calls; they are close-on-
    // exec (pipe2 above), so later fork+exec children (other containers,
    // exec probes, TTY sessions) never hold the out pipe open past this
    // container's exit nor defeat the closed-start_w abort signal — and those
    // children sweep their descriptors besides.
    let fl = libc::fcntl(out_r, libc::F_GETFL);
    libc::fcntl(out_r, libc::F_SETFL, fl | libc::O_NONBLOCK);

    // The container init's pid. For an isolated sandbox the intermediate writes
    // the grandchild's host pid up the pid pipe; a null sandbox's container IS
    // `pid`, and it closes the pipe once its network domain is in place. A
    // namespace the host refused arrives as `-errno` instead: the child is
    // reaped and CREATE answers it, so a workload that asked for isolation
    // never appears to run without it.
    let mut container_pid = pid;
    let mut pb = [0u8; 4];
    let got = loop {
        let n = libc::read(pid_r, pb.as_mut_ptr() as *mut libc::c_void, 4);
        if n < 0 && *libc::__errno_location() == libc::EINTR {
            continue;
        }
        break n;
    };
    libc::close(pid_r);
    let relayed = (got == 4).then(|| i32::from_ne_bytes(pb));
    let refused = match relayed {
        Some(v) if v <= 0 => Some(if v < 0 { v } else { errno::ERROR }),
        Some(v) => {
            container_pid = v;
            None
        }
        // The intermediate died before relaying the init's pid.
        None => Some(errno::ERROR),
    };
    // What a later EXEC or TTY session of an isolated workload joins: a pid
    // descriptor of the init, taken while it waits at the barrier.
    let (refused, pidfd) = match refused {
        None if plan.isolate => match init_pidfd(container_pid, pid) {
            Ok(fd) => (None, fd),
            Err(e) => (Some(e), -1),
        },
        r => (r, -1),
    };
    if let Some(e) = refused {
        // The barrier closed unreleased ends the init; the intermediate
        // follows with its status.
        libc::close(out_r);
        libc::close(start_w);
        let mut status = 0;
        while libc::waitpid(pid, &mut status, 0) < 0 && *libc::__errno_location() == libc::EINTR {}
        return e;
    }

    let slot = &mut slots[idx];
    slot.in_use = true;
    slot.pid = pid;
    slot.container_pid = container_pid;
    slot.pidfd = pidfd;
    slot.start_w = start_w;
    slot.out_r = out_r;
    slot.started = false;
    slot.reaped = false;
    slot.isolated = plan.isolate;
    slot.paused = false;
    slot.exit_state = HP_STATE_RUNNING;
    slot.exit_code = 0;
    // The child has its copy; the slot keeps the process for EXEC and TTY.
    slot.proc = core::mem::replace(&mut plan.proc, PROC_EMPTY);
    // Apply resource limits before START releases the container (best-effort).
    let (cgrouped, contained) = hp_apply_cgroup(idx, container_pid, &plan);
    slot.cgrouped = cgrouped;
    slot.contained = contained;
    // The network namespace, before START releases the container. Unlike
    // cgroups this is NOT best-effort: the source asked for it, so a failure
    // fails the spawn rather than running in the host's network.
    if own_netns {
        let rc = own_netns_ready(container_pid);
        if rc != 0 {
            hp_destroy(idx as i32);
            return rc;
        }
    }
    idx as i32
}

/// A pid descriptor of the init `init`, the child of the intermediate
/// `intermediate` (a child of this process, not yet reaped, so its pid is
/// its own). The pid names the init only while it is the intermediate's
/// child: the descriptor is taken, the pid's parent read, and the
/// descriptor's process checked still running — a process alive at the end
/// held the pid throughout, so the parent read was its own. `ESRCH` when it
/// is not the init (it ended before the descriptor was taken), else the
/// errno of `pidfd_open(2)`.
unsafe fn init_pidfd(init: i32, intermediate: i32) -> Result<i32, i32> {
    use crate::kernel::sys::errno;
    let fd = libc::syscall(libc::SYS_pidfd_open, init, 0) as i32;
    if fd < 0 {
        return Err(-*libc::__errno_location());
    }
    let parent = std::fs::read(format!("/proc/{init}/stat"))
        .ok()
        .and_then(|b| {
            let close = b.iter().rposition(|&c| c == b')')?;
            let mut f = b[close + 1..]
                .split(|&c| c == b' ')
                .filter(|f| !f.is_empty());
            f.next()?;
            Some(decimal(f.next()?))
        });
    if parent != Some(intermediate) || pidfd_exited(fd) {
        libc::close(fd);
        return Err(errno::ESRCH);
    }
    Ok(fd)
}

/// Whether the process of the pid descriptor `fd` has ended (the descriptor
/// reads as ready once it has).
unsafe fn pidfd_exited(fd: i32) -> bool {
    let mut p = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    libc::poll(&mut p, 1, 0) != 0
}

fn slot_for(raw: i32) -> Option<HpRef> {
    let idx = usize::try_from(raw).ok()?;
    let slots = LINUX_SANDBOXES.lock();
    slots
        .get(idx)
        .is_some_and(|s| s.in_use)
        .then_some(HpRef { slots, idx })
}

/// HP_START: release the init from the start barrier.
/// # Safety
/// Single-threaded platform dispatch only: mutates the process-global
/// sandbox slot table without synchronization.
pub unsafe fn hp_start(raw: i32) -> i32 {
    use crate::kernel::sys::errno;
    let Some(mut slot) = slot_for(raw) else {
        return errno::EINVAL;
    };
    if slot.started {
        return errno::OK;
    }
    let one = [1u8; 1];
    libc::write(slot.start_w, one.as_ptr() as *const libc::c_void, 1);
    libc::close(slot.start_w);
    slot.start_w = -1;
    slot.started = true;
    errno::OK
}

/// HP_READ: drain one chunk of merged stdout/stderr; 0 when nothing ready.
/// # Safety
/// Single-threaded platform dispatch only (process-global slot table).
pub unsafe fn hp_read(raw: i32, out: &mut [u8]) -> i32 {
    use crate::kernel::sys::errno;
    if out.is_empty() {
        return errno::EINVAL;
    }
    let Some(slot) = slot_for(raw) else {
        return errno::EINVAL;
    };
    let n = libc::read(slot.out_r, out.as_mut_ptr() as *mut libc::c_void, out.len());
    if n >= 0 {
        return n as i32;
    }
    let e = *libc::__errno_location();
    if e == libc::EAGAIN || e == libc::EWOULDBLOCK {
        return 0; // nothing ready this step
    }
    errno::ERROR
}

// ─── Interactive PTY sessions ─────────────────────────────────────────────
//
// A one-shot `hp_exec` captures output and returns; an interactive session
// keeps a pseudo-terminal open across scheduler steps so a shell can be driven
// bidirectionally. The master fd + child pid live in a process-global session
// table; `hp_tty_step` pumps one step of it (write stdin, drain output, poll
// liveness), and the caller relays those bytes. A session belongs to the
// module that opened it, under that module's owner: step, resize and close
// from any other caller answer EACCES. The opener's owner release
// (`hp_tty_release_owner`) and the workload's DESTROY close it. A session is
// named by a `host_process` handle: the provider's index of session `sid` is
// [`TTY_HANDLE_BASE`]` + sid`, and a session closed any way retires the
// handles naming it.

/// The session-id RANGE, not a table size: the table is sized at boot to
/// the plan's `tty_sessions` ceiling (`size_kernel_tables`) — interactive
/// terminals (an interactive exec, an attach) open at once across every
/// sandbox, each a pseudo-terminal and a child pumped every step; a one-shot
/// `EXEC` takes none. A plan past it is refused at boot naming the pool. The
/// target TOML's `[kernel] terminal_session_range`.
pub const MAX_TTY_SESSIONS: usize = crate::platform::chip::MAX_TTY_SESSIONS;

/// The `host_process` provider's index of session 0: sessions sit above the
/// node's own commands (`providers::MAX_PROCS`) in that provider's index
/// space.
pub const TTY_HANDLE_BASE: i32 = 0x1_0000;

/// The session a `host_process` index names, if it names one.
fn tty_sid(index: i32) -> Option<usize> {
    index
        .checked_sub(TTY_HANDLE_BASE)
        .and_then(|sid| usize::try_from(sid).ok())
        .filter(|&sid| sid < MAX_TTY_SESSIONS)
}

/// Close session `sid` and retire every handle naming it. Returns its exit
/// code.
///
/// # Safety
/// Single-threaded platform dispatch only (process-global session table).
unsafe fn close_session_at(sid: usize) -> i32 {
    let code = close_session(&mut LINUX_TTYS.lock()[sid]);
    crate::kernel::module::provider::retire_routes_naming(
        crate::abi::registry::host_process::ID,
        TTY_HANDLE_BASE + sid as i32,
    );
    code
}

struct TtySession {
    in_use: bool,
    /// PTY master (host side); the child holds the slave as its controlling tty.
    master: i32,
    pid: i32,
    reaped: bool,
    exit_code: i32,
    /// The sandbox the session joined: its DESTROY closes the session.
    sandbox: i32,
    /// Who opened it — the calling module and its owner. Only that module,
    /// under that owner, steps, resizes or closes it; the owner's release
    /// closes it.
    owner: crate::kernel::workload::owner::OwnerHandle,
    module: usize,
}

const TTY_EMPTY: TtySession = TtySession {
    in_use: false,
    master: -1,
    pid: -1,
    reaped: false,
    exit_code: 0,
    sandbox: -1,
    owner: crate::kernel::workload::owner::OWNER_NODE,
    module: usize::MAX,
};

/// The caller a session is bound to: the calling module and its owner.
fn tty_caller() -> (crate::kernel::workload::owner::OwnerHandle, usize) {
    use crate::kernel::exec::scheduler;
    (scheduler::caller_owner(), scheduler::current_module_index())
}

/// The session `sid` for the calling module: `EINVAL` for no such session,
/// `EACCES` for one another module or owner opened.
///
/// # Safety
/// Single-threaded platform dispatch only (process-global session table).
fn tty_session(sid: usize) -> Result<TtyRef, i32> {
    use crate::kernel::sys::errno;
    let sessions = LINUX_TTYS.lock();
    if sid >= sessions.len() || !sessions[sid].in_use {
        return Err(errno::EINVAL);
    }
    let s = &sessions[sid];
    if (s.owner, s.module) != tty_caller() {
        return Err(errno::EACCES);
    }
    Ok(TtyRef { sessions, sid })
}

type Ttys = crate::kernel::mem::table::Table<TtySession, MAX_TTY_SESSIONS>;

static LINUX_TTYS: StateCell<Ttys> = StateCell::new(
    "LINUX_TTYS",
    crate::boot_table!(MAX_TTY_SESSIONS, TTY_EMPTY),
);

/// One live session, the table held for as long as it lives.
struct TtyRef {
    sessions: StateGuard<'static, Ttys>,
    sid: usize,
}

impl core::ops::Deref for TtyRef {
    type Target = TtySession;
    fn deref(&self) -> &TtySession {
        &self.sessions[self.sid]
    }
}

impl core::ops::DerefMut for TtyRef {
    fn deref_mut(&mut self) -> &mut TtySession {
        &mut self.sessions[self.sid]
    }
}

/// Reserve the session table's ceiling, `n` sessions.
///
/// # Safety
/// Graph-preparation context: no reference into the table is live.
pub unsafe fn size_tty_sessions(n: usize) -> Result<(), crate::kernel::mem::table::TableError> {
    if n > MAX_TTY_SESSIONS {
        return Err(crate::kernel::mem::table::TableError::Ceiling);
    }
    LINUX_TTYS.lock().reserve(n)
}

/// Sessions the table may hold: its ceiling.
pub fn tty_capacity() -> usize {
    LINUX_TTYS.lock().ceiling()
}

/// HP_TTY_OPEN: start an interactive PTY session running `argv` inside the
/// sandbox. Allocates a pseudo-terminal, sets its window size, forks a session
/// leader whose controlling tty is the PTY slave (setns-joining the container's
/// namespaces when isolated), and execs. Returns the session's index
/// ([`TTY_HANDLE_BASE`]` + sid`) for the step/resize/close ops, or a negative
/// errno.
///
/// `arg` = `[rows:u16 LE][cols:u16 LE]`; `data` = the command line
/// (NUL-bounded within it).
///
/// # Safety
/// Single-threaded platform dispatch only.
pub unsafe fn hp_tty_open(raw: i32, a: &[u8], cmd: &[u8]) -> i32 {
    use crate::kernel::sys::errno;
    if a.len() < 4 {
        return errno::EINVAL;
    }
    let rows = u16::from_le_bytes([a[0], a[1]]);
    let cols = u16::from_le_bytes([a[2], a[3]]);
    let cmd_end = cmd.iter().position(|&b| b == 0).unwrap_or(cmd.len());
    let cmdline = match core::str::from_utf8(&cmd[..cmd_end]) {
        Ok(s) => s.trim(),
        Err(_) => return errno::EINVAL,
    };
    if cmdline.is_empty() {
        return errno::EINVAL;
    }
    let mut cargs: Vec<CString> = Vec::new();
    for tok in cmdline.split_whitespace() {
        match CString::new(tok) {
            Ok(c) => cargs.push(c),
            Err(_) => return errno::EINVAL,
        }
    }
    let mut argv_ptrs: Vec<*const libc::c_char> = cargs.iter().map(|c| c.as_ptr()).collect();
    argv_ptrs.push(core::ptr::null());

    let Some(slot) = slot_for(raw) else {
        return errno::EINVAL;
    };
    // The session joins the workload: its namespaces, its cgroup, and it
    // runs as the workload does — its environment, its cwd, its user.
    let join = match prepare_join(raw, &slot) {
        Ok(j) => j,
        Err(e) => return e,
    };
    let proc = &slot.proc;
    let envp = proc.envp_ptrs();
    let parent = libc::getpid();

    let mut sessions = LINUX_TTYS.lock();
    let sid = match free_slot(
        &sessions,
        |s| s.in_use,
        crate::abi::contracts::resource::POOL_TTY_SESSIONS,
    ) {
        Some(i) => i,
        None => {
            return errno::ENOMEM;
        }
    };

    // Allocate the PTY (host side) and open the slave.
    // The master outlives this call (session table) — close-on-exec from
    // creation, so later fork+exec children (other sessions, HP_EXEC, sandbox
    // spawns) never inherit a copy that would keep this PTY from hanging up.
    let master = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC);
    if master < 0 {
        return errno::ERROR;
    }
    if libc::grantpt(master) != 0 || libc::unlockpt(master) != 0 {
        libc::close(master);
        return errno::ERROR;
    }
    let mut pts = [0 as libc::c_char; 128];
    if libc::ptsname_r(master, pts.as_mut_ptr(), pts.len()) != 0 {
        libc::close(master);
        return errno::ERROR;
    }
    let slave = libc::open(
        pts.as_ptr(),
        libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
    );
    if slave < 0 {
        libc::close(master);
        return errno::ERROR;
    }
    let ws = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    libc::ioctl(master, libc::TIOCSWINSZ, &ws);

    let pid = libc::fork();
    if pid < 0 {
        libc::close(master);
        libc::close(slave);
        return errno::ERROR;
    }
    if pid == 0 {
        // Child: join the workload, become a session leader on the PTY
        // slave, exec.
        reset_signals();
        super::confine::bind_to_parent(parent);
        libc::close(master);
        if !join.enter() {
            libc::_exit(125);
        }
        // Isolated: the session runs inside the workload's pid namespace,
        // one fork further in; this process relays its status.
        let lifeline = if join.isolated {
            enter_pid_namespace()
        } else {
            -1
        };
        libc::setsid();
        libc::ioctl(slave, libc::TIOCSCTTY, 0);
        libc::dup2(slave, libc::STDIN_FILENO);
        libc::dup2(slave, libc::STDOUT_FILENO);
        libc::dup2(slave, libc::STDERR_FILENO);
        if slave > 2 {
            libc::close(slave);
        }
        close_all_but(&[
            libc::STDIN_FILENO,
            libc::STDOUT_FILENO,
            libc::STDERR_FILENO,
            lifeline,
        ]);
        enter_as_workload(proc, parent, lifeline);
        exec_with(&argv_ptrs, &envp, proc);
    }
    // Parent: keep the master (non-blocking), drop the slave.
    libc::close(slave);
    let fl = libc::fcntl(master, libc::F_GETFL);
    libc::fcntl(master, libc::F_SETFL, fl | libc::O_NONBLOCK);
    let (owner, module) = tty_caller();
    sessions[sid] = TtySession {
        in_use: true,
        master,
        pid,
        reaped: false,
        exit_code: 0,
        sandbox: raw,
        owner,
        module,
    };
    TTY_HANDLE_BASE + sid as i32
}

/// HP_TTY_STEP: one pump step of the session `index` names — write pending
/// stdin to the PTY, drain its output, and poll the child's liveness. `arg`
/// in = `[wlen:u32 LE]`, `data` in = the stdin bytes in its first `wlen`;
/// `arg` out = `[rlen:u32 LE][state:u8][code:i32 LE]` (state 0 = running,
/// 1 = exited), `data` out = the output in its first `rlen`. Returns 0,
/// `EINVAL` for no such session, `EACCES` for one another module or owner
/// opened.
///
/// # Safety
/// Single-threaded platform dispatch only.
pub unsafe fn hp_tty_step(index: i32, arg: &mut [u8], data: &mut [u8]) -> i32 {
    use crate::kernel::sys::errno;
    if arg.len() < 9 {
        return errno::EINVAL;
    }
    let Some(sid) = tty_sid(index) else {
        return errno::EINVAL;
    };
    let wlen = u32::from_le_bytes([arg[0], arg[1], arg[2], arg[3]]) as usize;

    let mut session = match tty_session(sid) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let master = session.master;
    // Write the stdin bytes straight from `data` — the output drain below only
    // touches `data` after this. Partial writes and EINTR are retried; a full
    // PTY buffer (EAGAIN on the non-blocking master) drops the remainder: the
    // wire format carries no consumed-count, and interactive input stays far
    // below the kernel's PTY buffer.
    let wn = wlen.min(data.len());
    let mut woff = 0usize;
    while woff < wn {
        let pending = &data[woff..wn];
        let w = libc::write(
            master,
            pending.as_ptr() as *const libc::c_void,
            pending.len(),
        );
        if w > 0 {
            woff += w as usize;
        } else if w < 0 && *libc::__errno_location() == libc::EINTR {
            continue;
        } else {
            break;
        }
    }
    // Drain the PTY output into `data`.
    let mut rn = 0usize;
    if !data.is_empty() {
        let out = &mut *data;
        loop {
            let n = libc::read(master, out.as_mut_ptr() as *mut libc::c_void, out.len());
            if n > 0 {
                rn = n as usize;
            } else if n < 0 && *libc::__errno_location() == libc::EINTR {
                continue;
            }
            break;
        }
    }
    // Poll liveness (non-blocking reap).
    let (state, code) = if session.reaped {
        (1u8, session.exit_code)
    } else {
        let mut st: libc::c_int = 0;
        let r = libc::waitpid(session.pid, &mut st, libc::WNOHANG);
        if r == session.pid {
            let code = if libc::WIFEXITED(st) {
                libc::WEXITSTATUS(st)
            } else if libc::WIFSIGNALED(st) {
                128 + libc::WTERMSIG(st)
            } else {
                0
            };
            session.reaped = true;
            session.exit_code = code;
            (1u8, code)
        } else {
            (0u8, 0)
        }
    };
    arg[0..4].copy_from_slice(&(rn as u32).to_le_bytes());
    arg[4] = state;
    arg[5..9].copy_from_slice(&code.to_le_bytes());
    0
}

/// HP_TTY_RESIZE: set the window size of the session `index` names. `arg`
/// = `[rows:u16 LE][cols:u16 LE]`. Refusals as [`hp_tty_step`].
/// # Safety
/// Single-threaded platform dispatch only.
pub unsafe fn hp_tty_resize(index: i32, arg: &[u8]) -> i32 {
    use crate::kernel::sys::errno;
    if arg.len() < 4 {
        return errno::EINVAL;
    }
    let Some(sid) = tty_sid(index) else {
        return errno::EINVAL;
    };
    let rows = u16::from_le_bytes([arg[0], arg[1]]);
    let cols = u16::from_le_bytes([arg[2], arg[3]]);
    let session = match tty_session(sid) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let ws = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    libc::ioctl(session.master, libc::TIOCSWINSZ, &ws);
    0
}

/// HP_TTY_CLOSE: kill (if still running) + reap the session `index` names,
/// close the master, free the slot. Returns the child's exit code; refusals
/// as [`hp_tty_step`].
/// # Safety
/// Single-threaded platform dispatch only.
pub unsafe fn hp_tty_close(index: i32) -> i32 {
    use crate::kernel::sys::errno;
    let Some(sid) = tty_sid(index) else {
        return errno::EINVAL;
    };
    // The session is the caller's: asked, and let go of, before it closes.
    if let Err(e) = tty_session(sid).map(drop) {
        return e;
    }
    close_session_at(sid)
}

/// Kill (if still running) and reap a session's child, close its master,
/// free its slot. Returns the child's exit code.
///
/// # Safety
/// Single-threaded platform dispatch only (process-global session table).
unsafe fn close_session(session: &mut TtySession) -> i32 {
    if !session.reaped {
        libc::kill(session.pid, libc::SIGKILL);
        let mut st: libc::c_int = 0;
        let mut code = 128 + libc::SIGKILL;
        loop {
            let r = libc::waitpid(session.pid, &mut st, 0);
            if r == session.pid {
                if libc::WIFEXITED(st) {
                    code = libc::WEXITSTATUS(st);
                } else if libc::WIFSIGNALED(st) {
                    code = 128 + libc::WTERMSIG(st);
                }
                break;
            }
            if r < 0 && *libc::__errno_location() == libc::EINTR {
                continue;
            }
            break;
        }
        session.reaped = true;
        session.exit_code = code;
    }
    let code = session.exit_code;
    if session.master >= 0 {
        libc::close(session.master);
    }
    *session = TTY_EMPTY;
    code
}

/// Close every session `owner` opened: what an owner opens goes with it.
/// Returns how many were closed.
///
/// # Safety
/// Single-threaded platform dispatch only (process-global session table).
pub unsafe fn hp_tty_release_owner(owner: crate::kernel::workload::owner::OwnerHandle) -> usize {
    let mine: Vec<usize> = {
        let sessions = LINUX_TTYS.lock();
        (0..sessions.len())
            .filter(|&sid| sessions[sid].in_use && sessions[sid].owner == owner)
            .collect()
    };
    for &sid in &mine {
        close_session_at(sid);
    }
    mine.len()
}

/// Close every session joined to sandbox `raw` (its DESTROY).
unsafe fn close_sandbox_sessions(raw: i32) {
    let joined: Vec<usize> = {
        let sessions = LINUX_TTYS.lock();
        (0..sessions.len())
            .filter(|&sid| sessions[sid].in_use && sessions[sid].sandbox == raw)
            .collect()
    };
    for sid in joined {
        close_session_at(sid);
    }
}

/// What a process joining a live workload (EXEC, a TTY session) needs,
/// prepared in the parent so the child only issues system calls: the
/// init's pid descriptor (isolated only), whose namespaces it joins, the
/// `cgroup.procs` of the workload's cgroup when the workload is contained in
/// one, and whether it pivoted.
struct Join {
    /// The slot's own descriptor, borrowed: never closed by the join.
    pidfd: i32,
    procs: Option<CString>,
    isolated: bool,
}

/// The namespaces a process joining an isolated workload enters.
const JOIN_NAMESPACES: libc::c_int = libc::CLONE_NEWIPC
    | libc::CLONE_NEWUTS
    | libc::CLONE_NEWNET
    | libc::CLONE_NEWPID
    | libc::CLONE_NEWNS;

/// Prepare to join `slot` (sandbox `raw`): EINVAL before START or while
/// PAUSEd (a process joining a frozen cgroup would freeze with it), ESRCH
/// when an isolated workload's init has ended. A join is all or nothing: a
/// process that could not enter every namespace would run on the host.
unsafe fn prepare_join(raw: i32, slot: &HpSlot) -> Result<Join, i32> {
    use crate::kernel::sys::errno;
    if !slot.started || slot.paused {
        return Err(errno::EINVAL);
    }
    if slot.isolated && (slot.pidfd < 0 || pidfd_exited(slot.pidfd)) {
        return Err(errno::ESRCH);
    }
    let mut join = Join {
        pidfd: slot.pidfd,
        procs: None,
        isolated: slot.isolated,
    };
    if slot.contained {
        join.procs = cgroup_base().and_then(|b| {
            let p = b
                .join(format!("fluxor.hostproc.{raw}"))
                .join("cgroup.procs");
            CString::new(p.into_os_string().into_encoded_bytes()).ok()
        });
        if join.procs.is_none() {
            return Err(errno::ERROR);
        }
    }
    Ok(join)
}

impl Join {
    /// In the forked child: into the workload's cgroup (while its path is
    /// still the host's), then — isolated — every namespace of the init's at
    /// once, through its pid descriptor (`setns(2)`), so the join reaches
    /// the init or fails (`ESRCH` once it has ended), never a process that
    /// took its pid since; then its root. False on any refusal; the child
    /// must then exit. Async-signal-safe.
    unsafe fn enter(&self) -> bool {
        if let Some(p) = self.procs.as_ref() {
            // "0" moves the writer itself (cgroup-v2 `cgroup.procs`).
            let fd = libc::open(p.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
            let moved = fd >= 0 && libc::write(fd, b"0".as_ptr().cast(), 1) == 1;
            if fd >= 0 {
                libc::close(fd);
            }
            if !moved {
                return false;
            }
        }
        if !self.isolated {
            return true;
        }
        libc::setns(self.pidfd, JOIN_NAMESPACES) == 0 && libc::chdir(c"/".as_ptr()) == 0
    }
}

/// HP_EXEC: run a one-shot command *inside* an existing sandbox and capture its
/// merged stdout/stderr — the primitive behind an orchestrator's exec. For an
/// isolated sandbox the child joins the container's namespaces (all of them,
/// or it does not run), and in either kind it joins the workload's cgroup
/// when the workload has one, so it counts against the workload's limits;
/// it runs with the workload's environment, cwd and user. Synchronous:
/// forks, drains the child's output until the child has exited and nothing
/// is left to read, and reaps it — so it blocks the scheduler step for the
/// command's own lifetime (fine for probes; interactive/streaming exec is the
/// PTY session ops above). A process the command left behind holding its
/// output open does not hold the step.
///
/// `arg` = `[cmd_len:u32 LE]` on input, `[out_len:u32 LE]` on return. `data` holds the whitespace-split command line in its first
/// `cmd_len` bytes (NUL-bounded within them) on input, and the captured
/// output, truncated to fit `data`, on return. The return value is the
/// child's exit code (0–255), `128+signo` if signalled, or a negative errno
/// on a setup failure (EINVAL before START or while PAUSEd, ESRCH when the
/// container is gone).
///
/// # Safety
/// Single-threaded platform dispatch only (process-global slot table).
pub unsafe fn hp_exec(raw: i32, arg: &mut [u8], data: &mut [u8]) -> i32 {
    use crate::kernel::sys::errno;
    let Some(len) = arg.get(..4) else {
        return errno::EINVAL;
    };
    let cmd_len = u32::from_le_bytes([len[0], len[1], len[2], len[3]]) as usize;
    // Read the command line out of `data` before it is reused for the output.
    let Some(cmd_bytes) = data.get(..cmd_len) else {
        return errno::EINVAL;
    };
    let cmd_end = cmd_bytes.iter().position(|&b| b == 0).unwrap_or(cmd_len);
    let cmdline = match core::str::from_utf8(&cmd_bytes[..cmd_end]) {
        Ok(s) => s.trim(),
        Err(_) => return errno::EINVAL,
    };
    if cmdline.is_empty() {
        return errno::EINVAL;
    }
    let mut cargs: Vec<CString> = Vec::new();
    for tok in cmdline.split_whitespace() {
        match CString::new(tok) {
            Ok(c) => cargs.push(c),
            Err(_) => return errno::EINVAL,
        }
    }
    let mut argv_ptrs: Vec<*const libc::c_char> = cargs.iter().map(|c| c.as_ptr()).collect();
    argv_ptrs.push(core::ptr::null());

    let Some(slot) = slot_for(raw) else {
        return errno::EINVAL;
    };
    let join = match prepare_join(raw, &slot) {
        Ok(j) => j,
        Err(e) => return e,
    };
    let proc = &slot.proc;
    let envp = proc.envp_ptrs();
    let parent = libc::getpid();

    let mut fds = [0i32; 2];
    if libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) != 0 {
        return errno::ERROR;
    }
    let (r, w) = (fds[0], fds[1]);
    let pid = libc::fork();
    if pid < 0 {
        libc::close(r);
        libc::close(w);
        return errno::ERROR;
    }
    if pid == 0 {
        // Child: stdio while `/dev/null` is the host's, then into the
        // workload, then exec. No allocation past this point.
        reset_signals();
        super::confine::bind_to_parent(parent);
        libc::close(r);
        if !wire_stdio(w) {
            libc::_exit(113);
        }
        if !join.enter() {
            libc::_exit(125);
        }
        // Isolated: the command runs inside the workload's pid namespace,
        // one fork further in; this process relays its exit status.
        let lifeline = if join.isolated {
            enter_pid_namespace()
        } else {
            -1
        };
        close_all_but(&[
            libc::STDIN_FILENO,
            libc::STDOUT_FILENO,
            libc::STDERR_FILENO,
            lifeline,
        ]);
        enter_as_workload(proc, parent, lifeline);
        exec_with(&argv_ptrs, &envp, proc);
    }

    // Parent: close the write end, drain the pipe into `data`
    // (truncating on overflow but still draining so the child never blocks)
    // until the child has exited and nothing is ready, then reap.
    libc::close(w);
    let cap = data.len();
    let mut written = 0usize;
    let mut scratch = [0u8; 4096];
    let mut status: libc::c_int = 0;
    let mut reaped = false;
    loop {
        let mut pfd = libc::pollfd {
            fd: r,
            events: libc::POLLIN,
            revents: 0,
        };
        // Once the child is gone, only what is already in the pipe is read.
        let ready = libc::poll(&mut pfd, 1, if reaped { 0 } else { 20 });
        if ready < 0 {
            if *libc::__errno_location() == libc::EINTR {
                continue;
            }
            break;
        }
        if ready > 0 {
            let n = libc::read(r, scratch.as_mut_ptr() as *mut libc::c_void, scratch.len());
            if n > 0 {
                let n = n as usize;
                if written < cap {
                    let take = n.min(cap - written);
                    data[written..written + take].copy_from_slice(&scratch[..take]);
                    written += take;
                }
                continue;
            }
            if n < 0 && *libc::__errno_location() == libc::EINTR {
                continue;
            }
            break; // EOF: every writer is gone
        }
        if reaped {
            break;
        }
        reaped = libc::waitpid(pid, &mut status, libc::WNOHANG) == pid;
    }
    libc::close(r);
    while !reaped {
        let rc = libc::waitpid(pid, &mut status, 0);
        reaped = rc == pid || (rc < 0 && *libc::__errno_location() != libc::EINTR);
    }
    arg[0..4].copy_from_slice(&(written as u32).to_le_bytes());
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        126
    }
}

/// HP_SIGNAL: deliver a signal to the container init's process group,
/// through its intermediate ([`relay`]) — the one process that may reap the
/// init, and so the one that knows its pid is still the init's when it
/// signals it. A workload already ended answers 0.
/// # Safety
/// Single-threaded platform dispatch only (process-global slot table).
pub unsafe fn hp_signal(raw: i32, arg: &[u8]) -> i32 {
    use crate::kernel::sys::errno;
    let Some(&signo) = arg.first() else {
        return errno::EINVAL;
    };
    let signo = signo as i32;
    let Some(mut slot) = slot_for(raw) else {
        return errno::EINVAL;
    };
    // An intermediate reaped here is gone with its init; one not yet reaped
    // keeps its pid, so the request below reaches it and no stranger.
    hp_poll_reap(&mut slot);
    if slot.reaped {
        return errno::OK; // already gone
    }
    // Thaw-then-signal: a frozen cgroup queues signals and handlers cannot
    // run — SIG_KILL and SIG_TERM alike thaw first so grace semantics stay
    // uniform.
    if slot.paused {
        hp_freeze_write(raw as usize, false);
        slot.paused = false;
    }
    if !relay(slot.pid, signo) {
        return errno::ERROR;
    }
    errno::OK
}

/// Non-blocking reap poll: latch the terminal state once the child is gone.
/// Shared by WAIT (state reporting) and PAUSE (a terminal workload must be
/// refused, so PAUSE needs the same freshness as WAIT). A workload that
/// exited on its own is told gone to the host providers here, as DESTROY
/// would: its address leaves the node.
unsafe fn hp_poll_reap(slot: &mut HpSlot) {
    if slot.reaped {
        return;
    }
    let mut status: libc::c_int = 0;
    let r = libc::waitpid(slot.pid, &mut status, libc::WNOHANG);
    if r == slot.pid {
        slot.reaped = true;
        super::host_lane::owner_facts::process_ended(slot.container_pid as u32);
        if libc::WIFEXITED(status) {
            slot.exit_state = HP_STATE_EXITED;
            slot.exit_code = libc::WEXITSTATUS(status);
        } else if libc::WIFSIGNALED(status) {
            slot.exit_state = HP_STATE_SIGNALLED;
            slot.exit_code = libc::WTERMSIG(status);
        }
    }
    // r == 0 → still running; r < 0 → already reaped elsewhere (leave running/unknown).
}

/// The host pid of sandbox `raw`'s init, while it runs: what a host
/// provider maps the sandbox's owner to.
///
/// # Safety
/// Single-threaded platform dispatch only (process-global slot table).
pub unsafe fn hp_container_pid(raw: i32) -> Option<u32> {
    let slot = slot_for(raw)?;
    if slot.reaped || slot.container_pid <= 0 {
        return None;
    }
    u32::try_from(slot.container_pid).ok()
}

/// HP_WAIT: non-blocking; returns [state:u8][code:i32 LE]. Caches the result.
/// # Safety
/// Single-threaded platform dispatch only (process-global slot table).
pub unsafe fn hp_wait(raw: i32, buf: &mut [u8]) -> i32 {
    use crate::kernel::sys::errno;
    if buf.len() < 5 {
        return errno::EINVAL;
    }
    let Some(mut slot) = slot_for(raw) else {
        return errno::EINVAL;
    };
    hp_poll_reap(&mut slot);
    if !slot.reaped && slot.paused {
        // Frozen and not exited → PAUSED, live, not terminal.
        // A workload that died BEFORE the freeze latched terminal in the
        // poll above and reports that; a frozen one cannot exit, so the two
        // never race. RESUME clears `paused`, so the next poll reflects
        // RUNNING.
        buf[0] = HP_STATE_PAUSED;
        buf[1..5].copy_from_slice(&0i32.to_le_bytes());
        return 5;
    }
    buf[0] = slot.exit_state;
    buf[1..5].copy_from_slice(&slot.exit_code.to_le_bytes());
    5
}

/// HP_PAUSE: freeze the sandbox via its cgroup's `cgroup.freeze`. Gated on
/// the container actually living in the per-sandbox cgroup (`cgrouped &&
/// contained`) — a workload whose best-effort cgroup setup failed gets
/// ENOSYS, and there is never a SIGSTOP fallback (a stopped process is
/// observable and thaw-able by its own children; the freezer is not).
/// Idempotent: PAUSE on paused returns 0. PAUSE on a terminal workload is a
/// state error — EINVAL, the backend's wrong-lifecycle-state convention (cf.
/// EXEC/TTY_OPEN before START).
///
/// # Safety
/// Single-threaded platform dispatch only (process-global slot table).
pub unsafe fn hp_pause(raw: i32) -> i32 {
    use crate::kernel::sys::errno;
    let Some(mut slot) = slot_for(raw) else {
        return errno::EINVAL;
    };
    hp_poll_reap(&mut slot);
    if slot.reaped {
        return errno::EINVAL; // terminal — ESTATE-class refusal
    }
    if !(slot.cgrouped && slot.contained) {
        return errno::ENOSYS; // this workload has no working freezer
    }
    if slot.paused {
        return errno::OK;
    }
    if !hp_freeze_write(raw as usize, true) {
        return errno::ERROR;
    }
    slot.paused = true;
    errno::OK
}

/// HP_RESUME: thaw a paused sandbox (`cgroup.freeze` = 0). Idempotent:
/// RESUME on a running workload returns 0; a terminal workload is also 0
/// (it is by definition not paused — thawing a corpse is a no-op).
/// # Safety
/// Single-threaded platform dispatch only (process-global slot table).
pub unsafe fn hp_resume(raw: i32) -> i32 {
    use crate::kernel::sys::errno;
    let Some(mut slot) = slot_for(raw) else {
        return errno::EINVAL;
    };
    if !(slot.cgrouped && slot.contained) {
        return errno::ENOSYS; // same per-workload gate as PAUSE
    }
    if !slot.paused {
        return errno::OK;
    }
    if !hp_freeze_write(raw as usize, false) {
        return errno::ERROR;
    }
    slot.paused = false;
    errno::OK
}

/// HP_DESTROY: kill (SIGTERM → brief grace → SIGKILL), reap, free the slot.
/// The container's mounts live in its own mount namespace and vanish with it,
/// so there is nothing to unmount on the host.
/// # Safety
/// Single-threaded platform dispatch only: mutates the process-global
/// sandbox slot table without synchronization.
pub unsafe fn hp_destroy(raw: i32) -> i32 {
    use crate::kernel::sys::errno;
    let Some(mut slot) = slot_for(raw) else {
        return errno::EINVAL;
    };
    // Its sessions first: their processes hold its namespaces and cgroup.
    close_sandbox_sessions(raw);
    if slot.start_w >= 0 {
        libc::close(slot.start_w);
        slot.start_w = -1;
    }
    // Thaw-then-destroy: frozen, the init could never run a TERM handler
    // and the graceful window below would always escalate to SIGKILL —
    // thaw first so DESTROY-on-paused keeps the same grace semantics as
    // DESTROY-on-running.
    if slot.paused {
        hp_freeze_write(raw as usize, false);
        slot.paused = false;
    }
    // As for SIGNAL: a container whose intermediate already exited is not
    // signalled.
    hp_poll_reap(&mut slot);
    if !slot.reaped && slot.pid > 0 {
        // Through the intermediate, to the init's process group: SIGKILL to
        // PID 1 of a pid ns tears the whole namespace down, and a null
        // sandbox's intermediate kills every process left once its init has
        // ended. A handler-less init ignores SIGTERM from an ancestor pid
        // namespace, so the grace simply elapses and SIGKILL settles it.
        let mut status: libc::c_int = 0;
        let mut gone = false;
        if relay(slot.pid, libc::SIGTERM) {
            for _ in 0..50 {
                if libc::waitpid(slot.pid, &mut status, libc::WNOHANG) == slot.pid {
                    gone = true;
                    break;
                }
                libc::usleep(2000); // 2ms × 50 = 100ms grace
            }
        }
        if !gone {
            // An intermediate that cannot take the request is killed
            // itself: its init follows by its lifeline.
            if !relay(slot.pid, libc::SIGKILL) {
                libc::kill(slot.pid, libc::SIGKILL);
            }
            while libc::waitpid(slot.pid, &mut status, 0) < 0
                && *libc::__errno_location() == libc::EINTR
            {}
        }
    }
    if slot.pidfd >= 0 {
        libc::close(slot.pidfd);
    }
    // Its address leaves the node: the host providers are told it is gone.
    super::host_lane::owner_facts::process_ended(slot.container_pid as u32);
    if slot.out_r >= 0 {
        libc::close(slot.out_r);
    }
    let had_cgroup = slot.cgrouped;
    *slot = HP_EMPTY;
    // The container is reaped now, so its cgroup.procs is empty and rmdir works.
    if had_cgroup {
        hp_remove_cgroup(raw as usize);
    }
    errno::OK
}

// ---- the network namespace ---------------------------------------------------

/// SIOCSIFFLAGS IFF_UP on `name` using `sock`. Returns 0 or -1.
///
/// # Safety
/// `sock` is an open socket; async-signal-safe (ioctls only).
unsafe fn if_up(sock: i32, name: &[u8; 16]) -> i32 {
    let mut req: libc::ifreq = core::mem::zeroed();
    for (i, b) in name.iter().enumerate() {
        req.ifr_name[i] = *b as libc::c_char;
    }
    if libc::ioctl(sock, libc::SIOCGIFFLAGS, &mut req) != 0 {
        return -1;
    }
    req.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short;
    if libc::ioctl(sock, libc::SIOCSIFFLAGS, &req) != 0 {
        return -1;
    }
    0
}

/// Wait until `container_pid` is in its own network namespace (its
/// `/proc/<pid>/ns/net` differs from ours: the child unshares after the
/// fork), then bring its `lo` up from a short-lived helper that joins the
/// namespace — the dispatch thread's own namespace never changes. Doubles as
/// the fail-closed gate: a child that died (an unprivileged unshare) or
/// never diverged fails the spawn. Returns 0 or a negative errno.
fn own_netns_ready(container_pid: i32) -> i32 {
    use crate::kernel::sys::errno;
    // Our own namespace link must be readable — without it divergence cannot
    // be verified, and an unverifiable gate must refuse, not wave through.
    let Ok(own) = std::fs::read_link("/proc/self/ns/net") else {
        return errno::ERROR;
    };
    let path = format!("/proc/{container_pid}/ns/net");
    // ~1 s ceiling: 2000 × 500 µs. The divergence normally lands in the first
    // few iterations; the ceiling only bounds the failure path.
    let mut diverged = false;
    for _ in 0..2000 {
        match std::fs::read_link(&path) {
            Ok(theirs) if theirs != own => {
                diverged = true;
                break;
            }
            Ok(_) => {}
            // Child gone (died before/at unshare) — fail fast.
            Err(_) => return errno::ERROR,
        }
        std::thread::sleep(std::time::Duration::from_micros(500));
    }
    if !diverged {
        return errno::ERROR;
    }
    // Everything the helper needs is made before the fork: it touches only
    // its stack and libc between fork and _exit.
    let path_z = format!("{path}\0");
    let mut lo = [0u8; 16];
    lo[..2].copy_from_slice(b"lo");
    // SAFETY: fork + setns run in a short-lived helper child that only makes
    // libc calls and _exits; the parent only waitpids it. Called from
    // single-threaded platform dispatch.
    unsafe {
        let child = libc::fork();
        if child < 0 {
            return errno::ERROR;
        }
        if child == 0 {
            let fd = libc::open(
                path_z.as_ptr() as *const libc::c_char,
                libc::O_RDONLY | libc::O_CLOEXEC,
            );
            if fd < 0 {
                libc::_exit(10);
            }
            if libc::setns(fd, libc::CLONE_NEWNET) != 0 {
                libc::_exit(11);
            }
            libc::close(fd);
            let sock = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
            if sock < 0 {
                libc::_exit(12);
            }
            if if_up(sock, &lo) != 0 {
                libc::_exit(13);
            }
            libc::_exit(0);
        }
        let mut status: libc::c_int = 0;
        loop {
            let r = libc::waitpid(child, &mut status, 0);
            if r == child {
                break;
            }
            if r < 0 && *libc::__errno_location() == libc::EINTR {
                continue;
            }
            return errno::ERROR;
        }
        if libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0 {
            0
        } else {
            errno::ERROR
        }
    }
}
