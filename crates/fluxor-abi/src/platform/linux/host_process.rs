// Platform: linux host-process operations (contract class `host_process`).
//
// Layer: platform/linux (host-specific, unstable). Host-PROCESS mechanics —
// the host-process source (root, argv, environment, identity), command
// execution and terminal sessions joined to a workload, a workload's own
// output, commands the node runs itself — are one backend's implementation
// vocabulary, not native Fluxor workload semantics, so they live here rather
// than in the stable `workload` contract. The native surface is
// CREATE/START/WAIT/SIGNAL/DESTROY/PAUSE/RESUME/CAPS/OPTIONS.
//
// Who serves what:
// - The node's own commands ([`PROC_SPAWN`] and the ops on its handles) are
//   the host platform's: the runtime runs them itself, confined.
// - Host-process workloads are the host's workload provider's, a host
//   provider of the node graph (`linux_workload`), reached by binding the
//   name `host` (`kernel::BIND`) for `workload` (CREATE, LOOKUP, DESTROY by
//   identity, CAPS, OPTIONS through the bound handle, every other op through
//   the handle CREATE minted) and for this contract's [`CAPS`].
// - A command or a terminal joined to a running workload, and a workload's
//   own output, are **sessions** ([`session`]) on one of the workload
//   provider's lanes, never calls: one lane per (owner, consumer), the
//   sessions multiplexed on it by number.
//
// Calling convention: every op names what it acts on in the handle slot. A
// spawned command is a handle [`PROC_SPAWN`] mints and the ops on it take;
// [`PROC_SPAWN`] and [`CAPS`] take `-1` (or the `host` binding). All fields
// little-endian. The class is present only where the linux host platform
// registered it — an unregistered class returns `UNKNOWN_OP`, which IS the
// discovery. Every op needs the `host_process.exec` grant, which a gated
// module never holds.

/// Provider contract class for host-process ops.
pub const CLASS: u16 = super::super::super::registry::host_process::ID;

/// Sessions on the workload provider's lanes: a command or a terminal
/// joined to a running workload, and a workload's own output. A lane is the
/// provider's under its module name (the node graph names it as a lane
/// endpoint); its records are `tlv16`-framed, `[kind:u8][len:u16][body]`,
/// each body little-endian and beginning with the session number the
/// consumer chose (`u32`, unique among its open sessions on the lane).
///
/// A session names its workload by the identity its CREATE named. Only a
/// lane whose owner is the node (the node agent's) or the workload's own
/// owner opens one on it; any other is refused `DENIED`.
///
/// Flow: every output-bearing session starts with [`INITIAL_CREDIT`] bytes
/// of credit, and the provider sends [`OUTPUT`] only within the credit the
/// consumer has granted ([`CREDIT`]). Overload is declared per kind: a
/// command's and a terminal's output wait (the process blocks on its
/// output, never losing a byte); a workload's own output is held up to
/// [`LOG_HOLD`] bytes, the oldest dropped past it and counted ([`DROPPED`]).
pub mod session {
    // ---- consumer → provider ----
    /// `[session:u32][kind:u8][identity:16][rows:u16][cols:u16][command]`:
    /// open a session of `kind` on the workload of `identity`. `command`
    /// (UTF-8, words split on whitespace) is what an [`EXEC`] or a [`TTY`]
    /// runs, joined to the workload as its own processes are; `rows` and
    /// `cols` size a terminal (0 for the others). Answered [`OPENED`] or
    /// [`REFUSED`].
    pub const OPEN: u8 = 0x01;
    /// `[session:u32][bytes]`: the session's standard input (a command's or
    /// a terminal's).
    pub const INPUT: u8 = 0x02;
    /// `[session:u32]`: the session's input is over.
    pub const EOF: u8 = 0x03;
    /// `[session:u32][rows:u16][cols:u16]`: a terminal's window.
    pub const RESIZE: u8 = 0x04;
    /// `[session:u32][signal:u32]`: the portable signal (`workload::SIG_*`)
    /// to the session's process group.
    pub const SIGNAL: u8 = 0x05;
    /// `[session:u32][bytes:u32]`: the consumer can take `bytes` more of
    /// the session's output.
    pub const CREDIT: u8 = 0x06;
    /// `[session:u32]`: end the session: a command's or a terminal's
    /// process is killed and reaped, a workload's output stops being
    /// sent. Answered [`EXITED`] once it has.
    pub const CLOSE: u8 = 0x07;

    // ---- provider → consumer ----
    /// `[session:u32]`: the session is open.
    pub const OPENED: u8 = 0x81;
    /// `[session:u32][answer:i32]`: the session did not open (`INVALID`
    /// before START or while paused, `NO_SUBJECT` once the workload's process is
    /// gone, `NOT_FOUND` for no such workload, `DENIED` for one this lane's
    /// owner may not act on, `NO_MEMORY` with every session in use).
    pub const REFUSED: u8 = 0x82;
    /// `[session:u32][bytes]`: output (a command's merged standard output
    /// and error, a terminal's, or the workload's own).
    pub const OUTPUT: u8 = 0x83;
    /// `[session:u32][bytes:u64]`: a workload's own output dropped, oldest
    /// first, since the last such record.
    pub const DROPPED: u8 = 0x84;
    /// `[session:u32][code:i32]`: the session is over, after its last
    /// [`OUTPUT`]: the process's exit code (0–255, `128 + signal` when a
    /// signal ended it), or for a workload's output the workload's own.
    pub const EXITED: u8 = 0x85;

    // ---- kinds ----
    /// A one-shot command joined to the workload.
    pub const EXEC: u8 = 0;
    /// An interactive terminal joined to the workload.
    pub const TTY: u8 = 1;
    /// The workload's own merged standard output and error.
    pub const LOG: u8 = 2;

    /// Credit a session starts with.
    pub const INITIAL_CREDIT: u32 = 64 << 10;
    /// What the provider holds of a workload's own output past the
    /// consumer's credit before it drops the oldest.
    pub const LOG_HOLD: usize = 256 << 10;
    /// The most one [`OUTPUT`] carries.
    pub const OUTPUT_MAX: usize = 16 << 10;
    /// Bytes of an [`OPEN`] before its command.
    pub const OPEN_HEAD: usize = 4 + 1 + 16 + 2 + 2;
    /// The lane's `tlv16` header: `[kind:u8][len:u16]`.
    pub const FRAME_HDR: usize = 3;
}

/// Host-only `source_kind` for the workload CREATE header: the source-ref
/// carries explicit host-process spawn params, realized by the linux
/// host-process backend. Little-endian, every part length-prefixed and
/// present, nothing after the last:
/// ```text
///   [flags:u8]                    SRC_ISOLATED: own namespaces (needs
///                                 privilege) — set exactly when the
///                                 header's posture is ISOLATED or
///                                 HARDENED, else INVALID;
///                                 SRC_ROOT_READ_ONLY: the root is
///                                 read-only once the process starts
///                                 (needs SRC_ISOLATED, else INVALID);
///                                 SRC_CAP_ADD: the cap_add part follows
///                                 the groups part; SRC_NO_SYSCALL_FILTER:
///                                 no system-call filter;
///                                 SRC_OWN_NETWORK: a network namespace of
///                                 its own (needs SRC_ISOLATED, else
///                                 INVALID); SRC_NET: the net part follows
///                                 the cap_add part (needs SRC_OWN_NETWORK,
///                                 else INVALID). Any other bit is INVALID
///   [rootfs_len:u16][rootfs]      the root to pivot into; empty = none
///   [argv_len:u16][argv]          NUL-separated tokens, at least one
///   [env_len:u16][env]            NUL-separated `NAME=VALUE`: the WHOLE
///                                 environment — nothing of the runtime's
///                                 own reaches the process (`HOME` is added
///                                 when absent); a bare argv[0] is looked up
///                                 on this `PATH`
///   [cwd_len:u16][cwd]            absolute; empty = `/`
///   [user_len:u16][user]          `uid[:gid]` | `name[:group]` (resolved in
///                                 the root's /etc/passwd, /etc/group, read
///                                 inside the root); empty = uid 0 of the
///                                 workload's own identities. The id
///                                 4294967295 is INVALID; an isolated
///                                 workload's uid, gid or group of 65536 or
///                                 more is DENIED (its identities are the
///                                 65536 of its own user namespace)
///   [groups_len:u16]              1 + 4n
///     [groups_flags:u8]           GROUPS_STRICT: the process holds the
///                                 primary gid and the listed ones only;
///                                 clear: also every group the root's
///                                 /etc/group names the user a member of.
///                                 Any other bit is INVALID
///     [gid:u32 × n]               numeric supplementary groups, added to
///                                 the user's
///   [cap_add_len:u16]             8; present only with SRC_CAP_ADD
///     [cap_add:u64]               capabilities granted beyond the
///                                 defaults, bit n = capability n
///                                 (capabilities(7) numbering), held inside
///                                 the workload's own user namespace. A
///                                 number past the host's last is INVALID;
///                                 one past the operator's ceiling, DENIED
///   [net_len:u16][net]            present only with SRC_NET: the
///                                 workload's network declarations
///                                 ([`net`])
/// ```
/// Policy: the workload provider checks every CREATE against the
/// operator's policy, which reaches it from the node's spawner, never from
/// the runtime, and refuses (`DENIED`) a volume or a root outside the
/// policy's source roots, an isolated workload where the host cannot give
/// it a user namespace of its own, a `cap_add` past the policy's ceiling,
/// and a SHARED workload where the policy allows none.
///
/// Identities: an ISOLATED workload runs in a user namespace of its own,
/// whose 65536 identities are a slice of the policy's range, the slice its
/// sandbox slot names; its uid 0 is not the host's. Its root and volumes are
/// mounted mapped through that namespace, so the files it makes land with
/// the identities it names (uid 0 on disk is its uid 0), and a volume
/// several workloads share reads the same to each. A filesystem that cannot
/// be mounted mapped refuses the CREATE (`EOPNOTSUPP`, the log naming the
/// filesystem): no isolated workload runs without its namespace. A SHARED
/// workload runs in the host's namespaces under the identities of its own
/// slice of the range.
///
/// Confinement: every process of the workload — its own, an [`session::EXEC`]
/// and a [`session::TTY`] session — execs with `no_new_privs`, with these
/// capabilities, and under the system-call filter:
/// - The bounding set is cut to the granted set: the OCI default
///   capabilities (CHOWN, DAC_OVERRIDE, FSETID, FOWNER, MKNOD, NET_RAW,
///   SETGID, SETUID, SETFCAP, SETPCAP, NET_BIND_SERVICE, SYS_CHROOT, KILL,
///   AUDIT_WRITE) and `cap_add`.
/// - Running as uid 0, the process holds the granted set effective and
///   permitted, nothing inheritable or ambient. Running as any other uid it
///   holds `cap_add` only, in every set including ambient, so the added
///   capabilities survive its exec; with no addition it holds none. An
///   ISOLATED workload holds them in its own user namespace alone.
/// - The system-call filter is an allowlist modelled on the Docker default
///   seccomp profile: the architecture is checked first (a foreign one,
///   32-bit compat included, kills the process); a call off the list
///   answers `EPERM`; `clone` and `unshare`
///   are allowed without namespace flags only, `clone3` answers `UNKNOWN_OP`,
///   `personality` takes the plain Linux personalities only, `socket` every
///   family but `AF_VSOCK`; calls the profile ties to a capability (mount
///   and namespace creation to SYS_ADMIN, `ptrace` relatives to SYS_PTRACE,
///   the clock to SYS_TIME, and the rest) are allowed when it is granted.
///   SRC_NO_SYSCALL_FILTER runs the workload without it. Where [`CAPS`]
///   lacks [`caps::SYSCALL_FILTER`] no filter is installed.
/// - At posture HARDENED, SRC_CAP_ADD with a non-zero `cap_add`, and
///   SRC_NO_SYSCALL_FILTER, are INVALID.
///
/// Lifetime: a workload does not outlive the workload provider that runs it.
/// Each workload has an intermediate process between the provider and its
/// init, which relays the init's status exactly (an exit code as itself, a
/// terminating signal as that signal). When the provider is gone the
/// intermediate kills the init, and the runtime releases the owners it ran.
/// SIGNAL and DESTROY reach the init's process group through the
/// intermediate, the one process that reaps the init, so a signal never
/// reaches a process that took the init's pid after it ended. With ISOLATED
/// the init is PID 1 of the workload's pid namespace, so every process in
/// it ends with it. With SHARED the intermediate is a child subreaper: when
/// the init ends — by itself, by SIGNAL or DESTROY, or with the provider —
/// every process the workload started that is still running is killed and
/// reaped, whatever process group or session it moved to. A command and a
/// terminal session of an ISOLATED workload run inside its pid namespace,
/// behind an intermediate of their own that relays their status the same
/// way.
///
/// Devices (SRC_ISOLATED with a rootfs): the root and every volume are
/// `nodev`, and `/dev` is the workload's own memory filesystem (mode 0755,
/// nosuid, noexec, nodev) holding the host's null, zero, full, random,
/// urandom and tty bound in, `pts` (a new devpts instance, ptmxmode 0666),
/// `shm` (a memory filesystem of at most 64 MiB, or the workload's memory
/// quota when that is smaller), and the links fd, stdin, stdout, stderr and
/// ptmx, each mounted by the workload's init inside its own namespaces.
/// `/proc` is a new instance (nosuid, noexec, nodev) showing the workload's
/// pid namespace, with `sys`, `sysrq-trigger`, `irq`, `bus` and `fs`
/// read-only and `acpi`, `asound`, `kcore`, `keys`, `latency_stats`,
/// `sched_debug`, `scsi`, `timer_list` and `timer_stats` masked (the Docker
/// defaults); a node that itself runs under a masked `/proc` cannot mount
/// one in a user namespace and refuses the workload. A command or a terminal
/// session joins the namespaces of the init itself, through a pid
/// descriptor: once the init has ended it is `NO_SUBJECT`. The root is entered
/// with `pivot_root(2)`: a host whose own root is the initial ramfs, where
/// that is refused, runs no isolated workload with a rootfs (the init exits
/// 123). An isolated workload needs Linux 5.12 (`mount_setattr`) and
/// pid-descriptor `setns` (5.8); a kernel without them fails it rather than
/// isolate it less. An isolated workload without a rootfs shares the host's
/// filesystem and `/proc`.
/// Read-only root: the root mount alone is made read-only, last — after
/// the volumes, the fresh `/proc` and the working directory are in place —
/// so a volume keeps its own access and a missing working directory is
/// created all the same.
///
/// NOT a workload package or OCI format: the backend reads no files but the user
/// databases of the workload's own root; the orchestrator composes the
/// params. Malformed → `INVALID`. The native contract defines only
/// `SOURCE_FMOD_GRAPH = 0`; nonzero kinds are backend-defined.
pub const SOURCE_HOST_PROCESS: u8 = 1;

/// Source `flags` bit: the workload gets namespaces of its own.
pub const SRC_ISOLATED: u8 = 1 << 0;
/// Source `flags` bit: the workload's root is read-only (with
/// [`SRC_ISOLATED`] only).
pub const SRC_ROOT_READ_ONLY: u8 = 1 << 1;
/// Source `flags` bit: a `cap_add` part follows the groups part.
pub const SRC_CAP_ADD: u8 = 1 << 2;
/// Source `flags` bit: the workload runs without a system-call filter.
pub const SRC_NO_SYSCALL_FILTER: u8 = 1 << 3;
/// Source `flags` bit: the workload gets a network namespace of its own,
/// with only `lo` up (with [`SRC_ISOLATED`] only). Its address, the name
/// service it asks and the endpoints it may bind are the node's net
/// provider's to give it, from the node agent (`net::identity` on the
/// provider's `addr_ctl`, the owner plan's grants); without the bit it
/// shares the host's network.
pub const SRC_OWN_NETWORK: u8 = 1 << 4;
/// Source `flags` bit: the net part ([`net`]) follows the cap_add part
/// (with [`SRC_OWN_NETWORK`] only).
pub const SRC_NET: u8 = 1 << 5;
/// Source `groups_flags` bit: the listed groups and the primary only.
pub const GROUPS_STRICT: u8 = 1 << 0;

/// A workload's network declarations: what its own network namespace needs
/// beyond its address, set up by the workload provider before the
/// workload's first process starts and gone with the namespace. The
/// workload holds no capability for any of it (no `CAP_NET_ADMIN`,
/// `CAP_NET_RAW` or `CAP_MKNOD`): it declares, the platform realizes.
///
/// The part is `[count:u8]` then `count` entries, each
/// `[kind:u8][len:u8][body: len bytes]`, at most [`net::MAX_ENTRIES`];
/// addresses are IPv4, four bytes in network order. A malformed part, an
/// unknown kind, or an entry that breaks a rule below is `INVALID`:
///
/// - [`net::INTERFACE`] `[type:u8][mtu:u16][prefix_len:u8][addr:4]
///   [name_len:u8][name]`: a device of `type` ([`net::TUN`] or
///   [`net::TAP`]) named `name` (1..=15 bytes of `[A-Za-z0-9_.-]`, not
///   `lo` and not the uplink's), in the workload's namespace, up, with
///   `mtu` (0: the kernel's default) and `addr/prefix_len` (`prefix_len`
///   0: no address). It persists for the workload's life, owned by the
///   workload's uid 0, so the workload attaches to it with `TUNSETIFF` on
///   `/dev/net/tun` — bound into its `/dev` — and never creates one. Names
///   are distinct.
/// - [`net::ROUTE`] `[addr:4][prefix_len:u8][via_len:u8][via]`: a route in
///   the workload's namespace to `addr/prefix_len` through the interface
///   this part declares named `via`. The workload serves that prefix
///   itself (a tunnel's clients). Prefixes are distinct.
/// - [`net::EGRESS`] `[addr:4][prefix_len:u8][translate:u8]`: traffic from
///   `addr/prefix_len` that leaves the workload's namespace through its
///   uplink is translated (`translate` [`net::MASQUERADE`]: to the
///   workload's own address). The prefix lies within one this part routes
///   ([`net::ROUTE`]): a workload translates only traffic it routes. The
///   rule matches the uplink by not being a declared interface or `lo`, so
///   the workload never names it.
///
/// Only these, and only inside the workload's own namespace: what lies
/// beyond it (the workload's address, its translation onward, its ports)
/// stays the node's net provider's.
pub mod net {
    /// A TUN or TAP device.
    pub const INTERFACE: u8 = 1;
    /// A route through a declared interface.
    pub const ROUTE: u8 = 2;
    /// Translation of a routed prefix's traffic leaving through the
    /// uplink.
    pub const EGRESS: u8 = 3;
    /// [`INTERFACE`] type: a layer-3 device.
    pub const TUN: u8 = 0;
    /// [`INTERFACE`] type: a layer-2 device.
    pub const TAP: u8 = 1;
    /// [`EGRESS`] translation: to the workload's own address.
    pub const MASQUERADE: u8 = 0;
    /// Most entries one part holds.
    pub const MAX_ENTRIES: usize = 16;
    /// The longest interface name (`IFNAMSIZ - 1`).
    pub const NAME_MAX: usize = 15;
}

/// What the host's workload provider realizes of the source above, through
/// the `host` binding (the platform's own answers 0: it runs no source).
/// `arg` out is exactly 4 bytes, the `u32` LE [`caps`] word; no `data`.
/// Returns 0. A bit is set only when the provider holds what the feature
/// needs, so a writer that reads it never sends a request it would refuse.
pub use super::super::super::registry::host_process::CAPS;

/// [`CAPS`] bits.
pub mod caps {
    /// [`super::SRC_ROOT_READ_ONLY`] is honoured.
    pub const ROOT_READ_ONLY: u32 = 1 << 0;
    /// Numeric supplementary groups are applied.
    pub const GROUPS: u32 = 1 << 1;
    /// [`super::GROUPS_STRICT`] is honoured.
    pub const GROUPS_STRICT: u32 = 1 << 2;
    /// [`super::SRC_CAP_ADD`] is honoured, within the policy's ceiling: a
    /// capability past it is `DENIED`.
    pub const CAP_ADD: u32 = 1 << 3;
    /// A workload runs under the default system-call filter, and
    /// [`super::SRC_NO_SYSCALL_FILTER`] runs one without it.
    pub const SYSCALL_FILTER: u32 = 1 << 4;
    /// The node runs in the `rooted` privilege mode: started as the host's
    /// root and split across identities of its own. A workload may share
    /// the host's network (no [`super::SRC_OWN_NETWORK`]) and a volume may
    /// be block-backed. Clear on a node in the `user` mode, which never
    /// held root: there a workload always has a network of its own, and
    /// the volume provider runs no device op (`host_mount::caps::DEVICE_OPS`
    /// clear). A node agent's admission reads the mode here rather than
    /// infer it.
    pub const ROOTED: u32 = 1 << 5;
    /// [`super::SRC_NET`] is honoured: the provider realizes the network
    /// declarations ([`super::net`]) in a workload's own namespace.
    pub const NET: u32 = 1 << 6;
}

/// Kill the command if still running, reap it, and free its slot, through
/// its handle; the handle closes. No `arg`. Returns 0.
pub use super::super::super::registry::host_process::PROC_CLOSE;
/// Read the command's merged stdout and stderr, through its handle. `arg`
/// out = the output, at most [`PROC_READ_MAX`] bytes; returns the bytes
/// written, 0 when nothing is ready this step.
pub use super::super::super::registry::host_process::PROC_READ;
/// Run a command on the node itself (not in a workload): `handle = -1`, no
/// `arg`; `data` in = the command line (UTF-8, words split on whitespace).
/// A command runs with the node's authority, so a caller acting with an
/// authority of its own is refused `DENIED`. The executable must be on the
/// node's allowlist, which the operator configures for the host runtime
/// (empty unless configured: nothing runs); it starts in the configured
/// working directory with only the configured environment names. Returns
/// the command's handle, `DENIED` for a command off the allowlist, `NO_MEMORY`
/// with every slot in use. The command is its spawner's owner's, and is
/// killed when that owner is released.
pub use super::super::super::registry::host_process::PROC_SPAWN;
/// Whether the command has finished, through its handle: `IN_PROGRESS`
/// while it runs or output is still to be read (the caller is woken at the
/// command's next output, its output's end or its exit), 0 once it has
/// exited and every byte was read. On 0, `arg` out `[code:i32]`
/// ([`PROC_STATUS_ARG_LEN`]) receives its exit code (i32 LE): `128 +
/// signal` when a signal ended it, -1 when it could not be read. A command
/// past the configured timeout is killed and reported so.
pub use super::super::super::registry::host_process::PROC_STATUS;

/// Most bytes one [`PROC_READ`] answers (its `arg` bound).
pub const PROC_READ_MAX: usize = 1024;
/// [`PROC_STATUS`]'s `arg` length.
pub const PROC_STATUS_ARG_LEN: usize = 4;

/// `workload` `CAPS` source-kind bit for [`SOURCE_HOST_PROCESS`], the linux
/// backend's own kind.
pub const CAPS_SOURCE_HOST_PROCESS: u32 =
    super::super::super::contracts::workload::caps::source_kind(SOURCE_HOST_PROCESS);
