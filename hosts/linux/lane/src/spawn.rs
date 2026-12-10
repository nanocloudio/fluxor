//! Starting a provider process: the spawner's work
//! ([`crate::spawner`]), never the runtime's.
//!
//! The child starts with the environment it is given and nothing else
//! besides [`LANE_ENV`], its stdin and stdout on `/dev/null`, its stderr the
//! spawner's (the runtime's), in a process group of its own, and holding
//! exactly one inherited descriptor beyond stdio: the lane's control socket,
//! at descriptor 3, which [`LANE_ENV`] names. Rings travel over that socket
//! later (`SCM_RIGHTS`); nothing else is inherited, whatever the spawner
//! has open. It runs under the identity and holds the capabilities and
//! groups its [`Privilege`] and [`ChildIdentity`] name and no others
//! ([`crate::privilege`]); every signal disposition the spawner set is
//! put back to its default (a terminal's provider keeps its interrupts
//! ignored, [`Launch::terminal`]).
//!
//! A provider asks the kernel for a signal when its parent dies
//! (`PR_SET_PDEATHSIG`), and "parent" there means the thread that forked
//! it: the spawner forks every provider from one thread that lives as long
//! as its session.
//!
//! The binary is opened before the fork, with the privileges that found it,
//! and executed by the descriptor of its sealed copy once the child has
//! given them up, so the path itself need not resolve for the child.

use std::ffi::{CString, OsString};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use crate::privilege::{self, ChildIdentity, Privilege};

/// The descriptor a provider finds its control socket at.
pub const LANE_FD: RawFd = 3;

/// The environment variable that tells a provider it was started on a lane:
/// its value is [`LANE_FD`]. A descriptor 3 that happens to be open (a
/// caller's `flock` lock, a shell redirection) is not a lane.
pub const LANE_ENV: &str = "FLUXOR_LANE_FD";

/// One process to start.
pub struct Launch {
    pub binary: PathBuf,
    /// The SHA-256 the binary must have: it is hashed through the
    /// descriptor it is then executed by, so what runs is what was checked.
    pub pin: [u8; 32],
    /// The provider's own parameter string, its first argument.
    pub args: String,
    /// What the runtime tells the provider of its own, its second argument
    /// when not empty ([`crate::provider::told`]).
    pub told: String,
    /// The whole environment the provider starts with.
    pub env: Vec<(OsString, OsString)>,
    /// The capabilities it keeps.
    pub privilege: Privilege,
    /// The identity it runs under; `None` for the spawner's own (a spawner
    /// that cannot change identity).
    pub identity: Option<ChildIdentity>,
    /// It holds a secret: it is started so that it cannot be inspected or
    /// dumped by any process without privilege over it, the runtime's
    /// identity included (the executed copy is not readable to it, which
    /// makes the process non-dumpable from its first instruction).
    pub secret: bool,
    /// It serves the runtime's terminal: it inherits the runtime's stdin
    /// and stdout and stays in the runtime's process group (a process
    /// outside the terminal's foreground group that reads it is stopped by
    /// `SIGTTIN`, one that sets its modes by `SIGTTOU`), and starts with
    /// `SIGINT`, `SIGQUIT` and `SIGTERM` ignored: the terminal's keys and a
    /// group-wide stop reach the runtime, which stops its providers in
    /// order; the runtime's death reaches it as `SIGHUP`, not `SIGKILL`, so
    /// it can put the terminal's modes back. Every other provider has stdin and stdout on `/dev/null` and
    /// a process group of its own.
    pub terminal: bool,
    /// Its end of a provider-to-provider link the spawner made
    /// ([`crate::link`]), placed at [`crate::link::LINK_FD`] and named by
    /// [`crate::link::LINK_ENV`].
    pub link: Option<OwnedFd>,
    /// The control group it starts in: the leaf the spawner made for it
    /// inside the subtree its policy gives it, entered before it gives up
    /// the spawner's privileges.
    pub cgroup: Option<PathBuf>,
    /// The node namespace's user and mount namespaces (`(user, mnt)`, held
    /// by the spawner for the call), entered after the control group and
    /// before the capabilities are cut ([`crate::node_ns`]): entering a
    /// user namespace grants every capability in it and resets the
    /// bounding set, so the cut to [`Launch::privilege`] comes after.
    pub enter: Option<(RawFd, RawFd)>,
}

/// Start `launch` from `binary` (a regular file opened by the caller),
/// which must hash to `launch.pin`, with `sock` as its descriptor 3. What
/// is hashed is what runs: the bytes are copied into a sealed memfd as they
/// are hashed, and the child executes that copy, which nothing can change
/// after the check. `InvalidData` for another binary.
pub(crate) fn start(launch: Launch, binary: &OwnedFd, sock: &OwnedFd) -> std::io::Result<Child> {
    let (digest, sealed) = sealed_copy(binary)?;
    if digest != launch.pin {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "the provider binary is not the one the node image pins",
        ));
    }
    if launch.secret {
        // Execute-only to the child: a binary its identity cannot read
        // makes the exec non-dumpable, so nothing without privilege over
        // the provider traces it or reads its memory or environment.
        // SAFETY: integer arguments on a descriptor this function owns.
        if unsafe { libc::fchmod(sealed.as_raw_fd(), 0o111) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    start_opened(launch, &sealed, sock)
}

/// Copy the file `fd` opens into a fresh memfd, hashing it on the way, and
/// seal the copy against every change (`F_SEAL_WRITE | F_SEAL_SHRINK |
/// F_SEAL_GROW | F_SEAL_SEAL`). The SHA-256 of the bytes copied, and the
/// sealed copy, above the lane's descriptor.
pub fn sealed_copy(fd: &OwnedFd) -> std::io::Result<([u8; 32], OwnedFd)> {
    use std::io::Write;
    use std::os::unix::fs::FileExt;
    let name = c"fluxor-provider";
    let flags = libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING;
    // SAFETY: a NUL-terminated name, live for the call; integer flags.
    let mut raw = unsafe { libc::memfd_create(name.as_ptr(), flags | libc::MFD_EXEC) };
    if raw < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::InvalidInput {
        // A kernel that predates MFD_EXEC makes every memfd executable.
        // SAFETY: as above.
        raw = unsafe { libc::memfd_create(name.as_ptr(), flags) };
    }
    if raw < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `raw` was just made and is owned by nothing else.
    let copy = unsafe { OwnedFd::from_raw_fd(raw) };
    let src = std::fs::File::from(fd.try_clone()?);
    let mut dst = std::fs::File::from(copy.try_clone()?);
    let mut h = fluxor_sdk::crypto::sha256::Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut at = 0u64;
    loop {
        let n = src.read_at(&mut buf, at)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        dst.write_all(&buf[..n])?;
        at += n as u64;
    }
    drop(dst);
    let seals = libc::F_SEAL_WRITE | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
    // SAFETY: integer arguments on a descriptor this function owns.
    if unsafe { libc::fcntl(copy.as_raw_fd(), libc::F_ADD_SEALS, seals) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok((h.finalize(), above_lane(copy)?))
}

/// `fd`, moved above the lane's descriptor and the link's, which the child
/// places over whatever holds them.
fn above_lane(fd: OwnedFd) -> std::io::Result<OwnedFd> {
    if fd.as_raw_fd() > crate::link::LINK_FD {
        return Ok(fd);
    }
    // SAFETY: integer arguments only.
    let high = unsafe {
        libc::fcntl(
            fd.as_raw_fd(),
            libc::F_DUPFD_CLOEXEC,
            crate::link::LINK_FD + 1,
        )
    };
    if high < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `high` was just made and is owned by nothing else.
    Ok(unsafe { OwnedFd::from_raw_fd(high) })
}

/// The SHA-256 of the file `fd` opens, read through `fd` itself.
pub(crate) fn digest_of(fd: &OwnedFd) -> std::io::Result<[u8; 32]> {
    use std::os::unix::fs::FileExt;
    let file = std::fs::File::from(fd.try_clone()?);
    let mut h = fluxor_sdk::crypto::sha256::Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut at = 0u64;
    loop {
        let n = file.read_at(&mut buf, at)?;
        if n == 0 {
            return Ok(h.finalize());
        }
        h.update(&buf[..n]);
        at += n as u64;
    }
}

/// Open `path` to be read and executed by descriptor, resolved with the
/// privileges this process holds now.
pub(crate) fn open_binary(path: &Path) -> std::io::Result<OwnedFd> {
    let c = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: a NUL-terminated path, live for the call.
    let fd = unsafe { libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` was just opened and is owned by nothing else.
    above_lane(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// What the child executes, built before the fork so the child allocates
/// nothing: the argument and environment vectors and the pointer arrays
/// `execveat` reads.
struct Exec {
    _argv: Vec<CString>,
    _envp: Vec<CString>,
    argv_ptrs: Vec<*const libc::c_char>,
    envp_ptrs: Vec<*const libc::c_char>,
}

// SAFETY: the pointers address the `CString`s the same value owns, which
// are never changed after it is built; only the forked child reads them.
unsafe impl Send for Exec {}
// SAFETY: as above.
unsafe impl Sync for Exec {}

impl Exec {
    fn new(launch: &Launch) -> std::io::Result<Exec> {
        let cstr =
            |b: &[u8]| CString::new(b).map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL));
        let mut argv = vec![
            cstr(launch.binary.as_os_str().as_bytes())?,
            cstr(launch.args.as_bytes())?,
        ];
        // Told nothing, the provider has one argument, as one run by hand.
        if !launch.told.is_empty() {
            argv.push(cstr(launch.told.as_bytes())?);
        }
        let mut envp = Vec::with_capacity(launch.env.len() + 1);
        for (k, v) in &launch.env {
            if k.as_bytes() == LANE_ENV.as_bytes()
                || k.as_bytes() == crate::link::LINK_ENV.as_bytes()
            {
                continue;
            }
            let mut kv = k.as_bytes().to_vec();
            kv.push(b'=');
            kv.extend_from_slice(v.as_bytes());
            envp.push(cstr(&kv)?);
        }
        envp.push(cstr(format!("{LANE_ENV}={LANE_FD}").as_bytes())?);
        if launch.link.is_some() {
            envp.push(cstr(
                format!("{}={}", crate::link::LINK_ENV, crate::link::LINK_FD).as_bytes(),
            )?);
        }
        let ptrs = |v: &[CString]| {
            v.iter()
                .map(|c| c.as_ptr())
                .chain(std::iter::once(core::ptr::null()))
                .collect::<Vec<_>>()
        };
        Ok(Exec {
            argv_ptrs: ptrs(&argv),
            envp_ptrs: ptrs(&envp),
            _argv: argv,
            _envp: envp,
        })
    }
}

/// Start `launch` from `binary`, opened by [`open_binary`], with `sock` as
/// its descriptor 3.
pub(crate) fn start_opened(
    launch: Launch,
    binary: &OwnedFd,
    sock: &OwnedFd,
) -> std::io::Result<Child> {
    let exec = Exec::new(&launch)?;
    let mut cmd = Command::new(&launch.binary);
    cmd.arg(&launch.args);
    if !launch.told.is_empty() {
        cmd.arg(&launch.told);
    }
    cmd.env_clear()
        .envs(launch.env.iter().map(|(k, v)| (k, v)))
        .env(LANE_ENV, LANE_FD.to_string())
        .stderr(Stdio::inherit());
    let terminal = launch.terminal;
    if terminal {
        cmd.stdin(Stdio::inherit()).stdout(Stdio::inherit());
    } else {
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .process_group(0);
    }
    let sock_fd = sock.as_raw_fd();
    let link_fd = launch.link.as_ref().map_or(-1, |l| l.as_raw_fd());
    let bin_fd = binary.as_raw_fd();
    let grant = launch.privilege;
    let launch_has_link = launch.link.is_some();
    let cgroup_procs = launch
        .cgroup
        .as_ref()
        .map(|c| CString::new(c.join("cgroup.procs").as_os_str().as_bytes()))
        .transpose()
        .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    let identity = launch.identity.clone();
    let enter = launch.enter;
    // SAFETY: getpid takes no arguments.
    let parent = unsafe { libc::getpid() };
    // SAFETY: the hook runs between fork and exec in the child and calls
    // only async-signal-safe system calls; it allocates nothing.
    unsafe {
        cmd.pre_exec(move || {
            // The whole value, never its pointer fields alone.
            let exec = &exec;
            // The runtime's death ends the provider; a terminal's is told
            // with a hangup, which it handles by putting the terminal's
            // modes back before it exits.
            let death = if terminal {
                libc::SIGHUP
            } else {
                libc::SIGKILL
            };
            if libc::prctl(libc::PR_SET_PDEATHSIG, death as libc::c_ulong) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            // The parent may have gone between fork and prctl.
            if libc::getppid() != parent {
                return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
            }
            // An ignored disposition survives the exec: what the spawner
            // ignores goes back to its default, and a terminal's provider
            // ignores the terminal's interrupts.
            for sig in [
                libc::SIGINT,
                libc::SIGQUIT,
                libc::SIGTERM,
                libc::SIGHUP,
                libc::SIGTSTP,
            ] {
                let keep_ignored = terminal && sig != libc::SIGHUP && sig != libc::SIGTSTP;
                let to = if keep_ignored {
                    libc::SIG_IGN
                } else {
                    libc::SIG_DFL
                };
                if libc::signal(sig, to) == libc::SIG_ERR {
                    return Err(std::io::Error::last_os_error());
                }
            }
            sweep_inherited()?;
            // Into its control group while it still holds the spawner's
            // privilege ("0" moves the writer itself).
            if let Some(procs) = cgroup_procs.as_ref() {
                let fd = libc::open(procs.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
                if fd < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let n = libc::write(fd, b"0".as_ptr().cast(), 1);
                libc::close(fd);
                if n != 1 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            if let Some((user, mnt)) = enter {
                if libc::setns(user, libc::CLONE_NEWUSER) != 0
                    || libc::setns(mnt, libc::CLONE_NEWNS) != 0
                {
                    return Err(std::io::Error::last_os_error());
                }
            }
            privilege::apply_in_child(grant, identity.as_ref())?;
            // Neither end may sit where the other goes before both are
            // placed.
            let link_at = crate::link::LINK_FD;
            let mut sock_fd = sock_fd;
            let mut link_fd = link_fd;
            if link_fd == LANE_FD {
                link_fd = libc::fcntl(link_fd, libc::F_DUPFD_CLOEXEC, link_at + 1);
            }
            if sock_fd == link_at && link_fd >= 0 {
                sock_fd = libc::fcntl(sock_fd, libc::F_DUPFD_CLOEXEC, link_at + 1);
            }
            if sock_fd < 0 || (launch_has_link && link_fd < 0) {
                return Err(std::io::Error::last_os_error());
            }
            if sock_fd == LANE_FD {
                if libc::fcntl(LANE_FD, libc::F_SETFD, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            } else if libc::dup2(sock_fd, LANE_FD) != LANE_FD {
                return Err(std::io::Error::last_os_error());
            }
            if launch_has_link {
                if link_fd == link_at {
                    if libc::fcntl(link_at, libc::F_SETFD, 0) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                } else if libc::dup2(link_fd, link_at) != link_at {
                    return Err(std::io::Error::last_os_error());
                }
            }
            // By the descriptor made before the fork (the sealed copy that
            // was hashed): no path is resolved again under the dropped
            // privileges. The descriptor is close-on-exec, so the provider
            // does not inherit it.
            libc::syscall(
                libc::SYS_execveat,
                bin_fd,
                c"".as_ptr(),
                exec.argv_ptrs.as_ptr(),
                exec.envp_ptrs.as_ptr(),
                libc::AT_EMPTY_PATH,
            );
            Err(std::io::Error::last_os_error())
        });
    }
    cmd.spawn()
}

/// Mark every descriptor from 3 up close-on-exec, so the program starts
/// with stdio and the one descriptor placed after this. Async-signal-safe.
pub(crate) fn sweep_inherited() -> std::io::Result<()> {
    // SAFETY: integer arguments only.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_close_range,
            3 as libc::c_uint,
            libc::c_uint::MAX,
            libc::CLOSE_RANGE_CLOEXEC,
        )
    };
    if rc == 0 {
        return Ok(());
    }
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `lim` is writable for the call.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let top = lim.rlim_cur.min(libc::c_int::MAX as libc::rlim_t) as libc::c_int;
    for fd in 3..top {
        // SAFETY: F_SETFD on any integer is defined; an unused one is EBADF.
        unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// A fresh directory holding a copy of `tool` (an ELF from the host).
    fn copy_of(tool: &str, name: &str) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!("fxspawn-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let src = ["/usr/bin", "/bin"]
            .iter()
            .map(|d| Path::new(d).join(tool))
            .find(|p| p.is_file())
            .unwrap_or_else(|| panic!("the host has no `{tool}`"));
        let bin = dir.join(tool);
        std::fs::copy(src, &bin).unwrap();
        (dir, bin)
    }

    fn lane_end() -> OwnedFd {
        let mut sv = [0; 2];
        // SAFETY: `sv` is writable for two descriptors.
        let rc = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                0,
                sv.as_mut_ptr(),
            )
        };
        assert_eq!(rc, 0);
        // SAFETY: both were just made; the other end closes with the test.
        unsafe {
            drop(OwnedFd::from_raw_fd(sv[1]));
            OwnedFd::from_raw_fd(sv[0])
        }
    }

    fn launch(binary: &Path, args: &str, env: Vec<(OsString, OsString)>) -> Launch {
        Launch {
            binary: binary.to_path_buf(),
            pin: [0; 32],
            args: args.to_string(),
            told: String::new(),
            env,
            privilege: Privilege::NONE,
            identity: None,
            secret: false,
            terminal: false,
            link: None,
            cgroup: None,
            enter: None,
        }
    }

    /// What runs is the sealed copy of what was hashed: its digest is the
    /// file's, and no write, resize or further seal can reach it.
    #[test]
    fn the_hashed_copy_is_sealed_against_change() {
        let (dir, bin) = copy_of("true", "sealed");
        let fd = open_binary(&bin).unwrap();
        let (digest, copy) = sealed_copy(&fd).unwrap();
        assert_eq!(digest, digest_of(&fd).unwrap());
        // SAFETY: integer arguments on a descriptor the test owns.
        let seals = unsafe { libc::fcntl(copy.as_raw_fd(), libc::F_GET_SEALS) };
        let all = libc::F_SEAL_WRITE | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
        assert_eq!(seals & all, all);
        assert!(copy.as_raw_fd() > LANE_FD);
        use std::io::Write;
        let mut f = std::fs::File::from(copy.try_clone().unwrap());
        assert!(f.write_all(b"x").is_err(), "a sealed copy takes no write");
        let started = start_opened(launch(&bin, "", Vec::new()), &copy, &lane_end());
        let _ = std::fs::remove_dir_all(&dir);
        assert!(started
            .expect("the sealed copy runs")
            .wait()
            .unwrap()
            .success());
    }

    /// The binary is executed by the descriptor opened with the privileges
    /// that found it: a directory the child can no longer search does not
    /// stop it. (Run as root the directory stays searchable, and this shows
    /// only that the descriptor path starts the program.)
    #[test]
    fn a_provider_starts_from_a_directory_it_can_no_longer_search() {
        let (dir, bin) = copy_of("true", "unsearchable");
        let fd = open_binary(&bin).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o000)).unwrap();
        let started = start_opened(launch(&bin, "", Vec::new()), &fd, &lane_end());
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let status = started.expect("the provider starts").wait().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(status.success(), "{status}");
    }

    /// The child is told its lane in [`LANE_ENV`], and only as the spawner
    /// states it: a value the given environment carries is replaced.
    #[test]
    fn the_child_is_told_its_lane() {
        let stale = vec![
            (OsString::from("KEEP"), OsString::from("1")),
            (OsString::from(LANE_ENV), OsString::from("9")),
        ];
        let exec = Exec::new(&launch(Path::new("/x"), "", stale)).unwrap();
        let env: Vec<&[u8]> = exec._envp.iter().map(|c| c.as_bytes()).collect();
        assert_eq!(env, vec![&b"KEEP=1"[..], b"FLUXOR_LANE_FD=3"]);
        // `printenv NAME` exits 0 only when NAME is set, and the child was
        // given an empty environment.
        let (dir, bin) = copy_of("printenv", "told");
        let fd = open_binary(&bin).unwrap();
        let status = start_opened(launch(&bin, LANE_ENV, Vec::new()), &fd, &lane_end())
            .expect("starts")
            .wait()
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(status.success(), "{status}");
    }
}
