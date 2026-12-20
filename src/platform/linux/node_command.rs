//! A command the node runs itself (`host_process::PROC_*`), confined.
//!
//! The runtime holds no privilege a command needs, and gives it none: the
//! child is confined before its exec by the one confinement the node's
//! processes share (`fluxor_host_lane::confine::plan_empty`) — `no_new_privs`,
//! every capability set empty, the default system-call filter — and starts
//! with its standard input empty, its standard output and error one pipe,
//! and no other descriptor of the runtime's. It leads a process group of
//! its own, so ending it ends what it started, and a terminal's interrupt
//! meant for the runtime does not reach it.
//!
//! Nothing here blocks the scheduler: the pipe's read end is non-blocking
//! and is read in the step that asks ([`NodeCommand::read`]). A consumer
//! that stops reading leaves the pipe full, and the command blocks on its
//! own writes: backpressure end to end, and nothing between the two grows.
//! A command never outlives its owner: [`NodeCommand::shutdown`] signals
//! the group, waits out the grace and then kills it, and dropping one kills
//! it.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// The host-side grant a spawn is scoped by: the process starts in `cwd`
/// and inherits only the named environment variables — no ambient
/// environment, so node secrets never reach it. `cwd` `None` = the
/// runtime's own working directory.
#[derive(Default, Clone)]
pub struct SpawnPolicy {
    pub cwd: Option<std::path::PathBuf>,
    pub env_allow: Vec<String>,
}

/// One running command: its process and the read end of its output.
pub struct NodeCommand {
    child: Child,
    out: OwnedFd,
    /// The output reached its end: every writer has closed it.
    eof: bool,
    exit: Option<i32>,
    /// A descriptor that turns readable when the process exits; `None`
    /// where the host gives none.
    exited: Option<OwnedFd>,
}

/// A descriptor that turns readable when process `pid` exits, where the
/// host offers one.
fn exit_fd(pid: u32) -> Option<OwnedFd> {
    let pid = libc::pid_t::try_from(pid).ok()?;
    // SAFETY: plain system call on integer arguments; the descriptor it
    // returns is close-on-exec and owned by nothing else.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    let fd = i32::try_from(fd).ok().filter(|fd| *fd >= 0)?;
    // SAFETY: a descriptor just returned to us alone.
    Some(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// A pipe whose read end is non-blocking: `(read, write)`.
fn pipe() -> std::io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0i32; 2];
    // SAFETY: `fds` is a writable array of two descriptors.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: both descriptors were just made and are owned by nothing else.
    let (r, w) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    // SAFETY: integer arguments on a live descriptor.
    if unsafe { libc::fcntl(r.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok((r, w))
}

impl NodeCommand {
    /// Start `cmd args…` confined, under `policy`.
    pub fn spawn(cmd: &str, args: &[&str], policy: &SpawnPolicy) -> std::io::Result<NodeCommand> {
        let confine = fluxor_host_lane::confine::plan_empty();
        let (out, w) = pipe()?;
        let mut command = Command::new(cmd);
        command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::from(w.try_clone()?))
            .stderr(Stdio::from(w));
        if let Some(dir) = &policy.cwd {
            command.current_dir(dir);
        }
        command.env_clear();
        for name in &policy.env_allow {
            if let Some(val) = std::env::var_os(name) {
                command.env(name, val);
            }
        }
        super::descriptors::sweep_on_exec(&mut command);
        command.process_group(0);
        // SAFETY: the hook runs between fork and exec in the child: it
        // issues system calls on a confinement prepared before the fork and
        // allocates nothing.
        unsafe {
            command.pre_exec(move || {
                if fluxor_host_lane::confine::apply(&confine) {
                    Ok(())
                } else {
                    Err(std::io::Error::from_raw_os_error(libc::EPERM))
                }
            });
        }
        let child = command.spawn()?;
        let exited = exit_fd(child.id());
        Ok(NodeCommand {
            child,
            out,
            eof: false,
            exit: None,
            exited,
        })
    }

    /// The host's identifier of the command's process.
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// What the command wrote that is ready now, into `buf`: `Some(n)` for
    /// `n > 0` bytes, `None` when nothing is ready (or its output is over).
    /// Never blocks.
    pub fn read(&mut self, buf: &mut [u8]) -> Option<usize> {
        if self.eof || buf.is_empty() {
            return None;
        }
        // SAFETY: `buf` is writable for its length; the descriptor is ours.
        let n = unsafe { libc::read(self.out.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        match n {
            n if n > 0 => Some(n as usize),
            0 => {
                self.eof = true;
                None
            }
            _ => {
                let e = std::io::Error::last_os_error().kind();
                if e != std::io::ErrorKind::WouldBlock && e != std::io::ErrorKind::Interrupted {
                    self.eof = true;
                }
                None
            }
        }
    }

    /// Whether the process still runs.
    pub fn alive(&mut self) -> bool {
        self.poll_exit().is_none()
    }

    fn poll_exit(&mut self) -> Option<i32> {
        use std::os::unix::process::ExitStatusExt;
        if self.exit.is_none() {
            if let Ok(Some(st)) = self.child.try_wait() {
                self.exit = Some(
                    st.code()
                        .or_else(|| st.signal().map(|s| 128 + s))
                        .unwrap_or(-1),
                );
            }
        }
        self.exit
    }

    /// The command's exit code once it has exited: the code it returned,
    /// or `128 + signal` when a signal ended it. `None` while it runs.
    pub fn exit_code(&mut self) -> Option<i32> {
        self.poll_exit()
    }

    /// Whether everything it will write has been read: every writer has
    /// closed the pipe and nothing is left in it.
    pub fn output_over(&mut self) -> bool {
        if !self.eof {
            let mut p = libc::pollfd {
                fd: self.out.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one live pollfd; a zero timeout never blocks.
            let n = unsafe { libc::poll(&mut p, 1, 0) };
            if n == 1 && p.revents & libc::POLLHUP != 0 && p.revents & libc::POLLIN == 0 {
                self.eof = true;
            }
        }
        self.eof
    }

    /// What turns ready at the command's next change while it is not
    /// done: its output (readable, or every writer gone) while more may
    /// come, then its exit. `None` once it is done, or when its exit is all
    /// that is left and the host gives no descriptor for it.
    pub fn change_fd(&mut self) -> Option<std::os::fd::RawFd> {
        if !self.output_over() {
            return Some(self.out.as_raw_fd());
        }
        if self.alive() {
            return self.exited.as_ref().map(AsRawFd::as_raw_fd);
        }
        None
    }

    /// End it: the group is signalled to finish, given `grace`, then
    /// killed. True when it exited within the grace.
    pub fn shutdown(&mut self, grace: Duration) -> bool {
        // Only an unreaped child is signalled: once reaped, its pid (and the
        // group it led) may be a stranger's.
        if self.poll_exit().is_none() {
            // SAFETY: signalling our own unreaped child's process group.
            unsafe { libc::kill(-(self.child.id() as i32), libc::SIGTERM) };
        }
        let deadline = Instant::now() + grace;
        let graceful = loop {
            if self.poll_exit().is_some() {
                break true;
            }
            if Instant::now() >= deadline {
                break false;
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        if !graceful {
            if self.poll_exit().is_none() {
                // SAFETY: as above.
                unsafe { libc::kill(-(self.child.id() as i32), libc::SIGKILL) };
            }
            let _ = self.child.kill();
            let _ = self.child.wait();
            self.poll_exit();
        }
        self.eof = true;
        graceful
    }
}

impl Drop for NodeCommand {
    /// The command does not outlive the slot that held it.
    fn drop(&mut self) {
        if self.poll_exit().is_none() {
            // SAFETY: signalling our own unreaped child's process group.
            unsafe { libc::kill(-(self.child.id() as i32), libc::SIGKILL) };
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}
