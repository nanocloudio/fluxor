//! The network domain this provider administers.
//!
//! On a `rooted` node it is the host's: the provider's own network
//! namespace. On a `user` node with a node namespace
//! (`fluxor_host_lane::node_ns`, told as `node_ns`, the holder's pid) it is
//! the node namespace's network namespace, while the provider itself stays
//! in the host's: the host sockets a graph's `linux_net` lanes use, and
//! `CAP_NET_BIND_SERVICE`, are the host's.
//!
//! Everything the provider changes in its domain goes through here:
//!
//! | What | Here |
//! |---|---|
//! | netlink, packet and ioctl sockets | [`socket`] |
//! | tunables under `/proc/sys/net` | [`read_tunable`], [`write_tunable`] |
//! | `nft` | [`enter_in_child`], in the tool's pre-exec step |
//!
//! On a node namespace a **broker** makes the sockets and opens the
//! tunables: a process forked at start ([`install`]) that entered the node
//! namespace's user and network namespaces and hands each back by
//! descriptor. A socket belongs to the namespace it was made in, so the
//! provider administers the node's network through it from its own; the
//! node's uid owns the node namespace, so the provider holds every
//! capability over it and over each workload's namespace below it, and no
//! privilege of the host's. Without a node namespace each request is served
//! in the provider's own namespaces.
//!
//! The node namespace's **uplink** is pasta ([`start_uplink`]): the node
//! namespace takes the host's address and default route, and `-t auto` /
//! `-u auto` forward each host port that something listens on inside it.
//! [`publish`] keeps a placeholder listener there for each port a DNAT on
//! the node's own address publishes; the DNAT takes the traffic to its
//! backend before the placeholder sees it, the client's address intact.

use std::collections::BTreeMap;
use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

/// The node namespace, entered by the broker.
struct Node {
    holder: i32,
    user: OwnedFd,
    net: OwnedFd,
    /// The broker's end of its socket pair; one request at a time.
    broker: Mutex<OwnedFd>,
}

static NODE: OnceLock<Option<Node>> = OnceLock::new();

/// A broker request: make a socket (`[SOCKET][family:i32][type:i32]
/// [proto:i32]`) or open a tunable (`[OPEN][flags:i32][path]`, beneath
/// [`TUNABLES`] only). The answer is one byte with the descriptor, or the
/// errno as four bytes with none.
const SOCKET: u8 = 1;
const OPEN: u8 = 2;
/// The tunables the broker opens.
const TUNABLES: &[u8] = b"/proc/sys/net/";
const REQUEST_MAX: usize = 256;

/// Whether the provider administers a node namespace.
pub fn is_node() -> bool {
    matches!(NODE.get(), Some(Some(_)))
}

/// Take the domain the settings name, once, before the provider starts a
/// thread: with `node_ns` (the holder's pid), the node namespace through a
/// broker; without, its own. `Err` names what could not be done; the
/// provider then serves no domain at all rather than the host's.
pub fn install(node_ns: Option<i32>) -> Result<(), String> {
    let node = match node_ns {
        None => None,
        Some(holder) => Some(enter_node(holder)?),
    };
    NODE.set(node)
        .map_err(|_| "the domain was already taken".to_string())
}

fn ns_fd(holder: i32, kind: &str) -> Result<OwnedFd, String> {
    let path = CString::new(format!("/proc/{holder}/ns/{kind}")).map_err(|e| e.to_string())?;
    // SAFETY: a NUL-terminated path live for the call.
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(format!(
            "the node namespace's {kind} (holder {holder}): {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: a descriptor just returned to us.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn enter_node(holder: i32) -> Result<Node, String> {
    let user = ns_fd(holder, "user")?;
    let net = ns_fd(holder, "net")?;
    let mut sv = [0 as RawFd; 2];
    // SAFETY: a writable two-element array.
    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            sv.as_mut_ptr(),
        )
    } != 0
    {
        return Err(format!(
            "the broker's socket pair: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: two descriptors just returned to us.
    let (ours, theirs) = unsafe { (OwnedFd::from_raw_fd(sv[0]), OwnedFd::from_raw_fd(sv[1])) };
    let (u, n, t) = (user.as_raw_fd(), net.as_raw_fd(), theirs.as_raw_fd());
    // SAFETY: the broker runs only system calls on its own stack.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(format!(
            "the broker did not fork: {}",
            std::io::Error::last_os_error()
        ));
    }
    if pid == 0 {
        // SAFETY: the forked broker, single-threaded, async-signal-safe.
        unsafe { broker(u, n, t) }
    }
    drop(theirs);
    let node = Node {
        holder,
        user,
        net,
        broker: Mutex::new(ours),
    };
    // Its first answer says it entered.
    request_socket(
        &node,
        libc::AF_UNIX,
        libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
        0,
    )
    .map_err(|e| {
        format!(
            "the broker could not enter the node namespace: {}",
            std::io::Error::from_raw_os_error(e)
        )
    })?;
    Ok(node)
}

/// The broker: enter the node namespace, then answer requests until the
/// provider closes its end. Never returns. Async-signal-safe.
///
/// It first closes every descriptor it inherited but these three, its copy of
/// the provider's end among them: the end of file then comes whenever the
/// provider ends, even before the death signal is set.
unsafe fn broker(user: RawFd, net: RawFd, sock: RawFd) -> ! {
    fluxor_host_lane::node_ns::close_all_but(&[user, net, sock]);
    libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong);
    let entered =
        libc::setns(user, libc::CLONE_NEWUSER) == 0 && libc::setns(net, libc::CLONE_NEWNET) == 0;
    let entered_errno = if entered { 0 } else { errno() };
    let mut req = [0u8; REQUEST_MAX + 1];
    loop {
        let n = libc::recv(sock, req.as_mut_ptr().cast(), REQUEST_MAX, 0);
        if n <= 0 {
            if n < 0 && errno() == libc::EINTR {
                continue;
            }
            libc::_exit(0);
        }
        let n = n as usize;
        if !entered {
            reply(sock, Err(entered_errno));
            continue;
        }
        let i32_at =
            |r: &[u8], at: usize| i32::from_ne_bytes([r[at], r[at + 1], r[at + 2], r[at + 3]]);
        let made = match req[0] {
            SOCKET if n == 13 => {
                let (family, ty, proto) = (i32_at(&req, 1), i32_at(&req, 5), i32_at(&req, 9));
                let fd = libc::socket(family, ty | libc::SOCK_CLOEXEC, proto);
                if fd < 0 {
                    Err(errno())
                } else {
                    Ok(fd)
                }
            }
            // NUL-terminated in place; `..` refused.
            OPEN if n > 5
                && req[5..n].starts_with(TUNABLES)
                && !req[5..n].contains(&0)
                && !req[5..n].windows(2).any(|w| w == b"..") =>
            {
                let flags = i32_at(&req, 1) & (libc::O_RDONLY | libc::O_WRONLY | libc::O_RDWR);
                req[n] = 0;
                let fd = libc::open(req[5..].as_ptr().cast(), flags | libc::O_CLOEXEC);
                if fd < 0 {
                    Err(errno())
                } else {
                    Ok(fd)
                }
            }
            _ => Err(libc::EINVAL),
        };
        reply(sock, made);
        if let Ok(fd) = made {
            libc::close(fd);
        }
    }
}

fn errno() -> i32 {
    fluxor_host_lane::answer::last_host_errno()
}

/// Send `made`: the descriptor with one byte, or the errno. Async-signal-safe.
unsafe fn reply(sock: RawFd, made: Result<RawFd, i32>) {
    match made {
        Ok(fd) => {
            let mut byte = [0u8; 1];
            let mut iov = libc::iovec {
                iov_base: byte.as_mut_ptr().cast(),
                iov_len: 1,
            };
            let mut cbuf = [0u64; 4];
            let mut msg: libc::msghdr = core::mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cbuf.as_mut_ptr().cast();
            msg.msg_controllen = libc::CMSG_SPACE(4) as _;
            let c = libc::CMSG_FIRSTHDR(&msg);
            if c.is_null() {
                return;
            }
            (*c).cmsg_level = libc::SOL_SOCKET;
            (*c).cmsg_type = libc::SCM_RIGHTS;
            (*c).cmsg_len = libc::CMSG_LEN(4) as _;
            core::ptr::copy_nonoverlapping((&fd as *const i32).cast::<u8>(), libc::CMSG_DATA(c), 4);
            libc::sendmsg(sock, &msg, libc::MSG_NOSIGNAL);
        }
        Err(e) => {
            let b = e.to_ne_bytes();
            libc::send(sock, b.as_ptr().cast(), 4, libc::MSG_NOSIGNAL);
        }
    }
}

/// Send `req` to the broker and take its answer: a descriptor or an errno.
fn exchange(node: &Node, req: &[u8]) -> Result<OwnedFd, i32> {
    let sock = node
        .broker
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // SAFETY: `req` outlives the call; the socket is the broker pair's.
    if unsafe { libc::send(sock.as_raw_fd(), req.as_ptr().cast(), req.len(), 0) } < 0 {
        return Err(errno());
    }
    // SAFETY: a pollfd for the call.
    let mut p = libc::pollfd {
        fd: sock.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one live pollfd.
    if unsafe { libc::poll(&mut p, 1, 5000) } != 1 {
        return Err(libc::ETIMEDOUT);
    }
    let mut buf = [0u8; 4];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut cbuf = [0u64; 4];
    // SAFETY: a zeroed msghdr is valid; its pointers are set to live
    // buffers below.
    let mut msg: libc::msghdr = unsafe { core::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.as_mut_ptr().cast();
    msg.msg_controllen = core::mem::size_of_val(&cbuf) as _;
    // SAFETY: `msg` points at live buffers of the sizes it states.
    let n = unsafe { libc::recvmsg(sock.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) };
    if n == 4 {
        return Err(i32::from_ne_bytes(buf));
    }
    // SAFETY: `msg` was filled by recvmsg; the header, if any, lies in `cbuf`.
    let c = unsafe { libc::CMSG_FIRSTHDR(&msg) };
    let rights = !c.is_null()
        // SAFETY: a control message the kernel wrote, read within its length.
        && unsafe { (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS };
    if n == 1 && rights {
        let mut fd = 0i32;
        // SAFETY: SCM_RIGHTS data holds at least one descriptor.
        unsafe {
            core::ptr::copy_nonoverlapping(libc::CMSG_DATA(c), (&raw mut fd).cast::<u8>(), 4)
        };
        // SAFETY: a descriptor the kernel just installed for us.
        return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
    }
    Err(libc::EIO)
}

fn request_socket(node: &Node, family: i32, ty: i32, proto: i32) -> Result<OwnedFd, i32> {
    let mut req = vec![SOCKET];
    for v in [family, ty & !libc::SOCK_CLOEXEC, proto] {
        req.extend_from_slice(&v.to_ne_bytes());
    }
    exchange(node, &req)
}

/// A socket in the domain (always close-on-exec), as a raw descriptor the
/// caller owns; the errno when it cannot be made.
pub fn socket(family: i32, ty: i32, proto: i32) -> Result<RawFd, i32> {
    if let Some(Some(node)) = NODE.get() {
        return request_socket(node, family, ty, proto).map(std::os::fd::IntoRawFd::into_raw_fd);
    }
    // SAFETY: integer arguments.
    let fd = unsafe { libc::socket(family, ty | libc::SOCK_CLOEXEC, proto) };
    if fd < 0 {
        Err(errno())
    } else {
        Ok(fd)
    }
}

/// Open the tunable at `path` in the domain: through the broker for one
/// beneath `/proc/sys/net/` on a node namespace (`/proc/sys/net` is the
/// opener's network namespace's), else here.
fn open_tunable(path: &Path, write: bool) -> std::io::Result<std::fs::File> {
    let bytes = path.as_os_str().as_bytes();
    if let Some(Some(node)) = NODE.get() {
        if bytes.starts_with(TUNABLES) {
            let mut req = vec![OPEN];
            let flags = if write {
                libc::O_WRONLY
            } else {
                libc::O_RDONLY
            };
            req.extend_from_slice(&flags.to_ne_bytes());
            req.extend_from_slice(bytes);
            if req.len() > REQUEST_MAX {
                return Err(std::io::Error::from_raw_os_error(libc::ENAMETOOLONG));
            }
            return exchange(node, &req)
                .map(std::fs::File::from)
                .map_err(std::io::Error::from_raw_os_error);
        }
    }
    std::fs::OpenOptions::new()
        .read(!write)
        .write(write)
        .open(path)
}

/// Whether the provider holds capability `c` over its domain: on a node
/// namespace, network administration and raw frames by owning it; else
/// as its effective set says.
pub fn holds(c: u32) -> bool {
    use fluxor_host_lane::privilege::{self, cap};
    if is_node() && (c == cap::NET_ADMIN || c == cap::NET_RAW) {
        return true;
    }
    privilege::holds(c)
}

/// Whether the tunable at `path` opens for writing in the domain.
pub fn tunable_writable(path: &Path) -> bool {
    open_tunable(path, true).is_ok()
}

/// The tunable at `path`, read in the domain.
pub fn read_tunable(path: &Path) -> std::io::Result<String> {
    use std::io::Read;
    let mut s = String::new();
    open_tunable(path, false)?.read_to_string(&mut s)?;
    Ok(s)
}

/// Write `value` to the tunable at `path`, in the domain.
pub fn write_tunable(path: &Path, value: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    open_tunable(path, true)?.write_all(value)
}

/// For a tool's pre-exec step: enter the domain (the node namespace's user
/// and network namespaces, holding `CAP_NET_ADMIN` there alone; nothing
/// without one). Async-signal-safe.
pub fn enter_in_child() -> std::io::Result<()> {
    if let Some(Some(node)) = NODE.get() {
        // SAFETY: setns on descriptors this process holds, in a
        // single-threaded child.
        let ok = unsafe {
            libc::setns(node.user.as_raw_fd(), libc::CLONE_NEWUSER) == 0
                && libc::setns(node.net.as_raw_fd(), libc::CLONE_NEWNET) == 0
        };
        if !ok {
            return Err(std::io::Error::last_os_error());
        }
        // Entering grants every capability in the node namespace, which a
        // non-root exec would drop: the tool keeps network administration
        // there, ambient, and nothing else.
        use fluxor_host_lane::privilege::{apply_in_child, named, Privilege};
        apply_in_child(Privilege::of(named::NETWORK_ADMIN), None)?;
    }
    Ok(())
}

/// The uplink tool: pasta, on the host's `PATH`.
const PASTA: &str = "pasta";

/// Start the node namespace's uplink (nothing without one): pasta, given
/// the node namespace by path, copying the host's address and routes into
/// it, forwarding each host port something listens on inside it. It ends
/// with this process. `Err` says why it did not start; the node's own
/// network then reaches nothing beyond it.
pub fn start_uplink() -> Result<Option<std::process::Child>, String> {
    use std::os::unix::process::CommandExt;
    let Some(Some(node)) = NODE.get() else {
        return Ok(None);
    };
    let ns = |kind: &str| format!("/proc/{}/ns/{kind}", node.holder);
    let mut cmd = std::process::Command::new(PASTA);
    cmd.args(["--config-net", "--quiet", "--foreground"])
        .args(["--userns", &ns("user"), "--netns", &ns("net")])
        .args(["-t", "auto", "-u", "auto", "-T", "none", "-U", "none"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null());
    // SAFETY: the hook makes one async-signal-safe system call.
    unsafe {
        cmd.pre_exec(|| {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM as libc::c_ulong) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    cmd.spawn()
        .map(Some)
        .map_err(|e| format!("the uplink ({PASTA}) did not start: {e}"))
}

/// A published port: protocol (`IPPROTO_TCP` or `IPPROTO_UDP`), address
/// (network order) and port.
pub type Published = (u8, [u8; 4], u16);

/// The placeholders held, by the table that publishes them.
static PLACEHOLDERS: Mutex<BTreeMap<String, Vec<(Published, OwnedFd)>>> =
    Mutex::new(BTreeMap::new());

/// Hold a placeholder listener in the node namespace for each of `ports`
/// that table `table` publishes, in place of what it held before (nothing
/// without a node namespace). A port on an address the node namespace does
/// not hold (a cluster address, not the node's) binds nothing and is left
/// out: only the node's own address is reached from the host.
pub fn publish(table: &str, ports: &[Published]) {
    if !is_node() {
        return;
    }
    let mut all = PLACEHOLDERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut kept: Vec<(Published, OwnedFd)> = all.remove(table).unwrap_or_default();
    kept.retain(|(p, _)| ports.contains(p));
    for p in ports {
        if kept.iter().any(|(k, _)| k == p) {
            continue;
        }
        match placeholder(*p) {
            Ok(fd) => kept.push((*p, fd)),
            Err(libc::EADDRNOTAVAIL) => {}
            Err(e) => log::warn!(
                "[domain] no placeholder for {}.{}.{}.{}:{} ({}): {}",
                p.1[0],
                p.1[1],
                p.1[2],
                p.1[3],
                p.2,
                p.0,
                std::io::Error::from_raw_os_error(e)
            ),
        }
    }
    if !kept.is_empty() {
        all.insert(table.to_string(), kept);
    }
}

/// A socket bound to `p` in the node namespace, listening when it is TCP.
fn placeholder(p: Published) -> Result<OwnedFd, i32> {
    let ty = if p.0 == libc::IPPROTO_UDP as u8 {
        libc::SOCK_DGRAM
    } else {
        libc::SOCK_STREAM
    };
    let fd = socket(libc::AF_INET, ty, 0)?;
    // SAFETY: a descriptor the broker just handed us.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: a zeroed sockaddr_in is valid; integers set below.
    let mut sa: libc::sockaddr_in = unsafe { core::mem::zeroed() };
    sa.sin_family = libc::AF_INET as libc::sa_family_t;
    sa.sin_port = p.2.to_be();
    sa.sin_addr.s_addr = u32::from_ne_bytes(p.1);
    // SAFETY: a live sockaddr_in of the size passed.
    let bound = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&raw const sa).cast(),
            core::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if bound != 0 {
        return Err(errno());
    }
    // SAFETY: a bound socket of ours.
    if ty == libc::SOCK_STREAM && unsafe { libc::listen(fd.as_raw_fd(), 1) } != 0 {
        return Err(errno());
    }
    Ok(fd)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Without a node namespace every request is served here.
    #[test]
    fn without_a_node_namespace_the_domain_is_the_providers_own() {
        assert!(!is_node());
        let fd = socket(libc::AF_INET, libc::SOCK_DGRAM, 0).unwrap();
        // SAFETY: our own descriptor.
        unsafe { libc::close(fd) };
        assert!(read_tunable(Path::new("/proc/sys/net/ipv4/ip_forward")).is_ok());
        assert!(enter_in_child().is_ok());
        assert!(start_uplink().unwrap().is_none());
        publish("t", &[(libc::IPPROTO_TCP as u8, [127, 0, 0, 1], 1)]);
    }
}
