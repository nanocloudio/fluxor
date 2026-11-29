//! The Linux binding of the lane's control channel
//! (`fluxor_contracts::host_lane`): one `socketpair(AF_UNIX,
//! SOCK_SEQPACKET)`, the provider's end at descriptor 3 (`spawn::LANE_FD`,
//! named by `FLUXOR_LANE_FD`). A message is one packet; handles travel as
//! `SCM_RIGHTS` descriptors attached to it; end of file on the socket is the
//! lane closing, whichever side it reaches. The messages, their encodings
//! and the handle counts are the contract's, re-exported here.
//!
//! An `OWNER`'s handle, on Linux, is a `NETLINK_ROUTE` socket opened inside
//! the owner's network namespace, and its process identifier is the host pid
//! of the namespace's init.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::Duration;

pub use fluxor_contracts::host_lane::{
    dir, gate, handles, lane, parse_slot_gen, refuse, slot_gen, wants, Accept, Gate, Hello,
    LaneEntry, LaneMsg, OwnerFact, ACCEPT, END, EXIT, GATE, HELLO, HELLO_MAGIC, LANE, LANE_RING,
    OWNER, OWNER_GONE, OWNER_RELEASED, PACKET_MAX, REFUSE, RELEASED, RING, SETTLE, STOP, UNABLE,
};

/// `READY` — provider, once, after `ACCEPT`, no body: the records stating
/// how things stand as it starts (a surface's traits, a sink's format) are
/// committed to its rings. The runtime waits for it as long as it waits for
/// `HELLO`, and moves those records onto their ports before the graph's
/// first step. This binding's own message until the `host_lane` contract
/// takes it at the next epoch; its kind follows the contract's last.
pub const READY: u8 = 17;

/// Most descriptors one message carries.
pub const FDS_MAX: usize = handles::MAX;

/// A connected control socket.
pub struct Control {
    fd: OwnedFd,
}

/// What one receive found.
#[derive(Debug)]
pub enum Recv {
    /// A packet of this many bytes, and the descriptors it carried.
    Packet(usize, Vec<OwnedFd>),
    /// Nothing waiting.
    Empty,
    /// The peer is gone.
    Closed,
}

impl Control {
    /// A connected pair: `(runtime end, provider end)`, both close-on-exec.
    pub fn pair() -> std::io::Result<(Control, OwnedFd)> {
        let mut fds = [0 as RawFd; 2];
        // SAFETY: `fds` is a writable two-element array for the call.
        let rc = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: both descriptors were just returned to us.
        let (a, b) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        Ok((Control { fd: a }, b))
    }

    /// Adopt an inherited descriptor as the control socket, marking it
    /// close-on-exec so nothing the holder starts inherits it.
    ///
    /// # Safety
    /// `fd` is an open descriptor nothing else owns.
    pub unsafe fn adopt(fd: RawFd) -> std::io::Result<Control> {
        // SAFETY: the caller's contract; integer arguments.
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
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
            return Err(std::io::Error::from_raw_os_error(libc::ENOTSOCK));
        }
        // SAFETY: the caller's contract: `fd` is open and ours alone.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        Ok(Control { fd })
    }

    pub fn raw(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Send one packet, with `fds` attached. A peer that is gone is an
    /// error; the caller treats it as the lane closing.
    pub fn send(&self, packet: &[u8], fds: &[RawFd]) -> std::io::Result<()> {
        if fds.len() > FDS_MAX {
            return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
        }
        let mut iov = libc::iovec {
            iov_base: packet.as_ptr() as *mut libc::c_void,
            iov_len: packet.len(),
        };
        let fd_bytes = core::mem::size_of_val(fds) as u32;
        let space = if fds.is_empty() {
            0
        } else {
            // SAFETY: CMSG_SPACE is a pure size computation.
            unsafe { libc::CMSG_SPACE(fd_bytes) as usize }
        };
        let mut cbuf = vec![0u64; space.div_ceil(8)];
        // SAFETY: a zeroed msghdr is a valid empty one.
        let mut msg: libc::msghdr = unsafe { core::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        if !fds.is_empty() {
            msg.msg_control = cbuf.as_mut_ptr().cast();
            msg.msg_controllen = space as _;
            // SAFETY: `msg_control` holds `space` bytes, room for one
            // header and `fds`; CMSG_FIRSTHDR is non-null for it.
            unsafe {
                let c = libc::CMSG_FIRSTHDR(&msg);
                (*c).cmsg_level = libc::SOL_SOCKET;
                (*c).cmsg_type = libc::SCM_RIGHTS;
                (*c).cmsg_len = libc::CMSG_LEN(fd_bytes) as _;
                core::ptr::copy_nonoverlapping(
                    fds.as_ptr().cast::<u8>(),
                    libc::CMSG_DATA(c),
                    fd_bytes as usize,
                );
            }
        }
        // SAFETY: `msg` names live buffers for the call.
        let n = unsafe { libc::sendmsg(self.raw(), &msg, libc::MSG_NOSIGNAL) };
        if n < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if n as usize != packet.len() {
            return Err(std::io::Error::from_raw_os_error(libc::EMSGSIZE));
        }
        Ok(())
    }

    /// Receive one packet into `buf` without waiting.
    pub fn try_recv(&self, buf: &mut [u8]) -> std::io::Result<Recv> {
        self.recv_flags(buf, libc::MSG_DONTWAIT)
    }

    /// Wait up to `timeout` for the socket to be readable (or hung up).
    /// `true` when it is.
    pub fn wait(&self, timeout: Duration) -> bool {
        wait_readable(self.raw(), timeout)
    }

    fn recv_flags(&self, buf: &mut [u8], flags: libc::c_int) -> std::io::Result<Recv> {
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        // SAFETY: CMSG_SPACE is a pure size computation.
        let space =
            unsafe { libc::CMSG_SPACE((FDS_MAX * core::mem::size_of::<RawFd>()) as u32) as usize };
        let mut cbuf = vec![0u64; space.div_ceil(8)];
        // SAFETY: a zeroed msghdr is a valid empty one.
        let mut msg: libc::msghdr = unsafe { core::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr().cast();
        msg.msg_controllen = space as _;
        // SAFETY: `msg` names live buffers for the call.
        let n = unsafe { libc::recvmsg(self.raw(), &mut msg, flags | libc::MSG_CMSG_CLOEXEC) };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            return match e.raw_os_error() {
                Some(libc::EAGAIN) => Ok(Recv::Empty),
                Some(libc::ECONNRESET) => Ok(Recv::Closed),
                _ => Err(e),
            };
        }
        let mut fds = Vec::new();
        // SAFETY: walking the control buffer the kernel filled, by the
        // CMSG_* accessors; each SCM_RIGHTS payload is whole descriptors we
        // now own.
        unsafe {
            let mut c = libc::CMSG_FIRSTHDR(&msg);
            while !c.is_null() {
                if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                    let data = libc::CMSG_DATA(c);
                    let bytes = (*c).cmsg_len as usize - (data as usize - c as usize);
                    let count = bytes / core::mem::size_of::<RawFd>();
                    for i in 0..count {
                        let fd = core::ptr::read_unaligned(data.cast::<RawFd>().add(i));
                        fds.push(OwnedFd::from_raw_fd(fd));
                    }
                }
                c = libc::CMSG_NXTHDR(&msg, c);
            }
        }
        if n == 0 {
            return Ok(Recv::Closed);
        }
        if msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
            return Err(std::io::Error::from_raw_os_error(libc::EMSGSIZE));
        }
        Ok(Recv::Packet(n as usize, fds))
    }
}

/// The protocol of socket `fd` (`NETLINK_ROUTE` for an owner's netlink
/// socket), or `None` when it is no socket.
pub fn socket_protocol(fd: &OwnedFd) -> Option<i32> {
    let mut v: libc::c_int = -1;
    let mut len = core::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `v`/`len` are writable for the call.
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PROTOCOL,
            (&raw mut v).cast(),
            &mut len,
        )
    };
    (rc == 0).then_some(v)
}

/// Wait up to `timeout` for `fd` to be readable or hung up.
pub fn wait_readable(fd: RawFd, timeout: Duration) -> bool {
    let mut p = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let ts = libc::timespec {
        tv_sec: timeout.as_secs() as libc::time_t,
        tv_nsec: libc::c_long::from(timeout.subsec_nanos() as i32),
    };
    // SAFETY: one pollfd and a timespec, both live for the call.
    let rc = unsafe { libc::ppoll(&mut p, 1, &ts, core::ptr::null()) };
    rc > 0
}

/// Wait up to `timeout` for `fd` or, when given, `also` to be readable or
/// hung up. `true` when either is.
pub fn wait_either(fd: RawFd, also: Option<RawFd>, timeout: Duration) -> bool {
    let mut p = [
        libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: also.unwrap_or(-1),
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    let ts = libc::timespec {
        tv_sec: timeout.as_secs() as libc::time_t,
        tv_nsec: libc::c_long::from(timeout.subsec_nanos() as i32),
    };
    let n = if also.is_some() { 2 } else { 1 };
    // SAFETY: `n` live pollfds and a timespec, all live for the call.
    let rc = unsafe { libc::ppoll(p.as_mut_ptr(), n, &ts, core::ptr::null()) };
    rc > 0
}
