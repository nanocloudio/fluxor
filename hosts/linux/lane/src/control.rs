//! The Linux binding of the lane's control channel
//! (`fluxor_contracts::host_lane`): one `socketpair(AF_UNIX,
//! SOCK_SEQPACKET)`, the provider's end at descriptor 3 (`spawn::LANE_FD`,
//! named by `FLUXOR_LANE_FD`). A message is one packet; handles travel as
//! `SCM_RIGHTS` descriptors attached to it; end of file on the socket is the
//! lane closing, whichever side it reaches, and comes after every message
//! the side that went had sent. The messages, their encodings and the handle
//! counts are the contract's, re-exported here.
//!
//! A provider-to-provider link (`fluxor_contracts::host_lane::link`) is the
//! same kind of socket ([`crate::link`]).

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::Duration;

pub use fluxor_contracts::host_lane::link::OwnerFact;
pub use fluxor_contracts::host_lane::{
    dir, end, gate, handles, lane, metrics, owner_event, parse_slot_gen, refuse, slot_gen, wants,
    Accept, Gate, Hello, ItemMsg, LaneEntry, LaneMsg, OwnerEvent, Resume, ACCEPT, END, EXIT, GATE,
    HELLO, HELLO_MAGIC, KEEP, LANE, LANE_RING, LETGO, METRICS, OWNER_EVENT, OWNER_RELEASED,
    PACKET_MAX, READY, REFUSE, RELEASED, RESUME, RESUMED, RING, SETTLE, STOP, UNABLE,
};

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

    /// A channel end this process made and owns.
    pub fn from_fd(fd: OwnedFd) -> Control {
        Control { fd }
    }

    /// The channel end itself, to hand over.
    pub fn into_fd(self) -> OwnedFd {
        self.fd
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

    /// Give a send to a peer that does not read its end up to `limit`: it
    /// then fails with `WouldBlock`, the packet unsent.
    pub fn limit_sends(&self, limit: Duration) -> std::io::Result<()> {
        let tv = libc::timeval {
            tv_sec: limit.as_secs() as libc::time_t,
            tv_usec: libc::suseconds_t::from(limit.subsec_micros() as i32),
        };
        // SAFETY: `tv` is live for the call, its size given.
        let rc = unsafe {
            libc::setsockopt(
                self.raw(),
                libc::SOL_SOCKET,
                libc::SO_SNDTIMEO,
                (&raw const tv).cast(),
                core::mem::size_of_val(&tv) as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// Receive one packet into `buf` without waiting. One this process had
    /// no room for all the descriptors of is an error.
    pub fn try_recv(&self, buf: &mut [u8]) -> std::io::Result<Recv> {
        match self.recv_whole(buf)? {
            (_, true) => Err(std::io::Error::from_raw_os_error(libc::EMFILE)),
            (r, false) => Ok(r),
        }
    }

    /// As [`Control::try_recv`], a packet this process had no room for all
    /// the descriptors of being taken with those it had room for: for a
    /// caller to whom each is a thing it can do without.
    pub fn try_recv_short(&self, buf: &mut [u8]) -> std::io::Result<Recv> {
        self.recv_whole(buf).map(|(r, _)| r)
    }

    /// Wait up to `timeout` for the socket to be readable (or hung up).
    /// `true` when it is.
    pub fn wait(&self, timeout: Duration) -> bool {
        wait_readable(self.raw(), timeout)
    }

    /// One packet, whole, with whether descriptors of it were left out.
    ///
    /// A peer that goes with packets of ours unread fails one receive here
    /// (`ECONNRESET`), ahead of the packets it had sent; they and then the
    /// end of file are read after it.
    fn recv_whole(&self, buf: &mut [u8]) -> std::io::Result<(Recv, bool)> {
        match self.recv_once(buf) {
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => self.recv_once(buf),
            r => r,
        }
    }

    fn recv_once(&self, buf: &mut [u8]) -> std::io::Result<(Recv, bool)> {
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
        let flags = libc::MSG_DONTWAIT | libc::MSG_CMSG_CLOEXEC;
        // SAFETY: `msg` names live buffers for the call.
        let n = unsafe { libc::recvmsg(self.raw(), &mut msg, flags) };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            return match e.kind() {
                std::io::ErrorKind::WouldBlock => Ok((Recv::Empty, false)),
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
            return Ok((Recv::Closed, false));
        }
        if msg.msg_flags & libc::MSG_TRUNC != 0 {
            return Err(std::io::Error::from_raw_os_error(libc::EMSGSIZE));
        }
        let short = msg.msg_flags & libc::MSG_CTRUNC != 0;
        Ok((Recv::Packet(n as usize, fds), short))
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
    wait_any(&[Some(fd), also], timeout)
}

/// Wait up to `timeout` for any of `fds` given to be readable or hung up.
/// `true` when one is.
pub fn wait_any(fds: &[Option<RawFd>], timeout: Duration) -> bool {
    let mut p: Vec<libc::pollfd> = fds
        .iter()
        .flatten()
        .map(|&fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        })
        .collect();
    let ts = libc::timespec {
        tv_sec: timeout.as_secs() as libc::time_t,
        tv_nsec: libc::c_long::from(timeout.subsec_nanos() as i32),
    };
    // SAFETY: `p.len()` live pollfds and a timespec, all live for the call.
    let rc = unsafe {
        libc::ppoll(
            p.as_mut_ptr(),
            p.len() as libc::nfds_t,
            &ts,
            core::ptr::null(),
        )
    };
    rc > 0
}
