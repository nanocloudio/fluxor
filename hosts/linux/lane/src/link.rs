//! The Linux binding of a provider-to-provider link
//! (`fluxor_contracts::host_lane::link`).
//!
//! A provider whose record declares a peer is started with its **link
//! channel** at descriptor [`LINK_FD`], named by [`LINK_ENV`]: one
//! `socketpair(AF_UNIX, SOCK_SEQPACKET)` end whose other end the spawner
//! keeps while the provider runs. On it the spawner hands each link to the
//! peer (`PEER`, the link's end as its one `SCM_RIGHTS` descriptor): one at
//! every start of either provider while the other runs, so a provider that
//! restarts is linked again and its peer told so by the spawner, never by
//! the runtime. A link is itself a `SOCK_SEQPACKET` pair; handles travel on
//! it as `SCM_RIGHTS` descriptors, as on a lane.
//!
//! The owner's network handle the workload provider sends is a
//! `NETLINK_ROUTE` socket opened by a single-threaded helper inside the
//! owner's user namespace and network namespace, so it administers that
//! network alone; the process identifier is the host pid of the owner's
//! init.

use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::time::{Duration, Instant};

use fluxor_contracts::host_lane::link::{self, OwnerFact};

use crate::control::{Control, Recv};

/// The descriptor a provider finds its link channel at.
pub const LINK_FD: RawFd = 4;

/// The environment variable that tells a provider it was given a link
/// channel: its value is [`LINK_FD`].
pub const LINK_ENV: &str = "FLUXOR_LINK_FD";

/// A link's two ends (or a link channel's), close-on-exec.
pub fn pair() -> std::io::Result<(OwnedFd, OwnedFd)> {
    let (a, b) = Control::pair()?;
    Ok((a.into_fd(), b))
}

/// Hand `end` (a fresh link's end) to the provider on the far side of
/// `channel`, its link channel: the spawner's `PEER`.
pub fn send_peer(channel: &Control, end: &OwnedFd) -> std::io::Result<()> {
    channel.send(&link::peer(), &[end.as_raw_fd()])
}

/// A provider's side of its link: the spawner's link channel, and the link
/// to the peer it was last handed, while that peer's end is open.
pub struct Link {
    channel: Control,
    peer: Option<Control>,
}

impl Link {
    /// The link channel the spawner gave this provider, if any: descriptor
    /// [`LINK_FD`] when [`LINK_ENV`] names it and it is a `SOCK_SEQPACKET`
    /// socket. Taken once.
    pub fn given() -> Option<Link> {
        if std::env::var(LINK_ENV).ok()? != LINK_FD.to_string() {
            return None;
        }
        // SAFETY: descriptor 4 was placed for this process by the spawner,
        // as the environment says, and nothing else in it owns it.
        let channel = unsafe { Control::adopt(LINK_FD) }.ok()?;
        Some(Link::from_channel(channel))
    }

    /// The link of link channel `channel`, holding no link yet.
    pub fn from_channel(channel: Control) -> Link {
        Link {
            channel,
            peer: None,
        }
    }

    /// The link channel's descriptor, to wait on: readable when the spawner
    /// hands a link.
    pub fn channel_fd(&self) -> RawFd {
        self.channel.raw()
    }

    /// The link held now, while its peer's end is open.
    pub fn peer(&self) -> Option<&Control> {
        self.peer.as_ref()
    }

    /// The descriptor of the link held now, to wait on.
    pub fn peer_fd(&self) -> Option<RawFd> {
        self.peer.as_ref().map(Control::raw)
    }

    /// Let go of the link held: its peer's end has closed.
    pub fn drop_peer(&mut self) {
        self.peer = None;
    }

    /// Take what the spawner has sent on the link channel without waiting.
    /// `true` when a fresh link replaced the one held (which is dropped:
    /// what its peer said over it no longer holds). A message that is not a
    /// `PEER` carrying one connected `SOCK_SEQPACKET` socket is dropped with
    /// a log line.
    pub fn renew(&mut self) -> bool {
        let mut buf = [0u8; 16];
        let mut renewed = false;
        loop {
            match self.channel.try_recv(&mut buf) {
                Ok(Recv::Packet(n, mut fds)) => {
                    let ok = link::is_peer(&buf[..n])
                        && fds.len() == link::PEER_HANDLES
                        && crate::spawner::is_connected_seqpacket(fds[0].as_raw_fd());
                    match fds.pop() {
                        Some(end) if ok => {
                            self.peer = Some(Control::from_fd(end));
                            renewed = true;
                        }
                        _ => crate::warn!("[link] a malformed message from the spawner dropped"),
                    }
                }
                // The spawner is gone: the session is ending, and this
                // provider with it. The link held stays until then.
                Ok(Recv::Empty | Recv::Closed) | Err(_) => return renewed,
            }
        }
    }

    /// Wait up to `timeout` for the spawner to hand a link ([`Link::renew`]);
    /// `true` once one is held.
    pub fn await_peer(&mut self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            self.renew();
            if self.peer.is_some() {
                return true;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            self.channel.wait(deadline - now);
        }
    }

    /// Tell the peer an owner's host process, with the handle of its
    /// network. `NotConnected` while no link is held.
    pub fn send_owner(&self, fact: &OwnerFact, netlink: Option<&OwnedFd>) -> std::io::Result<()> {
        let fds: Vec<RawFd> = netlink.iter().map(|f| f.as_raw_fd()).collect();
        self.held()?.send(&fact.encode(), &fds)
    }

    /// Tell the peer the owner's process is gone.
    pub fn send_owner_gone(&self, slot: u16, generation: u32) -> std::io::Result<()> {
        self.held()?.send(&link::owner_gone(slot, generation), &[])
    }

    fn held(&self) -> std::io::Result<&Control> {
        self.peer
            .as_ref()
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotConnected))
    }
}
