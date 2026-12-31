//! The Linux binding of a provider-to-provider link
//! (`fluxor_contracts::host_lane::link`).
//!
//! A provider whose record declares peers is started with its **link
//! channel** at descriptor [`LINK_FD`], named by [`LINK_ENV`]: one
//! `socketpair(AF_UNIX, SOCK_SEQPACKET)` end whose other end the spawner
//! keeps while the provider runs. On it the spawner hands the provider each
//! of its links (`PEER`, the place of the peer in the provider's list, and
//! the link's end as its one `SCM_RIGHTS` descriptor): one at every start of
//! either of the two while the other runs, so a provider that restarts is
//! linked again and its peer told so by the spawner, never by the runtime.
//! A link is itself a `SOCK_SEQPACKET` pair; handles travel on it as
//! `SCM_RIGHTS` descriptors, as on a lane.
//!
//! The owner's network handle the workload provider sends is a
//! `NETLINK_ROUTE` socket opened by a single-threaded helper inside the
//! owner's user namespace and network namespace, so it administers that
//! network alone; the process identifier is the host pid of the owner's
//! init. The workload and network providers have no other peer: each is at
//! place [`OWNERS`] of the other's list.

use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::time::{Duration, Instant};

use fluxor_contracts::host_lane::link::{self, OwnerFact, Peer, PEERS_MAX};

use crate::control::{Control, Recv};

/// The descriptor a provider finds its link channel at.
pub const LINK_FD: RawFd = 4;

/// The environment variable that tells a provider it was given a link
/// channel: its value is [`LINK_FD`].
pub const LINK_ENV: &str = "FLUXOR_LINK_FD";

/// The place of the workload provider's and the network provider's one
/// link, the one owner facts travel on.
pub const OWNERS: u8 = 0;

// A set of places is one byte ([`Link::renew`]).
const _: () = assert!(PEERS_MAX <= 8);

/// A link's two ends (or a link channel's), close-on-exec.
pub fn pair() -> std::io::Result<(OwnedFd, OwnedFd)> {
    let (a, b) = Control::pair()?;
    Ok((a.into_fd(), b))
}

/// Hand `end` (a fresh link's end) to the provider on the far side of
/// `channel`, its link channel, as its link to the peer at `at` of its
/// list: the spawner's `PEER`.
pub fn send_peer(channel: &Control, at: u8, end: &OwnedFd) -> std::io::Result<()> {
    channel.send(&Peer { at }.encode(), &[end.as_raw_fd()])
}

/// The places in `set`, lowest first.
pub(crate) fn places(set: u8) -> impl Iterator<Item = u8> {
    (0..8u8).filter(move |&at| set & (1u8 << at) != 0)
}

/// A provider's side of its links: the spawner's link channel, and for each
/// place of its list the link to that peer it was last handed, while that
/// peer's end is open.
pub struct Link {
    channel: Control,
    /// The channel has ended: nothing more comes on it, and it is not
    /// waited on.
    ended: bool,
    /// A message on the channel could not be taken: a link handed on it is
    /// lost.
    broken: bool,
    peers: [Option<Control>; PEERS_MAX],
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

    /// The links of link channel `channel`, holding none yet.
    pub fn from_channel(channel: Control) -> Link {
        Link {
            channel,
            ended: false,
            broken: false,
            peers: [const { None }; PEERS_MAX],
        }
    }

    /// The link channel's descriptor, to wait on: readable when the spawner
    /// hands a link.
    pub fn channel_fd(&self) -> RawFd {
        self.channel.raw()
    }

    /// Every descriptor to wait on: the link channel's until it has ended,
    /// and that of each link held.
    pub fn fds(&self) -> impl Iterator<Item = RawFd> + '_ {
        (!self.ended)
            .then(|| self.channel.raw())
            .into_iter()
            .chain(self.peers.iter().flatten().map(Control::raw))
    }

    /// The link held now to the peer at `at`, while that peer's end is
    /// open.
    pub fn peer(&self, at: u8) -> Option<&Control> {
        self.peers.get(usize::from(at))?.as_ref()
    }

    /// The places a link is held at: bit `at` for each.
    pub(crate) fn held(&self) -> u8 {
        self.peers
            .iter()
            .enumerate()
            .fold(0, |set, (at, p)| set | (u8::from(p.is_some()) << at))
    }

    /// Whether a link the spawner handed was lost: this process had no room
    /// for its descriptor, or the channel failed. The spawner hands a link
    /// once, so only another start of this provider brings one.
    pub(crate) fn broken(&self) -> bool {
        self.broken
    }

    /// Let go of the link held at `at`: its peer's end has closed.
    pub fn drop_peer(&mut self, at: u8) {
        self.take(at);
    }

    /// The link held at `at`, which holds none from here on.
    pub(crate) fn take(&mut self, at: u8) -> Option<Control> {
        self.peers.get_mut(usize::from(at))?.take()
    }

    /// Hold `end` as the link at `at`.
    pub(crate) fn put(&mut self, at: u8, end: Control) {
        if let Some(p) = self.peers.get_mut(usize::from(at)) {
            *p = Some(end);
        }
    }

    /// Take what the spawner has sent on the link channel without waiting:
    /// bit `at` for each fresh link, which replaced the one held at `at`
    /// (that one is dropped: what its peer said over it no longer holds). A
    /// message that is not a `PEER` for a place of the list, carrying one
    /// connected `SOCK_SEQPACKET` socket, is dropped with a log line.
    pub fn renew(&mut self) -> u8 {
        let mut buf = [0u8; 16];
        let mut fresh = 0;
        while !self.ended {
            match self.channel.try_recv(&mut buf) {
                Ok(Recv::Packet(n, mut fds)) => {
                    let one = fds.len() == link::PEER_HANDLES;
                    match (Peer::parse(&buf[..n]), fds.pop()) {
                        (Some(Peer { at }), Some(end))
                            if one && crate::spawner::is_connected_seqpacket(end.as_raw_fd()) =>
                        {
                            self.put(at, Control::from_fd(end));
                            fresh |= 1 << at;
                        }
                        _ => crate::warn!("[link] a malformed message from the spawner dropped"),
                    }
                }
                Ok(Recv::Empty) => break,
                // The spawner is gone, or another start of this provider's
                // record has a channel of its own: this provider is ending.
                // The links held stay until then.
                Ok(Recv::Closed) => self.ended = true,
                Err(e) => {
                    crate::warn!("[link] a link from the spawner could not be taken: {e}");
                    self.broken = true;
                    break;
                }
            }
        }
        fresh
    }

    /// Wait up to `timeout` for the spawner to hand a link ([`Link::renew`]);
    /// `true` once one is held, at whatever place.
    pub fn await_peer(&mut self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            self.renew();
            if self.held() != 0 {
                return true;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            self.channel.wait(deadline - now);
        }
    }

    /// Send `msg` to the peer at `at`, with `handle` attached.
    /// `NotConnected` while no link is held there.
    pub fn send(&self, at: u8, msg: &[u8], handle: Option<BorrowedFd<'_>>) -> std::io::Result<()> {
        let peer = self
            .peer(at)
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotConnected))?;
        match handle {
            Some(h) => peer.send(msg, &[h.as_raw_fd()]),
            None => peer.send(msg, &[]),
        }
    }

    /// Tell the network provider an owner's host process, with the handle
    /// of its network. `NotConnected` while no link is held.
    pub fn send_owner(&self, fact: &OwnerFact, netlink: Option<&OwnedFd>) -> std::io::Result<()> {
        self.send(OWNERS, &fact.encode(), netlink.map(AsFd::as_fd))
    }

    /// Tell the network provider the owner's process is gone.
    pub fn send_owner_gone(&self, slot: u16, generation: u32) -> std::io::Result<()> {
        self.send(OWNERS, &link::owner_gone(slot, generation), None)
    }
}
