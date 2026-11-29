//! `fluxor-provider-eth`: serve a graph's frame driver on the lane the
//! runtime started it with.

#![allow(
    unsafe_code,
    reason = "an AF_PACKET socket and a TAP are reached through socket(2), ioctl(2), bind(2), \
              recvfrom(2), read(2) and write(2) on raw descriptors"
)]

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::Duration;

use fluxor_abi::errno;
use fluxor_host_lane::provider::{self, Call, Handler, Identity, Outbox, Poll, Provider, Wake};
use fluxor_host_lane::ring::Push;
use fluxor_provider_eth::{
    announcement, derived_mac, parse_mac, rx_record, tx_frame, Args, Mode, FRAME_MAX, PORTS,
};

/// Frames received per pass of the serve loop.
const BURST: usize = 16;

const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const IFF_TAP: libc::c_short = 0x0002;
const IFF_NO_PI: libc::c_short = 0x1000;
const ETH_P_ALL: u16 = 0x0003;

/// `TUNSETIFF` / `SIOCGIFHWADDR` take a `struct ifreq`: the name, then a
/// union (the flags, or a `sockaddr` whose data is the address).
#[repr(C)]
struct Ifreq {
    name: [u8; libc::IFNAMSIZ],
    union: [u8; 24],
}

fn ifreq(name: &str) -> Ifreq {
    let mut req = Ifreq {
        name: [0; libc::IFNAMSIZ],
        union: [0; 24],
    };
    req.name[..name.len()].copy_from_slice(name.as_bytes());
    req
}

fn last_error() -> std::io::Error {
    std::io::Error::last_os_error()
}

/// A descriptor a system call just returned, owned by nothing else.
fn owned(fd: i32) -> std::io::Result<OwnedFd> {
    if fd < 0 {
        return Err(last_error());
    }
    // SAFETY: as the function says.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Open the TAP `name`, non-blocking.
fn open_tap(name: &str) -> std::io::Result<OwnedFd> {
    // SAFETY: a NUL-terminated literal path.
    let fd = owned(unsafe {
        libc::open(
            c"/dev/net/tun".as_ptr(),
            libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    })?;
    let mut req = ifreq(name);
    req.union[..2].copy_from_slice(&(IFF_TAP | IFF_NO_PI).to_ne_bytes());
    // SAFETY: `req` is a live `ifreq`-shaped buffer the ioctl reads and writes.
    if unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETIFF as _, &mut req as *mut Ifreq) } < 0 {
        return Err(last_error());
    }
    Ok(fd)
}

/// Bind an `AF_PACKET` socket to the interface `name`, non-blocking: the
/// descriptor and the interface's MAC. The socket is made with protocol 0,
/// which receives nothing, and given `ETH_P_ALL` only by the bind that names
/// the interface: one made with `ETH_P_ALL` would queue every interface's
/// frames until the bind.
fn open_packet(name: &str) -> std::io::Result<(OwnedFd, [u8; 6])> {
    // SAFETY: plain socket creation.
    let fd = owned(unsafe {
        libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    })?;
    let mut req = ifreq(name);
    // SAFETY: `req` is a live `ifreq`-shaped buffer the ioctl writes.
    if unsafe {
        libc::ioctl(
            fd.as_raw_fd(),
            libc::SIOCGIFINDEX as _,
            &mut req as *mut Ifreq,
        )
    } < 0
    {
        return Err(last_error());
    }
    let ifindex = i32::from_ne_bytes([req.union[0], req.union[1], req.union[2], req.union[3]]);
    let mut req = ifreq(name);
    // SAFETY: as above; the union receives a `sockaddr` with the address.
    if unsafe {
        libc::ioctl(
            fd.as_raw_fd(),
            libc::SIOCGIFHWADDR as _,
            &mut req as *mut Ifreq,
        )
    } < 0
    {
        return Err(last_error());
    }
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&req.union[2..8]);
    // SAFETY: zero is a valid `sockaddr_ll` to fill in.
    let mut sll: libc::sockaddr_ll = unsafe { core::mem::zeroed() };
    sll.sll_family = libc::AF_PACKET as u16;
    sll.sll_protocol = ETH_P_ALL.to_be();
    sll.sll_ifindex = ifindex;
    // SAFETY: `sll` is a live `sockaddr_ll` of the length given.
    let rc = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&sll as *const libc::sockaddr_ll).cast(),
            core::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(last_error());
    }
    Ok((fd, mac))
}

struct Eth {
    fd: Option<OwnedFd>,
    packet: bool,
    ifname: String,
    mac: [u8; 6],
    announced: bool,
    rx_dropped: u64,
    rx_oversize: u64,
    tx_dropped: u64,
    tx_malformed: u64,
    buf: Vec<u8>,
}

/// Report a counter at its powers of two, under the module's name, as the
/// up line is (`[linux_eth] <ifname> up`).
fn count(n: &mut u64, what: &str, ifname: &str) {
    *n += 1;
    if n.is_power_of_two() {
        fluxor_host_lane::warn!("[linux_eth] {ifname} {what} n={n}");
    }
}

impl Eth {
    /// Read one frame into `buf`: its length, skipping a packet socket's
    /// view of what this driver itself sent. The length is the frame's own:
    /// a packet socket reports it whole (`MSG_TRUNC`) and a TAP read fills a
    /// buffer one byte longer than any frame taken, so a reported length
    /// past `FRAME_MAX` is a frame too long to carry, never a short one. At
    /// most `BURST` outgoing frames are skipped in one call.
    fn read(&mut self) -> Option<usize> {
        let fd = self.fd.as_ref()?.as_raw_fd();
        if !self.packet {
            // SAFETY: reads at most `buf.len()` bytes into `buf`.
            let n = unsafe { libc::read(fd, self.buf.as_mut_ptr().cast(), self.buf.len()) };
            return (n > 0).then_some(n as usize);
        }
        for _ in 0..BURST {
            // SAFETY: zero is a valid `sockaddr_ll` for the kernel to fill in.
            let mut from: libc::sockaddr_ll = unsafe { core::mem::zeroed() };
            let mut flen = core::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
            // SAFETY: `buf` and `from` are live and of the lengths given.
            let n = unsafe {
                libc::recvfrom(
                    fd,
                    self.buf.as_mut_ptr().cast(),
                    self.buf.len(),
                    libc::MSG_TRUNC,
                    (&mut from as *mut libc::sockaddr_ll).cast(),
                    &mut flen,
                )
            };
            if n <= 0 {
                return None;
            }
            if from.sll_pkttype != libc::PACKET_OUTGOING {
                return Some(n as usize);
            }
        }
        None
    }
}

impl Handler for Eth {
    fn call(&mut self, _call: &Call<'_>, _out: &mut [u8]) -> (i32, usize) {
        (errno::ENOSYS, 0)
    }

    /// `ip` → wire. A frame the socket refuses (a full buffer, a link that
    /// is down) is lost, as on a NIC whose ring is full; the transport
    /// recovers it.
    fn record(&mut self, _i: usize, rec: &[u8], _out: &mut Outbox<'_>) {
        let Some(frame) = tx_frame(rec) else {
            count(
                &mut self.tx_malformed,
                "tx record holding no frame refused",
                &self.ifname,
            );
            return;
        };
        let Some(fd) = &self.fd else {
            return;
        };
        // SAFETY: `frame` is readable for its length.
        let w = unsafe { libc::write(fd.as_raw_fd(), frame.as_ptr().cast(), frame.len()) };
        if w != frame.len() as isize {
            count(&mut self.tx_dropped, "tx dropped", &self.ifname);
        }
    }

    fn wake(&self) -> Wake {
        match &self.fd {
            Some(fd) if self.announced => Wake {
                fd: Some(fd.as_raw_fd()),
                within: Duration::from_secs(1),
            },
            Some(_) => Wake {
                fd: None,
                within: Duration::from_millis(5),
            },
            None => Wake::BEAT,
        }
    }

    /// Wire → `ip`, the announcement first.
    fn poll(&mut self, out: &mut Outbox<'_>) -> Poll {
        if self.fd.is_none() {
            return Poll::Idle;
        }
        if !self.announced {
            match out.send(0, &announcement(&self.mac)) {
                Err(Push::Full) => return Poll::Holding,
                _ => {
                    self.announced = true;
                    let m = self.mac;
                    fluxor_host_lane::info!(
                        "[linux_eth] {} up mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                        self.ifname,
                        m[0],
                        m[1],
                        m[2],
                        m[3],
                        m[4],
                        m[5]
                    );
                }
            }
        }
        let mut rec = [0u8; 2 + FRAME_MAX];
        let mut moved = false;
        for _ in 0..BURST {
            let Some(n) = self.read() else {
                break;
            };
            moved = true;
            let Some(len) =
                rx_record(&self.buf[..n.min(self.buf.len())], &mut rec).filter(|_| n <= FRAME_MAX)
            else {
                count(&mut self.rx_oversize, "rx oversize", &self.ifname);
                continue;
            };
            if out.send(0, &rec[..len]).is_err() {
                count(&mut self.rx_dropped, "rx dropped", &self.ifname);
            }
        }
        if moved {
            Poll::Busy
        } else {
            Poll::Idle
        }
    }
}

fn main() {
    let args = match Args::parse(&provider::args()) {
        Ok(a) => a,
        Err(why) => {
            let _ = provider::unable(&format!("argument refused: {why}"));
            std::process::exit(1);
        }
    };
    let derived = derived_mac(&args.ifname);
    let opened = match args.mode {
        Mode::Packet => open_packet(&args.ifname),
        Mode::Tap => open_tap(&args.ifname).map(|fd| (fd, derived)),
    };
    let (fd, own_mac) = match opened {
        Ok((fd, mac)) => (Some(fd), mac),
        Err(e) => {
            fluxor_host_lane::error!("open '{}' failed ({e}): no frames this run", args.ifname);
            (None, derived)
        }
    };
    let mac = parse_mac(&args.mac).unwrap_or(own_mac);
    let id = Identity {
        contracts: &[],
        ports: PORTS,
        requires: 0,
        wants: 0,
    };
    let mut lane = match Provider::connect(&id, fluxor_host_lane::ABI_SURFACE_DIGEST) {
        Ok(l) => l,
        Err(e) => {
            fluxor_host_lane::error!("{e}");
            std::process::exit(1);
        }
    };
    let mut eth = Eth {
        fd,
        packet: args.mode == Mode::Packet,
        ifname: args.ifname,
        mac,
        announced: false,
        rx_dropped: 0,
        rx_oversize: 0,
        tx_dropped: 0,
        tx_malformed: 0,
        buf: vec![0u8; FRAME_MAX + 1],
    };
    if let Err(e) = lane.serve(&mut eth) {
        fluxor_host_lane::error!("{e}");
        std::process::exit(1);
    }
}
