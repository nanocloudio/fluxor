//! The net provider's domain on a `user` node, without root: the node
//! namespace (`fluxor_host_lane::node_ns`) made by the user running the
//! test, administered from the host's namespaces through the broker, its
//! uplink pasta, and a port published there reached from the host.
//!
//! Skipped where the user has no subordinate range or the host no pasta.

#![allow(unsafe_code, reason = "a socket's namespace is asked by ioctl")]

use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::time::{Duration, Instant};

use fluxor_host_lane::node_ns::{self, NodeNamespace};
use fluxor_provider_net::domain;

/// `SIOCGSKNS` (`<linux/sockios.h>`): a socket's network namespace.
const SIOCGSKNS: libc::c_ulong = 0x894C;

fn net_ns_of(sock: i32) -> u64 {
    // SAFETY: an ioctl returning a new descriptor.
    let ns = unsafe { libc::ioctl(sock, SIOCGSKNS as _) };
    assert!(ns >= 0);
    // SAFETY: a descriptor just returned to us.
    let ns = unsafe { OwnedFd::from_raw_fd(ns) };
    std::fs::metadata(format!("/proc/self/fd/{}", ns.as_raw_fd()))
        .unwrap()
        .ino()
}

/// The host's address its default route leaves by.
fn host_address() -> Option<[u8; 4]> {
    let out = std::process::Command::new("ip")
        .args(["-4", "-o", "route", "get", "192.0.2.1"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let mut words = text.split_whitespace();
    words.find(|w| *w == "src")?;
    let a: std::net::Ipv4Addr = words.next()?.parse().ok()?;
    Some(a.octets())
}

#[test]
fn a_user_node_administers_its_network_namespace_from_the_hosts() {
    let plan = match node_ns::plan() {
        Ok(p) => p,
        Err(why) => {
            fluxor_host_lane::warn!("skipped: {why}");
            return;
        }
    };
    let pasta = std::process::Command::new("pasta")
        .arg("--version")
        .output()
        .is_ok();
    let ns = NodeNamespace::create(plan).expect("the node namespace");
    domain::install(Some(ns.holder)).expect("the domain");
    assert!(domain::is_node());
    let node_net = std::fs::metadata(format!("/proc/{}/ns/net", ns.holder))
        .unwrap()
        .ino();
    let own_net = std::fs::metadata("/proc/self/ns/net").unwrap().ino();

    // Its sockets are the node namespace's.
    let nl = domain::socket(libc::AF_NETLINK, libc::SOCK_RAW, libc::NETLINK_ROUTE).unwrap();
    assert_eq!(net_ns_of(nl), node_net);
    // SAFETY: our own descriptor.
    unsafe { libc::close(nl) };

    // Its tunables too: forwarding on there, the host's left as it was.
    let fwd = Path::new("/proc/sys/net/ipv4/ip_forward");
    let host_before = std::fs::read_to_string(fwd).unwrap();
    domain::write_tunable(fwd, b"1").unwrap();
    assert_eq!(domain::read_tunable(fwd).unwrap().trim(), "1");
    assert_eq!(std::fs::read_to_string(fwd).unwrap(), host_before);

    // A tool runs in it.
    let mut nft = std::process::Command::new("nft");
    nft.args(["add", "table", "ip", "fluxor_domain_test"]);
    // SAFETY: the hook makes async-signal-safe system calls only.
    unsafe { nft.pre_exec(domain::enter_in_child) };
    let st = nft.status().unwrap();
    assert!(st.success(), "nft in the node namespace");
    assert_ne!(own_net, node_net);

    if !pasta {
        fluxor_host_lane::warn!("skipped the uplink: no pasta");
        return;
    }
    let Some(addr) = host_address() else {
        fluxor_host_lane::warn!("skipped the uplink: no default route");
        return;
    };
    let mut uplink = domain::start_uplink().unwrap().expect("pasta");
    // The node namespace takes the host's address.
    let deadline = Instant::now() + Duration::from_secs(10);
    let port = 20000 + (std::process::id() % 20000) as u16;
    loop {
        // Published before the address is there: nothing binds.
        domain::publish("t", &[(libc::IPPROTO_TCP as u8, [203, 0, 113, 9], port)]);
        let mut route = String::new();
        std::fs::File::open(format!("/proc/{}/net/route", ns.holder))
            .unwrap()
            .read_to_string(&mut route)
            .unwrap();
        if route
            .lines()
            .skip(1)
            .any(|l| l.split_whitespace().nth(1) == Some("00000000"))
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "no default route in the node namespace: {route}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    // A port listened on inside, as a placeholder listens, is reached from
    // the host through the uplink: pasta forwards each within its scan.
    domain::publish("t", &[]);
    let l = domain::socket(libc::AF_INET, libc::SOCK_STREAM, 0).unwrap();
    // SAFETY: a descriptor the broker handed us.
    let l = unsafe { OwnedFd::from_raw_fd(l) };
    // SAFETY: a zeroed sockaddr_in is valid; integers set below.
    let mut sa: libc::sockaddr_in = unsafe { core::mem::zeroed() };
    sa.sin_family = libc::AF_INET as libc::sa_family_t;
    sa.sin_port = port.to_be();
    sa.sin_addr.s_addr = u32::from_ne_bytes(addr);
    // SAFETY: a live sockaddr_in of the size passed, on our socket.
    unsafe {
        assert_eq!(
            libc::bind(
                l.as_raw_fd(),
                (&raw const sa).cast(),
                core::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            ),
            0
        );
        assert_eq!(libc::listen(l.as_raw_fd(), 4), 0);
    }
    let to = std::net::SocketAddr::from((addr, port));
    let deadline = Instant::now() + Duration::from_secs(15);
    let reached = loop {
        if let Ok(mut c) = std::net::TcpStream::connect_timeout(&to, Duration::from_millis(500)) {
            use std::io::Write;
            let _ = c.write_all(b"x");
            let mut p = libc::pollfd {
                fd: l.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one live pollfd.
            if unsafe { libc::poll(&mut p, 1, 1000) } == 1 {
                break true;
            }
        }
        if Instant::now() > deadline {
            break false;
        }
        std::thread::sleep(Duration::from_millis(300));
    };
    let _ = uplink.kill();
    let _ = uplink.wait();
    assert!(reached, "the published port was not reached from the host");
}
