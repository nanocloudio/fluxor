//! A workload's network declarations (`host_process::net`): its TUN and TAP
//! interfaces, the routes through them and the translation of a routed
//! prefix's traffic, realized inside the workload's own network namespace
//! before its first process starts. The workload holds no capability for
//! any of it.
//!
//! [`parse`] reads and checks the source's net part. [`NetDecls::egress_batch`]
//! builds the `nf_tables` batch for the egress rules in the provider, before
//! the fork, so the helper that realizes them ([`realize`]) only issues
//! system calls: it runs in the workload's user and network namespaces
//! (`sandbox::owner_network`), where it holds every capability over that
//! namespace and nothing beyond it.
//!
//! | Declaration | Realization |
//! |---|---|
//! | Interface | `/dev/net/tun` opened in the namespace, `TUNSETIFF` (the device made, named), `TUNSETOWNER` the workload's uid 0, `TUNSETPERSIST`; its MTU, address and `IFF_UP` by ioctl |
//! | Route | `SIOCADDRT` to the prefix through the named device; the namespace forwards (`ip_forward`) once it routes anything |
//! | Egress | table `ip fluxor`, chain `egress` (`nat`, `postrouting`, priority 100), one rule per prefix: `ip saddr <prefix> oifname != <each declared interface> oifname != lo masquerade` |

use fluxor_abi::answer;
use fluxor_abi::platform::linux::host_process::net;

/// An interface name, NUL-padded to `IFNAMSIZ`.
pub type IfName = [u8; 16];

/// A declared TUN or TAP device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Interface {
    /// [`net::TUN`] or [`net::TAP`].
    pub kind: u8,
    /// 0: the kernel's default.
    pub mtu: u16,
    pub addr: [u8; 4],
    /// 0: no address.
    pub prefix: u8,
    pub name: IfName,
}

impl Interface {
    /// The network its address lies in.
    pub fn network(&self) -> [u8; 4] {
        (u32::from_be_bytes(self.addr) & mask(self.prefix)).to_be_bytes()
    }
}

/// A declared route through a declared interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    pub addr: [u8; 4],
    pub prefix: u8,
    pub via: IfName,
}

/// A routed prefix whose traffic leaving through the uplink is translated
/// to the workload's own address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Egress {
    pub addr: [u8; 4],
    pub prefix: u8,
}

/// A workload's network declarations, checked.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetDecls {
    pub interfaces: Vec<Interface>,
    pub routes: Vec<Route>,
    pub egress: Vec<Egress>,
}

/// Interface names beginning so are the platform's own (the uplink is
/// `fxc<slot>`), never a workload's.
const PLATFORM_PREFIX: &[u8] = b"fx";

fn mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix))
    }
}

/// Whether `addr/prefix` names a network: no host bit set.
fn is_network(addr: [u8; 4], prefix: u8) -> bool {
    u32::from_be_bytes(addr) & !mask(prefix) == 0
}

/// Whether `inner` lies within `outer`.
fn within(inner: ([u8; 4], u8), outer: ([u8; 4], u8)) -> bool {
    inner.1 >= outer.1 && u32::from_be_bytes(inner.0) & mask(outer.1) == u32::from_be_bytes(outer.0)
}

/// `n` as an interface name: 1..=[`net::NAME_MAX`] bytes of
/// `[A-Za-z0-9_.-]`, not `lo`, `.` or `..`, not the platform's.
fn if_name(n: &[u8]) -> Result<IfName, i32> {
    let ok = !n.is_empty()
        && n.len() <= net::NAME_MAX
        && n.iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        && !matches!(n, b"lo" | b"." | b"..")
        && !n.starts_with(PLATFORM_PREFIX);
    if !ok {
        return Err(answer::INVALID);
    }
    let mut out = [0u8; 16];
    out[..n.len()].copy_from_slice(n);
    Ok(out)
}

fn addr4(b: &[u8]) -> [u8; 4] {
    [b[0], b[1], b[2], b[3]]
}

/// The source's net part, read and checked against the rules
/// `host_process::net` states; `INVALID` for anything else.
pub fn parse(part: &[u8]) -> Result<NetDecls, i32> {
    let (&count, mut rest) = part.split_first().ok_or(answer::INVALID)?;
    let count = usize::from(count);
    if count > net::MAX_ENTRIES {
        return Err(answer::INVALID);
    }
    let mut d = NetDecls::default();
    for _ in 0..count {
        let [kind, len, tail @ ..] = rest else {
            return Err(answer::INVALID);
        };
        let len = usize::from(*len);
        let body = tail.get(..len).ok_or(answer::INVALID)?;
        rest = &tail[len..];
        match *kind {
            net::INTERFACE => {
                // [type:u8][mtu:u16][prefix_len:u8][addr:4][name_len:u8][name]
                let [ty, m0, m1, prefix, a0, a1, a2, a3, nlen, name @ ..] = body else {
                    return Err(answer::INVALID);
                };
                if !matches!(*ty, net::TUN | net::TAP)
                    || *prefix > 32
                    || name.len() != usize::from(*nlen)
                {
                    return Err(answer::INVALID);
                }
                let addr = [*a0, *a1, *a2, *a3];
                if *prefix == 0 && addr != [0; 4] {
                    return Err(answer::INVALID);
                }
                let mtu = u16::from_le_bytes([*m0, *m1]);
                if mtu != 0 && mtu < 68 {
                    return Err(answer::INVALID);
                }
                d.interfaces.push(Interface {
                    kind: *ty,
                    mtu,
                    addr,
                    prefix: *prefix,
                    name: if_name(name)?,
                });
            }
            net::ROUTE => {
                // [addr:4][prefix_len:u8][via_len:u8][via]
                if body.len() < 6 || body.len() != 6 + usize::from(body[5]) {
                    return Err(answer::INVALID);
                }
                let (addr, prefix) = (addr4(body), body[4]);
                if !(1..=32).contains(&prefix) || !is_network(addr, prefix) {
                    return Err(answer::INVALID);
                }
                d.routes.push(Route {
                    addr,
                    prefix,
                    via: if_name(&body[6..])?,
                });
            }
            net::EGRESS => {
                // [addr:4][prefix_len:u8][translate:u8]
                if body.len() != 6 || body[5] != net::MASQUERADE {
                    return Err(answer::INVALID);
                }
                let (addr, prefix) = (addr4(body), body[4]);
                if !(1..=32).contains(&prefix) || !is_network(addr, prefix) {
                    return Err(answer::INVALID);
                }
                d.egress.push(Egress { addr, prefix });
            }
            _ => return Err(answer::INVALID),
        }
    }
    if !rest.is_empty() {
        return Err(answer::INVALID);
    }
    d.check()?;
    Ok(d)
}

impl NetDecls {
    pub fn is_empty(&self) -> bool {
        self.interfaces.is_empty() && self.routes.is_empty() && self.egress.is_empty()
    }

    /// The rules across entries: names distinct, prefixes distinct, every
    /// route through a declared interface, every egress prefix within a
    /// routed one.
    fn check(&self) -> Result<(), i32> {
        for (i, a) in self.interfaces.iter().enumerate() {
            if self.interfaces[..i].iter().any(|b| b.name == a.name) {
                return Err(answer::INVALID);
            }
        }
        for (i, r) in self.routes.iter().enumerate() {
            // An interface's own prefix is routed through it once it is up;
            // a route there is through that interface or none.
            if self.interfaces.iter().any(|f| {
                f.prefix != 0 && f.name != r.via && (f.network(), f.prefix) == (r.addr, r.prefix)
            }) {
                return Err(answer::INVALID);
            }
            if !self.interfaces.iter().any(|f| f.name == r.via)
                || self.routes[..i]
                    .iter()
                    .any(|o| (o.addr, o.prefix) == (r.addr, r.prefix))
            {
                return Err(answer::INVALID);
            }
        }
        for (i, e) in self.egress.iter().enumerate() {
            if !self
                .routes
                .iter()
                .any(|r| within((e.addr, e.prefix), (r.addr, r.prefix)))
                || self.egress[..i]
                    .iter()
                    .any(|o| (o.addr, o.prefix) == (e.addr, e.prefix))
            {
                return Err(answer::INVALID);
            }
        }
        Ok(())
    }

    /// The `nf_tables` batch that installs the egress rules, built before
    /// the fork; empty when there is none. Its messages are acknowledged
    /// one each: [`NftBatch::acks`] of them.
    pub fn egress_batch(&self) -> NftBatch {
        if self.egress.is_empty() {
            return NftBatch::default();
        }
        let mut b = Nl::default();
        b.batch_marker(NFNL_MSG_BATCH_BEGIN);
        // table ip fluxor
        let m = b.begin(NFT_MSG_NEWTABLE, NLM_F_CREATE);
        b.attr_str(NFTA_TABLE_NAME, TABLE);
        b.end(m);
        // chain egress { type nat hook postrouting priority srcnat; }
        let m = b.begin(NFT_MSG_NEWCHAIN, NLM_F_CREATE);
        b.attr_str(NFTA_CHAIN_TABLE, TABLE);
        b.attr_str(NFTA_CHAIN_NAME, CHAIN);
        let h = b.nest(NFTA_CHAIN_HOOK);
        b.attr_be32(NFTA_HOOK_HOOKNUM, NF_INET_POST_ROUTING);
        b.attr_be32(NFTA_HOOK_PRIORITY, NF_IP_PRI_NAT_SRC);
        b.nest_end(h);
        b.attr_str(NFTA_CHAIN_TYPE, b"nat");
        b.end(m);
        for e in &self.egress {
            let m = b.begin(NFT_MSG_NEWRULE, NLM_F_CREATE | NLM_F_APPEND);
            b.attr_str(NFTA_RULE_TABLE, TABLE);
            b.attr_str(NFTA_RULE_CHAIN, CHAIN);
            let exprs = b.nest(NFTA_RULE_EXPRESSIONS);
            // ip saddr & mask == net
            b.expr(b"payload", |b| {
                b.attr_be32(NFTA_PAYLOAD_DREG, NFT_REG_1);
                b.attr_be32(NFTA_PAYLOAD_BASE, NFT_PAYLOAD_NETWORK_HEADER);
                b.attr_be32(NFTA_PAYLOAD_OFFSET, IPV4_SADDR_OFFSET);
                b.attr_be32(NFTA_PAYLOAD_LEN, 4);
            });
            b.expr(b"bitwise", |b| {
                b.attr_be32(NFTA_BITWISE_SREG, NFT_REG_1);
                b.attr_be32(NFTA_BITWISE_DREG, NFT_REG_1);
                b.attr_be32(NFTA_BITWISE_LEN, 4);
                b.data(NFTA_BITWISE_MASK, &mask(e.prefix).to_be_bytes());
                b.data(NFTA_BITWISE_XOR, &[0; 4]);
            });
            b.expr(b"cmp", |b| {
                b.attr_be32(NFTA_CMP_SREG, NFT_REG_1);
                b.attr_be32(NFTA_CMP_OP, NFT_CMP_EQ);
                b.data(NFTA_CMP_DATA, &e.addr);
            });
            // oifname != each declared interface, != lo: the uplink, whatever
            // its name.
            let mut lo = [0u8; 16];
            lo[..2].copy_from_slice(b"lo");
            for name in self.interfaces.iter().map(|f| &f.name).chain([&lo]) {
                b.expr(b"meta", |b| {
                    b.attr_be32(NFTA_META_DREG, NFT_REG_1);
                    b.attr_be32(NFTA_META_KEY, NFT_META_OIFNAME);
                });
                b.expr(b"cmp", |b| {
                    b.attr_be32(NFTA_CMP_SREG, NFT_REG_1);
                    b.attr_be32(NFTA_CMP_OP, NFT_CMP_NEQ);
                    b.data(NFTA_CMP_DATA, name);
                });
            }
            b.expr(b"masq", |_| {});
            b.nest_end(exprs);
            b.end(m);
        }
        b.batch_marker(NFNL_MSG_BATCH_END);
        NftBatch {
            acks: 2 + self.egress.len(),
            bytes: b.buf,
        }
    }
}

/// A prebuilt `nf_tables` batch and the acknowledgements it draws.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NftBatch {
    pub bytes: Vec<u8>,
    pub acks: usize,
}

// ---- nfnetlink and nf_tables (<linux/netfilter/nfnetlink.h>,
// <linux/netfilter/nf_tables.h>, <linux/netlink.h>) ----

const NETLINK_NETFILTER: i32 = 12;
const NLMSG_ERROR: u16 = 2;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_CREATE: u16 = 0x400;
const NLM_F_APPEND: u16 = 0x800;
const NLA_F_NESTED: u16 = 0x8000;
const NFNL_MSG_BATCH_BEGIN: u16 = 0x10;
const NFNL_MSG_BATCH_END: u16 = 0x11;
const NFNL_SUBSYS_NFTABLES: u16 = 10;
const NFPROTO_IPV4: u8 = 2;
const NFT_MSG_NEWTABLE: u16 = 0;
const NFT_MSG_NEWCHAIN: u16 = 3;
const NFT_MSG_NEWRULE: u16 = 6;
const NFTA_TABLE_NAME: u16 = 1;
const NFTA_CHAIN_TABLE: u16 = 1;
const NFTA_CHAIN_NAME: u16 = 3;
const NFTA_CHAIN_HOOK: u16 = 4;
const NFTA_CHAIN_TYPE: u16 = 7;
const NFTA_HOOK_HOOKNUM: u16 = 1;
const NFTA_HOOK_PRIORITY: u16 = 2;
const NFTA_RULE_TABLE: u16 = 1;
const NFTA_RULE_CHAIN: u16 = 2;
const NFTA_RULE_EXPRESSIONS: u16 = 4;
const NFTA_LIST_ELEM: u16 = 1;
const NFTA_EXPR_NAME: u16 = 1;
const NFTA_EXPR_DATA: u16 = 2;
const NFTA_DATA_VALUE: u16 = 1;
const NFTA_PAYLOAD_DREG: u16 = 1;
const NFTA_PAYLOAD_BASE: u16 = 2;
const NFTA_PAYLOAD_OFFSET: u16 = 3;
const NFTA_PAYLOAD_LEN: u16 = 4;
const NFTA_BITWISE_SREG: u16 = 1;
const NFTA_BITWISE_DREG: u16 = 2;
const NFTA_BITWISE_LEN: u16 = 3;
const NFTA_BITWISE_MASK: u16 = 4;
const NFTA_BITWISE_XOR: u16 = 5;
const NFTA_CMP_SREG: u16 = 1;
const NFTA_CMP_OP: u16 = 2;
const NFTA_CMP_DATA: u16 = 3;
const NFTA_META_DREG: u16 = 1;
const NFTA_META_KEY: u16 = 2;
const NFT_REG_1: u32 = 1;
const NFT_PAYLOAD_NETWORK_HEADER: u32 = 1;
const NFT_CMP_EQ: u32 = 0;
const NFT_CMP_NEQ: u32 = 1;
const NFT_META_OIFNAME: u32 = 7;
const NF_INET_POST_ROUTING: u32 = 4;
const NF_IP_PRI_NAT_SRC: u32 = 100;
/// `saddr`'s offset in the IPv4 header.
const IPV4_SADDR_OFFSET: u32 = 12;
const TABLE: &[u8] = b"fluxor";
const CHAIN: &[u8] = b"egress";

/// A netlink message buffer: messages of `nlmsghdr` + `nfgenmsg`, and
/// attributes aligned to four bytes.
#[derive(Default)]
struct Nl {
    buf: Vec<u8>,
    seq: u32,
}

impl Nl {
    fn pad(&mut self) {
        while !self.buf.len().is_multiple_of(4) {
            self.buf.push(0);
        }
    }

    /// `nlmsghdr` (length patched by [`Nl::end`]) and `nfgenmsg`.
    fn header(&mut self, ty: u16, flags: u16, family: u8, res_id: u16) -> usize {
        self.pad();
        let at = self.buf.len();
        self.seq += 1;
        self.buf.extend_from_slice(&0u32.to_ne_bytes());
        self.buf.extend_from_slice(&ty.to_ne_bytes());
        self.buf.extend_from_slice(&flags.to_ne_bytes());
        self.buf.extend_from_slice(&self.seq.to_ne_bytes());
        self.buf.extend_from_slice(&0u32.to_ne_bytes());
        self.buf.push(family);
        self.buf.push(0); // NFNETLINK_V0
        self.buf.extend_from_slice(&res_id.to_be_bytes());
        at
    }

    fn batch_marker(&mut self, ty: u16) {
        let at = self.header(ty, NLM_F_REQUEST, 0, NFNL_SUBSYS_NFTABLES);
        self.end(at);
    }

    fn begin(&mut self, msg: u16, flags: u16) -> usize {
        self.header(
            (NFNL_SUBSYS_NFTABLES << 8) | msg,
            NLM_F_REQUEST | NLM_F_ACK | flags,
            NFPROTO_IPV4,
            0,
        )
    }

    fn end(&mut self, at: usize) {
        self.pad();
        let len = (self.buf.len() - at) as u32;
        self.buf[at..at + 4].copy_from_slice(&len.to_ne_bytes());
    }

    fn attr(&mut self, ty: u16, data: &[u8]) {
        self.pad();
        self.buf
            .extend_from_slice(&((4 + data.len()) as u16).to_ne_bytes());
        self.buf.extend_from_slice(&ty.to_ne_bytes());
        self.buf.extend_from_slice(data);
        self.pad();
    }

    fn attr_str(&mut self, ty: u16, s: &[u8]) {
        let mut z = s.to_vec();
        z.push(0);
        self.attr(ty, &z);
    }

    fn attr_be32(&mut self, ty: u16, v: u32) {
        self.attr(ty, &v.to_be_bytes());
    }

    fn nest(&mut self, ty: u16) -> usize {
        self.pad();
        let at = self.buf.len();
        self.buf.extend_from_slice(&0u16.to_ne_bytes());
        self.buf
            .extend_from_slice(&(ty | NLA_F_NESTED).to_ne_bytes());
        at
    }

    fn nest_end(&mut self, at: usize) {
        let len = (self.buf.len() - at) as u16;
        self.buf[at..at + 2].copy_from_slice(&len.to_ne_bytes());
    }

    /// An `NFTA_DATA_VALUE` holding `v`, nested in attribute `ty`.
    fn data(&mut self, ty: u16, v: &[u8]) {
        let n = self.nest(ty);
        self.attr(NFTA_DATA_VALUE, v);
        self.nest_end(n);
    }

    /// One expression of a rule's list: its name and its data.
    fn expr(&mut self, name: &[u8], body: impl FnOnce(&mut Nl)) {
        let elem = self.nest(NFTA_LIST_ELEM);
        self.attr_str(NFTA_EXPR_NAME, name);
        let data = self.nest(NFTA_EXPR_DATA);
        body(self);
        self.nest_end(data);
        self.nest_end(elem);
    }
}

// ---- the realization, in the helper ----

/// `struct rtentry` (<linux/route.h>), for `SIOCADDRT`.
#[repr(C)]
struct RtEntry {
    rt_pad1: libc::c_ulong,
    rt_dst: libc::sockaddr,
    rt_gateway: libc::sockaddr,
    rt_genmask: libc::sockaddr,
    rt_flags: libc::c_ushort,
    rt_pad2: libc::c_short,
    rt_pad3: libc::c_ulong,
    rt_pad4: *mut libc::c_void,
    rt_metric: libc::c_short,
    rt_dev: *mut libc::c_char,
    rt_mtu: libc::c_ulong,
    rt_window: libc::c_ulong,
    rt_irtt: libc::c_ushort,
}

const RTF_UP: libc::c_ushort = 0x0001;

/// A `sockaddr` holding the IPv4 address `a`.
fn sockaddr4(a: [u8; 4]) -> libc::sockaddr {
    // SAFETY: plain integers; all-zero is a valid sockaddr.
    let mut sa: libc::sockaddr_in = unsafe { core::mem::zeroed() };
    sa.sin_family = libc::AF_INET as libc::sa_family_t;
    sa.sin_addr.s_addr = u32::from_ne_bytes(a);
    // SAFETY: sockaddr_in and sockaddr are the same size, and a sockaddr_in
    // is read as one by every call that takes it.
    unsafe { core::mem::transmute::<libc::sockaddr_in, libc::sockaddr>(sa) }
}

/// Which step of [`realize`] failed, for the helper's exit status.
pub mod step {
    pub const TUN_OPEN: i32 = 20;
    pub const TUN_MAKE: i32 = 21;
    pub const TUN_OWNER: i32 = 22;
    pub const TUN_PERSIST: i32 = 23;
    pub const MTU: i32 = 24;
    pub const ADDRESS: i32 = 25;
    pub const UP: i32 = 26;
    pub const ROUTE: i32 = 27;
    pub const FORWARD: i32 = 28;
    pub const NFT_SOCKET: i32 = 29;
    pub const NFT_SEND: i32 = 30;
    pub const NFT_REFUSED: i32 = 31;
}

/// An ioctl on `fd` with `req` and a pointer argument.
///
/// # Safety
/// `arg` points to what `req` reads and writes.
unsafe fn ioctl_ptr<T>(fd: i32, req: libc::c_ulong, arg: *mut T) -> bool {
    libc::ioctl(fd, req as _, arg) == 0
}

/// An `ifreq` naming `name`.
fn ifreq(name: &IfName) -> libc::ifreq {
    // SAFETY: plain integers; all-zero is a valid ifreq.
    let mut r: libc::ifreq = unsafe { core::mem::zeroed() };
    for (d, s) in r.ifr_name.iter_mut().zip(name.iter()) {
        *d = *s as libc::c_char;
    }
    r
}

/// Realize `d` in the calling process's network namespace: every interface
/// made, configured and up, every route installed, forwarding on when it
/// routes anything, and the egress `batch` installed. `sock` is an
/// `AF_INET` datagram socket in that namespace. `Err` is the [`step`] that
/// failed. Allocation-free: for the forked helper. Async-signal-safe.
///
/// # Safety
/// Issues system calls on the caller's namespaces; the caller is the
/// single-threaded helper inside the workload's user and network
/// namespaces.
pub unsafe fn realize(d: &NetDecls, batch: &NftBatch, sock: i32) -> Result<(), i32> {
    for f in &d.interfaces {
        let tun = libc::open(c"/dev/net/tun".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
        if tun < 0 {
            return Err(step::TUN_OPEN);
        }
        let mut r = ifreq(&f.name);
        r.ifr_ifru.ifru_flags = (if f.kind == net::TAP {
            libc::IFF_TAP
        } else {
            libc::IFF_TUN
        } | libc::IFF_NO_PI) as libc::c_short;
        let made = ioctl_ptr(tun, libc::TUNSETIFF as libc::c_ulong, &mut r);
        // The owner is the workload's uid 0, as this namespace names it.
        let owned = made && libc::ioctl(tun, libc::TUNSETOWNER as _, 0 as libc::c_ulong) == 0;
        let kept = owned && libc::ioctl(tun, libc::TUNSETPERSIST as _, 1 as libc::c_ulong) == 0;
        libc::close(tun);
        if !made {
            return Err(step::TUN_MAKE);
        }
        if !owned {
            return Err(step::TUN_OWNER);
        }
        if !kept {
            return Err(step::TUN_PERSIST);
        }
        if f.mtu != 0 {
            let mut r = ifreq(&f.name);
            r.ifr_ifru.ifru_mtu = i32::from(f.mtu);
            if !ioctl_ptr(sock, libc::SIOCSIFMTU, &mut r) {
                return Err(step::MTU);
            }
        }
        if f.prefix != 0 {
            let mut r = ifreq(&f.name);
            r.ifr_ifru.ifru_addr = sockaddr4(f.addr);
            let mut m = ifreq(&f.name);
            m.ifr_ifru.ifru_netmask = sockaddr4(mask(f.prefix).to_be_bytes());
            if !ioctl_ptr(sock, libc::SIOCSIFADDR, &mut r)
                || !ioctl_ptr(sock, libc::SIOCSIFNETMASK, &mut m)
            {
                return Err(step::ADDRESS);
            }
        }
        let mut r = ifreq(&f.name);
        if !ioctl_ptr(sock, libc::SIOCGIFFLAGS, &mut r) {
            return Err(step::UP);
        }
        r.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short;
        if !ioctl_ptr(sock, libc::SIOCSIFFLAGS, &mut r) {
            return Err(step::UP);
        }
    }
    for rt in &d.routes {
        let mut dev = rt.via;
        let mut e = RtEntry {
            rt_pad1: 0,
            rt_dst: sockaddr4(rt.addr),
            rt_gateway: sockaddr4([0; 4]),
            rt_genmask: sockaddr4(mask(rt.prefix).to_be_bytes()),
            rt_flags: RTF_UP,
            rt_pad2: 0,
            rt_pad3: 0,
            rt_pad4: core::ptr::null_mut(),
            rt_metric: 0,
            rt_dev: dev.as_mut_ptr().cast(),
            rt_mtu: 0,
            rt_window: 0,
            rt_irtt: 0,
        };
        // EEXIST: the interface's own prefix, routed through it already
        // ([`NetDecls::check`] admits no other).
        if !ioctl_ptr(sock, libc::SIOCADDRT, &mut e)
            && fluxor_host_lane::answer::last_host_errno() != libc::EEXIST
        {
            return Err(step::ROUTE);
        }
    }
    if !d.routes.is_empty() {
        // `/proc/sys/net` is the calling process's network namespace's.
        let f = libc::open(
            c"/proc/sys/net/ipv4/ip_forward".as_ptr(),
            libc::O_WRONLY | libc::O_CLOEXEC,
        );
        let ok = f >= 0 && libc::write(f, b"1".as_ptr().cast(), 1) == 1;
        if f >= 0 {
            libc::close(f);
        }
        if !ok {
            return Err(step::FORWARD);
        }
    }
    if !batch.bytes.is_empty() {
        nft_send(batch)?;
    }
    Ok(())
}

/// Send `batch` on a netfilter netlink socket and read its acknowledgements.
/// Async-signal-safe.
unsafe fn nft_send(batch: &NftBatch) -> Result<(), i32> {
    let nl = libc::socket(
        libc::AF_NETLINK,
        libc::SOCK_RAW | libc::SOCK_CLOEXEC,
        NETLINK_NETFILTER,
    );
    if nl < 0 {
        return Err(step::NFT_SOCKET);
    }
    let r = nft_exchange(nl, batch);
    libc::close(nl);
    r
}

unsafe fn nft_exchange(nl: i32, batch: &NftBatch) -> Result<(), i32> {
    let mut kernel: libc::sockaddr_nl = core::mem::zeroed();
    kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    let sent = libc::sendto(
        nl,
        batch.bytes.as_ptr().cast(),
        batch.bytes.len(),
        0,
        (&raw const kernel).cast(),
        core::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
    );
    if sent < 0 || sent as usize != batch.bytes.len() {
        return Err(step::NFT_SEND);
    }
    let mut acked = 0usize;
    let mut buf = [0u8; 4096];
    while acked < batch.acks {
        let mut p = libc::pollfd {
            fd: nl,
            events: libc::POLLIN,
            revents: 0,
        };
        if libc::poll(&mut p, 1, 2000) != 1 {
            return Err(step::NFT_REFUSED);
        }
        let n = libc::recv(nl, buf.as_mut_ptr().cast(), buf.len(), 0);
        if n <= 0 {
            return Err(step::NFT_REFUSED);
        }
        let mut at = 0usize;
        let n = n as usize;
        while at + 16 <= n {
            let len = u32::from_ne_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]]) as usize;
            let ty = u16::from_ne_bytes([buf[at + 4], buf[at + 5]]);
            if len < 16 || at + len > n {
                return Err(step::NFT_REFUSED);
            }
            if ty == NLMSG_ERROR {
                if len < 20 {
                    return Err(step::NFT_REFUSED);
                }
                let err =
                    i32::from_ne_bytes([buf[at + 16], buf[at + 17], buf[at + 18], buf[at + 19]]);
                if err != 0 {
                    return Err(step::NFT_REFUSED);
                }
                acked += 1;
            }
            at += (len + 3) & !3;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iface(kind: u8, mtu: u16, prefix: u8, addr: [u8; 4], name: &[u8]) -> Vec<u8> {
        let mut b = vec![kind];
        b.extend_from_slice(&mtu.to_le_bytes());
        b.push(prefix);
        b.extend_from_slice(&addr);
        b.push(name.len() as u8);
        b.extend_from_slice(name);
        entry(net::INTERFACE, &b)
    }

    fn route(addr: [u8; 4], prefix: u8, via: &[u8]) -> Vec<u8> {
        let mut b = addr.to_vec();
        b.push(prefix);
        b.push(via.len() as u8);
        b.extend_from_slice(via);
        entry(net::ROUTE, &b)
    }

    fn egress(addr: [u8; 4], prefix: u8) -> Vec<u8> {
        let mut b = addr.to_vec();
        b.push(prefix);
        b.push(net::MASQUERADE);
        entry(net::EGRESS, &b)
    }

    fn entry(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut e = vec![kind, body.len() as u8];
        e.extend_from_slice(body);
        e
    }

    fn part(entries: &[Vec<u8>]) -> Vec<u8> {
        let mut p = vec![entries.len() as u8];
        for e in entries {
            p.extend_from_slice(e);
        }
        p
    }

    /// The tunnel a VPN server declares: its device, its clients' prefix
    /// through it, and their traffic translated on the way out.
    fn tunnel() -> Vec<u8> {
        part(&[
            iface(net::TUN, 1420, 24, [10, 8, 0, 1], b"tun0"),
            route([10, 8, 0, 0], 24, b"tun0"),
            egress([10, 8, 0, 0], 24),
        ])
    }

    #[test]
    fn a_tunnels_declarations_parse() {
        let d = parse(&tunnel()).unwrap();
        assert_eq!(d.interfaces.len(), 1);
        assert_eq!(&d.interfaces[0].name[..5], b"tun0\0");
        assert_eq!(d.interfaces[0].mtu, 1420);
        assert_eq!(d.routes[0].prefix, 24);
        assert_eq!(d.egress[0].addr, [10, 8, 0, 0]);
        assert!(parse(&part(&[])).unwrap().is_empty());
    }

    #[test]
    fn a_declaration_that_breaks_a_rule_is_invalid() {
        let bad = [
            // A route through no declared interface.
            part(&[route([10, 8, 0, 0], 24, b"tun0")]),
            // An egress prefix no route covers.
            part(&[
                iface(net::TUN, 0, 0, [0; 4], b"tun0"),
                route([10, 8, 0, 0], 24, b"tun0"),
                egress([10, 9, 0, 0], 24),
            ]),
            // An egress prefix wider than its route.
            part(&[
                iface(net::TUN, 0, 0, [0; 4], b"tun0"),
                route([10, 8, 0, 0], 24, b"tun0"),
                egress([10, 8, 0, 0], 16),
            ]),
            // Host bits in a prefix.
            part(&[
                iface(net::TUN, 0, 0, [0; 4], b"tun0"),
                route([10, 8, 0, 1], 24, b"tun0"),
            ]),
            // A default route.
            part(&[
                iface(net::TUN, 0, 0, [0; 4], b"tun0"),
                route([0; 4], 0, b"tun0"),
            ]),
            // An interface's own prefix routed through another.
            part(&[
                iface(net::TUN, 0, 24, [10, 8, 0, 1], b"tun0"),
                iface(net::TUN, 0, 0, [0; 4], b"tun1"),
                route([10, 8, 0, 0], 24, b"tun1"),
            ]),
            // Two interfaces of one name.
            part(&[
                iface(net::TUN, 0, 0, [0; 4], b"tun0"),
                iface(net::TAP, 0, 0, [0; 4], b"tun0"),
            ]),
            // Names that are not a workload's.
            part(&[iface(net::TUN, 0, 0, [0; 4], b"lo")]),
            part(&[iface(net::TUN, 0, 0, [0; 4], b"fxc3")]),
            part(&[iface(net::TUN, 0, 0, [0; 4], b"a/b")]),
            part(&[iface(net::TUN, 0, 0, [0; 4], b"sixteen-bytes-xx")]),
            part(&[iface(net::TUN, 0, 0, [0; 4], b"")]),
            // An address without a prefix, a prefix past 32, a tiny MTU,
            // an unknown type.
            part(&[iface(net::TUN, 0, 0, [10, 0, 0, 1], b"tun0")]),
            part(&[iface(net::TUN, 0, 33, [10, 0, 0, 1], b"tun0")]),
            part(&[iface(net::TUN, 60, 0, [0; 4], b"tun0")]),
            part(&[iface(9, 0, 0, [0; 4], b"tun0")]),
            // An unknown kind, a translation other than masquerade, bytes
            // past the last entry, a count past the bound.
            part(&[entry(9, &[])]),
            part(&[entry(net::EGRESS, &[10, 8, 0, 0, 24, 1])]),
            [tunnel(), vec![0]].concat(),
            vec![17],
        ];
        for (i, b) in bad.iter().enumerate() {
            assert_eq!(parse(b), Err(answer::INVALID), "case {i}");
        }
    }

    /// Walk a netlink stream: each message's type and flags.
    fn messages(b: &[u8]) -> Vec<(u16, u16)> {
        let mut out = Vec::new();
        let mut at = 0;
        while at < b.len() {
            let len = u32::from_ne_bytes(b[at..at + 4].try_into().unwrap()) as usize;
            assert!(
                len >= 20 && len.is_multiple_of(4),
                "a whole, aligned message"
            );
            out.push((
                u16::from_ne_bytes(b[at + 4..at + 6].try_into().unwrap()),
                u16::from_ne_bytes(b[at + 6..at + 8].try_into().unwrap()),
            ));
            at += len;
        }
        assert_eq!(at, b.len());
        out
    }

    #[test]
    fn the_egress_batch_is_one_transaction_of_table_chain_and_rules() {
        assert!(parse(&part(&[iface(net::TUN, 0, 0, [0; 4], b"tun0")]))
            .unwrap()
            .egress_batch()
            .bytes
            .is_empty());
        let d = parse(&tunnel()).unwrap();
        let batch = d.egress_batch();
        let msgs = messages(&batch.bytes);
        let sub = NFNL_SUBSYS_NFTABLES << 8;
        assert_eq!(
            msgs.iter().map(|m| m.0).collect::<Vec<_>>(),
            vec![
                NFNL_MSG_BATCH_BEGIN,
                sub | NFT_MSG_NEWTABLE,
                sub | NFT_MSG_NEWCHAIN,
                sub | NFT_MSG_NEWRULE,
                NFNL_MSG_BATCH_END
            ]
        );
        let acked = msgs.iter().filter(|m| m.1 & NLM_F_ACK != 0).count();
        assert_eq!(acked, batch.acks);
        assert_eq!(batch.acks, 3);
        // The rule names its interfaces and lo, padded to IFNAMSIZ, and
        // masquerades.
        let hay = &batch.bytes;
        let find = |n: &[u8]| hay.windows(n.len()).any(|w| w == n);
        assert!(find(b"tun0\0\0\0\0\0\0\0\0\0\0\0\0"));
        assert!(find(b"lo\0\0\0\0\0\0\0\0\0\0\0\0\0\0"));
        assert!(find(b"masq\0"));
        assert!(find(&[255, 255, 255, 0]));
    }
}
