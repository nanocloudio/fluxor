//! `fluxor-provider-eth` — a Linux network interface as the Ethernet frame
//! driver under `ip`, as a host provider.
//!
//! A graph's `linux_eth` is realised by this process, so
//! the module's own TCP/IP stack runs on the hosted runtime exactly as it
//! does over a NIC on bare metal. Frames cross the lane's one channel pair
//! as the records every frame driver exchanges with `ip`,
//! `[len:u16 LE][frame]`, and the first record up is the MAC announcement
//! (`dst = src = mac`, EtherType 0) ([`announcement`]).
//!
//! Two ways to reach the wire (`mode`):
//!
//! - `packet` (default): an `AF_PACKET` socket bound to an existing
//!   interface — typically one end of a veth in a network namespace the
//!   runtime owns, with no address of its own, so the host kernel there
//!   answers nothing for the stack. The stack's MAC is the interface's.
//!   Needs `CAP_NET_RAW` in that namespace's user namespace, which the
//!   runtime keeps for this provider when it holds it.
//! - `tap`: a persistent TAP opened by name (`TUNSETIFF`, `IFF_TAP |
//!   IFF_NO_PI`); the host kernel's side of it is a NIC. The TAP must be one
//!   this process's user may attach (`ip tuntap add … user`). The stack's
//!   MAC is a locally administered address derived from the interface name
//!   ([`derived_mac`]).
//!
//! `mac` overrides either. A received frame the lane has no room for is
//! dropped and counted, as a NIC drops on a full ring; so is one longer
//! than [`FRAME_MAX`] either way, and a record to send that holds no frame
//! ([`tx_frame`]). An interface that cannot be opened is reported and the
//! instance carries no frames.

/// The largest frame either direction carries (no FCS, one VLAN tag).
pub const FRAME_MAX: usize = 1518;

/// The channel table this provider states in its `HELLO` (`linux_eth`'s
/// `[host_provider]` states the same table): one entry, `frames_tx` down
/// and `frames_rx` up.
pub const PORTS: &str = "EthernetFrame:len16@0+2:1520";

/// How the interface is reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Packet,
    Tap,
}

/// The provider's argument, as the composer writes it from the instance's
/// params (`ifname`, `mac`, `mode`) and the ports the graph wired (`wired`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Args {
    pub ifname: String,
    pub mac: String,
    pub mode: Mode,
}

/// `IFNAMSIZ`: an interface name is shorter.
const IFNAMSIZ: usize = 16;

impl Args {
    pub fn parse(text: &str) -> Result<Args, String> {
        let mut a = Args {
            ifname: String::new(),
            mac: String::new(),
            mode: Mode::Packet,
        };
        for (k, v) in fluxor_contracts::provider_args::parse(text)? {
            match k.as_str() {
                "ifname" => a.ifname = v,
                "mac" => a.mac = v,
                "mode" => {
                    a.mode = match v.as_str() {
                        "packet" => Mode::Packet,
                        "tap" => Mode::Tap,
                        other => return Err(format!("`mode` is {other:?}: packet or tap")),
                    }
                }
                "wired" => {
                    for port in v.split(',').filter(|p| !p.is_empty()) {
                        if port != "frames_rx" && port != "frames_tx" {
                            return Err(format!("`wired` names {port:?}, no port"));
                        }
                    }
                }
                _ => return Err(format!("unknown argument `{k}`")),
            }
        }
        if a.ifname.is_empty() || a.ifname.len() >= IFNAMSIZ {
            return Err(format!(
                "`ifname` {:?} is no interface name (1 to {} bytes)",
                a.ifname,
                IFNAMSIZ - 1
            ));
        }
        if !a.mac.is_empty() && parse_mac(&a.mac).is_none() {
            return Err(format!(
                "`mac` {:?} is not six `:`-separated hex octets",
                a.mac
            ));
        }
        Ok(a)
    }
}

/// Six hex octets, `:`-separated.
pub fn parse_mac(mac: &str) -> Option<[u8; 6]> {
    let mut m = [0u8; 6];
    let mut n = 0;
    for p in mac.split(':') {
        if n == 6 {
            return None;
        }
        m[n] = u8::from_str_radix(p, 16).ok()?;
        n += 1;
    }
    (n == 6).then_some(m)
}

/// The locally administered MAC a TAP's stack takes: `02:f1` and the
/// FNV-1a hash of the interface name.
pub fn derived_mac(ifname: &str) -> [u8; 6] {
    let h = fluxor_abi::wire::fnv1a32(ifname.as_bytes());
    [
        0x02,
        0xF1,
        (h >> 24) as u8,
        (h >> 16) as u8,
        (h >> 8) as u8,
        h as u8,
    ]
}

/// The first record up: a 14-byte frame whose destination and source are
/// the stack's MAC, EtherType 0.
pub fn announcement(mac: &[u8; 6]) -> [u8; 16] {
    let mut rec = [0u8; 16];
    rec[0] = 14;
    rec[2..8].copy_from_slice(mac);
    rec[8..14].copy_from_slice(mac);
    rec
}

/// A received frame as its record: `[len:u16 LE][frame]`; `None` for one
/// longer than [`FRAME_MAX`].
pub fn rx_record(frame: &[u8], rec: &mut [u8; 2 + FRAME_MAX]) -> Option<usize> {
    if frame.len() > FRAME_MAX {
        return None;
    }
    rec[..2].copy_from_slice(&(frame.len() as u16).to_le_bytes());
    rec[2..2 + frame.len()].copy_from_slice(frame);
    Some(2 + frame.len())
}

/// The frame a record to send carries: `None` for a record whose length
/// field is zero, past [`FRAME_MAX`], or not the record's own length.
pub fn tx_frame(rec: &[u8]) -> Option<&[u8]> {
    let len = usize::from(u16::from_le_bytes([*rec.first()?, *rec.get(1)?]));
    (len > 0 && len <= FRAME_MAX && rec.len() == 2 + len).then(|| &rec[2..])
}
