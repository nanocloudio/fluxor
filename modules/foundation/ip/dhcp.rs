//! DHCP client — minimal DHCP for automatic IP configuration.
//!
//! Implements DISCOVER → OFFER → REQUEST → ACK flow.

use super::eth;
use super::ipv4;
use super::udp;

/// DHCP ports
pub const DHCP_CLIENT_PORT: u16 = 68;
pub const DHCP_SERVER_PORT: u16 = 67;

/// DHCP message types
pub const DHCP_DISCOVER: u8 = 1;
pub const DHCP_OFFER: u8 = 2;
pub const DHCP_REQUEST: u8 = 3;
pub const DHCP_ACK: u8 = 5;
pub const DHCP_NAK: u8 = 6;

/// DHCP opcodes
pub const BOOTREQUEST: u8 = 1;
pub const BOOTREPLY: u8 = 2;

/// DHCP header length (fixed portion before options)
pub const DHCP_HEADER_LEN: usize = 236;

/// DHCP client state (RFC 2131 §4.4).
///
// ════════════════════════════════════════════════════════════════
// DHCP State Transitions (RFC 2131, simplified)
// ════════════════════════════════════════════════════════════════
//
// State        | Trigger              | Next          | Action
// ─────────────|──────────────────────|───────────────|────────────────
// Idle         | start / lease expire | Discovering   | send DISCOVER
// Discovering  | recv OFFER           | Requesting    | send REQUEST
// Discovering  | timeout              | Discovering   | retransmit
// Requesting   | recv ACK             | Bound         | apply config
// Requesting   | recv NAK             | Discovering   | restart
// Requesting   | timeout              | Requesting    | retransmit
// Requesting   | REQUEST_RETRIES out  | Discovering   | restart
// Bound        | T1, then T2         | Bound         | renew (again by halves)
// Bound        | lease expires        | Discovering   | restart
//
// Every timer is wall-clock milliseconds (`TIMER::MILLIS`), never steps: a
// module's step rate is the graph's tick and the scheduler's to vary, and a
// lease is seconds. Retransmission is RFC 2131 §4.1's: the first after 4 s,
// each wait doubled up to 64 s, each randomised by ±1 s.
//
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DhcpState {
    Idle = 0,
    Discovering = 1,
    Requesting = 2,
    Bound = 3,
}

/// The wait before a message's first retransmission (RFC 2131 §4.1).
pub const RETX_FIRST_MS: u32 = 4_000;
/// The longest wait between retransmissions (RFC 2131 §4.1).
pub const RETX_MAX_MS: u32 = 64_000;
/// The randomisation of every wait, either way (RFC 2131 §4.1).
pub const RETX_JITTER_MS: u32 = 1_000;
/// Retransmissions of a REQUEST before the client starts over with a
/// DISCOVER (RFC 2131 §4.4.1): 4 s, 8 s, 16 s and 32 s, a minute in all. A
/// DISCOVER is retransmitted for as long as no OFFER comes.
pub const REQUEST_RETRIES: u8 = 4;
/// The shortest wait between renewal REQUESTs (RFC 2131 §4.4.5).
pub const RENEW_MIN_MS: u64 = 60_000;
/// How soon a renewal that could not go — the server's neighbour not yet
/// resolved — is tried again (ms).
pub const RENEW_RETRY_MS: u32 = 1_000;

/// The wait after `wait_ms` (the next one, doubled and capped).
pub const fn next_wait(wait_ms: u32) -> u32 {
    let d = wait_ms.saturating_mul(2);
    if d > RETX_MAX_MS {
        RETX_MAX_MS
    } else {
        d
    }
}

/// `wait_ms` randomised by `r`, a uniform byte: `wait_ms - RETX_JITTER_MS`
/// to `wait_ms + RETX_JITTER_MS`.
pub const fn jittered(wait_ms: u32, r: u8) -> u32 {
    let span = 2 * RETX_JITTER_MS;
    (wait_ms - RETX_JITTER_MS) + (span * r as u32) / 255
}

/// DHCP client data
pub struct DhcpClient {
    pub state: DhcpState,
    pub xid: u32,
    pub offered_ip: u32,
    pub server_ip: u32,
    pub subnet_mask: u32,
    pub gateway: u32,
    pub dns_server: u32,
    pub lease_time: u32,
    /// When the message last sent is sent again, by `TIMER::MILLIS`.
    pub retx_at_ms: u64,
    /// The wait before that retransmission, before its randomisation:
    /// [`RETX_FIRST_MS`] doubled per retransmission up to [`RETX_MAX_MS`].
    pub retx_wait_ms: u32,
    /// Retransmissions of the current message.
    pub retries: u8,
    /// Uniform bytes that randomise the waits, taken in turn: drawn with
    /// `xid`, so no message costs a draw of its own. The middle of the range,
    /// which leaves a wait as it is, until then.
    pub retx_rand: [u8; 4],
    /// The offer was taken and its REQUEST has not gone out yet.
    pub request_owed: bool,
    /// Expected DHCP server IP (0 = accept any)
    pub expected_server: u32,
    /// When the lease was bound, by `TIMER::MILLIS`.
    pub lease_start_ms: u64,
    /// The lease's length in milliseconds (its seconds, from the ACK).
    pub lease_ms: u64,
    /// Whether renewal REQUEST has been sent
    pub renew_sent: bool,
    /// When a renewal REQUEST is next due, by `TIMER::MILLIS` (0: at T1).
    pub renew_at_ms: u64,
}

impl DhcpClient {
    pub const fn new() -> Self {
        Self {
            state: DhcpState::Idle,
            xid: 0,
            offered_ip: 0,
            server_ip: 0,
            subnet_mask: 0,
            gateway: 0,
            dns_server: 0,
            lease_time: 0,
            retx_at_ms: 0,
            retx_wait_ms: RETX_FIRST_MS,
            retries: 0,
            retx_rand: [0x80; 4],
            request_owed: false,
            expected_server: 0,
            lease_start_ms: 0,
            lease_ms: 0,
            renew_sent: false,
            renew_at_ms: 0,
        }
    }
}

/// Validate DHCP configuration for internal consistency.
/// Returns true if the configuration is sane.
pub fn validate_dhcp_config(
    offered_ip: u32,
    subnet_mask: u32,
    gateway: u32,
    lease_time: u32,
) -> bool {
    // Subnet mask must be contiguous (no holes)
    let inverted = !subnet_mask;
    if inverted & (inverted.wrapping_add(1)) != 0 {
        return false; // non-contiguous mask
    }

    // Gateway must be on the same subnet
    if gateway != 0 && (gateway & subnet_mask) != (offered_ip & subnet_mask) {
        return false;
    }

    // Offered IP must not be network or broadcast address
    let host_bits = offered_ip & !subnet_mask;
    if host_bits == 0 || host_bits == !subnet_mask {
        return false;
    }

    // Lease time must be reasonable (> 60s, < 30 days)
    if lease_time > 0 && !(60..=2_592_000).contains(&lease_time) {
        return false;
    }

    true
}

/// Build a DHCP DISCOVER or REQUEST message.
/// Returns total frame length (eth + ip + udp + dhcp).
///
/// Build a client message. `bound` is the BOUND form of a REQUEST renewing
/// a lease (RFC 2131 §4.3.2): `(ciaddr, destination address, destination
/// MAC)` — the address held in `ciaddr` and sourced from, no requested
/// address or server identifier, unicast to the server while renewing and
/// broadcast while rebinding. Without it the message is the SELECTING
/// form: from 0.0.0.0 to the broadcast address, with `requested_ip` and
/// `server_ip` as options 50 and 54 when nonzero.
///
/// # Safety
/// `buf` must point to at least 400 writable bytes.
/// `mac` is the client's MAC address.
pub unsafe fn build_dhcp_message(
    buf: *mut u8,
    msg_type: u8,
    mac: &[u8; 6],
    xid: u32,
    requested_ip: u32,
    server_ip: u32,
    bound: Option<(u32, u32, [u8; 6])>,
) -> usize {
    // Leave room for eth + ip + udp headers
    let dhcp_start = eth::ETH_HEADER_LEN + ipv4::IPV4_HEADER_LEN + udp::UDP_HEADER_LEN;
    let d = buf.add(dhcp_start);

    // Zero the DHCP portion
    let mut i = 0;
    while i < 300 {
        *d.add(i) = 0;
        i += 1;
    }

    // BOOTP header
    *d = BOOTREQUEST; // op
    *d.add(1) = 1; // htype (Ethernet)
    *d.add(2) = 6; // hlen (MAC = 6)
    *d.add(3) = 0; // hops

    // XID (transaction ID)
    let xid_bytes = xid.to_be_bytes();
    *d.add(4) = xid_bytes[0];
    *d.add(5) = xid_bytes[1];
    *d.add(6) = xid_bytes[2];
    *d.add(7) = xid_bytes[3];

    // secs, flags: the broadcast flag asks for a broadcast reply while the
    // client has no address to take a unicast one at.
    *d.add(10) = if bound.is_some() { 0x00 } else { 0x80 };
    *d.add(11) = 0x00;

    // ciaddr: the address a bound client holds.
    if let Some((ciaddr, _, _)) = bound {
        let c = ciaddr.to_be_bytes();
        *d.add(12) = c[0];
        *d.add(13) = c[1];
        *d.add(14) = c[2];
        *d.add(15) = c[3];
    }

    // chaddr (client hardware address)
    i = 0;
    while i < 6 {
        *d.add(28 + i) = *mac.as_ptr().add(i);
        i += 1;
    }

    // Magic cookie at offset 236 (inline to avoid PIC rodata issues)
    *d.add(236) = 99; // 0x63
    *d.add(237) = 130; // 0x82
    *d.add(238) = 83; // 0x53
    *d.add(239) = 99; // 0x63

    // DHCP options
    let mut opt = 240;

    // Option 53: DHCP Message Type
    *d.add(opt) = 53;
    *d.add(opt + 1) = 1;
    *d.add(opt + 2) = msg_type;
    opt += 3;

    if msg_type == DHCP_REQUEST && bound.is_none() {
        // Option 50: Requested IP Address
        if requested_ip != 0 {
            *d.add(opt) = 50;
            *d.add(opt + 1) = 4;
            let ip = requested_ip.to_be_bytes();
            *d.add(opt + 2) = ip[0];
            *d.add(opt + 3) = ip[1];
            *d.add(opt + 4) = ip[2];
            *d.add(opt + 5) = ip[3];
            opt += 6;
        }

        // Option 54: Server Identifier
        if server_ip != 0 {
            *d.add(opt) = 54;
            *d.add(opt + 1) = 4;
            let ip = server_ip.to_be_bytes();
            *d.add(opt + 2) = ip[0];
            *d.add(opt + 3) = ip[1];
            *d.add(opt + 4) = ip[2];
            *d.add(opt + 5) = ip[3];
            opt += 6;
        }
    }

    // Option 55: Parameter Request List
    *d.add(opt) = 55;
    *d.add(opt + 1) = 3;
    *d.add(opt + 2) = 1; // Subnet Mask
    *d.add(opt + 3) = 3; // Router
    *d.add(opt + 4) = 6; // DNS
    opt += 5;

    // End option
    *d.add(opt) = 255;
    opt += 1;

    let dhcp_len = DHCP_HEADER_LEN + 4 + (opt - 240); // header + magic + options
                                                      // Pad to minimum 300 bytes
    let dhcp_len = if dhcp_len < 300 { 300 } else { dhcp_len };

    // Build UDP header manually (the checksum computation in build_udp_header
    // produces wrong results on aarch64 PIC due to rodata constant issues).
    // DHCP allows UDP checksum = 0 (RFC 768: "no checksum").
    let udp_start = buf.add(eth::ETH_HEADER_LEN + ipv4::IPV4_HEADER_LEN);
    let udp_len = (udp::UDP_HEADER_LEN + dhcp_len) as u16;
    core::ptr::write_volatile(udp_start, (DHCP_CLIENT_PORT >> 8) as u8);
    core::ptr::write_volatile(udp_start.add(1), (DHCP_CLIENT_PORT & 0xFF) as u8);
    core::ptr::write_volatile(udp_start.add(2), (DHCP_SERVER_PORT >> 8) as u8);
    core::ptr::write_volatile(udp_start.add(3), (DHCP_SERVER_PORT & 0xFF) as u8);
    core::ptr::write_volatile(udp_start.add(4), (udp_len >> 8) as u8);
    core::ptr::write_volatile(udp_start.add(5), (udp_len & 0xFF) as u8);
    core::ptr::write_volatile(udp_start.add(6), 0x00u8); // checksum = 0 (disabled)
    core::ptr::write_volatile(udp_start.add(7), 0x00u8);

    // Build headers with write_volatile to prevent compiler reordering/elision.
    // The shared build_eth_header/build_ipv4_header helpers have aarch64 PIC
    // code generation issues where rodata constants load incorrect values.
    let ip_total = (ipv4::IPV4_HEADER_LEN + udp::UDP_HEADER_LEN + dhcp_len) as u16;

    // Ethernet header (14 bytes)
    let (src_ip, dst_ip, dst_mac) = match bound {
        Some((ciaddr, dst_ip, dst_mac)) => (ciaddr, dst_ip, dst_mac),
        None => (0, 0xFFFF_FFFF, [0xFF; 6]),
    };
    let mut j = 0usize;
    while j < 6 {
        core::ptr::write_volatile(
            buf.add(j),
            core::ptr::read_volatile(dst_mac.as_ptr().add(j)),
        );
        core::ptr::write_volatile(
            buf.add(6 + j),
            core::ptr::read_volatile(mac.as_ptr().add(j)),
        );
        j += 1;
    }
    core::ptr::write_volatile(buf.add(12), 0x08u8);
    core::ptr::write_volatile(buf.add(13), 0x00u8);

    // IPv4 header (20 bytes at offset 14)
    let ip = buf.add(14);
    core::ptr::write_volatile(ip, 0x45u8);
    core::ptr::write_volatile(ip.add(1), 0x00u8);
    core::ptr::write_volatile(ip.add(2), (ip_total >> 8) as u8);
    core::ptr::write_volatile(ip.add(3), (ip_total & 0xFF) as u8);
    core::ptr::write_volatile(ip.add(4), 0x00u8);
    core::ptr::write_volatile(ip.add(5), 0x00u8);
    core::ptr::write_volatile(ip.add(6), 0x40u8);
    core::ptr::write_volatile(ip.add(7), 0x00u8);
    core::ptr::write_volatile(ip.add(8), 64u8);
    core::ptr::write_volatile(ip.add(9), 17u8);
    core::ptr::write_volatile(ip.add(10), 0x00u8);
    core::ptr::write_volatile(ip.add(11), 0x00u8);
    // src: 0.0.0.0 until bound, then the address held
    let sb = src_ip.to_be_bytes();
    core::ptr::write_volatile(ip.add(12), sb[0]);
    core::ptr::write_volatile(ip.add(13), sb[1]);
    core::ptr::write_volatile(ip.add(14), sb[2]);
    core::ptr::write_volatile(ip.add(15), sb[3]);
    // dst: 255.255.255.255, or the server renewed at
    let db = dst_ip.to_be_bytes();
    core::ptr::write_volatile(ip.add(16), db[0]);
    core::ptr::write_volatile(ip.add(17), db[1]);
    core::ptr::write_volatile(ip.add(18), db[2]);
    core::ptr::write_volatile(ip.add(19), db[3]);
    let cksum = ipv4::checksum(ip, 20);
    core::ptr::write_volatile(ip.add(10), (cksum >> 8) as u8);
    core::ptr::write_volatile(ip.add(11), (cksum & 0xFF) as u8);

    eth::ETH_HEADER_LEN + ip_total as usize
}

/// A parsed DHCP reply.
pub struct DhcpReply {
    pub msg_type: u8,
    pub offered_ip: u32,
    pub server_ip: u32,
    pub subnet_mask: u32,
    pub gateway: u32,
    pub dns: u32,
    pub lease_time: u32,
}

/// Parse a DHCP reply (OFFER or ACK).
///
/// The reply must be addressed to this client: BOOTREPLY over Ethernet, our
/// transaction ID, and our `chaddr`. The transaction ID alone identifies the
/// exchange but not the client — a server (or anything else on the segment)
/// replaying another client's transaction would otherwise be accepted.
///
/// `bootp_compat` admits a reply that carries no DHCP message-type option as
/// an implicit ACK. That is a BOOTP server, not a DHCP one, and the profile
/// is opt-in because it accepts an address assignment with no option 53 and
/// no server identifier to bind the exchange to.
///
/// # Safety
/// `data` must point to at least `len` bytes of DHCP payload (after UDP header).
pub unsafe fn parse_dhcp_reply(
    data: *const u8,
    len: usize,
    expected_xid: u32,
    client_mac: &[u8; 6],
    bootp_compat: bool,
) -> Option<DhcpReply> {
    if len < DHCP_HEADER_LEN + 4 {
        return None;
    }

    // Check op = BOOTREPLY
    if *data != BOOTREPLY {
        return None;
    }

    // htype / hlen must describe a 6-byte Ethernet hardware address, or
    // `chaddr` does not mean what the comparison below assumes.
    if *data.add(1) != 1 || *data.add(2) != 6 {
        return None;
    }

    // Check XID
    let xid = u32::from_be_bytes([*data.add(4), *data.add(5), *data.add(6), *data.add(7)]);
    if xid != expected_xid {
        return None;
    }

    // chaddr at offset 28 must be our own MAC.
    let mut i = 0;
    while i < 6 {
        if *data.add(28 + i) != *client_mac.as_ptr().add(i) {
            return None;
        }
        i += 1;
    }

    // yiaddr (your IP address) at offset 16
    let offered_ip =
        u32::from_be_bytes([*data.add(16), *data.add(17), *data.add(18), *data.add(19)]);

    // Check magic cookie (inline constants to avoid PIC rodata issues)
    // Expected: 0x63(99), 0x82(130), 0x53(83), 0x63(99)
    let c0 = *data.add(236);
    let c1 = *data.add(237);
    let c2 = *data.add(238);
    let c3 = *data.add(239);
    let has_cookie = c0 == 99 && c1 == 130 && c2 == 83 && c3 == 99;

    // Parse options (only if DHCP magic cookie present)
    let mut msg_type = 0u8;
    let mut server_ip = 0u32;
    let mut subnet_mask = 0u32;
    let mut gateway = 0u32;
    let mut dns = 0u32;
    let mut lease_time = 0u32;

    let mut pos = if has_cookie { 240 } else { len }; // skip options if no cookie
    while pos < len {
        let opt = *data.add(pos);
        if opt == 255 {
            break; // End
        }
        if opt == 0 {
            pos += 1; // Pad
            continue;
        }
        if pos + 1 >= len {
            break;
        }
        let opt_len = *data.add(pos + 1) as usize;
        let opt_data = pos + 2;
        if opt_data + opt_len > len {
            break;
        }

        // Singleton options carry exactly one value. A longer or shorter
        // encoding is a malformed option, not a prefix to read from: the
        // trailing bytes would otherwise be silently discarded and the
        // sender's intent guessed.
        match opt {
            53 if opt_len == 1 => {
                msg_type = *data.add(opt_data);
            }
            54 if opt_len == 4 => {
                server_ip = u32::from_be_bytes([
                    *data.add(opt_data),
                    *data.add(opt_data + 1),
                    *data.add(opt_data + 2),
                    *data.add(opt_data + 3),
                ]);
            }
            1 if opt_len == 4 => {
                subnet_mask = u32::from_be_bytes([
                    *data.add(opt_data),
                    *data.add(opt_data + 1),
                    *data.add(opt_data + 2),
                    *data.add(opt_data + 3),
                ]);
            }
            // Router and name server are lists of addresses (RFC 2132 §3.5,
            // §3.8): the first entry is the one taken.
            3 if opt_len >= 4 && opt_len.is_multiple_of(4) => {
                gateway = u32::from_be_bytes([
                    *data.add(opt_data),
                    *data.add(opt_data + 1),
                    *data.add(opt_data + 2),
                    *data.add(opt_data + 3),
                ]);
            }
            6 if opt_len >= 4 && opt_len.is_multiple_of(4) => {
                dns = u32::from_be_bytes([
                    *data.add(opt_data),
                    *data.add(opt_data + 1),
                    *data.add(opt_data + 2),
                    *data.add(opt_data + 3),
                ]);
            }
            51 if opt_len == 4 => {
                lease_time = u32::from_be_bytes([
                    *data.add(opt_data),
                    *data.add(opt_data + 1),
                    *data.add(opt_data + 2),
                    *data.add(opt_data + 3),
                ]);
            }
            _ => {}
        }

        pos = opt_data + opt_len;
    }

    // A reply with no message-type option is BOOTP, not DHCP. Treating a
    // valid `yiaddr` as an implicit ACK completes address configuration
    // against such a server, and is available only under the compatibility
    // profile.
    if msg_type == 0 && offered_ip != 0 && bootp_compat {
        msg_type = DHCP_ACK;
    }

    if msg_type == 0 {
        return None;
    }

    Some(DhcpReply {
        msg_type,
        offered_ip,
        server_ip,
        subnet_mask,
        gateway,
        dns,
        lease_time,
    })
}
