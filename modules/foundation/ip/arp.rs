//! ARP protocol — address resolution for IPv4 over Ethernet.
//!
//! Maintains the ARP table and the set of resolutions outstanding, and
//! handles request/reply. Every timer here is the wall clock (`dev_millis`),
//! never the step count. All array access uses raw pointer arithmetic to
//! avoid panic_bounds_check in PIC modules.

use super::eth;

/// ARP header length (hardware type through target protocol addr)
pub const ARP_HEADER_LEN: usize = 28;

/// ARP opcodes
pub const ARP_REQUEST: u16 = 1;
pub const ARP_REPLY: u16 = 2;

/// ARP table entry
#[derive(Clone, Copy)]
pub struct ArpEntry {
    pub ip: u32,
    pub mac: [u8; 6],
    pub valid: bool,
    /// Pinned by active TCP connection — rejects MAC changes while pinned
    pub pinned: bool,
    /// Number of connections using this entry (0 = unpinned, 255 = permanent)
    pub pin_count: u8,
    /// The mapping is being asked at its own MAC: another station claimed
    /// the address, or a permanent pin has outlived `ARP_PIN_REVALIDATE_MS`.
    /// It stays in use until `ARP_PROBE_TRIES` probes go unanswered.
    pub probe: bool,
    /// Probes sent since `probe` was set.
    pub probe_tries: u8,
    /// `dev_millis` (low 32 bits) when the mapping was last confirmed by an
    /// ARP exchange or refreshed by the peer's own traffic.
    pub seen_ms: u32,
    /// When the MAC last changed (rate limiting).
    pub changed_ms: u32,
    /// When the last probe went.
    pub probe_ms: u32,
}

/// Least time between MAC changes of a cached address.
pub const ARP_CHANGE_COOLDOWN_MS: u32 = 120_000;

/// How long an ordinary mapping stays without being confirmed or refreshed.
pub const ARP_ENTRY_TTL_MS: u32 = 300_000;

/// How long before an ordinary mapping in use would lapse that it is asked
/// again, still in use while the answer comes.
pub const ARP_REFRESH_AHEAD_MS: u32 = 30_000;

/// How long a permanent pin may go unconfirmed before it is probed at its
/// own MAC. Permanent pins are exempt from ordinary expiry, so without an
/// explicit revalidation term a pin taken once at lease time would stay
/// authoritative for the life of the boot.
pub const ARP_PIN_REVALIDATE_MS: u32 = 240_000;

/// Probes of a cached mapping left unanswered by the MAC in hand before the
/// mapping is dropped and resolved afresh.
pub const ARP_PROBE_TRIES: u8 = 3;

impl ArpEntry {
    pub const fn empty() -> Self {
        Self {
            ip: 0,
            mac: [0; 6],
            valid: false,
            pinned: false,
            pin_count: 0,
            probe: false,
            probe_tries: 0,
            seen_ms: 0,
            changed_ms: 0,
            probe_ms: 0,
        }
    }

    const fn fresh(ip: u32, mac: [u8; 6], now_ms: u32) -> Self {
        Self {
            ip,
            mac,
            valid: true,
            pinned: false,
            pin_count: 0,
            probe: false,
            probe_tries: 0,
            seen_ms: now_ms,
            changed_ms: now_ms,
            probe_ms: 0,
        }
    }
}

/// Neighbours the table holds beyond the declared peer nodes: the gateway
/// and the on-link hosts the node itself talks to. The table is
/// `max_peers + ARP_SEGMENT_ENTRIES` entries, sized at construction from the
/// declared peer count (`ip` param `max_peers`), in the module's heap; the
/// IPv6 peer table and the pending set are the same size.
pub const ARP_SEGMENT_ENTRIES: usize = 16;

/// A resolution outstanding: the address asked for and the wall clock at
/// which it stops being waited for (`ip == 0`: free).
#[derive(Clone, Copy)]
pub struct ArpPending {
    pub ip: u32,
    pub deadline_ms: u32,
}

impl ArpPending {
    pub const fn empty() -> Self {
        Self {
            ip: 0,
            deadline_ms: 0,
        }
    }
}

/// The pending slot asking for `ip`.
pub fn pending_find(set: &[ArpPending], ip: u32) -> Option<usize> {
    // SAFETY: `i < set.len()` bounds every `add(i)`; shared borrow only.
    unsafe {
        let mut i = 0;
        while i < set.len() {
            if (*set.as_ptr().add(i)).ip == ip {
                return Some(i);
            }
            i += 1;
        }
    }
    None
}

/// Whether a request still inside its deadline is asking for `ip`. A slot
/// past its deadline is as good as free: the next ask takes it over.
pub fn pending_live(set: &[ArpPending], ip: u32, now_ms: u32) -> bool {
    pending_find(set, ip).is_some_and(|i| {
        // SAFETY: `i < set.len()` by `pending_find`.
        let p = unsafe { &*set.as_ptr().add(i) };
        now_ms.wrapping_sub(p.deadline_ms) >= 0x8000_0000
    })
}

/// Take a slot for `ip` (or renew its deadline when one is already asking
/// for it). `false` with every slot taken.
pub fn pending_add(set: &mut [ArpPending], ip: u32, deadline_ms: u32) -> bool {
    if ip == 0 {
        return false;
    }
    let slot = match pending_find(set, ip) {
        Some(i) => Some(i),
        None => pending_find(set, 0),
    };
    let Some(i) = slot else {
        return false;
    };
    // SAFETY: `i < set.len()` by `pending_find`.
    unsafe {
        *set.as_mut_ptr().add(i) = ArpPending { ip, deadline_ms };
    }
    true
}

/// The resolution of `ip` is over.
pub fn pending_clear(set: &mut [ArpPending], ip: u32) {
    if let Some(i) = pending_find(set, ip) {
        // SAFETY: `i < set.len()` by `pending_find`.
        unsafe {
            *set.as_mut_ptr().add(i) = ArpPending::empty();
        }
    }
}

/// Free every slot whose deadline has passed; how many.
pub fn pending_expire(set: &mut [ArpPending], now_ms: u32) -> u32 {
    let mut expired = 0;
    // SAFETY: `i < set.len()` bounds every `add(i)`; the unique re-borrow
    // is safe because the loop holds no other live reference into `set`.
    unsafe {
        let mut i = 0;
        while i < set.len() {
            let p = &mut *set.as_mut_ptr().add(i);
            if p.ip != 0 && now_ms.wrapping_sub(p.deadline_ms) < 0x8000_0000 {
                *p = ArpPending::empty();
                expired += 1;
            }
            i += 1;
        }
    }
    expired
}

/// Resolutions outstanding.
pub fn pending_count(set: &[ArpPending]) -> u32 {
    let mut n = 0;
    // SAFETY: as for `pending_find`.
    unsafe {
        let mut i = 0;
        while i < set.len() {
            if (*set.as_ptr().add(i)).ip != 0 {
                n += 1;
            }
            i += 1;
        }
    }
    n
}

/// Look up MAC address for an IPv4 address.
/// Returns Some(mac) if found, None if not in table.
pub fn lookup(table: &[ArpEntry], ip: u32) -> Option<[u8; 6]> {
    // SAFETY: `i < table.len()` is the loop invariant; `table.as_ptr().add(i)`
    // therefore points into the array. `&*` materialises a shared
    // reference that lives only for the iteration.
    unsafe {
        let mut i = 0;
        while i < table.len() {
            let entry = &*table.as_ptr().add(i);
            if entry.valid && entry.ip == ip {
                return Some(entry.mac);
            }
            i += 1;
        }
    }
    None
}

/// [`lookup`], with when the mapping was last confirmed (`seen_ms`).
pub fn lookup_seen(table: &[ArpEntry], ip: u32) -> Option<([u8; 6], u32)> {
    table
        .iter()
        .find(|e| e.valid && e.ip == ip)
        .map(|e| (e.mac, e.seen_ms))
}

/// Refresh an existing mapping whose MAC is unchanged.
///
/// This is the only ARP-table mutation ordinary IPv4 traffic is allowed to
/// perform. It keeps a busy peer's entry from aging out without letting
/// unauthenticated L3 traffic install a mapping or move one to a new MAC —
/// those require a correlated ARP exchange (see [`insert`]).
///
/// Returns `true` iff a matching entry was found and refreshed; `false`
/// means the caller observed a mapping it is not permitted to create or
/// change.
pub fn refresh_same_mac(table: &mut [ArpEntry], ip: u32, mac: [u8; 6], now_ms: u32) -> bool {
    // SAFETY: `i < table.len()` bounds every `add(i)` into the
    // array; the unique re-borrow is safe because the loop holds no other
    // live reference into `table`.
    unsafe {
        let mut i = 0;
        while i < table.len() {
            let entry = &mut *table.as_mut_ptr().add(i);
            if entry.valid && entry.ip == ip {
                if entry.mac == mac {
                    entry.seen_ms = now_ms;
                    return true;
                }
                return false;
            }
            i += 1;
        }
    }
    false
}

/// Another station's unsolicited ARP names `mac` for cached address `ip`.
/// The mapping is not moved: it is marked to be probed at the MAC in hand,
/// and dropped only when that MAC fails to answer. `true` iff an entry for
/// `ip` with another MAC exists (the claim is real).
pub fn claim(table: &mut [ArpEntry], ip: u32, mac: [u8; 6], now_ms: u32) -> bool {
    // SAFETY: as for `refresh_same_mac`.
    unsafe {
        let mut i = 0;
        while i < table.len() {
            let entry = &mut *table.as_mut_ptr().add(i);
            if entry.valid && entry.ip == ip {
                if entry.mac == mac {
                    return false;
                }
                if !entry.probe {
                    entry.probe = true;
                    entry.probe_tries = 0;
                    // Due at the next maintenance pass.
                    entry.probe_ms = now_ms.wrapping_sub(0x8000_0000);
                }
                return true;
            }
            i += 1;
        }
    }
    false
}

/// Invalidate the entry for `ip`, if any. Used to force a fresh resolution
/// before a mapping is granted elevated status, and when a probed mapping
/// has failed to answer.
pub fn invalidate(table: &mut [ArpEntry], ip: u32) {
    // SAFETY: as for `refresh_same_mac`.
    unsafe {
        let mut i = 0;
        while i < table.len() {
            let entry = &mut *table.as_mut_ptr().add(i);
            if entry.valid && entry.ip == ip {
                *entry = ArpEntry::empty();
                return;
            }
            i += 1;
        }
    }
}

/// Report whether a MAC change for `ip` would be refused by a pin. Lets the
/// caller distinguish "the segment moved and we rejected it" from an
/// ordinary cache miss in its metrics.
pub fn pin_would_reject(table: &[ArpEntry], ip: u32, mac: [u8; 6]) -> bool {
    // SAFETY: as for `refresh_same_mac`; shared borrow only.
    unsafe {
        let mut i = 0;
        while i < table.len() {
            let entry = &*table.as_ptr().add(i);
            if entry.valid && entry.ip == ip {
                return entry.pinned && entry.mac != mac;
            }
            i += 1;
        }
    }
    false
}

/// Whether a reply from `mac` answers nothing asked of `ip`: the mapping is
/// being probed, and the probe went to another MAC.
pub fn probe_rejects(table: &[ArpEntry], ip: u32, mac: [u8; 6]) -> bool {
    // SAFETY: as for `refresh_same_mac`; shared borrow only.
    unsafe {
        let mut i = 0;
        while i < table.len() {
            let entry = &*table.as_ptr().add(i);
            if entry.valid && entry.ip == ip {
                return entry.probe && entry.mac != mac;
            }
            i += 1;
        }
    }
    false
}

/// Insert or update an ARP table entry from a correlated ARP exchange.
/// Respects pinning (active TCP connections) and rate limiting.
pub fn insert(table: &mut [ArpEntry], ip: u32, mac: [u8; 6], now_ms: u32) {
    // SAFETY: every `add(i)` is bounded by `i < table.len()`. The `&mut *`
    // re-borrow is unique because the loop holds no other live reference into
    // `table`. `oldest_idx` is sentinel-checked against `table.len()`
    // before the eviction-slot write.
    unsafe {
        // Check if already exists
        let mut i = 0;
        while i < table.len() {
            let entry = &mut *table.as_mut_ptr().add(i);
            if entry.valid && entry.ip == ip {
                // If MAC is unchanged, refresh and clear any outstanding
                // probe — the segment has just reconfirmed the entry.
                if entry.mac == mac {
                    entry.seen_ms = now_ms;
                    entry.probe = false;
                    entry.probe_tries = 0;
                    return;
                }
                // Reject MAC change if entry is pinned (active TCP connection)
                if entry.pinned {
                    return;
                }
                // Rate-limit MAC changes
                if now_ms.wrapping_sub(entry.changed_ms) < ARP_CHANGE_COOLDOWN_MS {
                    return;
                }
                entry.mac = mac;
                entry.seen_ms = now_ms;
                entry.changed_ms = now_ms;
                entry.probe = false;
                entry.probe_tries = 0;
                return;
            }
            i += 1;
        }

        // Find empty slot
        i = 0;
        while i < table.len() {
            let entry = &*table.as_ptr().add(i);
            if !entry.valid {
                *table.as_mut_ptr().add(i) = ArpEntry::fresh(ip, mac, now_ms);
                return;
            }
            i += 1;
        }

        // Evict the non-pinned entry longest unconfirmed
        let mut oldest_idx: usize = table.len(); // sentinel: no candidate
        let mut oldest_age = 0u32;
        i = 0;
        while i < table.len() {
            let entry = &*table.as_ptr().add(i);
            let age = now_ms.wrapping_sub(entry.seen_ms);
            if !entry.pinned && age >= oldest_age {
                oldest_age = age;
                oldest_idx = i;
            }
            i += 1;
        }
        if oldest_idx < table.len() {
            *table.as_mut_ptr().add(oldest_idx) = ArpEntry::fresh(ip, mac, now_ms);
        }
        // If all entries are pinned, drop the new entry (defence: don't evict pinned)
    }
}

/// Pin an ARP entry for the given IP (called when TCP connection established).
pub fn pin(table: &mut [ArpEntry], ip: u32) {
    // SAFETY: `i < table.len()` bounds every `add(i)` into the
    // array; the unique re-borrow is safe because the loop holds no other
    // live reference into `table`.
    unsafe {
        let mut i = 0;
        while i < table.len() {
            let entry = &mut *table.as_mut_ptr().add(i);
            if entry.valid && entry.ip == ip {
                entry.pinned = true;
                entry.pin_count = entry.pin_count.saturating_add(1);
                return;
            }
            i += 1;
        }
    }
}

/// Unpin an ARP entry (called when TCP connection closed).
pub fn unpin(table: &mut [ArpEntry], ip: u32) {
    // SAFETY: `i < table.len()` bounds every `add(i)` into the
    // array; the unique re-borrow is safe because the loop holds no other
    // live reference into `table`.
    unsafe {
        let mut i = 0;
        while i < table.len() {
            let entry = &mut *table.as_mut_ptr().add(i);
            if entry.valid && entry.ip == ip && entry.pin_count > 0 && entry.pin_count < 255 {
                entry.pin_count -= 1;
                if entry.pin_count == 0 {
                    entry.pinned = false;
                }
                return;
            }
            i += 1;
        }
    }
}

/// Permanently pin the gateway ARP entry (set pin_count = 255).
///
/// Callers must resolve `ip` afresh first: pinning is what makes a mapping
/// immune to later MAC changes, so promoting an entry that was already in
/// the cache would make whatever installed it authoritative for the rest of
/// the lease. Returns `true` iff an entry was found and pinned.
pub fn pin_gateway(table: &mut [ArpEntry], ip: u32) -> bool {
    // SAFETY: `i < table.len()` bounds every `add(i)` into the
    // array; the unique re-borrow is safe because the loop holds no other
    // live reference into `table`.
    unsafe {
        let mut i = 0;
        while i < table.len() {
            let entry = &mut *table.as_mut_ptr().add(i);
            if entry.valid && entry.ip == ip {
                entry.pinned = true;
                entry.pin_count = 255; // permanent
                entry.probe = false;
                entry.probe_tries = 0;
                return true;
            }
            i += 1;
        }
    }
    false
}

/// Age the table by the clock: an ordinary entry unconfirmed for
/// `ARP_ENTRY_TTL_MS` expires; a permanent pin unconfirmed for
/// `ARP_PIN_REVALIDATE_MS` is marked to be probed. Returns the number of
/// permanent pins that entered revalidation on this pass.
pub fn age_entries(table: &mut [ArpEntry], now_ms: u32) -> u32 {
    let mut revalidations = 0u32;
    // SAFETY: `i < table.len()` bounds every `add(i)` into the
    // array; the unique re-borrow is safe because the loop holds no other
    // live reference into `table`.
    unsafe {
        let mut i = 0;
        while i < table.len() {
            let entry = &mut *table.as_mut_ptr().add(i);
            if entry.valid {
                let age = now_ms.wrapping_sub(entry.seen_ms);
                if entry.pin_count == 255 {
                    // Permanent: never expires, but must be reconfirmed.
                    if age > ARP_PIN_REVALIDATE_MS && !entry.probe {
                        entry.probe = true;
                        entry.probe_tries = 0;
                        entry.probe_ms = now_ms.wrapping_sub(0x8000_0000);
                        revalidations += 1;
                    }
                } else if age > ARP_ENTRY_TTL_MS {
                    entry.valid = false;
                }
            }
            i += 1;
        }
    }
    revalidations
}

/// The earliest instant (`dev_millis`, low 32 bits) the maintenance pass
/// has something to act on: an unanswered request's deadline, a mapping's
/// expiry, a permanent pin's revalidation, a probe's next try
/// (`probe_wait_ms` after the last). `None` with nothing pending.
pub fn next_due(
    table: &[ArpEntry],
    pending: &[ArpPending],
    now_ms: u32,
    probe_wait_ms: u32,
) -> Option<u32> {
    // Compared as offsets from `now_ms`, so the wrap of the clock does not
    // reorder them; one already past counts as due now.
    let mut best: Option<u32> = None;
    let mut take = |at: u32| {
        let d = at.wrapping_sub(now_ms);
        let d = if d < 0x8000_0000 { d } else { 0 };
        best = Some(best.map_or(d, |b| b.min(d)));
    };
    for p in pending {
        if p.ip != 0 {
            take(p.deadline_ms);
        }
    }
    for e in table {
        if !e.valid {
            continue;
        }
        if e.probe {
            take(e.probe_ms.wrapping_add(probe_wait_ms));
        } else if e.pin_count == 255 {
            take(e.seen_ms.wrapping_add(ARP_PIN_REVALIDATE_MS + 1));
        } else {
            take(e.seen_ms.wrapping_add(ARP_ENTRY_TTL_MS + 1));
        }
    }
    best.map(|d| now_ms.wrapping_add(d))
}

/// How many table slots hold a live mapping. What a unicast send resolves
/// against comes from this table and nowhere else, so its occupancy is the
/// one number that separates "nothing has been learned" from "the wrong
/// thing was learned".
pub fn live_entries(table: &[ArpEntry]) -> u32 {
    let mut live = 0u32;
    // SAFETY: `i < table.len()` bounds every `add(i)` into the
    // fixed-size array.
    unsafe {
        let mut i = 0;
        while i < table.len() {
            if (*table.as_ptr().add(i)).valid {
                live += 1;
            }
            i += 1;
        }
    }
    live
}

/// A parsed ARP packet. `target_mac` is retained because correlating a reply
/// needs the whole addressing quad, not just the sender's claim.
pub struct ArpPacket {
    pub opcode: u16,
    pub sender_ip: u32,
    pub sender_mac: [u8; 6],
    pub target_ip: u32,
    pub target_mac: [u8; 6],
}

/// Parse an ARP packet.
///
/// # Safety
/// `data` must point to at least `len` valid bytes of ARP payload (after eth header).
pub unsafe fn parse_arp(data: *const u8, len: usize) -> Option<ArpPacket> {
    if len < ARP_HEADER_LEN {
        return None;
    }

    // Hardware type must be Ethernet (1)
    let hw_type = (*data as u16) << 8 | (*data.add(1) as u16);
    if hw_type != 1 {
        return None;
    }

    // Protocol type must be IPv4 (0x0800)
    let proto_type = (*data.add(2) as u16) << 8 | (*data.add(3) as u16);
    if proto_type != eth::ETHERTYPE_IPV4 {
        return None;
    }

    // Hardware addr len = 6, protocol addr len = 4
    if *data.add(4) != 6 || *data.add(5) != 4 {
        return None;
    }

    let opcode = (*data.add(6) as u16) << 8 | (*data.add(7) as u16);

    // Sender hardware address (MAC) at offset 8
    let mut sender_mac = [0u8; 6];
    let mut i = 0;
    while i < 6 {
        *sender_mac.as_mut_ptr().add(i) = *data.add(8 + i);
        i += 1;
    }

    // Sender protocol address (IP) at offset 14
    let sender_ip =
        u32::from_be_bytes([*data.add(14), *data.add(15), *data.add(16), *data.add(17)]);

    // Target hardware address (MAC) at offset 18
    let mut target_mac = [0u8; 6];
    i = 0;
    while i < 6 {
        *target_mac.as_mut_ptr().add(i) = *data.add(18 + i);
        i += 1;
    }

    // Target protocol address (IP) at offset 24
    let target_ip =
        u32::from_be_bytes([*data.add(24), *data.add(25), *data.add(26), *data.add(27)]);

    Some(ArpPacket {
        opcode,
        sender_ip,
        sender_mac,
        target_ip,
        target_mac,
    })
}

/// Build an ARP reply or request in `buf`: a request to the broadcast MAC, a
/// reply to `dst_mac`.
/// Returns total frame length (eth header + ARP).
///
/// # Safety
/// `buf` must point to at least `ETH_HEADER_LEN + ARP_HEADER_LEN` writable bytes.
pub unsafe fn build_arp(
    buf: *mut u8,
    opcode: u16,
    src_mac: &[u8; 6],
    src_ip: u32,
    dst_mac: &[u8; 6],
    dst_ip: u32,
) -> usize {
    let eth_dst = if opcode == ARP_REQUEST {
        &eth::BROADCAST_MAC
    } else {
        dst_mac
    };
    build_arp_to(buf, opcode, src_mac, src_ip, dst_mac, dst_ip, eth_dst)
}

/// Build an ARP packet in `buf` in a frame to `eth_dst`: a request probing
/// a cached mapping goes unicast to the MAC in hand.
/// Returns total frame length (eth header + ARP).
///
/// # Safety
/// `buf` must point to at least `ETH_HEADER_LEN + ARP_HEADER_LEN` writable bytes.
pub unsafe fn build_arp_to(
    buf: *mut u8,
    opcode: u16,
    src_mac: &[u8; 6],
    src_ip: u32,
    dst_mac: &[u8; 6],
    dst_ip: u32,
    eth_dst: &[u8; 6],
) -> usize {
    eth::build_eth_header(buf, eth_dst, src_mac, eth::ETHERTYPE_ARP);

    let p = buf.add(eth::ETH_HEADER_LEN);

    // All stores use write_volatile to prevent LLVM from merging them into
    // word stores with constants from .rodata (PIC relocation issue on aarch64).
    use core::ptr::write_volatile;

    // Hardware type: Ethernet (1)
    write_volatile(p.add(0), 0x00u8);
    write_volatile(p.add(1), 0x01u8);
    // Protocol type: IPv4
    write_volatile(p.add(2), 0x08u8);
    write_volatile(p.add(3), 0x00u8);
    // Hardware addr len, protocol addr len
    write_volatile(p.add(4), 6u8);
    write_volatile(p.add(5), 4u8);
    // Opcode
    write_volatile(p.add(6), (opcode >> 8) as u8);
    write_volatile(p.add(7), (opcode & 0xFF) as u8);

    // Sender hardware address
    let mut i = 0;
    while i < 6 {
        write_volatile(
            p.add(8 + i),
            core::ptr::read_volatile(src_mac.as_ptr().add(i)),
        );
        i += 1;
    }

    // Sender protocol address
    let src_ip_bytes = src_ip.to_be_bytes();
    write_volatile(p.add(14), src_ip_bytes[0]);
    write_volatile(p.add(15), src_ip_bytes[1]);
    write_volatile(p.add(16), src_ip_bytes[2]);
    write_volatile(p.add(17), src_ip_bytes[3]);

    // Target hardware address
    i = 0;
    while i < 6 {
        write_volatile(
            p.add(18 + i),
            core::ptr::read_volatile(dst_mac.as_ptr().add(i)),
        );
        i += 1;
    }

    // Target protocol address
    let dst_ip_bytes = dst_ip.to_be_bytes();
    write_volatile(p.add(24), dst_ip_bytes[0]);
    write_volatile(p.add(25), dst_ip_bytes[1]);
    write_volatile(p.add(26), dst_ip_bytes[2]);
    write_volatile(p.add(27), dst_ip_bytes[3]);

    eth::ETH_HEADER_LEN + ARP_HEADER_LEN
}
