// Contract: net.policy — the node's net provider enforces packet policy and
// service NAT.
//
// Layer: contracts (public, stable).
//
// A consumer states WHAT traffic is allowed and where a virtual address leads;
// the node's net provider decides HOW: the host's packet filter on a process host, the
// `ip` module's own filter (or an in-graph enforcer it serves) on bare metal,
// nothing (and says so) where there is nothing to enforce with.
// The consumer never names a platform and never renders a platform's syntax,
// so the same compiled policy runs everywhere and the difference between
// targets is a capability bit, not a code path.
//
// ## Tables
//
// Policy lives in named TABLES, each replaced atomically and whole. A
// controller owns a table (`netpolicy`, `proxy`) and republishes it when its
// inputs change; there is no rule-by-rule edit, because an edit sequence that
// is interrupted leaves a policy nobody wrote. Every REPLACE advances the
// table's GENERATION, which is how an in-graph enforcer (the bare-metal packet
// filter) learns it must re-read.
//
// ## Honesty
//
// `CAPS` states what the provider will ENFORCE, not what it will accept. A
// provider that records tables but cannot act on them (wasm; bare metal with
// no filter in the packet path) accepts REPLACE and leaves [`caps::ENFORCED`]
// clear. A consumer that must not run unenforced — a workload has a policy —
// reads the bit and reports the gap; it never assumes. A rule kind the
// provider cannot realize at all fails REPLACE with `UNKNOWN_OP` rather than being
// dropped: a table that silently lost its DNAT is a service that silently
// stopped working.
//
// ## Services
//
// A DNAT record names a SERVICE: `(proto, vip, vport)`, `proto` 0 any
// protocol and `vport` 0 any port. Two records overlap when they share the
// `vip`, their protocols are equal or one is any, and their ports are equal
// or one is any; then some packet matches both. A packet matches at most one
// service on the node:
//
// - within a table, records for the same `(proto, vip, vport)` are one
//   service (their backends merge); a record overlapping another without
//   naming the same service fails REPLACE with `INVALID`;
// - across tables, a service is defined by one table: a REPLACE whose
//   records overlap a service another stored table defines fails with
//   `EXISTS`, and the stored tables are as they were.
//
// So no provider ever chooses between two translations of one packet, and a
// policy means the same wherever it is enforced.
//
// ## Flows
//
// A verdict is a flow's, not a packet's ([`flow`]): an enforcer judges a
// flow's first packet, records the flow when that packet passes, and every
// later packet of it in either direction passes on that record — whatever
// the tables say by then — until it expires. A packet that matches no flow
// is new and is judged, whatever its flags: an unsolicited TCP segment
// without SYN is judged like any other first packet, so a default-deny table
// drops it. An ICMP error carrying the header of a recorded flow's packet is
// part of that flow.
//
// ## Enforcers fail closed
//
// An in-graph enforcer declares, per table, the most rule bytes it holds
// ([`ATTACH`] with [`ATTACH_CAPACITY`]). A REPLACE of a table larger than its
// bound enforcer holds fails with `TOO_BIG` before anything is stored, so the
// table a controller wrote is never one the enforcer cannot apply. A table
// an enforcer still cannot hold (stored before it bound) is enforced closed:
// it drops every packet the table could judge until it holds the table, and
// reports nothing applied, so the table's ENFORCED stays clear.
//
// ## Authority
//
// The tables are the node's: REPLACE, CLEAR and ATTACH answer `DENIED` to a
// module not acting with the node's authority, whatever it holds. REPLACE
// and CLEAR also need `net_policy.replace`; CAPS and READ need neither.
//
// Little-endian lengths, big-endian addresses and ports (network order, as
// they appear on the wire the rules describe).

/// Provider class id (opcode class 0x15xx).
pub const CLASS: u16 = super::super::super::registry::net_policy::ID;

/// Capability bitmap. handle=-1 (or a bound handle); `arg` out is exactly 4
/// bytes, the `u32` LE [`caps`] word; no `data`. Returns 0. Every provider
/// implements it; `UNKNOWN_OP` from `CAPS` means there is no provider.
pub use super::super::super::registry::net_policy::CAPS;

/// Replace a table atomically. handle=-1; `arg` in: the table's name record
/// ([`name::encode`]); out: the new generation, `[generation:u64 LE]` from
/// `arg[0]` (size `arg` with [`name::arg_len`]); `data` in: the rules.
///
/// The rules are a sequence of rule records (see [`rule`]). An empty sequence
/// is a table with no rules — not a deletion; [`CLEAR`] deletes. Returns 0, or
/// `INVALID` (malformed, or two of its services overlap), `NO_SPACE` (too many
/// tables/rules), `UNKNOWN_OP` (a rule kind this provider cannot realize),
/// `EXISTS` (one of its services overlaps a service another table defines),
/// `TOO_BIG` (larger than the table's bound enforcer holds), `DENIED` (not the
/// node's authority), `RETRY` (another REPLACE or CLEAR is being applied),
/// or the platform's error applying it — in which case the stored table is
/// as it was.
pub use super::super::super::registry::net_policy::REPLACE;

/// Delete a table. handle=-1, `arg` = the name record. Idempotent;
/// returns 0, or `DENIED` (not the node's authority), `RETRY` (another
/// change is being applied) or the platform's error removing it. Deleting a
/// table that exists consumes a generation (the
/// store-wide one [`READ`] reports for a zero-length name), so one poll of
/// that value notices a deletion as it notices a replace.
pub use super::super::super::registry::net_policy::CLEAR;

/// Read a table back: its state and rules. handle=-1; `arg` in: the name
/// record; out: the table's state from `arg[0]` (size `arg` with
/// [`name::arg_len`]); `data` out: the rule records.
///
/// The state is [`state::BYTES`] bytes (see [`state`]): the table's
/// generation, the generation its enforcer last applied, and the per-table
/// flags — [`state::ENFORCED`] among them. Returns the rule bytes written,
/// `NOT_FOUND` for no such table, `SHORT_BUFFER` when `data` is too small (the state
/// is still written), or `RETRY` when a concurrent writer kept the store
/// moving for every bounded retry (the caller keeps its previous copy).
///
/// A zero-length name (`name_len = 0`, no name bytes) reads the STORE: the
/// state's generation is the last generation issued by any REPLACE or CLEAR,
/// nothing is written to `data`, and the call returns 0.
/// An enforcer polls that one value, and re-reads its tables only when it
/// moved.
pub use super::super::super::registry::net_policy::READ;

/// An in-graph enforcer (the bare-metal packet filter, `ip`) declares the
/// tables it applies, and reports what it applied. handle=-1, arg: one or
/// more entries, back to back,
/// ```text
/// [name_len:u8][name bytes][applied_gen:u64 LE]
/// [name_len | ATTACH_CAPACITY:u8][name bytes][applied_gen:u64 LE][capacity:u32 LE]
/// ```
/// `applied_gen` is the generation of that table the enforcer has applied in
/// full, or 0 for none yet. An entry whose length byte carries
/// [`ATTACH_CAPACITY`] also declares `capacity`, the most rule bytes of the
/// table the enforcer holds: from then on a REPLACE of that table past it
/// fails `TOO_BIG`. A `capacity` of 0, or an entry without one, declares no
/// bound; a later entry without one keeps the bound its binding declared.
/// The first ATTACH naming a table binds it to the calling module, by its slot and that slot's generation; re-issuing ATTACH
/// with a new `applied_gen` reports progress. A table has at most one
/// enforcer: naming a table bound to another live enforcer is `BUSY`, and
/// the call changes nothing (all entries or none). A binding ends when its
/// module's slot is released or re-occupied. Returns 0, `INVALID` (malformed),
/// `NO_SPACE` (more bound tables than the store holds), `BUSY`, or `DENIED` to
/// a caller not acting with the node's authority (attaching is a claim about
/// the node's packet policy; it needs no `net_policy.replace`).
///
/// A table is ENFORCED ([`state::ENFORCED`] in its READ state) only while an
/// enforcer is bound for it and the generation it applied equals the stored
/// one: an enforcer that could not hold a table (oversized), kept a stale
/// copy, or faulted leaves the flag clear, so a consumer never believes a
/// policy is in force on a node with no filter in the path. A platform whose
/// provider realizes tables itself (a process host) is that table's enforcer the
/// moment a REPLACE it applied lands.
pub use super::super::super::registry::net_policy::ATTACH;

/// Bytes after an ATTACH entry's name: its `applied_gen`.
pub const ATTACH_TAIL: usize = 8;

/// Bit of an ATTACH entry's length byte: the entry carries a `capacity`
/// ([`ATTACH_CAPACITY_TAIL`] bytes) after its `applied_gen`.
pub const ATTACH_CAPACITY: u8 = 0x80;

/// Bytes of an ATTACH entry's `capacity`.
pub const ATTACH_CAPACITY_TAIL: usize = 4;

/// The table state [`READ`] answers in `arg`.
/// ```text
/// [generation:u64 LE][applied_gen:u64 LE][flags:u32 LE][reserved:u32]
/// ```
pub mod state {
    /// Size of the state record.
    pub const BYTES: usize = 24;
    /// Offset of the table's generation (for a zero-length name: the
    /// store-wide last generation issued).
    pub const GENERATION: usize = 0;
    /// Offset of the generation the bound enforcer last applied (0: none).
    pub const APPLIED: usize = 8;
    /// Offset of the flags word.
    pub const FLAGS: usize = 16;
    /// Flag: an enforcer is bound and has applied this exact generation —
    /// the table is in force.
    pub const ENFORCED: u32 = 1 << 0;
    /// Flag: an enforcer is bound for the table (whatever it applied).
    pub const BOUND: u32 = 1 << 1;
}

/// Longest table name.
pub const MAX_TABLE_NAME: usize = 32;

/// The name record that leads REPLACE, CLEAR and READ's `arg`:
/// `[name_len:u8][name bytes]`. READ takes a zero-length name for the store.
pub mod name {
    use super::{state, MAX_TABLE_NAME};

    /// Longest name record.
    pub const MAX: usize = 1 + MAX_TABLE_NAME;

    /// Bytes an `arg` holds for a call naming a table of `name_len` bytes:
    /// the record in, and room for the longest answer (REPLACE's generation,
    /// READ's state) out.
    pub const fn arg_len(name_len: usize) -> usize {
        let rec = 1 + name_len;
        if rec > state::BYTES {
            rec
        } else {
            state::BYTES
        }
    }

    /// The longest `arg` any of these ops takes.
    pub const ARG_MAX: usize = arg_len(MAX_TABLE_NAME);

    /// Write `name`'s record at the head of `arg`; the bytes written, or
    /// `None` for a name past [`MAX_TABLE_NAME`] or an `arg` too short.
    pub fn encode(name: &[u8], arg: &mut [u8]) -> Option<usize> {
        if name.len() > MAX_TABLE_NAME {
            return None;
        }
        if arg.len() < 1 + name.len() {
            return None;
        }
        // Panic-free, like the readers below: enforcers link it under the
        // strict PIC rules.
        if let Some(b) = arg.get_mut(0) {
            *b = name.len() as u8;
        }
        let mut i = 0;
        while i < name.len() {
            if let (Some(d), Some(c)) = (arg.get_mut(1 + i), name.get(i)) {
                *d = *c;
            }
            i += 1;
        }
        Some(1 + name.len())
    }

    /// The name a record at the head of `arg` carries (possibly empty).
    pub fn parse(arg: &[u8]) -> Option<&[u8]> {
        let n = *arg.first()? as usize;
        if n > MAX_TABLE_NAME {
            return None;
        }
        arg.get(1..1 + n)
    }
}

/// Capability bits.
pub mod caps {
    /// ALLOW / DROP / ISOLATE rules are understood.
    pub const FILTER: u32 = 1 << 0;
    /// DNAT rules are understood.
    pub const DNAT: u32 = 1 << 1;
    /// A DNAT with more than one backend is balanced across them.
    pub const BALANCE: u32 = 1 << 2;
    /// EGRESS-direction filter rules are understood.
    pub const EGRESS: u32 = 1 << 3;
    /// Accepted tables CAN take effect on traffic: the provider realizes them
    /// itself, or an in-graph enforcer is attached. Clear on a provider that
    /// only records them. Whether one table IS in force is that table's
    /// [`super::state::ENFORCED`] flag.
    pub const ENFORCED: u32 = 1 << 4;
    /// DNAT `translate_source` other than never is realized.
    pub const SOURCE_TRANSLATE: u32 = 1 << 5;
    /// DNAT records with `scope = local` (traffic originated on this node)
    /// are realized. A provider with this bit and without [`DNAT`] refuses a
    /// `scope = any` record with `UNKNOWN_OP`.
    pub const DNAT_LOCAL: u32 = 1 << 6;
}

/// Rule records. Each is `[kind:u8][body_len:u8][body]`; a reader skips a kind
/// it does not know by `body_len` only when the kind is ADVISORY (bit 7 set) —
/// an unknown mandatory kind fails the REPLACE (`UNKNOWN_OP`).
pub mod rule {
    /// Let matching traffic through. Body:
    /// ```text
    /// [dir:u8][proto:u8]
    /// [subject_addr:u32 BE][subject_prefix:u8]  the workloads the rule is about
    /// [peer_addr:u32 BE][peer_prefix:u8]        the other end (0/0 = any)
    /// [port_lo:u16 BE][port_hi:u16 BE]          DESTINATION port range (0/0 = any)
    /// ```
    /// The port is always the destination's: the subject's own port for
    /// ingress, the peer's for egress, in both directions alike, as
    /// orchestrator network policies define a rule's ports.
    ///
    /// `proto` 0 is any protocol: with ports, TCP or UDP to those ports;
    /// without, every packet. TCP or UDP match that protocol, to the ports
    /// when there are any. Any other protocol matches itself and carries no
    /// ports. A range is `port_lo..=port_hi`, `port_hi` 0 the single port
    /// `port_lo`; a record with ports on a protocol that has none, or with
    /// `port_hi` below `port_lo`, is malformed.
    pub const ALLOW: u8 = 1;
    /// Drop matching traffic. Same body as [`ALLOW`].
    pub const DROP: u8 = 2;
    /// Default-deny for a subject in one direction: traffic to (ingress) or
    /// from (egress) it passes only if an ALLOW in the same table matches.
    /// Body: `[dir:u8][subject_addr:u32 BE][subject_prefix:u8]`.
    pub const ISOLATE: u8 = 3;
    /// Destination NAT: traffic to `vip:vport` goes to one of the backends.
    /// Body:
    /// ```text
    /// [proto:u8][vip:u32 BE][vport:u16 BE][n:u8][flags:u8]
    /// n × ([addr:u32 BE][port:u16 BE])
    /// ```
    /// `flags`: bits 0–1 `translate_source` ([`XLATE_NEVER`],
    /// [`XLATE_HAIRPIN`], [`XLATE_ALWAYS`]), bit 2 [`DNAT_SCOPE_LOCAL`]; the
    /// other bits are zero.
    ///
    /// `proto` 0 matches any protocol, `vport` 0 any port. Ports are TCP's
    /// and UDP's: a service for any protocol on a `vport` is for TCP and UDP
    /// to it, and a `vport` on another protocol is malformed. A backend
    /// port of 0 is the port the traffic was sent to: the service's own
    /// (`vport`), or, for a service on any port, the packet's. Any other
    /// backend port is set only on TCP or UDP traffic (`proto` 6 or 17, or
    /// 0 with a `vport`); a record setting one on traffic that may carry no
    /// port is malformed. A service on any port keeps the port (every
    /// backend port 0) or sets it (none 0), across all its records; one
    /// that mixes the two is malformed.
    ///
    /// `n == 0` is a VIP with no backends: traffic to it is rejected, not
    /// passed through to an address nothing serves. A VIP with more backends
    /// than one record holds ([`DNAT_MAX_BACKENDS`]) is several DNAT records
    /// for the same `proto`/`vip`/`vport` in one table; the provider merges
    /// them into one balanced set, and the records must agree on `flags`.
    /// Records that overlap without naming the same service, in one table or
    /// across tables, are refused (see the Services section above).
    /// IPv4 only.
    pub const DNAT: u8 = 4;
    /// `translate_source` (flags bits 0–1): preserve the caller's source.
    pub const XLATE_NEVER: u8 = 0;
    /// Translate the source to the segment gateway, only when after
    /// translation source and destination are the same workload.
    pub const XLATE_HAIRPIN: u8 = 1;
    /// Translate the source to the egress interface's address, every
    /// translated flow.
    pub const XLATE_ALWAYS: u8 = 2;
    /// Mask of `translate_source` in the flags byte.
    pub const DNAT_XLATE_MASK: u8 = 0x03;
    /// Flags bit 2: translate only traffic originated on this node (its
    /// workloads and its own dials); clear = any traffic reaching the node.
    pub const DNAT_SCOPE_LOCAL: u8 = 1 << 2;
    /// Every flags bit with a meaning.
    pub const DNAT_FLAGS_KNOWN: u8 = DNAT_XLATE_MASK | DNAT_SCOPE_LOCAL;
    /// Bit 7 of `kind`: the record may be skipped by a provider that does not
    /// know it.
    pub const ADVISORY: u8 = 0x80;

    /// `dir` values.
    pub const DIR_INGRESS: u8 = 0;
    pub const DIR_EGRESS: u8 = 1;
    /// `proto` values (IP protocol numbers); 0 matches any.
    pub const PROTO_ANY: u8 = 0;
    pub const PROTO_ICMP: u8 = 1;
    pub const PROTO_TCP: u8 = 6;
    pub const PROTO_UDP: u8 = 17;

    /// Body sizes of the fixed-shape kinds.
    pub const FILTER_BODY: usize = 1 + 1 + 4 + 1 + 4 + 1 + 2 + 2;
    pub const ISOLATE_BODY: usize = 1 + 4 + 1;
    /// DNAT body before its backends, and per backend.
    pub const DNAT_HEAD: usize = 1 + 4 + 2 + 1 + 1;
    pub const DNAT_BACKEND: usize = 4 + 2;
    /// The most backends one DNAT can carry: `body_len` is a u8.
    pub const DNAT_MAX_BACKENDS: usize = (255 - DNAT_HEAD) / DNAT_BACKEND;
}

/// A filter rule's fields (ALLOW / DROP), decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Filter {
    pub dir: u8,
    pub proto: u8,
    pub subject: u32,
    pub subject_prefix: u8,
    pub peer: u32,
    pub peer_prefix: u8,
    pub port_lo: u16,
    pub port_hi: u16,
}

/// A DNAT rule's head, decoded; its backends are read with [`dnat_backend`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dnat {
    pub proto: u8,
    pub vip: u32,
    pub vport: u16,
    pub backends: u8,
    /// The raw flags byte; read it with [`Dnat::translate_source`] and
    /// [`Dnat::local`].
    pub flags: u8,
}

impl Dnat {
    /// `translate_source`: [`rule::XLATE_NEVER`], [`rule::XLATE_HAIRPIN`]
    /// or [`rule::XLATE_ALWAYS`].
    pub fn translate_source(&self) -> u8 {
        self.flags & rule::DNAT_XLATE_MASK
    }
    /// `scope = local`.
    pub fn local(&self) -> bool {
        self.flags & rule::DNAT_SCOPE_LOCAL != 0
    }
}

// Every reader below is panic-free — `.get()` and raw reads, no indexing
// that could fail, no slice `.contains`, no iterator adapters — because the
// in-graph enforcers (`ip`, `pkt_filter`) link it under the strict PIC rules,
// where a panic path is a link error.

fn byte(b: &[u8], at: usize) -> u8 {
    match b.get(at) {
        Some(v) => *v,
        None => 0,
    }
}
fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([
        byte(b, at),
        byte(b, at + 1),
        byte(b, at + 2),
        byte(b, at + 3),
    ])
}
fn be16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([byte(b, at), byte(b, at + 1)])
}

/// The rule record at `at`: `(kind, body, next)`, or None past the end or on a
/// record that runs past it. One implementation, so every provider and the
/// in-graph enforcer agree on what a table says.
pub fn next_rule(rules: &[u8], at: usize) -> Option<(u8, &[u8], usize)> {
    let kind = *rules.get(at)?;
    let len = *rules.get(at + 1)? as usize;
    let end = at + 2 + len;
    let body = rules.get(at + 2..end)?;
    Some((kind, body, end))
}

/// Decode an ALLOW/DROP body.
pub fn filter(body: &[u8]) -> Option<Filter> {
    if body.len() != rule::FILTER_BODY || byte(body, 0) > rule::DIR_EGRESS {
        return None;
    }
    let f = Filter {
        dir: byte(body, 0),
        proto: byte(body, 1),
        subject: be32(body, 2),
        subject_prefix: byte(body, 6),
        peer: be32(body, 7),
        peer_prefix: byte(body, 11),
        port_lo: be16(body, 12),
        port_hi: be16(body, 14),
    };
    let ports = f.port_lo != 0 || f.port_hi != 0;
    if f.subject_prefix > 32
        || f.peer_prefix > 32
        || (ports && !has_ports(f.proto))
        || (f.port_hi != 0 && f.port_hi < f.port_lo)
    {
        return None;
    }
    Some(f)
}

/// Whether a rule for `proto` may name ports: TCP, UDP, or any protocol
/// (which with ports means TCP or UDP).
fn has_ports(proto: u8) -> bool {
    matches!(proto, rule::PROTO_ANY | rule::PROTO_TCP | rule::PROTO_UDP)
}

/// Decode an ISOLATE body: `(dir, subject, prefix)`.
pub fn isolate(body: &[u8]) -> Option<(u8, u32, u8)> {
    if body.len() != rule::ISOLATE_BODY || byte(body, 0) > rule::DIR_EGRESS || byte(body, 5) > 32 {
        return None;
    }
    Some((byte(body, 0), be32(body, 1), byte(body, 5)))
}

/// Decode a DNAT head, checking the body holds exactly its backends and its
/// flags are ones this contract defines.
pub fn dnat(body: &[u8]) -> Option<Dnat> {
    if body.len() < rule::DNAT_HEAD {
        return None;
    }
    let d = Dnat {
        proto: byte(body, 0),
        vip: be32(body, 1),
        vport: be16(body, 5),
        backends: byte(body, 7),
        flags: byte(body, 8),
    };
    if body.len() != rule::DNAT_HEAD + d.backends as usize * rule::DNAT_BACKEND {
        return None;
    }
    if d.flags & !rule::DNAT_FLAGS_KNOWN != 0
        || d.flags & rule::DNAT_XLATE_MASK > rule::XLATE_ALWAYS
        || (d.vport != 0 && !has_ports(d.proto))
    {
        return None;
    }
    // A backend port is set only on traffic that has one: TCP or UDP.
    let sets_port = matches!(d.proto, rule::PROTO_TCP | rule::PROTO_UDP)
        || (d.proto == rule::PROTO_ANY && d.vport != 0);
    let mut i = 0;
    while i < d.backends as usize {
        match dnat_backend(body, i) {
            Some((_, port)) if port != 0 && !sets_port => return None,
            _ => {}
        }
        i += 1;
    }
    Some(d)
}

impl Dnat {
    /// The record names the same service as `o`: `(proto, vip, vport)`.
    pub fn same_service(&self, o: &Dnat) -> bool {
        self.proto == o.proto && self.vip == o.vip && self.vport == o.vport
    }
    /// Some packet matches both services: one address, a protocol both
    /// match, and a port both match. A service for any protocol on a port
    /// is for TCP and UDP to it, so it meets no other protocol's.
    pub fn overlaps(&self, o: &Dnat) -> bool {
        let protos = match (self.proto, o.proto) {
            (a, b) if a == b => true,
            (rule::PROTO_ANY, p) => self.vport == 0 || has_ports(p),
            (p, rule::PROTO_ANY) => o.vport == 0 || has_ports(p),
            _ => false,
        };
        self.vip == o.vip && protos && (self.vport == o.vport || self.vport == 0 || o.vport == 0)
    }
    /// The service matches traffic to `(dst, dport)` over `proto` — `dport`
    /// 0 for a protocol without ports.
    pub fn serves(&self, proto: u8, dst: u32, dport: u16) -> bool {
        self.vip == dst
            && (self.proto == rule::PROTO_ANY || self.proto == proto)
            && (self.vport == 0 || self.vport == dport)
    }
}

/// How a record of a service on any port maps the port: 0 no backends,
/// 1 every backend keeps it (port 0), 2 every backend sets it, 3 mixed.
fn port_mode(body: &[u8], d: &Dnat) -> u8 {
    let mut mode = 0u8;
    let mut i = 0;
    while i < d.backends as usize {
        if let Some((_, port)) = dnat_backend(body, i) {
            mode |= if port == 0 { 1 } else { 2 };
        }
        i += 1;
    }
    mode
}

/// Whether DNAT record `body` (`d`) at `at` conflicts with the earlier
/// records of `rules[..at]`: the same service with different flags, or (a
/// service on any port) a different port mapping; or an overlapping other
/// service.
fn dnat_conflicts(rules: &[u8], at: usize, d: &Dnat, body: &[u8]) -> bool {
    let mode = if d.vport == 0 { port_mode(body, d) } else { 0 };
    if mode == 3 {
        return true;
    }
    let mut p = 0;
    while p < at {
        let Some((kind, eb, next)) = next_rule(rules, p) else {
            return false;
        };
        if kind == rule::DNAT {
            if let Some(e) = dnat(eb) {
                let same = e.same_service(d);
                if same && e.flags != d.flags {
                    return true;
                }
                if same && mode != 0 {
                    let m = port_mode(eb, &e);
                    if m != 0 && m != mode {
                        return true;
                    }
                }
                if !same && e.overlaps(d) {
                    return true;
                }
            }
        }
        p = next;
    }
    false
}

/// Whether `rules` carry a DNAT record.
fn has_dnat(rules: &[u8]) -> bool {
    let mut at = 0;
    while let Some((kind, body, next)) = next_rule(rules, at) {
        if kind == rule::DNAT && dnat(body).is_some() {
            return true;
        }
        at = next;
    }
    false
}

/// Whether a service of table `a` overlaps one of table `b`: two tables
/// that may not both be stored.
pub fn shares_service(a: &[u8], b: &[u8]) -> bool {
    if !has_dnat(a) || !has_dnat(b) {
        return false;
    }
    let mut at = 0;
    while let Some((kind, body, next)) = next_rule(a, at) {
        at = next;
        if kind != rule::DNAT {
            continue;
        }
        let Some(d) = dnat(body) else { continue };
        let mut bt = 0;
        while let Some((k, bb, bn)) = next_rule(b, bt) {
            bt = bn;
            if k != rule::DNAT {
                continue;
            }
            if let Some(e) = dnat(bb) {
                if e.overlaps(&d) {
                    return true;
                }
            }
        }
    }
    false
}

/// Backend `i` of a DNAT body: `(addr, port)`.
pub fn dnat_backend(body: &[u8], i: usize) -> Option<(u32, u16)> {
    let at = rule::DNAT_HEAD + i * rule::DNAT_BACKEND;
    if at + rule::DNAT_BACKEND > body.len() {
        return None;
    }
    Some((be32(body, at), be16(body, at + 4)))
}

// ── The evaluator ───────────────────────────────────────────────────────
//
// What a table does to one packet, for an in-graph enforcer (`ip`,
// `pkt_filter`) — the same decision a process host's provider renders into
// the host's packet filter, rule for rule, so a policy means the same on
// every node (checked by a differential test against the rendered rules):
//
// 1. ALLOW and DROP records in table order; the first that matches decides.
// 2. Otherwise an ISOLATE drops a packet to (ingress) or from (egress) its
//    subject.
// 3. Otherwise a packet to a service address with no backends is rejected.
// 4. Otherwise it passes.
//
// A packet passes the node only if every table passes it. The judgement is
// for a flow's first packet: an established flow keeps the verdict its
// first packet had (the host's connection tracking on a process host, the flow's own record on
// bare metal), so the evaluator never sees one.

/// A packet as policy judges it: addresses host order, `dport` the
/// destination port (0 for ICMP).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Packet {
    pub src: u32,
    pub dst: u32,
    pub proto: u8,
    pub dport: u16,
}

/// A table's verdict on a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Accept,
    Drop,
    Reject,
}

/// `addr` lies in `net/prefix` (prefix 0 matches everything).
#[inline]
pub fn in_net(addr: u32, net: u32, prefix: u8) -> bool {
    if prefix == 0 {
        return true;
    }
    let mask = if prefix >= 32 {
        u32::MAX
    } else {
        !(u32::MAX >> prefix)
    };
    (addr & mask) == (net & mask)
}

/// The layer-4 part of a rule — `(proto, lo, hi)`, ports the destination's,
/// `0/0` none — matches the packet, as a process host's rendering spells it: TCP or
/// UDP match that protocol, in the port range when there is one; any
/// protocol with ports matches TCP or UDP to those ports, and with none,
/// every packet; any other protocol matches itself (a decoded rule gives it
/// no ports).
#[inline]
pub fn l4_matches(proto: u8, lo: u16, hi: u16, p: &Packet) -> bool {
    let ports = lo != 0 || hi != 0;
    let port_ok = if hi == 0 || hi == lo {
        p.dport == lo
    } else {
        p.dport >= lo && p.dport <= hi
    };
    let tcp_udp = p.proto == rule::PROTO_TCP || p.proto == rule::PROTO_UDP;
    match proto {
        rule::PROTO_TCP | rule::PROTO_UDP => p.proto == proto && (!ports || port_ok),
        rule::PROTO_ANY if ports => tcp_udp && port_ok,
        rule::PROTO_ANY => true,
        other => p.proto == other,
    }
}

/// One table's verdict on `p` (see the section comment).
pub fn evaluate(rules: &[u8], p: &Packet) -> Verdict {
    // 1. ALLOW / DROP, first match.
    let mut at = 0;
    while let Some((kind, body, next)) = next_rule(rules, at) {
        at = next;
        if kind != rule::ALLOW && kind != rule::DROP {
            continue;
        }
        let Some(f) = filter(body) else { continue };
        let (subject, peer) = if f.dir == rule::DIR_INGRESS {
            (p.dst, p.src)
        } else {
            (p.src, p.dst)
        };
        if in_net(subject, f.subject, f.subject_prefix)
            && in_net(peer, f.peer, f.peer_prefix)
            && l4_matches(f.proto, f.port_lo, f.port_hi, p)
        {
            return if kind == rule::ALLOW {
                Verdict::Accept
            } else {
                Verdict::Drop
            };
        }
    }
    // 2. ISOLATE.
    if isolates(rules, rule::DIR_INGRESS, p.dst) || isolates(rules, rule::DIR_EGRESS, p.src) {
        return Verdict::Drop;
    }
    // 3. A service address with no backends.
    let mut at = 0;
    while let Some((kind, body, next)) = next_rule(rules, at) {
        at = next;
        if kind != rule::DNAT {
            continue;
        }
        let Some(d) = dnat(body) else { continue };
        if d.backends == 0
            && !dnat_has_backends(rules, &d)
            && p.dst == d.vip
            && l4_matches(d.proto, d.vport, d.vport, p)
        {
            return Verdict::Reject;
        }
    }
    Verdict::Accept
}

/// Whether some DNAT record of `rules` for `d`'s `(proto, vip, vport)`
/// carries backends: records for one service merge, so a backend-less record
/// beside one with backends is not a service with none.
fn dnat_has_backends(rules: &[u8], d: &Dnat) -> bool {
    let mut at = 0;
    while let Some((kind, body, next)) = next_rule(rules, at) {
        at = next;
        if kind != rule::DNAT {
            continue;
        }
        if let Some(e) = dnat(body) {
            if e.proto == d.proto && e.vip == d.vip && e.vport == d.vport && e.backends > 0 {
                return true;
            }
        }
    }
    false
}

/// Whether `rules` isolate `addr` in direction `dir`.
pub fn isolates(rules: &[u8], dir: u8, addr: u32) -> bool {
    let mut at = 0;
    while let Some((kind, body, next)) = next_rule(rules, at) {
        at = next;
        if kind != rule::ISOLATE {
            continue;
        }
        if let Some((d, subject, prefix)) = isolate(body) {
            if d == dir && in_net(addr, subject, prefix) {
                return true;
            }
        }
    }
    false
}

/// Whether `rules` hold any filter record (ALLOW, DROP, ISOLATE, or a
/// service with no backends): a table without one never judges a packet.
pub fn filters(rules: &[u8]) -> bool {
    let mut at = 0;
    while let Some((kind, body, next)) = next_rule(rules, at) {
        at = next;
        match kind {
            rule::ALLOW | rule::DROP | rule::ISOLATE => return true,
            rule::DNAT => {
                if let Some(d) = dnat(body) {
                    if d.backends == 0 {
                        return true;
                    }
                }
            }
            _ => {}
        }
    }
    false
}

/// Check a whole table against what a provider can realize. `Err(answer)`:
/// `INVALID` for a malformed record (or DNAT records for one
/// `(proto, vip, vport)` disagreeing on `translate_source` or scope, a
/// service on any port mixing kept and set backend ports, or two
/// overlapping services),
/// `UNKNOWN_OP` for a mandatory kind, a direction, a scope or a source
/// translation the provider's `caps` does not cover. An advisory kind the
/// provider does not know is skipped.
pub fn validate(rules: &[u8], caps: u32) -> Result<(), i32> {
    use crate::registry::answer::{INVALID, UNKNOWN_OP};
    let mut at = 0;
    while at < rules.len() {
        let Some((kind, body, next)) = next_rule(rules, at) else {
            return Err(INVALID);
        };
        match kind {
            rule::ALLOW | rule::DROP => {
                let Some(f) = filter(body) else {
                    return Err(INVALID);
                };
                if caps & caps::FILTER == 0 {
                    return Err(UNKNOWN_OP);
                }
                if f.dir == rule::DIR_EGRESS && caps & caps::EGRESS == 0 {
                    return Err(UNKNOWN_OP);
                }
            }
            rule::ISOLATE => {
                let Some((dir, _, _)) = isolate(body) else {
                    return Err(INVALID);
                };
                if caps & caps::FILTER == 0 || (dir == rule::DIR_EGRESS && caps & caps::EGRESS == 0)
                {
                    return Err(UNKNOWN_OP);
                }
            }
            rule::DNAT => {
                let Some(d) = dnat(body) else {
                    return Err(INVALID);
                };
                if dnat_conflicts(rules, at, &d, body) {
                    return Err(INVALID);
                }
                // `scope = any` needs DNAT; `scope = local` is met by either.
                let scoped = if d.local() {
                    caps & (caps::DNAT | caps::DNAT_LOCAL) != 0
                } else {
                    caps & caps::DNAT != 0
                };
                if !scoped {
                    return Err(UNKNOWN_OP);
                }
                if d.translate_source() != rule::XLATE_NEVER && caps & caps::SOURCE_TRANSLATE == 0 {
                    return Err(UNKNOWN_OP);
                }
            }
            k if k & rule::ADVISORY != 0 => {}
            _ => return Err(UNKNOWN_OP),
        }
        at = next;
    }
    Ok(())
}

/// The flow model every enforcer of these tables shares — a process host
/// provider's connection tracking, and the in-graph enforcers' own records
/// (`ip`'s connections and datagram flows, `pkt_filter`'s flow table) — so a
/// verdict lasts as long on every node.
///
/// - **Key.** A flow is `(proto, src, sport, dst, dport)` as its first packet
///   carried it; a packet matches it in that direction (original) or the
///   reverse (reply). An ICMP query is keyed by its identifier, carried as
///   the request's source port and the reply's destination port. A protocol
///   other than TCP, UDP and ICMP is keyed by its addresses alone.
/// - **Verdict.** The first packet is judged; a flow is recorded only when it
///   passes, and every later packet of the flow passes on that record. A
///   packet that matches no flow is new and is judged, whatever its flags.
/// - **TCP.** A segment whose flags are not a combination TCP sends
///   ([`tcp_valid`]) belongs to no flow: it is judged as new and opens
///   nothing. A segment with no flow opens one when it passes: a SYN
///   without ACK begins it (`SYN_SENT`); an ACK without SYN, FIN or RST is
///   taken up mid-stream (`ESTABLISHED`), as the host's tracker takes up a
///   connection it did not see open; anything else (a SYN+ACK, a FIN, an
///   RST) opens nothing. On a flow, the reply's SYN+ACK makes it
///   `SYN_RECV` and the original side's ACK `ESTABLISHED`; a FIN from one
///   side makes it `FIN_WAIT`, the other side's ACK of it `CLOSE_WAIT`, the
///   other side's FIN `LAST_ACK`, and the ACK after both FINs `TIME_WAIT`;
///   an RST makes it `CLOSE`. A SYN without ACK on a `TIME_WAIT` or `CLOSE`
///   flow is a new connection on the same ports, judged afresh. Sequence
///   numbers are not tracked.
/// - **UDP** lives [`DATAGRAM_UNREPLIED_S`] until the reply direction
///   carries a packet, then [`DATAGRAM_REPLIED_S`]; an ICMP query
///   [`ICMP_S`]; any other protocol [`GENERIC_S`].
/// - **ICMP errors** (destination unreachable, source quench, redirect, time
///   exceeded, parameter problem) carry the header of the packet they report;
///   one whose embedded packet belongs to a recorded flow, travelling back to
///   that packet's source, is part of the flow (related). Any other is judged
///   as new, and opens nothing; so is an ICMP message that is neither a
///   query nor an error.
/// - **Expiry.** A flow lives its state's timeout past its last packet.
///
/// The timeouts are the defaults of the process host's connection tracking,
/// so a flow expires here when it would on that host.
pub mod flow {
    /// TCP flag bits.
    pub const TCP_FIN: u8 = 0x01;
    pub const TCP_SYN: u8 = 0x02;
    pub const TCP_RST: u8 = 0x04;
    pub const TCP_PSH: u8 = 0x08;
    pub const TCP_ACK: u8 = 0x10;
    pub const TCP_URG: u8 = 0x20;

    /// TCP states.
    pub const SYN_SENT: u8 = 1;
    pub const SYN_RECV: u8 = 2;
    pub const ESTABLISHED: u8 = 3;
    pub const FIN_WAIT: u8 = 4;
    pub const LAST_ACK: u8 = 5;
    pub const TIME_WAIT: u8 = 6;
    pub const CLOSE: u8 = 7;
    pub const CLOSE_WAIT: u8 = 8;

    /// Seconds a TCP flow lives idle in each state.
    pub const TCP_SYN_SENT_S: u32 = 120;
    pub const TCP_SYN_RECV_S: u32 = 60;
    pub const TCP_ESTABLISHED_S: u32 = 432_000;
    pub const TCP_FIN_WAIT_S: u32 = 120;
    pub const TCP_CLOSE_WAIT_S: u32 = 60;
    pub const TCP_LAST_ACK_S: u32 = 30;
    pub const TCP_TIME_WAIT_S: u32 = 120;
    pub const TCP_CLOSE_S: u32 = 10;
    /// Seconds a UDP flow lives idle before and after its first reply.
    pub const DATAGRAM_UNREPLIED_S: u32 = 30;
    pub const DATAGRAM_REPLIED_S: u32 = 120;
    /// Seconds an ICMP query flow lives idle.
    pub const ICMP_S: u32 = 30;
    /// Seconds a flow of any other protocol lives idle.
    pub const GENERIC_S: u32 = 600;

    /// FIN seen from the original side, and from the reply side.
    pub const FIN_ORIG: u8 = 1 << 0;
    pub const FIN_REPLY: u8 = 1 << 1;

    /// Whether `flags` are a combination TCP sends: SYN, SYN+ACK, RST,
    /// RST+ACK, FIN+ACK or ACK — SYN, FIN+ACK and ACK also with URG —
    /// whatever PSH, ECE and CWR say. The host tracker's table: anything
    /// else it marks invalid.
    pub fn tcp_valid(flags: u8) -> bool {
        const S: u8 = TCP_SYN;
        const A: u8 = TCP_ACK;
        const R: u8 = TCP_RST;
        const F: u8 = TCP_FIN;
        const U: u8 = TCP_URG;
        let f = flags & (F | S | R | A | U);
        f == S
            || f == S | U
            || f == S | A
            || f == R
            || f == R | A
            || f == F | A
            || f == F | A | U
            || f == A
            || f == A | U
    }

    /// The state a valid TCP segment with no flow opens, once it passes:
    /// `None` when it opens nothing.
    pub fn tcp_opens(flags: u8) -> Option<u8> {
        if !tcp_valid(flags) || flags & (TCP_RST | TCP_FIN) != 0 {
            return None;
        }
        match flags & (TCP_SYN | TCP_ACK) {
            TCP_SYN => Some(SYN_SENT),
            TCP_ACK => Some(ESTABLISHED),
            _ => None,
        }
    }

    /// Whether a segment with `flags` on a flow in `state` begins a new
    /// connection on the same ports (judged afresh).
    pub fn tcp_reopens(state: u8, flags: u8) -> bool {
        (state == TIME_WAIT || state == CLOSE)
            && flags & TCP_SYN != 0
            && flags & (TCP_ACK | TCP_RST) == 0
    }

    /// The state and FIN bits after a valid segment with `flags` on a flow
    /// in `state` with `fins`; `reply` when it travels the reply direction.
    pub fn tcp_next(state: u8, fins: u8, reply: bool, flags: u8) -> (u8, u8) {
        if flags & TCP_RST != 0 {
            return (CLOSE, fins);
        }
        let side = if reply { FIN_REPLY } else { FIN_ORIG };
        match state {
            SYN_SENT => {
                if reply && flags & TCP_SYN != 0 && flags & TCP_ACK != 0 {
                    (SYN_RECV, fins)
                } else {
                    (SYN_SENT, fins)
                }
            }
            SYN_RECV => {
                if !reply && flags & TCP_ACK != 0 && flags & TCP_SYN == 0 {
                    closing(ESTABLISHED, fins, side, flags)
                } else {
                    (SYN_RECV, fins)
                }
            }
            ESTABLISHED | FIN_WAIT | CLOSE_WAIT => closing(state, fins, side, flags),
            LAST_ACK => {
                if flags & TCP_FIN == 0 && flags & TCP_ACK != 0 {
                    (TIME_WAIT, fins)
                } else {
                    (LAST_ACK, fins)
                }
            }
            s => (s, fins),
        }
    }

    /// A segment from `side` on a flow that is open or closing.
    fn closing(state: u8, fins: u8, side: u8, flags: u8) -> (u8, u8) {
        if flags & TCP_FIN != 0 {
            let f = fins | side;
            if f == FIN_ORIG | FIN_REPLY {
                return (LAST_ACK, f);
            }
            if state == ESTABLISHED {
                return (FIN_WAIT, f);
            }
            return (state, f);
        }
        if state == FIN_WAIT && flags & TCP_ACK != 0 && fins & side == 0 {
            // The side that has not closed acknowledges the one that has.
            return (CLOSE_WAIT, fins);
        }
        (state, fins)
    }

    /// Seconds a TCP flow in `state` lives idle.
    pub fn tcp_timeout_s(state: u8) -> u32 {
        match state {
            SYN_SENT => TCP_SYN_SENT_S,
            SYN_RECV => TCP_SYN_RECV_S,
            ESTABLISHED => TCP_ESTABLISHED_S,
            FIN_WAIT => TCP_FIN_WAIT_S,
            CLOSE_WAIT => TCP_CLOSE_WAIT_S,
            LAST_ACK => TCP_LAST_ACK_S,
            TIME_WAIT => TCP_TIME_WAIT_S,
            _ => TCP_CLOSE_S,
        }
    }

    /// ICMP types.
    pub const ICMP_ECHO_REPLY: u8 = 0;
    pub const ICMP_ECHO: u8 = 8;
    pub const ICMP_TIMESTAMP: u8 = 13;
    pub const ICMP_TIMESTAMP_REPLY: u8 = 14;

    /// Whether ICMP `t` reports an error and carries the offending packet's
    /// header (RFC 792).
    pub fn icmp_error(t: u8) -> bool {
        matches!(t, 3 | 4 | 5 | 11 | 12)
    }

    /// Whether ICMP `t` is a query that opens a flow (its reply answers it).
    pub fn icmp_request(t: u8) -> bool {
        t == ICMP_ECHO || t == ICMP_TIMESTAMP
    }

    /// Whether ICMP `t` answers a query.
    pub fn icmp_reply(t: u8) -> bool {
        t == ICMP_ECHO_REPLY || t == ICMP_TIMESTAMP_REPLY
    }
}
