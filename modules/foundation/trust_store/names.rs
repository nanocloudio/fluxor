// Names: the server name a VERIFY expects, matched against the leaf, and
// RFC 5280 §4.2.1.10 name constraints, applied to every certificate beneath
// the authority that set them.
//
// DNS identifiers follow RFC 6125: a presented name is a hostname or a
// wildcard covering exactly one leftmost label of a name of three or more
// labels; the reference is a hostname, a trailing dot allowed. A presented
// name that is not a valid identifier matches nothing. A DNS constraint
// `example.com` covers the name itself and every name under it, `.example.com`
// only the names under it, and the empty constraint every name.
//
// iPAddress constraints are an address and a contiguous mask (8 bytes for
// IPv4, 32 for IPv6); a v4 name never falls under a v6 constraint, nor the
// reverse. URI constraints apply to the URI's host: `host.example.com` that
// host alone, `.example.com` any host under it; a URI with no host a
// constraint can name falls under none, and a chain carrying one beneath a
// URI constraint is refused rather than judged.
//
// A directoryName constraint, or one of a form this walk does not interpret
// (rfc822Name, otherName, x400Address, ediPartyName, registeredID) meeting a
// name of the same form, refuses the chain: a constraint the walk cannot
// apply is not one it may treat as met.

/// GeneralName tags (RFC 5280 §4.2.1.6), as a SAN or a subtree base carries
/// them.
const GN_OTHER_NAME: u8 = 0xA0;
const GN_RFC822: u8 = 0x81;
const GN_DNS: u8 = 0x82;
const GN_X400: u8 = 0xA3;
const GN_DIRECTORY: u8 = 0xA4;
const GN_EDI_PARTY: u8 = 0xA5;
const GN_URI: u8 = 0x86;
const GN_IP: u8 = 0x87;
const GN_REGISTERED_ID: u8 = 0x88;

/// `NameConstraints ::= SEQUENCE { permittedSubtrees [0], excludedSubtrees [1] }`
const NC_PERMITTED: u8 = 0xA0;
const NC_EXCLUDED: u8 = 0xA1;

/// Longest DNS identifier.
const DNS_MAX: usize = 253;
/// Longest DNS label.
const LABEL_MAX: usize = 63;

/// How a DNS identifier is being read.
#[derive(Clone, Copy, PartialEq, Eq)]
enum IdRole {
    /// The name a VERIFY expects.
    Reference,
    /// A name a certificate presents.
    Presented,
    /// A constraint's base, in a permitted (`true`) or excluded list.
    Constraint(bool),
}

/// One name a certificate presents, or one subtree's base.
#[derive(Clone, Copy)]
enum Name<'a> {
    Dns(&'a [u8]),
    Ip(&'a [u8]),
    Uri(&'a [u8]),
    /// The subject, or a directoryName.
    Directory,
    /// A form this walk does not interpret, by its tag number.
    Unsupported(u8),
}

/// Read one GeneralName TLV at `pos` of `der`: the name and the bytes it
/// spans, or `None` for a tag no GeneralName carries or a malformed length.
fn general_name(der: &[u8], pos: usize) -> Option<(Name<'_>, usize)> {
    let tag = *der.get(pos)?;
    let (start, len, total) = der_tlv(der, pos)?;
    let value = &der[start..start + len];
    let name = match tag {
        GN_DNS => Name::Dns(value),
        GN_IP => Name::Ip(value),
        GN_URI => Name::Uri(value),
        GN_DIRECTORY => Name::Directory,
        GN_OTHER_NAME | GN_RFC822 | GN_X400 | GN_EDI_PARTY | GN_REGISTERED_ID => {
            Name::Unsupported(tag & 0x1F)
        }
        _ => return None,
    };
    Some((name, total))
}

fn lower(b: u8) -> u8 {
    if b.is_ascii_uppercase() {
        b + 32
    } else {
        b
    }
}

/// Whether `id` is a DNS identifier valid in `role`; a wildcard leftmost
/// label is allowed when `wildcard` is.
fn dns_id_valid(id: &[u8], role: IdRole, wildcard: bool) -> bool {
    if id.len() > DNS_MAX {
        return false;
    }
    let constraint = matches!(role, IdRole::Constraint(_));
    if constraint && id.is_empty() {
        return true;
    }
    let mut dots = 0usize;
    let mut label_len = 0usize;
    let mut all_numeric = false;
    let mut ends_hyphen = false;
    let is_wildcard = wildcard && id.first() == Some(&b'*');
    let mut first_byte = !is_wildcard;
    let mut i = 0usize;
    if is_wildcard {
        if id.get(1) != Some(&b'.') {
            return false;
        }
        dots += 1;
        i = 2;
        if i >= id.len() {
            return false;
        }
    }
    if id.is_empty() {
        return false;
    }
    while i < id.len() {
        let b = id[i];
        match b {
            b'-' => {
                if label_len == 0 {
                    return false;
                }
                all_numeric = false;
                ends_hyphen = true;
                label_len += 1;
            }
            b'0'..=b'9' => {
                if label_len == 0 {
                    all_numeric = true;
                }
                ends_hyphen = false;
                label_len += 1;
            }
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                all_numeric = false;
                ends_hyphen = false;
                label_len += 1;
            }
            b'.' => {
                dots += 1;
                if label_len == 0 && (!constraint || !first_byte) {
                    return false;
                }
                if ends_hyphen {
                    return false;
                }
                label_len = 0;
            }
            _ => return false,
        }
        if label_len > LABEL_MAX {
            return false;
        }
        first_byte = false;
        i += 1;
    }
    if label_len == 0 && role != IdRole::Reference {
        return false;
    }
    if ends_hyphen || all_numeric {
        return false;
    }
    if is_wildcard {
        let labels = if label_len == 0 { dots } else { dots + 1 };
        if labels < 3 {
            return false;
        }
    }
    true
}

/// Whether the presented DNS identifier matches `reference` in `role` (the
/// expected name, or a constraint's base). `Err(())` when the presented
/// name, or a constraint's base, is not a valid identifier.
fn dns_matches(presented: &[u8], role: IdRole, reference: &[u8]) -> Result<bool, ()> {
    if !dns_id_valid(presented, IdRole::Presented, true) || !dns_id_valid(reference, role, false) {
        return Err(());
    }
    let mut p = 0usize;
    let mut r = 0usize;
    if matches!(role, IdRole::Constraint(_)) && presented.len() > reference.len() {
        if reference.is_empty() {
            return Ok(true);
        }
        if reference[0] == b'.' {
            p = presented.len() - reference.len();
        } else {
            p = presented.len() - reference.len() - 1;
            if presented[p] != b'.' {
                return Ok(false);
            }
            p += 1;
        }
    }
    if presented.get(p) == Some(&b'*') && role != IdRole::Constraint(true) {
        // The wildcard covers the reference's whole leftmost label.
        p += 1;
        loop {
            if r >= reference.len() {
                return Ok(false);
            }
            r += 1;
            if reference.get(r) == Some(&b'.') {
                break;
            }
        }
    }
    loop {
        let (Some(&pb), Some(&rb)) = (presented.get(p), reference.get(r)) else {
            return Ok(false);
        };
        if lower(pb) != lower(rb) {
            return Ok(false);
        }
        p += 1;
        r += 1;
        if p == presented.len() {
            if pb == b'.' {
                return Err(());
            }
            break;
        }
    }
    if r < reference.len() {
        if !matches!(role, IdRole::Constraint(_)) {
            if reference[r] != b'.' {
                return Ok(false);
            }
            r += 1;
        }
        if r < reference.len() {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Whether the address `name` (4 or 16 bytes) falls under the iPAddress
/// constraint `base` (address then mask). `Err(())` for a name or a
/// constraint of no admissible length, or a mask that is not contiguous.
fn ip_in_subtree(name: &[u8], base: &[u8]) -> Result<bool, ()> {
    match (name.len(), base.len()) {
        (4, 8) | (16, 32) => {}
        (4, 32) | (16, 8) => return Ok(false),
        _ => return Err(()),
    }
    let half = base.len() / 2;
    let (addr, mask) = base.split_at(half);
    let mut seen_zero = false;
    let mut i = 0;
    while i < name.len() {
        let m = mask[i];
        if m.leading_ones() + m.trailing_zeros() != 8 || (seen_zero && m != 0) {
            return Err(());
        }
        if m != 0xFF {
            seen_zero = true;
        }
        if (name[i] ^ addr[i]) & m != 0 {
            return Ok(false);
        }
        i += 1;
    }
    Ok(true)
}

/// The host of a URI (`scheme://[userinfo@]host[:port][/...]`), or `None`
/// when it has none a DNS constraint could name (no authority, an empty
/// host, an IP-literal host).
fn uri_host(uri: &[u8]) -> Option<&[u8]> {
    let mut i = 0;
    while i < uri.len() && uri[i] != b':' {
        let c = uri[i];
        if !(c.is_ascii_alphanumeric() || c == b'+' || c == b'-' || c == b'.') {
            return None;
        }
        i += 1;
    }
    if i == 0 || uri.get(i..i + 3) != Some(b"://".as_slice()) {
        return None;
    }
    let start = i + 3;
    let mut end = start;
    while end < uri.len() && !matches!(uri[end], b'/' | b'?' | b'#') {
        end += 1;
    }
    let mut host_start = start;
    let mut k = start;
    while k < end {
        if uri[k] == b'@' {
            host_start = k + 1;
        }
        k += 1;
    }
    if uri.get(host_start) == Some(&b'[') {
        return None;
    }
    let mut host_end = host_start;
    while host_end < end && uri[host_end] != b':' {
        host_end += 1;
    }
    let host = &uri[host_start..host_end];
    if host.is_empty() || is_ip_literal(host) {
        None
    } else {
        Some(host)
    }
}

/// Whether the URI's host falls under the URI constraint `base`: the host
/// itself, or with a leading `.` any host strictly under that domain.
/// `Err(())` when the URI has no host a constraint can name, or the base is
/// not a host name.
fn uri_in_subtree(uri: &[u8], base: &[u8]) -> Result<bool, ()> {
    let host = uri_host(uri).ok_or(())?;
    if !dns_id_valid(host, IdRole::Presented, false) {
        return Err(());
    }
    let domain = match base.first() {
        Some(b'.') => &base[1..],
        Some(_) => base,
        None => return Err(()),
    };
    if !dns_id_valid(domain, IdRole::Presented, false) {
        return Err(());
    }
    if domain.len() == base.len() {
        return Ok(eq_ignore_case(host, base));
    }
    if host.len() <= base.len() {
        return Ok(false);
    }
    Ok(eq_ignore_case(&host[host.len() - base.len()..], base))
}

fn eq_ignore_case(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if lower(a[i]) != lower(b[i]) {
            return false;
        }
        i += 1;
    }
    true
}

/// `name` against one subtree list. `None` when the list does not decide
/// against it; `Some(fail)` when it refuses the chain.
fn name_against(
    name: Name<'_>,
    subtrees: &[u8],
    permitted: bool,
    budget: &mut Budget,
) -> Option<Fail> {
    let mut matched = false;
    let mut mismatched = false;
    let mut pos = 0usize;
    while pos < subtrees.len() {
        if !budget.name_comparison() {
            return Some(Fail::Budget);
        }
        // GeneralSubtree ::= SEQUENCE { base GeneralName, minimum [0]
        // DEFAULT 0, maximum [1] OPTIONAL }: RFC 5280 profiles a subtree
        // as its base alone, and a subtree carrying a bound is refused.
        if subtrees[pos] != TAG_SEQUENCE {
            return Some(Fail::MalformedConstraint);
        }
        let Some((s_start, s_len, s_total)) = der_tlv(subtrees, pos) else {
            return Some(Fail::MalformedConstraint);
        };
        let sub = &subtrees[s_start..s_start + s_len];
        let Some((base, b_total)) = general_name(sub, 0) else {
            return Some(Fail::MalformedConstraint);
        };
        if b_total != sub.len() {
            return Some(Fail::MalformedConstraint);
        }
        pos += s_total;
        let decided = match (name, base) {
            (Name::Dns(n), Name::Dns(b)) => dns_matches(n, IdRole::Constraint(permitted), b)
                .map_err(|()| Fail::MalformedConstraint),
            (Name::Ip(n), Name::Ip(b)) => {
                ip_in_subtree(n, b).map_err(|()| Fail::MalformedConstraint)
            }
            (Name::Uri(n), Name::Uri(b)) => uri_in_subtree(n, b).map_err(|()| Fail::NameConstraint),
            (Name::Directory, Name::Directory) => Err(Fail::NameConstraint),
            (Name::Unsupported(a), Name::Unsupported(b)) if a == b => Err(Fail::NameConstraint),
            _ => continue,
        };
        match (permitted, decided) {
            (true, Ok(true)) => matched = true,
            (true, Ok(false)) => mismatched = true,
            (false, Ok(true)) => return Some(Fail::NameConstraint),
            (false, Ok(false)) => {}
            (_, Err(f)) => return Some(f),
        }
    }
    if mismatched && !matched {
        return Some(Fail::NameConstraint);
    }
    None
}

/// One certificate's names against one authority's `NameConstraints`
/// value (`nc`, the extension's OCTET STRING contents).
fn cert_within(der: &[u8], exts: &CertExts, nc: &[u8], budget: &mut Budget) -> Option<Fail> {
    if nc.first() != Some(&TAG_SEQUENCE) {
        return Some(Fail::MalformedConstraint);
    }
    let Some((c_start, c_len, c_total)) = der_tlv(nc, 0) else {
        return Some(Fail::MalformedConstraint);
    };
    if c_total != nc.len() {
        return Some(Fail::MalformedConstraint);
    }
    let body = &nc[c_start..c_start + c_len];
    let mut permitted: &[u8] = &[];
    let mut excluded: &[u8] = &[];
    let mut has_permitted = false;
    let mut has_excluded = false;
    let mut pos = 0usize;
    for (tag, slot, seen) in [
        (NC_PERMITTED, &mut permitted, &mut has_permitted),
        (NC_EXCLUDED, &mut excluded, &mut has_excluded),
    ] {
        if body.get(pos) == Some(&tag) {
            let Some((v_start, v_len, total)) = der_tlv(body, pos) else {
                return Some(Fail::MalformedConstraint);
            };
            *slot = &body[v_start..v_start + v_len];
            *seen = true;
            pos += total;
        }
    }
    if pos != body.len() {
        return Some(Fail::MalformedConstraint);
    }
    let lists = [
        (has_permitted, permitted, true),
        (has_excluded, excluded, false),
    ];
    let judge = |name: Name<'_>, budget: &mut Budget| -> Option<Fail> {
        for (present, list, is_permitted) in lists {
            if present {
                if let Some(f) = name_against(name, list, is_permitted, budget) {
                    return Some(f);
                }
            }
        }
        None
    };
    if let Some((start, len)) = exts.san {
        if der.get(start) != Some(&TAG_SEQUENCE) {
            return Some(Fail::Malformed);
        }
        let Some((s_start, s_len, s_total)) = der_tlv(der, start) else {
            return Some(Fail::Malformed);
        };
        if s_total != len {
            return Some(Fail::Malformed);
        }
        let mut p = s_start;
        while p < s_start + s_len {
            let Some((name, total)) = general_name(der, p) else {
                return Some(Fail::Malformed);
            };
            if let Name::Ip(a) = name {
                if a.len() != 4 && a.len() != 16 {
                    return Some(Fail::Malformed);
                }
            }
            if let Some(f) = judge(name, budget) {
                return Some(f);
            }
            p += total;
        }
    }
    judge(Name::Directory, budget)
}

/// The expected name a VERIFY carries, parsed: a DNS reference or an
/// address.
#[derive(Clone, Copy)]
enum Expected<'a> {
    Dns(&'a [u8]),
    V4([u8; 4]),
    V6([u8; 16]),
}

/// Read the expected name: an IPv4 or IPv6 literal, else a DNS reference
/// identifier. `None` for a name that is neither.
fn expected_name(name: &[u8]) -> Option<Expected<'_>> {
    if let Some(v4) = parse_v4(name) {
        return Some(Expected::V4(v4));
    }
    if let Some(v6) = parse_v6(name) {
        return Some(Expected::V6(v6));
    }
    dns_id_valid(name, IdRole::Reference, false).then_some(Expected::Dns(name))
}

/// A dotted-quad IPv4 literal, each part a decimal of at most three digits
/// without a leading zero.
fn parse_v4(s: &[u8]) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut part = 0usize;
    let mut value: u32 = 0;
    let mut digits = 0usize;
    let mut i = 0usize;
    while i <= s.len() {
        if i == s.len() || s[i] == b'.' {
            if digits == 0 || part > 3 {
                return None;
            }
            out[part] = value as u8;
            part += 1;
            value = 0;
            digits = 0;
        } else if s[i].is_ascii_digit() {
            if digits > 0 && value == 0 {
                return None;
            }
            value = value * 10 + u32::from(s[i] - b'0');
            digits += 1;
            if value > 255 || digits > 3 {
                return None;
            }
        } else {
            return None;
        }
        i += 1;
    }
    (part == 4).then_some(out)
}

fn hex_value(c: u8) -> Option<u16> {
    match c {
        b'0'..=b'9' => Some(u16::from(c - b'0')),
        b'a'..=b'f' => Some(u16::from(c - b'a' + 10)),
        b'A'..=b'F' => Some(u16::from(c - b'A' + 10)),
        _ => None,
    }
}

/// An IPv6 literal (RFC 4291 §2.2): eight groups, one `::` run of zeros,
/// and an IPv4 tail in the last 32 bits.
fn parse_v6(s: &[u8]) -> Option<[u8; 16]> {
    if s.len() < 2 || s.len() > 45 {
        return None;
    }
    let mut groups = [0u16; 8];
    let mut n = 0usize;
    let mut gap: Option<usize> = None;
    let mut i = 0usize;
    if s.starts_with(b"::") {
        gap = Some(0);
        i = 2;
        if i == s.len() {
            return Some([0u8; 16]);
        }
    } else if s[0] == b':' {
        return None;
    }
    while i < s.len() {
        // An IPv4 tail: this group, up to the next ':', holds a dot, and is
        // the last.
        let mut group_end = i;
        while group_end < s.len() && s[group_end] != b':' {
            group_end += 1;
        }
        if has_byte(&s[i..group_end], b'.') {
            if group_end != s.len() {
                return None;
            }
            let v4 = parse_v4(&s[i..])?;
            if n > 6 {
                return None;
            }
            groups[n] = u16::from_be_bytes([v4[0], v4[1]]);
            groups[n + 1] = u16::from_be_bytes([v4[2], v4[3]]);
            n += 2;
            break;
        }
        let mut v: u16 = 0;
        let mut digits = 0usize;
        while i < s.len() && s[i] != b':' {
            let d = hex_value(s[i])?;
            digits += 1;
            if digits > 4 {
                return None;
            }
            v = (v << 4) | d;
            i += 1;
        }
        if digits == 0 || n >= 8 {
            return None;
        }
        groups[n] = v;
        n += 1;
        if i == s.len() {
            break;
        }
        // At a ':'.
        i += 1;
        if i == s.len() {
            return None;
        }
        if s[i] == b':' {
            if gap.is_some() {
                return None;
            }
            gap = Some(n);
            i += 1;
            if i == s.len() {
                break;
            }
        }
    }
    let mut out = [0u16; 8];
    match gap {
        Some(at) => {
            if n >= 8 {
                return None;
            }
            let tail = n - at;
            out[..at].copy_from_slice(&groups[..at]);
            out[8 - tail..].copy_from_slice(&groups[at..n]);
        }
        None => {
            if n != 8 {
                return None;
            }
            out = groups;
        }
    }
    let mut bytes = [0u8; 16];
    let mut k = 0;
    while k < 8 {
        let b = out[k].to_be_bytes();
        bytes[2 * k] = b[0];
        bytes[2 * k + 1] = b[1];
        k += 1;
    }
    Some(bytes)
}

/// Whether the leaf names `expected`: a dNSName SAN matching a DNS
/// reference, or an iPAddress SAN equal to an address. The subject's common
/// name is never read. `Err` when the SAN does not parse.
fn leaf_names(der: &[u8], exts: &CertExts, expected: Expected<'_>) -> Result<bool, Fail> {
    let Some((start, len)) = exts.san else {
        return Ok(false);
    };
    if der.get(start) != Some(&TAG_SEQUENCE) {
        return Err(Fail::Malformed);
    }
    let Some((s_start, s_len, s_total)) = der_tlv(der, start) else {
        return Err(Fail::Malformed);
    };
    if s_total != len {
        return Err(Fail::Malformed);
    }
    let mut p = s_start;
    while p < s_start + s_len {
        let Some((name, total)) = general_name(der, p) else {
            return Err(Fail::Malformed);
        };
        let hit = match (name, expected) {
            (Name::Dns(n), Expected::Dns(r)) => dns_matches(n, IdRole::Reference, r) == Ok(true),
            (Name::Ip(n), Expected::V4(a)) => n == a.as_slice(),
            (Name::Ip(n), Expected::V6(a)) => n == a.as_slice(),
            _ => false,
        };
        if hit {
            return Ok(true);
        }
        p += total;
    }
    Ok(false)
}
