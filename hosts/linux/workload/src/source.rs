//! A CREATE's host-process source and options, parsed: what the provider
//! realises ([`crate::sandbox::Spec`]).

use fluxor_abi::contracts::workload as wl;
use fluxor_abi::platform::linux::host_process as hp;

use crate::plan::{ProcessParams, VolumeBind};

/// Options entries this provider realizes. `mount`/`bind` is a volume
/// (`wl::volume`): the value is `<host path>\0<path in the workload>\0<ro:
/// 1|0>`, mounted into the rootfs before the pivot. `env`/`var` (`wl::env`)
/// is one `NAME=VALUE` of the process's environment, over the source's own.
fn honors_option(ns: &[u8], key: &[u8]) -> bool {
    (ns == wl::volume::NS && key == wl::volume::KEY) || (ns == wl::env::NS && key == wl::env::KEY)
}

/// The options directory `OPTIONS` lists: what this provider realizes.
pub const OPTIONS: &[(&[u8], &[&[u8]])] = &[
    (wl::volume::NS, &[wl::volume::KEY]),
    (wl::env::NS, &[wl::env::KEY]),
];

/// Put the CREATE's `env`/`var` entries into a process's environment, in
/// order, each replacing any entry of its name. `INVALID` for an entry with
/// no name or one that is not UTF-8.
pub(crate) fn apply_env_options(
    opts: &[u8],
    env: &mut std::vec::Vec<std::string::String>,
) -> Result<(), i32> {
    use fluxor_abi::answer;
    for o in wl::opt::iter(opts) {
        let o = o.map_err(|()| answer::INVALID)?;
        if o.ns != wl::env::NS || o.key != wl::env::KEY {
            continue;
        }
        let entry = core::str::from_utf8(o.val).map_err(|_| answer::INVALID)?;
        let Some(eq) = entry.find('=').filter(|&eq| eq > 0) else {
            return Err(answer::INVALID);
        };
        let prefix = &entry[..=eq];
        env.retain(|e| !e.starts_with(prefix));
        env.push(entry.into());
    }
    Ok(())
}

/// A `mount`/`bind` value: `<src>\0<dst>[\0<ro>]`, `ro` `1` (read-only) or
/// `0`. Anything else — another `ro` spelling, a fourth part — is malformed,
/// never read as writable.
fn parse_bind(val: &[u8]) -> Option<VolumeBind> {
    let mut parts = val.split(|b| *b == 0);
    let src = core::str::from_utf8(parts.next()?).ok()?;
    let dst = core::str::from_utf8(parts.next()?).ok()?;
    let ro = match parts.next() {
        None | Some(b"0") => false,
        Some(b"1") => true,
        Some(_) => return None,
    };
    if src.is_empty() || dst.is_empty() || parts.next().is_some() {
        return None;
    }
    Some(VolumeBind {
        src: src.into(),
        dst: dst.into(),
        ro,
    })
}
/// Validate the TLV options envelope. Advisory entries a backend does not
/// understand are ignored; a REQUIRED entry it does not advertise fails
/// admission. Returns `Ok(())` or a negative answer.
pub(crate) fn validate_options(
    opts: &[u8],
    binds: &mut std::vec::Vec<VolumeBind>,
) -> Result<(), i32> {
    use fluxor_abi::answer;
    for o in wl::opt::iter(opts) {
        let o = o.map_err(|()| answer::INVALID)?;
        if o.ns == wl::volume::NS && o.key == wl::volume::KEY {
            match parse_bind(o.val) {
                Some(b) => binds.push(b),
                None => return Err(answer::INVALID),
            }
        }
        // Fail-closed: a required entry the backend cannot honor blocks admission.
        if o.required() && !honors_option(o.ns, o.key) {
            return Err(answer::UNKNOWN_OP);
        }
    }
    Ok(())
}

/// The host-process source section (`SOURCE_HOST_PROCESS`), little-endian,
/// every part length-prefixed and present, in this order:
/// ```text
///   [flags:u8]                         SRC_ISOLATED | SRC_ROOT_READ_ONLY |
///                                      SRC_CAP_ADD | SRC_NO_SYSCALL_FILTER |
///                                      SRC_OWN_NETWORK | SRC_NET
///   [rootfs_len:u16][rootfs]           the root to pivot into; empty = none
///   [argv_len:u16][argv]               NUL-separated tokens, at least one
///   [env_len:u16][env]                 NUL-separated `NAME=VALUE` — the WHOLE
///                                      environment; empty = none at all
///   [cwd_len:u16][cwd]                 absolute; empty = `/`
///   [user_len:u16][user]               `uid[:gid]` | `name[:group]`; empty =
///                                      the runtime's own identity
///   [groups_len:u16][groups_flags:u8][gid:u32 × n]
///                                      groups_len = 1 + 4n; GROUPS_STRICT
///   [cap_add_len:u16 = 8][cap_add:u64] with SRC_CAP_ADD only: capabilities
///                                      granted beyond the defaults
///   [net_len:u16][net]                 with SRC_NET only: the network
///                                      declarations ([`crate::netdecl`])
/// ```
/// Nothing may follow the last part. A read-only root without isolation is
/// INVALID (there is no mount namespace of its own to make read-only), so are
/// network declarations without a network of its own, and so is any flag bit this provider does not define. The rules for each part
/// are the plan's ([`crate::plan`]).
pub struct HostSource<'a> {
    pub isolate: bool,
    /// A network namespace of its own (`SRC_OWN_NETWORK`).
    pub own_network: bool,
    /// Its network declarations (`SRC_NET`); empty without them.
    pub net: crate::netdecl::NetDecls,
    pub rootfs: Option<&'a str>,
    pub argv: std::vec::Vec<&'a str>,
    pub process: ProcessParams,
}

/// Parse a host-process source section; INVALID for anything malformed —
/// a part that overruns, bytes past the last part, text that is not UTF-8,
/// a groups part that is not `1 + 4n` long, an undefined flag bit, or no
/// argv.
pub fn parse_host_source(src: &[u8]) -> Result<HostSource<'_>, i32> {
    fn text(b: &[u8]) -> Result<&str, i32> {
        core::str::from_utf8(b).map_err(|_| fluxor_abi::answer::INVALID)
    }
    use fluxor_abi::answer;
    let mut p = 1usize;
    let flags = *src.first().ok_or(answer::INVALID)?;
    if flags
        & !(hp::SRC_ISOLATED
            | hp::SRC_ROOT_READ_ONLY
            | hp::SRC_CAP_ADD
            | hp::SRC_NO_SYSCALL_FILTER
            | hp::SRC_OWN_NETWORK
            | hp::SRC_NET)
        != 0
    {
        return Err(answer::INVALID);
    }
    let isolate = flags & hp::SRC_ISOLATED != 0;
    let root_read_only = flags & hp::SRC_ROOT_READ_ONLY != 0;
    let own_network = flags & hp::SRC_OWN_NETWORK != 0;
    let declares_net = flags & hp::SRC_NET != 0;
    if ((root_read_only || own_network) && !isolate) || (declares_net && !own_network) {
        return Err(answer::INVALID);
    }
    let mut part = || -> Result<&[u8], i32> {
        let n = src
            .get(p..p + 2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]) as usize)
            .ok_or(answer::INVALID)?;
        let v = src.get(p + 2..p + 2 + n).ok_or(answer::INVALID)?;
        p += 2 + n;
        Ok(v)
    };
    let rootfs = part()?;
    let argv = part()?;
    let env = part()?;
    let cwd = part()?;
    let user = part()?;
    let groups = part()?;
    let cap_add = if flags & hp::SRC_CAP_ADD != 0 {
        let b: [u8; 8] = part()?.try_into().map_err(|_| answer::INVALID)?;
        u64::from_le_bytes(b)
    } else {
        0
    };
    let net = if declares_net {
        crate::netdecl::parse(part()?)?
    } else {
        crate::netdecl::NetDecls::default()
    };
    if p != src.len() {
        return Err(answer::INVALID);
    }
    let Some((&gflags, gids)) = groups.split_first() else {
        return Err(answer::INVALID);
    };
    if gflags & !hp::GROUPS_STRICT != 0 || gids.len() % 4 != 0 {
        return Err(answer::INVALID);
    }
    let rootfs = Some(text(rootfs)?).filter(|r| !r.is_empty());
    let mut args = std::vec::Vec::new();
    for tok in argv.split(|b| *b == 0).filter(|t| !t.is_empty()) {
        args.push(text(tok)?);
    }
    if args.is_empty() {
        return Err(answer::INVALID);
    }
    let mut vars = std::vec::Vec::new();
    for e in env.split(|b| *b == 0).filter(|t| !t.is_empty()) {
        vars.push(text(e)?.to_string());
    }
    Ok(HostSource {
        isolate,
        own_network,
        net,
        rootfs,
        argv: args,
        process: ProcessParams {
            env: vars,
            cwd: text(cwd)?.to_string(),
            user: text(user)?.to_string(),
            groups: gids
                .chunks_exact(4)
                .map(|g| u32::from_le_bytes([g[0], g[1], g[2], g[3]]))
                .collect(),
            groups_strict: gflags & hp::GROUPS_STRICT != 0,
            root_read_only,
            cap_add,
            no_syscall_filter: flags & hp::SRC_NO_SYSCALL_FILTER != 0,
            hardened: false,
        },
    })
}

/// The postures this provider realizes: `SHARED` (a null sandbox, when the
/// policy allows one), `ISOLATED` (namespaces of its own, in a user
/// namespace of its own) and `HARDENED` (`ISOLATED` with the confinement
/// whole), the last only where the system-call filter is.
pub fn honors_posture(posture: u8) -> bool {
    match posture {
        wl::POSTURE_SHARED | wl::POSTURE_ISOLATED => true,
        wl::POSTURE_HARDENED => fluxor_host_lane::confine::filter_available(),
        _ => false,
    }
}

/// The CREATE spec `buf`, parsed: its header and what to realise.
/// `INVALID` for anything malformed, `UNKNOWN_OP` for a source kind, posture or
/// required option this provider does not realise.
pub fn spec_of(buf: &[u8]) -> Result<(wl::CreateHeader, crate::sandbox::Spec), i32> {
    use fluxor_abi::answer;
    let Some((h, src_range, opt_range)) = wl::CreateHeader::parse(buf) else {
        return Err(answer::INVALID);
    };
    if !matches!(h.storage, wl::STORAGE_OWN_ROOT | wl::STORAGE_NONE) {
        return Err(answer::INVALID);
    }
    if h.source_kind != hp::SOURCE_HOST_PROCESS || !honors_posture(h.posture) {
        return Err(answer::UNKNOWN_OP);
    }
    let mut binds = Vec::new();
    validate_options(&buf[opt_range.clone()], &mut binds)?;
    let src = parse_host_source(&buf[src_range])?;
    let mut process = src.process;
    apply_env_options(&buf[opt_range], &mut process.env)?;
    // The posture is the isolation: namespaces of its own at ISOLATED and
    // above, none at SHARED, and the source's flag must say the same. A
    // hardened workload takes no addition and no opt-out.
    if src.isolate != (h.posture >= wl::POSTURE_ISOLATED) {
        return Err(answer::INVALID);
    }
    if h.posture == wl::POSTURE_HARDENED {
        if process.cap_add != 0 || process.no_syscall_filter {
            return Err(answer::INVALID);
        }
        process.hardened = true;
    }
    let spec = crate::sandbox::Spec {
        argv: src.argv.iter().map(|a| (*a).to_string()).collect(),
        rootfs: src.rootfs.map(str::to_string),
        isolate: src.isolate,
        own_network: src.own_network,
        net: src.net,
        binds,
        process,
        envelope: crate::plan::ResourceEnvelope {
            compute_milli: h.compute_milli,
            memory_bytes: h.memory_bytes,
            max_tasks: h.max_tasks,
        },
    };
    Ok((h, spec))
}

#[cfg(test)]
mod tests {
    use super::*;
    use fluxor_abi::answer;

    /// A source with `flags`, argv `/bin/true`, every other part empty, and
    /// `net` as the net part when given.
    fn source(flags: u8, net: Option<&[u8]>) -> Vec<u8> {
        let mut s = vec![flags];
        let mut part = |b: &[u8]| {
            s.extend_from_slice(&(b.len() as u16).to_le_bytes());
            s.extend_from_slice(b);
        };
        part(b"");
        part(b"/bin/true");
        part(b"");
        part(b"");
        part(b"");
        part(&[0]);
        if let Some(n) = net {
            part(n);
        }
        s
    }

    /// One TUN device, `tun0`.
    const ONE_TUN: &[u8] = &[
        1,
        hp::net::INTERFACE,
        13,
        hp::net::TUN,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        4,
        b't',
        b'u',
        b'n',
        b'0',
    ];

    #[test]
    fn network_declarations_need_a_network_of_its_own() {
        let own = hp::SRC_ISOLATED | hp::SRC_OWN_NETWORK;
        let declared = source(own | hp::SRC_NET, Some(ONE_TUN));
        let s = parse_host_source(&declared).unwrap();
        assert_eq!(s.net.interfaces.len(), 1);
        let plain = source(own, None);
        assert!(parse_host_source(&plain).unwrap().net.is_empty());
        // Declarations without a network of its own, the flag without its
        // part, and a malformed part.
        for bad in [
            source(hp::SRC_ISOLATED | hp::SRC_NET, Some(ONE_TUN)),
            source(own | hp::SRC_NET, None),
            source(own | hp::SRC_NET, Some(&[1, hp::net::INTERFACE, 0])),
            source(own, Some(ONE_TUN)),
        ] {
            assert_eq!(parse_host_source(&bad).err(), Some(answer::INVALID));
        }
    }
}
