// =============================================================================
// Modules a host provider realises
// =============================================================================

/// The `(tag, value)` entries of a packed params TLV
/// (`[0xFE][0x01][len u16][tag len value …][0xFF][0x00]`).
fn packed_params(tlv: &[u8]) -> Vec<(u8, &[u8])> {
    let mut out = Vec::new();
    let mut pos = 4;
    while pos + 2 <= tlv.len() && tlv[pos] != 0xFF {
        let len = tlv[pos + 1] as usize;
        let Some(v) = tlv.get(pos + 2..pos + 2 + len) else {
            break;
        };
        out.push((tlv[pos], v));
        pos += 2 + len;
    }
    out
}

/// An instance's integer param `name`: its packed value, else the
/// manifest's default.
fn packed_u32(tlv: &[u8], manifest: &Manifest, name: &str) -> u32 {
    let Some(p) = manifest.params.iter().find(|p| p.name == name) else {
        return 0;
    };
    packed_params(tlv)
        .into_iter()
        .find(|&(t, _)| t == p.tag)
        .map_or(p.default_num, |(_, v)| {
            let mut b = [0u8; 4];
            let n = v.len().min(4);
            b[..n].copy_from_slice(&v[..n]);
            u32::from_le_bytes(b)
        })
}

/// An instance's param `name` as the provider's argument states it: a
/// number in decimal, a string as it is, an enum by its value's name; the
/// manifest's default when the instance packs none.
fn packed_word(tlv: &[u8], manifest: &Manifest, name: &str) -> Result<String> {
    use crate::manifest::ManifestParamType as T;
    let p = manifest
        .params
        .iter()
        .find(|p| p.name == name)
        .ok_or_else(|| {
            Error::Config(format!(
                "`[host_provider] args` names `{name}`, which is no param of the module"
            ))
        })?;
    let packed = packed_params(tlv)
        .into_iter()
        .find(|&(t, _)| t == p.tag)
        .map(|(_, v)| v);
    Ok(match p.ptype {
        T::U8 | T::U16 | T::U32 => packed_u32(tlv, manifest, name).to_string(),
        T::Str => packed.map_or_else(
            || p.default_str.clone(),
            |v| String::from_utf8_lossy(v).into_owned(),
        ),
        T::Enum => match packed.and_then(|v| v.first().copied()) {
            Some(raw) => p
                .enum_values
                .iter()
                .find(|(_, val)| *val == raw)
                .map(|(n, _)| n.clone())
                .ok_or_else(|| {
                    Error::Config(format!("param `{name}` packs {raw}, none of its values"))
                })?,
            None => p.default_str.clone(),
        },
    })
}

/// The graph's wired edges, `(from, to, to_port, from_port_index,
/// to_port_index)` by node index, and for each whether it is one of the
/// node's lanes.
#[derive(Clone, Copy)]
struct Wiring<'a> {
    edges: &'a [(u16, u16, u8, u8, u8)],
    is_lane: &'a [bool],
}

/// One link the wiring makes: the output of a host provider's module that
/// its `[host_provider] links` names, and the input of another's it leads to.
struct ProviderLink {
    from: u16,
    output: String,
    to: u16,
    /// The input's port index.
    at: u8,
    input: String,
}

/// What each module's host provider is told of the providers it is linked
/// to, by module index: the port of its own module the link stands beside
/// and the instance at the other end. The outputs it links come first, in
/// the order its `[host_provider] links` names them, then the inputs other
/// providers link to it, in port order. Empty for a module with no link.
///
/// The host links two providers by these pairs alone, so each names one
/// module at the other end and is found again from there: an output of
/// `links` leads straight to one input of one other module a host provider
/// realises, nothing else feeds that input, and two modules share one link
/// at most. The composer refuses every other wiring of such an output. One
/// the graph leaves unwired makes no link.
fn provider_peers(
    names: &[String],
    types: &[String],
    manifests: &HashMap<String, Manifest>,
    edges: &[(u16, u16, u8, u8, u8)],
) -> Result<Vec<Vec<(String, String)>>> {
    use fluxor_contracts::host_lane::link::PEERS_MAX;
    let name_of = |m: u16| names.get(usize::from(m)).map_or("?", String::as_str);
    let manifest_of = |m: u16| manifests.get(name_of(m));
    let port_of = |m: u16, direction: u8, index: u8| {
        manifest_of(m)
            .and_then(|mf| mf.find_port_spec(direction, index))
            .and_then(|s| s.name.clone())
            .unwrap_or_else(|| index.to_string())
    };
    let input_of = |e: &(u16, u16, u8, u8, u8)| port_of(e.1, if e.2 == 1 { 2 } else { 0 }, e.4);
    let mut links: Vec<ProviderLink> = Vec::new();
    for (m, name) in (0u16..).zip(names) {
        let Some(manifest) = manifests.get(name) else {
            continue;
        };
        for output in manifest.host_provider.iter().flat_map(|hp| &hp.links) {
            let refuse = |what: String| {
                Error::Config(format!(
                    "module '{name}': output `{output}` {what}; its host provider is linked to \
                     the one it leads to, so it leads straight to one input of one other module \
                     a host provider realises"
                ))
            };
            let Some((1, index, _)) = manifest.find_port_by_name(output) else {
                return Err(Error::Config(format!(
                    "module '{name}': `[host_provider] links` names `{output}`, which is no \
                     output of it"
                )));
            };
            let ends: Vec<_> = edges.iter().filter(|e| e.0 == m && e.3 == index).collect();
            let e = match ends.as_slice() {
                [] => continue,
                [e] => *e,
                many => {
                    let to: Vec<String> = many
                        .iter()
                        .map(|e| format!("`{}.{}`", name_of(e.1), input_of(e)))
                        .collect();
                    return Err(refuse(format!("leads to {}", to.join(" and "))));
                }
            };
            let (to, input) = (e.1, input_of(e));
            let peer = name_of(to);
            if to == m {
                return Err(refuse(format!("leads back to its own `{input}`")));
            }
            if manifest_of(to).is_none_or(|mf| mf.host_provider.is_none()) {
                return Err(refuse(format!(
                    "leads to '{peer}' (`{}`), which no host provider realises",
                    types.get(usize::from(to)).map_or("?", String::as_str)
                )));
            }
            let feeds: Vec<String> = edges
                .iter()
                .filter(|o| (o.1, o.2, o.4) == (e.1, e.2, e.4))
                .map(|o| format!("`{}.{}`", name_of(o.0), port_of(o.0, 1, o.3)))
                .collect();
            if feeds.len() > 1 {
                return Err(refuse(format!(
                    "leads to `{peer}.{input}`, which {} feed together",
                    feeds.join(" and ")
                )));
            }
            if links
                .iter()
                .any(|l| (l.from, l.to) == (m, to) || (l.from, l.to) == (to, m))
            {
                return Err(refuse(format!(
                    "is a second link between '{name}' and '{peer}'"
                )));
            }
            if let Some(n) = [name.as_str(), peer, output.as_str(), input.as_str()]
                .into_iter()
                .find(|n| n.contains([':', ',']))
            {
                return Err(refuse(format!(
                    "leads to `{peer}.{input}`, and `{n}` holds a `:` or a `,`, which part the \
                     names a host provider is told"
                )));
            }
            links.push(ProviderLink {
                from: m,
                output: output.clone(),
                to,
                at: e.4,
                input,
            });
        }
    }
    let mut peers: Vec<Vec<(String, String)>> = vec![Vec::new(); names.len()];
    for l in &links {
        peers[usize::from(l.from)].push((l.output.clone(), name_of(l.to).to_string()));
    }
    links.sort_by_key(|l| (l.to, l.at));
    for l in &links {
        peers[usize::from(l.to)].push((l.input.clone(), name_of(l.from).to_string()));
    }
    if let Some((name, p)) = names.iter().zip(&peers).find(|(_, p)| p.len() > PEERS_MAX) {
        return Err(Error::Config(format!(
            "module '{name}': the wiring links its host provider to {} others, and one has at \
             most {PEERS_MAX} links",
            p.len()
        )));
    }
    Ok(peers)
}

/// Realise every instance of a module a host provider realises
/// (`[host_provider]`): the instance keeps its own name hash, ports and edge
/// indices; its entry is flagged [`ModuleEntry::host_provider`] and its params
/// become the kernel's reserved tags plus the implementation record
/// (`fluxor_contracts::host_provider`), one extended entry after the basic
/// section. Every edge into or out of it that is not one of its lanes
/// ([`assign_node_lanes`], marked in `is_lane`) must land on a port one of
/// the `[host_provider] channels` carries: a port no channel carries cannot be
/// wired, and for a lane target that is socket traffic, which reaches it over
/// lanes.
///
/// The provider's argument states the params `[host_provider] args` names,
/// the contracts it serves — those of its manifest no other module of the
/// graph provides ([`host_provider_serves`]) — when it serves any, the
/// ports the graph wired (`wired`), when it wired any, and, when the wiring
/// links it to another host provider ([`provider_peers`]), its own instance
/// name and its peers (`instance`, `peers`). Its lanes, the graph's
/// and its workloads', are reached by the module's own name hash, as many as
/// its `[lanes]` param says. The graph's validators have already run against
/// the module's own manifest. A target whose platform runs no host provider
/// (`[target] host_providers`) refuses the instance.
fn realize_host_providers(
    entries: &mut [ModuleEntry],
    names: &[String],
    types: &[String],
    manifests: &HashMap<String, Manifest>,
    wiring: &Wiring<'_>,
    target: (&str, bool),
    r: &ModuleResolver,
) -> Result<()> {
    let Wiring { edges, is_lane } = *wiring;
    use fluxor_contracts::host_provider::{self as record, NO_PORT};
    let peers = provider_peers(names, types, manifests, edges)?;
    for m in 0..entries.len() {
        let Some(manifest) = names.get(m).and_then(|n| manifests.get(n)) else {
            continue;
        };
        let Some(hp) = &manifest.host_provider else {
            continue;
        };
        let name = &names[m];
        let (target_name, host_providers) = target;
        if !host_providers {
            return Err(Error::Config(format!(
                "module '{name}': a host provider realises `{}`, and target `{target_name}` runs \
                 none (its descriptor states no `[target] host_providers`)",
                types[m]
            )));
        }
        let port = |p: &Option<String>, want: u8| {
            p.as_deref()
                .and_then(|p| manifest.find_port_by_name(p))
                .filter(|&(dir, _, _)| (dir == 0) == (want == 0))
                .map(|(_, i, _)| i)
        };
        // Per channel: the input port index it carries, the output's.
        let mut carried: Vec<(Option<u8>, Option<u8>)> = Vec::new();
        for (k, c) in hp.channels.iter().enumerate() {
            let input = port(&c.input, 0);
            let output = port(&c.output, 1);
            if (c.input.is_some() && input.is_none()) || (c.output.is_some() && output.is_none()) {
                return Err(Error::Config(format!(
                    "module '{name}': `[host_provider] channels` entry {k} names a port it does \
                     not have"
                )));
            }
            carried.push((input, output));
        }
        let lanes = manifest.lanes.as_ref().map_or(Ok(0), |l| {
            let n = packed_u32(&entries[m].params, manifest, &l.param);
            u8::try_from(n).map_err(|_| {
                Error::Config(format!(
                    "module '{name}': `{}` = {n} lanes, and a host provider carries at most {}",
                    l.param,
                    u8::MAX
                ))
            })
        })?;
        let me = m as u16;
        let uncarried = |what: &str, p: u8| {
            let dir = if what == "input" { 0 } else { 1 };
            let port = manifest
                .find_port_spec(dir, p)
                .and_then(|s| s.name.clone())
                .unwrap_or_else(|| p.to_string());
            if manifest.lanes.is_some() {
                Error::Config(format!(
                    "module '{name}': {what} port `{port}` is not one its host provider's \
                     channels carry: socket traffic reaches it over lanes \
                     (`{name}.{LANE_COMMANDS_PORT}`, `{name}.{LANE_EVENTS_PORT}`)"
                ))
            } else {
                Error::Config(format!(
                    "module '{name}': {what} port `{port}` is not one its host provider's \
                     channels carry"
                ))
            }
        };
        let mut wired: Vec<String> = Vec::new();
        let mut note = |dir: u8, p: u8| {
            if let Some(n) = manifest.find_port_spec(dir, p).and_then(|s| s.name.clone()) {
                if !wired.contains(&n) {
                    wired.push(n);
                }
            }
        };
        for (i, e) in edges.iter().enumerate() {
            if is_lane.get(i).copied().unwrap_or(false) {
                continue;
            }
            if e.1 == me {
                if e.2 != 0 || !carried.iter().any(|c| c.0 == Some(e.4)) {
                    return Err(uncarried("input", e.4));
                }
                note(0, e.4);
            }
            if e.0 == me {
                if !carried.iter().any(|c| c.1 == Some(e.3)) {
                    return Err(uncarried("output", e.3));
                }
                note(1, e.3);
            }
        }
        check_provider_args(name, hp)?;
        let tlv = &entries[m].params;
        // A host-provider module's params reach its provider as words of its
        // argument, written here: a value the node binds at run time
        // (`${env:…}`) would reach it unbound.
        let mut binds = false;
        fluxor_contracts::params_tlv::walk_declared(tlv, |tag, _| {
            binds |= tag == fluxor_contracts::graph::env_bind::BIND_TAG;
        });
        if binds {
            return Err(Error::Config(format!(
                "module '{name}': a param bound from the node's environment (`${{env:…}}`): a \
                 host provider's argument is written when the graph is composed; state the \
                 value"
            )));
        }
        // The module the provider realises, first: a provider that serves
        // several manifests is told which this one is.
        let mut words: Vec<(String, String)> = vec![(
            fluxor_contracts::provider_args::MODULE.into(),
            types[m].clone(),
        )];
        for a in &hp.args {
            words.push((a.clone(), packed_word(tlv, manifest, a)?));
        }
        // What it serves of the graph's contracts: none another module of
        // the graph provides.
        let serves = host_provider_serves(name, names, manifests);
        if !hp.serves.is_empty() {
            words.push(("serves".into(), serves.join(",")));
        }
        if !wired.is_empty() {
            words.push(("wired".into(), wired.join(",")));
        }
        if !peers[m].is_empty() {
            use fluxor_contracts::provider_args::{INSTANCE, PEERS};
            let told: Vec<String> = peers[m]
                .iter()
                .map(|(port, instance)| format!("{port}:{instance}"))
                .collect();
            words.push((INSTANCE.into(), name.clone()));
            words.push((PEERS.into(), told.join(",")));
        }
        let args = fluxor_contracts::provider_args::encode(
            words.iter().map(|(k, v)| (k.as_str(), v.as_str())),
        );
        let serves: Vec<u16> = serves
            .iter()
            .map(|c| {
                fluxor_abi::registry::contract_id(c).ok_or_else(|| {
                    Error::Config(format!(
                        "module '{name}': its host provider serves `{c}`, which is no registry \
                         contract"
                    ))
                })
            })
            .collect::<Result<_>>()?;
        let channels: Vec<(&str, u8, u8)> = hp
            .channels
            .iter()
            .zip(&carried)
            .map(|(c, &(i, o))| (c.entry.as_str(), i.unwrap_or(NO_PORT), o.unwrap_or(NO_PORT)))
            .collect();
        let overload =
            crate::manifest::HostProvider::overload_code(&hp.overload).ok_or_else(|| {
                Error::Config(format!(
                    "module '{name}': `[host_provider] overload = \"{}\"` is none the lane \
                     implements",
                    hp.overload
                ))
            })?;
        let privileges = hp.privilege_bits().map_err(|p| {
            Error::Config(format!(
                "module '{name}': its host provider names the privilege `{p}`, which is none a \
                 host grants (`network_admin`, `raw_frames`, `low_ports`, `input`, `display`, \
                 `audio`, `isolate`, `identity`)"
            ))
        })?;
        let pin = provider_pin(&hp.runtime, r.project_root())?;
        let bytes = record::encode(&record::Spec {
            runtime: &hp.runtime,
            pin,
            overload,
            lanes,
            privileges,
            serves: &serves,
            channels: &channels,
            args: &args,
        })
        .map_err(|e| {
            Error::Config(format!(
                "module '{name}': its implementation record cannot be written ({e:?})"
            ))
        })?;
        let params = record_params(tlv, &bytes);
        let len = graph::MODULE_HEAD_LEN + params.len();
        if u32::try_from(len).is_err() {
            return Err(Error::Config(format!(
                "module '{name}': its module record would be {len} bytes (its host provider's \
                 argument is {} bytes), past the {} a record carries; state fewer or shorter \
                 params",
                args.len(),
                u32::MAX
            )));
        }
        entries[m].params = params;
        entries[m].host_provider = true;
    }
    Ok(())
}

/// A host-provider module's params: the kernel's reserved tags of `tlv`
/// (level, protection, restarts: tags from
/// `params_tlv::FIRST_RESERVED_TAG`), the basic section's terminator, then
/// the implementation `record` as the one extended entry
/// `host_provider::PARAMS_TAG`.
fn record_params(tlv: &[u8], record: &[u8]) -> Vec<u8> {
    use fluxor_contracts::params_tlv::{FIRST_RESERVED_TAG, TLV_END, TLV_MAGIC, TLV_VERSION};
    let mut out = vec![TLV_MAGIC, TLV_VERSION, 0, 0];
    for (tag, value) in packed_params(tlv) {
        if tag >= FIRST_RESERVED_TAG {
            out.push(tag);
            out.push(value.len() as u8);
            out.extend_from_slice(value);
        }
    }
    out.extend_from_slice(&[TLV_END, 0x00]);
    let basic = schema::tlv_payload_len_field(out.len() - 4);
    out[2..4].copy_from_slice(&basic);
    out.push(fluxor_contracts::host_provider::PARAMS_TAG);
    out.push(0x00);
    let len = u16::try_from(record.len()).unwrap_or(u16::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(record);
    out
}

/// A host provider's argument states params by name beside words of the
/// composer's and the runtime's own (`provider_args::RESERVED`): a param of
/// one of those names would be read as the other, so it is refused.
fn check_provider_args(name: &str, hp: &crate::manifest::HostProvider) -> Result<()> {
    if let Some(a) = hp
        .args
        .iter()
        .find(|a| fluxor_contracts::provider_args::RESERVED.contains(&a.as_str()))
    {
        return Err(Error::Config(format!(
            "module '{name}': `[host_provider] args` names `{a}`, a word the composer or the \
             runtime writes of its own; rename the param"
        )));
    }
    Ok(())
}

thread_local! {
    /// Whether the image being composed is a check ([`compose_as_check`]).
    static COMPOSING_CHECK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Whether this check has said it binds no provider.
    static CHECK_NOTED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// The runtime the image being composed runs on, when the composition
    /// names it ([`compose_on_runtime`]).
    static RUNTIME: std::cell::RefCell<Option<std::path::PathBuf>> = const { std::cell::RefCell::new(None) };
    /// The host triple of the node the image being composed is for: its
    /// target's `rust_target` ([`for_target`]); `None` when the graph names
    /// no target.
    static TRIPLE: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
    /// The runtime binary that target's graphs run on, as this project
    /// builds it (`project::process_runtime`); `None` for a target with none.
    static TARGET_RUNTIME: std::cell::RefCell<Option<std::path::PathBuf>> = const { std::cell::RefCell::new(None) };
}

/// Run `f`, whose compositions are for a node of `target` (the graph's, as
/// the composer resolved it): the host providers its image pins are the ones
/// built for that target's triple.
pub(crate) fn for_target<R>(target: Option<&str>, project_root: &Path, f: impl FnOnce() -> R) -> R {
    let desc = target.and_then(|t| crate::target::load_target(t, project_root).ok());
    let runtime = desc
        .as_ref()
        .and_then(|d| crate::project::process_runtime(project_root, d).ok());
    let triple = desc.and_then(|d| d.build.map(|b| b.rust_target));
    let outer = TRIPLE.with(|t| t.replace(triple));
    let outer_runtime = TARGET_RUNTIME.with(|t| t.replace(runtime));
    let r = f();
    TRIPLE.with(|t| t.replace(outer));
    TARGET_RUNTIME.with(|t| t.replace(outer_runtime));
    r
}

/// Run `f`, whose compositions are checks: each composes its graph as a run
/// would, every refusal included, but binds no host provider binary, since
/// its image is kept nowhere and the node that runs the graph composes its
/// own. The implementation record of a check image pins no binary, so no
/// host starts its provider.
pub(crate) fn compose_as_check<R>(f: impl FnOnce() -> R) -> R {
    composing(true, None, f)
}

/// Run `f`, whose compositions are images to run on this node, inside a
/// check too: a build step runs the image it composes.
pub(crate) fn compose_to_run<R>(f: impl FnOnce() -> R) -> R {
    composing(false, None, f)
}

/// Run `f`, whose compositions are images the process host runtime at `runtime`
/// runs: each pins the providers beside that binary, the one a launch is
/// about to run, whatever project the graph resolves to.
pub(crate) fn compose_on_runtime<R>(runtime: &Path, f: impl FnOnce() -> R) -> R {
    composing(false, Some(runtime.to_path_buf()), f)
}

fn composing<R>(check: bool, runtime: Option<std::path::PathBuf>, f: impl FnOnce() -> R) -> R {
    let outer = COMPOSING_CHECK.with(|c| c.replace(check));
    let noted = CHECK_NOTED.with(|c| c.replace(false));
    let outer_runtime = RUNTIME.with(|r| r.replace(runtime));
    let r = f();
    COMPOSING_CHECK.with(|c| c.set(outer));
    CHECK_NOTED.with(|c| c.set(noted));
    RUNTIME.with(|r| r.replace(outer_runtime));
    r
}

/// The pin a node image carries for host provider `runtime`: the SHA-256 of
/// the binary beside the runtime the image runs on, the one the composition
/// names ([`compose_on_runtime`]), else the one this project runs graphs with
/// (`project::process_runtime` of the node's target). The host refuses any
/// other binary.
///
/// Which binary that may be is the project's lock's to say. Fluxor, which
/// builds the providers (its `[project].runtimes` names them), pins what it
/// built (`make build`). Any other project pins the provider its
/// `fluxor.lock` names for the triple of the node's target ([`for_target`]), and the binary there must be the one the lock pins:
/// its digest is the one layer the lock's `content` address commits to. A
/// provider the lock does not name refuses the build, as does a binary that
/// is absent or other than the lock's (`fluxor sync` puts the pinned one
/// there): an image that pins nothing would run whatever lies beside the
/// runtime. A check ([`compose_as_check`]) pins nothing (`None`), and says
/// so once.
fn provider_pin(runtime: &str, project_root: &Path) -> Result<Option<[u8; 32]>> {
    if COMPOSING_CHECK.with(std::cell::Cell::get) {
        if !CHECK_NOTED.with(|c| c.replace(true)) {
            crate::report::out(format_args!(
                "  composed as a check: host provider `{runtime}` bound to no runtime (the node \
                 that runs the graph pins its own)"
            ));
        }
        return Ok(None);
    }
    // Runtimes are fluxor's alone (`oci_store::prepare_runtime`): only fluxor
    // builds a provider it may pin unlocked; any other project's
    // `[project].runtimes` naming one changes nothing.
    let owned = crate::project::project_identity(project_root)
        .map_err(Error::Config)?
        .is_some_and(|p| p.name == "fluxor" && p.runtimes.iter().any(|r| r == runtime));
    let triple = TRIPLE.with(|t| t.borrow().clone()).ok_or_else(|| {
        Error::Config(format!(
            "the graph names no target with a host triple, so which `{runtime}` its image pins \
             cannot be told: name the node's target (`target:`)"
        ))
    })?;
    let locked = if owned {
        None
    } else {
        let lock = crate::store_resolve::read_store_lock(project_root)
            .map_err(|e| Error::Config(e.to_string()))?
            .unwrap_or_default();
        let entry = lock
            .artifacts
            .into_iter()
            .find(|a| {
                a.kind == "runtime" && a.name == runtime && a.target.as_deref() == Some(&triple)
            })
            .ok_or_else(|| {
                Error::Config(format!(
                    "the host provider `{runtime}` is not in {}: a node image pins only the \
                     provider binary its project pins (`fluxor/run/{runtime}-{triple}`; pin it \
                     with `fluxor update` and put it in place with `fluxor sync`)",
                    project_root.join("fluxor.lock").display()
                ))
            })?;
        Some(entry)
    };
    let path = RUNTIME
        .with(|r| r.borrow().clone())
        .or_else(|| TARGET_RUNTIME.with(|r| r.borrow().clone()))
        .ok_or_else(|| {
            Error::Config(format!(
                "the host provider `{runtime}` runs beside a process host's runtime, and the \
                 graph's target names none (`[kernel] process` and `[build] runtime_bin`)"
            ))
        })?
        .with_file_name(runtime);
    let bytes = std::fs::read(&path).map_err(|e| {
        Error::Config(format!(
            "the host provider `{runtime}` is not at {} ({e}): the node image pins the \
             provider binary it runs; {}",
            path.display(),
            if owned {
                "build it (`make build`)"
            } else {
                "put the pinned one there (`fluxor sync`)"
            }
        ))
    })?;
    // The records and calls a provider carries are the ABI's: its binary
    // keeps the surface it was built against whole (the lane crate's
    // `ABI_SURFACE_ATTESTATION`), and one built against another is refused
    // here, where the image pins it. A byte scan, as for a wasm module: a
    // given sha256 does not occur by chance, and it reads the same in every
    // executable format.
    let surface = crate::hash::abi_surface_digest();
    if !bytes.windows(32).any(|w| w == surface.as_slice()) {
        return Err(Error::Config(format!(
            "the host provider at {} was not built against this ABI surface ({}): {}",
            path.display(),
            &crate::hash::hex(&surface)[..12],
            if owned {
                "rebuild it with the runtime (`make build`)"
            } else {
                "put the one this project pins there (`fluxor sync`)"
            }
        )));
    }
    let pin = crate::crypto::sha256(&bytes);
    let digest = crate::hash::hex(&pin);
    if let Some(entry) = locked {
        let content = crate::oci_store::sha256_hex_prefixed(format!("sha256:{digest}").as_bytes());
        if entry.content.as_deref() != Some(content.as_str()) {
            return Err(Error::Config(format!(
                "the host provider at {} is not the `{runtime}` {} pins ({}): put the pinned \
                 one there (`fluxor sync`)",
                path.display(),
                project_root.join("fluxor.lock").display(),
                entry.digest
            )));
        }
    }
    Ok(Some(pin))
}
