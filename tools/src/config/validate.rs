/// Validate the optional top-level `presentation_groups` block. Members,
/// clock authority, and policy fields are checked against the manifest
/// capabilities of each named module. Presentation groups are
/// compile-time only — there is no binary representation in the
/// compiled config.
///
/// Schema and capability semantics live in
/// `docs/architecture/av_capability_surface.md`. In short:
///
/// ```yaml
/// presentation_groups:
///   - id: living_room
///     clock_authority: hdmi_audio
///     members: [hdmi_audio, lcd_panel]
///     latency_budget_ms: 40
///     skew_budget_ms: 8
///     cutover_policy: boundary_cut
///     continuity_policy: drain
///     mirror_policy: independent
///     protected: false
///     multihead: false
/// ```
pub fn validate_presentation_groups(
    config: &Value,
    module_names: &[String],
    manifests: &HashMap<String, Manifest>,
) -> Result<()> {
    let groups = match config.get("presentation_groups") {
        Some(v) => v,
        None => return Ok(()),
    };
    let list = groups
        .as_array()
        .ok_or_else(|| Error::Config("presentation_groups must be a list".into()))?;

    let mut seen_ids: std::collections::HashSet<String> = std::collections::HashSet::new();

    for (gi, g) in list.iter().enumerate() {
        let id = g
            .get("id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                Error::Config(format!(
                    "presentation_groups[{gi}]: required field `id` missing"
                ))
            })?
            .to_string();
        if !seen_ids.insert(id.clone()) {
            return Err(Error::Config(format!(
                "presentation_groups: duplicate id `{id}`"
            )));
        }

        let clock_authority = g
            .get("clock_authority")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                Error::Config(format!(
                    "presentation_group `{id}`: required field `clock_authority` missing"
                ))
            })?
            .to_string();

        let members_raw = g.get("members").and_then(|v| v.as_array()).ok_or_else(|| {
            Error::Config(format!(
                "presentation_group `{id}`: required field `members` missing"
            ))
        })?;
        let mut members: Vec<String> = Vec::with_capacity(members_raw.len());
        for (mi, raw) in members_raw.iter().enumerate() {
            let s = raw.as_str().ok_or_else(|| {
                Error::Config(format!(
                    "presentation_group `{}`: members[{}] must be a string (got {})",
                    id,
                    mi,
                    json_kind(raw)
                ))
            })?;
            members.push(s.to_string());
        }
        if members.is_empty() {
            return Err(Error::Config(format!(
                "presentation_group `{id}`: `members` is empty"
            )));
        }
        for m in &members {
            if !module_names.iter().any(|n| n == m) {
                return Err(Error::Config(format!(
                    "presentation_group `{id}`: unknown member `{m}`"
                )));
            }
        }
        if !members.iter().any(|m| m == &clock_authority) {
            return Err(Error::Config(format!(
                "presentation_group `{id}`: clock_authority `{clock_authority}` is not in members {members:?}"
            )));
        }

        let manifest_caps = |name: &str| -> &[String] {
            manifests
                .get(name)
                .map(|m| m.capabilities.as_slice())
                .unwrap_or(&[])
        };
        let has_cap = |caps: &[String], wanted: &str| -> bool { caps.iter().any(|c| c == wanted) };
        let has_any_cap = |caps: &[String], wanted: &[&str]| -> bool {
            caps.iter().any(|c| wanted.contains(&c.as_str()))
        };

        if !has_cap(manifest_caps(&clock_authority), "presentation.clock") {
            return Err(Error::Config(format!(
                "presentation_group `{id}`: clock_authority `{clock_authority}` does not declare \
                 capability `presentation.clock` (add it to the module's manifest, \
                 or pick an authority that does)"
            )));
        }

        if let Some(cp) = g.get("cutover_policy").and_then(|v| v.as_str()) {
            check_enum("cutover_policy", cp, CUTOVER_POLICIES, &id)?;
        }
        if let Some(cp) = g.get("continuity_policy").and_then(|v| v.as_str()) {
            check_enum("continuity_policy", cp, CONTINUITY_POLICIES, &id)?;
        }
        if let Some(mp) = g.get("mirror_policy").and_then(|v| v.as_str()) {
            check_enum("mirror_policy", mp, MIRROR_POLICIES, &id)?;
        }

        // Protected playback: every audio sink must declare
        // `audio.output.protected`; every video sink must declare either
        // `display.scanout.protected` or `video.decode.protected`. A
        // protected path is end-to-end or it isn't a protected path.
        if g.get("protected")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            for m in &members {
                let caps = manifest_caps(m);
                if has_any_cap(caps, AUDIO_SINK_CAPS) && !has_cap(caps, "audio.output.protected") {
                    return Err(Error::Config(format!(
                        "presentation_group `{id}`: protected=true but audio member \
                         `{m}` does not declare `audio.output.protected`"
                    )));
                }
                if has_any_cap(caps, VIDEO_SINK_CAPS) && !has_any_cap(caps, VIDEO_PROTECTED_CAPS) {
                    return Err(Error::Config(format!(
                        "presentation_group `{id}`: protected=true but video member \
                         `{m}` does not declare `display.scanout.protected` or \
                         `video.decode.protected`"
                    )));
                }
            }
        }

        // Multihead: at least two members must be independently bindable
        // paced display outputs.
        if g.get("multihead")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            let scanout_count = members
                .iter()
                .filter(|m| has_cap(manifest_caps(m), "display.scanout"))
                .count();
            if scanout_count < 2 {
                return Err(Error::Config(format!(
                    "presentation_group `{id}`: multihead=true but only {scanout_count} member(s) \
                     declare `display.scanout` (need ≥2)"
                )));
            }
        }

        for k in &["latency_budget_ms", "skew_budget_ms"] {
            if let Some(v) = g.get(*k) {
                let n = v.as_u64().ok_or_else(|| {
                    Error::Config(format!(
                        "presentation_group `{id}`: `{k}` must be an unsigned integer (ms)"
                    ))
                })?;
                if n > MAX_PRESENTATION_BUDGET_MS {
                    return Err(Error::Config(format!(
                        "presentation_group `{id}`: `{k}` = {n} ms exceeds the {MAX_PRESENTATION_BUDGET_MS} ms \
                         sanity bound (typical lip-sync budgets are ≤ 100 ms)"
                    )));
                }
            }
        }
    }
    Ok(())
}

/// True when a module's declared capability satisfies `wanted` under
/// the parent-matches-child rule (`capability_surface.md`): an exact
/// match, or a declared child of the wanted parent
/// (`transport.anchor.stream` satisfies `transport.anchor`). The
/// reverse never holds, and `.secure` variants are ordinary children —
/// security orthogonality is enforced by *which* name is wanted.
fn cap_satisfies(declared: &str, wanted: &str) -> bool {
    capability_and_parents(declared).any(|name| name == wanted)
}

/// Validate the optional top-level `continuity` block — session
/// continuity classes as a validated graph property (see
/// `protocol_surfaces.md`, "Continuity Classes"). Compile-time
/// only; no binary representation in the compiled config.
///
/// ```yaml
/// continuity:
///   - id: echo_edge
///     class: edge_anchored          # one of the five classes
///     anchor: echo_anchor           # module owning client transport
///     workers: [echo_worker]        # movable session workers
///     directory: session_dir        # placement metadata service
///     # transport_migratable only:
///     mechanism: platform_replicated_state
///     aead: on_wire_sequence        # platform_replicated_state only
///     failover_budget_ms: 8000      # declared worst-case sum
///     client_keepalive_ms: 20000    # deployed client's timeout
/// ```
///
/// The checks are *structural*: the required roles and
/// capabilities exist in the graph. What cannot be checked here —
/// whether the failover budget actually fits under the client
/// keepalive at runtime, or whether the capabilities hold under fault — is a
/// measured/tested gate, not a static one. The validator still rejects
/// a declared budget that is not below the declared keepalive, since a
/// declaration that fails on its own constants cannot pass measurement.
#[cfg(test)]
pub fn validate_continuity(
    config: &Value,
    module_names: &[String],
    manifests: &HashMap<String, Manifest>,
) -> Result<()> {
    validate_continuity_on(config, module_names, manifests, None)
}

/// Anchor capabilities under which a transport's whole state machine is
/// Fluxor's to checkpoint: a datagram
/// transport behind a stable address, a TLS 1.3 stream terminated by the
/// bare-metal ip stack, or a QUIC mux.
const PRS_ANCHOR_CAPS: &[&str] = &[
    "transport.anchor.datagram",
    "transport.anchor.stream.secure",
    "transport.anchor.mux",
];

/// The entry declared under `instance`: a `modules[]` entry, or a member
/// placed on another node (lifted into `remote_members`).
fn instance_entry<'a>(config: &'a Value, instance: &str) -> Option<&'a Value> {
    ["modules", REMOTE_MEMBERS_KEY].iter().find_map(|key| {
        config.get(key).and_then(|m| m.as_array()).and_then(|list| {
            list.iter()
                .find(|m| m.get("name").and_then(|n| n.as_str()) == Some(instance))
        })
    })
}

/// The type an instance was declared with (`modules[].type`), or its
/// name when the config names none — the convention the loader uses.
fn instance_type(config: &Value, instance: &str) -> String {
    instance_entry(config, instance)
        .and_then(|m| {
            m.get("type")
                .and_then(|t| t.as_str())
                .map(|t| t.to_string())
        })
        .unwrap_or_else(|| instance.to_string())
}

/// The node an instance is placed on (`modules[].node`), or `None` for a
/// member instantiated by this graph. A placed member is composed from
/// another node: the composer loads its manifest so a continuity
/// declaration can count on it, and instantiates nothing here.
pub fn instance_node(config: &Value, instance: &str) -> Option<String> {
    instance_entry(config, instance)
        .and_then(|m| m.get("node").and_then(|n| n.as_str()))
        .filter(|n| !n.is_empty())
        .map(|n| n.to_string())
}

/// `validate_continuity` against a resolved target, which is what decides
/// whether a stream anchor's transport is Fluxor's own and how far the ip
/// module's fence reaches (`target_facts`).
pub fn validate_continuity_on(
    config: &Value,
    module_names: &[String],
    manifests: &HashMap<String, Manifest>,
    target: Option<&str>,
) -> Result<()> {
    let block = match config.get("continuity") {
        Some(v) => v,
        None => return Ok(()),
    };
    let list = block
        .as_array()
        .ok_or_else(|| Error::Config("continuity must be a list".into()))?;

    let manifest_caps = |name: &str| -> &[String] {
        manifests
            .get(name)
            .map(|m| m.capabilities.as_slice())
            .unwrap_or(&[])
    };
    let module_has = |name: &str, wanted: &str| -> bool {
        manifest_caps(name).iter().any(|c| cap_satisfies(c, wanted))
    };
    let graph_has = |wanted: &str| -> bool { module_names.iter().any(|m| module_has(m, wanted)) };

    let mut seen_ids: std::collections::HashSet<String> = std::collections::HashSet::new();

    for (gi, g) in list.iter().enumerate() {
        let id = g
            .get("id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| Error::Config(format!("continuity[{gi}]: required field `id` missing")))?
            .to_string();
        if !seen_ids.insert(id.clone()) {
            return Err(Error::Config(format!("continuity: duplicate id `{id}`")));
        }
        let err = |msg: String| Error::Config(format!("continuity `{id}`: {msg}"));

        let class = g
            .get("class")
            .and_then(|v| v.as_str())
            .ok_or_else(|| err("required field `class` missing".into()))?;
        if !CONTINUITY_CLASSES.contains(&class) {
            return Err(err(format!(
                "class `{}` is invalid (expected {})",
                class,
                CONTINUITY_CLASSES.join(" | ")
            )));
        }

        // Member resolution — every named module must exist.
        let anchor = g.get("anchor").and_then(|v| v.as_str());
        let directory = g.get("directory").and_then(|v| v.as_str());
        let workers: Vec<&str> = g
            .get("workers")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|w| w.as_str()).collect())
            .unwrap_or_default();
        for m in anchor.iter().chain(directory.iter()).chain(workers.iter()) {
            if !module_names.iter().any(|n| n == m) {
                return Err(err(format!("unknown module `{m}`")));
            }
        }
        // The anchor owns THIS node's client-visible transport. Placed on
        // another node it would be a claim about a graph this validator is
        // not looking at.
        if let Some(a) = anchor {
            if let Some(node) = instance_node(config, a) {
                return Err(err(format!(
                    "anchor `{a}` is placed on node `{node}`; the anchor is the member that owns \
                     this graph's transport and is always instantiated here — drop its `node`"
                )));
            }
        }

        // Mechanism / AEAD fields only mean something on
        // transport_migratable — a declaration on a weaker class is a
        // mis-statement, not decoration.
        let mechanism = g.get("mechanism").and_then(|v| v.as_str());
        let aead = g.get("aead").and_then(|v| v.as_str());
        if class != "transport_migratable" {
            if mechanism.is_some() {
                return Err(err(format!(
                    "`mechanism` is only valid with class transport_migratable (class is `{class}`)"
                )));
            }
            if aead.is_some() {
                return Err(err(format!(
                    "`aead` is only valid with class transport_migratable (class is `{class}`)"
                )));
            }
        }

        match class {
            // No structural obligations: flows may drop / drain.
            "reroutable" | "drain_only" => {}

            // Resumption state must exist somewhere in the
            // declared member set.
            "resumable" => {
                let members: Vec<&str> = anchor.iter().chain(workers.iter()).copied().collect();
                if members.is_empty() {
                    return Err(err(
                        "class resumable needs at least one member (`anchor` or `workers`) \
                         declaring `session.resume`"
                            .into(),
                    ));
                }
                if !members.iter().any(|m| module_has(m, "session.resume")) {
                    return Err(err(
                        "class resumable but no declared member provides `session.resume`".into(),
                    ));
                }
            }

            // A transport anchor must exist; workers are the
            // movable half and must be declared as such. With more
            // than one worker (a swap target) the workers must also
            // support opaque export/import handoff.
            "edge_anchored" => {
                let a = anchor
                    .ok_or_else(|| err("class edge_anchored requires an `anchor` module".into()))?;
                if !module_has(a, "transport.anchor") {
                    return Err(err(format!(
                        "anchor `{a}` does not declare a `transport.anchor.*` capability \
                         (add it to the module's manifest, or pick a module that does)"
                    )));
                }
                if workers.is_empty() {
                    return Err(err(
                        "class edge_anchored requires at least one `workers` entry".into(),
                    ));
                }
                for w in &workers {
                    if !module_has(w, "session.worker") {
                        return Err(err(format!(
                            "worker `{w}` does not declare `session.worker`"
                        )));
                    }
                }
                if workers.len() > 1 {
                    for w in &workers {
                        if !module_has(w, "session.handoff") {
                            return Err(err(format!(
                                "multiple workers declared (anchor-preserved swap) but worker \
                                 `{w}` does not declare `session.handoff`"
                            )));
                        }
                    }
                }
            }

            // The mechanism decides the obligations.
            "transport_migratable" => {
                let mech = mechanism.ok_or_else(|| {
                    err(format!(
                        "class transport_migratable requires `mechanism` (one of {})",
                        MIGRATION_MECHANISMS.join(" | ")
                    ))
                })?;
                if !MIGRATION_MECHANISMS.contains(&mech) {
                    return Err(err(format!(
                        "mechanism `{}` is invalid (expected {})",
                        mech,
                        MIGRATION_MECHANISMS.join(" | ")
                    )));
                }
                match mech {
                    "native_primitive" => {
                        // The wire protocol itself carries migration: the
                        // peer moves to a new address and the connection
                        // follows it. That is a property of the connection
                        // state, so the anchor is the module that holds it —
                        // it carries the mux (`transport.mux.*`) and owns the
                        // client-visible transport (`transport.anchor.mux`).
                        // The server does not move, so nothing is fenced,
                        // reserved or handed over, and the terms of a
                        // takeover are mis-statements here.
                        for (field, instead) in [
                            ("aead", "the AEAD class is a takeover term"),
                            ("directory", "no session is handed to another host"),
                            (
                                "failover_budget_ms",
                                "the serving host does not fail over; the peer's own \
                                 absence is bounded by the idle timeout it negotiated",
                            ),
                            (
                                "client_keepalive_ms",
                                "there is no failover to fit under it",
                            ),
                        ] {
                            if g.get(field).is_some() {
                                return Err(err(format!(
                                    "`{field}` is not valid with mechanism native_primitive \
                                     ({instead}); a standby continuing the connection is \
                                     mechanism platform_replicated_state"
                                )));
                            }
                        }
                        if !graph_has("transport.mux") {
                            return Err(err(
                                "mechanism native_primitive but no module in the graph \
                                 provides a `transport.mux.*` transport"
                                    .into(),
                            ));
                        }
                        let a = anchor.ok_or_else(|| {
                            err(
                                "mechanism native_primitive requires an `anchor`: the module \
                                 carrying the natively-migratable mux"
                                    .into(),
                            )
                        })?;
                        if !module_has(a, "transport.mux") {
                            return Err(err(format!(
                                "anchor `{a}` does not carry a `transport.mux.*` transport; \
                                 under native_primitive the migration happens in the mux \
                                 connection's own state, so the anchor must be the module \
                                 that carries it"
                            )));
                        }
                        if !module_has(a, "transport.anchor.mux") {
                            return Err(err(format!(
                                "anchor `{a}` carries a mux but does not declare \
                                 `transport.anchor.mux`, so it does not own the \
                                 client-visible transport"
                            )));
                        }
                        // What the anchor instance is configured to do decides
                        // whether the wire offers migration at all: only a
                        // server follows its peer, and one that advertises
                        // `disable_active_migration` tells the peer not to move.
                        let param = |key: &str| -> Option<u64> {
                            instance_entry(config, a)
                                .and_then(|m| m.get(key))
                                .and_then(|v| v.as_u64().or_else(|| v.as_bool().map(u64::from)))
                        };
                        if param("mode") == Some(0) {
                            return Err(err(format!(
                                "anchor `{a}` is configured as a client (`mode: 0`); \
                                 native_primitive covers a peer migrating to a new \
                                 address, which a server anchor follows"
                            )));
                        }
                        if param("disable_migration").is_some_and(|v| v != 0) {
                            return Err(err(format!(
                                "anchor `{a}` sets `disable_migration`, advertising \
                                 disable_active_migration to its peers; drop it, or \
                                 declare a class that does not rely on the peer moving"
                            )));
                        }
                    }
                    "platform_replicated_state" => {
                        // The AEAD class decides whether the class is even
                        // reachable, and it is a property of the anchor's
                        // transport rather than of the declaration: the
                        // anchor's manifest states it as a fact, and the
                        // declaration must agree with what it states.
                        let ac = aead.ok_or_else(|| {
                            err(format!(
                                "mechanism platform_replicated_state requires `aead` \
                                 (one of {})",
                                AEAD_CLASSES.join(" | ")
                            ))
                        })?;
                        if !AEAD_CLASSES.contains(&ac) {
                            return Err(err(format!(
                                "aead `{}` is invalid (expected {})",
                                ac,
                                AEAD_CLASSES.join(" | ")
                            )));
                        }

                        // Anchor + single-writer directory are the
                        // mechanism's backbone. The anchor's transport must
                        // be one Fluxor owns end to end.
                        let a = anchor.ok_or_else(|| {
                            err("platform_replicated_state requires an `anchor` module".into())
                        })?;
                        let anchor_cap = PRS_ANCHOR_CAPS.iter().find(|c| module_has(a, c));
                        let Some(anchor_cap) = anchor_cap else {
                            return Err(err(format!(
                                "anchor `{a}` declares none of {} (platform-replicated-state \
                                 migration is defined for transports Fluxor owns end to end)",
                                PRS_ANCHOR_CAPS.join(" | ")
                            )));
                        };
                        // The anchor's own terms (`transport.anchor`
                        // facts): what protects its records, and how exactly
                        // its mirror tracks them. A role may state them on
                        // its own table or on the parent the schema belongs
                        // to, and may split them across both, so each fact
                        // is resolved along the chain in its own right.
                        let anchor_fact = |fact: &str| -> Option<String> {
                            let m = manifests.get(a)?;
                            fluxor_contracts::vocabulary::capability_and_parents(anchor_cap)
                                .filter_map(|cap| m.capability_facts.get(cap))
                                .find_map(|table| table.get(fact).cloned())
                        };
                        let Some(anchor_aead) = anchor_fact("aead") else {
                            return Err(err(format!(
                                "anchor `{a}` ({anchor_cap}) declares no `aead` fact; \
                                 platform-replicated-state migration is admitted on the \
                                 anchor's own terms — its manifest must state \
                                 [capability_facts.\"{anchor_cap}\"] aead = <class>"
                            )));
                        };
                        if anchor_aead != ac {
                            return Err(err(format!(
                                "aead `{ac}` misdeclares anchor `{a}` ({anchor_cap}), whose \
                                 manifest states `{anchor_aead}`; the declaration names the \
                                 anchor's AEAD class, it does not choose it"
                            )));
                        }
                        // An implicit-contiguous counter cannot skip
                        // forward on takeover, so a reservation alone leaves
                        // that transport at `resumable`. It reaches this
                        // class only where the anchor keeps an exact
                        // horizon: the standby holds each record before the
                        // peer is shown it, so a takeover resumes on the
                        // counter the peer is actually at.
                        let exact_horizon = anchor_fact("horizon").as_deref() == Some("exact");
                        if ac == "implicit_counter" && !exact_horizon {
                            return Err(err(format!(
                                "aead implicit_counter cannot reach transport_migratable \
                                 through anchor `{a}`: an implicit-contiguous AEAD counter \
                                 cannot skip forward on takeover, and the anchor does not \
                                 declare an exact mirror horizon (`horizon = \"exact\"`). \
                                 Declare class `resumable` — seamless-state resume is this \
                                 transport's honest ceiling"
                            )));
                        }
                        // A stream or mux anchor owns its transport only on
                        // bare metal: on a hosted platform TCP lives in the
                        // host kernel and no checkpoint can capture it.
                        if *anchor_cap != "transport.anchor.datagram" {
                            match target {
                                Some(t) if crate::target_facts::TargetFacts::owns_transport(t) => {}
                                Some(t) => {
                                    return Err(err(format!(
                                        "anchor `{a}` ({anchor_cap}) cannot claim \
                                         transport_migratable on `{t}`: stream continuity is a \
                                         bare-metal capability — the transport there belongs \
                                         to the host kernel. Declare class resumable"
                                    )));
                                }
                                None => {
                                    return Err(err(format!(
                                        "anchor `{a}` ({anchor_cap}) needs a resolved target \
                                         to prove Fluxor owns the transport; compose against \
                                         one"
                                    )));
                                }
                            }
                        }
                        // Cutoff evidence in two halves: the
                        // local cutoff evidence — the ip module's fence,
                        // whose reach is a target fact — and an out-of-band
                        // fence outside the failure domain, declaring
                        // `cutoff = "wire"` for itself. Neither alone
                        // satisfies a strict profile. Outside the failure
                        // domain is a placement, not a label: only a member
                        // composed from another node (`node:`) can prove
                        // this one quiet, because this one is the node that
                        // may have failed.
                        let cutoff_of = |name: &str| -> Option<String> {
                            let ty = instance_type(config, name);
                            if ty == "ip" {
                                return target.map(|t| {
                                    crate::target_facts::TargetFacts::for_runtime(t)
                                        .ip_fence_cutoff()
                                        .to_string()
                                });
                            }
                            manifests
                                .get(name)
                                .and_then(|m| m.capability_facts.get("fence.enforceable"))
                                .and_then(|f| f.get("cutoff").cloned())
                        };
                        let fence_providers: Vec<&String> = module_names
                            .iter()
                            .filter(|m| module_has(m, "fence.enforceable"))
                            .collect();
                        let local_wire = fence_providers.iter().any(|m| {
                            instance_type(config, m) == "ip"
                                && cutoff_of(m).as_deref() == Some("wire")
                        });
                        let wire_agents: Vec<&&String> = fence_providers
                            .iter()
                            .filter(|m| {
                                instance_type(config, m) != "ip"
                                    && cutoff_of(m).as_deref() == Some("wire")
                            })
                            .collect();
                        let out_of_band_wire = wire_agents
                            .iter()
                            .any(|m| instance_node(config, m).is_some());
                        let on_node_agent = wire_agents
                            .iter()
                            .find(|m| instance_node(config, m).is_none());
                        if !local_wire {
                            return Err(err(format!(
                                "platform_replicated_state requires the ip module's \
                                 `fence.enforceable` to reach `cutoff = \"wire\"` on the \
                                 target{} — a fence whose boundary is the ring hand-off \
                                 cannot confirm the old emitter is quiet",
                                target
                                    .map(|t| format!(" (`{t}` does not)"))
                                    .unwrap_or_default()
                            )));
                        }
                        if !out_of_band_wire {
                            if let Some(m) = on_node_agent {
                                return Err(err(format!(
                                    "fence agent `{m}` declares cutoff = \"wire\" but is \
                                     instantiated on this node, inside the failure domain it \
                                     would have to prove quiet; an out-of-band fence is a member \
                                     composed from another node — declare it with `node: <name>`"
                                )));
                            }
                            return Err(err("platform_replicated_state requires an out-of-band \
                                 `fence.enforceable` provider (a fence agent outside the \
                                 failure domain, a member placed with `node:`) declaring \
                                 [capability_facts.\"fence.enforceable\"] cutoff = \"wire\"; a \
                                 local cutoff alone is never enough — the host that must be \
                                 proved quiet is the one that may have failed"
                                .into()));
                        }
                        let d = directory.ok_or_else(|| {
                            err("platform_replicated_state requires a `directory` module \
                                 (single-writer authority per session generation)"
                                .into())
                        })?;
                        if !module_has(d, "session.directory") {
                            return Err(err(format!(
                                "directory `{d}` does not declare `session.directory`"
                            )));
                        }

                        // The providers a replicated-state class cannot work without.
                        for cap in PRS_REQUIRED_CAPS {
                            if !graph_has(cap) {
                                return Err(err(format!(
                                    "platform_replicated_state requires a `{cap}` provider \
                                     in the graph; without it the \
                                     honest class is resumable"
                                )));
                            }
                        }

                        // The budget is declared here and proven by the
                        // failover-latency measurement.
                        // A declaration that fails on its own constants
                        // can be rejected statically.
                        let budget = g
                            .get("failover_budget_ms")
                            .and_then(|v| v.as_u64())
                            .ok_or_else(|| {
                                err("platform_replicated_state requires \
                                         `failover_budget_ms` (declared worst-case \
                                         detect+fence+VIP-move+resume sum)"
                                    .into())
                            })?;
                        let keepalive = g
                            .get("client_keepalive_ms")
                            .and_then(|v| v.as_u64())
                            .ok_or_else(|| {
                                err("platform_replicated_state requires \
                                     `client_keepalive_ms` (the deployed client's \
                                     transport timeout)"
                                    .into())
                            })?;
                        if budget >= keepalive {
                            return Err(err(format!(
                                "failover_budget_ms ({budget}) must be strictly below \
                                 client_keepalive_ms ({keepalive}) — a budget that does not \
                                 fit under the client's timeout cannot deliver invisible \
                                 failover; declare class resumable instead"
                            )));
                        }
                    }
                    _ => unreachable!(),
                }
            }
            _ => unreachable!(),
        }
    }
    Ok(())
}

/// Compose a clear "unknown module in wiring" error. For logical sink
/// names that the platform stack would normally provide, hint at the
/// missing `platform.<stack>:` block instead of leaving the developer
/// to guess. For everything else, run a Levenshtein lookup against
/// the declared module list — the most common cause is a typo (e.g.
/// `wiring: [from: my_modul.out]` against `name: my_module`).
fn unknown_module_in_wiring(name: &str, declared_names: &[String]) -> String {
    let stack_hint = match name {
        "display" => Some("did you forget `platform.display:` in your config?".to_string()),
        "audio_out" => Some("did you forget `platform.audio:` in your config?".to_string()),
        _ => None,
    };
    let typo_hint = crate::target::closest_match(name, declared_names, 3)
        .map(|s| format!("did you mean '{s}'?"));
    let hints: Vec<String> = stack_hint.into_iter().chain(typo_hint).collect();
    if hints.is_empty() {
        format!("Unknown module in wiring: {name}")
    } else {
        format!("Unknown module in wiring: {name} ({})", hints.join("; "))
    }
}

/// One entry per wire: `(from_id, to_id, to_port, from_port_index, to_port_index)`.
/// `to_port`: 0 = data input, 1 = control input.
type WireTuple = (u16, u16, u8, u8, u8);

/// What `parse_wiring_edges` returns: tuples, force flags,
/// and the original source/destination spec strings (parallel arrays).
type WiringEdges = (Vec<WireTuple>, Vec<bool>, Vec<String>, Vec<String>);

/// Parse wiring edges from YAML config.
/// Supports indexed port syntax: "bank.out[1]" → from_port_index=1
/// Supports named port syntax: "http.net_out" → resolves via manifest
fn parse_wiring_edges(
    wiring: &Value,
    names: &[String],
    manifests: &HashMap<String, Manifest>,
) -> Result<WiringEdges> {
    let list = wiring
        .as_array()
        .ok_or_else(|| Error::Config("wiring must be a list".into()))?;

    let mut edges = Vec::new();
    let mut force_flags = Vec::new();
    let mut from_specs = Vec::new();
    let mut to_specs = Vec::new();

    for w in list {
        let from = w["from"].as_str().unwrap_or("");
        let to = w["to"].as_str().unwrap_or("");
        let force = w["force"].as_bool().unwrap_or(false);

        let (from_name, _from_port_type, from_port_index) =
            resolve_port_spec(from, true, manifests, names)
                .map_err(|e| Error::Config(format!("wiring from '{from}': {e}")))?;
        let (to_name, to_port_type, to_port_index) = resolve_port_spec(to, false, manifests, names)
            .map_err(|e| Error::Config(format!("wiring to '{to}': {e}")))?;

        // Map destination port type to wire format: in(0)→0, ctrl(2)→1
        let to_port = if to_port_type == 2 { 1u8 } else { 0u8 };

        let from_id = names
            .iter()
            .position(|n| n == from_name)
            .ok_or_else(|| Error::Config(unknown_module_in_wiring(from_name, names)))?
            as u16;
        let to_id = names
            .iter()
            .position(|n| n == to_name)
            .ok_or_else(|| Error::Config(unknown_module_in_wiring(to_name, names)))?
            as u16;

        edges.push((from_id, to_id, to_port, from_port_index, to_port_index));
        force_flags.push(force);
        from_specs.push(from.to_string());
        to_specs.push(to.to_string());
    }
    Ok((edges, force_flags, from_specs, to_specs))
}

/// Validate GPIO pin number against target's max_gpio.
fn validate_gpio_pin(pin: u64, context: &str, max_gpio: u8) -> Result<u8> {
    if pin >= max_gpio as u64 {
        return Err(Error::Config(format!(
            "{}: GPIO pin {} out of range (0-{})",
            context,
            pin,
            max_gpio - 1
        )));
    }
    Ok(pin as u8)
}

/// Build hardware section binary
///
/// Format (must match firmware config.rs parse_hardware_section):
/// - spi_count (u8)
/// - i2c_count (u8)
/// - gpio_count (u8)
/// - pio_count (u8)
/// - spi_configs[spi_count] (8 bytes each): bus, miso, mosi, sck, freq_hz(u32)
/// - i2c_configs[i2c_count] (8 bytes each): bus, sda, scl, reserved, freq_hz(u32)
/// - gpio_configs[gpio_count] (5 bytes each): pin, flags, initial, owner_module_id, reserved
/// - pio_configs[pio_count] (4 bytes each): pio_idx, data_pin, clk_pin, extra_pin
fn build_hardware_section(
    hardware: &Value,
    module_names: &[String],
    max_gpio: u8,
    pio_count: u8,
) -> Result<Vec<u8>> {
    let mut result = Vec::new();

    let spi_configs = hardware["spi"]
        .as_array()
        .map(|a| a.to_vec())
        .unwrap_or_default();
    let i2c_configs = hardware["i2c"]
        .as_array()
        .map(|a| a.to_vec())
        .unwrap_or_default();
    let uart_configs = hardware["uart"]
        .as_array()
        .map(|a| a.to_vec())
        .unwrap_or_default();
    let gpio_configs = hardware["gpio"]
        .as_array()
        .map(|a| a.to_vec())
        .unwrap_or_default();
    let pio_configs = hardware["pio"]
        .as_array()
        .map(|a| a.to_vec())
        .unwrap_or_default();

    if spi_configs.len() > MAX_HW_SPI {
        return Err(Error::Config(format!(
            "Too many SPI configs: {} > {}",
            spi_configs.len(),
            MAX_HW_SPI
        )));
    }
    if i2c_configs.len() > MAX_HW_I2C {
        return Err(Error::Config(format!(
            "Too many I2C configs: {} > {}",
            i2c_configs.len(),
            MAX_HW_I2C
        )));
    }
    if uart_configs.len() > MAX_HW_UART {
        return Err(Error::Config(format!(
            "Too many UART configs: {} > {}",
            uart_configs.len(),
            MAX_HW_UART
        )));
    }
    if gpio_configs.len() > MAX_HW_GPIO {
        return Err(Error::Config(format!(
            "Too many GPIO configs: {} > {}",
            gpio_configs.len(),
            MAX_HW_GPIO
        )));
    }
    if pio_configs.len() > MAX_HW_PIO {
        return Err(Error::Config(format!(
            "Too many PIO configs: {} > {}",
            pio_configs.len(),
            MAX_HW_PIO
        )));
    }

    // Header: counts + max_gpio + uart_count (6 bytes)
    result.push(spi_configs.len() as u8);
    result.push(i2c_configs.len() as u8);
    result.push(gpio_configs.len() as u8);
    result.push(pio_configs.len() as u8);
    result.push(max_gpio);
    result.push(uart_configs.len() as u8);

    // SPI configs (8 bytes each)
    for (i, spi) in spi_configs.iter().enumerate() {
        let bus = spi["bus"].as_u64().unwrap_or(0) as u8;
        let miso = validate_gpio_pin(
            spi["miso"].as_u64().unwrap_or(16),
            &format!("hardware.spi[{i}].miso"),
            max_gpio,
        )?;
        let mosi = validate_gpio_pin(
            spi["mosi"].as_u64().unwrap_or(19),
            &format!("hardware.spi[{i}].mosi"),
            max_gpio,
        )?;
        let sck = validate_gpio_pin(
            spi["sck"].as_u64().unwrap_or(18),
            &format!("hardware.spi[{i}].sck"),
            max_gpio,
        )?;
        let freq_hz = spi["freq_hz"].as_u64().unwrap_or(400_000) as u32;

        result.push(bus);
        result.push(miso);
        result.push(mosi);
        result.push(sck);
        result.extend_from_slice(&freq_hz.to_le_bytes());
    }

    // I2C configs (8 bytes each)
    for (i, i2c) in i2c_configs.iter().enumerate() {
        let bus = i2c["bus"].as_u64().unwrap_or(0) as u8;
        let sda = validate_gpio_pin(
            i2c["sda"].as_u64().unwrap_or(4),
            &format!("hardware.i2c[{i}].sda"),
            max_gpio,
        )?;
        let scl = validate_gpio_pin(
            i2c["scl"].as_u64().unwrap_or(5),
            &format!("hardware.i2c[{i}].scl"),
            max_gpio,
        )?;
        let freq_hz = i2c["freq_hz"].as_u64().unwrap_or(100_000) as u32;

        result.push(bus);
        result.push(sda);
        result.push(scl);
        result.push(0); // reserved
        result.extend_from_slice(&freq_hz.to_le_bytes());
    }

    // UART configs (8 bytes each): bus, tx_pin, rx_pin, reserved, baudrate(u32)
    for (i, uart) in uart_configs.iter().enumerate() {
        let bus = uart["bus"].as_u64().unwrap_or(0) as u8;
        let tx_pin = validate_gpio_pin(
            uart["tx_pin"].as_u64().unwrap_or(0),
            &format!("hardware.uart[{i}].tx_pin"),
            max_gpio,
        )?;
        let rx_pin = validate_gpio_pin(
            uart["rx_pin"].as_u64().unwrap_or(1),
            &format!("hardware.uart[{i}].rx_pin"),
            max_gpio,
        )?;
        let baudrate = uart["baudrate"].as_u64().unwrap_or(115200) as u32;

        result.push(bus);
        result.push(tx_pin);
        result.push(rx_pin);
        result.push(0); // reserved
        result.extend_from_slice(&baudrate.to_le_bytes());
    }

    // GPIO configs (5 bytes each): pin, flags, initial, owner_module_id, reserved
    for (i, gpio) in gpio_configs.iter().enumerate() {
        let pin = validate_gpio_pin(
            gpio["pin"].as_u64().unwrap_or(0),
            &format!("hardware.gpio[{i}].pin"),
            max_gpio,
        )?;

        // Direction: "output" or "input" (default: output)
        let direction = match gpio["direction"].as_str().unwrap_or("output") {
            "input" | "in" => 0u8,
            _ => 1u8, // output
        };

        // Pull: "none", "up", "down" (default: none)
        let pull = match gpio["pull"].as_str().unwrap_or("none") {
            "up" => 1u8,
            "down" => 2u8,
            _ => 0u8, // none
        };

        // Initial level: "high" or "low" (default: high for outputs)
        let initial = match gpio["initial"].as_str() {
            Some("low") | Some("0") => 0u8,
            Some("high") | Some("1") => 1u8,
            None => {
                // Default based on numeric value or true/false
                if let Some(n) = gpio["initial"].as_u64() {
                    if n == 0 {
                        0u8
                    } else {
                        1u8
                    }
                } else if let Some(b) = gpio["initial"].as_bool() {
                    if b {
                        1u8
                    } else {
                        0u8
                    }
                } else {
                    1u8 // default high
                }
            }
            _ => 1u8,
        };

        // Owner module: resolve name to index, 0xFFFF = kernel-owned
        let owner_module_id: u16 = if let Some(owner_name) = gpio["owner"].as_str() {
            match module_names.iter().position(|n| n == owner_name) {
                Some(idx) => idx as u16,
                None => {
                    return Err(Error::Config(format!(
                        "hardware.gpio[{i}].owner: unknown module '{owner_name}'"
                    )));
                }
            }
        } else {
            0xFFFF // kernel-owned (default)
        };

        // flags: bit0 = direction (0=in, 1=out), bit1-2 = pull (0=none, 1=up, 2=down)
        let flags = direction | (pull << 1);

        result.push(pin);
        result.push(flags);
        result.push(initial);
        result.extend_from_slice(&owner_module_id.to_le_bytes());
    }

    // PIO configs (4 bytes each): pio_idx, data_pin, clk_pin, extra_pin
    for (i, pio) in pio_configs.iter().enumerate() {
        let pio_idx = pio["pio_idx"].as_u64().unwrap_or(0) as u8;
        if pio_idx >= pio_count {
            return Err(Error::Config(format!(
                "hardware.pio[{i}].pio_idx {pio_idx} >= target pio_count {pio_count}"
            )));
        }
        let data_pin = validate_gpio_pin(
            pio["data_pin"].as_u64().unwrap_or(0),
            &format!("hardware.pio[{i}].data_pin"),
            max_gpio,
        )?;
        let clk_pin = validate_gpio_pin(
            pio["clk_pin"].as_u64().unwrap_or(0),
            &format!("hardware.pio[{i}].clk_pin"),
            max_gpio,
        )?;
        let extra_pin = pio["extra_pin"].as_u64().unwrap_or(0xFF) as u8;

        result.push(pio_idx);
        result.push(data_pin);
        result.push(clk_pin);
        result.push(extra_pin);
    }

    Ok(result)
}

/// Resolve edge_class for each wiring entry.
///
/// Reads `edge_class` field from each wiring entry:
/// - "local" (default) → 0
/// - "dma_owned" → 1
/// - "cross_core" → 2
///
/// Also validates: cross_core edges must connect modules in different domains.
fn resolve_edge_classes(
    config: &Value,
    _module_names: &[String],
    domain_names: &[String],
) -> Result<Vec<u8>> {
    let wiring = match config.get("wiring").and_then(|w| w.as_array()) {
        Some(w) => w,
        None => return Ok(Vec::new()),
    };

    let mut classes = Vec::with_capacity(wiring.len());

    // Build module_name → domain_id lookup. Surfaces an unknown-domain
    // typo here too so cross_core edge-class validation can't fall back
    // to a phantom domain 0.
    let modules_list = config.get("modules").and_then(|m| m.as_array());
    let mut module_domain: std::collections::HashMap<String, u8> = std::collections::HashMap::new();
    if let Some(mods) = modules_list {
        for m in mods {
            if let Some(name) = m.get("name").and_then(|n| n.as_str()) {
                let domain = resolve_domain_id(m, config)?;
                module_domain.insert(name.to_string(), domain);
            }
        }
    }

    for (i, entry) in wiring.iter().enumerate() {
        let ec_str = entry
            .get("edge_class")
            .and_then(|v| v.as_str())
            .unwrap_or("local");
        let ec = match ec_str {
            "dma_owned" => 1u8,
            "cross_core" => {
                // Validate: from and to must be in different domains
                if let (Some(from_spec), Some(to_spec)) = (
                    entry.get("from").and_then(|v| v.as_str()),
                    entry.get("to").and_then(|v| v.as_str()),
                ) {
                    let from_mod = from_spec.split('.').next().unwrap_or("");
                    let to_mod = to_spec.split('.').next().unwrap_or("");
                    let from_d = module_domain.get(from_mod).copied().unwrap_or(0);
                    let to_d = module_domain.get(to_mod).copied().unwrap_or(0);
                    if from_d == to_d && !domain_names.is_empty() {
                        eprintln!("warning: wiring[{i}] edge_class=cross_core but '{from_mod}' and '{to_mod}' are in same domain {from_d}");
                    }
                }
                2u8
            }
            "nic_ring" => 3u8,
            _ => 0u8, // "local" or unknown
        };
        classes.push(ec);
    }

    Ok(classes)
}

/// Resolve `buffer_bytes` for each wiring entry.
///
/// Reads the optional `buffer_bytes` field on each `wiring[]` entry. `0` (or
/// missing) means "size the ring by the port capacities, else the default".
/// Any other value is the edge's own request, carried as written: the kernel
/// takes the largest of it and the two port capacities and rounds that up to
/// a power of two of at least 64 bytes (`ring_size`). A value over one
/// channel's ceiling is refused here, as the kernel refuses it, never clamped:
/// a producer sized for a ring it does not get wedges under load.
///
/// Per-edge sizing matters when edge bandwidth depends on graph
/// composition rather than module type — e.g. a `spectrum_video →
/// wasm_browser_canvas` raster edge that must carry 98 KiB per
/// frame at 50 fps doesn't share a default with a low-rate
/// telemetry edge from the same producer.
fn resolve_edge_buffer_bytes(config: &Value) -> Result<Vec<u32>> {
    let max = fluxor_contracts::ring_size::MAX_RING_BYTES;
    let Some(wiring) = config.get("wiring").and_then(|w| w.as_array()) else {
        return Ok(Vec::new());
    };
    wiring
        .iter()
        .enumerate()
        .map(|(i, entry)| {
            let raw = entry
                .get("buffer_bytes")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            if raw > max as u64 {
                return Err(Error::Config(format!(
                    "wiring[{i}]: buffer_bytes {raw} is over the {max} B ceiling of one \
                     channel; lower the request or split the stream"
                )));
            }
            Ok(raw as u32)
        })
        .collect()
}

/// Surfaces that are NOT routed by class-byte contract dispatch, so multiple
/// providers of them do NOT shadow. A `storage.block` source is the channel
/// wired to its consumer (`nvme.blocks -> fat32.blocks`), never a class
/// byte, so two block devices in one graph are a legitimate composition,
/// not a silent shadow. What binds a block consumer to its source is
/// checked per edge by `validate_port_capabilities`. The single-provider
/// rule targets class-byte dispatch shadowing (FS / storage.namespace /
/// storage.object), so these are exempt.
const NON_DISPATCH_SURFACES: &[&str] = &["storage.block"];

/// The selector that names the platform's own provider of a contract,
/// beneath every module layer. No module may register under it: the
/// kernel's `provider::PLATFORM_SELECTOR_NAME` is the other half and refuses
/// the registration at load; the composer refuses it at build.
const PLATFORM_SELECTOR: &str = "platform";

/// Whose modules a graph's are: the node's own, or a resident workload's.
/// The platform answers each differently, and a workload reaches only
/// providers of its own (`provider::layer_visible`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProviderCaller {
    Node,
    Workload,
}

/// Where a graph's modules call their providers from: the target's runtime
/// (`None` when it is not known), whose modules they are, and the project
/// whose target registry names the runtime.
#[derive(Clone, Copy, Debug)]
pub struct ProviderReach<'a> {
    pub runtime: Option<&'a str>,
    pub caller: ProviderCaller,
    pub project: &'a Path,
}

/// The contracts `runtime`'s platform answers a call from `caller`'s modules,
/// from the target's `[providers]` table (`targets/{silicon,host}/<runtime>.toml`).
/// `None` for a runtime the target registry does not know, whose platform is
/// then not checked.
fn platform_contracts(
    runtime: &str,
    caller: ProviderCaller,
    project: &Path,
) -> Option<Vec<String>> {
    let target = crate::target::load_target(runtime, project).ok()?;
    Some(match caller {
        ProviderCaller::Node => target.providers.node,
        ProviderCaller::Workload => target.providers.workload,
    })
}

/// Contracts the kernel provides on every target, whatever the platform.
const KERNEL_CONTRACTS: &[&str] = &["channel", "timer", "event", "buffer"];

/// The contracts instance `name` serves through a host provider: a module
/// a host provider realises (`[host_provider]`) registers as the provider
/// of each registry contract its manifest names that no other module of the
/// graph provides ([`host_provider_serves`]).
fn lane_served_contracts(
    config: &Value,
    name: &str,
    manifests: &HashMap<String, Manifest>,
) -> Vec<&'static str> {
    if manifests
        .get(name)
        .is_none_or(|m| m.host_provider.is_none())
    {
        return Vec::new();
    }
    let names: Vec<String> = config
        .get("modules")
        .and_then(Value::as_array)
        .map(|l| {
            l.iter()
                .filter_map(|e| {
                    crate::module_resolver::entry_identity(e).map(|(n, _, _)| n.to_string())
                })
                .collect()
        })
        .unwrap_or_default();
    host_provider_serves(name, &names, manifests)
        .iter()
        .filter_map(|c| fluxor_abi::registry::contract_id(c))
        .filter_map(fluxor_abi::registry::contract_name)
        .collect()
}

/// The contracts the host provider of module `name` (`[host_provider]`)
/// serves in a graph of `names`: those its manifest names that no other
/// module of the graph provides. A graph that runs a stack of its own (`ip`
/// over a device) beside the host's sockets has that stack serve its routes
/// and policy, and the host provider serves its sockets alone. A contract
/// the provider serves by name beside every other provider of it
/// (`host_provider::keyed_by`: the node's volumes as `fs`) is served
/// whatever else the graph provides.
pub(crate) fn host_provider_serves(
    name: &str,
    names: &[String],
    manifests: &HashMap<String, Manifest>,
) -> Vec<String> {
    let Some(hp) = manifests.get(name).and_then(|m| m.host_provider.as_ref()) else {
        return Vec::new();
    };
    hp.serves
        .iter()
        .filter(|c| {
            // Served beside the platform's and the graph's own, by name.
            fluxor_contracts::host_provider::keyed_by(c).is_some()
                || !names.iter().any(|n| {
                    n != name
                        && manifests.get(n).is_some_and(|m| {
                            m.provides.iter().any(|p| surface_contract(p) == c.as_str())
                        })
                })
        })
        .cloned()
        .collect()
}

/// Whether `contract` is one the node graph's workload layer may serve a
/// workload (the registry's `workload_served`): a workload's claim of it is
/// answered by the node it is admitted to, which refuses the `CREATE` when
/// nothing there serves it, not by its own graph.
pub(crate) fn workload_served(contract: &str) -> bool {
    fluxor_abi::registry::contract_id(contract).is_some_and(fluxor_abi::registry::workload_servable)
}

/// A module claim nothing in the graph or on its target answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderRefusal {
    /// The module instance.
    pub module: String,
    /// The contract it requires.
    pub contract: &'static str,
    /// The whole refusal, for the operator.
    pub message: String,
}

/// One claim an instance's module makes, decided over the instance's packed
/// params.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InstanceClaim {
    /// The contract claimed.
    pub contract: u8,
    /// Whether the instance needs it served (`fmod::claim_required`).
    pub required: bool,
    /// Required only once `fluxor exec` gives an applet's client the
    /// operator's identity.
    pub by_exec_identity: bool,
}

/// Each claim the module of an instance makes, decided by
/// `fmod::claim_required` over the records and conditions block `pack`
/// writes (`Manifest::conditions_for` against `schema`) and the instance's
/// packed `params`: the evaluator the kernel admits a workload with.
///
/// A param bound to the environment (`{env: NAME}`) is read as the node will
/// write it: its default where it has one, else as set, with its value the
/// node's to decide at CREATE. An applet's client `tls` that names no
/// identity is also judged with the one `fluxor exec` gives it.
pub fn instance_claims(
    m: &Manifest,
    schema: &crate::schema::ParamSchema,
    name_hash: u32,
    params: &[u8],
) -> Result<Vec<InstanceClaim>> {
    use fluxor_abi::wire::fmod::claim_required;
    let block = crate::manifest::conditions_block(&m.conditions_for(schema)?);
    let params = env_binds_as_set(params);
    let given = (crate::packaging::applet_being_built().is_some()
        && crate::trust_anchors::takes_operator_identity(name_hash, &params))
    .then(|| {
        let mut p = params.clone();
        for tag in [
            crate::trust_anchors::TAG_CERT,
            crate::trust_anchors::TAG_KEY,
        ] {
            p.extend_from_slice(&[tag, 0, 0, 1, 0]);
        }
        p
    });
    let mut out = Vec::new();
    for (i, r) in m.emitted_resources().enumerate() {
        let rec = [r.device_class, r.access_mode, r.instance, r.claim];
        let i = u8::try_from(i).unwrap_or(u8::MAX);
        let required = claim_required(&rec, i, &block, &params);
        let by_exec_identity = !required
            && given
                .as_deref()
                .is_some_and(|g| claim_required(&rec, i, &block, g));
        out.push(InstanceClaim {
            contract: r.device_class,
            required: required || by_exec_identity,
            by_exec_identity,
        });
    }
    Ok(out)
}

/// `params` with each env bind record written out as its param's entry: its
/// default, or one stand-in byte where it has none.
fn env_binds_as_set(params: &[u8]) -> Vec<u8> {
    use crate::schema::env_bind;
    if crate::schema::tlv_basic_end(params).is_none() {
        return params.to_vec();
    }
    let mut out = params[..4].to_vec();
    let mut walk = fluxor_contracts::params_tlv::entries(params);
    for (tag, rec) in &mut walk {
        if tag != env_bind::BIND_TAG || rec.len() < env_bind::HEAD {
            out.extend_from_slice(&[tag, rec.len() as u8]);
            out.extend_from_slice(rec);
            continue;
        }
        let name_end = env_bind::HEAD + rec[3] as usize;
        let value = match rec.get(name_end..) {
            Some(d) if rec[2] & env_bind::FLAG_DEFAULT != 0 && !d.is_empty() => d,
            _ => &[0u8][..],
        };
        for chunk in value.chunks(usize::from(u8::MAX)) {
            out.extend_from_slice(&[rec[0], chunk.len() as u8]);
            out.extend_from_slice(chunk);
        }
    }
    out.extend_from_slice(&params[walk.offset()..]);
    out
}

/// Every contract claim in the graph that nothing answers: not the kernel,
/// not the target's platform (`[providers]`), not a module in the graph,
/// and, for a workload's, not the node's workload layer. Such a call answers
/// UNKNOWN_OP at run time. Empty when the target is not known. Only claims the
/// instance requires as configured count (`claims`, [`instance_claims`]).
pub fn required_contract_refusals(
    config: &Value,
    module_names: &[String],
    manifests: &HashMap<String, Manifest>,
    claims: &HashMap<String, Vec<InstanceClaim>>,
    reach: ProviderReach<'_>,
) -> Vec<ProviderRefusal> {
    let Some(runtime) = reach.runtime else {
        return Vec::new();
    };
    let Some(platform) = platform_contracts(runtime, reach.caller, reach.project) else {
        return Vec::new();
    };
    // A workload-scoped layer answers no node module
    // (`provider::layer_visible`).
    let mut provided: std::collections::BTreeSet<&str> = module_names
        .iter()
        .filter_map(|n| manifests.get(n))
        .filter(|m| !(m.workload_scope && reach.caller == ProviderCaller::Node))
        .flat_map(|m| m.provides.iter().map(|s| surface_contract(s)))
        .collect();
    provided.extend(
        module_names
            .iter()
            .flat_map(|n| lane_served_contracts(config, n, manifests)),
    );
    let whose = match reach.caller {
        ProviderCaller::Node => "the node's own modules",
        ProviderCaller::Workload => "a workload's modules",
    };
    let mut refusals = Vec::new();
    for name in module_names {
        for claim in claims.get(name).map(Vec::as_slice).unwrap_or_default() {
            if !claim.required {
                continue;
            }
            let contract = crate::manifest::contract_name_to_str(claim.contract);
            if KERNEL_CONTRACTS.contains(&contract)
                || provided.contains(contract)
                || platform.iter().any(|c| c == contract)
                || (reach.caller == ProviderCaller::Workload && workload_served(contract))
            {
                continue;
            }
            // Exercised only by the identity `fluxor exec` gives the applet's
            // client: say so, since the graph itself names no identity.
            if let Some(applet) =
                crate::packaging::applet_being_built().filter(|_| claim.by_exec_identity)
            {
                refusals.push(ProviderRefusal {
                    module: name.clone(),
                    contract,
                    message: format!(
                        "`{name}` requires `{contract}`: it is a client `tls` of applet \
                         '{applet}' that names no identity, so `fluxor exec` gives it the \
                         operator's (`--identity CERT,KEY`, else \
                         `$HOME/.config/<applet>/client.der` and `client.key.der`), and that \
                         key is taken by the key vault. Compose `key_vault` in the applet's \
                         graph."
                    ),
                });
                continue;
            }
            refusals.push(ProviderRefusal {
                module: name.clone(),
                contract,
                message: format!(
                    "`{name}` requires `{contract}`, which nothing on {runtime} answers for \
                     {whose}: not the kernel, not the target's `[providers]` ({}), and no \
                     module in the graph provides it{}, so its first call would answer UNKNOWN_OP. \
                     Add the module that provides `{contract}`, mark the claim \
                     `optional = true` if the module does without it, or declare it in the \
                     target's `[providers]` if the platform registers it.",
                    if platform.is_empty() {
                        "none".to_string()
                    } else {
                        platform.join(", ")
                    },
                    hidden_from_node(module_names, manifests, contract, reach.caller)
                ),
            });
        }
    }
    refusals.sort_by(|a, b| a.message.cmp(&b.message));
    refusals.dedup();
    refusals
}

/// The workload-scoped providers of `contract` among `module_names`, said as
/// why a node module does not reach them: no visible provider.
fn hidden_from_node(
    module_names: &[String],
    manifests: &HashMap<String, Manifest>,
    contract: &str,
    caller: ProviderCaller,
) -> String {
    if caller != ProviderCaller::Node {
        return String::new();
    }
    let hidden: Vec<&str> = module_names
        .iter()
        .filter(|n| {
            manifests.get(*n).is_some_and(|m| {
                m.workload_scope && m.provides.iter().any(|s| surface_contract(s) == contract)
            })
        })
        .map(String::as_str)
        .collect();
    if hidden.is_empty() {
        return String::new();
    }
    format!(
        " to them (`{}` provides it to workloads only: a workload-scoped layer is no \
         provider of the node's own modules)",
        hidden.join("`, `")
    )
}

/// Fail the build on any refusal, naming every one.
pub fn enforce_required_contracts(refusals: Vec<ProviderRefusal>, scope: &str) -> Result<()> {
    if refusals.is_empty() {
        return Ok(());
    }
    Err(Error::Config(
        refusals
            .iter()
            .map(|r| format!("{scope}{}", r.message))
            .collect::<Vec<_>>()
            .join("\n"),
    ))
}

/// The value a string param of module instance `name` packs to, as the
/// packer reads it: a bare `<key>` on the entry wins over `params.<key>`,
/// and a value naming a `data:` entry stands for that entry's `content`.
/// `None` when the instance sets no string under `key`, which packs nothing
/// and leaves the module's default: for a `str` param, the empty string.
fn instance_str_param(config: &Value, name: &str, key: &str) -> Option<String> {
    let entry = config
        .get("modules")
        .and_then(Value::as_array)?
        .iter()
        .find(|e| e.get("name").and_then(Value::as_str) == Some(name))?;
    entry_str_param(config, entry, key)
}

/// Whether instance `name` makes the calls `claim` declares, as it runs:
/// its params as the graph sets them, and the identity `fluxor exec` gives
/// an applet's client ([`exec_identity_param`]).
fn claim_exercised(config: &Value, name: &str, claim: &manifest::ResourceClaim) -> bool {
    let reads_files = claim_reads_files(claim);
    claim.exercised_by(|p| {
        graph_param(config, name, p, reads_files).or_else(|| exec_identity_param(config, name, p))
    })
}

/// Whether `claim` is the instance's reach to the file system, which a
/// credential the builder embeds never calls.
fn claim_reads_files(claim: &manifest::ResourceClaim) -> bool {
    u16::from(claim.device_class) == fluxor_abi::registry::fs::ID
}

/// [`instance_str_param`] as the instance reads it at run time. A value the
/// builder embeds (`${file:<path>}`, read at build and packed as extended
/// tags) is still the param's value, and exercises what the value is used
/// for (an embedded key is the vault's to take); it is not read through
/// `fs`, so for a claim that `reads_files` it is no param.
///
/// A param the packer derives from a structured entry is read as the packer
/// derives it: the `route_<n>_*` params an http `routes:` list expands to.
fn graph_param(config: &Value, name: &str, key: &str, reads_files: bool) -> Option<String> {
    instance_str_param(config, name, key)
        .or_else(|| route_param(config, name, key))
        .or_else(|| structured_param(config, name, key))
        .filter(|v| !reads_files || crate::trust_anchors::file_source(v).is_none())
}

/// A param instance `name` sets to something other than a string — a list
/// (`update_allow: [..]`), a number, a flag, a mapping — as its JSON text;
/// `None` when it sets none, or an empty list or mapping. The packer turns
/// such a value into the param's bytes, so it exercises a claim as a string
/// does.
fn structured_param(config: &Value, name: &str, key: &str) -> Option<String> {
    let entry = config
        .get("modules")
        .and_then(Value::as_array)?
        .iter()
        .find(|e| e.get("name").and_then(Value::as_str) == Some(name))?;
    entry_structured_param(entry, key)
}

/// [`structured_param`] for a module entry already in hand.
fn entry_structured_param(entry: &Value, key: &str) -> Option<String> {
    let v = entry
        .get(key)
        .or_else(|| entry.get("params").and_then(|p| p.get(key)))?;
    match v {
        Value::Null | Value::String(_) => None,
        Value::Array(a) if a.is_empty() => None,
        Value::Object(o) if o.is_empty() => None,
        other => Some(other.to_string()),
    }
}

/// The identity `fluxor exec` gives a client `tls` of an applet that names
/// none (`trust_anchors::append_operator_identity`), as the param it fills:
/// an embedded certificate and key, under `cert_file` and `key_file`. Only
/// inside an applet's build ([`crate::packaging::with_applet`]); never a
/// file the instance reads.
fn exec_identity_param(config: &Value, name: &str, key: &str) -> Option<String> {
    crate::packaging::applet_being_built()?;
    if key != "cert_file" && key != "key_file" {
        return None;
    }
    let entry = config
        .get("modules")
        .and_then(Value::as_array)?
        .iter()
        .find(|e| e.get("name").and_then(Value::as_str) == Some(name))?;
    let field = |k: &str| {
        entry
            .get(k)
            .or_else(|| entry.get("params").and_then(|p| p.get(k)))
    };
    let module_type = entry.get("type").and_then(Value::as_str).unwrap_or(name);
    let client = match field("mode") {
        None => true,
        Some(v) => v.as_u64() == Some(0) || v.as_str() == Some("0"),
    };
    let named = ["cert_file", "key_file", "identity_label"]
        .iter()
        .any(|k| field(k).is_some_and(|v| !v.is_null() && v.as_str() != Some("")));
    (module_type == "tls" && client && !named)
        .then(|| "(the identity fluxor exec gives)".to_string())
}

/// The `route_<n>_*` param `key` of instance `name`, as the packer expands
/// its `routes:` list (`schema::expand_routes`).
fn route_param(config: &Value, name: &str, key: &str) -> Option<String> {
    if !key.starts_with("route_") {
        return None;
    }
    let routes = config
        .get("modules")
        .and_then(Value::as_array)?
        .iter()
        .find(|e| e.get("name").and_then(Value::as_str) == Some(name))?
        .get("routes")?
        .as_array()?;
    let mut kv = HashMap::new();
    crate::schema::expand_routes(routes, &mut kv, config.get("data")).ok()?;
    kv.get(key)?.as_str().map(str::to_string)
}

/// [`instance_str_param`] for a module entry already in hand.
fn entry_str_param(config: &Value, entry: &Value, key: &str) -> Option<String> {
    let raw = entry
        .get(key)
        .or_else(|| entry.get("params").and_then(|p| p.get(key)))?
        .as_str()?;
    let resolved = config
        .get("data")
        .and_then(|d| d.get(raw))
        .and_then(|d| d.get("content"))
        .and_then(Value::as_str)
        .unwrap_or(raw);
    Some(resolved.to_string())
}

/// The per-module `volume:` param — the instance selector that keys an
/// FS/namespace provider — as the packer reads it ([`instance_str_param`]).
/// Empty = the default (unkeyed) provider. Two providers of one surface may
/// coexist ONLY with distinct selectors: the kernel reaches each keyed
/// volume via `provider_call_sel` and the `mount` module routes paths to
/// them.
///
/// The literal key `"volume"` mirrors the provider module's own selector
/// param (`fat32`'s `define_params!` tag `volume`, which feeds
/// `module_provider_selector`) — a rename must touch both sides.
fn provider_volume(config: &Value, name: &str) -> String {
    instance_str_param(config, name, "volume").unwrap_or_default()
}

/// The contract a provided surface serves: `file.data` is the `fs`
/// contract; the storage surfaces are contracts of their own.
fn surface_contract(surface: &str) -> &str {
    match surface {
        "file.data" => "fs",
        s => s,
    }
}

/// The module a wiring endpoint (`module.port`, `module.port[i]`) names.
fn endpoint_module(spec: &str) -> &str {
    spec.split(['.', '[']).next().unwrap_or(spec)
}

/// The port a wiring endpoint (`module.port`, `module.port[i]`) names.
fn endpoint_port(spec: &str) -> Option<&str> {
    let (_, rest) = spec.split_once('.')?;
    rest.split('[').next()
}

/// Whether a wiring endpoint's port carries `NetProto`, by its module's
/// manifest. `None` when the manifest or the port is not known — the
/// platform's own net module has no manifest of its own here.
fn endpoint_is_net_proto(spec: &str, manifests: &HashMap<String, Manifest>) -> Option<bool> {
    let m = manifests.get(endpoint_module(spec))?;
    let port = endpoint_port(spec)?;
    let p = m.ports.iter().find(|p| p.name.as_deref() == Some(port))?;
    Some(crate::manifest::CONTENT_TYPES.get(p.content_type as usize) == Some(&"NetProto"))
}

/// Whether a wiring endpoint enters a port its module waits on before it
/// answers its contract ([`PortSpec::gates_readiness`]). Conservative: an
/// endpoint that names no port, or a module or port with no manifest here,
/// gates.
///
/// [`PortSpec::gates_readiness`]: crate::manifest::PortSpec::gates_readiness
fn endpoint_gates_readiness(spec: &str, manifests: &HashMap<String, Manifest>) -> bool {
    let Some(m) = manifests.get(endpoint_module(spec)) else {
        return true;
    };
    let Some(port) = endpoint_port(spec) else {
        return true;
    };
    m.ports
        .iter()
        .find(|p| p.name.as_deref() == Some(port) && (p.direction == 0 || p.direction == 2))
        .is_none_or(|p| p.gates_readiness)
}

/// A wiring path along which module `from` feeds provider `to` (both
/// included) in a way `to` waits on, if the graph's `wiring:` has one:
/// what makes a claim of `from` on `to`'s `contract` a deadlock.
///
/// **The last edge must gate.** A path counts only when its final edge
/// enters a port of `to` that gates its readiness
/// ([`endpoint_gates_readiness`]): `to` cannot answer the contract until
/// it has heard there. A store fed commands by a request pipeline answers
/// its calls whatever has arrived on its command input, so a claimant
/// upstream of that input does not deadlock it.
///
/// **Through another provider, conservatively.** A path that enters an
/// intermediate module providing the same `contract` through one of that
/// module's gating ports counts whichever port of `to` it then enters:
/// the intermediate provider cannot answer until it has heard, and what
/// it answers may be what `to` is waiting on, which the composer cannot
/// see through.
///
/// **Not through a net provider.** `NetProto` multiplexes connections —
/// every frame names its connection, and the provider (the host net provider, `ip`)
/// delivers each to that connection's owner — so a module that arrives on
/// a `NetProto` edge and leaves on another has crossed from one
/// connection to another, not followed data. Without this rule every
/// module with a socket would appear to feed every other, through the one
/// net provider they share. A `NetProto` edge is still followed into and
/// out of the endpoints it joins; only the hop across the provider is not.
fn wiring_path(
    config: &Value,
    manifests: &HashMap<String, Manifest>,
    from: &str,
    to: &str,
    contract: &str,
) -> Option<Vec<String>> {
    // (from module, to module, carries NetProto, enters a gating port). An
    // edge is NetProto when either end's port declares it.
    let edges: Vec<(&str, &str, bool, bool)> = config
        .get("wiring")
        .and_then(Value::as_array)
        .map(|w| {
            w.iter()
                .filter_map(|e| {
                    let f = e.get("from").and_then(Value::as_str)?;
                    let t = e.get("to").and_then(Value::as_str)?;
                    let net = endpoint_is_net_proto(f, manifests) == Some(true)
                        || endpoint_is_net_proto(t, manifests) == Some(true);
                    let gates = endpoint_gates_readiness(t, manifests);
                    Some((endpoint_module(f), endpoint_module(t), net, gates))
                })
                .collect()
        })
        .unwrap_or_default();
    let provides_contract = |module: &str| {
        manifests
            .get(module)
            .is_some_and(|m| m.provides.iter().any(|s| surface_contract(s) == contract))
    };
    // Search state: a module, whether it was reached over NetProto, and
    // whether the path has passed a gating input of another provider of
    // the contract.
    type At<'a> = (&'a str, bool, bool);
    let start: At<'_> = (from, false, false);
    let mut came_from: HashMap<At<'_>, At<'_>> = HashMap::new();
    let mut queue = std::collections::VecDeque::from([start]);
    while let Some(at) = queue.pop_front() {
        if at.0 == to {
            let mut path = vec![to.to_string()];
            let mut cur = at;
            while cur != start {
                cur = came_from[&cur];
                path.push(cur.0.to_string());
            }
            path.reverse();
            return Some(path);
        }
        for &(f, t, net, gates) in &edges {
            if f != at.0 || (net && at.1) || t == from {
                continue;
            }
            // An edge into `to` counts only if `to` waits on it, or the
            // path already passed through a provider that does.
            if t == to && !gates && !at.2 {
                continue;
            }
            let through = at.2 || (t != to && gates && provides_contract(t));
            let next = (t, net, through);
            if let std::collections::hash_map::Entry::Vacant(e) = came_from.entry(next) {
                e.insert(at);
                queue.push_back(next);
            }
        }
    }
    None
}

/// How a claim names its provider, for a diagnostic: its selector and the
/// volume it resolved to.
fn claim_names(selector: &crate::manifest::ClaimSelector, volume: Option<&str>) -> String {
    use crate::manifest::ClaimSelector;
    match (selector, volume) {
        (ClaimSelector::Fixed(_), Some(v)) => format!("names volume `{v}` (`selector`)"),
        (ClaimSelector::Param(p), Some(v)) => {
            format!("names volume `{v}` through its `{p}` param (`selector_param`)")
        }
        (ClaimSelector::Param(p), None) => {
            format!("leaves its `{p}` param, the claim's `selector_param`, empty")
        }
        (ClaimSelector::Runtime, _) => "names its volume at runtime".to_string(),
        _ => "names no volume".to_string(),
    }
}

/// Check how a graph's modules reach their contract providers.
///
/// **One provider per selector.** The loader registers a module as the
/// provider of what it provides when its `module_new` returns Ready, in
/// module-index order. The
/// class-byte dispatch path takes the top-most unkeyed (selector 0) layer,
/// and a second unkeyed provider of the same surface silently shadows the
/// first: two `fat32` volumes without distinct `volume:` selectors do not
/// resolve by path — every `FS_OPEN` reaches the same one and the other drive
/// is unreachable. Two providers of a surface with one `volume:` collide the
/// same way. Both are refused, naming the two modules. Several providers of
/// one surface are allowed when each declares a distinct `volume:`: they
/// register as instance-keyed layers a `mount` module routes between.
///
/// **Each claim reaches a provider.** A `[[resources]]` claim reaches the
/// provider its selector names (`selector`, `selector_param`, each volume a
/// `selector_table` names; `ClaimSelector`),
/// or, naming none, the contract's default — the top-most unkeyed module
/// layer, else the platform's own provider ([`platform_contracts`]), else
/// `UNKNOWN_OP`. Refused, naming the module, its claim and the fix:
/// - a claim that names no volume in a graph whose module providers of the
///   contract are all keyed: nothing in the graph answers it;
/// - a claim that names a volume no provider in the graph declares
///   (`NO_DEVICE` at runtime), or `platform` where the target's platform does
///   not answer the contract for these modules;
/// - a `selector_table` entry that is not `prefix=volume`, which the module
///   skips;
/// - a claim that names no volume and reaches the graph's default provider
///   while feeding it through the wiring: the provider cannot answer the
///   module until the module has served it;
/// - a provider naming the volume it reaches with its own `volume` param,
///   the key that names the volume it provides.
///
/// A `selector_runtime` claim is chosen by the module as it runs and is not
/// checked; a provider's claim on its own contract that names no volume is
/// its use of the layers below it, and is not checked either.
pub fn validate_single_provider(
    config: &Value,
    module_names: &[String],
    manifests: &HashMap<String, Manifest>,
    reach: ProviderReach<'_>,
) -> Result<()> {
    use crate::manifest::ClaimSelector;

    // (surface, selector) -> first module declaring it. A later module
    // with the SAME (surface, selector) would shadow it at runtime.
    let volumes: HashMap<&str, String> = module_names
        .iter()
        .map(|n| (n.as_str(), provider_volume(config, n)))
        .collect();
    // Keyed by the layer's scope too: a workload-scoped layer and an
    // owner-scoped one are never visible to the same caller
    // (`provider::layer_visible`), so they do not collide.
    let mut seen: HashMap<(&str, &str, bool), &str> = HashMap::new();
    // (contract, provider) a host provider serves by name beside the
    // platform's (`host_provider::keyed_by`), which stays the default.
    let mut by_name: std::collections::HashSet<(&str, &str)> = std::collections::HashSet::new();
    for name in module_names {
        let Some(m) = manifests.get(name) else {
            continue;
        };
        let volume = volumes[name.as_str()].as_str();
        // A host lane serving a contract registers as its provider as surely
        // as a module that declares it: the default, or, for a contract the
        // platform serves as well, by the name the runtime binds it under.
        let lane_served = lane_served_contracts(config, name, manifests);
        for surface in m
            .provides
            .iter()
            .map(String::as_str)
            .chain(lane_served.iter().copied())
        {
            if NON_DISPATCH_SURFACES.contains(&surface) {
                continue;
            }
            let named = lane_served
                .contains(&surface)
                .then(|| fluxor_contracts::host_provider::keyed_by(surface_contract(surface)))
                .flatten();
            if named.is_some() {
                by_name.insert((surface_contract(surface), name.as_str()));
            }
            let sel = named.unwrap_or(volume);
            if sel == PLATFORM_SELECTOR {
                return Err(Error::Config(format!(
                    "`{name}` provides `{surface}` with `volume = \"{sel}\"`, a name reserved for \
                     the platform's own provider of the contract (a consumer reaches the host \
                     filesystem beneath the graph through it). The kernel refuses to register a \
                     module under it; pick another `volume:`."
                )));
            }
            let key = (surface, sel, m.workload_scope);
            match seen.get(&key) {
                None => {
                    seen.insert(key, name.as_str());
                }
                Some(earlier) if *earlier == name.as_str() => {}
                Some(earlier) => {
                    let by_lane = lane_served.contains(&surface)
                        || lane_served_contracts(config, earlier, manifests).contains(&surface);
                    let detail = if let Some(n) = named {
                        format!(
                            "both serve `{surface}` through a host provider under the name `{n}`, \
                             beside the platform's; a graph has one of each."
                        )
                    } else if by_lane {
                        format!(
                            "one serves `{surface}` through a host provider and both would be its \
                             default provider; a graph has one. On a process host the host provider serves \
                             the node's `{surface}`; a stack of the graph's own (`ip` over a device) \
                             goes in another graph."
                        )
                    } else if sel.is_empty() {
                        format!(
                            "both are default (unkeyed) `{surface}` providers, so `{name}` silently \
                             shadows `{earlier}` at runtime — whatever `{earlier}` backs becomes \
                             unreachable with no diagnostic. Give each a distinct `volume:` param \
                             and route between them with a `mount` module, or split them across \
                             graphs."
                        )
                    } else {
                        format!(
                            "both declare `volume = \"{sel}\"` for `{surface}`, so their provider \
                             registrations collide. Give each volume backend a distinct `volume:`."
                        )
                    };
                    return Err(Error::Config(format!(
                        "two modules provide the contract `{surface}`: `{earlier}` and `{name}` — {detail}"
                    )));
                }
            }
        }
    }

    // Each contract's default (unkeyed) module provider and keyed providers.
    let mut keyed: std::collections::BTreeMap<&str, Vec<(&str, &str)>> =
        std::collections::BTreeMap::new();
    let mut default_of: HashMap<&str, &str> = HashMap::new();
    for (&(surface, sel, workload_scope), &provider) in &seen {
        // What the claimants here can reach: a workload-scoped layer serves
        // callers acting with an authority of their own, never a node
        // module (`provider::layer_visible`).
        if workload_scope && reach.caller == ProviderCaller::Node {
            continue;
        }
        let contract = surface_contract(surface);
        if sel.is_empty() {
            default_of.insert(contract, provider);
        } else {
            keyed.entry(contract).or_default().push((provider, sel));
        }
    }
    for providers in keyed.values_mut() {
        providers.sort_unstable();
    }
    let platform = reach
        .runtime
        .and_then(|r| platform_contracts(r, reach.caller, reach.project).map(|c| (r, c)));
    let whose = match reach.caller {
        ProviderCaller::Node => "the node's own modules",
        ProviderCaller::Workload => "a workload's modules",
    };

    for name in module_names {
        let Some(m) = manifests.get(name) else {
            continue;
        };
        for claim in &m.resources {
            // A claim the instance's configuration never exercises
            // (`active_when_params`, none of them set) makes no call, so it
            // reaches no provider.
            if !claim_exercised(config, name, claim) {
                continue;
            }
            let contract = crate::manifest::contract_name_to_str(claim.device_class);
            let provides_it = m.provides.iter().any(|s| surface_contract(s) == contract);
            if provides_it {
                if let ClaimSelector::Param(param) = &claim.selector {
                    if param == "volume" {
                        return Err(Error::Config(format!(
                            "`{name}` provides `{contract}` and its `{contract}` claim names the \
                             volume it reaches with `selector_param = \"volume\"`, the param that \
                             names the volume it provides: one value cannot be both. Name the \
                             volume it reaches with a param of its own, or choose it at runtime \
                             (`selector_runtime = true`)."
                        )));
                    }
                }
            }
            // Each volume the claim reaches, with how the claim names it.
            let targets: Vec<(String, Option<String>)> = match &claim.selector {
                ClaimSelector::Runtime => continue,
                ClaimSelector::Default => vec![(claim_names(&claim.selector, None), None)],
                ClaimSelector::Fixed(v) => {
                    vec![(claim_names(&claim.selector, Some(v)), Some(v.clone()))]
                }
                ClaimSelector::Param(param) => {
                    let v = instance_str_param(config, name, param).filter(|v| !v.is_empty());
                    vec![(claim_names(&claim.selector, v.as_deref()), v)]
                }
                ClaimSelector::Table(param) => {
                    let table = instance_str_param(config, name, param).unwrap_or_default();
                    let mut targets = Vec::new();
                    for entry in table.split(';').filter(|e| !e.trim().is_empty()) {
                        let Some((prefix, volume)) = entry
                            .split_once('=')
                            .filter(|(p, v)| !p.is_empty() && !v.is_empty())
                        else {
                            return Err(Error::Config(format!(
                                "`{name}`'s `{param}` entry `{entry}` is not `prefix=volume`, so \
                                 `{name}` skips it and nothing is mounted there. Write it as \
                                 `<path prefix>=<volume>`, entries separated by `;`."
                            )));
                        };
                        targets.push((
                            format!(
                                "mounts `{prefix}` on volume `{volume}` (its `{param}` param, \
                                 the claim's `selector_table`)"
                            ),
                            Some(volume.to_string()),
                        ));
                    }
                    targets
                }
            };
            for (how, volume) in targets {
                match volume {
                    None if provides_it => {}
                    None => {
                        if let Some(&provider) = default_of.get(contract) {
                            if let Some(path) =
                                wiring_path(config, manifests, name, provider, contract)
                            {
                                return Err(Error::Config(format!(
                                    "`{name}`'s `{contract}` claim {how}, so it reaches the graph's \
                                     default `{contract}` provider, `{provider}`, which it feeds \
                                     (`{}`). `{provider}` cannot answer `{name}` until `{name}` has \
                                     served it (a `fat32` answers RETRY until its volume is \
                                     mounted), so neither comes up. Name the provider `{name}` \
                                     reaches: `{PLATFORM_SELECTOR}` for the target's own, or a keyed \
                                     volume (`selector` or `selector_param` on the claim).",
                                    path.join("` → `")
                                )));
                            }
                            continue;
                        }
                        let Some(backends) = keyed.get(contract) else {
                            continue;
                        };
                        // A provider served by name beside the platform's is
                        // reached by that name; the default claim reaches the
                        // platform's own, as the runtime binds them.
                        let platform_serves = platform
                            .as_ref()
                            .is_none_or(|(_, served)| served.iter().any(|c| c == contract));
                        if platform_serves
                            && backends
                                .iter()
                                .all(|(b, _)| by_name.contains(&(contract, *b)))
                        {
                            continue;
                        }
                        let list = backends
                            .iter()
                            .map(|(b, v)| format!("`{b}` (volume `{v}`)"))
                            .collect::<Vec<_>>()
                            .join(", ");
                        let fate = match platform {
                            Some((runtime, served)) if served.iter().any(|c| c == contract) => format!(
                                "on {runtime} the call reaches the platform's own `{contract}` \
                                 provider, not these volumes"
                            ),
                            Some((runtime, _)) => format!(
                                "on {runtime} the platform answers no `{contract}` call of \
                                 {whose}, so the kernel returns UNKNOWN_OP"
                            ),
                            None => format!(
                                "the call reaches the platform's own `{contract}` provider where the \
                                 target has one, and answers UNKNOWN_OP where it has none"
                            ),
                        };
                        return Err(Error::Config(format!(
                            "`{name}`'s `{contract}` claim {how}, and every provider of `{contract}` \
                             in the graph is instance-keyed: {list}; {fate}. Name the volume \
                             (`selector` or `selector_param` on the claim), add a router that \
                             provides `{contract}` with no `volume:` (the `mount` module), or drop \
                             `volume:` from the single backend that should serve it."
                        )));
                    }
                    Some(v) if v == PLATFORM_SELECTOR => {
                        let Some((runtime, served)) = &platform else {
                            continue;
                        };
                        if !served.iter().any(|c| c == contract) {
                            return Err(Error::Config(format!(
                                "`{name}`'s `{contract}` claim {how}, the platform's own provider, \
                                 which on {runtime} answers no `{contract}` call of {whose}. Name a \
                                 volume a provider in the graph declares."
                            )));
                        }
                    }
                    Some(v) => {
                        let declared = keyed
                            .get(contract)
                            .is_some_and(|b| b.iter().any(|(_, vol)| *vol == v));
                        if !declared {
                            let known = keyed
                                .get(contract)
                                .map(|b| {
                                    b.iter()
                                        .map(|(_, vol)| format!("`{vol}`"))
                                        .collect::<Vec<_>>()
                                        .join(", ")
                                })
                                .unwrap_or_else(|| "none".to_string());
                            return Err(Error::Config(format!(
                                "`{name}`'s `{contract}` claim {how}, which no provider in the graph \
                                 declares (`volume:` on a `{contract}` provider; declared: \
                                 {known}), so the call would answer NO_DEVICE at runtime. Name a \
                                 declared volume, `{PLATFORM_SELECTOR}` for the target's own \
                                 provider, or add the backend."
                            )));
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

/// Reject `fault_policy: restart` for a module whose manifest does not
/// attest that it can resume after an arbitrary fault, and for any module that
/// provides a contract or surface.
///
/// The kernel's restart path releases everything the module registered or
/// opened — its events, timers, platform handles, provider layers and mailbox
/// lends — flushes every connected input / output / control channel,
/// and then resumes the **same** state allocation: state is not zeroed and
/// `module_new` is not re-called. A module carrying an invariant across
/// steps therefore resumes with its own bookkeeping describing handles
/// and in-flight work that no longer exist — silent corruption, not
/// recovery. Nothing at instantiation time can infer whether that is
/// safe, so the module attests it in its own manifest
/// (`resume_after_fault = true`) and this is where the claim is required.
///
/// A module that provides something cannot attest at all: its provider layer
/// and handlers are among what the restart releases, and nothing registers
/// them again, so it would run on as a provider no consumer can reach.
///
/// Nor is it available to a store subscriber, which the composer refuses
/// once it has counted each instance's declared demand
/// (`refuse_restart_of_subscribers`); a type whose every instance subscribes
/// cannot attest `resume_after_fault` at all (`Manifest` refuses the pair).
///
/// A module with no manifest in the map is not gated — the same
/// convention the other validators in this file use for modules supplied
/// from outside the resolved set.
pub fn validate_fault_policy(
    config: &Value,
    module_names: &[String],
    manifests: &HashMap<String, Manifest>,
) -> Result<()> {
    let Some(entries) = config.get("modules").and_then(|m| m.as_array()) else {
        return Ok(());
    };
    for entry in entries {
        let Some(name) = entry.get("name").and_then(|n| n.as_str()) else {
            continue;
        };
        if !module_names.iter().any(|m| m == name) {
            continue;
        }
        if entry.get("fault_policy").and_then(|v| v.as_str()) != Some("restart") {
            continue;
        }
        let Some(m) = manifests.get(name) else {
            continue;
        };
        if !m.provides.is_empty() {
            return Err(Error::Config(format!(
                "module '{name}': fault_policy = \"restart\" is not available to a module that \
                 provides {}. The restart releases the provider layer the module registered and does \
                 not run `module_new` again, so the \
                 module would resume as a provider nothing can reach. Choose \
                 `fault_policy: \"skip\"` to terminate it.",
                m.provides.join(", ")
            )));
        }
        if m.resume_after_fault {
            continue;
        }
        return Err(Error::Config(format!(
            "module '{name}': fault_policy = \"restart\" requires the module to attest \
             that it can resume after a fault, and `{name}`'s manifest does not. \
             This policy does NOT re-instantiate the module: it releases every handle, \
             provider layer and lend the module holds, flushes every connected channel, and resumes the \
             SAME state allocation without zeroing it and without re-running \
             `module_new`. A module with state that spans steps therefore resumes with \
             stale handles and stale bookkeeping. Either add `resume_after_fault = true` \
             to `{name}`'s manifest.toml (only if every externally visible transition \
             completes inside one step, no provider handle is held across steps, and \
             discarding in-flight channel data loses nothing the module's protocol does \
             not already treat as loss), or choose `fault_policy: \"skip\"` to terminate \
             the module and let the operator drain and reload."
        )));
    }
    Ok(())
}

/// Reject a graph in which a module provider and a module whose
/// `requires_contract` it serves sit in different execution domains, and a
/// provider outside the primary domain (`execution.domains[0]`, where a
/// module without `domain:` runs) on a node that admits live-added
/// workloads.
///
/// A provider call runs the provider's code in the caller's frame, on the
/// caller's core (`in_provider_frame`), while a module heap is touched from
/// one core only — and a provider grows its heap inside those calls. A
/// caller in another domain would run the provider on a second core, against
/// a heap and state its own steps touch on the first. A live-added workload
/// lands in the primary domain unless it names another, and the composer
/// cannot see which it will name, so a provider any workload may reach
/// stays there. The rule is general: it holds for every module-providable
/// contract (`manifest::provider_contracts`), not only the store.
///
/// `modules` is every module the composer validates — the node graph and the
/// resident workloads' modules — each with its manifest by name. The node
/// admits live-added workloads when its kernel holds owners beside the
/// system's and the plan leaves the owners pool a reserve (the `capacity:`
/// entry, else the profile's default) — `target` names the kernel.
pub fn validate_provider_domains(
    config: &Value,
    modules: &[Value],
    manifests: &HashMap<String, Manifest>,
    target: &str,
) -> Result<()> {
    // (name, domain id, domain name, manifest) of every module with one.
    let mut placed = Vec::new();
    for m in modules {
        let Some(name) = m.get("name").and_then(|n| n.as_str()) else {
            continue;
        };
        let Some(manifest) = manifests.get(name) else {
            continue;
        };
        let domain = resolve_domain_id(m, config)?;
        let domain_name = m
            .get("domain")
            .and_then(|d| d.as_str())
            .unwrap_or("the primary domain")
            .to_string();
        placed.push((name, domain, domain_name, manifest, m));
    }
    let live_adds = config
        .get("capacity")
        .and_then(|c| c.get("owners"))
        .and_then(Value::as_u64)
        .or_else(|| crate::capacity::kernel_pool_default_reserve(target, "owners"))
        .unwrap_or(0)
        > 0;
    for &(provider, p_domain, ref p_domain_name, pm, _) in &placed {
        for contract in &pm.provides {
            if !crate::manifest::provider_contracts().contains(&contract.as_str()) {
                continue; // a surface (`file.data`), not a dispatched contract
            }
            let Ok(id) = crate::manifest::contract_id_from_name(contract) else {
                continue;
            };
            if live_adds && p_domain != 0 {
                return Err(Error::Config(format!(
                    "module '{provider}' provides `{contract}` from domain '{p_domain_name}', \
                     but this node admits live-added workloads (its owners pool keeps a \
                     reserve), and a workload may call it from the primary domain. A provider \
                     call runs the provider's code on the caller's core, and a module heap is \
                     touched from one core only. Move '{provider}' to the primary domain \
                     (`execution.domains[0]`, or drop its `domain:`), or set \
                     `capacity: {{ owners: 0 }}` if this node never admits a workload."
                )));
            }
            for &(caller, c_domain, ref c_domain_name, cm, entry) in &placed {
                // Only a claim the caller's configuration exercises makes
                // the call (`active_when_params`).
                let calls = cm.resources.iter().any(|r| {
                    r.device_class == id
                        && r.exercised_by(|p| {
                            entry_str_param(config, entry, p)
                                .or_else(|| entry_structured_param(entry, p))
                        })
                });
                if caller == provider || c_domain == p_domain || !calls {
                    continue;
                }
                return Err(Error::Config(format!(
                    "module '{caller}' (domain '{c_domain_name}') requires `{contract}`, which \
                     module '{provider}' provides from domain '{p_domain_name}'. A provider \
                     call runs the provider's code in the caller's frame, on the caller's \
                     core, and a module heap is touched from one core only — so a module \
                     provider and every module it serves share a domain. Place both in the \
                     same domain."
                )));
            }
        }
    }
    Ok(())
}

/// The deadline the step guard holds `module`'s steps to on target
/// `target`, as the kernel answers it (`query_key::STEP_DEADLINE`): its
/// `step_deadline_us`, else the target's (`[kernel] step_deadline_us`, a
/// board's over its silicon's), else the kernel default; or its declared
/// `step_deadline_burst_us` when that is shorter. With what set it.
fn guard_deadline_us(module: &Value, name: &str, target: &str) -> Result<(u32, &'static str)> {
    let step = match yaml_u32_setting(module, "step_deadline_us", name)? {
        Some(d) if d > 0 => (d, "its `step_deadline_us`"),
        _ => {
            let stated = crate::target::catalog_target(target)
                .and_then(|t| t.value("kernel", "step_deadline_us"))
                .and_then(toml::Value::as_integer)
                .and_then(|v| u32::try_from(v).ok())
                .filter(|&v| v > 0);
            (
                stated.unwrap_or(DEFAULT_STEP_DEADLINE_US),
                "the target's step deadline",
            )
        }
    };
    Ok(
        match yaml_u32_setting(module, "step_deadline_burst_us", name)? {
            Some(b) if b > 0 && b < step.0 => (b, "its `step_deadline_burst_us`"),
            _ => step,
        },
    )
}

/// Refuse a graph in which a module provider's paced work cannot fit the
/// steps it is charged to.
///
/// A provider call runs in its caller's step and the step guard charges it
/// there; a provider that paces heavy work (a key vault's signature, a
/// public key's derivation) spends a share of that step derived from the
/// deadline the guard enforces, and refuses a call whose share cannot hold
/// its dearest unit (`TIMED_OUT`). Such a provider states the least
/// deadline that holds it, per module ABI, as `[capacities]
/// min_caller_deadline_us`. Every module that calls it, by a claim its
/// configuration exercises, and the provider itself (its own steps pace the
/// same work) must run under a guard deadline at least that: the step
/// deadline, a shorter declared burst deadline, or the target's default.
pub fn validate_provider_call_deadlines(
    config: &Value,
    modules: &[Value],
    manifests: &HashMap<String, Manifest>,
    target: &str,
) -> Result<()> {
    let placed: Vec<(&str, &Manifest, &Value)> = modules
        .iter()
        .filter_map(|m| {
            let name = m.get("name").and_then(Value::as_str)?;
            Some((name, manifests.get(name)?, m))
        })
        .collect();
    for &(provider, pm, p_entry) in &placed {
        let min = pm
            .capacities
            .get(crate::manifest::MIN_CALLER_DEADLINE_KEY)
            .copied()
            .unwrap_or(0);
        if min == 0 {
            continue;
        }
        let (own, why) = guard_deadline_us(p_entry, provider, target)?;
        if own < min {
            return Err(Error::Config(format!(
                "module '{provider}' paces its work to the step it runs in, and on target \
                 '{target}' needs a step deadline of at least {min} us for its dearest unit \
                 (`[capacities] {key}`); its own steps run under {own} us ({why}). Raise its \
                 `step_deadline_us`, and any `step_deadline_burst_us`, to {min} or more.",
                key = crate::manifest::MIN_CALLER_DEADLINE_KEY,
            )));
        }
        for contract in &pm.provides {
            if !crate::manifest::provider_contracts().contains(&contract.as_str()) {
                continue;
            }
            let Ok(id) = crate::manifest::contract_id_from_name(contract) else {
                continue;
            };
            for &(caller, cm, entry) in &placed {
                let calls = cm.resources.iter().any(|r| {
                    r.device_class == id
                        && r.exercised_by(|p| {
                            entry_str_param(config, entry, p)
                                .or_else(|| entry_structured_param(entry, p))
                        })
                });
                if caller == provider || !calls {
                    continue;
                }
                let (deadline, why) = guard_deadline_us(entry, caller, target)?;
                if deadline < min {
                    return Err(Error::Config(format!(
                        "module '{caller}' calls `{contract}` on '{provider}', which paces \
                         each call to the step it is charged to and on target '{target}' \
                         needs a step deadline of at least {min} us for its dearest unit \
                         (`[capacities] {key}`). '{caller}' runs under {deadline} us ({why}), \
                         so every paced call would answer TIMED_OUT. Raise its \
                         `step_deadline_us`, and any `step_deadline_burst_us`, to {min} or \
                         more.",
                        key = crate::manifest::MIN_CALLER_DEADLINE_KEY,
                    )));
                }
            }
        }
    }
    Ok(())
}

/// Refuse a graph whose edge contracts do not meet across their edges.
///
/// A port that reaches an edge contract (`contract = "storage.block"`) binds
/// it through its one edge (`kernel::BIND` with `bind::PORT`), and the kernel
/// routes every op to the module at the other end. So, for every such port:
///
///   1. it has exactly one edge — an input wired from one producer, an output
///      feeding one consumer — since a port reaching several modules names
///      none of them;
///   2. the peer's port on that edge serves the contract (`serves = ...`),
///      or, for a port whose module works on without it
///      (`contract_optional = true`), serves none;
///   3. a serving port answers one client: its consumers' lends are bound to
///      the server's own port on the edge, so two clients on one served port
///      would collide;
///   4. both modules share an execution domain: the server's code runs in
///      the client's frame, on the client's core, as every provider call
///      does (see [`validate_provider_domains`]).
///
/// FAILS OPEN on a module whose manifest could not be resolved, like
/// [`validate_port_capabilities`].
pub fn validate_edge_contracts(
    config: &Value,
    modules: &[Value],
    manifests: &HashMap<String, Manifest>,
) -> Result<()> {
    let wiring = match config.get("wiring").and_then(|w| w.as_array()) {
        Some(w) => w,
        None => return Ok(()),
    };
    let port_of = |spec: &str| -> Option<crate::manifest::PortSpec> {
        let (module, port) = spec.split_once('.')?;
        manifests
            .get(module)?
            .ports
            .iter()
            .find(|p| p.name.as_deref() == Some(port))
            .cloned()
    };
    let domain_of = |module: &str| -> Result<Option<(u8, String)>> {
        let Some(m) = modules
            .iter()
            .find(|m| m.get("name").and_then(|n| n.as_str()) == Some(module))
        else {
            return Ok(None);
        };
        let name = m
            .get("domain")
            .and_then(|d| d.as_str())
            .unwrap_or("the primary domain")
            .to_string();
        Ok(Some((resolve_domain_id(m, config)?, name)))
    };
    // Every endpoint's edges, by "module.port".
    let mut edges_of: HashMap<String, Vec<String>> = HashMap::new();
    for entry in wiring {
        let (Some(from), Some(to)) = (
            entry.get("from").and_then(|v| v.as_str()),
            entry.get("to").and_then(|v| v.as_str()),
        ) else {
            continue;
        };
        edges_of
            .entry(from.to_string())
            .or_default()
            .push(to.to_string());
        edges_of
            .entry(to.to_string())
            .or_default()
            .push(from.to_string());
    }
    let mut ends: Vec<_> = edges_of.iter().collect();
    ends.sort();
    for (end, peers) in ends {
        let Some(spec) = port_of(end) else {
            continue;
        };
        if let Some(served) = &spec.serves {
            let clients: Vec<&String> = peers
                .iter()
                .filter(|p| port_of(p).and_then(|s| s.contract).as_deref() == Some(served))
                .collect();
            if clients.len() > 1 {
                return Err(Error::Config(format!(
                    "`{end}` serves `{served}` to {}. A served port answers the one client \
                     wired to it; give each client its own source, or put one client in \
                     front of the rest.",
                    clients
                        .iter()
                        .map(|c| format!("`{c}`"))
                        .collect::<Vec<_>>()
                        .join(" and "),
                )));
            }
        }
        let Some(wanted) = &spec.contract else {
            continue;
        };
        if peers.len() != 1 {
            return Err(Error::Config(format!(
                "`{end}` reaches the edge contract `{wanted}`, which it binds through its one \
                 edge, but it is wired to {}. Wire it to exactly one module that serves \
                 `{wanted}`.",
                if peers.is_empty() {
                    "nothing".to_string()
                } else {
                    peers
                        .iter()
                        .map(|p| format!("`{p}`"))
                        .collect::<Vec<_>>()
                        .join(" and ")
                },
            )));
        }
        let peer = &peers[0];
        let (Some((client_mod, _)), Some((peer_mod, _))) =
            (end.split_once('.'), peer.split_once('.'))
        else {
            continue;
        };
        if !manifests.contains_key(peer_mod) {
            continue;
        }
        let serves = port_of(peer).and_then(|p| p.serves);
        if serves.is_none() && spec.contract_optional {
            continue;
        }
        if serves.as_deref() != Some(wanted.as_str()) {
            return Err(Error::Config(format!(
                "`{end}` reaches `{wanted}`, but `{peer}` wired to it {}. Wire a port that \
                 declares `serves = \"{wanted}\"`.",
                match serves {
                    Some(other) => format!("serves `{other}`"),
                    None => "serves no edge contract".to_string(),
                },
            )));
        }
        if let (Some((c_dom, c_name)), Some((p_dom, p_name))) =
            (domain_of(client_mod)?, domain_of(peer_mod)?)
        {
            if c_dom != p_dom {
                return Err(Error::Config(format!(
                    "module '{client_mod}' (domain '{c_name}') reaches `{wanted}` served by \
                     module '{peer_mod}' (domain '{p_name}'). A provider call runs the \
                     provider's code in the caller's frame, on the caller's core, and a \
                     module heap is touched from one core only — so the two ends of an edge \
                     contract share a domain. Place both in the same domain."
                )));
            }
        }
    }
    Ok(())
}

/// Validate every `[[ports]] requires_capability` against the module actually
/// wired to that port.
///
/// This is the consumer half of the capability registry. It lives on the EDGE
/// rather than on the module because that is what a capability requirement
/// actually means: a requester's `request_out` needs the thing on the other
/// end of *that wire* to be a publish sink, and a graph-wide "some module declares
/// it" check would pass a config that wired it to a metrics collector.
///
/// Two checks per requiring port:
///
///   1. the peer declares a capability satisfying the requirement, under the
///      same parent-matches-child rule [`cap_satisfies`] applies everywhere
///      else;
///   2. the peer's `max_payload` fact is not smaller than the REQUIRING
///      module's own `max_payload` fact, when both declare one. This is the
///      check with teeth: a provider's ceiling is a property of that
///      provider, not of the protocol it speaks, and a producer wired to one
///      whose backend takes less than it sends is a guaranteed runtime
///      413 refusal that nothing else sees before the graph runs.
///
///      Fact against fact, and NEVER a fact against a port's `max_record`:
///      the two measure different things. `max_record` sizes one whole
///      record — on the exchange surface the record prefix, the head's
///      fixed fields and the target — while `max_payload` is the body
///      alone, which a provider may collect across many records. Port sizing is separately covered anyway:
///      the kernel refuses a wiring whose `max_record` exceeds the granted
///      ring. What a fact adds is what the BACKEND will take, and only
///      another fact states what the producer will send.
///
///      Only a declared fact can be checked. A provider that states no
///      `max_payload` is not assumed to accept everything — it is simply
///      unvalidated here, which is the honest position and the reason
///      declaring the fact is worth doing.
///
/// A requirement may also name a provided surface (`PROVIDER_SURFACES`),
/// satisfied by a peer whose `provides` lists it. An input that requires a
/// surface takes exactly one edge: a `storage.block` source is the channel
/// wired to the consumer, answering on that channel alone, so a second
/// producer into the same input could never be reached. The same holds the
/// other way: the output feeding such an input feeds nothing else. A second
/// edge from it builds as a tee, and a tee carries the stream but no
/// requests, so the second consumer — a `key_vault` wired beside a `fat32`
/// on one `nvme.blocks`, say — waits for ever on a source it never reaches.
///
/// FAILS OPEN on a module whose manifest could not be resolved. A pinned
/// store artifact may carry no `manifest.toml` layer at all, and refusing to
/// build in that case would break every existing graph that composes a
/// sibling-owned provider by digest.
pub fn validate_port_capabilities(
    config: &Value,
    manifests: &HashMap<String, Manifest>,
) -> Result<()> {
    let wiring = match config.get("wiring").and_then(|w| w.as_array()) {
        Some(w) => w,
        None => return Ok(()),
    };

    // ("module", "port") from a `module.port` endpoint spec.
    let split = |spec: &str| -> Option<(String, String)> {
        let (m, p) = spec.split_once('.')?;
        Some((m.to_string(), p.to_string()))
    };

    let port_of = |module: &str, port: &str| -> Option<crate::manifest::PortSpec> {
        manifests
            .get(module)?
            .ports
            .iter()
            .find(|p| p.name.as_deref() == Some(port))
            .cloned()
    };

    let is_surface =
        |wanted: &str| fluxor_contracts::vocabulary::PROVIDER_SURFACES.contains(&wanted);
    let mut surface_edges: HashMap<String, Vec<String>> = HashMap::new();
    // Every edge out of each output, and the surface any of them requires.
    let mut fan_out: HashMap<String, Vec<String>> = HashMap::new();
    let mut surface_sources: HashMap<String, String> = HashMap::new();

    for entry in wiring {
        let Some(from) = entry.get("from").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(to) = entry.get("to").and_then(|v| v.as_str()) else {
            continue;
        };
        let (Some((from_mod, from_port)), Some((to_mod, to_port))) = (split(from), split(to))
        else {
            continue;
        };

        fan_out
            .entry(from.to_string())
            .or_default()
            .push(to.to_string());
        if let Some(wanted) = port_of(&to_mod, &to_port).and_then(|p| p.requires_capability) {
            if is_surface(&wanted) {
                surface_sources.insert(from.to_string(), wanted.clone());
                let sources = surface_edges.entry(to.to_string()).or_default();
                sources.push(from.to_string());
                if sources.len() > 1 {
                    return Err(Error::Config(format!(
                        "`{to}` requires `{wanted}` from exactly one source, but it is wired \
                         from {}. A `{wanted}` source is the one channel wired to its \
                         consumer; wire a single source, or put a transform between them.",
                        sources.join(" and "),
                    )));
                }
            }
        }

        // Both directions: a requirement may sit on the producing or the
        // consuming side of the edge.
        for (req_mod, req_port, peer_mod) in [
            (&from_mod, &from_port, &to_mod),
            (&to_mod, &to_port, &from_mod),
        ] {
            let Some(spec) = port_of(req_mod, req_port) else {
                continue;
            };
            let Some(wanted) = spec.requires_capability.as_deref() else {
                continue;
            };
            // Fail open: unresolvable peer manifest is not a build error.
            let Some(peer) = manifests.get(peer_mod) else {
                continue;
            };

            if is_surface(wanted) {
                if peer.provides.iter().any(|p| p == wanted) {
                    continue;
                }
                return Err(Error::Config(format!(
                    "`{req_mod}.{req_port}` requires `{wanted}`, but `{peer_mod}` wired to it \
                     provides {}. Wire a module that provides `{wanted}`.",
                    if peer.provides.is_empty() {
                        "nothing".to_string()
                    } else {
                        format!("only [{}]", peer.provides.join(", "))
                    },
                )));
            }

            let Some(satisfying) = peer.capabilities.iter().find(|c| cap_satisfies(c, wanted))
            else {
                return Err(Error::Config(format!(
                    "`{req_mod}.{req_port}` requires capability `{wanted}`, but `{peer_mod}` \
                     wired to it declares {}. Wire a provider that declares `{wanted}`, or \
                     add it to that module's `capabilities = [...]`.",
                    if peer.capabilities.is_empty() {
                        "no capabilities".to_string()
                    } else {
                        format!("only [{}]", peer.capabilities.join(", "))
                    },
                )));
            };

            // What the producer says it sends, against what the provider's
            // backend says it takes. Both sides state a payload; neither
            // states the other's framing.
            // Facts may be declared on a PARENT of the capability, since
            // sibling roles share one schema.
            let payload_fact = |m: &Manifest, cap: &str| -> Option<u32> {
                capability_and_parents(cap).find_map(|probe| {
                    m.capability_facts
                        .get(probe)
                        .and_then(|f| f.get("max_payload"))
                        .and_then(|v| v.parse::<u32>().ok())
                })
            };
            let sends = manifests
                .get(req_mod)
                .and_then(|m| payload_fact(m, wanted).or_else(|| payload_fact(m, satisfying)));
            if let (Some(sends), Some(takes)) = (sends, payload_fact(peer, satisfying)) {
                if sends > takes {
                    return Err(Error::Config(format!(
                        "`{req_mod}.{req_port}` sends payloads up to {sends} bytes but \
                         `{peer_mod}` offers `{satisfying}` with max_payload = {takes}. \
                         Every payload above {takes} bytes would be refused at runtime."
                    )));
                }
            }
        }
    }
    let mut tees: Vec<_> = surface_sources
        .iter()
        .filter_map(|(from, wanted)| {
            let to = fan_out.get(from)?;
            (to.len() > 1).then(|| (from.clone(), wanted.clone(), to.clone()))
        })
        .collect();
    tees.sort();
    if let Some((from, wanted, to)) = tees.into_iter().next() {
        return Err(Error::Config(format!(
            "`{from}` is a `{wanted}` source wired to {}. A `{wanted}` source answers the one \
             consumer its channel reaches; a second edge is a tee, which carries no requests, \
             so the others never reach it. Give each consumer its own source (a file through \
             `file_block`, a block window), or put one consumer in front of the rest.",
            to.join(" and "),
        )));
    }
    Ok(())
}

/// What a param a fact is bound to resolves to, for one module instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BoundParam {
    /// The value the graph sets, or the param's schema default.
    Value(u32),
    /// The same, for an enum param: the value and its enum name.
    Named(u32, String),
    /// The module's schema has no integer param of that name.
    NotAnInteger,
    /// The module's schema is not at hand (its artefact is not built).
    NoSchema,
}

/// Resolves the param a fact is bound to: a module entry of the graph and a
/// param name, to its value for that instance.
pub type BoundParamOf<'a> = &'a dyn Fn(&Value, &str) -> Result<BoundParam>;

/// The facts port `port` of instance `spec`'s module carries on this graph:
/// the ones its manifest states, and each param-bound one at the value the
/// instance's param holds. A bound fact whose module schema is not at hand
/// is left undeclared.
fn instance_port_facts(
    config: &Value,
    spec: &str,
    port: &crate::manifest::PortSpec,
    param_of: BoundParamOf<'_>,
) -> Result<std::collections::BTreeMap<String, Vec<String>>> {
    let mut facts = port.facts.clone();
    if port.fact_params.is_empty() {
        return Ok(facts);
    }
    let instance = spec.split_once('.').map_or(spec, |(m, _)| m);
    let empty = Value::Null;
    let entry = config
        .get("modules")
        .and_then(Value::as_array)
        .and_then(|ms| {
            ms.iter()
                .find(|m| m.get("name").and_then(Value::as_str) == Some(instance))
        })
        .unwrap_or(&empty);
    let capability = surface_capability_of(port.content_type);
    let is_set = |fact: &str| set_fact(capability, fact);
    for (fact, v) in bound_fact_values(entry, &port.fact_params, spec, &is_set, param_of)? {
        facts.insert(fact, vec![v]);
    }
    Ok(facts)
}

/// The surface capability of content type index `ct`, if it has one.
fn surface_capability_of(ct: u8) -> Option<&'static str> {
    let name = crate::manifest::CONTENT_TYPES.get(usize::from(ct))?;
    fluxor_contracts::vocabulary::surface_capability(name)
}

/// Whether `fact` is a set fact of `capability` (subset-compared).
fn set_fact(capability: Option<&str>, fact: &str) -> bool {
    use fluxor_contracts::vocabulary::{fact_rule, facts_for, FactRule};
    capability
        .and_then(facts_for)
        .and_then(|schema| schema.iter().find(|(n, _)| *n == fact))
        .is_some_and(|&(_, admitted)| fact_rule(fact, admitted) == FactRule::Subset)
}

/// The value of each param-bound fact in `bindings` (fact to param) for the
/// module instance `entry`, `what` naming the port or capability for the
/// refusal: a number, or for a set fact (`is_set`) the enum name of the
/// param's value. A fact whose module schema is not at hand is left out.
fn bound_fact_values(
    entry: &Value,
    bindings: &std::collections::BTreeMap<String, String>,
    what: &str,
    is_set: &dyn Fn(&str) -> bool,
    param_of: BoundParamOf<'_>,
) -> Result<Vec<(String, String)>> {
    let instance = entry.get("name").and_then(Value::as_str).unwrap_or("?");
    let mut out = Vec::with_capacity(bindings.len());
    for (fact, param) in bindings {
        match (param_of(entry, param)?, is_set(fact)) {
            (BoundParam::Named(_, name), true) => out.push((fact.clone(), name)),
            (BoundParam::Value(v), true) => {
                return Err(Error::Config(format!(
                    "`{what}`: set fact `{fact}` is bound to param `{param}`, whose value {v} \
                     names none of module `{instance}`'s enum values"
                )))
            }
            (BoundParam::Value(v) | BoundParam::Named(v, _), false) => {
                out.push((fact.clone(), v.to_string()))
            }
            (BoundParam::NotAnInteger, _) => {
                return Err(Error::Config(format!(
                    "`{what}`: fact `{fact}` is bound to param `{param}`, which module \
                     `{instance}` does not declare as an integer param (u8, u16 or u32)"
                )))
            }
            (BoundParam::NoSchema, _) => {}
        }
    }
    Ok(out)
}

/// Write each instance's param-bound capability facts
/// (`Manifest::capability_fact_params`) into its manifest's
/// `capability_facts`, at the value the instance's param holds: what the
/// graph sets, or the param's schema default. `manifests` is keyed by
/// instance name, as the composer loads it, and `modules` is the graph's
/// module list. Every check that reads a capability fact then reads the
/// instance's own.
pub fn bind_capability_facts(
    modules: &[Value],
    manifests: &mut HashMap<String, Manifest>,
    param_of: BoundParamOf<'_>,
) -> Result<()> {
    for entry in modules {
        let Some(name) = entry.get("name").and_then(Value::as_str) else {
            continue;
        };
        let Some(manifest) = manifests.get_mut(name) else {
            continue;
        };
        for (cap, bindings) in manifest.capability_fact_params.clone() {
            let what = format!("{name} {cap}");
            for (fact, v) in bound_fact_values(entry, &bindings, &what, &|_| false, param_of)? {
                manifest
                    .capability_facts
                    .entry(cap.clone())
                    .or_default()
                    .insert(fact, v);
            }
        }
    }
    Ok(())
}

/// Values of a set fact that another of its values takes in, as
/// `(capability, fact, value, within)`: a consumer that declares `within`
/// takes `value` too. One that repaints any box repaints the whole surface,
/// and a consumer whose `damage` is a param's value can state only one of the
/// two.
const VALUES_TAKEN_IN: &[(&str, &str, &str, &str)] = &[("video.draw", "damage", "full", "partial")];

/// Compare the stream facts both ends of each edge declare, and refuse fan-in
/// onto a record-stream input port.
///
/// `[ports.facts]` is the build-time half of a stream's description (the
/// runtime half is the stream's own records). For every fact both ports
/// declare, the producer's terms must fit the consumer's: a set is a subset
/// (everything the producer may send, the consumer takes, by its own name or
/// within a wider value, [`VALUES_TAKEN_IN`]), an exact number is equal, a
/// ceiling is not exceeded, a floor is met. A fact only one end declares is
/// unconstrained on that edge — the honest reading of an undeclared fact —
/// except a fact in `UNDECLARED_IS_NONE`, which a consumer that declares
/// nothing takes none of: a requester whose `request_out` declares an
/// exchange `binding` is refused against a provider whose `request_in` does
/// not speak it.
///
/// A fact that is the subject of a cross-fact rule
/// (`vocabulary::CROSS_FACT_RULES`) is judged by that rule in place of its
/// own row, on every edge of the rule's capability, whether or not the
/// producer declares it.
///
/// A fact bound to a param takes that instance's value through `param_of`.
///
/// Fan-in onto a record-stream input is refused outright. Such a stream is
/// a sequence of records a reader reassembles across reads; a merge
/// interleaves two producers' bytes, and no reader can recover a record
/// boundary from that. Exchange requests are whole records each, so their
/// fan-in stands.
///
/// Fan-in onto an input that declares `one_producer` is refused whatever it
/// carries: its module follows numbers each producer gives out (a pad's
/// slot, a GPU request's correlation), and two producers give out the same
/// ones.
///
/// FAILS OPEN on a module whose manifest could not be resolved, like
/// [`validate_port_capabilities`] and for the same reason.
pub fn validate_port_facts(
    config: &Value,
    manifests: &HashMap<String, Manifest>,
    param_of: BoundParamOf<'_>,
) -> Result<()> {
    use fluxor_contracts::vocabulary::{
        banding_admits, cross_fact_rule, fact_rule, facts_for, surface_capability, FactRule,
        BANDING, CROSS_FACT_RULES, PORT_SCOPED_CAPABILITIES, UNDECLARED_IS_NONE,
    };
    let wiring = match config.get("wiring").and_then(|w| w.as_array()) {
        Some(w) => w,
        None => return Ok(()),
    };
    let port_of = |spec: &str| -> Option<crate::manifest::PortSpec> {
        let (module, port) = spec.split_once('.')?;
        manifests
            .get(module)?
            .ports
            .iter()
            .find(|p| p.name.as_deref() == Some(port))
            .cloned()
    };
    let surface = |p: &crate::manifest::PortSpec| -> Option<&'static str> {
        crate::manifest::CONTENT_TYPES
            .get(p.content_type as usize)
            .and_then(|ct| surface_capability(ct))
            .filter(|c| PORT_SCOPED_CAPABILITIES.contains(c))
    };
    let number = |v: Option<&Vec<String>>| -> Option<u32> { v?.first()?.parse::<u32>().ok() };

    let mut producers_into: HashMap<&str, Vec<&str>> = HashMap::new();
    let mut into_one: HashMap<&str, &str> = HashMap::new();
    for entry in wiring {
        let (Some(from), Some(to)) = (
            entry.get("from").and_then(|v| v.as_str()),
            entry.get("to").and_then(|v| v.as_str()),
        ) else {
            continue;
        };
        let in_port = port_of(to);
        if in_port.as_ref().is_some_and(|p| p.one_producer) {
            if let Some(first) = into_one.insert(to, from) {
                return Err(Error::Config(format!(
                    "`{to}` takes one producer (`one_producer`), but `{first}` and `{from}` \
                     are both wired to it. It follows the numbers its producer gives out, and \
                     two producers give out the same ones. Wire one, and the second to an input \
                     of its own or to another instance of the module.",
                )));
            }
        }
        let (Some(out_port), Some(in_port)) = (port_of(from), in_port) else {
            continue;
        };
        let Some(capability) = surface(&in_port) else {
            continue;
        };
        if capability != "exchange.request" {
            producers_into.entry(to).or_default().push(from);
        }
        let out_facts = instance_port_facts(config, from, &out_port, param_of)?;
        let in_facts = instance_port_facts(config, to, &in_port, param_of)?;

        let schema = facts_for(capability).unwrap_or(&[]);
        let none: Vec<String> = Vec::new();
        for (fact, sent) in &out_facts {
            if cross_fact_rule(capability, fact).is_some() {
                continue;
            }
            // A cross-fact rule's gate at 0 on the consumer hands the edge
            // to that rule: `frame_bytes = 0` is a consumer that retains no
            // frame, not one whose frames are at most 0 bytes.
            if CROSS_FACT_RULES
                .iter()
                .any(|r| r.capability == capability && r.gate == fact)
                && number(in_facts.get(fact)) == Some(0)
            {
                continue;
            }
            let taken = match in_facts.get(fact) {
                Some(taken) => taken,
                None if UNDECLARED_IS_NONE.contains(&(capability, fact.as_str())) => &none,
                None => continue,
            };
            let Some(&(_, admitted)) = schema.iter().find(|(n, _)| n == fact) else {
                continue;
            };
            let refuse = |why: String| {
                Err(Error::Config(format!(
                    "`{from}` -> `{to}`: {why} ({capability} fact `{fact}`: producer \
                     declares [{}], consumer declares [{}])",
                    sent.join(", "),
                    taken.join(", "),
                )))
            };
            match fact_rule(fact, admitted) {
                FactRule::Subset => {
                    let takes = |sent: &str| {
                        taken.iter().any(|t| {
                            let within = (capability, fact.as_str(), sent, t.as_str());
                            t == sent || VALUES_TAKEN_IN.contains(&within)
                        })
                    };
                    let missing: Vec<&str> = sent
                        .iter()
                        .map(String::as_str)
                        .filter(|v| !takes(v))
                        .collect();
                    if !missing.is_empty() {
                        return refuse(format!(
                            "the producer may send {} which the consumer cannot take",
                            missing.join(", ")
                        ));
                    }
                }
                FactRule::Exact => {
                    if sent != taken {
                        return refuse("the two ends disagree".to_string());
                    }
                }
                FactRule::Ceiling => {
                    if let (Some(s), Some(t)) = (number(Some(sent)), number(Some(taken))) {
                        if s > t {
                            return refuse(format!(
                                "the producer goes up to {s} but the consumer takes at most {t}"
                            ));
                        }
                    }
                }
                FactRule::Floor => {
                    if let (Some(s), Some(t)) = (number(Some(sent)), number(Some(taken))) {
                        if t > s {
                            return refuse(format!(
                                "the consumer needs at least {t} but the producer sustains {s}"
                            ));
                        }
                    }
                }
            }
        }
        for rule in CROSS_FACT_RULES
            .iter()
            .filter(|r| r.capability == capability)
        {
            let gate = number(in_facts.get(rule.gate));
            let sent = number(out_facts.get(rule.fact));
            let taken = number(in_facts.get(rule.fact));
            let show =
                |v: Option<u32>| v.map_or_else(|| "undeclared".to_string(), |n| n.to_string());
            if *rule == BANDING && !banding_admits(gate, sent, taken) {
                return Err(Error::Config(format!(
                    "`{from}` -> `{to}`: the consumer retains no frame (`{gate_name}` = 0), so \
                     the producer must send bands no taller than the consumer's \
                     ({capability} fact `{fact}`: producer declares {}, consumer declares {})",
                    show(sent),
                    show(taken),
                    gate_name = rule.gate,
                    fact = rule.fact,
                )));
            }
        }
    }
    for (to, froms) in producers_into {
        if froms.len() > 1 {
            return Err(Error::Config(format!(
                "`{to}` is a record-stream input fed by {} producers ({}). A record \
                 stream is read as a sequence of records, and merging two interleaves \
                 their bytes past any reader's ability to find a record boundary. Give \
                 each producer its own consumer.",
                froms.len(),
                froms.join(", "),
            )));
        }
    }
    Ok(())
}

/// Admit the graph's execution-envelope claim
/// against what its modules declare. The rule is judged beside the target
/// facts it depends on, in `target_facts::admit_execution_profile`; this is
/// its place in the compose pipeline.
pub fn validate_execution_profile(
    config: &Value,
    module_names: &[String],
    manifests: &HashMap<String, Manifest>,
    target: Option<&str>,
) -> Result<()> {
    crate::target_facts::admit_execution_profile(config, module_names, manifests, target)
}

/// Address parameters no module takes. A connector states `authority`, a
/// server states `port`, and nothing states an address twice, so a graph
/// naming one of these is refused with the key named and the parameter to
/// use, which says more than "unknown param".
const UNSUPPORTED_ADDRESS_KEYS: &[&str] = &[
    "host_ip",
    "registry_ip",
    "endpoint",
    "peer_ip",
    "peer_port",
    "server_ip",
    "server_port",
];

/// Address parameters refused on the types that take an `authority`; the
/// same names are ordinary parameters elsewhere (`host` is a field name a
/// server module may keep).
const UNSUPPORTED_ADDRESS_KEYS_BY_TYPE: &[(&str, &[&str])] = &[
    ("ota_registry", &["host", "registry_port"]),
    ("s3", &["host"]),
    ("websocket", &["host"]),
    (
        "peer_router",
        &[
            "peer0_host",
            "peer0_port",
            "peer1_host",
            "peer1_port",
            "peer2_host",
            "peer2_port",
            "peer3_host",
            "peer3_port",
            "peer4_host",
            "peer4_port",
        ],
    ),
];

/// A module's parameter, written at the top level or nested under
/// `params:` — a graph may use either form, so every rule reads both.
fn module_param<'a>(module: &'a Value, key: &str) -> Option<&'a Value> {
    module
        .get(key)
        .or_else(|| module.get("params").and_then(|p| p.get(key)))
}

/// Every parameter key a module instance carries, in both forms.
fn module_param_keys(module: &Value) -> Vec<&str> {
    let mut keys: Vec<&str> = module
        .as_object()
        .map(|o| o.keys().map(String::as_str).collect())
        .unwrap_or_default();
    if let Some(inner) = module.get("params").and_then(|p| p.as_object()) {
        keys.extend(inner.keys().map(String::as_str));
    }
    keys
}

/// Whether `key` is an unsupported address parameter on a module of type `ty`.
fn is_unsupported_address_key(ty: &str, key: &str) -> bool {
    UNSUPPORTED_ADDRESS_KEYS.contains(&key)
        || UNSUPPORTED_ADDRESS_KEYS_BY_TYPE
            .iter()
            .any(|(t, keys)| *t == ty && keys.contains(&key))
}

/// The `mode` of an instance as text: a number or an enum name, `None`
/// when the graph names none.
fn instance_mode(module: &Value) -> Option<String> {
    match module_param(module, "mode")? {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// Whether an instance of `ty` takes its peer's port from `authority`, so a
/// `port` beside it is a second spelling of one fact.
///
/// Only types whose client-mode `port` is the peer's are here. A `port` that binds is
/// not an authority and stays: `quic` binds its local UDP port in both
/// modes, and a `remote_channel` in `listen` role binds the port it accepts
/// on.
fn dials_in_client_mode(ty: &str, module: &Value) -> bool {
    let mode = instance_mode(module);
    let mode = mode.as_deref();
    match ty {
        "tls_probe" | "ota_registry" => true,
        "http" => matches!(mode, Some("1") | Some("client")),
        "remote_channel" => {
            matches!(
                module_param(module, "role"),
                Some(Value::String(r)) if r == "dial"
            ) || matches!(module_param(module, "role"), Some(Value::Number(n)) if n.as_u64() == Some(1))
        }
        _ => false,
    }
}

/// The host part of an `authority`: a bracketed v6 literal without its
/// brackets, or everything before the one `:port`.
fn authority_host(authority: &str) -> &str {
    if let Some(rest) = authority.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest);
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => host,
        _ => authority,
    }
}

/// The warnings `validate_connector_addressing` prints: a client-mode
/// `tls` instance whose `verify_hostname` is not the host of the
/// `authority` on the connector wired into its `clear_in`. That is the
/// override — a proxy, or a pinned host reached by address — and it is
/// named so nobody mistakes a typo for one.
fn connector_addressing_warnings(config: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let Some(modules) = config.get("modules").and_then(|m| m.as_array()) else {
        return out;
    };
    let wiring = config
        .get("wiring")
        .and_then(|w| w.as_array())
        .cloned()
        .unwrap_or_default();
    for module in modules {
        let Some(name) = module.get("name").and_then(|n| n.as_str()) else {
            continue;
        };
        if instance_type(config, name) != "tls" {
            continue;
        }
        let mode = instance_mode(module);
        if !matches!(mode.as_deref(), None | Some("0") | Some("client")) {
            continue;
        }
        let Some(expected) = module_param(module, "verify_hostname").and_then(|v| v.as_str())
        else {
            continue;
        };
        let clear_in = format!("{name}.clear_in");
        let connector = wiring.iter().find_map(|edge| {
            let to = edge.get("to").and_then(|t| t.as_str())?;
            if to != clear_in {
                return None;
            }
            let from = edge.get("from").and_then(|f| f.as_str())?;
            Some(from.split('.').next().unwrap_or(from).to_string())
        });
        let Some(connector) = connector else {
            continue;
        };
        let Some(authority) = instance_entry(config, &connector)
            .and_then(|m| module_param(m, "authority"))
            .and_then(|a| a.as_str())
        else {
            continue;
        };
        let host = authority_host(authority);
        if !host.eq_ignore_ascii_case(expected) {
            out.push(format!(
                "warning: tls '{name}' verifies '{expected}' but '{connector}' dials \
                 authority '{authority}' (host '{host}'); `verify_hostname` is an override \
                 for a proxy or a pinned host reached by address — drop it to verify the \
                 name the connector dials"
            ));
        }
    }
    out
}

/// Connectors are addressed by `authority` alone. A module instance
/// carrying another address-bearing parameter (`UNSUPPORTED_ADDRESS_KEYS`,
/// or the per-type list) is refused, as is a client-mode `port` beside
/// an `authority`: the port lives inside the authority. A client-mode `tls`
/// whose `verify_hostname` differs from the authority wired into it is a
/// warning naming the override.
pub fn validate_connector_addressing(config: &Value) -> Result<()> {
    check_connector_addressing(config)?;
    for warning in connector_addressing_warnings(config) {
        eprintln!("{warning}");
    }
    Ok(())
}

/// The errors of `validate_connector_addressing`, without its warnings —
/// for a caller that goes on to run the full pipeline, which prints them.
pub fn check_connector_addressing(config: &Value) -> Result<()> {
    if let Some(modules) = config.get("modules").and_then(|m| m.as_array()) {
        for module in modules {
            let Some(name) = module.get("name").and_then(|n| n.as_str()) else {
                continue;
            };
            let ty = instance_type(config, name);
            for key in module_param_keys(module) {
                if is_unsupported_address_key(&ty, key) {
                    return Err(Error::Config(format!(
                        "module '{name}' ({ty}): parameter '{key}' is not accepted; a \
                         connector takes `authority` (`host[:port]`) — a name the network \
                         provider resolves, or a literal"
                    )));
                }
            }
            if module_param(module, "authority").is_some()
                && module_param(module, "port").is_some()
                && dials_in_client_mode(&ty, module)
            {
                return Err(Error::Config(format!(
                    "module '{name}' ({ty}): client-mode `port` beside `authority`: the port \
                     lives inside the authority (`host:port`)"
                )));
            }
        }
    }
    Ok(())
}

/// A `key_vault` instance's integer param `key`, as the graph writes it
/// (number or decimal string, on the entry or under `params:`), else
/// `default`.
fn vault_param_u64(entry: &Value, key: &str, default: u64) -> u64 {
    entry
        .get(key)
        .or_else(|| entry.get("params").and_then(|p| p.get(key)))
        .and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        })
        .unwrap_or(default)
}

/// The `seal` modes, by name and in their enum's order.
const SEAL_MODES: [&str; 3] = ["hardware", "none", "owner"];

/// The `seal` modes a `key_vault` instance may run.
pub(crate) struct SealModes {
    /// Every mode it may run: the one a literal names (`hardware` when it
    /// names none), or those a provisioned seal's `allow` lists (every mode
    /// without one).
    pub modes: Vec<&'static str>,
    /// A provisioned seal's default: the mode of a node whose record lacks
    /// its key.
    pub default: Option<&'static str>,
    /// The node's provisioning record names the mode, at boot.
    pub provisioned: bool,
}

impl SealModes {
    /// Whether it may run `mode`.
    pub fn may(&self, mode: &str) -> bool {
        self.modes.contains(&mode)
    }

    /// The one mode the graph names: a literal's.
    pub fn literal(&self) -> Option<&'static str> {
        (!self.provisioned).then(|| self.modes[0])
    }
}

/// A seal mode by name or number (`hardware` 0, `none` 1, `owner` 2).
fn seal_mode_of(v: &Value) -> Result<&'static str> {
    SEAL_MODES
        .iter()
        .enumerate()
        .find(|&(i, &name)| v.as_str() == Some(name) || v.as_u64() == Some(i as u64))
        .map(|(_, &name)| name)
        .ok_or_else(|| {
            Error::Config(format!(
                "`seal: {v}` is not a key_vault seal mode: hardware | none | owner"
            ))
        })
}

/// The `seal` modes a `key_vault` instance may run, as the graph writes its
/// `seal`: a literal, `${provision:<key>}`, or `{provision: <key>, default:
/// <mode>, allow: [<mode>, ...]}` (the packer holds the object's own shape).
pub(crate) fn vault_seal_modes(entry: &Value) -> Result<SealModes> {
    let v = entry
        .get("seal")
        .or_else(|| entry.get("params").and_then(|p| p.get("seal")));
    let Some(v) = v else {
        return Ok(SealModes {
            modes: vec!["hardware"],
            default: None,
            provisioned: false,
        });
    };
    if v.as_str()
        .and_then(crate::schema::provision::placeholder_key)
        .is_some()
    {
        return Ok(SealModes {
            modes: SEAL_MODES.to_vec(),
            default: None,
            provisioned: true,
        });
    }
    if let Some(obj) = v.as_object().filter(|o| o.contains_key("provision")) {
        let default = obj.get("default").map(seal_mode_of).transpose()?;
        let modes = match obj.get("allow").and_then(Value::as_array) {
            Some(list) => list
                .iter()
                .map(|n| match n.as_str() {
                    Some(_) => seal_mode_of(n),
                    None => Err(Error::Config(format!(
                        "`seal`'s `allow` lists modes by name: {n}"
                    ))),
                })
                .collect::<Result<Vec<_>>>()?,
            None => SEAL_MODES.to_vec(),
        };
        return Ok(SealModes {
            modes,
            default,
            provisioned: true,
        });
    }
    Ok(SealModes {
        modes: vec![seal_mode_of(v)?],
        default: None,
        provisioned: false,
    })
}

/// Whether `custody` names the token: `token` or 1.
fn vault_custody_is_token(entry: &Value) -> bool {
    entry
        .get("custody")
        .or_else(|| entry.get("params").and_then(|p| p.get("custody")))
        .is_some_and(|v| v.as_str() == Some("token") || v.as_u64() == Some(1))
}

/// Whether `key_vault` built for runtime `rt` carries the `key_custody`
/// client. The provider is a process host's lane, so the vault's 32-bit Arm
/// builds (the RP module ABIs, `target_arch = "arm"`) leave the client out
/// and refuse `custody = token` at construction.
fn vault_has_token_client(rt: &str) -> bool {
    crate::runtime_abi::runtime(rt)
        .is_none_or(|r| !r.abis.iter().any(|abi| abi.starts_with("thumb")))
}

/// A graph's `key_vault` against its target and wiring (a second unkeyed
/// provider of the contract is refused by [`validate_single_provider`]):
///
/// - `seal: hardware` derives the record key from the platform's sealing
///   key, so a target with none (`TargetFacts::seal_provenance`, uefi and
///   rp2040 among them) is refused: `SEAL_KEY_DERIVE` would answer `UNKNOWN_OP`.
///   `none` keeps records readable and `owner` takes its key from the node
///   agent; neither needs one.
/// - `seal: hardware` with a store wired, on bare metal whose sealing key
///   is a device-unique key (`seal_provenance::DEVICE_UNIQUE`), needs a
///   board that holds one (`device_key`, the target's `[device_key]`): the
///   vault refuses to construct over a store with no key to seal it, and a
///   board model that does not declare its boards provisioned holds none.
/// - a seal the node's record names (`${provision:<key>}`, `{provision:
///   <key>, default: <mode>, allow: [...]}`) is judged by the modes it may
///   be given: `owner` is refused, as is `hardware` where the target has no
///   sealing key or no board of it holds a device key, and a `hardware`
///   default by the rule above. A board that may hold a key is judged at
///   boot, where the vault refuses to construct without one and the node
///   leaves it out.
/// - `custody: token` needs the vault's `key_custody` client, which its RP
///   builds do not carry.
/// - with `blocks` wired, `image` is the size of each A/B slot: a whole
///   number of 512-byte sectors, at least one.
pub fn validate_key_vault(
    config: &Value,
    module_names: &[String],
    manifests: &HashMap<String, Manifest>,
    runtime: Option<&str>,
    target: &str,
    device_key: Option<crate::target::DeviceKey>,
) -> Result<()> {
    let Some(mods) = config.get("modules").and_then(Value::as_array) else {
        return Ok(());
    };
    for name in module_names {
        let Some(m) = manifests.get(name) else {
            continue;
        };
        if !m.provides.iter().any(|p| p == "key_vault") {
            continue;
        }
        let Some(entry) = mods
            .iter()
            .find(|e| e.get("name").and_then(Value::as_str) == Some(name.as_str()))
        else {
            continue;
        };
        let seal = vault_seal_modes(entry).map_err(|e| Error::Config(format!("`{name}`: {e}")))?;
        let blocks = format!("{name}.blocks");
        let wired = config
            .get("wiring")
            .and_then(Value::as_array)
            .is_some_and(|w| {
                w.iter()
                    .any(|e| e.get("to").and_then(Value::as_str) == Some(blocks.as_str()))
            });
        if seal.provisioned && seal.may("owner") {
            return Err(Error::Config(format!(
                "`{name}` takes its seal from the node's record and may be given `owner`, which \
                 only a workload's vault has: the node agent writes that key over the caller \
                 lane the composer wires into a workload graph (`key_vault.seal_in`). List the \
                 modes a node may take: `allow: [none, hardware]`."
            )));
        }
        if seal.may("owner") {
            return Err(Error::Config(format!(
                "`{name}` keeps its records under its owner's key (`seal: owner`), which only \
                 a workload's vault has: the node agent writes that key over the caller lane \
                 the composer wires into a workload graph (`key_vault.seal_in`). A node \
                 graph's vault seals with `hardware` or `none`."
            )));
        }
        if let Some(rt) = runtime {
            if vault_custody_is_token(entry) && !vault_has_token_client(rt) {
                return Err(Error::Config(format!(
                    "`{name}` holds its identity keys on a token (`custody: token`), and \
                     runtime `{rt}` has no `key_custody` provider: its vault build carries \
                     no token client and would refuse to construct. Set `custody: software`, \
                     or place it on a process-host node that serves `key_custody`."
                )));
            }
            let facts = crate::target_facts::TargetFacts::for_runtime(rt);
            if seal.provisioned && seal.may("hardware") && facts.seal_provenance.is_none() {
                return Err(Error::Config(format!(
                    "`{name}` takes its seal from the node's record and may be given \
                     `hardware`, and runtime `{rt}` has no sealing key: every node given it \
                     would leave the vault out. Drop `hardware` from `allow`."
                )));
            }
            if seal.literal() == Some("hardware") && facts.seal_provenance.is_none() {
                return Err(Error::Config(format!(
                    "`{name}` seals its records under the platform's key (`seal: hardware`, \
                     the default), and runtime `{rt}` has no sealing key: the vault could \
                     derive none. Set `seal: none` (records kept readable: whoever holds the \
                     medium holds the keys) or place it on a target that seals."
                )));
            }
            let device_unique =
                facts.seal_provenance == Some(crate::target_facts::seal_provenance::DEVICE_UNIQUE);
            let provisioned = device_key == Some(crate::target::DeviceKey::Provisioned);
            let needs_key = wired && device_unique && !provisioned;
            // A seal the record names is judged at boot as well: the vault
            // refuses to construct over a store with no key to seal it, and
            // the node leaves it out. Here, a mode no board of the target
            // can run, and a default.
            if seal.provisioned
                && seal.may("hardware")
                && needs_key
                && device_key != Some(crate::target::DeviceKey::Unprovisioned)
            {
                return Err(Error::Config(format!(
                    "`{name}` takes its seal from the node's record and may be given \
                     `hardware` with its records kept on `{blocks}`, and target `{target}` \
                     holds no device key: every node given it would leave the vault out. \
                     Drop `hardware` from `allow`."
                )));
            }
            if seal.provisioned && seal.default == Some("hardware") && needs_key {
                return Err(Error::Config(format!(
                    "`{name}` seals the records it keeps on `{blocks}` under the board's \
                     device key when the node's record names no seal (`default: hardware`), \
                     and board `{target}` does not declare a device key \
                     (`[device_key] provisioned = true`). Without one the vault refuses to \
                     construct. Drop the default, so every node's record names its seal."
                )));
            }
            if seal.literal() == Some("hardware") && needs_key {
                let held = match device_key {
                    Some(crate::target::DeviceKey::Unprovisioned) => format!(
                        "board `{target}` does not declare a device key: its OTP holds one \
                         only once provisioned, and the board file does not say it is \
                         (`[device_key] provisioned = true`)"
                    ),
                    _ => format!("target `{target}` holds no device key"),
                };
                return Err(Error::Config(format!(
                    "`{name}` seals the records it keeps on `{blocks}` under the board's \
                     device key (`seal: hardware`, the default), and {held}. Without one the \
                     vault refuses to construct. Build for a board file that declares its \
                     provisioned key, or set `seal: none` (records kept readable: whoever \
                     holds the medium holds the keys)."
                )));
            }
        }
        let image = vault_param_u64(entry, "image", 0);
        if wired && (image < 512 || !image.is_multiple_of(512)) {
            return Err(Error::Config(format!(
                "`{name}` keeps its records on the source wired to `{blocks}`, and `image: \
                 {image}` is not a slot size: name a whole number of 512-byte sectors (at \
                 least 512; a device key and its certificate take about 1 KiB)."
            )));
        }
        if !wired && image != 0 {
            return Err(Error::Config(format!(
                "`{name}` sizes a record image (`image: {image}`) but nothing is wired to \
                 `{blocks}`, so it would hold that heap and persist nothing. Wire a block \
                 source to `{blocks}`, or drop `image`."
            )));
        }
    }
    Ok(())
}

/// The one writer of the node's address control (`net::identity`).
///
/// On a node whose graph holds a workload creator — a module holding
/// `workload.create` — the creator gives each workload its address: it is
/// the one writer of the net provider's `addr_ctl` (the kernel installs
/// nothing). So every edge into an `addr_ctl` comes from a creator, and a
/// creator that writes addresses (it declares an `addr_ctl_out` output)
/// reaches the `addr_ctl` of every module that serves one. A creator whose
/// workloads take no address writes nothing there. A node with no creator
/// keeps whichever writer it wires — a VIP or fence coordinator, a capture
/// harness — or none.
///
/// Every graph wires at most one writer into a module's `addr_ctl`. The
/// stack keys each address by the owner tag its record names, and two
/// writers on one port reach it merged into one channel, the node's
/// addresses under owner 0 alike: it could not tell whose `ADDR_ADD` a
/// re-add, an `ARM` or a `FENCE` is, so a second writer would be answered
/// as the first. One writer is the port's contract, refused here.
pub fn validate_net_identity_writers(
    config: &Value,
    module_names: &[String],
    manifests: &HashMap<String, Manifest>,
) -> Result<()> {
    const ADDR_CTL: &str = "addr_ctl";
    const WRITER_PORT: &str = "addr_ctl_out";
    let mut writers: HashMap<&str, Vec<&str>> = HashMap::new();
    for e in config
        .get("wiring")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let (Some(from), Some(to)) = (
            e.get("from").and_then(Value::as_str),
            e.get("to").and_then(Value::as_str),
        ) else {
            continue;
        };
        if to.split_once('.').map(|(_, p)| p) != Some(ADDR_CTL) {
            continue;
        }
        let from_module = from.split_once('.').map_or(from, |(m, _)| m);
        let list = writers.entry(to).or_default();
        if !list.contains(&from_module) {
            list.push(from_module);
        }
        if list.len() > 1 {
            return Err(Error::Config(format!(
                "`{to}` is written by `{}` and `{}`: the stack keys an address by the owner \
                 its record names, and two writers on one port arrive as one, so it cannot \
                 tell whose re-add, ARM or FENCE a record is. Wire one writer into `{to}`.",
                list[0], list[1]
            )));
        }
    }
    let creators: Vec<&str> = module_names
        .iter()
        .filter(|n| {
            manifests.get(n.as_str()).is_some_and(|m| {
                m.grants[1] & (1u64 << fluxor_abi::registry::grant::WORKLOAD_CREATE) != 0
            })
        })
        .map(String::as_str)
        .collect();
    if creators.is_empty() {
        return Ok(());
    }
    let has_port = |module: &str, dir: u8, port: &str| {
        manifests.get(module).is_some_and(|m| {
            m.ports
                .iter()
                .any(|p| p.direction == dir && p.name.as_deref() == Some(port))
        })
    };
    let edges: Vec<(&str, &str)> = config
        .get("wiring")
        .and_then(|w| w.as_array())
        .map(|w| {
            w.iter()
                .filter_map(|e| Some((e.get("from")?.as_str()?, e.get("to")?.as_str()?)))
                .collect()
        })
        .unwrap_or_default();
    fn module_of(end: &str) -> &str {
        end.split_once('.').map_or(end, |(m, _)| m)
    }
    fn port_of(end: &str) -> Option<&str> {
        end.split_once('.').map(|(_, p)| p)
    }
    for (from, to) in &edges {
        if port_of(to) == Some(ADDR_CTL) && !creators.contains(&module_of(from)) {
            return Err(Error::Config(format!(
                "`{from}` is wired into `{to}`, but `{}` creates workloads \
                 (`workload.create`): the creator gives each workload its address and is the \
                 one writer of `addr_ctl`. Run the coordinator in a graph that creates no \
                 workloads.",
                creators[0]
            )));
        }
    }
    let servers: Vec<&str> = module_names
        .iter()
        .map(String::as_str)
        .filter(|m| has_port(m, 0, ADDR_CTL))
        .collect();
    for creator in creators.iter().filter(|c| has_port(c, 1, WRITER_PORT)) {
        for server in &servers {
            let wired = edges.iter().any(|(from, to)| {
                module_of(from) == *creator
                    && module_of(to) == *server
                    && port_of(to) == Some(ADDR_CTL)
            });
            if !wired {
                return Err(Error::Config(format!(
                    "`{creator}` creates workloads and writes their addresses \
                     (`{WRITER_PORT}`), but nothing wires it into `{server}.{ADDR_CTL}`. The \
                     kernel installs no address: wire `{creator}.{WRITER_PORT}` -> \
                     `{server}.{ADDR_CTL}`."
                )));
            }
        }
    }
    Ok(())
}
