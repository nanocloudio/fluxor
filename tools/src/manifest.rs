//! Module manifest: structured metadata for composition, validation, and integrity.
//!
//! The manifest is a required section in every `.fmod` file (ABI v2+).
//! It describes ports, resource claims, dependencies, and an optional integrity hash.

use std::path::Path;

use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};
use crate::hash::fnv1a_hash;

/// The module layers, in layer-table order. A module lives in exactly one
/// of these directories; the layer is its ownership/portability
/// statement, never its delivery (`[host_provider]` is a manifest table).
///
/// This is the ONE list. Every consumer — the builder, manifest
/// source-tree lookup, config module search roots, scenario
/// validation, module tests — walks these and only these, so a layer
/// that resolves is a layer that builds and is tested. There is no
/// flat `modules/<name>/` entry: a project with a flat layout has no
/// resolvable modules until it places them in layers.
///
/// `modules/common/` holds shared sources rather than modules; it
/// carries no `manifest.toml`, and every consumer keys discovery off
/// manifest presence, so listing it here is inert until a sibling
/// project puts a real module there.
///
/// The platform layers are discovered, never listed: every directory under
/// `modules/platform/` of the root asked about is one (`modules/platform/<p>`),
/// in name order, between the drivers and the fixtures.
pub fn module_layers(root: &std::path::Path) -> Vec<String> {
    let mut layers: Vec<String> = MODULE_LAYERS_BEFORE_PLATFORM
        .iter()
        .map(|l| l.to_string())
        .collect();
    let mut platforms: Vec<String> = std::fs::read_dir(root.join(PLATFORM_LAYERS))
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|e| e.file_name().to_str().map(str::to_string))
        .collect();
    platforms.sort();
    layers.extend(
        platforms
            .into_iter()
            .map(|p| format!("{PLATFORM_LAYERS}/{p}")),
    );
    layers.extend(MODULE_LAYERS_AFTER_PLATFORM.iter().map(|l| l.to_string()));
    layers
}

/// The directory whose subdirectories are the platform layers.
pub const PLATFORM_LAYERS: &str = "modules/platform";

/// The layers before the platform layers.
const MODULE_LAYERS_BEFORE_PLATFORM: &[&str] = &["modules/foundation", "modules/drivers"];

/// The layers after the platform layers.
const MODULE_LAYERS_AFTER_PLATFORM: &[&str] =
    &["modules/fixtures", "modules/app", "modules/common"];

/// Manifest section magic: "FXMF"
pub use fluxor_abi::wire::fmod::MANIFEST_MAGIC;

/// Manifest format version. Kept at v1 by policy — the kernel and
/// tools always ship together, so additive wire-format extensions
/// ride within v1 rather than bumping the integer. The current
/// layout is:
///
/// - 34-byte header (magic, version, port/resource/dependency
///   counts, module_version, hardware_targets, flags, provided-contract
///   count, 32-bit state_bytes_64, the two 64-bit grant words).
/// - Port records (4 bytes each): `[direction, content_type, flags,
///   index]`. Byte 3 is the resolved per-direction `PortSpec.index`,
///   matching what the config compiler wires against.
/// - Resource records (4 bytes each).
/// - Dependency records (8 bytes each).
/// - Optional port-capacity records, 8 bytes per port (flags bit 5).
/// - 2-byte `stack_bytes_64`, 4-byte `arena_bytes`, then one 2-byte id per
///   provided contract (`fluxor_abi::wire::fmod::ManifestLayout`).
/// - Optional 32-byte SHA-256 integrity hash (flags bit 0).
/// - Optional `[ed25519_signature: 64B][signer_pubkey_fingerprint:
///   32B]` block (flags bit 1). The signature covers the integrity
///   hash, not the full module bytes.
/// - Optional 32-byte ABI-surface attestation, last (flags bit 4).
pub const MANIFEST_VERSION: u8 = 1;

/// Manifest header size (fixed portion before variable sections)
pub use fluxor_abi::wire::fmod::MANIFEST_HEADER_SIZE;

/// Signature block size (ed25519 signature + signer fingerprint).
pub const SIGNATURE_BLOCK_SIZE: usize = 96;

// Content-type wire-byte table lives in `fluxor-contracts` so sibling
// projects authoring module manifests can depend on it without pulling
// in the rest of the host-side tooling. Re-exported here to preserve
// the long-standing `tools::manifest::CONTENT_TYPES` import path.
pub use fluxor_contracts::CONTENT_TYPES;

fn content_type_from_str(s: &str) -> Result<u8> {
    if let Some(idx) = CONTENT_TYPES
        .iter()
        .position(|&t| t.eq_ignore_ascii_case(s))
    {
        return Ok(idx as u8);
    }
    // Levenshtein "did you mean" hint — content_type typos in port
    // declarations are common (e.g. `content_type: "AudioSAMPLE"` vs
    // `"AudioSample"`). Case-insensitive match would have caught the
    // capitalisation difference; the closest_match catches actual
    // misspellings (`"AudioSamle"` → `"AudioSample"`). The helper
    // lives in `crate::text_distance` so it's reachable from both
    // the binary and library compilation contexts of this file.
    let candidates: Vec<String> = CONTENT_TYPES.iter().map(|s| s.to_string()).collect();
    let suggestion = crate::text_distance::closest_match(s, &candidates, 3);
    Err(Error::Module(match suggestion {
        Some(hint) => format!("unknown content type: '{s}'. Did you mean '{hint}'?"),
        None => format!("unknown content type: '{s}'"),
    }))
}

// ── Contract and grant names ─────────────────────────────────────────────
//
// `[[resources]] requires_contract` claims a contract a provider in the graph
// serves; `grants = [...]` names what else the module may call: a contract
// the kernel serves with no provider to select (`monitor`, `flash`), or an
// op-level grant (`timer.discipline`). A grant naming a contract a module
// provides (`key_vault`) is refused: that is a claim. Both resolve against
// the ABI registry, the one list of names.
//
// Either may be scoped to the builds that make the call — `[[resources]]`
// with its own `variants = [...]`, a grant as
// `{ name = "counters", variants = ["disk"] }` — and the grant set is
// resolved against the selected variant, so a build never holds a
// capability only another build calls. That matters because the grant set
// is what a node enforces: a workload is refused outright for holding a
// grant that reaches the kernel, and a capability carried by a build that
// never calls it is refused just as hard as one it needs.

/// Width of the contract-id space: a contract id is a bit of the first
/// grant word and the index of the kernel's vtable registry.
pub const CONTRACT_ID_SPACE: usize = fluxor_abi::registry::MAX_CONTRACTS;

/// Parse a contract name from `[[resources]].requires_contract`: a contract
/// a manifest may claim. A grant that is not such a contract is pointed at
/// `grants = [...]`.
pub fn contract_id_from_name(s: &str) -> Result<u8> {
    let name = s.to_ascii_lowercase();
    if let Some(id) = fluxor_abi::registry::contract_of_name(&name) {
        return u8::try_from(id).map_err(|_| Error::Module(format!("contract `{s}` id {id:#x}")));
    }
    if fluxor_abi::registry::contract_id(&name).is_some()
        || fluxor_abi::registry::grant::of_name(&name).is_some()
    {
        return Err(Error::Module(format!(
            "`{s}` is a grant, not a contract a provider serves. Declare it in \
             the top-level `grants = [\"{s}\", ...]` list, not under \
             `[[resources]]`."
        )));
    }
    Err(Error::Module(format!(
        "unknown contract name: {s} — expected one of: {} (see \
         docs/architecture/abi_layers.md)",
        provider_contracts().join(", ")
    )))
}

/// The contracts a manifest may name, in registry order.
pub fn provider_contracts() -> Vec<&'static str> {
    (0..fluxor_abi::registry::MANIFEST_CONTRACTS)
        .filter_map(fluxor_abi::registry::manifest_contract)
        .collect()
}

pub fn contract_name_to_str(class: u8) -> &'static str {
    fluxor_abi::registry::contract_name(class.into()).unwrap_or("unknown")
}

// Canonical capability registry lives in `fluxor-contracts` so sibling
// projects authoring module manifests share one source of truth (the same
// reason `CONTENT_TYPES` lives there). Re-exported here for manifest
// validation and the presentation-group checks.
pub use fluxor_contracts::vocabulary::CAPABILITY_NAMES;
use fluxor_contracts::vocabulary::PROVIDER_SURFACES;

/// Validate capability names against the whitelist and canonicalize each
/// entry to its lowercase form in place. Downstream consumers — the
/// presentation-group validator, telemetry, doc dumps — can then use
/// exact string comparison instead of paying for case-insensitive
/// matching at every callsite.
fn validate_capability_names(caps: &mut [String]) -> Result<()> {
    for c in caps {
        *c = canonical_capability(c, "capability")?;
    }
    Ok(())
}

/// Resolve one capability string to its canonical lowercase spelling, or
/// fail with a did-you-mean. `field` names the manifest key being checked
/// so the error points at `capabilities` or `requires_capability` rather
/// than at "a capability" in the abstract.
fn canonical_capability(name: &str, field: &str) -> Result<String> {
    match CAPABILITY_NAMES
        .iter()
        .find(|n| n.eq_ignore_ascii_case(name))
    {
        Some(canonical) => Ok((*canonical).to_string()),
        None if is_engine_capability(name) => Ok(name.to_string()),
        None => {
            let candidates: Vec<String> = CAPABILITY_NAMES.iter().map(|s| s.to_string()).collect();
            let did_you_mean = crate::text_distance::closest_match(name, &candidates, 3)
                .map(|s| format!(" Did you mean `{s}`?"))
                .unwrap_or_default();
            Err(Error::Module(format!(
                "unknown {field} `{name}`.{did_you_mean} Expected one of: {}; or an \
                 engine's own `<engine>.<feature>`, lowercase, under a first segment no \
                 registered capability uses.",
                CAPABILITY_NAMES.join(", "),
            )))
        }
    }
}

/// Is `name` an engine's own capability: `<engine>.<feature>[.…]`, each
/// segment lowercase `[a-z0-9_]` and the first opening with a letter, under
/// a first segment no registered capability uses. An engine names what its
/// builds can run — a language feature, a codec profile — without a
/// registry entry: the name is opaque, and only that engine's variants and
/// the outputs built for it say it. A name under a registered family is
/// that family's, so a typo there is still refused.
fn is_engine_capability(name: &str) -> bool {
    let segment = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    };
    let Some((engine, feature)) = name.split_once('.') else {
        return false;
    };
    engine.starts_with(|c: char| c.is_ascii_lowercase())
        && segment(engine)
        && feature.split('.').all(segment)
        && !CAPABILITY_NAMES
            .iter()
            .any(|c| c.split('.').next() == Some(engine))
}

/// Canonicalise a port's `requires_capability`: a capability, or a provided
/// surface (`PROVIDER_SURFACES`) such as `storage.block`, which a port can
/// require of the module on its edge just as it can a capability.
fn canonical_port_requirement(name: &str) -> Result<String> {
    use fluxor_contracts::vocabulary::PROVIDER_SURFACES;
    if let Some(surface) = PROVIDER_SURFACES
        .iter()
        .find(|n| n.eq_ignore_ascii_case(name))
    {
        return Ok((*surface).to_string());
    }
    canonical_capability(name, "requires_capability")
}

/// Facts keyed by capability, then fact name, each value as written: one
/// value for every target, or one per silicon.
type RawCapabilityFacts =
    std::collections::BTreeMap<String, std::collections::BTreeMap<String, FactValue>>;

/// Facts keyed by capability, then fact name, resolved for one target.
type CapabilityFacts =
    std::collections::BTreeMap<String, std::collections::BTreeMap<String, String>>;

/// One `[capability_facts]` value: flat (`max_payload = 4096`), per-target
/// (`max_payload = { default = 4096, rp2040 = 512 }`, in the same shape as a
/// port's `buffer_size`; keys are the silicon ids of `CAPACITY_TARGET_KEYS`
/// plus `default`), or bound to one of the module's integer params
/// (`period_ms = { param = "interval_ms" }`, the shape of a bound
/// `[ports.facts]` value), read per instance by the composer.
enum FactValue {
    Flat(String),
    PerTarget(std::collections::BTreeMap<String, String>),
    Param(String),
}

impl FactValue {
    /// The literal values written; a bound fact has none.
    fn values(&self) -> impl Iterator<Item = &String> {
        let (flat, per_target) = match self {
            FactValue::Flat(v) => (Some(v), None),
            FactValue::PerTarget(map) => (None, Some(map.values())),
            FactValue::Param(_) => (None, None),
        };
        flat.into_iter().chain(per_target.into_iter().flatten())
    }
}

/// The param a `{ param = "<name>" }` fact value names, for a table that is
/// one: `None` for a table without a `param` key (a per-target table), an
/// error for a `param` key beside others or not a non-empty string.
fn bound_fact_param(
    what: &str,
    fact: &str,
    table: &toml::map::Map<String, toml::Value>,
) -> Result<Option<String>> {
    if !table.contains_key("param") {
        return Ok(None);
    }
    match (table.len(), table.get("param")) {
        (1, Some(toml::Value::String(p))) if !p.is_empty() => Ok(Some(p.clone())),
        _ => Err(Error::Module(format!(
            "{what}: fact `{fact}` takes `{{ param = \"<name>\" }}` alone to take its value \
             from one of the module's params."
        ))),
    }
}

/// One scalar fact value as a string. A numeric fact reads naturally
/// unquoted (`max_payload = 4096`) and a string fact quoted
/// (`ack = "durable"`); both leave as strings, so the schema check downstream
/// has one shape to reason about. Any other TOML type is a manifest error
/// rather than a coercion — `ack = true` is a mistake, not a boolean fact.
fn fact_scalar(capability: &str, fact: &str, value: toml::Value) -> Result<String> {
    match value {
        toml::Value::String(s) => Ok(s),
        toml::Value::Integer(i) if i < 0 => Err(Error::Module(format!(
            "fact `{fact}` on capability `{capability}` is negative ({i}); \
             capability facts are non-negative."
        ))),
        toml::Value::Integer(i) => Ok(i.to_string()),
        other => Err(Error::Module(format!(
            "fact `{fact}` on capability `{capability}` must be a string, an integer, or a \
             per-target table of them, got a {}.",
            other.type_str(),
        ))),
    }
}

/// Read `[capability_facts]` TOML values into their written shape.
///
/// A per-target table must be complete: it either carries `default` or names
/// every module ABI the module is built for (the buildable ABIs of the
/// runtimes in `hardware_targets`). A partial table is refused here, whichever
/// ABI is being packed, so a gap cannot hide behind a build for an ABI the
/// table happens to name.
fn normalise_capability_facts(
    raw: Option<
        std::collections::BTreeMap<String, std::collections::BTreeMap<String, toml::Value>>,
    >,
    hardware_targets: u16,
) -> Result<RawCapabilityFacts> {
    let mut out = RawCapabilityFacts::new();
    for (capability, table) in raw.unwrap_or_default() {
        let mut facts = std::collections::BTreeMap::new();
        for (fact, value) in table {
            let value = match value {
                toml::Value::Table(table) => {
                    let what = format!("capability `{capability}`");
                    match bound_fact_param(&what, &fact, &table)? {
                        Some(param) => FactValue::Param(param),
                        None => FactValue::PerTarget(per_target_fact(
                            &capability,
                            &fact,
                            table,
                            hardware_targets,
                        )?),
                    }
                }
                scalar => FactValue::Flat(fact_scalar(&capability, &fact, scalar)?),
            };
            facts.insert(fact, value);
        }
        out.insert(capability, facts);
    }
    Ok(out)
}

fn per_target_fact(
    capability: &str,
    fact: &str,
    table: toml::map::Map<String, toml::Value>,
    hardware_targets: u16,
) -> Result<std::collections::BTreeMap<String, String>> {
    if table.is_empty() {
        return Err(Error::Module(format!(
            "per-target fact `{fact}` on capability `{capability}` is an empty table; \
             give a value per target or a `default`."
        )));
    }
    let mut map = std::collections::BTreeMap::new();
    for (key, value) in table {
        if !CAPACITY_TARGET_KEYS.contains(&key.as_str()) {
            return Err(Error::Module(format!(
                "unknown target `{key}` in per-target fact `{fact}` on capability \
                 `{capability}` (known: {CAPACITY_TARGET_KEYS:?})."
            )));
        }
        map.insert(key, fact_scalar(capability, fact, value)?);
    }
    if !map.contains_key("default") {
        let missing: Vec<&str> = module_abis(hardware_targets)
            .filter(|s| !map.contains_key(*s))
            .collect();
        if !missing.is_empty() {
            return Err(Error::Module(format!(
                "per-target fact `{fact}` on capability `{capability}` has no value for {} \
                 and no `default`; name every target in `hardware_targets` or add a `default`.",
                missing.join(", "),
            )));
        }
    }
    Ok(map)
}

/// The buildable module ABIs a module is built for, from its runtime mask.
fn module_abis(hardware_targets: u16) -> impl Iterator<Item = &'static str> {
    let mut abis: Vec<&'static str> = crate::runtime_abi::runtimes_in(hardware_targets)
        .flat_map(|r| r.abis.iter().copied())
        .filter(|a| crate::runtime_abi::abi(a).is_some_and(|x| x.buildable))
        .collect();
    abis.sort_unstable();
    abis.dedup();
    abis.into_iter()
}

/// Resolve every fact for module ABI `abi`: a per-target value takes that
/// ABI's entry, else the table's explicit `default`. A `None` ABI resolves
/// `default` only. A target the table does not answer for is refused rather
/// than dropped, since a missing fact would skip the compose-time checks that
/// read it. A bound fact goes to the second map, capability to fact to param,
/// and is resolved per instance by the composer.
fn resolve_capability_facts(
    raw: RawCapabilityFacts,
    abi: Option<&str>,
) -> Result<(CapabilityFacts, CapabilityFacts)> {
    let mut out = CapabilityFacts::new();
    let mut bound = CapabilityFacts::new();
    for (capability, facts) in raw {
        let mut flat = std::collections::BTreeMap::new();
        for (fact, value) in facts {
            let text = match value {
                FactValue::Param(param) => {
                    bound
                        .entry(capability.clone())
                        .or_default()
                        .insert(fact, param);
                    continue;
                }
                FactValue::Flat(v) => v,
                FactValue::PerTarget(mut map) => {
                    let hit = abi.and_then(|s| map.remove(s));
                    match hit.or_else(|| map.remove("default")) {
                        Some(v) => v,
                        None => {
                            return Err(Error::Module(format!(
                                "per-target fact `{fact}` on capability `{capability}` has no \
                                 entry for target {:?} and no `default`.",
                                abi.unwrap_or("<none>"),
                            )))
                        }
                    }
                }
            };
            flat.insert(fact, text);
        }
        out.insert(capability, flat);
    }
    Ok((out, bound))
}

/// Hold a module's facts to its params. `params` is the module's param
/// schema (`define_params!` for a PIC module, `[[params]]` for a host-provider one):
/// each param's name and whether it is an integer (`u8`, `u16`, `u32`).
///
/// - A fact bound to a param (`{ param = "<name>" }`, in `[ports.facts]` or
///   `[capability_facts]`) names one of those integer params.
/// - A numeric capability fact written as a number under the name of one of
///   those integer params is refused: a graph that sets the param changes
///   what the instance does while the fact keeps stating the default. It
///   binds it. A port fact is not held to this: a stream fact may bound what
///   the port takes (a `width` ceiling) while a param of the same name sets
///   something else (a window's first extent).
pub(crate) fn check_fact_params(manifest: &Manifest, params: &[(&str, bool)]) -> Result<()> {
    use fluxor_contracts::vocabulary::fact_is_numeric;
    let integer = |name: &str| params.iter().any(|&(n, int)| n == name && int);
    let bound = manifest
        .ports
        .iter()
        .flat_map(|p| {
            let port = p.name.clone().unwrap_or_else(|| "<unnamed>".into());
            p.fact_params
                .iter()
                .map(move |(f, param)| (format!("port `{port}`"), f, param))
        })
        .chain(
            manifest
                .capability_fact_params
                .iter()
                .flat_map(|(cap, facts)| {
                    facts
                        .iter()
                        .map(move |(f, param)| (format!("capability `{cap}`"), f, param))
                }),
        );
    for (on, fact, param) in bound {
        if !integer(param) {
            let found = if params.iter().any(|&(n, _)| n == param) {
                format!("`{param}` is not an integer param")
            } else {
                format!("the module has no param `{param}`")
            };
            return Err(Error::Module(format!(
                "{on}: fact `{fact}` is bound to param `{param}`, but {found}; a bound fact \
                 names a `u8`, `u16` or `u32` param of the module."
            )));
        }
    }
    let literal = manifest.capability_facts.iter().flat_map(|(cap, facts)| {
        facts
            .keys()
            .filter(|f| fact_is_numeric(cap, f))
            .map(move |f| (format!("[capability_facts.\"{cap}\"]"), f.clone()))
    });
    for (table, fact) in literal {
        if integer(&fact) {
            return Err(Error::Module(format!(
                "{table} states `{fact}` as a number, but `{fact}` is also an integer param of \
                 the module, which a graph may set; bind the fact to it: \
                 `{fact} = {{ param = \"{fact}\" }}`."
            )));
        }
    }
    Ok(())
}

/// Validate a `[capability_facts]` table: every capability it names must be
/// one this module declares or requires (or a parent of one), every fact
/// must be admitted by that capability's schema, and every value must be
/// admitted by that fact. Every entry of a per-target value is checked, not
/// only the one the current target resolves.
///
/// Declaring facts for a capability the module neither carries nor needs is
/// an error rather than a no-op: it is always a mistake, and a silently
/// ignored `ack = "durable"` is exactly the kind of unchecked promise the
/// registry exists to prevent.
fn validate_capability_facts(
    facts: &RawCapabilityFacts,
    declared: &[String],
    required: &[String],
) -> Result<()> {
    use fluxor_contracts::vocabulary::{capability_and_parents, fact_is_numeric, facts_for};

    for (capability, table) in facts {
        let canonical = canonical_capability(capability, "capability_facts capability")?;
        // Facts belong to either side of the surface. A PROVIDER states the
        // terms it offers (`capabilities`); a CONSUMER states the terms it
        // needs — what it sends, so a provider's ceiling can be checked
        // against it — and names the capability on a port's
        // `requires_capability` rather than providing it.
        // The key may be the capability itself or a PARENT of it, since
        // sibling roles share the parent's schema rather than repeating it.
        let covered = declared
            .iter()
            .chain(required.iter())
            .any(|name| capability_and_parents(name).any(|probe| probe == canonical));
        if !covered {
            return Err(Error::Module(format!(
                "[capability_facts.\"{canonical}\"] declares facts for a capability this \
                 module neither lists in `capabilities = [...]` nor names in any port's \
                 `requires_capability`."
            )));
        }
        if fluxor_contracts::vocabulary::PORT_SCOPED_CAPABILITIES.contains(&canonical.as_str()) {
            return Err(Error::Module(format!(
                "`{canonical}` facts describe the stream on ONE port, so they belong in \
                 that port's [ports.facts] table, not in [capability_facts.\"{canonical}\"]."
            )));
        }
        let Some(schema) = facts_for(&canonical) else {
            return Err(Error::Module(format!(
                "capability `{canonical}` carries no facts, so \
                 [capability_facts.\"{canonical}\"] has nothing to declare."
            )));
        };
        for (fact, written) in table {
            let Some((_, admitted)) = schema.iter().find(|(n, _)| n == fact) else {
                let candidates: Vec<String> =
                    schema.iter().map(|(n, _)| (*n).to_string()).collect();
                let did_you_mean = crate::text_distance::closest_match(fact, &candidates, 3)
                    .map(|s| format!(" Did you mean `{s}`?"))
                    .unwrap_or_default();
                return Err(Error::Module(format!(
                    "unknown fact `{fact}` on capability `{canonical}`.{did_you_mean} \
                     Expected one of: {}.",
                    candidates.join(", "),
                )));
            };
            if matches!(written, FactValue::Param(_)) && !fact_is_numeric(&canonical, fact) {
                return Err(Error::Module(format!(
                    "fact `{fact}` on capability `{canonical}` is not numeric; only a numeric \
                     fact takes its value from a param."
                )));
            }
            for value in written.values() {
                if fact_is_numeric(&canonical, fact) {
                    if value.parse::<u32>().is_err() {
                        return Err(Error::Module(format!(
                            "fact `{fact}` on capability `{canonical}` takes a u32, got `{value}`."
                        )));
                    }
                } else if !admitted.iter().any(|a| a == value) {
                    return Err(Error::Module(format!(
                        "value `{value}` is not admitted for fact `{fact}` on capability \
                         `{canonical}`. Expected one of: {}.",
                        admitted.join(", "),
                    )));
                }
            }
        }
    }
    Ok(())
}

/// Parse and check a port's `[ports.facts]` table against the fact schema of
/// the port's surface capability.
///
/// Only a content type whose surface capability is PORT-SCOPED takes stream
/// facts; anywhere else the table would declare terms nothing compares. A set
/// fact takes one admitted string or a non-empty array of them; a numeric fact
/// takes one non-negative integer.
fn normalise_port_facts(
    port: Option<&str>,
    content_type: &str,
    raw: Option<std::collections::BTreeMap<String, toml::Value>>,
) -> Result<PortFacts> {
    use fluxor_contracts::vocabulary::{
        fact_rule, facts_for, surface_capability, FactRule, PORT_SCOPED_CAPABILITIES,
    };
    let mut out = std::collections::BTreeMap::new();
    let mut bound = std::collections::BTreeMap::new();
    let Some(raw) = raw else {
        return Ok((out, bound));
    };
    let port = port.unwrap_or("<unnamed>");
    let Some(capability) =
        surface_capability(content_type).filter(|c| PORT_SCOPED_CAPABILITIES.contains(c))
    else {
        return Err(Error::Module(format!(
            "port `{port}` declares [ports.facts], but `{content_type}` carries no \
             port-scoped stream facts. Stream facts describe {}.",
            PORT_SCOPED_CAPABILITIES.join(" / "),
        )));
    };
    let schema = facts_for(capability).unwrap_or(&[]);
    for (fact, value) in raw {
        let Some(&(_, admitted)) = schema.iter().find(|(n, _)| *n == fact) else {
            let candidates: Vec<String> = schema.iter().map(|(n, _)| (*n).to_string()).collect();
            let did_you_mean = crate::text_distance::closest_match(&fact, &candidates, 3)
                .map(|s| format!(" Did you mean `{s}`?"))
                .unwrap_or_default();
            return Err(Error::Module(format!(
                "port `{port}`: unknown fact `{fact}` on `{capability}`.{did_you_mean} \
                 Expected one of: {}.",
                candidates.join(", "),
            )));
        };
        let values = match (fact_rule(&fact, admitted), value) {
            (FactRule::Exact | FactRule::Ceiling | FactRule::Floor, toml::Value::Table(t)) => {
                let what = format!("port `{port}`");
                let Some(param) = bound_fact_param(&what, &fact, &t)? else {
                    return Err(Error::Module(format!(
                        "{what}: fact `{fact}` takes an integer, or `{{ param = \"<name>\" }}` \
                         to take its value from one of the module's integer params."
                    )));
                };
                bound.insert(fact, param);
                continue;
            }
            // A set bound to an enum param: the instance's value, by name
            // (checked against the schema's enum names at module build).
            (FactRule::Subset, toml::Value::Table(t)) => {
                let what = format!("port `{port}`");
                let Some(param) = bound_fact_param(&what, &fact, &t)? else {
                    return Err(Error::Module(format!(
                        "{what}: fact `{fact}` takes a string, an array of strings, or \
                         `{{ param = \"<name>\" }}` to take the name of the value of one of the \
                         module's enum params."
                    )));
                };
                bound.insert(fact, param);
                continue;
            }
            (FactRule::Subset, toml::Value::String(v)) => vec![v],
            (FactRule::Subset, toml::Value::Array(items)) => {
                let mut vs = Vec::with_capacity(items.len());
                for item in items {
                    let toml::Value::String(v) = item else {
                        return Err(Error::Module(format!(
                            "port `{port}`: fact `{fact}` lists a non-string value."
                        )));
                    };
                    if vs.contains(&v) {
                        return Err(Error::Module(format!(
                            "port `{port}`: fact `{fact}` lists `{v}` twice."
                        )));
                    }
                    vs.push(v);
                }
                if vs.is_empty() {
                    return Err(Error::Module(format!(
                        "port `{port}`: fact `{fact}` is an empty set, which admits nothing; \
                         omit the fact to leave it unconstrained."
                    )));
                }
                vs
            }
            (FactRule::Exact | FactRule::Ceiling | FactRule::Floor, toml::Value::Integer(i)) => {
                let Ok(n) = u32::try_from(i) else {
                    return Err(Error::Module(format!(
                        "port `{port}`: fact `{fact}` takes a u32, got {i}."
                    )));
                };
                vec![n.to_string()]
            }
            (FactRule::Subset, other) => {
                return Err(Error::Module(format!(
                    "port `{port}`: fact `{fact}` takes a string or an array of strings, \
                     got a {}.",
                    other.type_str()
                )))
            }
            (_, other) => {
                return Err(Error::Module(format!(
                    "port `{port}`: fact `{fact}` takes an integer, got a {}.",
                    other.type_str()
                )))
            }
        };
        if admitted != fluxor_contracts::vocabulary::FACT_NUMERIC {
            if let Some(bad) = values.iter().find(|v| !admitted.contains(&v.as_str())) {
                return Err(Error::Module(format!(
                    "port `{port}`: value `{bad}` is not admitted for fact `{fact}` on \
                     `{capability}`. Expected one of: {}.",
                    admitted.join(", "),
                )));
            }
        }
        out.insert(fact, values);
    }
    Ok((out, bound))
}

/// A port's `[ports.facts]` as parsed: the facts stated as values, and the
/// numeric facts bound to a param (fact name to param name).
type PortFacts = (
    std::collections::BTreeMap<String, Vec<String>>,
    std::collections::BTreeMap<String, String>,
);

/// The rules a CONSUMER'S `video.draw` facts keep among themselves
/// (`fluxor_contracts::vocabulary::draw_consumer_facts_admit`): an op that
/// needs another, an op that needs a floor on a fact, `mask_depth` within
/// `layer_depth`. Checked on an input port's facts as declared, and on the
/// merged view a variant's restatement leaves. A producer's facts are not
/// held to them.
fn check_draw_consumer_facts(
    port: &str,
    content_type: &str,
    facts: &std::collections::BTreeMap<String, Vec<String>>,
    fact_params: &std::collections::BTreeMap<String, String>,
) -> Result<()> {
    use fluxor_contracts::vocabulary::{
        draw_consumer_facts_admit, surface_capability, DeclaredNumber, DrawFactsRefusal,
    };
    if surface_capability(content_type) != Some("video.draw") {
        return Ok(());
    }
    let ops: Vec<&str> = facts
        .get("ops")
        .map(|v| v.iter().map(String::as_str).collect())
        .unwrap_or_default();
    let numeric = |fact: &str| {
        if fact_params.contains_key(fact) {
            return DeclaredNumber::Parameter;
        }
        match facts.get(fact).and_then(|v| v.first()?.parse().ok()) {
            Some(n) => DeclaredNumber::Value(n),
            None => DeclaredNumber::Absent,
        }
    };
    match draw_consumer_facts_admit(&ops, numeric) {
        Ok(()) => Ok(()),
        Err(DrawFactsRefusal::Implication { op, needs }) => Err(Error::Module(format!(
            "port `{port}`: `ops` declares `{op}` without `{needs}`, which drawing it needs."
        ))),
        Err(DrawFactsRefusal::Floor { op, fact, floor }) => Err(Error::Module(format!(
            "port `{port}`: `ops` declares `{op}`, so fact `{fact}` must be at least {floor}."
        ))),
        Err(DrawFactsRefusal::MaskDepth) => Err(Error::Module(format!(
            "port `{port}`: fact `mask_depth` exceeds `layer_depth`; a mask group is a layer."
        ))),
    }
}

/// Validate `[[requires_when]]` entries: the capability must be one a
/// target provides (`TARGET_CAPABILITIES`), spelled canonically, and the
/// parameter and value must be named. Whether the parameter exists is the
/// composer's to check, against the module's schema, when the module is
/// placed.
fn validate_requires_when(entries: Vec<TomlRequiresWhen>) -> Result<Vec<RequiresWhen>> {
    let mut out = Vec::with_capacity(entries.len());
    for e in entries {
        let capability = canonical_capability(&e.capability, "requires_when capability")?;
        if !crate::target_facts::is_target_capability(&capability) {
            return Err(Error::Module(format!(
                "[[requires_when]] names `{capability}`, which a module provides and a port \
                 requires (`requires_capability`); only a TARGET-provided capability may be \
                 required conditionally. Expected one of: {}.",
                fluxor_contracts::vocabulary::TARGET_CAPABILITIES.join(", "),
            )));
        }
        let active_when_params = e.active_when_params.clone().unwrap_or_default();
        if e.active_when_params.as_ref().is_some_and(Vec::is_empty)
            || active_when_params.iter().any(String::is_empty)
        {
            return Err(Error::Module(format!(
                "[[requires_when]] for `{capability}`: `active_when_params` names each param \
                 whose value exercises the requirement"
            )));
        }
        if e.when.is_empty() && active_when_params.is_empty() {
            return Err(Error::Module(format!(
                "[[requires_when]] for `{capability}` has no `when` and no \
                 `active_when_params`; an unconditional requirement belongs in `[requires]`"
            )));
        }
        let when = parse_when(e.when, &format!("[[requires_when]] for `{capability}`"))?;
        let facts = parse_when(
            e.fact,
            &format!("[[requires_when]] for `{capability}`: `fact`"),
        )?;
        let schema = fluxor_contracts::vocabulary::facts_for(&capability).unwrap_or(&[]);
        for (fact, values) in &facts {
            let Some((_, admitted)) = schema.iter().find(|(name, _)| name == fact) else {
                return Err(Error::Module(format!(
                    "[[requires_when]] for `{capability}`: `{fact}` is not a fact of that \
                     capability (its facts: {})",
                    schema
                        .iter()
                        .map(|(n, _)| *n)
                        .collect::<Vec<_>>()
                        .join(", "),
                )));
            };
            if let Some(bad) = values.iter().find(|v| !admitted.contains(&v.as_str())) {
                return Err(Error::Module(format!(
                    "[[requires_when]] for `{capability}`: `{bad}` is not a value of fact \
                     `{fact}` (one of: {})",
                    admitted.join(", "),
                )));
            }
        }
        out.push(RequiresWhen {
            capability,
            when,
            active_when_params,
            facts,
        });
    }
    Ok(out)
}

/// A `when = { param = value | [values] }` table as `(param, values)` pairs,
/// ordered by parameter name: every condition names a parameter and at least
/// one value.
fn parse_when(
    table: std::collections::BTreeMap<String, TomlWhenValues>,
    context: &str,
) -> Result<Vec<(String, Vec<String>)>> {
    let mut when = Vec::with_capacity(table.len());
    for (param, values) in table {
        let values = match values {
            TomlWhenValues::One(v) => vec![v],
            TomlWhenValues::Any(vs) => vs,
        };
        if param.trim().is_empty()
            || values.is_empty()
            || values.iter().any(|v| v.trim().is_empty())
        {
            return Err(Error::Module(format!(
                "{context}: every `when` condition needs a parameter name and at least one value"
            )));
        }
        when.push((param, values));
    }
    Ok(when)
}

/// Validate `provides = [..]` entries against the providable vocabulary
/// (service/contract names in `provider_contracts()` plus the storage
/// **surface** family in `PROVIDER_SURFACES`). Like capabilities, `provides`
/// is resolved by exact string match downstream — the config resolver wires
/// consumers to providers by name — so an unwhitelisted typo would silently
/// never resolve. Fail it at parse instead, with a did-you-mean.
/// The registry ids of the contracts a manifest's `provider_contracts`
/// names: each a registry contract, none twice, at most
/// `fluxor_abi::wire::fmod::MAX_PROVIDES`.
fn provider_contract_ids(names: &[String]) -> Result<Vec<u16>> {
    use fluxor_abi::wire::fmod::MAX_PROVIDES;
    if names.len() > MAX_PROVIDES {
        return Err(Error::Config(format!(
            "provider_contracts names {} contracts; one module serves at most {MAX_PROVIDES}",
            names.len()
        )));
    }
    let mut ids = Vec::with_capacity(names.len());
    for n in names {
        let id = (0..fluxor_abi::registry::CONTRACTS_ASSIGNED as u16)
            .find(|&id| fluxor_abi::registry::contract_name(id) == Some(n.as_str()))
            .ok_or_else(|| {
                Error::Config(format!(
                    "provider_contracts: `{n}` is not a registry contract"
                ))
            })?;
        if !fluxor_abi::registry::module_providable(id) {
            return Err(Error::Config(format!(
                "provider_contracts: `{n}` is not a contract a module may provide \
                 (the registry does not mark it `module_provided`)"
            )));
        }
        if ids.contains(&id) {
            return Err(Error::Config(format!(
                "provider_contracts names `{n}` twice"
            )));
        }
        ids.push(id);
    }
    Ok(ids)
}

/// Check a port's `contract` / `serves` value: a registry contract served
/// on a graph edge (`route = "edge"`).
fn edge_contract_name(name: &str, key: &str) -> Result<String> {
    let id = (0..fluxor_abi::registry::CONTRACTS_ASSIGNED as u16)
        .find(|&id| fluxor_abi::registry::contract_name(id) == Some(name))
        .ok_or_else(|| {
            Error::Module(format!(
                "[[ports]] {key} = \"{name}\": not a registry contract"
            ))
        })?;
    if !fluxor_abi::registry::contract_is_edge(id) {
        let edge: Vec<&str> = (0..fluxor_abi::registry::CONTRACTS_ASSIGNED as u16)
            .filter(|&id| fluxor_abi::registry::contract_is_edge(id))
            .filter_map(fluxor_abi::registry::contract_name)
            .collect();
        return Err(Error::Module(format!(
            "[[ports]] {key} = \"{name}\": not an edge contract; a port names one of {}",
            edge.join(", ")
        )));
    }
    Ok(name.to_string())
}

/// The registry id of an edge contract a port names (checked at parse).
pub fn edge_contract_id(name: &str) -> Option<u16> {
    (0..fluxor_abi::registry::CONTRACTS_ASSIGNED as u16)
        .find(|&id| fluxor_abi::registry::contract_name(id) == Some(name))
}

/// The edge-contract declarations of one manifest agree: a port names at
/// most one end of one contract; a port serves only a contract the module
/// names in `provider_contracts`; and every edge contract it names there is
/// served on some port.
/// `provider_scope = "owner" | "workloads"`: whether the module's provider
/// layers serve its own owner (the default) or every workload and not the
/// node. A workload layer is how a workload reaches what the node holds, so it
/// is stated only by a module that provides something, and only for the
/// contracts the registry lets a workload layer serve.
fn provider_scope(scope: Option<&str>, provider_contracts: &[u16]) -> Result<bool> {
    match scope {
        None | Some("owner") => Ok(false),
        Some("workloads") => {
            if provider_contracts.is_empty() {
                return Err(Error::Module(
                    "provider_scope = \"workloads\" on a module with no provider_contracts: \
                     there is no provider layer to scope"
                        .into(),
                ));
            }
            if let Some(&c) = provider_contracts
                .iter()
                .find(|&&c| !fluxor_abi::registry::workload_servable(c))
            {
                return Err(Error::Module(format!(
                    "provider_scope = \"workloads\": `{}` is not a contract a workload layer \
                     serves (the registry's `workload_served`)",
                    fluxor_abi::registry::contract_name(c).unwrap_or("?")
                )));
            }
            Ok(true)
        }
        Some(other) => Err(Error::Module(format!(
            "provider_scope = \"{other}\": the scopes are \"owner\" (the default) and \
             \"workloads\""
        ))),
    }
}

fn validate_edge_ports(ports: &[PortSpec], provider_contracts: &[u16]) -> Result<()> {
    for p in ports {
        let name = p.name.as_deref().unwrap_or("?");
        if p.contract.is_some() && p.serves.is_some() {
            return Err(Error::Module(format!(
                "[[ports]] `{name}` both reaches and serves an edge contract; a port is one end \
                 of its edge"
            )));
        }
        if let Some(c) = &p.serves {
            let id = edge_contract_id(c);
            if !id.is_some_and(|id| provider_contracts.contains(&id)) {
                return Err(Error::Module(format!(
                    "[[ports]] `{name}` serves `{c}`, which `provider_contracts` does not name: \
                     the kernel registers the module's dispatch for the contracts listed there"
                )));
            }
        }
    }
    for &id in provider_contracts {
        if !fluxor_abi::registry::contract_is_edge(id) {
            continue;
        }
        let name = fluxor_abi::registry::contract_name(id).unwrap_or("?");
        if !ports.iter().any(|p| p.serves.as_deref() == Some(name)) {
            return Err(Error::Module(format!(
                "provider_contracts names the edge contract `{name}`, but no port serves it: \
                 declare `serves = \"{name}\"` on the port its consumers are wired to"
            )));
        }
    }
    Ok(())
}

fn validate_provides_names(provides: &[String]) -> Result<()> {
    for p in provides {
        let known = provider_contracts()
            .iter()
            .chain(PROVIDER_SURFACES.iter())
            .any(|n| n.eq_ignore_ascii_case(p));
        if !known {
            let candidates: Vec<String> = provider_contracts()
                .iter()
                .chain(PROVIDER_SURFACES.iter())
                .map(|s| s.to_string())
                .collect();
            let did_you_mean = crate::text_distance::closest_match(p, &candidates, 3)
                .map(|s| format!(" Did you mean `{s}`?"))
                .unwrap_or_default();
            return Err(Error::Module(format!(
                "unknown provided surface/service `{p}`.{did_you_mean} Expected one of: {}.",
                candidates.join(", "),
            )));
        }
    }
    Ok(())
}

/// The conditions block (`fmod::FLAG_CONDITIONS`) carrying `entries`;
/// empty for none.
pub fn conditions_block(entries: &[CondEntry]) -> Vec<u8> {
    let mut block = Vec::new();
    if !entries.is_empty() {
        block.push(entries.len().min(usize::from(u8::MAX)) as u8);
        for c in entries {
            c.write(&mut block);
        }
    }
    block
}

/// The entries of a conditions block `validate_conditions` accepted.
fn read_conditions(block: &[u8]) -> Vec<CondEntry> {
    use fluxor_abi::wire::fmod::{cond, for_each_condition};
    let mut out = Vec::new();
    for_each_condition(block, |c| {
        let at = c.values_at;
        let values = match c.flags & cond::KIND_MASK {
            cond::KIND_INT_IN => CondValues::Int(
                (0..c.count as usize)
                    .map(|i| {
                        let mut b = [0u8; 8];
                        b.copy_from_slice(&block[at + i * 8..at + i * 8 + 8]);
                        i64::from_le_bytes(b)
                    })
                    .collect(),
            ),
            cond::KIND_STR_IN => {
                let mut v = Vec::new();
                let mut p = at;
                for _ in 0..c.count {
                    let n = block[p] as usize;
                    v.push(block[p + 1..p + 1 + n].to_vec());
                    p += 1 + n;
                }
                CondValues::Str(v)
            }
            _ => CondValues::Set,
        };
        out.push(CondEntry {
            subject: c.subject,
            index: c.index,
            param: c.param as u8,
            group: c.group,
            flags: c.flags & !cond::KIND_MASK,
            values,
        });
    });
    out
}

/// A param value as the kernel reads it from the packed params: an integer
/// param sign-extended from its packed width.
fn read_packed(ptype: crate::schema::ParamType, v: u32) -> i64 {
    use crate::schema::ParamType;
    match ptype {
        ParamType::U8 => i64::from(v as u8 as i8),
        ParamType::U16 => i64::from(v as u16 as i16),
        _ => i64::from(v as i32),
    }
}

fn access_mode_from_str(s: &str) -> Result<u8> {
    match s.to_ascii_lowercase().as_str() {
        "read" => Ok(0),
        "write" => Ok(1),
        "exclusive" => Ok(2),
        _ => {
            let valid = ["read", "write", "exclusive"]
                .iter()
                .map(|s| s.to_string())
                .collect::<Vec<_>>();
            let did_you_mean = crate::text_distance::closest_match(s, &valid, 3)
                .map(|h| format!(" Did you mean '{h}'?"))
                .unwrap_or_default();
            Err(Error::Module(format!(
                "unknown access mode: '{s}'.{did_you_mean} Expected: read, write, exclusive."
            )))
        }
    }
}

fn access_mode_to_str(mode: u8) -> &'static str {
    match mode {
        0 => "read",
        1 => "write",
        2 => "exclusive",
        _ => "unknown",
    }
}

fn direction_from_str(s: &str) -> Result<u8> {
    match s.to_ascii_lowercase().as_str() {
        "input" | "in" => Ok(0),
        "output" | "out" => Ok(1),
        "ctrl" | "ctrl_input" => Ok(2),
        "ctrl_output" => Ok(3),
        _ => {
            let valid = ["input", "output", "ctrl", "ctrl_output"]
                .iter()
                .map(|s| s.to_string())
                .collect::<Vec<_>>();
            let did_you_mean = crate::text_distance::closest_match(s, &valid, 3)
                .map(|h| format!(" Did you mean '{h}'?"))
                .unwrap_or_default();
            Err(Error::Module(format!(
                "unknown port direction: '{s}'.{did_you_mean} Expected: input, output, ctrl, ctrl_output."
            )))
        }
    }
}

pub fn direction_to_str(d: u8) -> &'static str {
    match d {
        0 => "input",
        1 => "output",
        2 => "ctrl",
        3 => "ctrl_output",
        _ => "unknown",
    }
}

pub fn content_type_to_str(ct: u8) -> &'static str {
    CONTENT_TYPES.get(ct as usize).copied().unwrap_or("Unknown")
}

// ── Semver encoding ─────────────────────────────────────────────────────────

/// Encode semver (major, minor, patch) into a u16: major<<10 | minor<<5 | patch.
/// Supports major 0-63, minor 0-31, patch 0-31.
pub fn encode_semver(major: u8, minor: u8, patch: u8) -> u16 {
    ((major as u16 & 0x3F) << 10) | ((minor as u16 & 0x1F) << 5) | (patch as u16 & 0x1F)
}

/// Decode u16 semver back to (major, minor, patch).
pub fn decode_semver(v: u16) -> (u8, u8, u8) {
    let major = ((v >> 10) & 0x3F) as u8;
    let minor = ((v >> 5) & 0x1F) as u8;
    let patch = (v & 0x1F) as u8;
    (major, minor, patch)
}

fn parse_semver(s: &str) -> Result<(u8, u8, u8)> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 3 {
        return Err(Error::Module(format!("invalid semver: {s}")));
    }
    let major: u8 = parts[0]
        .parse()
        .map_err(|_| Error::Module(format!("invalid semver major: {s}")))?;
    let minor: u8 = parts[1]
        .parse()
        .map_err(|_| Error::Module(format!("invalid semver minor: {s}")))?;
    let patch: u8 = parts[2]
        .parse()
        .map_err(|_| Error::Module(format!("invalid semver patch: {s}")))?;
    Ok((major, minor, patch))
}

// ── Hardware target mapping ─────────────────────────────────────────────────

fn hardware_targets_from_list(targets: &[String]) -> Result<u16> {
    let unknown = crate::runtime_abi::unknown_runtimes(targets);
    if !unknown.is_empty() {
        return Err(Error::Module(format!(
            "`hardware_targets` names {} which is not a runtime (known: {}, and the class `{}` \
             for every process host)",
            unknown.join(", "),
            crate::runtime_abi::RUNTIMES
                .iter()
                .map(|r| r.id)
                .collect::<Vec<_>>()
                .join(", "),
            crate::target::PROCESS_CLASS
        )));
    }
    Ok(crate::runtime_abi::runtime_mask(targets))
}

/// The runtimes of a module's `hardware_targets`. A list that names none is
/// a portable module's, which runs everywhere.
pub fn module_hardware_targets(targets: &[String]) -> Result<u16> {
    if targets.is_empty() {
        return Ok(crate::runtime_abi::RUNTIMES
            .iter()
            .fold(0, |m, r| m | r.bit));
    }
    hardware_targets_from_list(targets)
}

/// The runtimes the `[[variant]]` `name` is built for: those of its own
/// `hardware_targets`, a part of its module's (`module`), or the module's
/// where it states none. The default variant is the module's plain artefact,
/// so it is built for all of them.
pub fn variant_hardware_targets(
    name: &str,
    default: bool,
    own: Option<&[String]>,
    module: u16,
) -> Result<u16> {
    let Some(own) = own else {
        return Ok(module);
    };
    if own.is_empty() {
        return Err(Error::Module(format!(
            "variant '{name}' states an empty `hardware_targets`: name the targets it is built \
             for, or leave the key out for all of its module's"
        )));
    }
    let mask = hardware_targets_from_list(own)
        .map_err(|e| Error::Module(format!("variant '{name}': {e}")))?;
    if mask & !module != 0 {
        return Err(Error::Module(format!(
            "variant '{name}' names {} in its `hardware_targets`, where its module does not run: \
             the module's are {}",
            runtime_ids(mask & !module),
            runtime_ids(module)
        )));
    }
    if default && mask != module {
        return Err(Error::Module(format!(
            "variant '{name}' is the default and its `hardware_targets` leave out {}: the \
             default variant is the module's plain artefact, on every target of the module",
            runtime_ids(module & !mask)
        )));
    }
    Ok(mask)
}

/// The runtimes of `mask` by name, for a message.
fn runtime_ids(mask: u16) -> String {
    crate::runtime_abi::runtimes_in(mask)
        .map(|r| format!("`{}`", r.id))
        .collect::<Vec<_>>()
        .join(", ")
}

// ── Core types ──────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct PortSpec {
    pub direction: u8,
    pub content_type: u8,
    pub flags: u8,
    /// Human-readable port name (tooling-only, not serialized to binary).
    pub name: Option<String>,
    /// Explicit port index within its direction group (default: sequential).
    pub index: u8,
    /// Requested channel ring capacity in bytes (0 = kernel default).
    /// Serialized in the flag-bit-5 port-capacity section so capacity
    /// is knowable statically — including for wasm payloads, whose
    /// packed export tables are empty.
    pub buffer_size: u32,
    /// Largest single `channel_write` this port issues (0 = undeclared).
    /// `channel_write` is all-or-nothing: a record larger than the ring
    /// can NEVER succeed, so the loader refuses at graph load any wiring
    /// where `max_record` exceeds the granted ring.
    pub max_record: u32,
    /// Fastest rate class this port's step logic is engineered for.
    /// Tools-side only (not serialized): wiring a faster-class edge
    /// into the port fails `fluxor build` instead of stalling at
    /// runtime. `None` = undeclared = unchecked.
    pub rate_class_max: Option<fluxor_contracts::RateClass>,
    /// This port's own default rate class, taking priority over the
    /// generic `CONTENT_RATE_CLASS` default for its `content_type`
    /// when resolving an unwired edge's class. Tools-side only (not
    /// serialized). A content type like `NetProto` spans wildly
    /// different real traffic shapes across modules (RTP media vs.
    /// DNS lookups vs. HTTP admin loopback) — a module whose default
    /// diverges from the generic content-type default declares it
    /// here once, instead of every consuming config repeating a
    /// per-edge `rate:` override. `None` = fall back to the
    /// content-type default (see `resolve_edge_rate_class`).
    pub rate_class_default: Option<fluxor_contracts::RateClass>,
    /// The capability the module wired to this port must declare.
    ///
    /// Tools-side only (not serialized). This is the CONSUMER half of the
    /// capability registry, and it lives on the port rather than on the
    /// module for a reason: a capability requirement is satisfied by the
    /// peer on an EDGE, not by some module being present somewhere in the
    /// graph. A module-level requirement would pass a config that wired
    /// this port to entirely the wrong provider.
    ///
    /// Matching is the same parent/child prefix rule the graph validator
    /// already uses for `capabilities`, so a port requiring `request` is
    /// satisfied by a `request.http` provider but not the reverse.
    /// `None` = undeclared = unchecked.
    pub requires_capability: Option<String>,
    /// The edge contract this port reaches (`contract = "storage.block"`):
    /// the module at the other end of its one edge must serve it there, and
    /// the module holds the contract's grant. Tools-side only; checked across
    /// each edge by `config::validate::validate_edge_contracts`.
    pub contract: Option<String>,
    /// `contract_optional = true`: the module works on without the
    /// contract, so the peer may serve none (its bind fails and the module
    /// falls back); a peer serving a different one is still refused.
    pub contract_optional: bool,
    /// The edge contract this module serves on this port
    /// (`serves = "storage.block"`), to the module at the other end of its
    /// one edge. The module names the contract in `provider_contracts` and
    /// exports `module_provider_dispatch`. Tools-side only.
    pub serves: Option<String>,
    /// `[ports.facts]` — the terms of the stream this port carries, keyed by
    /// fact name, for a content type whose surface capability is port-scoped
    /// (`vocabulary::PORT_SCOPED_CAPABILITIES`). A set-valued fact holds every
    /// admitted value the port can carry; a numeric fact holds one value.
    /// Tools-side only (not serialized); compared across each edge by
    /// `config::validate::validate_port_facts`.
    pub facts: std::collections::BTreeMap<String, Vec<String>>,
    /// Numeric facts whose value is one of the instance's integer params
    /// (`refresh_mhz = { param = "refresh_mhz" }`), fact name to param name.
    /// The composer reads the value per instance: what the graph sets, or
    /// the param's schema default. Tools-side only.
    pub fact_params: std::collections::BTreeMap<String, String>,
    /// Whether this module, as a contract provider, cannot answer its
    /// contract until it has heard on this input (`gates_readiness`,
    /// default `true`): a `fat32` answers `RETRY` until its `blocks` input
    /// has served the volume it mounts. A provider whose calls are answered
    /// whatever has or has not arrived on the input — a store fed commands
    /// by a request pipeline — declares `false`, and the composer's
    /// "a claimant reaches the default provider it feeds" check does not
    /// count a wiring path whose last edge enters it there
    /// (`config::validate::wiring_path`). Input ports only; tools-side
    /// only, never serialised.
    pub gates_readiness: bool,
    /// The largest record this input accepts, header included (0 =
    /// undeclared). The composer refuses an edge whose producer's
    /// `max_record` is larger, fans included. A `NetProto` input must
    /// declare it, and the module states the same figure in
    /// `module_facts!`'s `records:` (checked at `pack`). Input ports only;
    /// tools-side only, never serialised.
    pub accepts_record: u32,
    /// This input's module keeps its own copy of what it sends back to the
    /// provider until the provider reports it acknowledged (`retains_send`):
    /// the composer marks the edge (the edge record's `retains_send` flag) and the
    /// provider reads it through `channel::FACTS`. Input ports only.
    pub retains_send: bool,
    /// This input's module opens no stream through the provider on the
    /// other end (`datagram_only`): it binds and sends datagrams alone, so
    /// the provider retains nothing for it. Input ports only; tools-side
    /// only, never serialised.
    pub datagram_only: bool,
    /// The module parameter that sizes what this output's provider retains
    /// for consumers that do not (`send_buffer_param`): a graph that sets it
    /// to 0 while a consumer of this port lacks `retains_send` is refused.
    /// Output ports only; tools-side only, never serialised.
    pub send_buffer_param: Option<String>,
    /// The module parameter holding the bytes of every buffer this output's
    /// provider retains in (`send_pool_param`), which the composer derives
    /// from the graph when the instance leaves it unset: 0 when every
    /// consumer of the port retains its own (`retains_send`) or opens no
    /// stream (`datagram_only`) and the instance serves no workload lane
    /// (`send_pool_lanes_param`), else `send_buffer_param` × the buffers the
    /// type's default pool holds. Output ports only, beside a
    /// `send_buffer_param`; tools-side only, never serialised.
    pub send_pool_param: Option<String>,
    /// The module parameter counting the workload lanes the provider serves
    /// from outside the graph (`send_pool_lanes_param`): a lane is never
    /// marked retaining, so an instance with any keeps its pool. Output
    /// ports only, beside a `send_pool_param`.
    pub send_pool_lanes_param: Option<String>,
    /// The module parameter the composer writes this output's record bound
    /// into (`record_limit_param`): the smallest of `max_record` and every
    /// consumer's `accepts_record`, so a producer that can split what it
    /// writes (a BODY or UNIT fragment) writes no record its narrowest
    /// consumer cannot read. An instance that sets the param keeps its
    /// figure, held to the same bounds. Output ports only, beside a
    /// `max_record` and a `record_floor`; tools-side only, never serialised.
    pub record_limit_param: Option<String>,
    /// The smallest record bound this output works with (`record_floor`): the
    /// composer refuses an edge whose consumer accepts less. Output ports
    /// only, beside a `record_limit_param`.
    pub record_floor: u32,
    /// The module parameter the composer writes the request body bytes a
    /// HEAD may carry inline into (`inline_body_param`): the smallest
    /// `inline_body` fact among the providers this `ExchangeRequest` output
    /// feeds, `exchange::PAYLOAD_MAX` for one that declares none. A
    /// requester inlines at most that and sends the rest as BODY under
    /// credit. Output ports only; tools-side only, never serialised.
    pub inline_body_param: Option<String>,
    /// The output this input's records leave by, as they came (`forwards =
    /// "<output port>"`): the module passes them through and holds none of
    /// its own, so the ring into the input is part of the one link the
    /// output's consumer sizes by its ring. The composer refuses a ring into
    /// a forwarding input narrower than the ring out of the output it names
    /// (`ring_demand::check_pass_through`). A module states it only where it
    /// forwards: two ports of one content type are no evidence of it (a NIC
    /// takes frames to send and gives the frames it received). Input ports
    /// only, naming an output of the same content type; tools-side only,
    /// never serialised.
    pub forwards: Option<String>,
    /// This input takes one producer (`one_producer`): its module follows
    /// numbers each producer gives out (a pad slot, a pointer id, a GPU
    /// request's correlation), which two producers would both start from 0. The
    /// composer refuses a second edge into it, whatever its content type.
    /// Input ports only; tools-side only, never serialised.
    pub one_producer: bool,
    /// Unread bytes on an edge into this input that wake the module
    /// (`wake_bytes`, at least 1). `None`: the edge's rate class decides —
    /// any write for control and transaction edges, half the ring for
    /// audio, video and bulk. Input ports only; tools-side only, written
    /// into the edge record.
    pub wake_bytes: Option<u32>,
    /// How long a remainder below the threshold may wait before it wakes
    /// the module (`latency_us`; 0 waits for the producer's next write).
    /// `None`: the edge's rate class decides — no bound for control and
    /// transaction edges, one tick of the module's domain for audio, video
    /// and bulk. Input ports only; tools-side only, written into the edge
    /// record.
    pub latency_us: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct ResourceClaim {
    pub device_class: u8,
    pub access_mode: u8,
    /// Hardware instance index (0xFF = any/unspecified).
    /// Used to distinguish e.g. PIO0 vs PIO1 for conflict checks.
    pub instance: u8,
    /// Which provider of the contract the claim reaches. Tools-side only,
    /// never serialised: `pack` holds a `selector_param` to the module's own
    /// params, and the composer checks each claim against the graph's
    /// providers (`config::validate_single_provider`).
    pub selector: ClaimSelector,
    /// The instance params whose configuration exercises the claim
    /// (`active_when_params`): empty, the claim is always exercised;
    /// otherwise only when at least one of them is set non-empty, and an
    /// instance that sets none never makes the call, so the composer's
    /// provider checks pass over it. Tools-side only, never serialised —
    /// like `selector`, it is checked at `pack` against the module's own
    /// `str` params.
    pub active_when_params: Vec<String>,
    /// The module handles the contract being absent (`optional = true`): it
    /// answers UNKNOWN_OP by falling back or by not offering what needs it. A
    /// claim is otherwise a requirement, and the composer refuses a graph in
    /// which nothing answers it (`config::validate::required_contract_refusals`).
    /// Tools-side only, never serialised.
    pub optional: bool,
    /// The variants whose build makes the call (`variants = [...]`); empty,
    /// every variant. A claim another variant compiles out is no requirement
    /// of an instance built as that variant. Tools-side only.
    pub variants: Vec<String>,
    /// Parameter values under which the call is made (`when = { param =
    /// [values] }`, the `[[requires_when]]` form: enum names or numbers, the
    /// schema default standing in for an unset parameter, every condition
    /// holding); empty, always. Tools-side only.
    pub when: Vec<(String, Vec<String>)>,
    /// The record's claim byte (`fmod::claim`): `OPTIONAL` for an
    /// `optional` claim, `CONDITIONAL` for one with `when` or
    /// `active_when_params`, else `REQUIRED`. Serialised; the conditions it
    /// is held to are the manifest's [`Manifest::conditions`].
    pub claim: u8,
}

impl ResourceClaim {
    /// The claim byte its declaration states.
    pub fn claim_byte(optional: bool, conditioned: bool) -> u8 {
        use fluxor_abi::wire::fmod::claim;
        if optional {
            claim::OPTIONAL
        } else if conditioned {
            claim::CONDITIONAL
        } else {
            claim::REQUIRED
        }
    }

    /// Whether an instance whose params read through `param` exercises the
    /// claim: always, unless the claim names `active_when_params`, in which
    /// case only when one of them is non-empty.
    pub fn exercised_by(&self, param: impl Fn(&str) -> Option<String>) -> bool {
        self.active_when_params.is_empty()
            || self
                .active_when_params
                .iter()
                .any(|p| param(p).is_some_and(|v| !v.is_empty()))
    }
}

/// How a `[[resources]]` claim names the provider it reaches, from at most
/// one of `selector`, `selector_param`, `selector_table` and
/// `selector_runtime`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum ClaimSelector {
    /// The contract's default: its unkeyed module provider, else the
    /// platform's own.
    #[default]
    Default,
    /// One fixed volume, by name.
    Fixed(String),
    /// The volume an instance param names; an empty or absent value is the
    /// default provider.
    Param(String),
    /// The volumes a table param names: `;`-separated `prefix=volume`
    /// entries (the `mount` module's `mounts:`), each a volume the module
    /// reaches. A volume the module adds as it runs (`mount`'s hotplug
    /// channel) is not checked.
    Table(String),
    /// Chosen at runtime (a `BIND` by a name the module
    /// computes), so the composer cannot check it.
    Runtime,
}

#[derive(Debug, Clone)]
pub struct Dependency {
    pub name_hash: u32,
    pub min_version: u16,
}

/// FMP command vocabulary: what messages a module accepts and/or emits.
/// Used by the config tool for wiring validation (not serialized to binary).
#[derive(Debug, Clone, Default)]
pub struct CommandVocabulary {
    pub accepts: Vec<String>,
    pub emits: Vec<String>,
}

/// A named feature-set variant declared by a `[[variant]]` table in the
/// source `manifest.toml`. Tools-side only — never serialized to the
/// binary manifest. Each variant drives one rustc invocation (`--cfg
/// feature="…"` per entry in `features`) producing one prebuilt `.fmod`;
/// the default variant emits the unsuffixed `<module>.fmod`, non-default
/// variants emit `<module>-<name>.fmod`. The variant suffix exists only
/// in the filename — the embedded fmod name (and therefore the FXMT
/// `name_hash` graphs bind against) stays the base module type.
#[derive(Debug, Clone)]
pub struct VariantDecl {
    pub name: String,
    /// Cargo-style feature names mapped 1:1 to `--cfg feature="<name>"`.
    pub features: Vec<String>,
    /// Exactly one variant per module must set this; it names which
    /// feature set the plain `<module>.fmod` filename carries.
    pub default: bool,
    /// The runtimes this variant is built for: its own `hardware_targets`, a
    /// part of the module's, or the module's where it states none
    /// ([`variant_hardware_targets`]). Applied by `apply_variant`, so the
    /// mask an artefact embeds is its own variant's.
    pub hardware_targets: u16,
    /// Ports absent from this variant. Applied by `apply_variant` to the
    /// manifest that gets EMBEDDED in the variant's fmod: omitted ports
    /// are removed from the port table, retained ports keep their
    /// already-resolved indices (omission leaves holes, never shifts —
    /// module code addresses ports positionally).
    pub omit_ports: Vec<String>,
    /// Provider capabilities absent from this artifact.
    pub omit_capabilities: Vec<String>,
    /// `[variant.capacities]`: module-scope capacities this variant's
    /// feature set changes, already resolved for the silicon. Applied by
    /// `apply_variant` over the module-scope values.
    pub capacities: std::collections::BTreeMap<String, u32>,
    /// `[variant.capacities] heap_from_params`: the fields of the heap rule
    /// this variant changes (a variant's feature set moves what the rest of
    /// its heap holds, so its `base` differs). Unset fields keep the
    /// module-scope rule's.
    pub heap_from_params: Option<HeapFromParamsOverride>,
    /// `[variant.capacities] heap_per_param = { base = N }`: this variant's
    /// base for the module-scope [`HeapPerParam`] rule, the fixed heap its
    /// feature set needs (a signing workspace only it carries).
    pub heap_per_param_base: Option<u32>,
    /// `[variant.capacities] heap_per_param = { params = [...] }`: terms for
    /// params only this variant's feature set has (a buffer its build alone
    /// carries, sized by a param), added to the module-scope rule, and terms
    /// restating what an entry of a module-scope counted param costs in this
    /// build (its entry is laid out without a part the feature set lacks),
    /// which replace that term's `bytes_each`. The count is module scope: a
    /// restating term with another `default` is refused.
    pub heap_per_param_terms: Vec<HeapParamTerm>,
    /// `[variant.ports.<name>.facts]`: the stream facts this variant's
    /// build changes on a port, by port name — the `ops` a panel built
    /// without a draw operation no longer takes, the `glyph_formats` it
    /// lacks, the memory facts its smaller tables hold. Applied by
    /// `apply_variant` over the port's `[ports.facts]`, fact by fact: a fact
    /// the variant restates replaces the module-scope one, a fact it leaves
    /// out keeps it. Parsed and checked against the port's schema exactly as
    /// `[ports.facts]` is, so the composer admitting the variant's manifest
    /// sees that variant's facts.
    pub port_facts: std::collections::BTreeMap<String, VariantPortFacts>,
}

/// One port's facts as a `[[variant]]` restates them (`[variant.ports.<name>
/// .facts]`): the facts stated as values, and the numeric facts bound to a
/// param, in `PortSpec::facts` and `PortSpec::fact_params` form.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VariantPortFacts {
    pub facts: std::collections::BTreeMap<String, Vec<String>>,
    pub fact_params: std::collections::BTreeMap<String, String>,
}

/// `[capacities] heap_from_params`: the module's heap cap scales with the
/// bytes of some of its params. The composer totals the value bytes of every
/// TLV entry whose tag is in `tags` (a chunked param counts each chunk) and,
/// when that total passes `included`, gives the instance the heap cap
/// `base + (total - included)` (params tag 0xEF), unless the graph set
/// `heap.arena_bytes`, which wins. `base` is the module type's own default
/// cap and `included` the param bytes that cap already holds, so a module
/// that declares no more than that keeps its own figure and no tag is
/// emitted. Resolved for the silicon like every other capacity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeapFromParams {
    pub tags: Vec<u8>,
    pub base: u32,
    pub included: u32,
}

impl HeapFromParams {
    /// Value bytes of the entries under this rule's tags in a params TLV
    /// (`[magic][version][len u16]` then `[tag][len u8][value]` entries,
    /// ending at tag 0xFF), walked as a module's `parse_tlv` walks it: an
    /// entry counts only when it fits the blob.
    pub fn declared_bytes(&self, tlv: &[u8]) -> u64 {
        fluxor_contracts::params_tlv::entries(tlv)
            .filter(|(tag, _)| self.tags.contains(tag))
            .map(|(_, value)| value.len() as u64)
            .sum()
    }

    /// The smallest heap cap that holds `bytes` declared bytes: what `base`
    /// keeps for everything else, plus the bytes. Wider than `u32` so the
    /// caller can refuse an overflow.
    pub fn need_for(&self, bytes: u64) -> u64 {
        u64::from(self.base.saturating_sub(self.included)) + bytes
    }

    /// The cap to emit for `bytes`: `None` while `base` already holds them,
    /// so the module keeps its own default and no tag is written; past
    /// `included`, `base` grown by exactly the excess.
    pub fn derived_cap(&self, bytes: u64) -> Option<u64> {
        (bytes > u64::from(self.included)).then(|| self.need_for(bytes))
    }
}

/// One `[capacities] demand_from_params` rule: an instance's declared demand
/// on a kernel pool (`capacity::DECLARED_DEMAND`) counted from its params,
/// the way [`HeapFromParams`] sizes its heap from them. Each tag in `tags`
/// contributes by its param's type: a string param's value (a chunked
/// param's chunks joined) is split on `split` and its non-blank entries
/// counted; an integer param (`u8`, `u16`, `u32`) contributes its value,
/// its schema default when the graph leaves it unset. The instance declares
/// the sum of `pool`, `each` units to one counted. A type states the rule in place of its `[capacities]`
/// constant for the pool, never beside it, one rule per pool, and `pack`
/// holds every tag to a string or integer param of the module's schema. A
/// graph's own figure for the instance (`demand: { <pool>: n }` on the
/// module entry) wins. TOML-only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DemandFromParams {
    /// A pool `capacity::DECLARED_DEMAND` lists.
    pub pool: String,
    pub tags: Vec<u8>,
    /// Separator between entries in one param's value; `","` by default.
    pub split: String,
    /// Units of the pool one counted entry, or one of an integer's value,
    /// may hold at once; 1 by default.
    pub each: u32,
}

impl DemandFromParams {
    /// The demand the params TLV `tlv` declares under this rule's tags,
    /// walked as [`HeapFromParams::declared_bytes`] walks it. `integers`
    /// lists the module's integer params as `(tag, schema default)`: such a
    /// tag counts its value (little-endian, the default when absent). Every
    /// other tag is a string: its entries joined (a chunked param arrives in
    /// several), split on `split`, and the non-blank pieces counted. The
    /// sum is taken `each` times.
    pub fn declared_count(&self, tlv: &[u8], integers: &[(u8, u32)]) -> u64 {
        let mut values: Vec<(u8, Vec<u8>)> = self.tags.iter().map(|&t| (t, Vec::new())).collect();
        for (tag, value) in fluxor_contracts::params_tlv::entries(tlv) {
            if let Some((_, v)) = values.iter_mut().find(|(t, _)| *t == tag) {
                v.extend_from_slice(value);
            }
        }
        values
            .iter()
            .map(|(tag, v)| match integers.iter().find(|(t, _)| t == tag) {
                Some(&(_, default)) if v.is_empty() => u64::from(default),
                Some(_) => v
                    .iter()
                    .take(8)
                    .rev()
                    .fold(0u64, |n, &b| (n << 8) | u64::from(b)),
                None => String::from_utf8_lossy(v)
                    .split(self.split.as_str())
                    .filter(|e| !e.trim().trim_matches('\0').is_empty())
                    .count() as u64,
            })
            .sum::<u64>()
            .saturating_mul(u64::from(self.each))
    }
}

/// `[capacities] heap_per_demand`: every instance of the module type takes
/// `bytes_each` heap bytes per unit of `pool`'s full planned ceiling — what
/// the graph derives and declares for the pool plus its reserve (the
/// `capacity:` entry, else the profile's default) — on top of its heap
/// figure (`heap_from_params`'s, else the type's declared arena). For a
/// provider that serves a pool from its own heap (a module store's
/// subscriptions), whose cap the composer fixes when it packs the graph.
/// Resolved for the silicon like every other capacity. TOML-only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeapPerDemand {
    /// A kernel pool whose plan has no structural part (not sized in bytes,
    /// not one the graph's shape sizes): its ceiling is declared demand plus
    /// reserve, known before the graph is laid out.
    pub pool: String,
    pub bytes_each: u32,
    /// The module type's own heap cap, which the per-demand bytes are added
    /// to — stated only by a type without a `heap_from_params` rule (whose
    /// `base` it is otherwise), and held equal to the build's declared arena
    /// by `pack`, as that rule's is.
    pub base: Option<u32>,
}

impl HeapPerDemand {
    /// The heap bytes this rule adds for a pool planned to `ceiling`.
    pub fn extra_for(&self, ceiling: u64) -> u64 {
        u64::from(self.bytes_each).saturating_mul(ceiling)
    }
}

/// `[capacities] heap_per_param`: every instance's heap grows by
/// `bytes_each` per unit of each of its own integer params the rule lists —
/// counts the graph sets (flows, entries, slots), one table each — on top of
/// the type's heap figure (`heap_from_params`'s, else this rule's `base`).
/// Each term restates its param's schema `default`, the count of an instance
/// that leaves it unset; like `base` it is a copy of a figure the module
/// declares, and `pack` holds it to the schema. The module takes each table
/// from its heap at instantiation and refuses an entry past its count by
/// name. Resolved for the silicon like every other capacity. TOML-only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeapPerParam {
    pub params: Vec<HeapParamTerm>,
    /// The type's own heap cap, stated only by a type without a
    /// `heap_from_params` rule (whose `base` it otherwise is).
    pub base: Option<u32>,
}

/// One counted param of a [`HeapPerParam`] rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeapParamTerm {
    /// The integer param (`u8`, `u16`, `u32`) whose value is the count.
    pub tag: u8,
    /// The param's schema default, resolved for the silicon (a default the
    /// module computes per profile differs by target).
    pub default: u32,
    pub bytes_each: u32,
}

impl HeapParamTerm {
    /// The count an instance's params TLV declares: the param's value
    /// (little-endian, as the module reads it), its default when unset.
    pub fn declared_count(&self, tlv: &[u8]) -> u64 {
        fluxor_contracts::params_tlv::entries(tlv)
            .find(|&(tag, _)| tag == self.tag)
            .map_or(u64::from(self.default), |(_, value)| {
                value
                    .iter()
                    .take(4)
                    .rev()
                    .fold(0u64, |n, &b| (n << 8) | u64::from(b))
            })
    }
}

impl HeapPerParam {
    /// The heap bytes the rule adds for an instance's params TLV, and each
    /// term's `(tag, count, bytes_each)` for the report.
    pub fn extra_for(&self, tlv: &[u8]) -> (u64, Vec<(u8, u64, u32)>) {
        let mut total = 0u64;
        let mut terms = Vec::with_capacity(self.params.len());
        for t in &self.params {
            let count = t.declared_count(tlv);
            total = total.saturating_add(u64::from(t.bytes_each).saturating_mul(count));
            terms.push((t.tag, count, t.bytes_each));
        }
        (total, terms)
    }
}

/// `[capacities] heap_when_wired`: heap bytes an instance takes only when
/// one of its ports is wired — the state a surface needs, which an instance
/// that does not have the surface never allocates. Each rule names a port
/// and the bytes the surface costs, flat (`bytes`) and per unit of the
/// instance's own integer params (`params`, as `heap_per_param`'s terms),
/// added to the type's heap figure when the graph wires that port. A
/// variant that omits the port drops the rule with it. Resolved for the
/// silicon like every other capacity. TOML-only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeapWhenWired {
    pub port: String,
    pub bytes: u32,
    pub params: Vec<HeapParamTerm>,
}

impl HeapWhenWired {
    /// The heap bytes the rule adds for an instance's params TLV, and each
    /// term's `(tag, count, bytes_each)` for the report.
    pub fn extra_for(&self, tlv: &[u8]) -> (u64, Vec<(u8, u64, u32)>) {
        let mut total = u64::from(self.bytes);
        let mut terms = Vec::with_capacity(self.params.len());
        for t in &self.params {
            let count = t.declared_count(tlv);
            total = total.saturating_add(u64::from(t.bytes_each).saturating_mul(count));
            terms.push((t.tag, count, t.bytes_each));
        }
        (total, terms)
    }
}

/// Pools a `heap_per_demand` rule may name: every pool but those
/// sized in bytes (the arenas and `config_arena`) and those whose plan the
/// graph's shape derives (`capacity::plan_pool`'s structural part), which
/// the composer knows only once the graph is laid out — after the heap caps
/// are packed.
pub fn heap_per_demand_pool_allowed(pool: &str) -> bool {
    crate::capacity::pool_id(pool).is_some()
        && !crate::capacity::is_arena_name(pool)
        && !matches!(
            pool,
            "config_arena"
                | "module_slots"
                | "channels"
                | "owners"
                | "sandboxes"
                | "state_free_list"
        )
}

/// A variant's changes to the module-scope [`HeapFromParams`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HeapFromParamsOverride {
    pub tags: Option<Vec<u8>>,
    pub base: Option<u32>,
    pub included: Option<u32>,
}

/// The one-bit grant word pair naming `(word, bit)`, for a message.
fn one_grant(word: usize, bit: u8) -> [u64; 2] {
    let mut g = [0u64; 2];
    if let Some(w) = g.get_mut(word) {
        *w |= 1u64 << bit;
    }
    g
}

/// A grant held only by some builds: its `(word, bit)` and the
/// `[[variant]]` names whose build makes the call.
#[derive(Debug, Clone)]
pub struct ScopedGrant {
    pub word: usize,
    pub bit: u8,
    pub variants: Vec<String>,
    /// `when = { <param> = [values] }` as declared: the parameter's NAME and
    /// the values that make the call, every condition holding. Resolved to
    /// conditions entries by [`Manifest::resolve_conditions`], which has the
    /// schema.
    pub when: Vec<(String, Vec<i64>)>,
}

/// One entry of the manifest's conditions block (`fmod::cond`), in the
/// form the kernel evaluates: no names, no schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CondEntry {
    /// `fmod::cond::SUBJECT_*`.
    pub subject: u8,
    /// The grant bit, or the resource record's index.
    pub index: u8,
    /// The param's TLV tag (basic, or extended with `fmod::cond::EXTENDED`).
    pub param: u8,
    /// The disjunct it belongs to: a subject holds when every entry of one
    /// of its groups holds.
    pub group: u8,
    /// `fmod::cond::WHEN_UNSET`, `EXTENDED`; the kind follows `values`.
    pub flags: u8,
    pub values: CondValues,
}

/// What a [`CondEntry`] compares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CondValues {
    /// `INT_IN`: the param reads as one of these.
    Int(Vec<i64>),
    /// `STR_IN`: the param's bytes are one of these.
    Str(Vec<Vec<u8>>),
    /// `SET`: the param carries a non-empty entry.
    Set,
}

impl CondEntry {
    fn write(&self, out: &mut Vec<u8>) {
        use fluxor_abi::wire::fmod::cond;
        let (kind, count) = match &self.values {
            CondValues::Int(v) => (cond::KIND_INT_IN, v.len()),
            CondValues::Str(v) => (cond::KIND_STR_IN, v.len()),
            CondValues::Set => (cond::KIND_SET, 0),
        };
        out.extend_from_slice(&[self.subject, self.index]);
        out.extend_from_slice(&u16::from(self.param).to_le_bytes());
        out.extend_from_slice(&[self.group, self.flags | kind, count as u8]);
        match &self.values {
            CondValues::Int(v) => v
                .iter()
                .for_each(|n| out.extend_from_slice(&n.to_le_bytes())),
            CondValues::Str(v) => v.iter().for_each(|b| {
                out.push(b.len() as u8);
                out.extend_from_slice(b);
            }),
            CondValues::Set => {}
        }
    }
}

/// One `grants = [...]` entry: a bare name, or a table naming the
/// `[[variant]]`s whose build makes the call — the same scoping
/// `[[resources]]` carries, so a capability only one build needs is not
/// claimed by every build. A capability a module holds in a build that never
/// calls it is a capability the node must still refuse it.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(untagged)]
enum GrantEntry {
    Name(String),
    Scoped {
        name: String,
        #[serde(default)]
        variants: Vec<String>,
        /// `when = { <param> = [values] }`: the configuration that makes the
        /// call, as a `[[resources]]` claim's `when` reads. The schema
        /// default stands in for a parameter an instance does not set.
        #[serde(default)]
        when: std::collections::BTreeMap<String, Vec<toml::Value>>,
    },
}

impl GrantEntry {
    fn name(&self) -> &str {
        match self {
            Self::Name(n) => n,
            Self::Scoped { name, .. } => name,
        }
    }

    fn variants(&self) -> &[String] {
        match self {
            Self::Name(_) => &[],
            Self::Scoped { variants, .. } => variants,
        }
    }

    /// The `when` conditions, as `(param, values)`; integers only, because
    /// the kernel compares numbers and has no enum tables.
    fn when(&self) -> Result<Vec<(String, Vec<i64>)>> {
        let Self::Scoped { name, when, .. } = self else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        for (param, vals) in when {
            let mut ints = Vec::new();
            for v in vals {
                match v.as_integer() {
                    Some(i) => ints.push(i),
                    None => {
                        return Err(Error::Module(format!(
                            "grant `{name}`: `when = {{ {param} = [...] }}` takes integers — \
                             the kernel evaluates this condition and compares numbers, with no \
                             enum table to resolve `{v}` against"
                        )))
                    }
                }
            }
            if ints.is_empty() {
                return Err(Error::Module(format!(
                    "grant `{name}`: `when = {{ {param} = [] }}` names no value, so the \
                     condition can never hold and the grant could never be admitted"
                )));
            }
            out.push((param.clone(), ints));
        }
        Ok(out)
    }
}

/// The refusal of a `grants` entry naming a contract a module provides:
/// such a contract is reached through a provider the graph composes, so
/// the module claims it, and the composer holds the graph to having one.
fn provided_contract_grant(entry: &GrantEntry) -> Error {
    let name = entry.name();
    let scope = match entry {
        GrantEntry::Name(_) => String::new(),
        GrantEntry::Scoped { variants, when, .. } => {
            let mut s = String::new();
            if !variants.is_empty() {
                s.push_str(&format!("\nvariants = {variants:?}"));
            }
            if !when.is_empty() {
                s.push_str("\nwhen = { ... }   # the same condition, as the claim reads it");
            }
            s
        }
    };
    Error::Module(format!(
        "grants = [\"{name}\"]: `{name}` is a contract a module provides, so it is reached \
         through the provider the graph composes, not granted. Claim it:\n\n\
         [[resources]]\nrequires_contract = \"{name}\"\naccess = \"write\"{scope}\n\n\
         and the composer refuses a graph with no `{name}` provider."
    ))
}

/// The bit a `grants = [...]` name stands for: `(word, bit)`, word 0 for a
/// contract (its id) and word 1 for an op-level grant.
pub fn grant_from_name(s: &str) -> Result<(usize, u8)> {
    let name = s.to_ascii_lowercase();
    if let Some(id) = fluxor_abi::registry::contract_id(&name) {
        return Ok((0, id as u8));
    }
    if let Some(bit) = fluxor_abi::registry::grant::of_name(&name) {
        return Ok((1, bit));
    }
    let mut known: Vec<String> = (0..CONTRACT_ID_SPACE as u16)
        .filter_map(fluxor_abi::registry::contract_name)
        .map(str::to_string)
        .collect();
    known.extend(
        (0..64u8)
            .filter_map(fluxor_abi::registry::grant::name)
            .map(str::to_string),
    );
    Err(Error::Module(match crate::text_distance::closest_match(s, &known, 3) {
        Some(hint) => format!("unknown grant `{s}`. Did you mean `{hint}`?"),
        None => format!("unknown grant `{s}`: grants name a contract or an op-level grant from the ABI registry"),
    }))
}

/// The names of every grant set in `grants`, contracts first.
pub fn grant_names(grants: [u64; 2]) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = (0..64u16)
        .filter(|b| grants[0] & (1u64 << b) != 0)
        .filter_map(fluxor_abi::registry::contract_name)
        .collect();
    out.extend(
        (0..64u8)
            .filter(|b| grants[1] & (1u64 << b) != 0)
            .filter_map(fluxor_abi::registry::grant::name),
    );
    out
}

/// Lowest tag a host-provider module's `[[params]]` entry may claim. Tags below this
/// belong to the TLV framing and to fixed low-numbered fields, so a
/// parameter must not occupy them.
pub const PARAM_TAG_MIN: u8 = 10;

/// Highest tag a host-provider module's `[[params]]` entry may claim. 0xED..=0xFF are
/// reserved for kernel, protection and policy metadata (0xED a workload's
/// env bind record, 0xEE raw arena use, 0xEF the instance's heap cap, 0xFD
/// voice-preset blobs, 0xFE TLV magic, 0xFF terminator among them).
pub const PARAM_TAG_MAX: u8 = 0xEC;

/// Param type categories declared in `[[params]]`. Matches the wire
/// types used by the runtime TLV packer in `tools/src/schema.rs`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ManifestParamType {
    U8,
    U16,
    U32,
    Str,
    Enum,
}

/// A single `[[params]]` entry from a host-provider module's `manifest.toml`.
/// Defaults are stored as 32-bit unsigned integers when numeric, or as
/// a string for `str`/`enum`.
#[derive(Debug, Clone)]
pub struct ManifestParam {
    /// TLV tag — declared explicitly by the manifest (`tag = N`) and
    /// permanent once a host-provider module ships. The tag, not the declaration
    /// position, is the wire identity of the parameter, so entries may
    /// be reordered or inserted without changing any encoding.
    /// Legal range is [`PARAM_TAG_MIN`]..=[`PARAM_TAG_MAX`]; tags below
    /// the minimum belong to the TLV framing and 0xED..=0xFF are
    /// reserved for protection/policy metadata.
    pub tag: u8,
    pub name: String,
    pub ptype: ManifestParamType,
    /// Numeric default for U8/U16/U32; ignored for Str/Enum.
    pub default_num: u32,
    /// String default for Str; enum-name default for Enum.
    pub default_str: String,
    /// Enum: list of (name, value) mappings. Values are u8.
    pub enum_values: Vec<(String, u8)>,
    /// Inclusive bounds, `range = [min, max]` or `max = N`: a numeric
    /// param's value, a `str`'s bytes.
    pub range: Option<(u32, u32)>,
    /// When true, the YAML must specify this param — build fails if
    /// missing. Equivalent to "no safe default exists." Set on params
    /// like `host_asset_source.path` where falling back to a default
    /// would silently misconfigure the graph.
    pub required: bool,
}

/// How a module's notion of time relates to the scheduler tick — governs
/// whether it tolerates the adaptive-tick variable cadence. Declared in the
/// manifest as `timer_class = "..."`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TimerClass {
    /// No `timer_class` declared (field absent, or the module has no manifest).
    /// The SAFE default: an unattested module is
    /// assumed step-counted, so adaptive cadence (variable cadence,
    /// `adaptive_flags` bit 0) is BLOCKED on any domain hosting it until it
    /// POSITIVELY attests `wall_clock` or `agnostic`. This is distinct from an EXPLICIT `agnostic` — the absence of a declaration is
    /// not an attestation.
    #[default]
    Unattested,
    /// Cadence-independent — a pure data transform whose output is a function of
    /// its inputs, not of *when* it runs. Safe under any cadence. An EXPLICIT
    /// declaration that the author has reasoned about cadence (a positive
    /// attestation, unlike `Unattested`).
    Agnostic,
    /// Reads real wall-clock time (`dev_millis`/`dev_micros`) for its timing, so
    /// a variable cadence only changes *when* it samples, never its correctness.
    /// Safe under adaptive tick.
    WallClock,
    /// Counts scheduler ticks/passes as a time proxy — its sense of time warps
    /// when the cadence varies (a relaxed tick stretches its timers). UNSAFE on
    /// an adaptive domain; the validator rejects it.
    TickCounted,
    /// Needs a fixed-cadence WCET guarantee (a control loop / hard-real-time
    /// step). UNSAFE on a adaptive-cadence domain UNLESS the
    /// domain re-validates its WCET/budget schedulability at `tick_min_us`
    /// (see `guaranteed_wcet_revalidated`).
    Guaranteed,
    /// Advances an externally committed / replicated logical clock (e.g.
    /// `ttl_scheduler`, `lease_manager`): it reads wall-clock `dev_millis` so
    /// it does NOT silently rescale under a variable cadence, but its expiry
    /// semantics must agree across replicas. Adaptive cadence MUST NOT change the
    /// replicated-tick *emission rate* unless all replicas agree. The validator
    /// applies the dedicated replicated-clock gate rather than the generic
    /// step-counted gate.
    ReplicatedClock,
}

impl TimerClass {
    /// Parse the manifest string; unknown values are an error so a typo can't
    /// silently downgrade to the lenient default. `unattested` is NOT a writable
    /// value — it is the implicit default for an absent declaration only.
    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s {
            "agnostic" => Some(Self::Agnostic),
            "wall_clock" => Some(Self::WallClock),
            "tick_counted" => Some(Self::TickCounted),
            "guaranteed" => Some(Self::Guaranteed),
            "replicated_clock" => Some(Self::ReplicatedClock),
            _ => None,
        }
    }
    /// True only for a POSITIVE attestation that the module tolerates a
    /// variable cadence. Required for every admitted module on a adaptive-cadence
    /// domain: `Unattested` (absent declaration) does NOT qualify — that is
    /// the fail-closed default. `ReplicatedClock` qualifies for the
    /// *per-module rescale* concern (it reads wall-clock time), but the
    /// cross-replica emission-rate hazard is gated separately by the
    /// replicated-clock gate.
    pub fn tolerates_variable_cadence(self) -> bool {
        matches!(
            self,
            Self::WallClock | Self::Agnostic | Self::ReplicatedClock
        )
    }
    /// A replicated/committed logical clock whose cross-replica agreement the
    /// adaptive cadence must not break.
    pub fn is_replicated_clock(self) -> bool {
        matches!(self, Self::ReplicatedClock)
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unattested => "unattested",
            Self::Agnostic => "agnostic",
            Self::WallClock => "wall_clock",
            Self::TickCounted => "tick_counted",
            Self::Guaranteed => "guaranteed",
            Self::ReplicatedClock => "replicated_clock",
        }
    }
}

/// Which kind of execution claim a module's `[execution]` facts make
/// Declared in the manifest as
/// `profile = "..."`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionProfile {
    /// The numbers rest on an auditable execution model: every code path a
    /// step can take is bounded and the derivation is on file at
    /// `evidence`. Only a bare-metal target can honour a bound claim.
    AnalyticalBound,
    /// The numbers are observed maxima under a stated workload on a stated
    /// host. A percentile, not a guarantee; what a process host always publishes.
    MeasuredEnvelope,
}

impl ExecutionProfile {
    /// The manifest and config spellings.
    pub const NAMES: [&'static str; 2] = ["analytical_bound", "measured_envelope"];

    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s {
            "analytical_bound" => Some(Self::AnalyticalBound),
            "measured_envelope" => Some(Self::MeasuredEnvelope),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::AnalyticalBound => "analytical_bound",
            Self::MeasuredEnvelope => "measured_envelope",
        }
    }
}

/// A module's `[execution]` facts — the two universal timing declarations
/// of the envelope and the profile they are made under.
/// TOML-only, never serialized to the binary manifest: the facts are what
/// the composer admits a graph against, and a binary-loaded manifest makes
/// no timing claim at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionEnvelope {
    /// Exclusive local CPU time of one `module_step`, in microseconds, on
    /// the profile's stated host. Synchronous provider dispatches the step
    /// makes are NOT inside this number — they are charged separately by
    /// `max_dispatch_us` and the dispatch count, so a provider shared by
    /// several callers is accounted once.
    pub max_step_us: u32,
    /// Bounded cost of one synchronous provider dispatch the module makes,
    /// in microseconds.
    pub max_dispatch_us: u32,
    pub profile: ExecutionProfile,
    /// Where the numbers come from: the gate that measures them or the
    /// derivation that bounds them. Required for `analytical_bound`.
    pub evidence: Option<String>,
}

/// A module's `[lanes]`: the param its lane capacity is, as `pack`
/// resolves it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanesDecl {
    /// The param's name, as the TOML gives it (empty when read back).
    pub param: String,
    /// The param's TLV tag.
    pub tag: u8,
    /// The param's schema default.
    pub default: u8,
}

/// A module a host provider realises (`[host_provider]`): an instance is
/// the provider `runtime`, which serves `serves` and carries the instance's
/// ports on the lane channels `channels` names, the provider's argument
/// written from the params `args` names.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostProvider {
    /// The provider binary, beside the runtime.
    pub runtime: String,
    /// Registry contracts the provider serves for the graph.
    #[serde(default)]
    pub serves: Vec<String>,
    /// The lane's channels in the provider's table order: each carries an
    /// input port of the module to the provider, an output port's records
    /// from it, or both, as its table entry frames them.
    #[serde(default)]
    pub channels: Vec<HostProviderChannel>,
    /// The params the provider's argument states, as `name=value` words in
    /// this order.
    #[serde(default)]
    pub args: Vec<String>,
    /// What a channel does with a record the provider cannot take yet:
    /// `block`, `drop_oldest` or `drop_newest`.
    #[serde(default = "HostProvider::default_overload")]
    pub overload: String,
    /// The named privileges the host grants the provider, beyond an
    /// ordinary process of its host (`fluxor_contracts::host_provider::
    /// privilege`): `network_admin`, `raw_frames`, `low_ports`, `input`,
    /// `display`, `audio`, `mount`, `file_authority`, `isolate`, `identity`
    /// (`privilege::NAMES`). None by default.
    #[serde(default)]
    pub privileges: Vec<String>,
    /// The outputs that each lead to one other host provider of the graph.
    /// The composer names the two to each other by the wiring, and the host
    /// links them (`fluxor_contracts::host_lane::link`). None by default.
    #[serde(default)]
    pub links: Vec<String>,
}

impl HostProvider {
    /// The channel entry of socket traffic: any `tlv16` record whole, as a
    /// lane carries it (`fluxor_provider_net::serve::SOCKET_ENTRY`). Socket
    /// traffic crosses on lanes alone, never on a channel of the table.
    pub const SOCKET_ENTRY: &'static str = "NetProto:tlv16:65538";

    fn default_overload() -> String {
        "block".into()
    }

    /// The implementation record's privilege bits for the `privileges`
    /// names; `Err` names the first one that is no privilege.
    pub fn privilege_bits(&self) -> std::result::Result<u16, String> {
        self.privileges.iter().try_fold(0u16, |bits, name| {
            fluxor_contracts::host_provider::privilege::from_name(name)
                .map(|b| bits | b)
                .ok_or_else(|| name.clone())
        })
    }

    /// The implementation record's code for an `overload` name
    /// (`fluxor_contracts::host_provider::overload`); `None` for no name the
    /// lane implements.
    pub fn overload_code(name: &str) -> Option<u8> {
        use fluxor_contracts::host_provider::overload;
        match name {
            "block" => Some(overload::BLOCK),
            "drop_oldest" => Some(overload::DROP_OLDEST),
            "drop_newest" => Some(overload::DROP_NEWEST),
            _ => None,
        }
    }
}

/// One lane channel of a host provider (`[[host_provider.channels]]`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostProviderChannel {
    /// The input port whose records go down this channel.
    #[serde(default)]
    pub input: Option<String>,
    /// The output port this channel's records come up to.
    #[serde(default)]
    pub output: Option<String>,
    /// The channel's table entry, `content_type:framing:max_record`
    /// (`fluxor_contracts::channel_table`): what the provider states for it
    /// in its `HELLO`.
    pub entry: String,
}

/// `[lanes]` in a module's TOML.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlLanes {
    /// The `u8` param that states how many workload lanes the instance
    /// serves.
    capacity_param: String,
}

/// The facts a module's manifest TOML states as booleans, carried as the
/// module header's flag bits.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ModuleFacts {
    /// Consumes from mailbox channels safely.
    pub mailbox_safe: bool,
    /// Writes its output buffer in place (implies `mailbox_safe`).
    pub in_place_writer: bool,
    /// Needs init time before its downstream runs.
    pub deferred_ready: bool,
    /// A provider told when a consumer's owner is released.
    pub observes_owner_release: bool,
    /// A provider the resource ledger asks for a pool's in-use figure.
    pub samples_pool: bool,
}

impl ModuleFacts {
    /// The header flag bits these facts set.
    pub fn header_flags(self) -> u8 {
        use fluxor_abi::wire::fmod::header::flag;
        let mut f = 0;
        if self.mailbox_safe || self.in_place_writer {
            f |= flag::MAILBOX_SAFE;
        }
        if self.in_place_writer {
            f |= flag::IN_PLACE_WRITER;
        }
        if self.deferred_ready {
            f |= flag::DEFERRED_READY;
        }
        if self.observes_owner_release {
            f |= flag::OBSERVES_OWNER_RELEASE;
        }
        if self.samples_pool {
            f |= flag::SAMPLES_POOL;
        }
        f
    }
}

#[derive(Debug, Clone)]
pub struct Manifest {
    pub module_version: u16,
    pub hardware_targets: u16,
    /// Resident module state, in units of 64 BYTES, rounded up.
    ///
    /// Filled by `pack` from the `FLUXOR_MODULE_STATE_BYTES` static the SDK's
    /// `module_facts!` emits — a measurement of the built artefact, not
    /// a declaration an author can get wrong. `0` means the module has not
    /// adopted the macro and its state cost is unknown.
    ///
    /// The unit is 64 bytes because the field is `u16` and resident state is
    /// not: `aggregation` measures 312,376 bytes, which a byte-valued `u16`
    /// cannot express. Sixty-four-byte units reach ~4 MiB, above every module in
    /// the tree, and rounding UP means the recorded figure is never an
    /// understatement of what the arena must provide. (Elastic arena demand is
    /// `module_facts!`'s `arena:`, a separate question from resident state.)
    pub state_bytes_64: u32,
    /// Worst-case stack depth, in units of 64 BYTES, rounded up.
    ///
    /// Filled by `pack`: what the build measured from the call graph, or the
    /// `stack:` the module states in `fluxor_rt::module_facts!` where the
    /// graph has no bound. The composer admits it against the target's
    /// stack: the per-module isolated stack where there is an MMU, the
    /// kernel stack every module steps on where there is not. A 2-byte block
    /// inside the signed envelope.
    pub stack_bytes_64: u16,
    /// The heap arena the module asks for, in bytes; 0 for none. Filled by
    /// `pack` from the `arena:` the module states in `module_facts!`, so the
    /// loader sizes the arena without calling module code.
    pub arena_bytes: u32,
    /// The registry contracts the module serves through
    /// `module_provider_dispatch`, by id (`provider_contracts = [names]` in
    /// the TOML). The kernel registers it as their provider after
    /// `module_new` returns Ready.
    pub provider_contracts: Vec<u16>,
    /// `provider_scope = "workloads"`: its provider layers serve every workload
    /// and not the node (manifest flag `FLAG_WORKLOAD_SCOPE`). `"owner"`, the
    /// default, serves the module's own owner.
    pub workload_scope: bool,
    /// `workload_instantiable = true`: the node vouches for this module serving
    /// inside a workload (manifest bit `PROVIDES_WORKLOAD_INSTANTIABLE`). A
    /// metal node runs such a module privileged in a workload when its own
    /// image carries the type; every other module a workload brings runs
    /// gated, and a provider without the fact is refused there. Refused on a
    /// module that holds grants or requires a hardware capability.
    pub workload_instantiable: bool,
    /// `[lanes] capacity_param = "<param>"`: the module serves workload
    /// lanes as a base-graph module, as many as that param says. Resolved
    /// by `pack` against the schema into the manifest's lanes block
    /// ([`LanesDecl`]); `None` for a module that serves none.
    pub lanes: Option<LanesDecl>,
    /// Header facts the TOML states (`mailbox_safe`, `in_place_writer`,
    /// `deferred_ready`, `observes_owner_release`, `samples_pool`); `pack`
    /// writes them as the header's flag bits
    /// (`fluxor_abi::wire::fmod::header::flag`).
    pub facts: ModuleFacts,
    pub ports: Vec<PortSpec>,
    pub resources: Vec<ResourceClaim>,
    /// What the module may call: word 0 a bit per contract (its
    /// `[[resources]]` claims and the contracts its `grants` name), word 1 a
    /// bit per op-level grant.
    pub grants: [u64; 2],
    /// Grants a `[[variant]]` scopes (`{ name = "…", variants = […] }`), kept
    /// as declared so [`Manifest::grant_set`] can resolve them against the
    /// selected variant. Unscoped grants are already folded into `grants`.
    pub scoped_grants: Vec<ScopedGrant>,
    /// The conditions block (`fmod::FLAG_CONDITIONS`): under which params
    /// each conditional grant and each `CONDITIONAL` claim holds, as
    /// [`Manifest::resolve_conditions`] resolves them against the schema.
    /// Empty until resolved.
    pub conditions: Vec<CondEntry>,
    pub dependencies: Vec<Dependency>,
    pub integrity_hash: Option<[u8; 32]>,
    /// ABI wire-surface digest of the SDK/kernel tree this module was built
    /// against (`hash::abi_surface_digest`; flag bit 4 and the manifest's
    /// final 32-byte block in the binary). A PIC module's is the digest its
    /// ELF embeds (`FLUXOR_ABI_SURFACE`), which `pack` requires to equal the
    /// packer's own; a wasm module's is stamped by the packer once the
    /// payload is found to embed the current digest. Packaging (slot-image,
    /// mktable, combine) rejects a module whose attestation differs from
    /// the current surface, so an `.fmod` built against other ABI numbers
    /// cannot ride into an image, and the kernel's loader refuses a module,
    /// signed or not, that carries none or another surface's. `None` only
    /// before packing stamps it.
    pub abi_surface: Option<[u8; 32]>,
    /// Ed25519 signature over the module's signing envelope (header, code,
    /// data, exports, schema, the manifest before its hash, and the
    /// attestation). Set by the `fluxor sign` subcommand; absent on an
    /// unsigned manifest.
    pub signature: Option<[u8; 64]>,
    /// SHA-256 fingerprint of the signer's Ed25519 public key. Loader
    /// matches this against OTP/provisioned pubkey to accept/reject.
    pub signer_fp: Option<[u8; 32]>,
    /// FMP command vocabulary (parsed from TOML, not in binary format)
    pub commands: CommandVocabulary,
    /// Services this module provides to others (parsed from TOML, not in
    /// binary format). Used by the config resolver to wire dependencies by
    /// service name (e.g. `pwm_rp` provides `"pwm"`).
    pub provides: Vec<String>,
    /// Terms on which this module offers each capability it declares
    /// (parsed from TOML, not serialized to the binary `.fmod`). Keyed by
    /// capability name; see `fluxor_contracts::vocabulary::CAPABILITY_FACTS`.
    pub capability_facts:
        std::collections::BTreeMap<String, std::collections::BTreeMap<String, String>>,
    /// Numeric capability facts whose value is one of the instance's integer
    /// params (`period_ms = { param = "interval_ms" }`), keyed by capability,
    /// then fact, to the param's name. Absent from `capability_facts`; the
    /// composer reads each per instance, as it reads a port's `fact_params`
    /// (`config::validate::bind_capability_facts`). Tools-side only.
    pub capability_fact_params:
        std::collections::BTreeMap<String, std::collections::BTreeMap<String, String>>,
    /// Role/surface capabilities this module declares (parsed from TOML,
    /// not serialized to the binary `.fmod`). The whitelist lives in
    /// `CAPABILITY_NAMES`; the config validator consults this field to
    /// enforce presentation-group rules. See
    /// `docs/architecture/av_capability_surface.md`.
    pub capabilities: Vec<String>,
    /// Build-time observability declarations from the `[observability]` table
    /// (parsed from TOML, not serialized to the binary `.fmod`). Consulted by
    /// `fluxor lint observability`.
    pub observability: Observability,
    /// `[host_provider]`: a host provider realises the module, which has no
    /// `.fmod`. TOML only.
    pub host_provider: Option<HostProvider>,
    /// `[[variant]]` feature-set variants. Parsed from TOML, tools-side
    /// only, never serialized to binary — the binary manifest a variant
    /// fmod embeds is the already-filtered port table, not the variant
    /// declaration.
    pub variants: Vec<VariantDecl>,
    /// The variant this manifest describes: the default one as parsed, the
    /// one `apply_variant` selected after. `None` for a module that declares
    /// no `[[variant]]`. TOML-only.
    pub selected_variant: Option<String>,
    /// `[capacities]` — module-scope capacity declarations, already
    /// resolved for the silicon this manifest was loaded for (same
    /// flat-or-per-silicon form as a port's `buffer_size`). These size a
    /// buffer the MODULE owns but the build tooling must agree on, so the
    /// manifest is the single place the bound is written and the tool
    /// reads it instead of hard-coding a second copy. TOML-only, never
    /// serialized to the binary manifest.
    pub capacities: std::collections::BTreeMap<String, u32>,
    /// `[capacities] heap_from_params`: the heap cap derived from declared
    /// params bytes (see [`HeapFromParams`]). TOML-only.
    pub heap_from_params: Option<HeapFromParams>,
    /// `[capacities] demand_from_params`: the instance's declared demand
    /// counted from its params, one rule per pool (see
    /// [`DemandFromParams`]). TOML-only.
    pub demand_from_params: Vec<DemandFromParams>,
    /// `[capacities] heap_per_demand`: heap bytes per unit of a pool's
    /// planned ceiling (see [`HeapPerDemand`]). TOML-only.
    pub heap_per_demand: Option<HeapPerDemand>,
    /// `[capacities] heap_per_param`: heap bytes per unit of one of the
    /// instance's own integer params (see [`HeapPerParam`]). TOML-only.
    pub heap_per_param: Option<HeapPerParam>,
    /// `[capacities] heap_when_wired`: heap bytes an instance takes only
    /// when a named port is wired (see [`HeapWhenWired`]). TOML-only.
    pub heap_when_wired: Vec<HeapWhenWired>,
    /// Module attests that its `module_step` / `module_isr_entry`
    /// entry points are safe to invoke from an ISR
    /// context: no heap allocation, no `provider_call`, no
    /// `channel_read`/`channel_write`, bounded execution within the
    /// declared `isr_budget_cycles`. The author owns this claim; the
    /// tool does not statically verify it. The flag is mandatory for
    /// admission into a `timer` or `irq` domain — modules without it are
    /// rejected at build time. The runtime backstop is the DENIED check
    /// the scheduler applies to every syscall an interrupt-mode module is
    /// barred from making.
    pub interrupt_safe: bool,
    /// Module attests that it can resume after an arbitrary fault, and is
    /// therefore eligible for `fault_policy: restart`. That policy releases
    /// every provider handle the module owned, flushes every connected
    /// input / output / control channel, and resumes the **same** state
    /// allocation — it does not zero state and does not re-run
    /// `module_new`. The attestation asserts all four of:
    ///   * no invariant is carried across `module_step` boundaries — every
    ///     externally visible transition completes within one step or is
    ///     safely abandonable inside one;
    ///   * losing every provider handle without notification is tolerable;
    ///   * discarding everything in flight on every channel loses at most
    ///     work the module's own protocol layer already treats as loss;
    ///   * any counter or rate state that resumes part-updated affects
    ///     behaviour only within its own bounded window.
    ///
    /// The author owns this claim; the tool does not statically verify it.
    /// Absent ⇒ `false`, and the config validator refuses the policy.
    /// TOML-only, never serialized to the binary manifest: the policy it
    /// gates is itself a compose-time choice.
    pub resume_after_fault: bool,
    /// Module runs in its domain's **pre-pass**: cooperatively, at the
    /// *start* of every scheduler pass, before the regular
    /// `domain_exec_order` rotation. Use for latency-critical drains that
    /// need to run every tick regardless of `exec_order` position
    /// (canonical case: NIC RX/TX). The module retains the full
    /// cooperative API (heap + `provider_call` + `channel_read`/`write`);
    /// the only new contract is a shared combined cycle budget across all
    /// pre-pass modules in a domain. Legal only in a `tick` domain.
    pub pre_pass: bool,
    /// Hardware-feature requirements declared by the module.
    /// Validated against the resolved target's silicon capability
    /// matrix at config time by `check_target_capabilities`. Default
    /// `TomlRequires::default()` (all-false) means "no specific
    /// requirements," which satisfies every silicon.
    pub requires: TomlRequires,
    /// Conditional target-capability requirements (`[[requires_when]]`).
    /// TOML-only, never serialized; evaluated at compose against the
    /// resolved target's facts (`target_facts::TargetFacts`).
    pub requires_when: Vec<RequiresWhen>,
    /// `[build] wasm_opt_level = "0"|"1"|"2"|"3"|"s"|"z"` — per-module
    /// rustc `opt-level` for the wasm target. TOML-only, never
    /// serialized to the binary. `None` keeps the build default.
    pub wasm_opt_level: Option<String>,
    /// `[build] opt_level = "0"|"1"|"2"|"3"|"s"|"z"` — per-module rustc
    /// `opt-level` for a native target. TOML-only, never serialized.
    /// `None` keeps the build default.
    ///
    /// The loader admits a bounded amount of code per module, and a module
    /// that links a whole engine can reach it. Building that one for size
    /// where the default builds for speed is the alternative to making every
    /// module slower, or to leaving the one that is nearly over with no room.
    pub opt_level: Option<String>,
    /// Native parameter declarations from `[[params]]` (toml-only).
    /// `.fmod` modules carry their schema embedded in the binary; host-provider modules
    /// declare it here so the config tool can validate YAML and pack TLV.
    pub params: Vec<ManifestParam>,
    /// The params whose value the module opens as an asset
    /// (`[[params]] asset = true`), by name. A graph may give only these
    /// `${asset:<name>}`. TOML-only: the composer's check, never serialized.
    pub asset_params: Vec<String>,
    /// Those of [`Manifest::asset_params`] that take a list asset
    /// (`[[params]] asset = "list"`): the module reads the value as assets
    /// joined by `,` (`fluxor_rt::asset::each`). A graph may give only these
    /// a list asset (`${asset:<list>}`). TOML-only, never serialized.
    pub asset_list_params: Vec<String>,
    /// The params a graph must give a PIC module (`[[params]] required =
    /// true`), by name: the composer refuses an instance without one. A
    /// host-provider module's required params are in `params`. TOML-only: the composer's
    /// check, never serialized.
    pub required_params: Vec<String>,
    /// How the module's timekeeping relates to the scheduler tick. Default
    /// `Unattested` (no declaration). The
    /// config validator rejects `TickCounted`/`Guaranteed` on any adaptive
    /// domain, and on a adaptive-cadence domain requires a POSITIVE attestation
    /// (`wall_clock` or `agnostic`) — `Unattested` is fail-closed for (b).
    pub timer_class: TimerClass,
    /// When the module is stepped beyond what it waits on (`steps`,
    /// `cadence_ms`, `cadence_param`). The composer writes it into the
    /// module's graph record. TOML-only, never serialized.
    pub wake: ModuleWake,
    /// How the module holds its hardware handles' islands and which wake
    /// sources it arms (`holds`, `reinit`, `wakes`). The composer writes
    /// all three into the module's graph record and the power report reads
    /// them. TOML-only, never serialized.
    pub power: ModulePower,
    /// `presence = "continuous"`: it needs its node reachable all the time
    /// (a lease holder, a consensus member), so the composer refuses it on
    /// a node whose platform suspends it or whose operating states withhold
    /// it (docs/architecture/power.md §12). TOML-only, never serialized.
    pub presence: fluxor_contracts::policy::Presence,
    /// `[execution]` — the module's step and dispatch cost facts and the
    /// profile they hold under. `None` when the module declares nothing;
    /// the composer's `validate_execution_profile` treats an undeclared
    /// module as one that can be part of no envelope claim.
    pub execution: Option<ExecutionEnvelope>,
}

impl Default for Manifest {
    fn default() -> Self {
        Self {
            module_version: encode_semver(0, 1, 0),
            hardware_targets: 0x01, // RP2350 by default
            state_bytes_64: 0,
            stack_bytes_64: 0,
            arena_bytes: 0,
            provider_contracts: Vec::new(),
            workload_scope: false,
            workload_instantiable: false,
            lanes: None,
            facts: ModuleFacts::default(),
            ports: Vec::new(),
            resources: Vec::new(),
            grants: [0; 2],
            scoped_grants: Vec::new(),
            conditions: Vec::new(),
            dependencies: Vec::new(),
            integrity_hash: None,
            abi_surface: None,
            signature: None,
            signer_fp: None,
            commands: CommandVocabulary::default(),
            provides: Vec::new(),
            capability_facts: std::collections::BTreeMap::new(),
            capability_fact_params: std::collections::BTreeMap::new(),
            capabilities: Vec::new(),
            observability: Observability::default(),
            host_provider: None,
            variants: Vec::new(),
            selected_variant: None,
            capacities: std::collections::BTreeMap::new(),
            heap_from_params: None,
            demand_from_params: Vec::new(),
            heap_per_demand: None,
            heap_per_param: None,
            heap_when_wired: Vec::new(),
            interrupt_safe: false,
            resume_after_fault: false,
            pre_pass: false,
            requires: TomlRequires::default(),
            requires_when: Vec::new(),
            wasm_opt_level: None,
            opt_level: None,
            params: Vec::new(),
            asset_params: Vec::new(),
            asset_list_params: Vec::new(),
            required_params: Vec::new(),
            timer_class: TimerClass::Unattested,
            wake: ModuleWake::default(),
            power: ModulePower::default(),
            presence: fluxor_contracts::policy::Presence::Any,
            execution: None,
        }
    }
}

/// When a module is stepped beyond what it waits on. A module is stepped
/// when a write reaches one of its inputs, an output it found full drains, a
/// provider it waits on completes, an event it owns fires, its window falls
/// due, or it asked to be (`dev_wake_self`); this says what it adds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModuleWake {
    /// `steps = "every_pass"`: stepped in every pass of its domain. Only
    /// for scheduler measurement fixtures and hardware polled with no
    /// interrupt; the power report names each.
    pub every_pass: bool,
    /// A static wall-clock window, `None` for none.
    pub cadence: Option<Cadence>,
}

/// How a driver holds the islands its hardware handles need, and the wake
/// sources it arms (docs/architecture/power.md §10).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModulePower {
    /// `holds`: from each handle's open to its close (`"instance"`, the
    /// default), or only around its use (`"dynamic"`: a transfer in flight,
    /// a receive armed), by `dev_power_hold`.
    pub holds: Holds,
    /// `reinit = true`: after a state stopped an island its device's state
    /// sits on, it re-initialises in its next step. Only beside
    /// `holds = "dynamic"`; without it those islands stay held while a
    /// handle is open.
    pub reinit: bool,
    /// `wakes`: the block classes its armed events sit on, each with the
    /// longest an event may wait to be served (default: its domain's tick).
    /// A source of a class not declared here holds but wakes nothing.
    pub wakes: Vec<WakeSource>,
    /// `clock`: what its hardware's timing needs of the core clock while it
    /// holds a handle whose block follows the clock: `"fixed"` (no change
    /// at all) or `{ min_hz = N }` (any clock of at least N Hz). None where
    /// unstated; the kernel holds such a module's clock fixed.
    pub clock: Option<fluxor_contracts::power::point::ClockNeed>,
}

/// When a driver holds its handles' islands.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Holds {
    /// From each handle's open to its close.
    #[default]
    Instance,
    /// Only while it says so.
    Dynamic,
}

/// One wake source a module declares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WakeSource {
    /// The block class its events sit on (`gpio`, `<contract>.<family>`, …).
    pub class: String,
    /// The longest an event may wait to be served, in microseconds; `None`
    /// takes the module's domain tick.
    pub latency_us: Option<u32>,
}

/// A module's static window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cadence {
    /// `cadence_ms = { earliest = N, latest = M }`: due `earliest_ms` after
    /// the last due time, stepped by `latest_ms`.
    Window { earliest_ms: u32, latest_ms: u32 },
    /// `cadence_param = "<param>"`: the period in milliseconds is the
    /// instance's value of this u32 param; due at the period, stepped by
    /// the period and an eighth.
    Param(String),
}

impl Cadence {
    /// The window a period of `period_ms` gives: due at the period, stepped
    /// by the period and an eighth.
    pub fn of_period(period_ms: u32) -> (u32, u32) {
        (period_ms, period_ms.saturating_add(period_ms / 8))
    }
}

/// Build-time observability declarations from the `[observability]` manifest
/// table — the instrument names a module emits, and an optional opt-out reason.
/// Parsed from TOML, not serialized to the binary `.fmod`. Instrument-name
/// resolution and the baseline contract are enforced by
/// `fluxor lint observability`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Observability {
    /// Metric instrument names this module emits (interned per module at build).
    pub metrics: Vec<String>,
    /// Span names this module emits.
    pub spans: Vec<String>,
    /// When set, the module opts out of the instrumentation contract with a
    /// stated reason (data-moving modules only).
    pub exempt: Option<String>,
    /// Per-instrument metadata (`[[observability.instrument]]`): kind,
    /// declared histogram bounds, and declared dimension ranges. Optional
    /// per instrument — a name in `metrics` with no row here is a plain
    /// dimensionless counter, which is what a name with no row declares
    /// implicitly.
    pub instruments: Vec<InstrumentDecl>,
}

/// One `[[observability.instrument]]` row: build-time metadata for a name in
/// the `metrics` list. Bounds and dimension ranges are id-table metadata —
/// they ship to consumers out-of-band and never ride a sample record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstrumentDecl {
    /// Must match a name in `metrics`; the wire id stays that name's position.
    pub name: String,
    pub kind: InstrumentKind,
    /// Histogram bucket upper bounds in µs, strictly ascending. Length is
    /// fixed by kind: 7 for `histogram` (8 buckets), 15 for `histogram16`
    /// (16 buckets, the last implicit `+Inf`). Empty for scalar kinds.
    pub bounds_us: Vec<u64>,
    /// Declared dimension keys, in composite-index order: `dim_id =
    /// ((i0·s1)+i1)·s2+…` over the range sizes.
    pub dimensions: Vec<DimensionDecl>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstrumentKind {
    Counter,
    UpDown,
    Histogram,
    Histogram16,
}

impl InstrumentKind {
    pub fn as_str(self) -> &'static str {
        match self {
            InstrumentKind::Counter => "counter",
            InstrumentKind::UpDown => "updown",
            InstrumentKind::Histogram => "histogram",
            InstrumentKind::Histogram16 => "histogram16",
        }
    }

    /// Declared-bound count this kind requires (buckets − 1), 0 for scalars.
    pub fn bound_count(self) -> usize {
        match self {
            InstrumentKind::Histogram => 7,
            InstrumentKind::Histogram16 => 15,
            _ => 0,
        }
    }
}

/// One dimension key with its bounded value range. The product of an
/// instrument's range sizes is capped at 65534 (`DIM_MAX_PRODUCT`) so the
/// composite index always fits the record's u16 with `0xFFFF` left for
/// `__other__`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DimensionDecl {
    /// Attribute key — OTel semconv or `fluxor.*` (vocabulary enforced by
    /// `fluxor lint observability`).
    pub key: String,
    pub kind: DimKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DimKind {
    /// Values `0..max` pass through as the component index.
    Numeric { max: u32 },
    /// Declared value set; the component index is the declared position. A
    /// value outside the set folds to `__other__` at the emitter.
    Enum { values: Vec<String> },
}

impl DimKind {
    pub fn size(&self) -> u32 {
        match self {
            DimKind::Numeric { max } => *max,
            DimKind::Enum { values } => values.len() as u32,
        }
    }
}

/// Ceiling on the product of one instrument's declared range sizes — mirror
/// of `contracts/telemetry.rs::DIM_MAX_PRODUCT`, which keeps every composite
/// index below the reserved `__other__` (`0xFFFF`).
pub const DIM_MAX_PRODUCT: u32 = 65534;

/// Convert one TOML instrument row into the typed declaration, rejecting
/// unknown kinds and kind/field mismatches at parse.
fn convert_instrument(t: TomlInstrument) -> Result<InstrumentDecl> {
    let ctx = |msg: String| Error::Module(format!("observability instrument '{}': {msg}", t.name));
    let kind = match t.kind.as_str() {
        "counter" => InstrumentKind::Counter,
        "updown" => InstrumentKind::UpDown,
        "histogram" => InstrumentKind::Histogram,
        "histogram16" => InstrumentKind::Histogram16,
        other => {
            return Err(ctx(format!(
                "unknown kind '{other}' (counter | updown | histogram | histogram16)"
            )))
        }
    };
    let mut dimensions = Vec::new();
    for d in t.dimension.unwrap_or_default() {
        let dim_kind = match d.kind.as_str() {
            "numeric" => {
                if d.values.is_some() {
                    return Err(ctx(format!(
                        "dimension '{}': `values` belongs to kind = \"enum\"",
                        d.key
                    )));
                }
                DimKind::Numeric {
                    max: d.max.ok_or_else(|| {
                        ctx(format!(
                            "dimension '{}': numeric kind requires `max`",
                            d.key
                        ))
                    })?,
                }
            }
            "enum" => {
                if d.max.is_some() {
                    return Err(ctx(format!(
                        "dimension '{}': `max` belongs to kind = \"numeric\"",
                        d.key
                    )));
                }
                DimKind::Enum {
                    values: d.values.ok_or_else(|| {
                        ctx(format!(
                            "dimension '{}': enum kind requires `values`",
                            d.key
                        ))
                    })?,
                }
            }
            other => {
                return Err(ctx(format!(
                    "dimension '{}': unknown kind '{other}' (numeric | enum)",
                    d.key
                )))
            }
        };
        dimensions.push(DimensionDecl {
            key: d.key,
            kind: dim_kind,
        });
    }
    Ok(InstrumentDecl {
        name: t.name,
        kind,
        bounds_us: t.bounds_us,
        dimensions,
    })
}

/// Structural validation for `[[observability.instrument]]` rows.
/// Vocabulary (semconv keys) is the lint's job; everything shape-shaped
/// fails here, at manifest load.
fn validate_instruments(obs: &Observability) -> Result<()> {
    let mut seen: Vec<&str> = Vec::new();
    for inst in &obs.instruments {
        let ctx =
            |msg: String| Error::Module(format!("observability instrument '{}': {msg}", inst.name));
        if !obs.metrics.iter().any(|m| m == &inst.name) {
            return Err(ctx(
                "not in the `metrics` list — the wire id is the name's position there, \
                 so a metadata row without a metrics entry has no id to describe"
                    .to_string(),
            ));
        }
        if seen.contains(&inst.name.as_str()) {
            return Err(ctx("declared twice".into()));
        }
        seen.push(&inst.name);
        let want = inst.kind.bound_count();
        if inst.bounds_us.len() != want {
            return Err(ctx(format!(
                "kind '{}' requires exactly {} `bounds_us` entries (buckets − 1), got {}",
                inst.kind.as_str(),
                want,
                inst.bounds_us.len()
            )));
        }
        if inst.bounds_us.windows(2).any(|w| w[0] >= w[1]) {
            return Err(ctx("`bounds_us` must be strictly ascending".into()));
        }
        let mut product: u64 = 1;
        for d in &inst.dimensions {
            let sz = d.kind.size();
            if sz == 0 {
                return Err(ctx(format!("dimension '{}' has an empty range", d.key)));
            }
            match &d.kind {
                DimKind::Enum { values } => {
                    let mut vs: Vec<&str> = values.iter().map(String::as_str).collect();
                    vs.sort_unstable();
                    if vs.windows(2).any(|w| w[0] == w[1]) {
                        return Err(ctx(format!("dimension '{}' repeats a value", d.key)));
                    }
                }
                DimKind::Numeric { .. } => {}
            }
            product = product.saturating_mul(sz as u64);
        }
        if product > DIM_MAX_PRODUCT as u64 {
            return Err(ctx(format!(
                "declared dimension ranges multiply to {product} series, over the                  {DIM_MAX_PRODUCT} the composite u16 index can carry;                  shrink a range — cardinality is a declared resource bound"
            )));
        }
    }
    Ok(())
}

/// Scan a module source tree for an actual `module_isr_entry` **export**
/// — the IRQ-context entry point a `irq` module must
/// provide. Returns `Ok(())` if any `.rs` file under `src_root` defines
/// the symbol with an exportable signature, `Err` otherwise. Used by the
/// `irq` admission validator so a module placed in an `exec: irq`
/// domain that forgot to export `module_isr_entry` fails the graph build
/// rather than failing registration on the rig.
///
/// **The packer's ELF symbol table is the authoritative source of
/// truth** — it sets the `.fmod` isr_module header bit only when the
/// linked symbol is actually present, and the kernel loader fail-closes
/// at runtime (`isr_entry_fn = None` → admission refused, never
/// dispatches the cooperative `module_step` from IRQ context). This
/// source-static check is the *early, build-time mirror* of that gate;
/// its job is to catch the common mistake at validation time instead of
/// on the rig.
///
/// To avoid the false-admits a bare substring match would allow (the
/// name in a comment / string / a plain `fn module_isr_entry` with no
/// `#[no_mangle]`, which the linker would NOT export), the match
/// requires the real export shape on one logical declaration: a
/// `#[no_mangle]` / `#[unsafe(no_mangle)]` attribute on the signature
/// line or within the few preceding attribute lines, AND an
/// `extern "C" fn module_isr_entry` signature on that line.
///
/// `//` line comments are stripped before matching. Residual gaps the
/// source scan cannot see (a `#[cfg(...)]`-disabled definition, a
/// block-comment-spanned signature) are caught by the authoritative
/// packer/loader gate described above.
pub fn check_module_exports_isr_entry(src_root: &Path) -> Result<()> {
    if !src_root.exists() {
        return Err(Error::Module(format!(
            "source tree {} does not exist — cannot verify the \
             `module_isr_entry` export",
            src_root.display(),
        )));
    }
    let mut found = false;
    walk_rs(src_root, &mut |_path, source| {
        if source_exports_isr_entry(source) {
            found = true;
        }
    });
    if found {
        Ok(())
    } else {
        Err(Error::Module(
            "its source tree exports no `module_isr_entry` — expected a \
             `#[no_mangle] pub extern \"C\" fn module_isr_entry(...)` \
             definition (a bare `fn module_isr_entry` without `#[no_mangle]` \
             would not be linked as an export)"
                .to_string(),
        ))
    }
}

/// Source-static test for a real `module_isr_entry` export in one `.rs`
/// file's text. See `check_module_exports_isr_entry` for the contract;
/// factored out so it is unit-testable in isolation.
///
/// Models Rust attribute attachment: a `#[no_mangle]` attribute attaches
/// to the *next item*. We carry a `pending_no_mangle` flag set by an
/// attribute line and cleared by the next code (item) line, so an
/// intervening `fn` consumes the attribute and a later bare
/// `fn module_isr_entry` does not steal it.
fn source_exports_isr_entry(source: &str) -> bool {
    let mut pending_no_mangle = false;
    for raw in source.lines() {
        // Strip a `//` line comment (conservative: only removes text, so
        // it can never manufacture a match). `///` / `//!` doc lines
        // collapse to empty and are treated as blank.
        let line = match raw.find("//") {
            Some(i) => &raw[..i],
            None => raw,
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let has_no_mangle = line.contains("no_mangle");
        // The real export shape: `extern "C" fn module_isr_entry` with a
        // `no_mangle` attribute on this line or on a preceding attribute
        // line that hasn't been consumed by another item yet.
        if line.contains("extern \"C\"")
            && line.contains("fn module_isr_entry")
            && (has_no_mangle || pending_no_mangle)
        {
            return true;
        }
        if trimmed.starts_with("#[") || trimmed.starts_with("#![") {
            // Attribute line — accumulate `no_mangle`, leave any pending
            // flag from a sibling attribute (`#[cfg]` between
            // `#[no_mangle]` and the fn) intact.
            pending_no_mangle |= has_no_mangle;
        } else {
            // A code/item line consumes the pending attribute (it
            // attached to *this* item, whatever it was).
            pending_no_mangle = false;
        }
    }
    false
}

/// Walk `.rs` files under `root`, invoking `f(path, source)` for each.
/// Best-effort; unreadable files are skipped silently. Pure
/// directory traversal — no Cargo metadata, no symlink chasing.
fn walk_rs<F: FnMut(&Path, &str)>(root: &Path, f: &mut F) {
    let entries = match std::fs::read_dir(root) {
        Ok(e) => e,
        Err(_) => return,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            walk_rs(&path, f);
        } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
            if let Ok(source) = std::fs::read_to_string(&path) {
                f(&path, &source);
            }
        }
    }
}

impl Manifest {
    /// Whether a declaration scoped to `variants` applies to the build this
    /// manifest describes. An empty list is every build; otherwise the
    /// selected variant (the default one as parsed, or the one
    /// [`Manifest::apply_variant`] chose) has to be named.
    pub fn variant_applies(&self, variants: &[String]) -> bool {
        variants.is_empty()
            || self
                .selected_variant
                .as_deref()
                .is_some_and(|sel| variants.iter().any(|v| v == sel))
    }

    /// Resolve `[lanes] capacity_param` against the module's schema: the
    /// param's tag and its default go into the manifest's lanes block. A
    /// param the schema does not declare, or a non-`u8` one, is refused. An
    /// instance whose capacity reads 0 serves no lanes.
    pub fn resolve_lanes(&mut self, schema: &[u8]) -> Result<()> {
        let Some(l) = self.lanes.as_mut() else {
            return Ok(());
        };
        if l.param.is_empty() {
            return Ok(()); // read back from a packed manifest
        }
        let params = crate::modules::schema_params(schema);
        let Some((tag, ty, _, default)) = params.iter().find(|(_, _, n, _)| *n == l.param) else {
            return Err(Error::Module(format!(
                "[lanes] capacity_param = \"{}\" names a parameter this module's schema does \
                 not declare",
                l.param
            )));
        };
        // The schema's type byte for a `u8` param (`define_params!`'s `u8`).
        if *ty != 0 {
            return Err(Error::Module(format!(
                "[lanes] capacity_param \"{}\" must be a u8 param: a lane key is a byte",
                l.param
            )));
        }
        let Ok(default) = u8::try_from(*default) else {
            return Err(Error::Module(format!(
                "[lanes] capacity_param \"{}\" defaults to {default}: a lane key is a byte",
                l.param
            )));
        };
        l.tag = *tag;
        l.default = default;
        Ok(())
    }

    /// Resolve the conditional grants' and claims' conditions against the
    /// module's parameter schema ([`Manifest::conditions_for`]): each
    /// parameter's name becomes its tag, and the schema default decides
    /// whether an instance that sets nothing meets it. The kernel has
    /// neither the schema nor the names, so this is where that reading is
    /// made, and it is then signed with the manifest. Called by `pack`,
    /// before `to_bytes`.
    pub fn resolve_conditions(&mut self, schema: &[u8]) -> Result<()> {
        let parsed = if schema.is_empty() {
            crate::schema::ParamSchema::empty()
        } else {
            crate::schema::ParamSchema::from_bytes(schema).ok_or_else(|| {
                Error::Module("the module's param schema is malformed".to_string())
            })?
        };
        self.conditions = self.conditions_for(&parsed)?;
        Ok(())
    }

    /// The resource records `to_bytes` emits: the claims the selected
    /// variant makes, in declaration order. A claim's index in the
    /// conditions block is its place here.
    pub fn emitted_resources(&self) -> impl Iterator<Item = &ResourceClaim> {
        self.resources
            .iter()
            .filter(|r| self.variant_applies(&r.variants))
    }

    /// The conditions block's entries for this manifest under `schema`:
    ///
    /// - a scoped grant's `when` is one group, an `INT_IN` entry per param
    ///   (all of them holding). A grant on a contract a module may provide
    ///   is refused: claims grant those, and their conditions are the
    ///   claim's.
    /// - a `CONDITIONAL` claim's `when` is one group: `INT_IN` for an integer
    ///   param (enum names or numbers, read as the kernel reads the packed
    ///   width), `STR_IN` for a `str` one. Its `active_when_params` make one
    ///   group per param, each a `SET` entry crossed with the `when`
    ///   entries; a param the builder embeds at build or launch
    ///   (`trust_anchors::embedded_tags`) adds a group per extended tag,
    ///   except on an `fs` claim, since an embedded value is never read
    ///   through `fs`.
    ///
    /// `WHEN_UNSET` is set where the schema default satisfies an entry, so
    /// an instance that sets nothing is judged as the module runs it. A
    /// condition on a param the schema does not declare is refused: it
    /// would never hold.
    pub fn conditions_for(&self, schema: &crate::schema::ParamSchema) -> Result<Vec<CondEntry>> {
        use crate::schema::ParamType;
        use fluxor_abi::wire::fmod::{claim, cond};
        let declared = || -> String {
            let known: Vec<&str> = schema.params.iter().map(|p| p.name.as_str()).collect();
            if known.is_empty() {
                String::new()
            } else {
                format!(" — declared: {}", known.join(", "))
            }
        };
        let mut out = Vec::new();
        for g in &self.scoped_grants {
            if g.when.is_empty() || !self.variant_applies(&g.variants) {
                continue;
            }
            let name = grant_names(one_grant(g.word, g.bit)).join(", ");
            if g.word == 0 && fluxor_abi::registry::module_providable(u16::from(g.bit)) {
                return Err(Error::Module(format!(
                    "grant `{name}` is conditioned, and it names a contract a module may \
                     provide: claims grant such a contract, so condition the claim instead"
                )));
            }
            if g.word == 0 && (self.grants[0] | self.claimed_contracts()?) & (1u64 << g.bit) != 0 {
                return Err(Error::Module(format!(
                    "grant `{name}` is conditioned, and the module also holds it \
                     unconditionally (a claim, an edge port or a plain grant): the condition \
                     would narrow what it always uses"
                )));
            }
            for (param, values) in &g.when {
                let Some(p) = schema.params.iter().find(|p| &p.name == param) else {
                    return Err(Error::Module(format!(
                        "grant `{name}` is conditional on parameter `{param}`, which this \
                         module's schema does not declare{}. A condition on a parameter that \
                         cannot be read never holds, so the grant could never be admitted.",
                        declared()
                    )));
                };
                if !p.ptype.is_integer() {
                    return Err(Error::Module(format!(
                        "grant `{name}` is conditional on `{param}`, which is not an integer \
                         param"
                    )));
                }
                let read = |v: u32| read_packed(p.ptype, v);
                out.push(CondEntry {
                    subject: if g.word == 0 {
                        cond::SUBJECT_CONTRACT_GRANT
                    } else {
                        cond::SUBJECT_OP_GRANT
                    },
                    index: g.bit,
                    param: p.tag,
                    group: 0,
                    flags: if values.contains(&read(p.default)) {
                        cond::WHEN_UNSET
                    } else {
                        0
                    },
                    values: CondValues::Int(values.clone()),
                });
            }
        }
        for (index, r) in self.emitted_resources().enumerate() {
            if r.claim != claim::CONDITIONAL {
                continue;
            }
            let contract = contract_name_to_str(r.device_class);
            let index = u8::try_from(index)
                .map_err(|_| Error::Module("more than 255 resource claims".to_string()))?;
            let mut when = Vec::with_capacity(r.when.len());
            for (param, wanted) in &r.when {
                let Some(p) = schema.params.iter().find(|p| &p.name == param) else {
                    return Err(Error::Module(format!(
                        "the `{contract}` claim is conditional on parameter `{param}`, which \
                         this module's schema does not declare{}. A condition on a parameter \
                         that cannot be read never holds.",
                        declared()
                    )));
                };
                let entry = match p.ptype {
                    ParamType::U8 | ParamType::U16 | ParamType::U32 => {
                        let mut values = Vec::with_capacity(wanted.len());
                        for w in wanted {
                            let named = p
                                .enums
                                .iter()
                                .find(|(n, _)| *n == w || **n == w.to_lowercase())
                                .map(|(_, &v)| u32::from(v));
                            let v = match named {
                                Some(v) => v,
                                None => w.parse::<u32>().map_err(|_| {
                                    Error::Module(format!(
                                        "the `{contract}` claim's `when` names `{param}` = \
                                         \"{w}\", which is neither a value the schema declares \
                                         for it nor a number"
                                    ))
                                })?,
                            };
                            values.push(read_packed(p.ptype, v));
                        }
                        let unset = values.contains(&read_packed(p.ptype, p.default));
                        (CondValues::Int(values), unset)
                    }
                    ParamType::Str => {
                        let values: Vec<Vec<u8>> =
                            wanted.iter().map(|w| w.as_bytes().to_vec()).collect();
                        if let Some(long) = values.iter().find(|v| v.len() > usize::from(u8::MAX)) {
                            return Err(Error::Module(format!(
                                "the `{contract}` claim's `when` value for `{param}` is {} \
                                 bytes, past the 255 a `str` param holds",
                                long.len()
                            )));
                        }
                        // A `str` param's default is the empty string.
                        let unset = values.iter().any(Vec::is_empty);
                        (CondValues::Str(values), unset)
                    }
                    other => {
                        return Err(Error::Module(format!(
                            "the `{contract}` claim's `when` names `{param}`, a {other:?} \
                             param: a `when` compares an integer or a one-entry `str`"
                        )))
                    }
                };
                when.push(CondEntry {
                    subject: cond::SUBJECT_CLAIM,
                    index,
                    param: p.tag,
                    group: 0,
                    flags: if entry.1 { cond::WHEN_UNSET } else { 0 },
                    values: entry.0,
                });
            }
            if r.active_when_params.is_empty() {
                out.extend(when);
                continue;
            }
            // One group per way the instance can set one of the params.
            let mut sets: Vec<(u8, u8)> = Vec::new();
            for param in &r.active_when_params {
                let Some(p) = schema.params.iter().find(|p| &p.name == param) else {
                    return Err(Error::Module(format!(
                        "the `{contract}` claim's `active_when_params` names `{param}`, which \
                         this module's schema does not declare{}",
                        declared()
                    )));
                };
                sets.push((p.tag, 0));
                if u16::from(r.device_class) != fluxor_abi::registry::fs::ID {
                    for &t in crate::trust_anchors::embedded_tags(param) {
                        sets.push((t, cond::EXTENDED));
                    }
                }
            }
            if sets.len() > 256 {
                return Err(Error::Module(format!(
                    "the `{contract}` claim is exercised {} ways, past the 256 groups a claim \
                     carries",
                    sets.len()
                )));
            }
            for (group, (tag, flags)) in sets.into_iter().enumerate() {
                let group = group as u8;
                out.extend(when.iter().cloned().map(|mut e| {
                    e.group = group;
                    e
                }));
                out.push(CondEntry {
                    subject: cond::SUBJECT_CLAIM,
                    index,
                    param: tag,
                    group,
                    flags,
                    values: CondValues::Set,
                });
            }
        }
        if out.len() > usize::from(u8::MAX) {
            return Err(Error::Module(format!(
                "the manifest states {} conditions, past the 255 its block carries",
                out.len()
            )));
        }
        Ok(out)
    }

    /// Everything the module may call, as the kernel checks it: the named
    /// grants, with every contract the `[[resources]]` claim added to the
    /// first word — each resolved against the selected variant, so a build
    /// is never granted a capability only another build calls.
    pub fn grant_set(&self) -> Result<[u64; 2]> {
        let mut g = [self.grants[0] | self.claimed_contracts()?, self.grants[1]];
        for sg in &self.scoped_grants {
            if self.variant_applies(&sg.variants) {
                g[sg.word] |= 1u64 << sg.bit;
            }
        }
        Ok(g)
    }

    /// The contract bits the `[[resources]]` claims set: each claimed id is
    /// a bit of the first grant word, so it must fall below
    /// [`CONTRACT_ID_SPACE`]. A claim a `variants = [...]` list keeps out of
    /// this build is not one of them — the list already said which builds
    /// make the call, and granting it to the others hands them a capability
    /// they never use and the node would be right to refuse.
    pub fn claimed_contracts(&self) -> Result<u64> {
        let mut mask = 0u64;
        // A port that reaches an edge contract makes that contract's calls.
        for p in &self.ports {
            if let Some(id) = p.contract.as_deref().and_then(edge_contract_id) {
                if (id as usize) < CONTRACT_ID_SPACE {
                    mask |= 1u64 << id;
                }
            }
        }
        for r in &self.resources {
            if !self.variant_applies(&r.variants) {
                continue;
            }
            if (r.device_class as usize) < CONTRACT_ID_SPACE {
                mask |= 1u64 << r.device_class;
            } else {
                return Err(Error::Module(format!(
                    "requires_contract {} (0x{:02x}) is outside the grant word (bits 0..63).",
                    contract_name_to_str(r.device_class),
                    r.device_class,
                )));
            }
        }
        Ok(mask)
    }

    /// Look up a port by name. Returns (direction, index, content_type).
    pub fn find_port_by_name(&self, name: &str) -> Option<(u8, u8, u8)> {
        self.ports.iter().find_map(|p| {
            p.name
                .as_deref()
                .filter(|n| *n == name)
                .map(|_| (p.direction, p.index, p.content_type))
        })
    }

    /// Look up a port by direction and index. Returns content_type if found.
    /// Full port record by direction + resolved index.
    pub fn find_port_spec(&self, direction: u8, index: u8) -> Option<&PortSpec> {
        self.ports
            .iter()
            .find(|p| p.direction == direction && p.index == index)
    }

    pub fn find_port(&self, direction: u8, index: u8) -> Option<u8> {
        self.ports.iter().find_map(|p| {
            if p.direction == direction && p.index == index {
                Some(p.content_type)
            } else {
                None
            }
        })
    }

    /// Parse manifest from a TOML file.
    pub fn from_toml(path: &Path) -> Result<Self> {
        Self::from_toml_for_target(path, None)
    }

    /// Specialize this manifest to a named `[[variant]]`: the runtimes are
    /// those the variant is built for, and ports listed in its
    /// `omit_ports` are removed from the port table.
    /// Retained ports keep their already-resolved indices — omission
    /// leaves holes, never shifts, because module code addresses ports
    /// positionally. The filtered manifest is what gets embedded in the
    /// variant's fmod, making the artifact's advertised port surface
    /// honest.
    pub fn apply_variant(&mut self, variant: &str) -> Result<()> {
        let Some(decl) = self.variants.iter().find(|v| v.name == variant) else {
            let known: Vec<&str> = self.variants.iter().map(|v| v.name.as_str()).collect();
            return Err(Error::Module(if known.is_empty() {
                format!(
                    "variant '{variant}' requested but the manifest declares no [[variant]] table"
                )
            } else {
                format!(
                    "unknown variant '{variant}' — declared: {}",
                    known.join(", ")
                )
            }));
        };
        let omit = decl.omit_ports.clone();
        let omitted_caps = decl.omit_capabilities.clone();
        self.selected_variant = Some(variant.to_string());
        self.hardware_targets = decl.hardware_targets;
        for (k, v) in &decl.capacities {
            self.capacities.insert(k.clone(), *v);
        }
        if let (Some(rule), Some(base)) = (self.heap_per_param.as_mut(), decl.heap_per_param_base) {
            rule.base = Some(base);
        }
        if let Some(rule) = self.heap_per_param.as_mut() {
            for term in &decl.heap_per_param_terms {
                match rule.params.iter_mut().find(|p| p.tag == term.tag) {
                    Some(counted) => counted.bytes_each = term.bytes_each,
                    None => rule.params.push(term.clone()),
                }
            }
        }
        if let (Some(rule), Some(over)) = (self.heap_from_params.as_mut(), &decl.heap_from_params) {
            if let Some(tags) = &over.tags {
                rule.tags = tags.clone();
            }
            if let Some(base) = over.base {
                rule.base = base;
            }
            if let Some(included) = over.included {
                rule.included = included;
            }
        }
        // A claim this build does not make is not this artifact's, for the
        // same reason an omitted port is not: whatever reads the embedded
        // manifest back has only these bytes to go on, and a claim left
        // listed here is re-added to the grant set by anything that
        // recomputes it from them — which is how a variant that had the
        // claim filtered out of its grant word still displayed it.
        self.resources
            .retain(|r| r.variants.is_empty() || r.variants.iter().any(|v| v == variant));
        self.capabilities.retain(|c| !omitted_caps.contains(c));
        self.capability_facts
            .retain(|c, _| !omitted_caps.contains(c));
        self.capability_fact_params
            .retain(|c, _| !omitted_caps.contains(c));
        self.ports.retain(|p| {
            p.name
                .as_deref()
                .is_none_or(|n| !omit.iter().any(|o| o == n))
        });
        // The facts of a port this build changes: each fact the variant
        // restates replaces the module-scope one, whether that stated a
        // value or bound a param.
        for (port, over) in &decl.port_facts {
            let Some(p) = self
                .ports
                .iter_mut()
                .find(|p| p.name.as_deref() == Some(port.as_str()))
            else {
                continue;
            };
            for (fact, values) in &over.facts {
                p.fact_params.remove(fact);
                p.facts.insert(fact.clone(), values.clone());
            }
            for (fact, param) in &over.fact_params {
                p.facts.remove(fact);
                p.fact_params.insert(fact.clone(), param.clone());
            }
        }
        self.heap_when_wired.retain(|r| !omit.contains(&r.port));
        Ok(())
    }

    /// Why the variant this manifest describes, of module type `module`, may
    /// not run at `place` though another variant of the type may: the
    /// runtimes it is built for, and the variants that do run there. `runs`
    /// says whether a build for a mask of runtimes runs at `place`. `None`
    /// for a variant that does, and for a type with no build there at all,
    /// which is [`crate::runtime_abi::placement_refusal`]'s to refuse.
    pub fn variant_refusal(
        &self,
        module: &str,
        place: &str,
        runs: &dyn Fn(u16) -> bool,
    ) -> Option<String> {
        let variant = self.selected_variant.as_deref()?;
        if runs(self.hardware_targets) {
            return None;
        }
        let here: Vec<String> = self
            .variants
            .iter()
            .filter(|v| runs(v.hardware_targets))
            .map(|v| {
                let default = if v.default { " (the default)" } else { "" };
                format!("'{}'{default}", v.name)
            })
            .collect();
        if here.is_empty() {
            return None;
        }
        Some(format!(
            "variant '{variant}' of {module} runs on {}, not on `{place}`; the variants that run \
             there: {}",
            runtime_ids(self.hardware_targets),
            here.join(", ")
        ))
    }

    /// Target-aware TOML load: per-target capacity tables resolve
    /// against `abi` (falling back to their `default` key). A
    /// `None` abi resolves `default` only.
    pub fn from_toml_for_target(path: &Path, abi: Option<&str>) -> Result<Self> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| Error::Module(format!("cannot read {}: {}", path.display(), e)))?;
        // Name the manifest in every diagnostic: the module identity lives in
        // the path, not in the TOML, so a bare parse error would otherwise
        // leave the reader guessing which of ~40 manifests failed.
        Self::from_toml_str_for_target(&content, abi)
            .map_err(|e| Error::Module(format!("{}: {e}", path.display())))
    }

    /// Parse a manifest from in-memory TOML bytes (already read), sharing
    /// every rule with `from_toml_for_target`. Lets callers resolve a
    /// manifest that never sits on disk — notably the `manifest.toml`
    /// layer of a pinned `[[artifact]]` module entry, which is fetched from
    /// the OCI store rather than a source tree.
    pub fn from_toml_str_for_target(content: &str, abi: Option<&str>) -> Result<Self> {
        let toml_val: TomlManifest = toml::from_str(content)
            .map_err(|e| Error::Module(format!("invalid manifest TOML: {e}")))?;
        if toml_val.isr_safe.is_some() {
            return Err(Error::Module(
                "unknown manifest key `isr_safe`; the attestation is `interrupt_safe`".into(),
            ));
        }
        if toml_val.pre_tick_drain.is_some() {
            return Err(Error::Module(
                "unknown manifest key `pre_tick_drain`; the attestation is `pre_pass`".into(),
            ));
        }
        if toml_val.step_period_ticks.is_some() {
            return Err(Error::Module(
                "unknown manifest key `step_period_ticks`; a module stepped on a period declares \
                 it on the clock: `cadence_ms = { earliest = N, latest = M }` or \
                 `cadence_param = \"<u32 ms param>\"`"
                    .into(),
            ));
        }

        let (major, minor, patch) = parse_semver(&toml_val.version)?;
        let module_version = encode_semver(major, minor, patch);

        let hardware_target_names: Vec<String> = toml_val.hardware_targets.unwrap_or_default();
        let hardware_targets = module_hardware_targets(&hardware_target_names)?;

        let state_bytes_64 = toml_val.state_bytes_64.unwrap_or(0);

        let mut ports = Vec::new();
        let mut port_names: std::collections::HashSet<String> = std::collections::HashSet::new();
        // Track next auto-index per direction: [input, output, ctrl]
        let mut next_index = [0u8; 4];
        for p in toml_val.ports.unwrap_or_default() {
            let direction = direction_from_str(&p.direction)?;
            let content_type = content_type_from_str(&p.content_type)?;
            if p.gates_readiness.is_some() && direction != 0 && direction != 2 {
                return Err(Error::Module(format!(
                    "port '{}' declares `gates_readiness`, but it is an output: whether a \
                     provider waits on what it hears is a property of an input port",
                    p.name.as_deref().unwrap_or("?")
                )));
            }
            let gates_readiness = p.gates_readiness.unwrap_or(true);
            let port_label = p.name.clone().unwrap_or_else(|| "?".to_string());
            if direction == 1 && (p.wake_bytes.is_some() || p.latency_us.is_some()) {
                return Err(Error::Module(format!(
                    "port '{port_label}' declares `wake_bytes` or `latency_us`, but it is an \
                     output: when a write wakes its reader is a property of the input"
                )));
            }
            if p.wake_bytes == Some(0) {
                return Err(Error::Module(format!(
                    "port '{port_label}' declares `wake_bytes = 0`: a write wakes the module \
                     once at least one byte is unread, so the threshold is at least 1"
                )));
            }
            if direction == 1
                && (p.accepts_record.is_some()
                    || p.retains_send.is_some()
                    || p.datagram_only.is_some())
            {
                return Err(Error::Module(format!(
                    "port '{port_label}' declares `accepts_record`, `retains_send` or \
                     `datagram_only`, but it is an output: each is a property of an input port"
                )));
            }
            if direction == 1 && p.one_producer.is_some() {
                return Err(Error::Module(format!(
                    "port '{port_label}' declares `one_producer`, but it is an output: how \
                     many producers a port takes is a property of an input"
                )));
            }
            if direction != 1
                && (p.send_buffer_param.is_some()
                    || p.send_pool_param.is_some()
                    || p.send_pool_lanes_param.is_some())
            {
                return Err(Error::Module(format!(
                    "port '{port_label}' declares `send_buffer_param`, `send_pool_param` or \
                     `send_pool_lanes_param`, but it is an input: what a provider retains for \
                     its consumers is a property of its output"
                )));
            }
            if p.forwards.is_some() && direction != 0 {
                return Err(Error::Module(format!(
                    "port '{port_label}' declares `forwards`, but it is not a data input: \
                     the records a module passes through arrive on an input and name the \
                     output they leave by"
                )));
            }
            if p.send_pool_param.is_some() && p.send_buffer_param.is_none() {
                return Err(Error::Module(format!(
                    "port '{port_label}' declares `send_pool_param` without `send_buffer_param`: \
                     the pool is derived in buffers of that param's size"
                )));
            }
            if p.send_pool_lanes_param.is_some() && p.send_pool_param.is_none() {
                return Err(Error::Module(format!(
                    "port '{port_label}' declares `send_pool_lanes_param` without \
                     `send_pool_param`: the lanes keep a pool only where there is one"
                )));
            }
            if direction != 1
                && (p.record_limit_param.is_some()
                    || p.record_floor.is_some()
                    || p.inline_body_param.is_some())
            {
                return Err(Error::Module(format!(
                    "port '{port_label}' declares `record_limit_param`, `record_floor` or \
                     `inline_body_param`, but it is an input: what a producer writes is a \
                     property of its output"
                )));
            }
            if p.record_limit_param.is_some() != p.record_floor.is_some()
                || p.record_limit_param.is_some() && p.max_record.is_none()
            {
                return Err(Error::Module(format!(
                    "port '{port_label}' declares one of `record_limit_param` and \
                     `record_floor` without the other, or without `max_record`: an \
                     adaptive bound lies between the smallest record the producer works \
                     with and the largest it writes"
                )));
            }
            if p.inline_body_param.is_some()
                && CONTENT_TYPES[content_type as usize] != "ExchangeRequest"
            {
                return Err(Error::Module(format!(
                    "port '{port_label}' declares `inline_body_param`, but it carries no \
                     exchange requests: the figure bounds a request HEAD's inline body"
                )));
            }
            if CONTENT_TYPES[content_type as usize] == "NetProto" {
                let missing = if direction == 1 {
                    p.max_record.is_none().then_some("max_record")
                } else {
                    p.accepts_record.is_none().then_some("accepts_record")
                };
                if let Some(key) = missing {
                    return Err(Error::Module(format!(
                        "port '{port_label}' carries NetProto but declares no `{key}`: every \
                         record on the surface is bounded by its ports, header included, and \
                         the module states the same figure in `module_facts!`'s `records:`"
                    )));
                }
            }
            let mut flags = 0u8;
            if p.required.unwrap_or(false) {
                flags |= 0x01;
            }
            if p.framed.unwrap_or(false) {
                flags |= 0x02;
            }

            // Validate port name
            if let Some(ref name) = p.name {
                if name == "in" || name == "out" || name == "ctrl" {
                    return Err(Error::Module(format!(
                        "port name '{name}' is a reserved word"
                    )));
                }
                if !port_names.insert(name.clone()) {
                    return Err(Error::Module(format!("duplicate port name '{name}'")));
                }
            }

            // Resolve port index
            let dir_idx = direction as usize;
            let index = if let Some(idx) = p.index {
                // Explicit index — advance auto-index past it
                if idx >= next_index[dir_idx] {
                    next_index[dir_idx] = idx + 1;
                }
                idx
            } else {
                let idx = next_index[dir_idx];
                next_index[dir_idx] = idx + 1;
                idx
            };

            let (facts, fact_params) = normalise_port_facts(
                p.name.as_deref(),
                CONTENT_TYPES[content_type as usize],
                p.facts,
            )?;
            if direction == 0 {
                check_draw_consumer_facts(
                    p.name.as_deref().unwrap_or("<unnamed>"),
                    CONTENT_TYPES[content_type as usize],
                    &facts,
                    &fact_params,
                )?;
            }
            ports.push(PortSpec {
                direction,
                content_type,
                flags,
                name: p.name,
                index,
                buffer_size: match &p.buffer_size {
                    Some(v) => v.resolve(abi, "buffer_size")?,
                    None => 0,
                },
                max_record: match &p.max_record {
                    Some(v) => v.resolve(abi, "max_record")?,
                    None => 0,
                },
                rate_class_max: match &p.rate_class_max {
                    Some(r) => {
                        Some(fluxor_contracts::RateClass::from_str_opt(r).ok_or_else(|| {
                            Error::Module(format!(
                                "unknown rate_class_max '{r}' \
                                 (control | transaction | audio | video | bulk)"
                            ))
                        })?)
                    }
                    None => None,
                },
                rate_class_default: match &p.rate_class_default {
                    Some(r) => {
                        Some(fluxor_contracts::RateClass::from_str_opt(r).ok_or_else(|| {
                            Error::Module(format!(
                                "unknown rate_class_default '{r}' \
                                 (control | transaction | audio | video | bulk)"
                            ))
                        })?)
                    }
                    None => None,
                },
                requires_capability: match &p.requires_capability {
                    Some(c) => Some(canonical_port_requirement(c)?),
                    None => None,
                },
                contract: match &p.contract {
                    Some(c) => Some(edge_contract_name(c, "contract")?),
                    None => None,
                },
                contract_optional: match (p.contract_optional, &p.contract) {
                    (Some(_), None) => {
                        return Err(Error::Module(
                            "[[ports]] contract_optional without a `contract`".to_string(),
                        ))
                    }
                    (o, _) => o.unwrap_or(false),
                },
                serves: match &p.serves {
                    Some(c) => Some(edge_contract_name(c, "serves")?),
                    None => None,
                },
                facts,
                fact_params,
                gates_readiness,
                accepts_record: match &p.accepts_record {
                    Some(v) => v.resolve(abi, "accepts_record")?,
                    None => 0,
                },
                retains_send: p.retains_send.unwrap_or(false),
                datagram_only: p.datagram_only.unwrap_or(false),
                send_buffer_param: p.send_buffer_param.clone(),
                send_pool_param: p.send_pool_param.clone(),
                send_pool_lanes_param: p.send_pool_lanes_param.clone(),
                record_limit_param: p.record_limit_param.clone(),
                record_floor: match &p.record_floor {
                    Some(v) => v.resolve(abi, "record_floor")?,
                    None => 0,
                },
                inline_body_param: p.inline_body_param.clone(),
                forwards: p.forwards.clone(),
                one_producer: p.one_producer.unwrap_or(false),
                wake_bytes: p.wake_bytes,
                latency_us: p.latency_us,
            });
        }
        for output in ports.iter().filter(|p| p.record_limit_param.is_some()) {
            if output.record_floor == 0 || output.record_floor > output.max_record {
                return Err(Error::Module(format!(
                    "port '{}' declares `record_floor = {}` against `max_record = {}`: the \
                     floor is the smallest record the producer works with, above 0 and no \
                     larger than the largest it writes",
                    output.name.as_deref().unwrap_or("?"),
                    output.record_floor,
                    output.max_record
                )));
            }
        }
        for input in &ports {
            let Some(to) = &input.forwards else {
                continue;
            };
            let from = input.name.as_deref().unwrap_or("?");
            let Some(output) = ports
                .iter()
                .find(|p| p.direction == 1 && p.name.as_deref() == Some(to.as_str()))
            else {
                return Err(Error::Module(format!(
                    "port '{from}' forwards to '{to}', which is not an output port of the module"
                )));
            };
            if output.content_type != input.content_type {
                return Err(Error::Module(format!(
                    "port '{from}' forwards to '{to}', which carries {} where '{from}' carries \
                     {}: what passes through leaves as it came",
                    CONTENT_TYPES[output.content_type as usize],
                    CONTENT_TYPES[input.content_type as usize]
                )));
            }
        }

        let mut resources = Vec::new();
        for r in toml_val.resources.unwrap_or_default() {
            let cid = contract_id_from_name(&r.device_class)?;
            let access_mode = access_mode_from_str(&r.access)?;
            let instance = r.instance.unwrap_or(0xFF);
            let selector = claim_selector(&r)?;
            let active_when_params = claim_active_when(&r)?;
            let optional = r.optional.unwrap_or(false);
            let conditioned =
                !active_when_params.is_empty() || r.when.as_ref().is_some_and(|t| !t.is_empty());
            resources.push(ResourceClaim {
                claim: ResourceClaim::claim_byte(optional, conditioned),
                device_class: cid,
                access_mode,
                instance,
                selector,
                active_when_params,
                optional,
                variants: r.variants.clone().unwrap_or_default(),
                when: match r.when.clone() {
                    Some(t) if t.is_empty() => {
                        return Err(Error::Module(format!(
                            "[[resources]] requires_contract = \"{}\": an empty `when` \
                             conditions nothing; drop it",
                            r.device_class
                        )))
                    }
                    Some(t) => parse_when(
                        t,
                        &format!("[[resources]] requires_contract = \"{}\"", r.device_class),
                    )?,
                    None => Vec::new(),
                },
            });
        }

        let mut grants = [0u64; 2];
        let mut scoped_grants: Vec<ScopedGrant> = Vec::new();
        for entry in toml_val.grants.unwrap_or_default() {
            let (word, bit) = grant_from_name(entry.name())?;
            if word == 0 && fluxor_abi::registry::module_providable(u16::from(bit)) {
                return Err(provided_contract_grant(&entry));
            }
            if entry.variants().is_empty() && entry.when()?.is_empty() {
                grants[word] |= 1u64 << bit;
            } else {
                scoped_grants.push(ScopedGrant {
                    word,
                    bit,
                    variants: entry.variants().to_vec(),
                    when: entry.when()?,
                });
            }
        }

        let mut dependencies = Vec::new();
        for d in toml_val.dependencies.unwrap_or_default() {
            let name_hash = fnv1a_hash(d.name.as_bytes());
            let min_version = if let Some(v) = d.min_version {
                let (maj, min, pat) = parse_semver(&v)?;
                encode_semver(maj, min, pat)
            } else {
                0
            };
            dependencies.push(Dependency {
                name_hash,
                min_version,
            });
        }

        let commands = if let Some(cmds) = toml_val.commands {
            CommandVocabulary {
                accepts: cmds.accepts.unwrap_or_default(),
                emits: cmds.emits.unwrap_or_default(),
            }
        } else {
            CommandVocabulary::default()
        };

        let provides = toml_val.provides.unwrap_or_default();
        validate_provides_names(&provides)?;
        let provider_contracts =
            provider_contract_ids(&toml_val.provider_contracts.unwrap_or_default())?;
        validate_edge_ports(&ports, &provider_contracts)?;
        let workload_scope =
            provider_scope(toml_val.provider_scope.as_deref(), &provider_contracts)?;
        let facts = ModuleFacts {
            mailbox_safe: toml_val.mailbox_safe.unwrap_or(false),
            in_place_writer: toml_val.in_place_writer.unwrap_or(false),
            deferred_ready: toml_val.deferred_ready.unwrap_or(false),
            observes_owner_release: toml_val.observes_owner_release.unwrap_or(false),
            samples_pool: toml_val.samples_pool.unwrap_or(false),
        };
        let mut capabilities = toml_val.capabilities.unwrap_or_default();
        validate_capability_names(&mut capabilities)?;
        let capability_facts =
            normalise_capability_facts(toml_val.capability_facts, hardware_targets)?;
        let required_caps: Vec<String> = ports
            .iter()
            .filter_map(|p| p.requires_capability.clone())
            .collect();
        validate_capability_facts(&capability_facts, &capabilities, &required_caps)?;
        let workload_instantiable = toml_val.workload_instantiable.unwrap_or(false);
        if workload_instantiable {
            let mut held = grants;
            for sg in &scoped_grants {
                held[sg.word] |= 1u64 << sg.bit;
            }
            if held != [0, 0] {
                return Err(Error::Module(format!(
                    "workload_instantiable = true on a module with grants ({}): a module a \
                     workload runs privileged on a metal node holds no grant, so a workload \
                     cannot reach past the gateway through it",
                    grant_names(held).join(", ")
                )));
            }
            if !required_caps.is_empty() {
                return Err(Error::Module(format!(
                    "workload_instantiable = true on a module that requires hardware ({}): \
                     devices are the node's, never a workload's",
                    required_caps.join(", ")
                )));
            }
        }
        let (capability_facts, capability_fact_params) =
            resolve_capability_facts(capability_facts, abi)?;
        let requires_when = validate_requires_when(toml_val.requires_when.unwrap_or_default())?;
        // Read for publication by `publish_withheld`; checked here so a
        // reasonless withholding fails the build, not only the publish.
        if toml_val
            .publish
            .as_ref()
            .is_some_and(|p| p.withheld.trim().is_empty())
        {
            return Err(Error::Module(
                "[publish] withheld must state why the module is withheld; an empty \
                 reason gives nobody the means to lift it."
                    .to_string(),
            ));
        }

        let observability = match toml_val.observability {
            None => Observability::default(),
            Some(o) => {
                let mut instruments = Vec::new();
                for i in o.instrument.unwrap_or_default() {
                    instruments.push(convert_instrument(i)?);
                }
                let obs = Observability {
                    metrics: o.metrics,
                    spans: o.spans,
                    exempt: o.exempt,
                    instruments,
                };
                validate_instruments(&obs)?;
                obs
            }
        };

        // A module with no `.fmod` is one a host provider realises, which its
        // `[host_provider]` table says; no other implementation kind exists.
        if toml_val.builtin.is_some() {
            return Err(Error::Module(
                "`builtin` is no manifest key: a module is code (a `.fmod`) or a host \
                 provider's, which `[host_provider]` declares"
                    .into(),
            ));
        }
        let served = toml_val.host_provider.is_some();
        if let Some(hp) = &toml_val.host_provider {
            if HostProvider::overload_code(&hp.overload).is_none() {
                return Err(Error::Module(format!(
                    "`[host_provider] overload = \"{}\"`: one of `block`, `drop_oldest`, \
                     `drop_newest`",
                    hp.overload
                )));
            }
            if let Err(name) = hp.privilege_bits() {
                let names: Vec<String> = fluxor_contracts::host_provider::privilege::NAMES
                    .iter()
                    .map(|n| format!("`{n}`"))
                    .collect();
                return Err(Error::Module(format!(
                    "`[host_provider] privileges` names `{name}`: one of {}",
                    names.join(", ")
                )));
            }
            if let Some(k) = hp
                .channels
                .iter()
                .position(|c| c.entry.trim() == HostProvider::SOCKET_ENTRY)
            {
                return Err(Error::Module(format!(
                    "`[host_provider] channels` entry {k} states socket traffic (`{}`): a \
                     channel carries fixed-role records alone, and socket traffic reaches a \
                     provider over lanes (`[lanes]`)",
                    HostProvider::SOCKET_ENTRY
                )));
            }
            for (k, link) in hp.links.iter().enumerate() {
                if hp.links.iter().take(k).any(|l| l == link) {
                    return Err(Error::Module(format!(
                        "`[host_provider] links` names `{link}` twice"
                    )));
                }
                if !hp
                    .channels
                    .iter()
                    .any(|c| c.output.as_deref() == Some(link.as_str()))
                {
                    return Err(Error::Module(format!(
                        "`[host_provider] links` names `{link}`, which no channel carries as an \
                         output: a link is made beside an output the provider sends on"
                    )));
                }
            }
        }

        let raw_params = toml_val.params.unwrap_or_default();
        // `[[params]]` is a host-provider module's schema. A PIC (`.fmod`) module
        // carries its schema in the binary (`define_params!`), and declaring
        // it again here would be a second source for one wire layout; its
        // entries only mark the params that take an asset and those a graph
        // must give.
        let asset_params: Vec<String> = raw_params
            .iter()
            .filter(|p| p.asset.takes_asset())
            .map(|p| p.name.clone())
            .collect();
        let asset_list_params: Vec<String> = raw_params
            .iter()
            .filter(|p| p.asset == AssetMark::List)
            .map(|p| p.name.clone())
            .collect();
        let required_params: Vec<String> = if served {
            Vec::new()
        } else {
            raw_params
                .iter()
                .filter(|p| p.required)
                .map(|p| p.name.clone())
                .collect()
        };
        if !served {
            if let Some(p) = raw_params.iter().find(|p| {
                !(p.asset.takes_asset() || p.required)
                    || p.tag.is_some()
                    || p.ptype.is_some()
                    || p.default.is_some()
                    || p.values.is_some()
                    || p.range.is_some()
                    || p.max.is_some()
            }) {
                return Err(Error::Module(format!(
                    "param '{}': a PIC module embeds its param schema via `define_params!`; \
                     its manifest's [[params]] entries mark the params that take an asset \
                     (`name = \"{}\"`, `asset = true`) or that a graph must give \
                     (`required = true`) and state nothing else. A full [[params]] schema \
                     belongs to a host-provider module (`[host_provider]`).",
                    p.name, p.name,
                )));
            }
        }
        let raw_params = if served { raw_params } else { Vec::new() };

        let mut params: Vec<ManifestParam> = Vec::new();
        for p in raw_params {
            // The tag is the parameter's wire identity, so it is declared,
            // never derived from declaration position: reordering or
            // inserting an entry must not re-point a shipped encoding.
            let tag = p.tag.ok_or_else(|| {
                Error::Module(format!(
                    "param '{}': missing `tag = N`. Native parameter tags \
                     are explicit and permanent — pick an unused value in \
                     {PARAM_TAG_MIN}..={PARAM_TAG_MAX} and never reuse a \
                     retired one.",
                    p.name,
                ))
            })?;
            if !(PARAM_TAG_MIN..=PARAM_TAG_MAX).contains(&tag) {
                return Err(Error::Module(format!(
                    "param '{}': tag {tag} out of range \
                     ({PARAM_TAG_MIN}..={PARAM_TAG_MAX}). Tags below \
                     {PARAM_TAG_MIN} belong to the TLV framing and \
                     0xED..=0xFF are reserved for kernel and protection metadata.",
                    p.name,
                )));
            }
            if let Some(prev) = params.iter().find(|q: &&ManifestParam| q.tag == tag) {
                return Err(Error::Module(format!(
                    "param '{}': tag {tag} is already claimed by param '{}'. \
                     Each parameter needs its own tag — two entries \
                     sharing one tag collide on the wire.",
                    p.name, prev.name,
                )));
            }
            let Some(ptype_name) = p.ptype.as_deref() else {
                return Err(Error::Module(format!(
                    "param '{}': missing `type` (u8, u16, u32, str or enum)",
                    p.name
                )));
            };
            let ptype = match ptype_name {
                "u8" => ManifestParamType::U8,
                "u16" => ManifestParamType::U16,
                "u32" => ManifestParamType::U32,
                "str" | "string" => ManifestParamType::Str,
                "enum" => ManifestParamType::Enum,
                other => {
                    return Err(Error::Module(format!(
                        "param '{}': unknown type '{}' (expected: u8, u16, u32, str, enum)",
                        p.name, other,
                    )));
                }
            };

            if p.asset.takes_asset() && ptype != ManifestParamType::Str {
                return Err(Error::Module(format!(
                    "param '{}': `asset` marks a `str` param, whose value names the \
                     asset; this one is `{ptype_name}`",
                    p.name
                )));
            }

            // Enum: values list is required; each name maps to its index.
            let mut enum_values: Vec<(String, u8)> = Vec::new();
            if ptype == ManifestParamType::Enum {
                let vals = p.values.as_ref().ok_or_else(|| {
                    Error::Module(format!(
                        "param '{}': enum requires `values = [...]`",
                        p.name
                    ))
                })?;
                if vals.is_empty() || vals.len() > 256 {
                    return Err(Error::Module(format!(
                        "param '{}': enum needs 1..=256 values",
                        p.name
                    )));
                }
                for (j, v) in vals.iter().enumerate() {
                    enum_values.push((v.clone(), j as u8));
                }
            } else if p.values.is_some() {
                return Err(Error::Module(format!(
                    "param '{}': `values` only applies to type='enum'",
                    p.name
                )));
            }

            // Resolve default. Numeric types accept integers; str/enum
            // accept strings (enum default must be one of `values`).
            let mut default_num: u32 = 0;
            let mut default_str = String::new();
            match (&ptype, p.default.as_ref()) {
                (
                    ManifestParamType::U8 | ManifestParamType::U16 | ManifestParamType::U32,
                    Some(v),
                ) => {
                    let n = v.as_integer().ok_or_else(|| {
                        Error::Module(format!("param '{}': default must be an integer", p.name))
                    })?;
                    if n < 0 {
                        return Err(Error::Module(format!(
                            "param '{}': default must be non-negative",
                            p.name
                        )));
                    }
                    default_num = n as u32;
                }
                (ManifestParamType::Str, Some(v)) => {
                    let s = v.as_str().ok_or_else(|| {
                        Error::Module(format!("param '{}': default must be a string", p.name))
                    })?;
                    default_str = s.to_string();
                }
                (ManifestParamType::Enum, Some(v)) => {
                    let s = v.as_str().ok_or_else(|| {
                        Error::Module(format!(
                            "param '{}': default must be one of {:?}",
                            p.name,
                            enum_values.iter().map(|(n, _)| n).collect::<Vec<_>>(),
                        ))
                    })?;
                    let (_, val) = enum_values.iter().find(|(n, _)| n == s).ok_or_else(|| {
                        Error::Module(format!(
                            "param '{}': default '{}' is not in values {:?}",
                            p.name,
                            s,
                            enum_values.iter().map(|(n, _)| n).collect::<Vec<_>>(),
                        ))
                    })?;
                    default_num = *val as u32;
                    default_str = s.to_string();
                }
                (_, None) => {} // no default — zero / empty
            }

            // Bounds: `range = [min, max]` (numeric) or `max = N` (a
            // numeric value, a string's bytes), within the type's ceiling.
            let ceiling = match ptype {
                ManifestParamType::U8 | ManifestParamType::Enum | ManifestParamType::Str => {
                    u32::from(u8::MAX)
                }
                ManifestParamType::U16 => u32::from(u16::MAX),
                ManifestParamType::U32 => u32::MAX,
            };
            let range = match (p.range, p.max) {
                (Some(_), Some(_)) => {
                    return Err(Error::Module(format!(
                        "param '{}': state `range` or `max`, not both",
                        p.name
                    )));
                }
                (Some(_), None)
                    if matches!(ptype, ManifestParamType::Str | ManifestParamType::Enum) =>
                {
                    return Err(Error::Module(format!(
                        "param '{}': `range` bounds a numeric value; a string takes `max` \
                         (its bytes)",
                        p.name
                    )));
                }
                (None, Some(_)) if matches!(ptype, ManifestParamType::Enum) => {
                    return Err(Error::Module(format!(
                        "param '{}': an enum is bounded by its `values`",
                        p.name
                    )));
                }
                (Some([min, max]), None) => Some((min, max)),
                (None, Some(max)) => Some((0, max)),
                (None, None) => None,
            };
            if let Some((min, max)) = range {
                if min > max {
                    return Err(Error::Module(format!(
                        "param '{}': range min ({min}) > max ({max})",
                        p.name
                    )));
                }
                if max > ceiling {
                    return Err(Error::Module(format!(
                        "param '{}': bound {max} is past its type's {ceiling}",
                        p.name
                    )));
                }
                let numeric = !matches!(ptype, ManifestParamType::Str);
                if numeric && p.default.is_some() && (default_num < min || default_num > max) {
                    return Err(Error::Module(format!(
                        "param '{}': default {default_num} is outside {min}..={max}",
                        p.name
                    )));
                }
            }

            // A `required` param must not also carry a `default` — that
            // would be contradictory. Catch the schema error early.
            if p.required && p.default.is_some() {
                return Err(Error::Module(format!(
                    "param '{}': `required = true` and `default` are mutually exclusive",
                    p.name
                )));
            }

            params.push(ManifestParam {
                tag,
                name: p.name,
                ptype,
                default_num,
                default_str,
                enum_values,
                range,
                required: p.required,
            });
        }

        let timer_class = match toml_val.timer_class.as_deref() {
            // Absent ⇒ Unattested (fail-closed on adaptive cadence; see TimerClass).
            None => TimerClass::Unattested,
            Some(s) => TimerClass::from_str_opt(s).ok_or_else(|| {
                Error::Module(format!(
                    "manifest timer_class=\"{s}\" is invalid; expected one of \
                     agnostic | wall_clock | tick_counted | guaranteed"
                ))
            })?,
        };

        let wake = module_wake(
            toml_val.steps.as_deref(),
            toml_val.cadence_ms.as_ref(),
            toml_val.cadence_param.as_deref(),
        )?;
        let power = module_power(
            toml_val.holds.as_deref(),
            toml_val.reinit,
            toml_val.wakes.as_deref(),
            toml_val.clock.as_ref(),
        )?;
        let presence = match toml_val.presence.as_deref() {
            None => fluxor_contracts::policy::Presence::Any,
            Some(p) => fluxor_contracts::policy::Presence::from_name(p).ok_or_else(|| {
                Error::Module(format!(
                    "manifest presence = \"{p}\": the one presence a module states is \
                     \"continuous\" (it needs its node reachable all the time); leave it out \
                     otherwise"
                ))
            })?,
        };
        // Passes are not a clock: a module is stepped when something it
        // waits on changes. Counting steps as time holds only for a module
        // stepped in every pass.
        if timer_class == TimerClass::TickCounted && !wake.every_pass {
            return Err(Error::Module(
                "manifest timer_class=\"tick_counted\" needs steps = \"every_pass\": \
                 a module is stepped only when something it waits on changes, so its \
                 steps count nothing else. Time it with the clock (`wall_clock`) and \
                 arm a window, or declare every_pass"
                    .into(),
            ));
        }

        let execution = match toml_val.execution {
            None => None,
            Some(e) => Some(e.validate(&hardware_target_names)?),
        };

        // `[[variant]]` table. Validated here so a malformed table fails
        // the build loudly rather than surfacing as a missing artifact at
        // packaging.
        let mut variants: Vec<VariantDecl> = Vec::new();
        if let Some(raw_variants) = toml_val.variant {
            let port_names: std::collections::BTreeSet<&str> =
                ports.iter().filter_map(|p| p.name.as_deref()).collect();
            let mut default_count = 0usize;
            let mut seen = std::collections::BTreeSet::new();
            for v in &raw_variants {
                if v.name.is_empty()
                    || !v
                        .name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    return Err(Error::Module(format!(
                        "variant name '{}' invalid — ascii alphanumeric/underscore only \
                         (it becomes part of the artifact filename)",
                        v.name
                    )));
                }
                if !seen.insert(v.name.as_str()) {
                    return Err(Error::Module(format!(
                        "duplicate variant name '{}'",
                        v.name
                    )));
                }
                if v.features.is_none() {
                    return Err(Error::Module(format!(
                        "variant '{}' declares no features — a variant is a feature \
                         set; write `features = []` explicitly for a deliberate \
                         base-surface-only variant",
                        v.name
                    )));
                }
                if v.default {
                    default_count += 1;
                }
                for capability in &v.omit_capabilities {
                    if !capabilities.contains(capability) {
                        return Err(Error::Module(format!(
                            "variant '{}' omits unknown capability '{}'",
                            v.name, capability
                        )));
                    }
                }
                for op in &v.omit_ports {
                    if !port_names.contains(op.as_str()) {
                        return Err(Error::Module(format!(
                            "variant '{}' omits unknown port '{}' — declared ports: {}",
                            v.name,
                            op,
                            port_names.iter().copied().collect::<Vec<_>>().join(", ")
                        )));
                    }
                }
                for port in v.ports.as_ref().into_iter().flat_map(|p| p.keys()) {
                    if !port_names.contains(port.as_str()) {
                        return Err(Error::Module(format!(
                            "variant '{}' restates facts of unknown port '{port}' — declared                              ports: {}",
                            v.name,
                            port_names.iter().copied().collect::<Vec<_>>().join(", ")
                        )));
                    }
                    if v.omit_ports.contains(port) {
                        return Err(Error::Module(format!(
                            "variant '{}' restates facts of port '{port}', which it omits",
                            v.name
                        )));
                    }
                }
            }
            if default_count != 1 {
                return Err(Error::Module(format!(
                    "a [[variant]] table needs exactly one `default = true` entry \
                     (found {default_count}) — the default names which feature set \
                     the unsuffixed <module>.fmod carries"
                )));
            }
            for v in raw_variants {
                let built_for = variant_hardware_targets(
                    &v.name,
                    v.default,
                    v.hardware_targets.as_deref(),
                    hardware_targets,
                )?;
                // A per-target table answers for the ABIs this variant is
                // built for: at another there is no build to answer for.
                let built_here = v.hardware_targets.is_none()
                    || abi.is_none_or(|a| crate::runtime_abi::mask_on_abi(built_for, a));
                let stated = if built_here {
                    v.capacities.unwrap_or_default()
                } else {
                    std::collections::BTreeMap::new()
                };
                let scope = format!("variant.{}.capacities", v.name);
                let ResolvedCapacities {
                    capacities,
                    heap_rule: heap_from_params,
                    heap_param_base: heap_per_param_base,
                    heap_param_terms: heap_per_param_terms,
                    ..
                } = resolve_capacities(stated, abi, &scope)?;
                // A port's facts as this variant restates them, held to the
                // port's schema exactly as its `[ports.facts]` are.
                let mut port_facts = std::collections::BTreeMap::new();
                for (port, decl) in v.ports.unwrap_or_default() {
                    let spec = ports
                        .iter()
                        .find(|p| p.name.as_deref() == Some(port.as_str()))
                        .expect("checked above against the declared ports");
                    let content_type = CONTENT_TYPES[spec.content_type as usize];
                    let variant_error = |e: Error| {
                        Error::Module(format!(
                            "variant '{}' [variant.ports.{port}.facts]: {e}",
                            v.name
                        ))
                    };
                    let (facts, fact_params) =
                        normalise_port_facts(Some(&port), content_type, decl.facts)
                            .map_err(variant_error)?;
                    if spec.direction == 0 {
                        // The view the variant leaves: its facts over the
                        // port's own, fact by fact, as `apply_variant` merges.
                        let mut merged = spec.facts.clone();
                        let mut merged_params = spec.fact_params.clone();
                        for (fact, values) in &facts {
                            merged_params.remove(fact);
                            merged.insert(fact.clone(), values.clone());
                        }
                        for (fact, param) in &fact_params {
                            merged.remove(fact);
                            merged_params.insert(fact.clone(), param.clone());
                        }
                        check_draw_consumer_facts(&port, content_type, &merged, &merged_params)
                            .map_err(variant_error)?;
                    }
                    if facts.is_empty() && fact_params.is_empty() {
                        return Err(Error::Module(format!(
                            "variant '{}' [variant.ports.{port}.facts] restates no fact;                              a variant whose build leaves the port's facts as declared                              omits the table",
                            v.name
                        )));
                    }
                    port_facts.insert(port, VariantPortFacts { facts, fact_params });
                }
                variants.push(VariantDecl {
                    name: v.name,
                    features: v.features.unwrap_or_default(),
                    default: v.default,
                    hardware_targets: built_for,
                    omit_ports: v.omit_ports,
                    omit_capabilities: v.omit_capabilities,
                    capacities,
                    heap_from_params,
                    heap_per_param_base,
                    heap_per_param_terms,
                    port_facts,
                });
            }
        }

        // Module-scope capacities resolve against the same abi the port
        // capacities do, so one manifest read yields every bound the build
        // needs for this target.
        let ResolvedCapacities {
            capacities,
            heap_rule,
            demand_rule: demand_from_params,
            heap_demand_rule: heap_per_demand,
            heap_param_rule: heap_per_param,
            // Module scope states the whole rule; only a variant states a
            // base alone, or terms of its own.
            heap_param_base: _,
            heap_param_terms: _,
            heap_wired_rules: heap_when_wired,
        } = resolve_capacities(toml_val.capacities.unwrap_or_default(), abi, "capacities")?;
        let heap_from_params = match heap_rule {
            None => None,
            Some(r) => Some(HeapFromParams {
                tags: r.tags.filter(|t| !t.is_empty()).ok_or_else(|| {
                    Error::Module(
                        "capacities.heap_from_params names no `tags` — the rule scales the \
                         heap with the bytes of those params"
                            .into(),
                    )
                })?,
                base: r.base.ok_or_else(|| {
                    Error::Module(
                        "capacities.heap_from_params has no `base` — the module type's \
                         default heap cap"
                            .into(),
                    )
                })?,
                included: r.included.unwrap_or(0),
            }),
        };
        // The per-demand bytes are added to the type's own cap: the heap
        // rule's `base` when it has one, else `heap_per_param`'s when the type
        // also counts params, else the rule's own — exactly one.
        if let Some(rule) = &heap_per_demand {
            let elsewhere = heap_from_params.is_some() || heap_per_param.is_some();
            match (elsewhere, rule.base.is_some()) {
                (true, true) => {
                    return Err(Error::Module(
                        "capacities.heap_per_demand states a `base`, but the module's \
                         heap_from_params or heap_per_param rule already does — the per-demand \
                         bytes are added to that rule's figure; drop `base` here"
                            .into(),
                    ))
                }
                (false, false) => {
                    return Err(Error::Module(
                        "capacities.heap_per_demand has no `base` — the module type's default \
                         heap cap, which the per-demand bytes are added to (or declare a \
                         heap_from_params rule, whose `base` it then is)"
                            .into(),
                    ))
                }
                _ => {}
            }
        }
        if let Some(rule) = &heap_per_param {
            match (heap_from_params.is_some(), rule.base.is_some()) {
                (true, true) => {
                    return Err(Error::Module(
                        "capacities.heap_per_param states a `base`, but the module's \
                         heap_from_params rule already does — the per-param bytes are added \
                         to that rule's figure; drop `base` here"
                            .into(),
                    ))
                }
                (false, false) => {
                    return Err(Error::Module(
                        "capacities.heap_per_param has no `base` — the module type's default \
                         heap cap, which the per-param bytes are added to (or declare a \
                         heap_from_params rule, whose `base` it then is)"
                            .into(),
                    ))
                }
                _ => {}
            }
        }
        // The wired bytes are added to the type's own figure, which one of
        // the other rules states; and each port is one the module declares.
        if !heap_when_wired.is_empty() {
            let has_base = heap_from_params.is_some()
                || heap_per_param.as_ref().is_some_and(|r| r.base.is_some())
                || heap_per_demand.as_ref().is_some_and(|r| r.base.is_some());
            if !has_base {
                return Err(Error::Module(
                    "capacities.heap_when_wired adds to the module type's heap figure, which no \
                     rule states — declare a heap_per_param (or heap_from_params) rule with a `base`"
                        .into(),
                ));
            }
            for rule in &heap_when_wired {
                if !ports
                    .iter()
                    .any(|p| p.name.as_deref() == Some(rule.port.as_str()))
                {
                    return Err(Error::Module(format!(
                        "capacities.heap_when_wired names port `{}`, which the module does not \
                         declare",
                        rule.port
                    )));
                }
            }
        }
        // Every `[capacities]` table the module states: module scope and each
        // variant's, which `apply_variant` merges over it.
        let scopes: Vec<(String, &std::collections::BTreeMap<String, u32>)> =
            std::iter::once(("capacities".to_string(), &capacities))
                .chain(
                    variants
                        .iter()
                        .map(|v| (format!("variant.{}.capacities", v.name), &v.capacities)),
                )
                .collect();
        // `heap_cap` is the growth room above a heap the kernel commits only
        // in part. A type whose heap is committed whole (it reads its arena
        // raw, or a rule sizes its heap from its params) would be charged
        // the whole cap, so a default cap there costs more, not less.
        let module_raw = capacities.get("raw_arena").is_some_and(|&v| v != 0);
        let raw_rule = if heap_from_params.is_some() {
            Some(HEAP_FROM_PARAMS_KEY)
        } else if heap_per_param.is_some() {
            Some(HEAP_PER_PARAM_KEY)
        } else if !heap_when_wired.is_empty() {
            Some(HEAP_WHEN_WIRED_KEY)
        } else {
            None
        };
        for (scope, table) in &scopes {
            let Some(&cap) = table.get(HEAP_CAP_KEY) else {
                continue;
            };
            if u64::from(cap) < MIN_HEAP_CAP_BYTES {
                return Err(Error::Module(format!(
                    "{scope}.{HEAP_CAP_KEY} = {cap} is below the {MIN_HEAP_CAP_BYTES} bytes a \
                     heap needs for one allocation"
                )));
            }
            let raw = if module_raw || table.get("raw_arena").is_some_and(|&v| v != 0) {
                Some("raw_arena")
            } else {
                raw_rule
            };
            if let Some(key) = raw {
                return Err(Error::Module(format!(
                    "{scope}.{HEAP_CAP_KEY}: the module's heap is committed whole \
                     (`[capacities] {key}`), so a default cap would be charged in full rather \
                     than grown into; size the heap with that rule, or drop `{HEAP_CAP_KEY}`"
                )));
            }
        }
        // The demand rule counts its pool per instance in place of the type's
        // constant, so one table states one figure per pool.
        for rule in &demand_from_params {
            if let Some(&(key, _)) = crate::capacity::DECLARED_DEMAND
                .iter()
                .find(|&&(_, pool)| pool == rule.pool)
            {
                if let Some((scope, _)) = scopes.iter().find(|(_, c)| c.contains_key(key)) {
                    return Err(Error::Module(format!(
                        "{scope}.{key} and capacities.demand_from_params both declare `{}` \
                         demand; the rule counts it per instance in place of the constant — \
                         drop `{key}`",
                        rule.pool
                    )));
                }
            }
        }
        // A fault restart (`fault_policy: restart`, the one policy the
        // attestation admits) releases the module's kernel events and moves
        // its slot generation, and a store drops a subscription whose
        // subscriber occupancy no longer stands or whose event it no longer
        // owns. A type whose every instance subscribes — a constant demand —
        // therefore cannot attest. Demand a rule counts from the params is
        // the instance's, and the composer refuses `restart` to an instance
        // whose count is not zero.
        if toml_val.resume_after_fault {
            let subscriber = scopes.iter().find_map(|(scope, c)| {
                ["store_subscriptions", "store_subscribers"]
                    .into_iter()
                    .find(|k| c.get(*k).is_some_and(|&n| n > 0))
                    .map(|k| format!("{scope}.{k}"))
            });
            if let Some(field) = subscriber {
                return Err(Error::Module(format!(
                    "`resume_after_fault = true` and `{field}` cannot both hold: a fault \
                     restart releases the kernel events the module's store subscriptions ring \
                     and moves its slot generation, so the store drops every subscription it \
                     made, and the module resumes believing it is subscribed — never woken by \
                     a change again. Drop `resume_after_fault`, or count the demand per \
                     instance with `demand_from_params` so an instance that subscribes to \
                     nothing may resume"
                )));
            }
        }
        for v in &variants {
            let Some(term) = v.heap_per_param_terms.first() else {
                continue;
            };
            let Some(rule) = heap_per_param.as_ref() else {
                return Err(Error::Module(format!(
                    "variant '{}' counts params in capacities.heap_per_param (tag {}), but \
                     the module declares no heap_per_param rule at module scope",
                    v.name, term.tag
                )));
            };
            if let Some((t, p)) = v.heap_per_param_terms.iter().find_map(|t| {
                rule.params
                    .iter()
                    .find(|p| p.tag == t.tag && p.default != t.default)
                    .map(|p| (t, p))
            }) {
                return Err(Error::Module(format!(
                    "variant '{}' restates params tag {} in capacities.heap_per_param with \
                     `default = {}`, but the module scope counts it with `default = {}`; the \
                     count is the param's, module scope — a variant restates only what an \
                     entry costs in its build (`bytes_each`)",
                    v.name, t.tag, t.default, p.default
                )));
            }
        }
        if heap_per_param.as_ref().and_then(|r| r.base).is_none() {
            if let Some(v) = variants.iter().find(|v| v.heap_per_param_base.is_some()) {
                return Err(Error::Module(format!(
                    "variant '{}' changes capacities.heap_per_param's `base`, but the module \
                     declares no heap_per_param rule with a `base` at module scope",
                    v.name
                )));
            }
        }
        if heap_from_params.is_none() {
            if let Some(v) = variants.iter().find(|v| v.heap_from_params.is_some()) {
                return Err(Error::Module(format!(
                    "variant '{}' changes capacities.heap_from_params, but the module \
                     declares no such rule at module scope",
                    v.name
                )));
            }
        }

        let build = toml_val.build.unwrap_or_default();
        let wasm_opt_level = build.wasm_opt_level;
        let opt_level = build.opt_level;
        for level in [&wasm_opt_level, &opt_level].into_iter().flatten() {
            validate_wasm_opt_level(level)?;
        }
        validate_wasm_target_features(build.wasm_target_features.as_deref().unwrap_or(&[]))?;

        // A claim's `variants` names variants the module declares: a typo
        // would silently drop the claim from every build.
        for claim in &resources {
            for v in &claim.variants {
                if !variants.iter().any(|d| &d.name == v) {
                    let known: Vec<&str> = variants.iter().map(|d| d.name.as_str()).collect();
                    return Err(Error::Module(format!(
                        "[[resources]] requires_contract = \"{}\": `variants` names `{v}`, \
                         which is not a declared [[variant]] ({})",
                        contract_name_to_str(claim.device_class),
                        if known.is_empty() {
                            "none declared".to_string()
                        } else {
                            known.join(", ")
                        }
                    )));
                }
            }
        }

        for sg in &scoped_grants {
            for want in &sg.variants {
                if !variants.iter().any(|v| &v.name == want) {
                    let known: Vec<&str> = variants.iter().map(|v| v.name.as_str()).collect();
                    return Err(Error::Module(format!(
                        "grant `{}` is scoped to variant '{want}', which no [[variant]] table \
                         declares{}{}. A scope naming nothing silently decides the grant either \
                         way, so it is refused here.",
                        crate::manifest::grant_names({
                            let mut g = [0u64; 2];
                            g[sg.word] |= 1u64 << sg.bit;
                            g
                        })
                        .join(", "),
                        if known.is_empty() {
                            ""
                        } else {
                            " — declared: "
                        },
                        known.join(", "),
                    )));
                }
            }
        }

        let manifest = Manifest {
            module_version,
            hardware_targets,
            state_bytes_64,
            stack_bytes_64: 0, // set by pack from the built artefact
            arena_bytes: 0,    // likewise
            provider_contracts,
            workload_scope,
            workload_instantiable,
            lanes: toml_val.lanes.map(|l| LanesDecl {
                param: l.capacity_param,
                tag: 0,
                default: 0,
            }),
            facts,
            ports,
            resources,
            grants,
            dependencies,
            integrity_hash: None, // set later by caller
            abi_surface: None,    // set by pack (attests the packing tree)
            signature: None,
            signer_fp: None,
            commands,
            provides,
            capability_facts,
            capability_fact_params,
            capabilities,
            observability,
            host_provider: toml_val.host_provider,
            selected_variant: variants.iter().find(|v| v.default).map(|v| v.name.clone()),
            scoped_grants,
            conditions: Vec::new(),
            variants,
            capacities,
            heap_from_params,
            demand_from_params,
            heap_per_demand,
            heap_per_param,
            heap_when_wired,
            interrupt_safe: toml_val.interrupt_safe,
            resume_after_fault: toml_val.resume_after_fault,
            pre_pass: toml_val.pre_pass,
            requires: toml_val.requires,
            requires_when,
            wasm_opt_level,
            opt_level,
            params,
            asset_params,
            asset_list_params,
            required_params,
            timer_class,
            wake,
            power,
            presence,
            execution,
        };
        // A host-provider module's schema is its `[[params]]`; a PIC module's is
        // embedded at build and checked there (`modules::pack`).
        if manifest.host_provider.is_some() {
            let params: Vec<(&str, bool)> = manifest
                .params
                .iter()
                .map(|p| {
                    let integer = matches!(
                        p.ptype,
                        ManifestParamType::U8 | ManifestParamType::U16 | ManifestParamType::U32
                    );
                    (p.name.as_str(), integer)
                })
                .collect();
            check_fact_params(&manifest, &params)?;
            if let Some(Cadence::Param(name)) = &manifest.wake.cadence {
                match manifest.params.iter().find(|p| &p.name == name) {
                    Some(p) if p.ptype == ManifestParamType::U32 => {}
                    Some(_) => {
                        return Err(Error::Module(format!(
                            "manifest cadence_param = \"{name}\" names a param that is not a \
                             u32: the period is a u32 number of milliseconds"
                        )))
                    }
                    None => {
                        return Err(Error::Module(format!(
                            "manifest cadence_param = \"{name}\" names no param of the module"
                        )))
                    }
                }
            }
        }
        Ok(manifest)
    }

    /// Serialize manifest to binary format.
    pub fn to_bytes(&self) -> Vec<u8> {
        let has_integrity = self.integrity_hash.is_some();
        let has_signature = self.signature.is_some() && self.signer_fp.is_some();
        // Signature requires integrity (signature is over the hash).
        let has_signature = has_signature && has_integrity;
        let has_abi_surface = self.abi_surface.is_some();
        // Port-capacity section (flag bit 5): 8 bytes per port
        // [buffer_size u32 LE][max_record u32 LE], emitted directly
        // after the dependency records so it sits INSIDE the signed
        // envelope region ([15..hash_offset]) — ring capacities are
        // load-bearing metadata (a tampered max_record wedges a graph).
        let has_port_capacity = self
            .ports
            .iter()
            .any(|p| p.buffer_size != 0 || p.max_record != 0);
        // The conditions block, last in the manifest: a count, then each
        // entry. Only resolved conditions go in (`resolve_conditions`, which
        // has the schema); a manifest packed without them carries no block.
        let cond_block = conditions_block(&self.conditions);
        let resources: Vec<&ResourceClaim> = self.emitted_resources().collect();
        let var_size = self.ports.len() * 4
            + resources.len() * 4
            + self.dependencies.len() * 8
            + if has_port_capacity {
                self.ports.len() * 8
            } else {
                0
            }
            + 2
            + 4
            + fluxor_abi::wire::fmod::LANES_BLOCK_SIZE
            + self.provider_contracts.len() * 2
            + if has_integrity { 32 } else { 0 }
            + if has_signature {
                SIGNATURE_BLOCK_SIZE
            } else {
                0
            }
            + if has_abi_surface { 32 } else { 0 }
            + cond_block.len();
        let total = MANIFEST_HEADER_SIZE + var_size;
        let mut buf = Vec::with_capacity(total);

        // Header (20 bytes). Signed and unsigned manifests share the
        // same port-record layout; signature presence is signalled by
        // flag bit 1 (byte 12), not by a version split.
        buf.extend_from_slice(&MANIFEST_MAGIC.to_le_bytes());
        buf.push(MANIFEST_VERSION);
        buf.push(self.ports.len() as u8);
        buf.push(resources.len() as u8);
        buf.push(self.dependencies.len() as u8);
        buf.extend_from_slice(&self.module_version.to_le_bytes());
        buf.extend_from_slice(&self.hardware_targets.to_le_bytes());
        // byte 12 (`MANIFEST_FLAGS_AT`): bit 0 = has_integrity, bit 1 = has_signature,
        //          bit 2 = interrupt_safe (author attestation; the
        //                  **build-time** `validate_interrupt_admission`
        //                  in `tools/src/config/builder.rs` is the gate
        //                  for this flag, for `timer` and `irq` alike
        //                  (`irq` additionally requires an `irq:` field
        //                  + a `module_isr_entry` export — see
        //                  `check_module_exports_isr_entry` and the
        //                  loader's `isr_entry_fn`). The kernel does not
        //                  read the bit: its runtime gate is the DENIED
        //                  check on every gated syscall
        //                  (`scheduler::deny_interrupt_mode_syscall`).
        //          bit 3 = pre_pass (pre-pass opt-in). The
        //                  build carries it into the module's config
        //                  entry, which `prepare_graph` reads to
        //                  populate `domain_pre_pass_order` and exclude
        //                  the module from `domain_exec_order`.
        //          bit 4 = ABI-surface attestation block present.
        //          bit 5 = port-capacity block present.
        let flags = (if has_integrity { 1 } else { 0 })
            | (if has_signature { 2 } else { 0 })
            | (if self.interrupt_safe { 4 } else { 0 })
            | (if self.pre_pass { 8 } else { 0 })
            | (if has_abi_surface { 0x10 } else { 0 })
            | (if has_port_capacity { 0x20 } else { 0 })
            | (if cond_block.is_empty() {
                0
            } else {
                fluxor_abi::wire::fmod::FLAG_CONDITIONS
            })
            | (if self.workload_scope {
                fluxor_abi::wire::fmod::FLAG_WORKLOAD_SCOPE
            } else {
                0
            });
        buf.push(flags);
        // byte 13: provided contracts, listed after the arena block, and the
        // `workload_instantiable` fact in its top bit.
        buf.push(
            self.provider_contracts.len() as u8
                | if self.workload_instantiable {
                    fluxor_abi::wire::fmod::PROVIDES_WORKLOAD_INSTANTIABLE
                } else {
                    0
                },
        );
        // bytes 14..18: one instance's state in 64-byte units.
        buf.extend_from_slice(&self.state_bytes_64.to_le_bytes());
        // bytes 18..34: the grants, which the kernel checks every call
        // against. The resource claims are contract grants too, and both
        // are resolved against the selected variant — so this asks
        // `grant_set`, the one place that knows the rule, rather than
        // working it out again. It used to fold the claims here itself,
        // which silently ignored every `variants = [...]` and would ignore
        // a scoped grant outright: an artifact that disagreed with the
        // manifest it was packed from, in the one field a node enforces.
        // A claim outside the grant word is refused when the module is
        // packed; it sets no bit here.
        let grants = self.grant_set().unwrap_or([self.grants[0], self.grants[1]]);
        buf.extend_from_slice(&grants[0].to_le_bytes());
        buf.extend_from_slice(&grants[1].to_le_bytes());

        // Ports (4 bytes each: direction, content_type, flags, index).
        // Byte 3 is the per-direction port index (0..15) the TOML
        // resolver computed in `parse_toml` — manifests may pin
        // explicit indices via `index = N`, so the binary must carry
        // the resolved value rather than re-derive it from source
        // order on the read side.
        for p in &self.ports {
            buf.push(p.direction);
            buf.push(p.content_type);
            buf.push(p.flags);
            buf.push(p.index);
        }

        // Resources (4 bytes each): the selected variant's claims, each with
        // its claim byte.
        for r in &resources {
            buf.push(r.device_class);
            buf.push(r.access_mode);
            buf.push(r.instance);
            buf.push(r.claim);
        }

        // Dependencies (8 bytes each)
        for d in &self.dependencies {
            buf.extend_from_slice(&d.name_hash.to_le_bytes());
            buf.extend_from_slice(&d.min_version.to_le_bytes());
            buf.push(0);
            buf.push(0);
        }

        // Port-capacity section (flag bit 5): one 8-byte entry per port,
        // in port-record order.
        if has_port_capacity {
            for p in &self.ports {
                buf.extend_from_slice(&p.buffer_size.to_le_bytes());
                buf.extend_from_slice(&p.max_record.to_le_bytes());
            }
        }

        // Stack, arena and provided contracts: every module states them.
        buf.extend_from_slice(&self.stack_bytes_64.to_le_bytes());
        buf.extend_from_slice(&self.arena_bytes.to_le_bytes());
        let (lanes_tag, lanes_default) = self.lanes.as_ref().map_or((0, 0), |l| (l.tag, l.default));
        buf.extend_from_slice(&[lanes_tag, lanes_default]);
        for id in &self.provider_contracts {
            buf.extend_from_slice(&id.to_le_bytes());
        }

        // Integrity hash (32 bytes)
        if let Some(hash) = &self.integrity_hash {
            buf.extend_from_slice(hash);
        }

        // Signature block (64 B sig + 32 B signer fingerprint). Only emitted
        // when both present *and* the integrity hash is set (signature is
        // over that hash).
        if has_signature {
            buf.extend_from_slice(self.signature.as_ref().unwrap());
            buf.extend_from_slice(self.signer_fp.as_ref().unwrap());
        }

        // ABI-surface attestation (32 bytes), LAST — appended after every
        // block the kernel computes offsets over, so the loader's
        // integrity/signature offset math is untouched.
        if let Some(d) = &self.abi_surface {
            buf.extend_from_slice(d);
        }
        // Last, after the attestation: its length is walked from its own
        // bytes.
        buf.extend_from_slice(&cond_block);

        debug_assert_eq!(buf.len(), total);
        buf
    }

    /// Deserialize manifest from binary.
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        if data.len() < MANIFEST_HEADER_SIZE {
            return Err(Error::Module(format!(
                "manifest too small: {} bytes",
                data.len()
            )));
        }

        let magic = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        if magic != MANIFEST_MAGIC {
            return Err(Error::Module(format!(
                "invalid manifest magic: 0x{magic:08x}"
            )));
        }

        let version = data[4];
        if version != MANIFEST_VERSION {
            return Err(Error::Module(format!(
                "unsupported manifest version: {version}"
            )));
        }

        let port_count = data[5] as usize;
        let resource_count = data[6] as usize;
        let dependency_count = data[7] as usize;
        let module_version = u16::from_le_bytes([data[8], data[9]]);
        let hardware_targets = u16::from_le_bytes([data[10], data[11]]);
        use fluxor_abi::wire::fmod::{
            manifest_grants, MANIFEST_FLAGS_AT, MANIFEST_PROVIDES_AT, MANIFEST_STATE_AT,
        };
        let flags = data[MANIFEST_FLAGS_AT];
        let provides_count = fluxor_abi::wire::fmod::provides_count(data[MANIFEST_PROVIDES_AT]);
        let grants = manifest_grants(&data[..MANIFEST_HEADER_SIZE]);
        let at = MANIFEST_STATE_AT;
        let state_bytes_64 =
            u32::from_le_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]]);
        let has_integrity = (flags & 0x01) != 0;
        let has_signature = (flags & 0x02) != 0;
        let interrupt_safe = (flags & 0x04) != 0;
        let pre_pass = (flags & 0x08) != 0;
        let has_abi_surface = (flags & 0x10) != 0;
        let has_port_capacity = (flags & 0x20) != 0;

        let expected_size = MANIFEST_HEADER_SIZE
            + port_count * 4
            + resource_count * 4
            + dependency_count * 8
            + if has_port_capacity { port_count * 8 } else { 0 }
            + 2
            + 4
            + fluxor_abi::wire::fmod::LANES_BLOCK_SIZE
            + provides_count * 2
            + if has_integrity { 32 } else { 0 }
            + if has_signature {
                SIGNATURE_BLOCK_SIZE
            } else {
                0
            }
            + if has_abi_surface { 32 } else { 0 };
        // The conditions block is variable length, so its size comes from
        // walking its own count — derivable from the bytes, which is what
        // keeps the check below exact rather than a lower bound. It is
        // checked with the records it conditions, as the loader checks it.
        let has_conditions = flags & fluxor_abi::wire::fmod::FLAG_CONDITIONS != 0;
        let records = data
            .get(MANIFEST_HEADER_SIZE + port_count * 4..)
            .and_then(|r| r.get(..resource_count * 4))
            .ok_or_else(|| Error::Module("the manifest's resource records are cut short".into()))?;
        let cond_at = expected_size;
        let cond_len = fluxor_abi::wire::fmod::validate_conditions(
            records,
            if has_conditions {
                data.get(cond_at..)
            } else {
                None
            },
        )
        .map_err(|e| {
            Error::Module(format!(
                "the manifest's claims or conditions block are malformed: {e:?}"
            ))
        })?;
        let expected_size = expected_size + cond_len;
        let conditions = read_conditions(data.get(cond_at..cond_at + cond_len).unwrap_or(&[]));

        // EXACT size, not a lower bound: the serializer emits exact sizes,
        // so slack is at best corruption and at worst a substitution attack
        // (a second attestation appended past the canonical offset, aimed at
        // a verifier that reads from the other end). Both this parser and
        // the kernel verifier reject slack.
        if data.len() != expected_size {
            return Err(Error::Module(format!(
                "manifest size mismatch: {} bytes, layout requires exactly {}",
                data.len(),
                expected_size
            )));
        }

        let mut offset = MANIFEST_HEADER_SIZE;

        let mut ports = Vec::with_capacity(port_count);
        for _ in 0..port_count {
            ports.push(PortSpec {
                direction: data[offset],
                content_type: data[offset + 1],
                flags: data[offset + 2],
                name: None,
                index: data[offset + 3],
                buffer_size: 0,
                max_record: 0,
                rate_class_max: None,
                rate_class_default: None,
                requires_capability: None,
                contract: None,
                serves: None,
                contract_optional: false,
                facts: std::collections::BTreeMap::new(),
                fact_params: std::collections::BTreeMap::new(),
                gates_readiness: true,
                accepts_record: 0,
                retains_send: false,
                datagram_only: false,
                send_buffer_param: None,
                send_pool_param: None,
                send_pool_lanes_param: None,
                record_limit_param: None,
                record_floor: 0,
                inline_body_param: None,
                forwards: None,
                one_producer: false,
                wake_bytes: None,
                latency_us: None,
            });
            offset += 4;
        }

        let mut resources = Vec::with_capacity(resource_count);
        for _ in 0..resource_count {
            resources.push(ResourceClaim {
                device_class: data[offset],
                access_mode: data[offset + 1],
                instance: data[offset + 2],
                // The binary manifest does not carry the selector.
                selector: ClaimSelector::Default,
                active_when_params: Vec::new(),
                optional: data[offset + 3] == fluxor_abi::wire::fmod::claim::OPTIONAL,
                variants: Vec::new(),
                when: Vec::new(),
                claim: data[offset + 3],
            });
            offset += 4;
        }

        let mut dependencies = Vec::with_capacity(dependency_count);
        for _ in 0..dependency_count {
            let name_hash = u32::from_le_bytes([
                data[offset],
                data[offset + 1],
                data[offset + 2],
                data[offset + 3],
            ]);
            let min_version = u16::from_le_bytes([data[offset + 4], data[offset + 5]]);
            dependencies.push(Dependency {
                name_hash,
                min_version,
            });
            offset += 8;
        }

        // Port-capacity section (flag bit 5), in port-record order.
        if has_port_capacity {
            for port in ports.iter_mut() {
                port.buffer_size = u32::from_le_bytes([
                    data[offset],
                    data[offset + 1],
                    data[offset + 2],
                    data[offset + 3],
                ]);
                port.max_record = u32::from_le_bytes([
                    data[offset + 4],
                    data[offset + 5],
                    data[offset + 6],
                    data[offset + 7],
                ]);
                offset += 8;
            }
        }

        // Stack, arena and provided contracts, always present.
        let stack_bytes_64 = u16::from_le_bytes([data[offset], data[offset + 1]]);
        offset += 2;
        let arena_bytes = u32::from_le_bytes([
            data[offset],
            data[offset + 1],
            data[offset + 2],
            data[offset + 3],
        ]);
        offset += 4;
        let lanes = (data[offset] != 0).then(|| LanesDecl {
            param: String::new(),
            tag: data[offset],
            default: data[offset + 1],
        });
        offset += fluxor_abi::wire::fmod::LANES_BLOCK_SIZE;
        let provider_contracts = (0..provides_count)
            .map(|i| u16::from_le_bytes([data[offset + 2 * i], data[offset + 2 * i + 1]]))
            .collect();
        offset += provides_count * 2;

        let integrity_hash = if has_integrity {
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&data[offset..offset + 32]);
            offset += 32;
            Some(hash)
        } else {
            None
        };

        let (signature, signer_fp) = if has_signature {
            let mut sig = [0u8; 64];
            sig.copy_from_slice(&data[offset..offset + 64]);
            offset += 64;
            let mut fp = [0u8; 32];
            fp.copy_from_slice(&data[offset..offset + 32]);
            offset += 32;
            (Some(sig), Some(fp))
        } else {
            (None, None)
        };

        let abi_surface = if has_abi_surface {
            let mut d = [0u8; 32];
            d.copy_from_slice(&data[offset..offset + 32]);
            Some(d)
        } else {
            None
        };

        Ok(Manifest {
            module_version,
            // Resolved at pack time: an artifact carries the grant set its
            // build holds, never the declaration it came from.
            scoped_grants: Vec::new(),
            conditions,
            hardware_targets,
            state_bytes_64,
            stack_bytes_64,
            arena_bytes,
            provider_contracts,
            lanes,
            workload_scope: flags & fluxor_abi::wire::fmod::FLAG_WORKLOAD_SCOPE != 0,
            workload_instantiable: data[MANIFEST_PROVIDES_AT]
                & fluxor_abi::wire::fmod::PROVIDES_WORKLOAD_INSTANTIABLE
                != 0,
            facts: ModuleFacts::default(), // header flag bits, not manifest bytes
            ports,
            resources,
            grants,
            dependencies,
            integrity_hash,
            abi_surface,
            signature,
            signer_fp,
            commands: CommandVocabulary::default(),
            provides: Vec::new(), // not serialized in binary format
            capability_facts: std::collections::BTreeMap::new(), // not serialized
            capability_fact_params: std::collections::BTreeMap::new(), // not serialized
            capabilities: Vec::new(), // not serialized in binary format
            observability: Observability::default(), // not serialized in binary format
            host_provider: None,
            variants: Vec::new(), // toml-only, not serialized
            selected_variant: None,
            capacities: std::collections::BTreeMap::new(), // toml-only, not serialized
            heap_from_params: None,                        // toml-only, not serialized
            demand_from_params: Vec::new(),
            heap_per_demand: None,
            heap_per_param: None,
            heap_when_wired: Vec::new(),
            interrupt_safe,
            // Author attestation, TOML-only: a binary-loaded manifest makes
            // no claim, so `fault_policy: restart` is refused (fail-closed).
            resume_after_fault: false,
            pre_pass,
            // `requires` is a TOML-only field — modules carry their
            // binary manifest stripped of the requires block (it's a
            // build-time concern, not a runtime one). Round-tripping
            // through the binary loses it; that's intentional.
            requires: TomlRequires::default(),
            requires_when: Vec::new(), // toml-only, not serialized
            wasm_opt_level: None,      // toml-only, not serialized
            opt_level: None,           // toml-only, not serialized
            params: Vec::new(),        // toml-only, not serialized
            asset_params: Vec::new(),  // toml-only, not serialized
            asset_list_params: Vec::new(),
            required_params: Vec::new(),
            // timer_class is a TOML-only build-time concern (drives the config
            // validator's adaptive-tick gate); not serialized into the binary, so
            // a binary-loaded manifest is Unattested (fail-closed) by default.
            timer_class: TimerClass::Unattested,
            // The wake declaration rides the module's graph record, written
            // from the TOML at compose time.
            wake: ModuleWake::default(),
            // Hold and wake facts ride the graph record and the power
            // report, both written from the TOML.
            power: ModulePower::default(),
            // Presence is a compose-time fact, TOML-only.
            presence: fluxor_contracts::policy::Presence::Any,
            // Timing facts are compose-time evidence, TOML-only: a
            // binary-loaded manifest claims no envelope.
            execution: None,
        })
    }

    /// Display manifest contents for info/debug output.
    pub fn display(&self) -> String {
        let (major, minor, patch) = decode_semver(self.module_version);
        let mut lines = vec![
            format!("  version: {}.{}.{}", major, minor, patch),
            format!("  hardware_targets: 0x{:04x}", self.hardware_targets),
            match self.grant_set() {
                Ok(g) => format!("  grants: [{}]", grant_names(g).join(", ")),
                Err(e) => format!("  grants: <error: {e}>"),
            },
        ];
        if self.state_bytes_64 > 0 {
            lines.push(format!(
                "  state: {} bytes ({} × 64 B)",
                self.state_bytes_64 as usize * 64,
                self.state_bytes_64
            ));
        }
        if self.stack_bytes_64 > 0 {
            lines.push(format!(
                "  stack: {} bytes ({} × 64 B)",
                self.stack_bytes_64 as usize * 64,
                self.stack_bytes_64
            ));
        }
        if self.arena_bytes > 0 {
            lines.push(format!("  arena: {} bytes", self.arena_bytes));
        }
        if !self.ports.is_empty() {
            lines.push("  ports:".into());
            for p in &self.ports {
                let req = if p.flags & 0x01 != 0 {
                    " (required)"
                } else {
                    ""
                };
                let name_str = p.name.as_deref().unwrap_or("-");
                lines.push(format!(
                    "    {}[{}] {} ({}){}",
                    direction_to_str(p.direction),
                    p.index,
                    name_str,
                    content_type_to_str(p.content_type),
                    req,
                ));
            }
        }
        if !self.resources.is_empty() {
            lines.push("  resources:".into());
            for r in &self.resources {
                if r.instance != 0xFF {
                    lines.push(format!(
                        "    {}[{}] ({})",
                        contract_name_to_str(r.device_class),
                        r.instance,
                        access_mode_to_str(r.access_mode),
                    ));
                } else {
                    lines.push(format!(
                        "    {} ({})",
                        contract_name_to_str(r.device_class),
                        access_mode_to_str(r.access_mode),
                    ));
                }
            }
        }
        if !self.dependencies.is_empty() {
            lines.push("  dependencies:".into());
            for d in &self.dependencies {
                let (maj, min, pat) = decode_semver(d.min_version);
                lines.push(format!(
                    "    hash=0x{:08x} min={}.{}.{}",
                    d.name_hash, maj, min, pat,
                ));
            }
        }
        if !self.commands.accepts.is_empty() || !self.commands.emits.is_empty() {
            lines.push("  commands:".into());
            if !self.commands.accepts.is_empty() {
                lines.push(format!(
                    "    accepts: [{}]",
                    self.commands.accepts.join(", ")
                ));
            }
            if !self.commands.emits.is_empty() {
                lines.push(format!("    emits: [{}]", self.commands.emits.join(", ")));
            }
        }
        if let Some(hash) = &self.integrity_hash {
            let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
            lines.push(format!("  integrity: sha256:{hex}"));
        }
        lines.join("\n")
    }
}

/// Compute SHA-256 integrity hash over code and data sections.
pub fn compute_integrity(code: &[u8], data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(code);
    hasher.update(data);
    let result = hasher.finalize();
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&result);
    hash
}

// ── TOML deserialization structs ────────────────────────────────────────────

// deny_unknown_fields: a typo'd key in a [[variant]] row (`omit_port`,
// `feature`) silently ignored would ship a variant with the wrong port
// surface or feature set — reject loudly instead.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlVariant {
    name: String,
    /// `Option` so a FORGOTTEN `features` key stays an error while an
    /// explicit `features = []` declares a legitimate base-surface-only
    /// variant (e.g. `otel-min`: the fxtl path with no OTLP encoder).
    features: Option<Vec<String>>,
    #[serde(default)]
    default: bool,
    /// The targets this variant is built for, a part of the module's; the
    /// module's where the key is left out.
    hardware_targets: Option<Vec<String>>,
    #[serde(default)]
    omit_ports: Vec<String>,
    #[serde(default)]
    omit_capabilities: Vec<String>,
    /// `[variant.capacities]`: module-scope capacities this feature set
    /// changes, in the module-scope form.
    capacities: Option<std::collections::BTreeMap<String, TomlCapacity>>,
    /// `[variant.ports.<name>]`: what this feature set changes on a port.
    ports: Option<std::collections::BTreeMap<String, TomlVariantPort>>,
}

/// `[variant.ports.<name>]`: the one thing a variant changes on a port it
/// keeps is its facts; a port it lacks is in `omit_ports`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlVariantPort {
    /// `[variant.ports.<name>.facts]`, in `[ports.facts]` form.
    facts: Option<std::collections::BTreeMap<String, toml::Value>>,
}

#[derive(Deserialize, Default)]
struct TomlObservability {
    #[serde(default)]
    metrics: Vec<String>,
    #[serde(default)]
    spans: Vec<String>,
    exempt: Option<String>,
    /// `[[observability.instrument]]` metadata rows.
    instrument: Option<Vec<TomlInstrument>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlInstrument {
    name: String,
    kind: String,
    #[serde(default)]
    bounds_us: Vec<u64>,
    /// `[[observability.instrument.dimension]]` rows, composite-index order.
    dimension: Option<Vec<TomlDimension>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlDimension {
    key: String,
    kind: String,
    /// `kind = "numeric"`: values are 0..max.
    max: Option<u32>,
    /// `kind = "enum"`: the declared value set, index = declared position.
    values: Option<Vec<String>>,
}

/// `cadence_ms = { earliest = N, latest = M }`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlCadence {
    earliest: u64,
    latest: u64,
}

#[derive(Deserialize)]
struct TomlManifest {
    version: String,
    hardware_targets: Option<Vec<String>>,
    state_bytes_64: Option<u32>,
    ports: Option<Vec<TomlPort>>,
    resources: Option<Vec<TomlResource>>,
    /// Top-level `grants = ["monitor", "timer.discipline", …]`: what the
    /// module may call beyond the contracts its `[[resources]]` claim.
    grants: Option<Vec<GrantEntry>>,
    dependencies: Option<Vec<TomlDependency>>,
    commands: Option<TomlCommands>,
    provides: Option<Vec<String>>,
    /// Registry contracts the module serves through `module_provider_dispatch`.
    provider_contracts: Option<Vec<String>>,
    /// Whom those providers serve: `"owner"` (default) or `"workloads"`.
    provider_scope: Option<String>,
    /// The node vouches for the module serving inside a workload.
    workload_instantiable: Option<bool>,
    /// `[lanes]`: the workload lanes the module serves.
    lanes: Option<TomlLanes>,
    /// Header facts (`ModuleFacts`).
    mailbox_safe: Option<bool>,
    in_place_writer: Option<bool>,
    deferred_ready: Option<bool>,
    observes_owner_release: Option<bool>,
    samples_pool: Option<bool>,
    /// Role/surface capability strings. Whitelisted by
    /// `CAPABILITY_NAMES`; validated and canonicalized at parse time.
    capabilities: Option<Vec<String>>,
    /// `[observability]` table — instrument names this module emits.
    observability: Option<TomlObservability>,
    /// Refused: a module's implementation kind is `[host_provider]` or code.
    builtin: Option<toml::Value>,
    /// `[host_provider]`: served by a host provider process.
    host_provider: Option<HostProvider>,
    /// `[[variant]]` feature-set variants.
    variant: Option<Vec<TomlVariant>>,
    /// `[capacities]` table — module-scope capacity declarations, each a
    /// flat number or a per-silicon table exactly like a port's
    /// `buffer_size`. Use it for a bound the module compiles in AND the
    /// build tooling has to respect, so the two can't drift.
    capacities: Option<std::collections::BTreeMap<String, TomlCapacity>>,
    /// `[capability_facts."<capability>"]` tables — the terms on which this
    /// module offers a capability it declares (`ack`, `ordering`,
    /// `max_payload`, …). Schema and admitted values live in
    /// `fluxor_contracts::vocabulary::CAPABILITY_FACTS`.
    /// Values are read as raw TOML so a numeric fact may be written
    /// naturally (`max_payload = 4096`) or as a string (`"4096"`); both
    /// normalise to the same stored form. A value may instead be a
    /// per-target table (`max_payload = { default = 4096, rp2040 = 512 }`),
    /// resolved for the silicon being loaded.
    capability_facts:
        Option<std::collections::BTreeMap<String, std::collections::BTreeMap<String, toml::Value>>>,
    /// Author attests interrupt-safety. Required for `timer`/`irq`
    /// admission. See `Manifest::interrupt_safe` for the contract.
    #[serde(default)]
    interrupt_safe: bool,
    /// Author attests the module can resume after an arbitrary fault.
    /// Required for `fault_policy: restart`. See
    /// `Manifest::resume_after_fault` for the contract.
    #[serde(default)]
    resume_after_fault: bool,
    /// Author opts the module into its domain's pre-pass.
    /// See `Manifest::pre_pass` for the contract.
    #[serde(default)]
    pre_pass: bool,
    /// Superseded keys, refused by name so a manifest that still spells
    /// them fails instead of silently dropping the attestation.
    isr_safe: Option<toml::Value>,
    pre_tick_drain: Option<toml::Value>,
    step_period_ticks: Option<toml::Value>,
    /// Hardware-feature requirements. Validated at config time
    /// against the resolved target's capability matrix. A module that
    /// declares `requires.fpu = true` is rejected from a target without
    /// FPU support (RP2040). Default-all-false means "no specific
    /// requirements," which satisfies every silicon.
    #[serde(default)]
    requires: TomlRequires,
    /// `[[requires_when]]` — a target-provided capability this module needs
    /// only under one of its own parameter values. See `RequiresWhen`.
    requires_when: Option<Vec<TomlRequiresWhen>>,
    /// `[[params]]` declarations — host-provider modules only. PIC modules
    /// embed schema in their .fmod and these are ignored.
    params: Option<Vec<TomlParam>>,
    /// `timer_class = "agnostic"|"wall_clock"|"tick_counted"|"guaranteed"` —
    /// how the module's timekeeping relates to the scheduler tick. Absent ⇒
    /// `Unattested` (fail-closed on adaptive cadence). See `TimerClass`.
    timer_class: Option<String>,
    /// `steps = "on_demand" | "every_pass"`; see [`ModuleWake::every_pass`].
    steps: Option<String>,
    /// `cadence_ms = { earliest = N, latest = M }`; see [`Cadence::Window`].
    cadence_ms: Option<TomlCadence>,
    /// `cadence_param = "<param>"`; see [`Cadence::Param`].
    cadence_param: Option<String>,
    /// `holds = "instance" | "dynamic"`; see [`ModulePower::holds`].
    holds: Option<String>,
    /// `reinit = true`; see [`ModulePower::reinit`].
    reinit: Option<bool>,
    /// `wakes = ["<class>", { class = "<class>", latency_us = N }]`; see
    /// [`ModulePower::wakes`].
    wakes: Option<Vec<toml::Value>>,
    /// `clock = "fixed" | { min_hz = N }`; see [`ModulePower::clock`].
    clock: Option<toml::Value>,
    /// `presence = "continuous"`; see [`Manifest::presence`].
    presence: Option<String>,
    /// `[build]` table — per-module build knobs.
    build: Option<TomlBuild>,
    /// `[execution]` table — step / dispatch cost facts and their profile.
    /// See `ExecutionEnvelope`.
    execution: Option<TomlExecution>,
    /// `[publish]` table — distribution decisions about this module.
    publish: Option<TomlPublish>,
}

/// A manifest's `steps`, `cadence_ms` and `cadence_param`, checked: a window
/// whose earliest is past its latest or whose latest is 0, a window and a
/// param together, or either beside `steps = "every_pass"`, is refused. That
/// a `cadence_param` names a u32 param is checked against the module's
/// schema: here for a host-provider module, at compose time for the rest.
fn module_wake(
    steps: Option<&str>,
    cadence_ms: Option<&TomlCadence>,
    cadence_param: Option<&str>,
) -> Result<ModuleWake> {
    let every_pass = match steps {
        None | Some("on_demand") => false,
        Some("every_pass") => true,
        Some(other) => {
            return Err(Error::Module(format!(
                "manifest steps = \"{other}\" is not a stepping mode: \"on_demand\" (the \
                 default: stepped when something it waits on changes) or \"every_pass\""
            )))
        }
    };
    let cadence = match (cadence_ms, cadence_param) {
        (Some(_), Some(_)) => {
            return Err(Error::Module(
                "manifest declares both `cadence_ms` and `cadence_param`: a module has one \
                 static window"
                    .to_string(),
            ))
        }
        (Some(c), None) => {
            let fit = |v: u64, key: &str| {
                u32::try_from(v).map_err(|_| {
                    Error::Module(format!(
                        "manifest cadence_ms.{key} = {v} does not fit a u32"
                    ))
                })
            };
            let (earliest_ms, latest_ms) = (fit(c.earliest, "earliest")?, fit(c.latest, "latest")?);
            if latest_ms == 0 || earliest_ms > latest_ms {
                return Err(Error::Module(format!(
                    "manifest cadence_ms = {{ earliest = {earliest_ms}, latest = {latest_ms} }}: \
                     the window is due at `earliest` and stepped by `latest`, so latest is \
                     above 0 and no earlier than earliest"
                )));
            }
            Some(Cadence::Window {
                earliest_ms,
                latest_ms,
            })
        }
        (None, Some("")) => {
            return Err(Error::Module(
                "manifest cadence_param names no param".to_string(),
            ))
        }
        (None, Some(p)) => Some(Cadence::Param(p.to_string())),
        (None, None) => None,
    };
    if every_pass && cadence.is_some() {
        return Err(Error::Module(
            "manifest declares `steps = \"every_pass\"` and a cadence: a module stepped every \
             pass has no window"
                .to_string(),
        ));
    }
    Ok(ModuleWake {
        every_pass,
        cadence,
    })
}

/// A manifest's `holds`, `reinit`, `wakes` and `clock`, checked: a hold mode
/// other than instance or dynamic, `reinit` without dynamic holds, a wake
/// class that is not a class name or is declared twice, a latency of 0, or
/// a clock that is neither `"fixed"` nor `{ min_hz = N }` with N above 0, is
/// refused.
fn module_power(
    holds: Option<&str>,
    reinit: Option<bool>,
    wakes: Option<&[toml::Value]>,
    clock: Option<&toml::Value>,
) -> Result<ModulePower> {
    use fluxor_contracts::power::point::ClockNeed;
    let clock_refused = || {
        Error::Module(
            "manifest clock is \"fixed\" (its hardware cannot follow a change of core clock) \
             or { min_hz = N } (any core clock of at least N Hz, N above 0)"
                .to_string(),
        )
    };
    let clock = match clock {
        None => None,
        Some(toml::Value::String(s)) if s == "fixed" => Some(ClockNeed::FIXED),
        Some(toml::Value::Table(t)) => {
            if t.keys().any(|k| k != "min_hz") {
                return Err(clock_refused());
            }
            let hz = t
                .get("min_hz")
                .and_then(toml::Value::as_integer)
                .and_then(|n| u32::try_from(n).ok())
                .filter(|&n| n > 0 && n != fluxor_contracts::graph::CLOCK_FIXED)
                .ok_or_else(clock_refused)?;
            Some(ClockNeed::at_least(hz))
        }
        Some(_) => return Err(clock_refused()),
    };
    let holds = match holds {
        None | Some("instance") => Holds::Instance,
        Some("dynamic") => Holds::Dynamic,
        Some(other) => {
            return Err(Error::Module(format!(
                "manifest holds = \"{other}\" is not a hold mode: \"instance\" (the default: a \
                 handle's islands are held from its open to its close) or \"dynamic\" (held \
                 only around use, by dev_power_hold)"
            )))
        }
    };
    let reinit = reinit.unwrap_or(false);
    if reinit && holds != Holds::Dynamic {
        return Err(Error::Module(
            "manifest reinit = true needs holds = \"dynamic\": a module that holds its \
             handles' islands from open to close never loses one"
                .to_string(),
        ));
    }
    let class_ok = |c: &str| {
        !c.is_empty()
            && c.split('.').all(|p| {
                !p.is_empty()
                    && p.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            })
    };
    let mut out: Vec<WakeSource> = Vec::new();
    for v in wakes.unwrap_or_default() {
        let (class, latency_us) = match v {
            toml::Value::String(c) => (c.clone(), None),
            toml::Value::Table(t) => {
                for k in t.keys() {
                    if k != "class" && k != "latency_us" {
                        return Err(Error::Module(format!(
                            "manifest wakes: `{k}` is not a key of a wake source (class, \
                             latency_us)"
                        )));
                    }
                }
                let class = t
                    .get("class")
                    .and_then(toml::Value::as_str)
                    .ok_or_else(|| {
                        Error::Module("manifest wakes: a wake source names its `class`".into())
                    })?
                    .to_string();
                let latency = match t.get("latency_us") {
                    None => None,
                    Some(l) => Some(
                        l.as_integer()
                            .and_then(|n| u32::try_from(n).ok())
                            .filter(|&n| n > 0)
                            .ok_or_else(|| {
                                Error::Module(format!(
                                    "manifest wakes `{class}` latency_us is a whole number of \
                                     microseconds above 0"
                                ))
                            })?,
                    ),
                };
                (class, latency)
            }
            _ => {
                return Err(Error::Module(
                    "manifest wakes is a list of block classes, each a name or \
                     { class, latency_us }"
                        .to_string(),
                ))
            }
        };
        if !class_ok(&class) {
            return Err(Error::Module(format!(
                "manifest wakes: `{class}` is not a block class (lowercase names joined by `.`)"
            )));
        }
        if out.iter().any(|w| w.class == class) {
            return Err(Error::Module(format!(
                "manifest wakes: `{class}` is declared twice"
            )));
        }
        out.push(WakeSource { class, latency_us });
    }
    Ok(ModulePower {
        holds,
        reinit,
        wakes: out,
        clock,
    })
}

/// A module's `[publish] withheld` reason, read from `path` without resolving
/// the rest of the manifest. Publication decisions are made for every shelf at
/// once, so they must not depend on a manifest specialised for one silicon —
/// a per-target capacity with no default would otherwise make the question
/// unanswerable.
pub fn publish_withheld(path: &Path) -> Result<Option<String>> {
    #[derive(Deserialize)]
    struct Only {
        publish: Option<TomlPublish>,
    }
    let text = std::fs::read_to_string(path)?;
    let only: Only =
        toml::from_str(&text).map_err(|e| Error::Module(format!("{}: {e}", path.display())))?;
    match only.publish {
        None => Ok(None),
        Some(p) if p.withheld.trim().is_empty() => Err(Error::Module(format!(
            "{}: [publish] withheld must state why the module is withheld; an empty \
             reason gives nobody the means to lift it.",
            path.display()
        ))),
        Some(p) => Ok(Some(p.withheld)),
    }
}

/// `[publish]` manifest table.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlPublish {
    /// Why this module is kept out of `fluxor publish`. Required when the
    /// table is present: a withholding nobody can explain is one nobody can
    /// lift.
    withheld: String,
}

/// `[execution]` manifest table as written. Every field is optional at the
/// TOML layer so the validator, not serde, names what is missing.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlExecution {
    max_step_us: Option<u64>,
    max_dispatch_us: Option<u64>,
    profile: Option<String>,
    evidence: Option<String>,
}

impl TomlExecution {
    /// Check the block against its contract and the step budget of every
    /// silicon the module targets (`target_facts::TargetFacts::step_budget_us`).
    fn validate(self, hardware_targets: &[String]) -> Result<ExecutionEnvelope> {
        let err = |msg: String| Error::Module(format!("manifest [execution]: {msg}"));
        let positive = |name: &str, v: Option<u64>| -> Result<u32> {
            match v {
                None => Err(err(format!("required field `{name}` missing"))),
                Some(0) => Err(err(format!(
                    "`{name}` must be greater than 0 — a zero-cost step is not a fact"
                ))),
                Some(n) => {
                    u32::try_from(n).map_err(|_| err(format!("`{name}` = {n} does not fit a u32")))
                }
            }
        };
        let max_step_us = positive("max_step_us", self.max_step_us)?;
        let max_dispatch_us = positive("max_dispatch_us", self.max_dispatch_us)?;
        let profile = match self.profile.as_deref() {
            None => return Err(err("required field `profile` missing".into())),
            Some(p) => ExecutionProfile::from_str_opt(p).ok_or_else(|| {
                err(format!(
                    "profile=\"{p}\" is invalid; expected one of {}",
                    ExecutionProfile::NAMES.join(" | ")
                ))
            })?,
        };
        let evidence = self.evidence.filter(|e| !e.trim().is_empty());
        if profile == ExecutionProfile::AnalyticalBound && evidence.is_none() {
            return Err(err(
                "profile = \"analytical_bound\" requires `evidence` naming the reviewed \
                 derivation; a bound nobody can audit is a measurement, so declare \
                 `measured_envelope` instead"
                    .into(),
            ));
        }
        let runtimes: Vec<&str> = hardware_targets
            .iter()
            .flat_map(|t| crate::runtime_abi::token_runtimes(t))
            .map(|r| r.id)
            .collect();
        for runtime in runtimes {
            let budget = crate::target_facts::TargetFacts::for_runtime(runtime).step_budget_us;
            if max_step_us > budget {
                return Err(err(format!(
                    "max_step_us = {max_step_us} exceeds the {budget} us step budget of \
                     runtime `{runtime}`; a step that cannot fit one scheduler pass there \
                     has no envelope on that runtime"
                )));
            }
        }
        Ok(ExecutionEnvelope {
            max_step_us,
            max_dispatch_us,
            profile,
            evidence,
        })
    }
}

/// `[build]` manifest table: per-module build configuration.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct TomlBuild {
    /// rustc `opt-level` for the wasm target (`"0"`–`"3"`, `"s"`,
    /// `"z"`). Absent keeps the build default.
    wasm_opt_level: Option<String>,
    /// rustc `opt-level` for a native target. Absent keeps the default.
    opt_level: Option<String>,
    /// wasm features the module compiles with (`-C target-feature=+…`),
    /// from [`WASM_TARGET_FEATURES`]. Absent compiles for the baseline.
    wasm_target_features: Option<Vec<String>>,
}

/// The wasm features a module may compile with: each is a standardised
/// proposal every browser the wasm runtime targets ships, so a module that
/// names one still loads wherever the kernel does.
pub const WASM_TARGET_FEATURES: [&str; 7] = [
    "bulk-memory",
    "extended-const",
    "multivalue",
    "nontrapping-fptoint",
    "reference-types",
    "sign-ext",
    "simd128",
];

/// Validate a `[build] wasm_target_features` list. Shared by the manifest
/// parse and module-build discovery, like [`validate_wasm_opt_level`].
pub fn validate_wasm_target_features(features: &[String]) -> Result<()> {
    for f in features {
        if !WASM_TARGET_FEATURES.contains(&f.as_str()) {
            return Err(Error::Module(format!(
                "invalid [build] wasm_target_features entry '{f}' — expected any of {}",
                WASM_TARGET_FEATURES.join(", ")
            )));
        }
    }
    Ok(())
}

/// The accepted `wasm_opt_level` values — rustc's `opt-level` set.
pub const WASM_OPT_LEVELS: [&str; 6] = ["0", "1", "2", "3", "s", "z"];

/// Validate a `[build] wasm_opt_level` value against rustc's
/// `opt-level` set. Shared by the manifest parse and module-build
/// discovery so both reject a typo with the same message.
pub fn validate_wasm_opt_level(level: &str) -> Result<()> {
    if WASM_OPT_LEVELS.contains(&level) {
        return Ok(());
    }
    Err(Error::Module(format!(
        "invalid [build] wasm_opt_level '{level}' — expected one of {}",
        WASM_OPT_LEVELS.join(", ")
    )))
}

/// Hardware-feature requirements declared by a module in its
/// One `[[requires_when]]` entry as written in TOML.
#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
struct TomlRequiresWhen {
    capability: String,
    /// `when = { param = "value", other = ["a", "b"] }` — every parameter
    /// must match one of its listed values.
    #[serde(default)]
    when: std::collections::BTreeMap<String, TomlWhenValues>,
    /// `active_when_params = ["roots"]` — one of these params is set
    /// non-empty.
    #[serde(default)]
    active_when_params: Option<Vec<String>>,
    /// `fact = { clock = "core" }` — the values of the capability's facts
    /// the module can work with; see [`RequiresWhen::facts`].
    #[serde(default)]
    fact: std::collections::BTreeMap<String, TomlWhenValues>,
}

/// A `when` value: one admitted value or a list of them.
#[derive(Deserialize, Clone, Debug)]
#[serde(untagged)]
enum TomlWhenValues {
    One(String),
    Any(Vec<String>),
}

/// A conditional requirement on a TARGET-provided capability
/// (`vocabulary::TARGET_CAPABILITIES`): when every condition in `when`
/// holds for this module instance, the target must provide `capability`.
///
/// This is how a module binds a POSTURE to a platform fact. `tls` checks
/// certificate lifetimes against the kernel's trusted clock only when it
/// validates a chain (`peer_auth` is a CA profile) under `clock_policy =
/// require`, and then fails closed without one; on a target with no clock
/// the honest configuration is `unchecked`, and the wrong one should be
/// refused at compose rather than at the first handshake. A static
/// `[requires]` cannot say that: the same module on the same target is
/// fine as a plain server, or under the other clock value.
///
/// Each condition is a parameter and the values that satisfy it — enum
/// names or numbers, compared against the resolved value, with the schema
/// default standing in when the graph does not set the parameter. All
/// conditions must hold. TOML-only, never serialized — like `[requires]`,
/// a compose-time concern.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequiresWhen {
    pub capability: String,
    /// `(param, admitted values)`, ordered by parameter name — a TOML
    /// inline table has no declaration order worth preserving.
    pub when: Vec<(String, Vec<String>)>,
    /// Params one of which the instance sets non-empty
    /// (`active_when_params`); empty, no such condition. With `when`, both
    /// hold.
    pub active_when_params: Vec<String>,
    /// `(fact, accepted values)` of the capability, ordered by fact name:
    /// the target must provide the capability with each fact at one of the
    /// values (`counter.cycles` with `clock = "core"`). Empty when the
    /// capability's presence is all the module needs.
    pub facts: Vec<(String, Vec<String>)>,
}

/// `[requires]` TOML section. Used by `check_target_capabilities` to
/// reject the module at config time if the resolved target lacks
/// the requested capability — catches a class of "module pulls in
/// soft-float on a target without FPU and silently runs 100× slower"
/// bugs before they ship.
#[derive(Deserialize, Default, Clone, Copy, Debug)]
#[serde(default)]
pub struct TomlRequires {
    /// Hardware floating-point unit. Modules using `f32`/`f64` math
    /// on a target without FPU fall back to soft-float helpers in
    /// `compiler-builtins`, which are 50–100× slower than scalar
    /// integer ops. Declare `requires.fpu = true` to be rejected
    /// from such targets at build time.
    pub fpu: bool,
    /// Advanced SIMD (NEON on aarch64). Modules that use
    /// `core::arch::aarch64` intrinsics must declare this; the build
    /// then rejects placement on Cortex-M / WASM targets where the
    /// intrinsics simply don't exist (link error or panic at runtime).
    pub neon: bool,
    /// Memory-management unit with page-table isolation. Modules that
    /// rely on it declare this; the build rejects placement on Cortex-M / Cortex-A targets without
    /// an MMU (RP2350 has an MPU but not an MMU).
    pub mmu: bool,
}

/// Target hardware-capability matrix used by
/// `check_target_capabilities`. Constructed from a target's silicon
/// id; tracks the three boolean caps that modules can demand. Built
/// here rather than read from `TargetDescriptor` to keep this lint
/// portable across the tools crate's internal types (avoids a
/// circular dependency in tools/src/config.rs).
#[derive(Clone, Copy, Debug)]
pub struct TargetCapabilities {
    pub fpu: bool,
    pub neon: bool,
    pub mmu: bool,
}

impl TargetCapabilities {
    /// Resolve capabilities for a silicon or host id. Conservative —
    /// unknown names return all-false so a manifest's `requires.fpu =
    /// true` will reject placement until the name is added here.
    ///
    /// Board names must be resolved to silicon through the `targets/`
    /// registry BEFORE this call (`TargetDescriptor::runtime()`);
    /// this table deliberately carries no board rows.
    pub fn for_runtime(name: &str) -> Self {
        // Silicon and host tokens only — board names resolve through the
        // `targets/` registry BEFORE reaching this table (callers pass
        // `TargetDescriptor::runtime()`). No alias rows: the
        // registry is the single board→silicon mapping.
        match name {
            // A process host: always all-yes (running on the dev machine).
            n if crate::target::is_process_runtime(n) => Self {
                fpu: true,
                neon: true,
                mmu: true,
            },
            // Cortex-M0+, no FPU, no SIMD, no MMU.
            "rp2040" => Self {
                fpu: false,
                neon: false,
                mmu: false,
            },
            // Cortex-M33 with FPv5-SP single-precision FPU, no SIMD,
            // MPU but not MMU.
            "rp2350" => Self {
                fpu: true,
                neon: false,
                mmu: false,
            },
            // Cortex-A76 quad-core, full FP/NEON, full MMU.
            "bcm2712" => Self {
                fpu: true,
                neon: true,
                mmu: true,
            },
            // WASM: no NEON in the portable target; FPU yes via
            // wasm-mvp; no MMU (linear memory only).
            "wasm" => Self {
                fpu: true,
                neon: false,
                mmu: false,
            },
            // Unknown — fail closed.
            _ => Self {
                fpu: false,
                neon: false,
                mmu: false,
            },
        }
    }
}

/// Confirm that the module's declared hardware-feature
/// requirements are satisfied by the target's capabilities. Returns
/// `Ok(())` if compatible, `Err` listing every mismatched capability
/// otherwise.
///
/// Designed to be called from the config-validation path against the
/// resolved per-module target after `parse_modules_from_config`. The
/// resulting error message is operator-facing (cites the runtime and
/// the missing caps).
pub fn check_target_capabilities(manifest_requires: TomlRequires, runtime: &str) -> Result<()> {
    let caps = TargetCapabilities::for_runtime(runtime);
    let mut missing: Vec<&str> = Vec::new();
    if manifest_requires.fpu && !caps.fpu {
        missing.push("fpu");
    }
    if manifest_requires.neon && !caps.neon {
        missing.push("neon");
    }
    if manifest_requires.mmu && !caps.mmu {
        missing.push("mmu");
    }
    if missing.is_empty() {
        Ok(())
    } else {
        Err(Error::Module(format!(
            "module's `[requires]` declares {} but runtime `{}` does not provide them. \
             Either place this module on a target with those caps, or drop the requirement \
             if the module does not need it.",
            missing.join(", "),
            runtime,
        )))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlParam {
    name: String,
    /// `tag = N` — the permanent TLV tag for this parameter. Required on
    /// every host-provider entry; see `ManifestParam::tag`.
    tag: Option<u8>,
    /// One of: u8, u16, u32, str, enum. Stated by a host-provider module; a PIC
    /// module's entry carries none (its schema is `define_params!`'s).
    #[serde(rename = "type")]
    ptype: Option<String>,
    /// TOML may parse the default as int, string, or enum-name; capture
    /// raw and resolve in `Manifest::from_toml`.
    default: Option<toml::Value>,
    /// Required for `type = "enum"`: list of legal value names. Each maps
    /// to its index (0..len-1) on the wire.
    values: Option<Vec<String>>,
    /// Inclusive `[min, max]` of a numeric param's value.
    range: Option<[u32; 2]>,
    /// Inclusive upper bound: a numeric param's value, a `str`'s bytes.
    max: Option<u32>,
    /// `required = true` makes YAML omission a build error. Implies no
    /// safe default exists for this param — falling back would
    /// silently misconfigure the graph.
    #[serde(default)]
    required: bool,
    /// `asset = true`: the module opens this string param's value as an
    /// asset (`fluxor_rt::asset::open`), so a graph may give it
    /// `${asset:<name>}`. `asset = "list"`: the module reads the value as
    /// assets joined by `,` (`fluxor_rt::asset::each`), so a graph may give
    /// it a list asset as well. See [`Manifest::asset_params`].
    #[serde(default)]
    asset: AssetMark,
}

/// A `[[params]]` entry's `asset` mark.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum AssetMark {
    /// Absent, or `asset = false`.
    #[default]
    None,
    /// `asset = true`: one asset.
    One,
    /// `asset = "list"`: any number of assets, joined by `,`.
    List,
}

impl AssetMark {
    fn takes_asset(self) -> bool {
        self != AssetMark::None
    }
}

impl<'de> Deserialize<'de> for AssetMark {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Flag(bool),
            Word(String),
        }
        match Raw::deserialize(d)? {
            Raw::Flag(false) => Ok(AssetMark::None),
            Raw::Flag(true) => Ok(AssetMark::One),
            Raw::Word(w) if w == "list" => Ok(AssetMark::List),
            Raw::Word(w) => Err(serde::de::Error::custom(format!(
                "asset = \"{w}\": `asset` is true (one asset) or \"list\" (assets joined by `,`)"
            ))),
        }
    }
}

/// A capacity value in port TOML: either flat (`buffer_size = 4096`)
/// or per-target (`buffer_size = { default = 2048, aarch64 = 16384 }`),
/// resolved at pack time — the packer knows which module ABI it is
/// packing for. Keys are module ABI ids (`crate::runtime_abi::ABIS`) plus
/// `default`; unknown keys are rejected so a typo can't silently fall back
/// to `default`.
#[derive(Deserialize)]
#[serde(untagged)]
enum CapacityValue {
    Flat(u32),
    PerTarget(std::collections::BTreeMap<String, u32>),
}

/// One `[capacities]` entry: a capacity value, or (under the
/// `heap_from_params` key alone) the heap rule's table. The rule is tried
/// first: its fields are a closed set, so a per-target table never matches
/// it.
#[derive(Deserialize)]
#[serde(untagged)]
enum TomlCapacity {
    HeapRule(TomlHeapFromParams),
    DemandRule(TomlDemandFromParams),
    DemandRules(Vec<TomlDemandFromParams>),
    WiredRules(Vec<TomlHeapWhenWired>),
    HeapDemandRule(TomlHeapPerDemand),
    HeapParamRule(TomlHeapPerParam),
    Value(CapacityValue),
}

/// `demand_from_params = { pool = "...", tags = [...], split = ",", each = 1 }`,
/// or an array of them, one per pool.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlDemandFromParams {
    pool: String,
    /// Required; optional here so a rule without it is refused by name.
    tags: Option<Vec<u8>>,
    split: Option<String>,
    each: Option<u32>,
}

/// `heap_per_demand = { pool = "...", bytes_each = ... }`, `bytes_each`
/// flat or per-target.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlHeapPerDemand {
    pool: String,
    bytes_each: CapacityValue,
    base: Option<CapacityValue>,
}

/// `heap_per_param = { base = ..., params = [{ tag = ..., default = ...,
/// bytes_each = ... }, ...] }`, `base`, each `default` and each
/// `bytes_each` flat or per-target.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlHeapPerParam {
    params: Vec<TomlHeapParamTerm>,
    base: Option<CapacityValue>,
}

/// One `{ tag = ..., default = ..., bytes_each = ... }` of `heap_per_param`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlHeapParamTerm {
    tag: u8,
    default: CapacityValue,
    bytes_each: CapacityValue,
}

/// One `{ port = "...", bytes = ..., params = [...] }` of `heap_when_wired`:
/// `bytes` flat or per-target, `params` as `heap_per_param`'s terms.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlHeapWhenWired {
    port: String,
    bytes: CapacityValue,
    params: Option<Vec<TomlHeapParamTerm>>,
}

/// `heap_from_params = { tags = [...], base = ..., included = ... }`, each
/// number flat or per-target. Every field is optional here so a variant
/// can change one; module scope requires `tags` and `base`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlHeapFromParams {
    tags: Option<Vec<u8>>,
    base: Option<CapacityValue>,
    included: Option<CapacityValue>,
}

/// The `[capacities]` key that holds the heap rule.
const HEAP_FROM_PARAMS_KEY: &str = "heap_from_params";
/// The `[capacities]` key that holds the demand rule.
const DEMAND_FROM_PARAMS_KEY: &str = "demand_from_params";
/// The `[capacities]` key that holds the per-demand heap rule.
const HEAP_PER_DEMAND_KEY: &str = "heap_per_demand";
/// The `[capacities]` key of the per-param heap rule.
const HEAP_PER_PARAM_KEY: &str = "heap_per_param";
/// The `[capacities]` key that holds the wired-port heap rules.
const HEAP_WHEN_WIRED_KEY: &str = "heap_when_wired";
/// The `[capacities]` key of the module type's default instance heap cap:
/// the room an instance's heap may grow into above the declared arena
/// (`module_facts!`'s `arena:`), which stays its working set.
pub const HEAP_CAP_KEY: &str = "heap_cap";
/// The smallest heap the kernel can make: one block header and one minimum
/// allocation (`kernel::mem::heap`).
pub const MIN_HEAP_CAP_BYTES: u64 = 24;
/// The `[capacities]` key of a module provider's shortest caller deadline:
/// the least step deadline, in microseconds, under which a call to it (or
/// one of its own steps) can still do its dearest unit of paced work. 0, or
/// absent, sets none. Per module ABI: only a core that paces has one.
pub const MIN_CALLER_DEADLINE_KEY: &str = "min_caller_deadline_us";

/// What one `[capacities]` table resolves to: its plain capacities and the
/// rules it states (`demand_from_params` and `heap_per_demand` at module
/// scope only).
#[derive(Default)]
struct ResolvedCapacities {
    capacities: std::collections::BTreeMap<String, u32>,
    heap_rule: Option<HeapFromParamsOverride>,
    demand_rule: Vec<DemandFromParams>,
    heap_demand_rule: Option<HeapPerDemand>,
    heap_param_rule: Option<HeapPerParam>,
    /// `[variant.capacities] heap_per_param = { base = N }`: the variant's
    /// own base for the module-scope per-param rule.
    heap_param_base: Option<u32>,
    /// `[variant.capacities] heap_per_param = { params = [...] }`: the
    /// terms of params only the variant's feature set has.
    heap_param_terms: Vec<HeapParamTerm>,
    heap_wired_rules: Vec<HeapWhenWired>,
}

/// One `demand_from_params` table, checked: a pool a module declares demand
/// on, at least one tag, each a module params tag, a non-empty `split`, and
/// an `each` of one or more.
fn demand_rule(r: TomlDemandFromParams, field: &str) -> Result<DemandFromParams> {
    if !crate::capacity::DECLARED_DEMAND
        .iter()
        .any(|&(_, pool)| pool == r.pool)
    {
        let pools: Vec<&str> = crate::capacity::DECLARED_DEMAND
            .iter()
            .map(|&(_, p)| p)
            .collect();
        return Err(Error::Module(format!(
            "{field}.pool = \"{}\" is not a pool a module declares demand on (one of: {})",
            r.pool,
            pools.join(", ")
        )));
    }
    let tags = r.tags.unwrap_or_default();
    if tags.is_empty() {
        return Err(Error::Module(format!(
            "{field} names no `tags` — the rule counts the params under them"
        )));
    }
    if let Some(tag) = tags.iter().find(|&&t| t > PARAM_TAG_MAX) {
        return Err(Error::Module(format!(
            "{field}: tag {tag:#04x} is reserved for kernel metadata ({:#04x}..=0xff); the rule \
             counts the module's own params tags",
            PARAM_TAG_MAX + 1
        )));
    }
    let split = r.split.unwrap_or_else(|| ",".to_string());
    if split.is_empty() {
        return Err(Error::Module(format!(
            "{field}.split is empty — it separates one param's entries"
        )));
    }
    let each = r.each.unwrap_or(1);
    if each == 0 {
        return Err(Error::Module(format!(
            "{field}.each is 0 — the rule would declare no demand"
        )));
    }
    Ok(DemandFromParams {
        pool: r.pool,
        tags,
        split,
        each,
    })
}

/// The terms of a `heap_per_param` table (module scope, or a variant's own
/// terms), checked: at least one, each a module params tag, none twice.
fn heap_param_terms(
    raw: Vec<TomlHeapParamTerm>,
    abi: Option<&str>,
    field: &str,
) -> Result<Vec<HeapParamTerm>> {
    if raw.is_empty() {
        return Err(Error::Module(format!(
            "{field}.params is empty — the rule counts at least one param"
        )));
    }
    let mut params: Vec<HeapParamTerm> = Vec::with_capacity(raw.len());
    for (i, t) in raw.into_iter().enumerate() {
        let at = format!("{field}.params[{i}]");
        if t.tag > PARAM_TAG_MAX {
            return Err(Error::Module(format!(
                "{at}.tag {:#04x} is reserved for kernel metadata ({:#04x}..=0xff); the \
                 rule counts the module's own integer params",
                t.tag,
                PARAM_TAG_MAX + 1
            )));
        }
        if params.iter().any(|p| p.tag == t.tag) {
            return Err(Error::Module(format!(
                "{at}: tag {} is counted twice — one term per param",
                t.tag
            )));
        }
        params.push(HeapParamTerm {
            tag: t.tag,
            default: t.default.resolve(abi, &format!("{at}.default"))?,
            bytes_each: t.bytes_each.resolve(abi, &format!("{at}.bytes_each"))?,
        });
    }
    Ok(params)
}

/// Resolve a `[capacities]` table for `abi`: the plain capacities, and the
/// heap rule's fields when the table states it. `scope` names the table in
/// errors (`capacities`, `variant.<name>.capacities`).
fn resolve_capacities(
    raw: std::collections::BTreeMap<String, TomlCapacity>,
    abi: Option<&str>,
    scope: &str,
) -> Result<ResolvedCapacities> {
    let mut out = ResolvedCapacities::default();
    let mut rule = None;
    for (name, value) in raw {
        let field = format!("{scope}.{name}");
        if name == HEAP_PER_PARAM_KEY {
            if scope != "capacities" {
                // A variant changes the rule's `base` (its feature set moves
                // the fixed part of its heap: a workspace one build carries
                // and another does not), counts the params only its feature
                // set has (buffers a param sizes in that build alone), and
                // restates what an entry of a module-scope counted param
                // costs where its build lays the entry out smaller. The
                // count stays module scope: a restated `default` is refused.
                match value {
                    TomlCapacity::HeapRule(TomlHeapFromParams {
                        tags: None,
                        base: Some(base),
                        included: None,
                    }) => {
                        out.heap_param_base = Some(base.resolve(abi, &format!("{field}.base"))?);
                    }
                    TomlCapacity::HeapParamRule(r) => {
                        if let Some(base) = r.base {
                            out.heap_param_base =
                                Some(base.resolve(abi, &format!("{field}.base"))?);
                        }
                        out.heap_param_terms = heap_param_terms(r.params, abi, &field)?;
                    }
                    _ => {
                        return Err(Error::Module(format!(
                            "{field}: a variant states `{name} = {{ base = ... }}` and/or \
                             `params = [{{ tag = ..., default = ..., bytes_each = ... }}, ...]` \
                             for params only its feature set has; the module-scope terms stay \
                             module scope"
                        )));
                    }
                }
                continue;
            }
            let TomlCapacity::HeapParamRule(r) = value else {
                return Err(Error::Module(format!(
                    "{field} is a table `{{ base = ..., params = [{{ tag = ..., default = ..., \
                     bytes_each = ... }}, ...] }}`"
                )));
            };
            let params = heap_param_terms(r.params, abi, &field)?;
            out.heap_param_rule = Some(HeapPerParam {
                params,
                base: r
                    .base
                    .map(|v| v.resolve(abi, &format!("{field}.base")))
                    .transpose()?,
            });
            continue;
        }
        if name == HEAP_WHEN_WIRED_KEY {
            if scope != "capacities" {
                return Err(Error::Module(format!(
                    "{field}: `{name}` is a module-scope rule; a variant omits the port instead"
                )));
            }
            let TomlCapacity::WiredRules(rules) = value else {
                return Err(Error::Module(format!(
                    "{field} is an array of tables `[{{ port = \"...\", bytes = ..., params = \
                     [{{ tag = ..., default = ..., bytes_each = ... }}, ...] }}, ...]`"
                )));
            };
            if rules.is_empty() {
                return Err(Error::Module(format!(
                    "{field} is empty — the rule names at least one port"
                )));
            }
            for (i, r) in rules.into_iter().enumerate() {
                let at = format!("{field}[{i}]");
                if out.heap_wired_rules.iter().any(|w| w.port == r.port) {
                    return Err(Error::Module(format!(
                        "{at}: a second rule for port `{}` — one rule per port",
                        r.port
                    )));
                }
                let mut params: Vec<HeapParamTerm> = Vec::new();
                for (k, t) in r.params.unwrap_or_default().into_iter().enumerate() {
                    let at = format!("{at}.params[{k}]");
                    if t.tag > PARAM_TAG_MAX {
                        return Err(Error::Module(format!(
                            "{at}.tag {:#04x} is reserved for kernel metadata ({:#04x}..=0xff); \
                             the rule counts the module's own integer params",
                            t.tag,
                            PARAM_TAG_MAX + 1
                        )));
                    }
                    if params.iter().any(|p| p.tag == t.tag) {
                        return Err(Error::Module(format!(
                            "{at}: tag {} is counted twice — one term per param",
                            t.tag
                        )));
                    }
                    params.push(HeapParamTerm {
                        tag: t.tag,
                        default: t.default.resolve(abi, &format!("{at}.default"))?,
                        bytes_each: t.bytes_each.resolve(abi, &format!("{at}.bytes_each"))?,
                    });
                }
                out.heap_wired_rules.push(HeapWhenWired {
                    port: r.port,
                    bytes: r.bytes.resolve(abi, &format!("{at}.bytes"))?,
                    params,
                });
            }
            continue;
        }
        if name == DEMAND_FROM_PARAMS_KEY || name == HEAP_PER_DEMAND_KEY {
            if scope != "capacities" {
                return Err(Error::Module(format!(
                    "{field}: `{name}` is a module-scope rule; a variant cannot change it"
                )));
            }
            match (name == DEMAND_FROM_PARAMS_KEY, value) {
                (true, TomlCapacity::DemandRule(r)) => {
                    out.demand_rule = vec![demand_rule(r, &field)?];
                }
                (true, TomlCapacity::DemandRules(rs)) => {
                    for (i, r) in rs.into_iter().enumerate() {
                        let rule = demand_rule(r, &format!("{field}[{i}]"))?;
                        if out.demand_rule.iter().any(|d| d.pool == rule.pool) {
                            return Err(Error::Module(format!(
                                "{field}[{i}]: a second rule for `{}` — one rule counts a pool",
                                rule.pool
                            )));
                        }
                        out.demand_rule.push(rule);
                    }
                }
                (false, TomlCapacity::HeapDemandRule(r)) => {
                    if !heap_per_demand_pool_allowed(&r.pool) {
                        return Err(Error::Module(format!(
                            "{field}.pool = \"{}\" cannot size a heap: it must be a kernel pool \
                             whose ceiling is declared demand plus reserve — not one sized in \
                             bytes (an arena, config_arena), and not one the graph's shape \
                             derives (module_slots, channels, owners, sandboxes, \
                             state_free_list)",
                            r.pool
                        )));
                    }
                    out.heap_demand_rule = Some(HeapPerDemand {
                        pool: r.pool,
                        bytes_each: r.bytes_each.resolve(abi, &format!("{field}.bytes_each"))?,
                        base: r
                            .base
                            .map(|v| v.resolve(abi, &format!("{field}.base")))
                            .transpose()?,
                    });
                }
                (true, _) => {
                    return Err(Error::Module(format!(
                        "{field} is a table `{{ pool = \"...\", tags = [...], split = \",\" }}`, \
                         or an array of them, one per pool"
                    )));
                }
                (false, _) => {
                    return Err(Error::Module(format!(
                        "{field} is a table `{{ pool = \"...\", bytes_each = ..., base = ... }}`"
                    )));
                }
            }
            continue;
        }
        match (name == HEAP_FROM_PARAMS_KEY, value) {
            (false, TomlCapacity::Value(v)) => {
                out.capacities.insert(name, v.resolve(abi, &field)?);
            }
            (true, TomlCapacity::HeapRule(r)) => {
                if let Some(tag) = r.tags.iter().flatten().find(|&&t| t > PARAM_TAG_MAX) {
                    return Err(Error::Module(format!(
                        "{field}: tag {tag:#04x} is reserved for kernel metadata \
                         ({:#04x}..=0xff); the rule counts the module's own params tags",
                        PARAM_TAG_MAX + 1
                    )));
                }
                rule = Some(HeapFromParamsOverride {
                    tags: r.tags,
                    base: r
                        .base
                        .map(|v| v.resolve(abi, &format!("{field}.base")))
                        .transpose()?,
                    included: r
                        .included
                        .map(|v| v.resolve(abi, &format!("{field}.included")))
                        .transpose()?,
                });
            }
            (false, _) => {
                return Err(Error::Module(format!(
                    "{field}: a capacity is a number or a per-target table; only \
                     `{HEAP_FROM_PARAMS_KEY}`, `{DEMAND_FROM_PARAMS_KEY}` and \
                     `{HEAP_PER_DEMAND_KEY}` take a rule table"
                )));
            }
            (true, _) => {
                return Err(Error::Module(format!(
                    "{field} is a table `{{ tags = [...], base = ..., included = ... }}`, \
                     not a number"
                )));
            }
        }
    }
    out.heap_rule = rule;
    Ok(out)
}

const CAPACITY_TARGET_KEYS: &[&str] = &[
    "default",
    "thumbv6m",
    "thumbv8m",
    "aarch64",
    "x86_64",
    "wasm32",
    "xtensa-lx6",
];

impl CapacityValue {
    fn resolve(&self, abi: Option<&str>, field: &str) -> Result<u32> {
        match self {
            CapacityValue::Flat(v) => Ok(*v),
            CapacityValue::PerTarget(map) => {
                for k in map.keys() {
                    if !CAPACITY_TARGET_KEYS.contains(&k.as_str()) {
                        return Err(Error::Module(format!(
                            "unknown target '{k}' in per-target `{field}` \
                             (known: {CAPACITY_TARGET_KEYS:?})"
                        )));
                    }
                }
                if let Some(a) = abi {
                    if let Some(v) = map.get(a) {
                        return Ok(*v);
                    }
                }
                map.get("default").copied().ok_or_else(|| {
                    Error::Module(format!(
                        "per-target `{field}` has no entry for target {:?} and no `default`",
                        abi.unwrap_or("<none>")
                    ))
                })
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlPort {
    direction: String,
    content_type: String,
    required: Option<bool>,
    /// This port carries whole RECORDS, not a byte stream. A framed edge must
    /// be in mailbox mode (`buffer_group` on the wiring entry) or the default
    /// byte FIFO will fragment records under pressure — silently, and only
    /// under load. Declaring it lets the graph build enforce it.
    framed: Option<bool>,
    name: Option<String>,
    index: Option<u8>,
    buffer_size: Option<CapacityValue>,
    max_record: Option<CapacityValue>,
    rate_class_max: Option<String>,
    rate_class_default: Option<String>,
    /// Capability the peer wired to this port must declare. See
    /// [`PortSpec::requires_capability`].
    requires_capability: Option<String>,
    /// See [`PortSpec::contract`].
    contract: Option<String>,
    /// See [`PortSpec::contract_optional`].
    contract_optional: Option<bool>,
    /// See [`PortSpec::serves`].
    serves: Option<String>,
    /// `[ports.facts]` — see [`PortSpec::facts`]. Read as raw TOML so a set
    /// may be written as one string or an array, and a number unquoted.
    facts: Option<std::collections::BTreeMap<String, toml::Value>>,
    /// See [`PortSpec::gates_readiness`]. Input ports only.
    gates_readiness: Option<bool>,
    /// See [`PortSpec::accepts_record`]. Input ports only.
    accepts_record: Option<CapacityValue>,
    /// See [`PortSpec::retains_send`]. Input ports only.
    retains_send: Option<bool>,
    /// See [`PortSpec::datagram_only`]. Input ports only.
    datagram_only: Option<bool>,
    /// See [`PortSpec::send_buffer_param`]. Output ports only.
    send_buffer_param: Option<String>,
    /// See [`PortSpec::send_pool_param`]. Output ports only.
    send_pool_param: Option<String>,
    /// See [`PortSpec::send_pool_lanes_param`]. Output ports only.
    send_pool_lanes_param: Option<String>,
    /// See [`PortSpec::record_limit_param`]. Output ports only.
    record_limit_param: Option<String>,
    /// See [`PortSpec::record_floor`]. Output ports only.
    record_floor: Option<CapacityValue>,
    /// See [`PortSpec::inline_body_param`]. `ExchangeRequest` outputs only.
    inline_body_param: Option<String>,
    /// See [`PortSpec::forwards`]. Input ports only.
    forwards: Option<String>,
    /// See [`PortSpec::one_producer`]. Input ports only.
    one_producer: Option<bool>,
    /// See [`PortSpec::wake_bytes`]. Input ports only.
    wake_bytes: Option<u32>,
    /// See [`PortSpec::latency_us`]. Input ports only.
    latency_us: Option<u32>,
}

// deny_unknown_fields: a top-level key written after a `[[resources]]`
// header (`timer_class`, `provides`) belongs to that entry in TOML, and would
// otherwise vanish without a word.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlResource {
    /// Public contract this module needs access to: a name
    /// [`contract_id_from_name`] accepts. Anything else the module may
    /// call goes in the top-level `grants = [...]` list.
    #[serde(rename = "requires_contract")]
    device_class: String,
    access: String,
    instance: Option<u8>,
    /// Which provider the claim reaches: at most one of the three keys. See
    /// [`ClaimSelector`].
    selector: Option<String>,
    selector_param: Option<String>,
    selector_table: Option<String>,
    selector_runtime: Option<bool>,
    /// The params whose configuration exercises the claim. See
    /// [`ResourceClaim::active_when_params`].
    active_when_params: Option<Vec<String>>,
    /// See [`ResourceClaim::optional`].
    optional: Option<bool>,
    /// See [`ResourceClaim::variants`].
    variants: Option<Vec<String>>,
    /// See [`ResourceClaim::when`].
    when: Option<std::collections::BTreeMap<String, TomlWhenValues>>,
}

/// The `active_when_params` a `[[resources]]` row declares: absent, none
/// (always exercised); present, a non-empty list of distinct, non-empty
/// param names.
fn claim_active_when(r: &TomlResource) -> Result<Vec<String>> {
    let Some(names) = &r.active_when_params else {
        return Ok(Vec::new());
    };
    if names.is_empty() {
        return Err(Error::Module(format!(
            "[[resources]] requires_contract = \"{}\": `active_when_params = []` names no \
             param, so no configuration would ever exercise the claim; name the params whose \
             value makes the module use it, or omit the key for a claim it always uses",
            r.device_class
        )));
    }
    for (i, n) in names.iter().enumerate() {
        if n.is_empty() {
            return Err(Error::Module(format!(
                "[[resources]] requires_contract = \"{}\": `active_when_params` holds an empty \
                 name; each entry names one of the module's `str` params",
                r.device_class
            )));
        }
        if names[..i].contains(n) {
            return Err(Error::Module(format!(
                "[[resources]] requires_contract = \"{}\": `active_when_params` names `{n}` \
                 twice",
                r.device_class
            )));
        }
    }
    Ok(names.clone())
}

/// The [`ClaimSelector`] a `[[resources]]` row declares: at most one of
/// `selector`, `selector_param`, `selector_table` and `selector_runtime`, no
/// name empty.
/// `selector_runtime = false` declares the default provider, as no key does.
fn claim_selector(r: &TomlResource) -> Result<ClaimSelector> {
    let set = usize::from(r.selector.is_some())
        + usize::from(r.selector_param.is_some())
        + usize::from(r.selector_table.is_some())
        + usize::from(r.selector_runtime.is_some());
    if set > 1 {
        return Err(Error::Module(format!(
            "[[resources]] requires_contract = \"{}\" sets more than one of `selector`, \
             `selector_param`, `selector_table` and `selector_runtime`; a claim reaches its \
             provider one way, so keep the one that names it",
            r.device_class
        )));
    }
    if let Some(name) = &r.selector {
        if name.is_empty() {
            return Err(Error::Module(format!(
                "[[resources]] requires_contract = \"{}\": `selector = \"\"` names no volume; \
                 omit it to reach the default provider",
                r.device_class
            )));
        }
        return Ok(ClaimSelector::Fixed(name.clone()));
    }
    if let Some(param) = &r.selector_param {
        if param.is_empty() {
            return Err(Error::Module(format!(
                "[[resources]] requires_contract = \"{}\": `selector_param = \"\"` names no \
                 param; name the module's param that holds the volume, or omit it to reach the \
                 default provider",
                r.device_class
            )));
        }
        return Ok(ClaimSelector::Param(param.clone()));
    }
    if let Some(param) = &r.selector_table {
        if param.is_empty() {
            return Err(Error::Module(format!(
                "[[resources]] requires_contract = \"{}\": `selector_table = \"\"` names no \
                 param; name the module's param that holds the `prefix=volume` table",
                r.device_class
            )));
        }
        return Ok(ClaimSelector::Table(param.clone()));
    }
    if r.selector_runtime == Some(true) {
        return Ok(ClaimSelector::Runtime);
    }
    Ok(ClaimSelector::Default)
}

#[derive(Deserialize)]
struct TomlDependency {
    name: String,
    min_version: Option<String>,
}

#[derive(Deserialize)]
struct TomlCommands {
    accepts: Option<Vec<String>>,
    emits: Option<Vec<String>>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `hardware_targets` takes the class `process`: the mask of every
    /// process host's runtime, signed as naming each would be. An unknown
    /// token is refused, naming the class among the known.
    #[test]
    fn hardware_targets_take_the_process_class() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let class = hardware_targets_from_list(&s(&["process"])).unwrap();
        let each = hardware_targets_from_list(
            &crate::target::process_runtimes()
                .into_iter()
                .map(str::to_string)
                .collect::<Vec<_>>(),
        )
        .unwrap();
        assert_eq!(class, each);
        assert_ne!(class, 0);
        let both = hardware_targets_from_list(&s(&["bcm2712", "process"])).unwrap();
        assert_eq!(
            both,
            class | crate::runtime_abi::runtime("bcm2712").unwrap().bit
        );
        let e = hardware_targets_from_list(&s(&["procss"]))
            .unwrap_err()
            .to_string();
        assert!(e.contains("`procss`") || e.contains("procss"), "{e}");
        assert!(e.contains("`process`"), "{e}");
        let m = Manifest::from_toml_str_for_target(
            "version = \"0.1.0\"\nhardware_targets = [\"process\"]\n",
            None,
        )
        .expect("the class parses");
        assert_eq!(m.hardware_targets, class);
    }

    /// `[capacities] heap_cap` is a plain capacity, per ABI like any other
    /// and restatable by a variant; a type whose heap is committed whole
    /// (raw arena use, or a rule sizing it from params or wired ports) is
    /// refused one, naming the rule.
    #[test]
    fn heap_cap_is_refused_where_the_heap_is_committed_whole() {
        let parse = |caps: &str| {
            Manifest::from_toml_str_for_target(
                &format!(
                    "version = \"0.1.0\"\n[[ports]]\nname = \"rx\"\ndirection = \"input\"\n\
                     index = 0\ncontent_type = \"OctetStream\"\n{caps}"
                ),
                Some("thumbv8m"),
            )
        };
        let m = parse("[capacities]\nheap_cap = { default = 16777216, thumbv8m = 65536 }\n")
            .expect("a plain capacity");
        assert_eq!(m.capacities.get(HEAP_CAP_KEY), Some(&65536));
        let mut m = parse(
            "[capacities]\nheap_cap = 4194304\n\
             [[variant]]\nname = \"big\"\nfeatures = []\ndefault = true\n\
             [variant.capacities]\nheap_cap = 16777216\n",
        )
        .expect("a variant restates it");
        m.apply_variant("big").unwrap();
        assert_eq!(m.capacities.get(HEAP_CAP_KEY), Some(&16777216));
        for (rule, key) in [
            ("raw_arena = 1", "raw_arena"),
            ("heap_from_params = { tags = [1], base = 64 }", "heap_from_params"),
            (
                "heap_per_param = { base = 64, params = [{ tag = 3, default = 2, bytes_each = 8 }] }",
                "heap_per_param",
            ),
        ] {
            let e = parse(&format!("[capacities]\nheap_cap = 65536\n{rule}\n"))
                .unwrap_err()
                .to_string();
            assert!(e.contains("capacities.heap_cap") && e.contains(key), "{e}");
        }
        let e = parse(
            "[capacities]\nraw_arena = 1\n\
             [[variant]]\nname = \"big\"\nfeatures = []\ndefault = true\n\
             [variant.capacities]\nheap_cap = 65536\n",
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("variant.big.capacities.heap_cap"), "{e}");
        let e = parse("[capacities]\nheap_cap = 16\n")
            .unwrap_err()
            .to_string();
        assert!(e.contains("below the 24 bytes"), "{e}");
    }

    /// `steps`, `cadence_ms` and `cadence_param` say when a module is stepped
    /// beyond what it waits on; a window that cannot fall due, two windows,
    /// or a window beside `every_pass` is refused, as is a wake threshold on
    /// an output or of zero bytes.
    #[test]
    fn wake_keys_parse_and_contradictions_are_refused() {
        let one = |tail: &str| {
            Manifest::from_toml_str_for_target(&format!("version = \"0.1.0\"\n{tail}"), None)
        };
        assert_eq!(one("").expect("default").wake, ModuleWake::default());
        assert!(
            one("steps = \"every_pass\"\n")
                .expect("every pass")
                .wake
                .every_pass
        );
        assert!(
            !one("steps = \"on_demand\"\n")
                .expect("on demand")
                .wake
                .every_pass
        );
        assert!(one("steps = \"sometimes\"\n").is_err());
        assert_eq!(
            one("cadence_ms = { earliest = 100, latest = 120 }\n")
                .expect("window")
                .wake
                .cadence,
            Some(Cadence::Window {
                earliest_ms: 100,
                latest_ms: 120
            })
        );
        assert_eq!(
            one("cadence_param = \"interval_ms\"\n")
                .expect("param")
                .wake
                .cadence,
            Some(Cadence::Param("interval_ms".to_string()))
        );
        assert!(one("cadence_ms = { earliest = 200, latest = 100 }\n").is_err());
        assert!(one("cadence_ms = { earliest = 0, latest = 0 }\n").is_err());
        assert!(one("cadence_ms = { earliest = 1, latest = 2 }\ncadence_param = \"p\"\n").is_err());
        assert!(
            one("steps = \"every_pass\"\ncadence_ms = { earliest = 1, latest = 2 }\n").is_err()
        );
        assert!(
            one("step_period_ticks = 4\n").is_err(),
            "a retired key is unknown"
        );
        assert_eq!(Cadence::of_period(1000), (1000, 1125));

        // How a driver holds, and the wake sources it declares.
        assert_eq!(one("").expect("default").power, ModulePower::default());
        let p = one("holds = \"dynamic\"\nreinit = true\n\
             wakes = [\"gpio\", { class = \"uart.rx\", latency_us = 2000 }]\n")
        .expect("dynamic")
        .power;
        assert_eq!(p.holds, Holds::Dynamic);
        assert!(p.reinit);
        assert_eq!(
            p.wakes,
            [
                WakeSource {
                    class: "gpio".into(),
                    latency_us: None
                },
                WakeSource {
                    class: "uart.rx".into(),
                    latency_us: Some(2000)
                }
            ]
        );
        assert!(one("holds = \"sometimes\"\n").is_err());
        assert!(
            one("reinit = true\n").is_err(),
            "reinit beside instance holds is refused"
        );
        assert!(one("wakes = [\"gpio\", \"gpio\"]\n").is_err());
        assert!(one("wakes = [\"GPIO\"]\n").is_err());
        assert!(one("wakes = [{ class = \"gpio\", latency_us = 0 }]\n").is_err());
        assert!(one("wakes = [{ class = \"gpio\", within = 5 }]\n").is_err());

        let port = |dir: &str, extra: &str| {
            one(&format!(
                "\n[[ports]]\nname = \"p\"\ndirection = \"{dir}\"\ncontent_type = \"OctetStream\"\n{extra}"
            ))
        };
        let p = port("input", "wake_bytes = 512\nlatency_us = 2000\n").expect("input");
        assert_eq!(
            (p.ports[0].wake_bytes, p.ports[0].latency_us),
            (Some(512), Some(2000))
        );
        assert!(port("input", "wake_bytes = 0\n").is_err());
        assert!(port("output", "wake_bytes = 64\n").is_err());
    }

    /// A `[[resources]]` claim names its provider one way: `selector`,
    /// `selector_param` or `selector_runtime`, none of them empty.
    #[test]
    fn a_claim_selector_is_one_of_three_keys() {
        let head = "version = \"0.1.0\"\n\n[[resources]]\nrequires_contract = \"fs\"\naccess = \"write\"\n";
        let one = |tail: &str| Manifest::from_toml_str_for_target(&format!("{head}{tail}"), None);

        assert_eq!(
            one("").expect("default").resources[0].selector,
            ClaimSelector::Default
        );
        assert_eq!(
            one("selector = \"nvme0\"\n").expect("fixed").resources[0].selector,
            ClaimSelector::Fixed("nvme0".into())
        );
        assert_eq!(
            one("selector_param = \"volume\"\n")
                .expect("param")
                .resources[0]
                .selector,
            ClaimSelector::Param("volume".into())
        );
        assert_eq!(
            one("selector_runtime = true\n").expect("runtime").resources[0].selector,
            ClaimSelector::Runtime
        );
        assert_eq!(
            one("selector_table = \"mounts\"\n")
                .expect("table")
                .resources[0]
                .selector,
            ClaimSelector::Table("mounts".into())
        );
        assert!(one("selector_table = \"\"\n").is_err());
        assert_eq!(
            one("selector_runtime = false\n")
                .expect("default")
                .resources[0]
                .selector,
            ClaimSelector::Default
        );
        for two in [
            "selector = \"nvme0\"\nselector_runtime = true\n",
            "selector = \"nvme0\"\nselector_runtime = false\n",
            "selector = \"nvme0\"\nselector_param = \"volume\"\n",
            "selector_table = \"mounts\"\nselector_runtime = true\n",
        ] {
            let e = one(two).unwrap_err().to_string();
            assert!(e.contains("more than one of `selector`"), "{e}");
        }
        let e = one("selector = \"\"\n").unwrap_err().to_string();
        assert!(e.contains("`selector = \"\"` names no volume"), "{e}");
        let e = one("selector_param = \"\"\n").unwrap_err().to_string();
        assert!(e.contains("names no param"), "{e}");
    }

    /// `gates_readiness` is an input port's: absent, the port gates (the
    /// conservative default); `false` declares a provider that answers its
    /// contract whatever has arrived there; on an output it is refused.
    #[test]
    fn an_input_port_says_whether_it_gates_readiness() {
        let one = |port: &str| {
            Manifest::from_toml_str_for_target(
                &format!("version = \"0.1.0\"\n\n[[ports]]\nname = \"p\"\ncontent_type = \"OctetStream\"\n{port}"),
                None,
            )
        };
        assert!(one("direction = \"input\"\n").expect("default").ports[0].gates_readiness);
        assert!(
            one("direction = \"input\"\ngates_readiness = true\n")
                .expect("true")
                .ports[0]
                .gates_readiness
        );
        assert!(
            !one("direction = \"input\"\ngates_readiness = false\n")
                .expect("false")
                .ports[0]
                .gates_readiness
        );
        let e = one("direction = \"output\"\ngates_readiness = false\n")
            .unwrap_err()
            .to_string();
        assert!(e.contains("it is an output"), "{e}");
    }

    /// `forwards` names, on a data input, the output its records leave by:
    /// an output of the module of the same content type. It is refused on an
    /// output, naming a port that is not an output, or one of another type.
    #[test]
    fn an_input_port_names_the_output_it_forwards_to() {
        let two = |input: &str, output: &str| {
            Manifest::from_toml_str_for_target(
                &format!(
                    "version = \"0.1.0\"\n\n[[ports]]\nname = \"rx\"\ndirection = \"input\"\n\
                     content_type = \"EthernetFrame\"\n{input}\n[[ports]]\nname = \"tx\"\n\
                     direction = \"output\"\n{output}"
                ),
                None,
            )
        };
        let frames = "content_type = \"EthernetFrame\"\n";
        let m = two("", frames).expect("undeclared");
        assert!(m.ports.iter().all(|p| p.forwards.is_none()));
        let m = two("forwards = \"tx\"\n", frames).expect("forwards");
        assert_eq!(m.ports[0].forwards.as_deref(), Some("tx"));

        let e = two("", &format!("{frames}forwards = \"rx\"\n"))
            .unwrap_err()
            .to_string();
        assert!(e.contains("is not a data input"), "{e}");
        let e = two("forwards = \"rx\"\n", frames).unwrap_err().to_string();
        assert!(e.contains("not an output port"), "{e}");
        let e = two("forwards = \"tx\"\n", "content_type = \"OctetStream\"\n")
            .unwrap_err()
            .to_string();
        assert!(e.contains("leaves as it came"), "{e}");
    }

    /// `active_when_params` lists the params whose value exercises a claim:
    /// absent, the claim is always exercised; present, a non-empty list of
    /// distinct names, composed with any selector.
    #[test]
    fn a_claim_names_the_params_that_exercise_it() {
        let head = "version = \"0.1.0\"\n\n[[resources]]\nrequires_contract = \"storage.namespace\"\naccess = \"read\"\n";
        let one = |tail: &str| Manifest::from_toml_str_for_target(&format!("{head}{tail}"), None);
        let c = one("").expect("none").resources.remove(0);
        assert!(c.active_when_params.is_empty());
        assert!(c.exercised_by(|_| None), "no condition: always exercised");
        let c = one("selector_param = \"table_volume\"\nactive_when_params = [\"routes_prefix\", \"sessions_prefix\"]\n")
            .expect("listed")
            .resources
            .remove(0);
        assert_eq!(c.selector, ClaimSelector::Param("table_volume".into()));
        assert_eq!(c.active_when_params, ["routes_prefix", "sessions_prefix"]);
        assert!(!c.exercised_by(|_| None));
        assert!(!c.exercised_by(|_| Some(String::new())));
        assert!(c.exercised_by(|p| (p == "sessions_prefix").then(|| "/s/".to_string())));
        assert!(!c.exercised_by(|p| (p == "listeners_prefix").then(|| "/l/".to_string())));
        for (bad, why) in [
            ("active_when_params = []\n", "names no param"),
            ("active_when_params = [\"\"]\n", "holds an empty name"),
            ("active_when_params = [\"a\", \"a\"]\n", "names `a` twice"),
        ] {
            let e = one(bad).unwrap_err().to_string();
            assert!(e.contains(why), "{bad}: {e}");
        }
    }

    /// `[build] wasm_opt_level` parses into the manifest, absent means
    /// `None` (build default), and a value outside rustc's `opt-level`
    /// set is rejected at parse time.
    #[test]
    fn build_wasm_target_features_validate() {
        let with = "version = \"0.1.0\"\n\n[build]\nwasm_target_features = [\"simd128\", \"bulk-memory\"]\n";
        Manifest::from_toml_str_for_target(with, None).expect("known features parse");
        let bad = "version = \"0.1.0\"\n\n[build]\nwasm_target_features = [\"atomics\"]\n";
        let err = Manifest::from_toml_str_for_target(bad, None).expect_err("refused");
        assert!(err.to_string().contains("wasm_target_features"), "{err}");
    }

    #[test]
    fn build_wasm_opt_level_parses_and_validates() {
        let with = "version = \"0.1.0\"\n\n[build]\nwasm_opt_level = \"z\"\n";
        let m = Manifest::from_toml_str_for_target(with, None).expect("parse");
        assert_eq!(m.wasm_opt_level.as_deref(), Some("z"));

        for level in WASM_OPT_LEVELS {
            let toml = format!("version = \"0.1.0\"\n\n[build]\nwasm_opt_level = \"{level}\"\n");
            let m = Manifest::from_toml_str_for_target(&toml, None).expect("parse");
            assert_eq!(m.wasm_opt_level.as_deref(), Some(level));
        }

        let without = "version = \"0.1.0\"\n";
        let m = Manifest::from_toml_str_for_target(without, None).expect("parse");
        assert_eq!(m.wasm_opt_level, None);

        let bad = "version = \"0.1.0\"\n\n[build]\nwasm_opt_level = \"fast\"\n";
        let err = Manifest::from_toml_str_for_target(bad, None).unwrap_err();
        assert!(err.to_string().contains("wasm_opt_level"), "{err}");
    }

    #[test]
    fn semver_roundtrip() {
        let v = encode_semver(1, 2, 3);
        assert_eq!(decode_semver(v), (1, 2, 3));
    }

    /// Port-capacity section (flag bit 5): round-trips through the
    /// binary form, sits inside the signed region (before the
    /// integrity hash), and absent capacities emit no section.
    #[test]
    fn port_capacity_roundtrip() {
        let mut m = Manifest::default();
        m.ports.push(PortSpec {
            direction: 0,
            content_type: 3,
            flags: 1,
            name: None,
            index: 0,
            buffer_size: 65536,
            max_record: 0,
            rate_class_max: None,
            rate_class_default: None,
            requires_capability: None,
            contract: None,
            serves: None,
            contract_optional: false,
            facts: std::collections::BTreeMap::new(),
            fact_params: std::collections::BTreeMap::new(),
            gates_readiness: true,
            accepts_record: 0,
            retains_send: false,
            datagram_only: false,
            send_buffer_param: None,
            send_pool_param: None,
            send_pool_lanes_param: None,
            record_limit_param: None,
            record_floor: 0,
            inline_body_param: None,
            forwards: None,
            one_producer: false,
            wake_bytes: None,
            latency_us: None,
        });
        m.ports.push(PortSpec {
            direction: 1,
            content_type: 5,
            flags: 0,
            name: None,
            index: 0,
            buffer_size: 1048576,
            max_record: 16384,
            rate_class_max: None,
            rate_class_default: None,
            requires_capability: None,
            contract: None,
            serves: None,
            contract_optional: false,
            facts: std::collections::BTreeMap::new(),
            fact_params: std::collections::BTreeMap::new(),
            gates_readiness: true,
            accepts_record: 0,
            retains_send: false,
            datagram_only: false,
            send_buffer_param: None,
            send_pool_param: None,
            send_pool_lanes_param: None,
            record_limit_param: None,
            record_floor: 0,
            inline_body_param: None,
            forwards: None,
            one_producer: false,
            wake_bytes: None,
            latency_us: None,
        });
        let bytes = m.to_bytes();
        assert_eq!(
            bytes[fluxor_abi::wire::fmod::MANIFEST_FLAGS_AT] & 0x20,
            0x20,
            "capacity flag set"
        );
        // Section sits after the header + port records, before any hash.
        let at = MANIFEST_HEADER_SIZE + 2 * 4;
        assert_eq!(&bytes[at..at + 4], &65536u32.to_le_bytes());
        assert_eq!(&bytes[at + 8..at + 12], &1048576u32.to_le_bytes());
        assert_eq!(&bytes[at + 12..at + 16], &16384u32.to_le_bytes());
        let back = Manifest::from_bytes(&bytes).unwrap();
        assert_eq!(back.ports[0].buffer_size, 65536);
        assert_eq!(back.ports[0].max_record, 0);
        assert_eq!(back.ports[1].buffer_size, 1048576);
        assert_eq!(back.ports[1].max_record, 16384);

        // No capacities → no section, no flag set.
        let mut plain = Manifest::default();
        plain.ports.push(PortSpec {
            direction: 0,
            content_type: 3,
            flags: 1,
            name: None,
            index: 0,
            buffer_size: 0,
            max_record: 0,
            rate_class_max: None,
            rate_class_default: None,
            requires_capability: None,
            contract: None,
            serves: None,
            contract_optional: false,
            facts: std::collections::BTreeMap::new(),
            fact_params: std::collections::BTreeMap::new(),
            gates_readiness: true,
            accepts_record: 0,
            retains_send: false,
            datagram_only: false,
            send_buffer_param: None,
            send_pool_param: None,
            send_pool_lanes_param: None,
            record_limit_param: None,
            record_floor: 0,
            inline_body_param: None,
            forwards: None,
            one_producer: false,
            wake_bytes: None,
            latency_us: None,
        });
        let pb = plain.to_bytes();
        assert_eq!(pb[14] & 0x20, 0);
        // Head, one port record, then the stack, arena and lanes blocks.
        assert_eq!(
            pb.len(),
            MANIFEST_HEADER_SIZE + 4 + 2 + 4 + fluxor_abi::wire::fmod::LANES_BLOCK_SIZE
        );
        assert!(Manifest::from_bytes(&pb).is_ok());
    }

    #[test]
    fn check_module_exports_isr_entry_finds_definition() {
        let dir = tempfile::tempdir().expect("tempdir");
        let src = dir.path().join("src");
        std::fs::create_dir_all(&src).expect("mkdir");
        std::fs::write(
            src.join("lib.rs"),
            "#[no_mangle]\npub extern \"C\" fn module_isr_entry(_s: *mut u8) -> i32 { 0 }\n",
        )
        .expect("write");
        check_module_exports_isr_entry(dir.path())
            .expect("source defining module_isr_entry must pass");
    }

    #[test]
    fn check_module_exports_isr_entry_rejects_missing_definition() {
        let dir = tempfile::tempdir().expect("tempdir");
        let src = dir.path().join("src");
        std::fs::create_dir_all(&src).expect("mkdir");
        // Only a cooperative step — no ISR entry.
        std::fs::write(
            src.join("lib.rs"),
            "fn module_step(_s: *mut u8) -> i32 { 0 }\n",
        )
        .expect("write");
        let err = check_module_exports_isr_entry(dir.path())
            .expect_err("source without module_isr_entry must be rejected");
        assert!(
            format!("{err}").contains("module_isr_entry"),
            "diagnostic must name the missing export, got: {err}"
        );
    }

    #[test]
    fn check_module_exports_isr_entry_rejects_missing_tree() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("does_not_exist");
        check_module_exports_isr_entry(&missing)
            .expect_err("nonexistent source tree must be rejected");
    }

    #[test]
    fn source_exports_isr_entry_accepts_real_shapes() {
        // Attribute on its own line, with #[cfg] in between.
        assert!(source_exports_isr_entry(
            "#[no_mangle]\n#[cfg(feature = \"x\")]\npub extern \"C\" fn module_isr_entry(_s: *mut u8) -> i32 { 0 }\n"
        ));
        // Attribute and signature on the same line.
        assert!(source_exports_isr_entry(
            "#[no_mangle] pub unsafe extern \"C\" fn module_isr_entry(s: *mut u8) -> i32 { 0 }\n"
        ));
        // Rust-2024 unsafe(no_mangle) form.
        assert!(source_exports_isr_entry(
            "#[unsafe(no_mangle)]\npub extern \"C\" fn module_isr_entry(_s: *mut u8) -> i32 { 0 }\n"
        ));
    }

    #[test]
    fn source_exports_isr_entry_rejects_false_positives() {
        // Bare fn with no #[no_mangle] — the linker would NOT export it.
        assert!(!source_exports_isr_entry(
            "pub extern \"C\" fn module_isr_entry(_s: *mut u8) -> i32 { 0 }\n"
        ));
        // Not extern "C" — also not the export ABI.
        assert!(!source_exports_isr_entry(
            "#[no_mangle]\nfn module_isr_entry(_s: *mut u8) -> i32 { 0 }\n"
        ));
        // Name only in a line comment.
        assert!(!source_exports_isr_entry(
            "// TODO: add extern \"C\" fn module_isr_entry later\n#[no_mangle]\n"
        ));
        // Name only in a doc comment.
        assert!(!source_exports_isr_entry(
            "/// calls extern \"C\" fn module_isr_entry from the ISR\nfn other() {}\n"
        ));
        // The #[no_mangle] attaches to an intervening fn, NOT to the
        // bare module_isr_entry that follows.
        assert!(!source_exports_isr_entry(
            "#[no_mangle]\npub extern \"C\" fn other_export() -> i32 { 0 }\n\
             pub extern \"C\" fn module_isr_entry(_s: *mut u8) -> i32 { 0 }\n"
        ));
    }

    #[test]
    fn empty_manifest_roundtrip() {
        let m = Manifest::default();
        let bytes = m.to_bytes();
        // The head, then the stack, arena and lanes blocks every manifest
        // carries.
        assert_eq!(
            bytes.len(),
            MANIFEST_HEADER_SIZE + 2 + 4 + fluxor_abi::wire::fmod::LANES_BLOCK_SIZE
        );
        let m2 = Manifest::from_bytes(&bytes).unwrap();
        assert_eq!(m2.module_version, m.module_version);
        assert!(m2.ports.is_empty());
        assert!(m2.resources.is_empty());
        assert!(m2.dependencies.is_empty());
        assert!(m2.integrity_hash.is_none());
    }

    #[test]
    fn manifest_with_integrity_roundtrip() {
        let mut m = Manifest::default();
        m.ports.push(PortSpec {
            direction: 0,
            content_type: 3,
            flags: 1,
            name: None,
            index: 0,
            buffer_size: 0,
            max_record: 0,
            rate_class_max: None,
            rate_class_default: None,
            requires_capability: None,
            contract: None,
            serves: None,
            contract_optional: false,
            facts: std::collections::BTreeMap::new(),
            fact_params: std::collections::BTreeMap::new(),
            gates_readiness: true,
            accepts_record: 0,
            retains_send: false,
            datagram_only: false,
            send_buffer_param: None,
            send_pool_param: None,
            send_pool_lanes_param: None,
            record_limit_param: None,
            record_floor: 0,
            inline_body_param: None,
            forwards: None,
            one_producer: false,
            wake_bytes: None,
            latency_us: None,
        });
        m.resources.push(ResourceClaim {
            device_class: fluxor_abi::registry::pio::ID as u8,
            access_mode: 2,
            instance: 0xFF,
            selector: ClaimSelector::Default,
            active_when_params: Vec::new(),
            optional: false,
            variants: Vec::new(),
            when: Vec::new(),
            claim: fluxor_abi::wire::fmod::claim::REQUIRED,
        });
        m.dependencies.push(Dependency {
            name_hash: 0x12345678,
            min_version: encode_semver(1, 0, 0),
        });
        m.integrity_hash = Some([0xAB; 32]);

        let bytes = m.to_bytes();
        let m2 = Manifest::from_bytes(&bytes).unwrap();
        assert_eq!(m2.ports.len(), 1);
        assert_eq!(m2.ports[0].content_type, 3);
        assert_eq!(m2.resources.len(), 1);
        assert_eq!(
            m2.resources[0].device_class,
            fluxor_abi::registry::pio::ID as u8
        );
        assert_eq!(m2.dependencies.len(), 1);
        assert_eq!(m2.dependencies[0].name_hash, 0x12345678);
        assert_eq!(m2.integrity_hash.unwrap(), [0xAB; 32]);
    }

    #[test]
    fn grant_set_adds_the_claimed_contracts() {
        let mut m = Manifest::default();
        m.resources.push(ResourceClaim {
            device_class: fluxor_abi::registry::gpio::ID as u8,
            access_mode: 0,
            instance: 0xFF,
            selector: ClaimSelector::Default,
            active_when_params: Vec::new(),
            optional: false,
            variants: Vec::new(),
            when: Vec::new(),
            claim: fluxor_abi::wire::fmod::claim::REQUIRED,
        }); // GPIO
        m.resources.push(ResourceClaim {
            device_class: fluxor_abi::registry::pio::ID as u8,
            access_mode: 2,
            instance: 0xFF,
            selector: ClaimSelector::Default,
            active_when_params: Vec::new(),
            optional: false,
            variants: Vec::new(),
            when: Vec::new(),
            claim: fluxor_abi::wire::fmod::claim::REQUIRED,
        }); // PIO
        m.resources.push(ResourceClaim {
            device_class: 0x3F,
            access_mode: 0,
            instance: 0xFF,
            selector: ClaimSelector::Default,
            active_when_params: Vec::new(),
            optional: false,
            variants: Vec::new(),
            when: Vec::new(),
            claim: fluxor_abi::wire::fmod::claim::REQUIRED,
        }); // highest representable position
        m.grants = [
            1u64 << fluxor_abi::registry::key_vault::ID,
            1u64 << fluxor_abi::registry::grant::TIMER_DISCIPLINE,
        ];
        assert_eq!(
            m.grant_set().unwrap(),
            [
                (1u64 << fluxor_abi::registry::gpio::ID)
                    | (1u64 << fluxor_abi::registry::pio::ID)
                    | (1u64 << 0x3F)
                    | (1u64 << fluxor_abi::registry::key_vault::ID),
                1u64 << fluxor_abi::registry::grant::TIMER_DISCIPLINE,
            ]
        );
        // The packed head carries the same set, and reads back as it.
        let back = Manifest::from_bytes(&m.to_bytes()).unwrap();
        assert_eq!(back.grants, m.grant_set().unwrap());
    }

    /// `provider_scope = "workloads"` packs as the manifest flag the kernel
    /// reads, only on a module providing a contract a workload layer may
    /// serve; `"owner"` (the default) packs nothing.
    #[test]
    fn workload_instantiable_packs_beside_the_provider_count_and_refuses_grants_and_hardware() {
        use fluxor_abi::wire::fmod::{
            provides_count, MANIFEST_PROVIDES_AT, PROVIDES_WORKLOAD_INSTANTIABLE,
        };
        let base = "version = \"1.0.0\"\nprovides = [\"storage.object\", \"storage.namespace\"]\n\
                    provider_contracts = [\"storage.object\", \"storage.namespace\"]\n";
        let vouched = Manifest::from_toml_str_for_target(
            &format!("{base}workload_instantiable = true\n"),
            None,
        )
        .expect("a workload_instantiable provider");
        assert!(vouched.workload_instantiable);
        let bytes = vouched.to_bytes();
        let byte = bytes[MANIFEST_PROVIDES_AT];
        assert_ne!(byte & PROVIDES_WORKLOAD_INSTANTIABLE, 0);
        assert_eq!(
            provides_count(byte),
            2,
            "the count is unchanged beside the fact"
        );
        let back = Manifest::from_bytes(&bytes).unwrap();
        assert!(back.workload_instantiable);
        assert_eq!(back.provider_contracts, vouched.provider_contracts);

        let plain = Manifest::from_toml_str_for_target(base, None).expect("a plain provider");
        assert!(!plain.workload_instantiable);
        assert_eq!(plain.to_bytes()[MANIFEST_PROVIDES_AT], 2);

        for (toml, want) in [
            ("grants = [\"lend.borrow\"]\n", "with grants"),
            (
                "grants = [{ name = \"seal_key\", when = { seal = [0] } }]\n",
                "with grants",
            ),
        ] {
            let e = Manifest::from_toml_str_for_target(
                &format!("{base}workload_instantiable = true\n{toml}"),
                None,
            )
            .expect_err("refused")
            .to_string();
            assert!(e.contains(want), "{toml}: {e}");
        }
    }

    #[test]
    fn provider_scope_packs_the_workload_flag_and_is_held_to_workload_contracts() {
        let layer = Manifest::from_toml_str_for_target(
            "version = \"1.0.0\"\nprovides = [\"fs\"]\nprovider_contracts = [\"fs\"]\n\
             provider_scope = \"workloads\"\n",
            None,
        )
        .expect("an fs workload layer");
        assert!(layer.workload_scope);
        let bytes = layer.to_bytes();
        assert_ne!(
            bytes[fluxor_abi::wire::fmod::MANIFEST_FLAGS_AT]
                & fluxor_abi::wire::fmod::FLAG_WORKLOAD_SCOPE,
            0
        );
        assert!(Manifest::from_bytes(&bytes).unwrap().workload_scope);

        for scope in ["", "provider_scope = \"owner\"\n"] {
            let owner = Manifest::from_toml_str_for_target(
                &format!(
                    "version = \"1.0.0\"\nprovides = [\"fs\"]\nprovider_contracts = [\"fs\"]\n{scope}"
                ),
                None,
            )
            .expect("an owner-scoped provider");
            assert!(!owner.workload_scope);
            assert_eq!(
                owner.to_bytes()[fluxor_abi::wire::fmod::MANIFEST_FLAGS_AT]
                    & fluxor_abi::wire::fmod::FLAG_WORKLOAD_SCOPE,
                0
            );
        }

        for (toml, want) in [
            ("provider_scope = \"workloads\"\n", "no provider_contracts"),
            (
                "provides = [\"storage.object\"]\nprovider_contracts = [\"storage.object\"]\n\
                 provider_scope = \"workloads\"\n",
                "not a contract a workload layer serves",
            ),
            (
                "provides = [\"fs\"]\nprovider_contracts = [\"fs\"]\nprovider_scope = \"node\"\n",
                "the scopes are",
            ),
        ] {
            let e =
                Manifest::from_toml_str_for_target(&format!("version = \"1.0.0\"\n{toml}"), None)
                    .expect_err("refused")
                    .to_string();
            assert!(e.contains(want), "{toml}: {e}");
        }
    }

    /// A contract a module provides is claimed, never granted: the bare and
    /// the scoped grant forms are both refused, pointing at the claim.
    #[test]
    fn a_grant_naming_a_module_provided_contract_is_refused() {
        for grants in [
            "grants = [\"key_vault\"]",
            "grants = [{ name = \"key_vault\", variants = [\"disk\"] }]",
            "grants = [{ name = \"key_vault\", when = { aead = [1] } }]",
        ] {
            let toml = format!("version = \"1.0.0\"\n{grants}\n");
            let e = Manifest::from_toml_str_for_target(&toml, None).unwrap_err();
            let e = e.to_string();
            assert!(
                e.contains("requires_contract = \"key_vault\"") && e.contains("not granted"),
                "{grants}: {e}"
            );
            if grants.contains("variants") {
                assert!(e.contains("variants = [\"disk\"]"), "{e}");
            }
        }
        let claim = "version = \"1.0.0\"\n[[resources]]\nrequires_contract = \"key_vault\"\naccess = \"write\"\n";
        Manifest::from_toml_str_for_target(claim, None).expect("the claim form");
    }

    /// A top-level key written below a `[[resources]]` header is that
    /// entry's in TOML; the entry refuses it rather than dropping it.
    #[test]
    fn a_top_level_key_under_a_resources_header_is_refused() {
        let toml = "version = \"1.0.0\"\n[[resources]]\nrequires_contract = \"fs\"\naccess = \"read\"\ntimer_class = \"wall_clock\"\n";
        let e = Manifest::from_toml_str_for_target(toml, None).unwrap_err();
        assert!(e.to_string().contains("timer_class"), "{e}");
        let ok = "version = \"1.0.0\"\ntimer_class = \"wall_clock\"\n[[resources]]\nrequires_contract = \"fs\"\naccess = \"read\"\n";
        Manifest::from_toml_str_for_target(ok, None).unwrap();
    }

    #[test]
    fn grant_set_refuses_a_claim_outside_the_word() {
        let mut m = Manifest::default();
        m.resources.push(ResourceClaim {
            device_class: CONTRACT_ID_SPACE as u8,
            access_mode: 0,
            instance: 0xFF,
            selector: ClaimSelector::Default,
            active_when_params: Vec::new(),
            optional: false,
            variants: Vec::new(),
            when: Vec::new(),
            claim: fluxor_abi::wire::fmod::claim::REQUIRED,
        });
        assert!(m.grant_set().is_err());
    }

    fn parse_toml(src: &str) -> Result<Manifest> {
        // RAII scratch dir; cleaned when this function returns. The
        // path passed to `from_toml` is only borrowed during the
        // synchronous parse, so the TempDir can drop right after.
        let tmp = tempfile::Builder::new()
            .prefix("fluxor-manifest-test-")
            .tempdir()
            .unwrap();
        let path = tmp.path().join("manifest.toml");
        std::fs::write(&path, src).unwrap();
        Manifest::from_toml(&path)
    }

    // ── [[variant]] table ─────────────────────

    const VARIANT_MANIFEST: &str = r#"
version = "1.0.0"

[[ports]]
name = "encoded"
direction = "input"
content_type = "OctetStream"

[[ports]]
name = "audio"
direction = "output"
content_type = "AudioSample"

[[ports]]
name = "pixels"
direction = "output"
content_type = "VideoRaster"

[[variant]]
name = "audio"
features = ["wav", "mp3"]
omit_ports = ["pixels"]

[[variant]]
name = "full"
features = ["wav", "mp3", "image"]
default = true
"#;

    /// A `variants = [...]` list on a `[[resources]]` claim or a `grants`
    /// entry keeps that capability out of the builds that never call it.
    /// This is what the kernel enforces, so a build granted a capability
    /// only another build uses is refused by a node for a capability it
    /// does not need.
    const SCOPED_GRANT_MANIFEST: &str = r#"
version = "1.0.0"
grants = ["diag", { name = "counters", variants = ["disk"] }]

[[ports]]
name = "encoded"
direction = "input"
content_type = "OctetStream"

[[resources]]
requires_contract = "trust"
access = "read"
variants = ["disk"]

[[variant]]
name = "volatile"
features = ["volatile"]

[[variant]]
name = "disk"
features = ["disk"]
default = true
"#;

    #[test]
    fn scoped_grants_and_claims_follow_the_selected_variant() {
        let kv = grant_from_name("counters").expect("counters");
        let trust = grant_from_name("trust").expect("trust");
        let fs = grant_from_name("diag").expect("diag");

        // The default variant is `disk`, which does make both calls.
        let disk = parse_toml(SCOPED_GRANT_MANIFEST).expect("parse");
        let g = disk.grant_set().expect("grant_set");
        assert_ne!(
            g[kv.0] & (1u64 << kv.1),
            0,
            "disk seals, so it holds counters"
        );
        assert_ne!(g[trust.0] & (1u64 << trust.1), 0, "disk claims trust");
        assert_ne!(
            g[fs.0] & (1u64 << fs.1),
            0,
            "an unscoped grant is every build's"
        );

        // The volatile build compiles both paths out: it must hold neither.
        let mut vol = parse_toml(SCOPED_GRANT_MANIFEST).expect("parse");
        vol.apply_variant("volatile").expect("apply volatile");
        let g = vol.grant_set().expect("grant_set");
        assert_eq!(
            g[kv.0] & (1u64 << kv.1),
            0,
            "the volatile build never seals, so it must not hold counters"
        );
        assert_eq!(
            g[trust.0] & (1u64 << trust.1),
            0,
            "a [[resources]] claim scoped to another variant is not this build's"
        );
        assert_ne!(
            g[fs.0] & (1u64 << fs.1),
            0,
            "an unscoped grant stays whichever variant is built"
        );
    }

    /// The packed bytes are what a node enforces, so they have to carry the
    /// same set the manifest resolves — `to_bytes` worked the claims out
    /// again on its own and ignored every variant scope, which made an
    /// artifact disagree with its own manifest in exactly that field.
    #[test]
    fn packed_grants_are_the_manifests_resolved_set_per_variant() {
        let kv = grant_from_name("counters").expect("counters");
        let trust = grant_from_name("trust").expect("trust");

        let disk = parse_toml(SCOPED_GRANT_MANIFEST).expect("parse");
        let packed = Manifest::from_bytes(&disk.to_bytes()).expect("round trip");
        assert_eq!(
            packed.grants,
            disk.grant_set().expect("grant_set"),
            "the disk artifact must carry the set its manifest resolves"
        );
        assert_ne!(packed.grants[kv.0] & (1u64 << kv.1), 0, "disk seals");

        let mut vol = parse_toml(SCOPED_GRANT_MANIFEST).expect("parse");
        vol.apply_variant("volatile").expect("apply volatile");
        let packed = Manifest::from_bytes(&vol.to_bytes()).expect("round trip");
        assert_eq!(
            packed.grants,
            vol.grant_set().expect("grant_set"),
            "the volatile artifact must carry the set its manifest resolves"
        );
        assert_eq!(
            packed.grants[kv.0] & (1u64 << kv.1),
            0,
            "the volatile artifact must not carry counters"
        );
        assert_eq!(
            packed.grants[trust.0] & (1u64 << trust.1),
            0,
            "nor a [[resources]] claim scoped to the disk build"
        );
    }

    /// A decoded artifact has only its own bytes to go on, so its resource
    /// table may not list a claim its grant word does not carry: anything
    /// recomputing the set from the table would hand the build back a
    /// capability the variant filtered out.
    #[test]
    fn a_variants_artifact_does_not_out_claim_its_grant_word() {
        let mut vol = parse_toml(SCOPED_GRANT_MANIFEST).expect("parse");
        vol.apply_variant("volatile").expect("apply volatile");
        let packed = Manifest::from_bytes(&vol.to_bytes()).expect("round trip");
        let word = packed.grants;
        let recomputed = packed.grant_set().expect("grant_set");
        assert_eq!(
            recomputed, word,
            "recomputing a decoded artifact's grants must change nothing"
        );
        for r in &packed.resources {
            assert_ne!(
                word[0] & (1u64 << r.device_class),
                0,
                "the table lists a claim the grant word does not carry"
            );
        }
    }

    /// One param of [`schema_of`]: `(tag, type, default, name, enums)`.
    type SchemaParamSpec<'a> = (u8, u8, u32, &'a str, &'a [(&'a str, u8)]);

    /// A schema of params (`fluxor_abi::wire::param_schema`), each bounded
    /// by its type's ceiling.
    fn schema_of(params: &[SchemaParamSpec<'_>]) -> Vec<u8> {
        use fluxor_abi::wire::param_schema::{encode_into, encoded_len, type_ceiling, Entry};
        let entries: Vec<Entry<'_>> = params
            .iter()
            .map(|&(tag, ptype, default, name, enums)| Entry {
                tag,
                ptype,
                default,
                min: 0,
                max: type_ceiling(ptype),
                name,
                enums,
            })
            .collect();
        let mut b = vec![0u8; encoded_len(&entries)];
        encode_into(&entries, &mut b);
        b
    }

    /// A params TLV of `(tag, value)` basic entries, then `ext` extended
    /// `(tag, value)` entries past the terminator.
    fn tlv(basic: &[(u8, &[u8])], ext: &[(u8, &[u8])]) -> Vec<u8> {
        let mut v = vec![0xFE, 0x01, 0, 0];
        for (t, b) in basic {
            v.extend_from_slice(&[*t, b.len() as u8]);
            v.extend_from_slice(b);
        }
        v.extend_from_slice(&[0xFF, 0x00]);
        for (t, b) in ext {
            v.extend_from_slice(&[*t, 0, (b.len() >> 8) as u8, b.len() as u8]);
            v.extend_from_slice(b);
        }
        v
    }

    /// The packed manifest's resource records and conditions block, as the
    /// kernel loader reads and checks them.
    fn packed_claims(bytes: &[u8]) -> (Vec<u8>, Vec<u8>) {
        use fluxor_abi::wire::fmod::{
            validate_conditions, ManifestLayout, FLAG_CONDITIONS, MANIFEST_FLAGS_AT,
            MANIFEST_HEADER_SIZE,
        };
        let at = MANIFEST_HEADER_SIZE + bytes[5] as usize * 4;
        let records = bytes[at..at + bytes[6] as usize * 4].to_vec();
        let block = if bytes[MANIFEST_FLAGS_AT] & FLAG_CONDITIONS != 0 {
            let from = ManifestLayout::read(bytes).expect("layout").conditions;
            let n = validate_conditions(&records, Some(&bytes[from..])).expect("valid block");
            bytes[from..from + n].to_vec()
        } else {
            validate_conditions(&records, None).expect("valid records");
            Vec::new()
        };
        (records, block)
    }

    /// Whether each packed record is required for `params`, by the
    /// kernel's evaluator over the packed bytes.
    fn required(bytes: &[u8], params: &[u8]) -> Vec<bool> {
        let (records, block) = packed_claims(bytes);
        records
            .chunks_exact(4)
            .enumerate()
            .map(|(i, r)| fluxor_abi::wire::fmod::claim_required(r, i as u8, &block, params))
            .collect()
    }

    fn packed(src: &str, schema: &[u8]) -> Vec<u8> {
        let mut m = parse_toml(src).expect("parse");
        m.resolve_conditions(schema).expect("resolve");
        m.abi_surface = Some([7u8; 32]);
        m.to_bytes()
    }

    /// A grant's `when` reaches the artifact as the kernel reads it: the
    /// parameter's tag, its values, and whether the schema default satisfies
    /// it. The kernel has no schema and no names, so if this resolution is
    /// wrong or missing the grant is simply never admitted.
    #[test]
    fn a_grant_condition_is_resolved_against_the_schema_and_packed() {
        use fluxor_abi::wire::fmod::{cond, grant_holds};
        let src = r#"
version = "1.0.0"
grants = [{ name = "counters", when = { aead = [1, 2] } }]
"#;
        let (word, bit) = grant_from_name("counters").expect("counters");
        let schema = schema_of(&[(7, 1, 0, "aead", &[])]);
        let bytes = packed(src, &schema);
        let back = Manifest::from_bytes(&bytes).expect("round trip");
        assert_eq!(
            back.conditions,
            vec![CondEntry {
                subject: if word == 0 {
                    cond::SUBJECT_CONTRACT_GRANT
                } else {
                    cond::SUBJECT_OP_GRANT
                },
                index: bit,
                param: 7,
                group: 0,
                flags: 0,
                values: CondValues::Int(vec![1, 2]),
            }]
        );
        let (_, block) = packed_claims(&bytes);
        let holds = |p: &[u8]| grant_holds(&block, word as u8, bit, p);
        assert!(holds(&tlv(&[(7, &[1, 0])], &[])), "aead = 1 seals");
        assert!(holds(&tlv(&[(7, &[2, 0])], &[])), "aead = 2 seals");
        assert!(!holds(&tlv(&[(7, &[0, 0])], &[])), "aead = 0 does not");
        assert!(
            !holds(&tlv(&[], &[])),
            "nor does an instance that sets none"
        );

        // A default that satisfies the condition: an instance configuring
        // nothing still needs the grant.
        let bytes = packed(src, &schema_of(&[(7, 1, 1, "aead", &[])]));
        let (_, block) = packed_claims(&bytes);
        assert!(grant_holds(&block, word as u8, bit, &tlv(&[], &[])));
    }

    /// The manifest's size is checked exactly, to refuse anything appended
    /// past the canonical offset. A variable-length block keeps that only if
    /// its length comes from its own bytes, so a manifest with conditions
    /// round-trips, signs, and one byte more is refused.
    #[test]
    fn a_conditions_manifest_is_exactly_its_size() {
        let src = r#"
version = "1.0.0"
grants = [{ name = "counters", when = { aead = [1, 2] } }]
"#;
        let bytes = packed(src, &schema_of(&[(3, 1, 0, "aead", &[])]));
        let back = Manifest::from_bytes(&bytes).expect("round-trips");
        assert_eq!(back.to_bytes(), bytes);
        let image = vec![0u8; fluxor_abi::wire::fmod::MODULE_HEADER_SIZE];
        assert!(
            fluxor_abi::wire::fmod::signing_envelope(&image, &bytes, |_| {}).is_ok(),
            "the signing envelope covers the block"
        );
        let mut slack = bytes.clone();
        slack.push(0);
        assert!(
            Manifest::from_bytes(&slack).is_err(),
            "a byte appended past the block must be refused, as it would be past an attestation"
        );
    }

    #[test]
    fn a_grant_condition_on_an_unknown_parameter_is_refused() {
        let src = r#"
version = "1.0.0"
grants = [{ name = "counters", when = { aeed = [1] } }]
"#;
        let mut m = parse_toml(src).expect("parse");
        let err = m
            .resolve_conditions(&schema_of(&[(7, 1, 0, "aead", &[])]))
            .expect_err("must refuse");
        let msg = format!("{err}");
        assert!(msg.contains("aeed"), "names the bad parameter: {msg}");
        assert!(msg.contains("aead"), "and what is declared: {msg}");
    }

    /// Every claim kind and entry kind packs and reads back: `REQUIRED`,
    /// `OPTIONAL`, and `CONDITIONAL` on an integer `when` (`INT_IN`), a
    /// string `when` (`STR_IN`), and `active_when_params` (`SET`, one group
    /// each, an embedded credential's extended tag among them).
    #[test]
    fn every_claim_kind_round_trips() {
        use fluxor_abi::wire::fmod::{claim, cond};
        let src = r#"
version = "1.0.0"

[[resources]]
requires_contract = "timer"
access = "read"

[[resources]]
requires_contract = "trust"
access = "read"
optional = true

[[resources]]
requires_contract = "key_custody"
access = "write"
when = { custody = ["token"] }

[[resources]]
requires_contract = "storage.namespace"
access = "read"
when = { label = ["x", "y"] }

[[resources]]
requires_contract = "key_vault"
access = "write"
active_when_params = ["cert_file", "label"]
"#;
        let schema = schema_of(&[
            (3, 0, 0, "custody", &[("software", 0), ("token", 1)]),
            (6, 3, 0, "cert_file", &[]),
            (5, 3, 0, "label", &[]),
        ]);
        let bytes = packed(src, &schema);
        let back = Manifest::from_bytes(&bytes).expect("round trip");
        let claims: Vec<u8> = back.resources.iter().map(|r| r.claim).collect();
        assert_eq!(
            claims,
            vec![
                claim::REQUIRED,
                claim::OPTIONAL,
                claim::CONDITIONAL,
                claim::CONDITIONAL,
                claim::CONDITIONAL
            ]
        );
        let entry = |index, param, group, flags, values| CondEntry {
            subject: cond::SUBJECT_CLAIM,
            index,
            param,
            group,
            flags,
            values,
        };
        assert_eq!(
            back.conditions,
            vec![
                entry(2, 3, 0, 0, CondValues::Int(vec![1])),
                entry(
                    3,
                    5,
                    0,
                    0,
                    CondValues::Str(vec![b"x".to_vec(), b"y".to_vec()])
                ),
                entry(4, 6, 0, 0, CondValues::Set),
                entry(
                    4,
                    crate::trust_anchors::TAG_CERT,
                    1,
                    cond::EXTENDED,
                    CondValues::Set
                ),
                entry(4, 5, 2, 0, CondValues::Set),
            ]
        );
        assert_eq!(back.to_bytes(), bytes, "the packed form reads back whole");
    }

    /// Claims decide "must be served" by the kernel's evaluator over the
    /// packed bytes: `custody` unset leaves the vault's `key_custody` claim
    /// unexercised and `token` exercises it; an optional claim never is; a
    /// `fs` claim is exercised by a path, never by an embedded credential,
    /// which still exercises the vault.
    #[test]
    fn claims_are_required_as_their_params_exercise_them() {
        let src = r#"
version = "1.0.0"

[[resources]]
requires_contract = "key_custody"
access = "write"
when = { custody = ["token"] }

[[resources]]
requires_contract = "trust"
access = "read"
optional = true

[[resources]]
requires_contract = "fs"
access = "read"
active_when_params = ["cert_file"]

[[resources]]
requires_contract = "key_vault"
access = "write"
active_when_params = ["cert_file"]
"#;
        let schema = schema_of(&[
            (3, 0, 0, "custody", &[("software", 0), ("token", 1)]),
            (6, 3, 0, "cert_file", &[]),
        ]);
        let bytes = packed(src, &schema);
        assert_eq!(
            required(&bytes, &tlv(&[], &[])),
            vec![false, false, false, false]
        );
        assert_eq!(
            required(&bytes, &tlv(&[(3, &[1])], &[])),
            vec![true, false, false, false],
            "custody: token"
        );
        assert_eq!(
            required(&bytes, &tlv(&[(6, b"/etc/c.der")], &[])),
            vec![false, false, true, true],
            "a path is read through fs and its key taken by the vault"
        );
        assert_eq!(
            required(
                &bytes,
                &tlv(&[], &[(crate::trust_anchors::TAG_CERT, b"der")])
            ),
            vec![false, false, false, true],
            "an embedded credential is never read through fs"
        );
    }

    /// Two `when` claims on one contract: the contract is required when
    /// either holds, each record answering for itself.
    #[test]
    fn two_when_claims_require_their_contract_on_either() {
        let src = r#"
version = "1.0.0"

[[resources]]
requires_contract = "key_custody"
access = "write"
when = { custody = ["token"] }

[[resources]]
requires_contract = "key_custody"
access = "write"
when = { mode = ["1"] }
"#;
        let schema = schema_of(&[
            (3, 0, 0, "custody", &[("software", 0), ("token", 1)]),
            (6, 0, 0, "mode", &[]),
        ]);
        let bytes = packed(src, &schema);
        let any = |p: &[u8]| required(&bytes, p).into_iter().any(|r| r);
        assert!(!any(&tlv(&[], &[])));
        assert!(any(&tlv(&[(3, &[1])], &[])), "custody: token");
        assert!(any(&tlv(&[(6, &[1])], &[])), "mode: 1");
    }

    /// A contract a module may provide is granted only through claims, so a
    /// grant condition on one is refused, as is a string `when` on a param
    /// whose value spans entries.
    #[test]
    fn conditions_the_kernel_could_not_read_are_refused() {
        let grant = r#"
version = "1.0.0"
grants = [{ name = "counters", when = { mode = [1] } }]
"#;
        let mut m = parse_toml(grant).expect("parse");
        m.scoped_grants[0].word = 0;
        m.scoped_grants[0].bit = fluxor_abi::registry::key_vault::ID as u8;
        let e = m
            .resolve_conditions(&schema_of(&[(6, 0, 0, "mode", &[])]))
            .expect_err("a claimable contract's grant condition");
        assert!(format!("{e}").contains("condition the claim"), "{e}");

        let chunked = r#"
version = "1.0.0"

[[resources]]
requires_contract = "key_vault"
access = "write"
when = { label = ["x"] }
"#;
        let mut m = parse_toml(chunked).expect("parse");
        let e = m
            .resolve_conditions(&schema_of(&[(5, 6, 0, "label", &[])]))
            .expect_err("STR_IN on a chunked param");
        assert!(format!("{e}").contains("StrChunked"), "{e}");
    }

    #[test]
    fn a_claim_condition_on_an_undeclared_param_or_value_is_refused() {
        let claim = |when: &str| {
            format!(
                "version = \"1.0.0\"\n[[resources]]\nrequires_contract = \"key_custody\"\naccess = \"write\"\nwhen = {when}\n"
            )
        };
        let schema = schema_of(&[(3, 0, 0, "custody", &[("software", 0), ("token", 1)])]);
        let mut m = parse_toml(&claim("{ custdy = [\"token\"] }")).expect("parse");
        let e = m.resolve_conditions(&schema).unwrap_err().to_string();
        assert!(e.contains("custdy"), "{e}");
        let mut m = parse_toml(&claim("{ custody = [\"tokn\"] }")).expect("parse");
        let e = m.resolve_conditions(&schema).unwrap_err().to_string();
        assert!(e.contains("tokn"), "{e}");
    }

    #[test]
    fn a_grant_scoped_to_an_undeclared_variant_is_refused() {
        let src = SCOPED_GRANT_MANIFEST.replace(r#"variants = ["disk"]"#, r#"variants = ["dsk"]"#);
        let err = parse_toml(&src).expect_err("a scope naming no variant must be refused");
        let msg = format!("{err}");
        assert!(
            msg.contains("dsk"),
            "the refusal names the bad scope: {msg}"
        );
    }

    /// apply_variant filters omitted ports from the embedded manifest
    /// while retained ports keep their already-resolved indices —
    /// omission leaves holes, never shifts (module code addresses
    /// ports positionally).
    #[test]
    fn variant_apply_filters_ports_and_keeps_indices() {
        let mut m = parse_toml(VARIANT_MANIFEST).expect("parse");
        assert_eq!(m.variants.len(), 2);
        assert_eq!(m.ports.len(), 3);

        m.apply_variant("audio").expect("apply");
        assert_eq!(m.ports.len(), 2);
        assert!(m.ports.iter().all(|p| p.name.as_deref() != Some("pixels")));
        // audio output keeps out[0]; the omitted pixels out[1] leaves a hole.
        let audio = m
            .ports
            .iter()
            .find(|p| p.name.as_deref() == Some("audio"))
            .expect("audio port");
        assert_eq!(audio.index, 0);

        // The default variant omits nothing.
        let mut full = parse_toml(VARIANT_MANIFEST).expect("parse");
        full.apply_variant("full").expect("apply full");
        assert_eq!(full.ports.len(), 3);
    }

    /// A panel whose feature set leaves an op out, in a variant.
    const VARIANT_FACTS_MANIFEST: &str = r#"
version = "1.0.0"

[[ports]]
name = "draw"
direction = "input"
content_type = "VideoDraw"

[ports.facts]
ops = ["fill_rect", "fill_path", "glyphs"]
glyph_formats = ["a8", "rgba8"]
max_resources = 64
resource_bytes = 65536
surfaces = { param = "surfaces" }

[[ports]]
name = "pixels"
direction = "output"
content_type = "VideoRaster"

[[variant]]
name = "full"
features = ["paths", "colour"]
default = true

[[variant]]
name = "flat"
features = []

[variant.ports.draw.facts]
ops = ["fill_rect", "glyphs"]
glyph_formats = "a8"
resource_bytes = 16384
surfaces = 0
"#;

    /// `[variant.ports.<name>.facts]` restates a port's facts for one
    /// variant: each fact it names replaces the module-scope one in the
    /// manifest `apply_variant` leaves (the one the variant's fmod embeds
    /// and the composer admits), a fact it leaves out stays, and a value
    /// replaces a param binding. The default variant keeps the port's own.
    #[test]
    fn variant_port_facts_override_the_ports_own_fact_by_fact() {
        let mut flat = parse_toml(VARIANT_FACTS_MANIFEST).expect("parse");
        let declared = flat.variants.iter().find(|v| v.name == "flat").unwrap();
        assert_eq!(declared.port_facts.len(), 1);
        flat.apply_variant("flat").expect("apply");
        let draw = flat
            .ports
            .iter()
            .find(|p| p.name.as_deref() == Some("draw"))
            .unwrap();
        fn strs(vs: &[String]) -> Vec<&str> {
            vs.iter().map(String::as_str).collect()
        }
        assert_eq!(strs(&draw.facts["ops"]), ["fill_rect", "glyphs"]);
        assert_eq!(strs(&draw.facts["glyph_formats"]), ["a8"]);
        assert_eq!(strs(&draw.facts["resource_bytes"]), ["16384"]);
        // Left alone by the variant.
        assert_eq!(strs(&draw.facts["max_resources"]), ["64"]);
        // A value in place of the module-scope binding.
        assert_eq!(strs(&draw.facts["surfaces"]), ["0"]);
        assert!(!draw.fact_params.contains_key("surfaces"));

        let mut full = parse_toml(VARIANT_FACTS_MANIFEST).expect("parse");
        full.apply_variant("full").expect("apply");
        let draw = &full.ports[0];
        assert_eq!(
            strs(&draw.facts["ops"]),
            ["fill_rect", "fill_path", "glyphs"]
        );
        assert_eq!(draw.fact_params["surfaces"], "surfaces");
        assert!(!draw.facts.contains_key("surfaces"));
    }

    /// A variant's port facts are held to the port's schema as
    /// `[ports.facts]` are, name the port, and are refused on a port the
    /// module does not declare, one the variant omits, or an empty table.
    #[test]
    fn variant_port_facts_are_checked_like_the_ports_own() {
        let err = |src: String| parse_toml(&src).expect_err("refused").to_string();
        let bad_fact = err(VARIANT_FACTS_MANIFEST.replace("resource_bytes = 16384", "opz = 3"));
        assert!(
            bad_fact.contains("variant 'flat'")
                && bad_fact.contains("[variant.ports.draw.facts]")
                && bad_fact.contains("unknown fact `opz`")
                && bad_fact.contains("Did you mean `ops`?"),
            "{bad_fact}"
        );
        let bad_value =
            err(VARIANT_FACTS_MANIFEST.replace("glyph_formats = \"a8\"", "glyph_formats = \"a2\""));
        assert!(bad_value.contains("`a2` is not admitted"), "{bad_value}");
        let unknown_port = err(VARIANT_FACTS_MANIFEST
            .replace("[variant.ports.draw.facts]", "[variant.ports.drawn.facts]"));
        assert!(
            unknown_port.contains("unknown port 'drawn'") && unknown_port.contains("draw, pixels"),
            "{unknown_port}"
        );
        let omitted = err(VARIANT_FACTS_MANIFEST.replace(
            "features = []\n",
            "features = []\nomit_ports = [\"draw\"]\n",
        ));
        assert!(omitted.contains("port 'draw', which it omits"), "{omitted}");
        let empty = err(VARIANT_FACTS_MANIFEST.replace(
            "[variant.ports.draw.facts]\nops = [\"fill_rect\", \"glyphs\"]\nglyph_formats = \"a8\"\nresource_bytes = 16384\nsurfaces = 0\n",
            "[variant.ports.draw.facts]\n",
        ));
        assert!(empty.contains("restates no fact"), "{empty}");
        // The raster port carries no `ops`.
        let wrong_port = err(VARIANT_FACTS_MANIFEST.replace(
            "[variant.ports.draw.facts]\nops = [\"fill_rect\", \"glyphs\"]\nglyph_formats = \"a8\"\nresource_bytes = 16384\nsurfaces = 0\n",
            "[variant.ports.pixels.facts]\nops = [\"fill_rect\"]\n",
        ));
        assert!(
            wrong_port.contains("unknown fact `ops` on `video.raster`"),
            "{wrong_port}"
        );
    }

    /// A consumer's `video.draw` facts are held to the rules among
    /// themselves at parse: an op that needs another op; a gradient op
    /// with fewer than 16 stops, or none declared; `layer` or `clip_path`
    /// with no room; a mask deeper than the layers. A producer declares
    /// what it may send and is held to none of it; a fact bound to a param
    /// passes.
    #[test]
    fn a_consumers_draw_facts_keep_the_op_implications_and_floors() {
        let consumer = |facts: &str| {
            parse_toml(&format!(
                "version = \"1.0.0\"\n[[ports]]\nname = \"draw\"\ndirection = \"input\"\n\
                 content_type = \"VideoDraw\"\n[ports.facts]\n{facts}\n"
            ))
            .map(|_| ())
            .map_err(|e| e.to_string())
        };
        let producer = |facts: &str| {
            parse_toml(&format!(
                "version = \"1.0.0\"\n[[ports]]\nname = \"draw\"\ndirection = \"output\"\n\
                 content_type = \"VideoDraw\"\n[ports.facts]\n{facts}\n"
            ))
            .map(|_| ())
            .map_err(|e| e.to_string())
        };
        let e = consumer("ops = [\"fill_path\", \"gradient_linear\"]\ngradient_stops = 15")
            .unwrap_err();
        assert!(
            e.contains("port `draw`")
                && e.contains("`gradient_linear`")
                && e.contains("`gradient_stops` must be at least 16"),
            "{e}"
        );
        let e = consumer("ops = [\"fill_path\", \"gradient_sweep\"]").unwrap_err();
        assert!(e.contains("`gradient_stops` must be at least 16"), "{e}");
        consumer("ops = [\"fill_path\", \"gradient_radial\"]\ngradient_stops = 16").unwrap();
        consumer(
            "ops = [\"fill_path\", \"gradient_radial\"]\ngradient_stops = { param = \"stops\" }",
        )
        .unwrap();
        for (op, needs) in [
            ("transform", "fill_path"),
            ("clip_path", "fill_path"),
            ("pattern", "pixmap"),
            ("dash", "stroke_path"),
            ("mask", "layer"),
            ("picture", "fill_path"),
        ] {
            let e = consumer(&format!(
                "ops = [\"{op}\"]\nlayer_depth = 2\nmask_depth = 1\nclip_paths = 1"
            ))
            .unwrap_err();
            assert!(
                e.contains(&format!("`{op}` without `{needs}`")),
                "{op}: {e}"
            );
        }
        consumer(
            "ops = [\"fill_path\", \"transform\", \"clip_path\", \"picture\"]\nclip_paths = 1",
        )
        .unwrap();
        let e = consumer("ops = [\"fill_path\", \"clip_path\"]").unwrap_err();
        assert!(e.contains("`clip_paths` must be at least 1"), "{e}");
        let e = consumer("ops = [\"layer\"]").unwrap_err();
        assert!(e.contains("`layer_depth` must be at least 1"), "{e}");
        let e = consumer("ops = [\"layer\", \"mask\"]\nlayer_depth = 1").unwrap_err();
        assert!(e.contains("`mask_depth` must be at least 1"), "{e}");
        let e =
            consumer("ops = [\"layer\", \"mask\"]\nlayer_depth = 1\nmask_depth = 2").unwrap_err();
        assert!(e.contains("`mask_depth` exceeds `layer_depth`"), "{e}");
        consumer("ops = [\"layer\", \"mask\"]\nlayer_depth = 2\nmask_depth = 2").unwrap();
        // A producer may declare any of it.
        producer("ops = [\"transform\", \"gradient_linear\", \"mask\"]\ngradient_stops = 2")
            .unwrap();
        // A variant's restatement is judged on the merged view: the port's
        // own stops stay when the variant restates only the ops, and an op
        // the variant adds needs what the port lacks.
        let variant = |port_facts: &str, variant_facts: &str| {
            parse_toml(&format!(
                "version = \"1.0.0\"\n[[ports]]\nname = \"draw\"\ndirection = \"input\"\n\
                 content_type = \"VideoDraw\"\n[ports.facts]\n{port_facts}\n\
                 [[variant]]\nname = \"full\"\nfeatures = []\ndefault = true\n\
                 [[variant]]\nname = \"rich\"\nfeatures = []\n\
                 [variant.ports.draw.facts]\n{variant_facts}\n"
            ))
            .map(|_| ())
            .map_err(|e| e.to_string())
        };
        variant(
            "ops = [\"fill_path\"]\ngradient_stops = 16",
            "ops = [\"fill_path\", \"gradient_linear\"]",
        )
        .unwrap();
        let e = variant(
            "ops = [\"fill_path\"]\ngradient_stops = 8",
            "ops = [\"fill_path\", \"gradient_linear\"]",
        )
        .unwrap_err();
        assert!(
            e.contains("variant 'rich'") && e.contains("`gradient_stops` must be at least 16"),
            "{e}"
        );
        let e = variant("ops = [\"fill_path\"]", "ops = [\"transform\"]").unwrap_err();
        assert!(e.contains("`transform` without `fill_path`"), "{e}");
    }

    /// Index stability across a hole: omitting an EARLIER output port
    /// must not renumber a later one.
    #[test]
    fn variant_omission_leaves_index_holes() {
        let src = r#"
version = "1.0.0"

[[ports]]
name = "first_out"
direction = "output"
content_type = "OctetStream"

[[ports]]
name = "second_out"
direction = "output"
content_type = "OctetStream"

[[variant]]
name = "trimmed"
features = ["a"]
omit_ports = ["first_out"]

[[variant]]
name = "full"
features = ["a", "b"]
default = true
"#;
        let mut m = parse_toml(src).expect("parse");
        m.apply_variant("trimmed").expect("apply");
        assert_eq!(m.ports.len(), 1);
        // second_out keeps out[1] even though out[0] is gone.
        assert_eq!(m.ports[0].name.as_deref(), Some("second_out"));
        assert_eq!(m.ports[0].index, 1);
    }

    /// A module for three targets with a variant, `wide`, for two of them.
    const NARROW_VARIANT: &str = r#"
version = "1.0.0"
hardware_targets = ["rp2350", "bcm2712", "wasm"]

[[variant]]
name = "small"
features = []
default = true

[[variant]]
name = "wide"
features = ["wide"]
hardware_targets = ["bcm2712", "wasm"]
[variant.capacities]
heap_per_param = { base = { default = 70000, aarch64 = 80000 } }

[[variant]]
name = "tiny"
features = []

[capacities]
heap_per_param = { base = 512, params = [{ tag = 1, default = 8, bytes_each = 100 }] }
"#;

    fn runtimes(names: &[&str]) -> u16 {
        let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
        crate::runtime_abi::runtime_mask(&names)
    }

    /// A variant's own `hardware_targets` are what its artefact embeds; one
    /// that states none is built for its module's.
    #[test]
    fn a_variant_s_artefact_embeds_the_targets_it_is_built_for() {
        let m = parse_toml(NARROW_VARIANT).expect("parse");
        let all = runtimes(&["rp2350", "bcm2712", "wasm"]);
        assert_eq!(m.hardware_targets, all);
        for (variant, mask) in [
            ("small", all),
            ("wide", runtimes(&["bcm2712", "wasm"])),
            ("tiny", all),
        ] {
            let mut v = m.clone();
            v.apply_variant(variant).expect("a declared variant");
            assert_eq!(v.hardware_targets, mask, "{variant}");
            let embedded = Manifest::from_bytes(&v.to_bytes()).expect("round trip");
            assert_eq!(embedded.hardware_targets, mask, "{variant}");
        }
    }

    /// An empty list, a name that is no target, a target the module does not
    /// name, and a default variant that leaves one of the module's out are
    /// refused, naming the variant and the target.
    #[test]
    fn a_variant_s_targets_are_part_of_its_module_s() {
        let wide = "hardware_targets = [\"bcm2712\", \"wasm\"]";
        let refused = |list: &str| {
            parse_toml(&NARROW_VARIANT.replace(wide, list))
                .expect_err(list)
                .to_string()
        };
        let e = refused("hardware_targets = []");
        assert!(e.contains("'wide'") && e.contains("empty"), "{e}");
        let e = refused("hardware_targets = [\"wasn\"]");
        assert!(e.contains("'wide'") && e.contains("wasn"), "{e}");
        let e = refused("hardware_targets = [\"wasm\", \"rp2040\"]");
        assert!(
            e.contains("'wide' names `rp2040`") && e.contains("`rp2350`, `bcm2712`, `wasm`"),
            "{e}"
        );

        let default = |list: &str| {
            parse_toml(&NARROW_VARIANT.replace(
                "default = true\n",
                &format!("default = true\nhardware_targets = [{list}]\n"),
            ))
        };
        let e = default("\"bcm2712\", \"wasm\"")
            .expect_err("no plain artefact on rp2350")
            .to_string();
        assert!(e.contains("'small'") && e.contains("`rp2350`"), "{e}");
        default("\"bcm2712\", \"rp2350\", \"wasm\"").expect("all of the module's");
        // A module that names no target runs on every one: a part of that is
        // any target, and never the whole.
        let portable = NARROW_VARIANT.replace(
            "hardware_targets = [\"rp2350\", \"bcm2712\", \"wasm\"]\n",
            "",
        );
        let mut m = parse_toml(&portable).expect("a portable module's variant");
        m.apply_variant("wide").expect("apply");
        assert_eq!(m.hardware_targets, runtimes(&["bcm2712", "wasm"]));
    }

    /// A per-target capacity of a variant answers for the ABIs the variant
    /// is built for: the module's manifest reads at another, where the
    /// table has no value and there is no such build.
    #[test]
    fn a_variant_s_capacities_answer_for_its_own_targets() {
        let own = NARROW_VARIANT.replace(
            "default = 70000, aarch64 = 80000",
            "aarch64 = 80000, wasm32 = 90000",
        );
        let base = |abi: &str| {
            let mut m = Manifest::from_toml_str_for_target(&own, Some(abi))
                .unwrap_or_else(|e| panic!("{abi}: {e}"));
            m.apply_variant("wide").expect("apply");
            m.heap_per_param.and_then(|r| r.base)
        };
        assert_eq!(base("aarch64"), Some(80000));
        assert_eq!(base("wasm32"), Some(90000));
        assert_eq!(base("thumbv8m"), Some(512), "the module's");
        // Built for all three, the table lacks one.
        let e = Manifest::from_toml_str_for_target(
            &own.replace("hardware_targets = [\"bcm2712\", \"wasm\"]\n", ""),
            Some("thumbv8m"),
        )
        .expect_err("no value for thumbv8m")
        .to_string();
        assert!(e.contains("variant.wide.capacities"), "{e}");
    }

    /// A variant asked for where it does not run is refused with the
    /// variants that do; where no variant runs, that is the module's
    /// placement to refuse.
    #[test]
    fn a_variant_elsewhere_names_the_variants_that_run_there() {
        let mut m = parse_toml(NARROW_VARIANT).expect("parse");
        m.apply_variant("wide").expect("apply");
        let on = |id: &str| {
            let bit = runtimes(&[id]);
            m.variant_refusal("scene", id, &|mask| mask & bit != 0)
        };
        assert_eq!(on("wasm"), None);
        assert_eq!(on("rp2040"), None);
        let e = on("rp2350").expect("refused");
        assert!(
            e.contains("variant 'wide' of scene runs on `bcm2712`, `wasm`, not on `rp2350`")
                && e.ends_with("'small' (the default), 'tiny'"),
            "{e}"
        );
    }

    #[test]
    fn variant_unknown_name_is_an_error() {
        let mut m = parse_toml(VARIANT_MANIFEST).expect("parse");
        let err = m.apply_variant("nope").unwrap_err().to_string();
        assert!(err.contains("unknown variant"), "got: {err}");
        assert!(err.contains("audio"), "should list declared names: {err}");
    }

    #[test]
    fn variant_table_needs_exactly_one_default() {
        let src = VARIANT_MANIFEST.replace("default = true", "");
        let err = parse_toml(&src).unwrap_err().to_string();
        assert!(err.contains("exactly one `default = true`"), "got: {err}");
    }

    #[test]
    fn variant_omit_unknown_port_is_an_error() {
        let src = VARIANT_MANIFEST.replace("omit_ports = [\"pixels\"]", "omit_ports = [\"nope\"]");
        let err = parse_toml(&src).unwrap_err().to_string();
        assert!(err.contains("omits unknown port"), "got: {err}");
    }

    #[test]
    fn variant_missing_features_key_is_an_error() {
        let src = VARIANT_MANIFEST.replace("features = [\"wav\", \"mp3\"]\n", "");
        let err = parse_toml(&src).unwrap_err().to_string();
        assert!(err.contains("declares no features"), "got: {err}");
    }

    /// An EXPLICIT `features = []` is a deliberate base-surface-only variant
    /// (otel-min: the fxtl path with no OTLP encoder in flash) — allowed,
    /// unlike a forgotten `features` key.
    #[test]
    fn variant_explicit_empty_features_is_allowed() {
        let src = VARIANT_MANIFEST.replace("features = [\"wav\", \"mp3\"]", "features = []");
        parse_toml(&src).expect("explicit empty feature set parses");
    }

    /// A typo'd key in a [[variant]] row must fail parsing, not be
    /// silently ignored (a dropped `omit_ports` would ship a variant
    /// advertising ports it doesn't carry).
    #[test]
    fn variant_unknown_key_is_an_error() {
        let src = VARIANT_MANIFEST.replace("omit_ports = [\"pixels\"]", "omit_port = [\"pixels\"]");
        assert!(
            parse_toml(&src).is_err(),
            "unknown [[variant]] key must fail parsing"
        );
    }

    #[test]
    fn rejects_params_on_a_code_manifest() {
        let src = r#"
version = "1.0.0"
hardware_targets = ["process"]

[[ports]]
name = "stream"
direction = "output"
content_type = "OctetStream"

[[params]]
name = "x"
tag = 10
type = "u32"
default = 1
"#;
        let err = parse_toml(src).unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("a PIC module embeds its param schema via `define_params!`")
                && msg.contains("param 'x'"),
            "unexpected message: {msg}",
        );
    }

    /// A PIC manifest's `[[params]]` may mark a param required, alongside
    /// one that takes an asset, and state nothing else about either.
    #[test]
    fn a_pic_manifest_marks_its_required_params() {
        let m = Manifest::from_toml_str_for_target(
            "version = \"1.0.0\"\n[[params]]\nname = \"width\"\nrequired = true\n\n\
             [[params]]\nname = \"file\"\nasset = true\n",
            None,
        )
        .expect("parses");
        assert_eq!(m.required_params, ["width"]);
        assert_eq!(m.asset_params, ["file"]);
        assert!(m.asset_list_params.is_empty());
        let m = Manifest::from_toml_str_for_target(
            "version = \"1.0.0\"\n[[params]]\nname = \"fonts\"\nasset = \"list\"\n\n\
             [[params]]\nname = \"doc\"\nasset = true\n",
            None,
        )
        .expect("parses");
        assert_eq!(m.asset_params, ["fonts", "doc"]);
        assert_eq!(m.asset_list_params, ["fonts"]);
        let err = Manifest::from_toml_str_for_target(
            "version = \"1.0.0\"\n[[params]]\nname = \"fonts\"\nasset = \"many\"\n",
            None,
        )
        .expect_err("one word");
        assert!(
            err.to_string().contains("true (one asset) or \"list\""),
            "{err}"
        );
        assert!(m.params.is_empty(), "a PIC module's schema is its own");
        let err = Manifest::from_toml_str_for_target(
            "version = \"1.0.0\"\n[[params]]\nname = \"width\"\nrequired = true\ntype = \"u16\"\n",
            None,
        )
        .expect_err("a type is the schema's");
        assert!(err.to_string().contains("state nothing else"), "{err}");
    }

    /// A minimal `[host_provider]` table, for manifests of a host-provider
    /// module.
    const HOST_PROVIDER: &str = "[host_provider]\nruntime = \"fluxor-provider-example\"\n";

    /// `builtin` is no implementation kind: the parser refuses the key on
    /// any manifest, naming the table that declares a module with no `.fmod`.
    #[test]
    fn builtin_is_no_manifest_key() {
        for targets in [
            "hardware_targets = [\"process\"]\n",
            "hardware_targets = [\"wasm\"]\n",
            "",
        ] {
            for value in ["true", "false"] {
                let err = Manifest::from_toml_str_for_target(
                    &format!("version = \"1.0.0\"\n{targets}builtin = {value}\n"),
                    None,
                )
                .expect_err(targets)
                .to_string();
                assert!(err.contains("[host_provider]"), "{err}");
            }
        }
    }

    #[test]
    fn a_host_provider_module_parses_and_refuses_builtin() {
        let served = r#"
version = "1.0.0"
hardware_targets = ["process"]

[host_provider]
runtime = "fluxor-provider-example"
channels = [{ output = "events", entry = "OctetStream:bytes:16" }]

[[ports]]
name = "events"
direction = "output"
content_type = "OctetStream"

[[params]]
name = "path"
tag = 10
type = "str"
default = ""
"#;
        let m = Manifest::from_toml_str_for_target(served, None).expect("a served module parses");
        assert!(m.host_provider.is_some(), "a served module has no `.fmod`");
        assert_eq!(m.params.len(), 1, "it carries its own param schema");
        // The target's `host_providers` fact gates where it composes, not
        // its manifest's `hardware_targets`.
        let wasm = served.replacen("[\"process\"]", "[\"wasm\"]", 1);
        Manifest::from_toml_str_for_target(&wasm, None).expect("parses on any runtime");
        let both = served.replacen(
            "version = \"1.0.0\"\n",
            "version = \"1.0.0\"\nbuiltin = true\n",
            1,
        );
        let err = Manifest::from_toml_str_for_target(&both, None)
            .expect_err("`builtin` beside `[host_provider]` is refused")
            .to_string();
        assert!(err.contains("[host_provider]"), "{err}");
    }

    /// A channel of the table carries fixed-role records alone: one stating
    /// socket traffic is refused.
    #[test]
    fn socket_traffic_on_a_channel_is_refused() {
        let table = |entry: &str| {
            format!(
                "version = \"1.0.0\"\n{HOST_PROVIDER}channels = [\
                 {{ output = \"addr_evt\", entry = \"NetProto:tlv16:265\" }}, \
                 {{ output = \"net_out\", entry = \"{entry}\" }}]\n"
            )
        };
        Manifest::from_toml_str_for_target(&table("NetProto:tlv16:1483"), None)
            .expect("a fixed-role channel");
        let err = Manifest::from_toml_str_for_target(&table("NetProto:tlv16:65538"), None)
            .expect_err("socket traffic")
            .to_string();
        assert!(err.contains("entry 1 states socket traffic"), "{err}");
    }

    /// A host-provider module's overload is one the lane implements.
    #[test]
    fn a_host_provider_overload_is_one_the_lane_implements() {
        for ok in ["block", "drop_oldest", "drop_newest"] {
            Manifest::from_toml_str_for_target(
                &format!("version = \"1.0.0\"\n{HOST_PROVIDER}overload = \"{ok}\"\n"),
                None,
            )
            .expect(ok);
        }
        let err = Manifest::from_toml_str_for_target(
            &format!("version = \"1.0.0\"\n{HOST_PROVIDER}overload = \"spill\"\n"),
            None,
        )
        .expect_err("no such overload")
        .to_string();
        assert!(err.contains("spill"), "{err}");
    }

    /// A link stands beside an output one of the provider's channels carries,
    /// and is named once.
    #[test]
    fn a_host_provider_link_is_an_output_a_channel_carries() {
        let table = |links: &str| {
            format!(
                "version = \"1.0.0\"\n{HOST_PROVIDER}channels = [\
                 {{ output = \"pictures\", entry = \"OctetStream:bytes:16\" }}, \
                 {{ input = \"answers\", entry = \"OctetStream:bytes:16\" }}]\n\
                 links = [{links}]\n"
            )
        };
        let m = Manifest::from_toml_str_for_target(&table("\"pictures\""), None)
            .expect("an output a channel carries");
        assert_eq!(m.host_provider.expect("the table").links, ["pictures"]);
        for (links, says) in [
            ("\"answers\"", "`answers`, which no channel carries"),
            ("\"frames\"", "`frames`, which no channel carries"),
            ("\"pictures\", \"pictures\"", "`pictures` twice"),
        ] {
            let err = Manifest::from_toml_str_for_target(&table(links), None)
                .expect_err(links)
                .to_string();
            assert!(err.contains(says), "{err}");
        }
    }

    /// A host-provider module's privileges are names the host grants; the
    /// build refuses any other and carries the rest as record bits.
    #[test]
    fn a_host_provider_privilege_is_one_a_host_grants() {
        use fluxor_contracts::host_provider::privilege as p;
        let m = Manifest::from_toml_str_for_target(
            &format!(
                "version = \"1.0.0\"\n{HOST_PROVIDER}privileges = [\"network_admin\", \"low_ports\"]\n"
            ),
            None,
        )
        .expect("known privileges");
        assert_eq!(
            m.host_provider.unwrap().privilege_bits(),
            Ok(p::NETWORK_ADMIN | p::LOW_PORTS)
        );
        let err = Manifest::from_toml_str_for_target(
            &format!("version = \"1.0.0\"\n{HOST_PROVIDER}privileges = [\"sys_admin\"]\n"),
            None,
        )
        .expect_err("no such privilege")
        .to_string();
        assert!(err.contains("sys_admin"), "{err}");
        // The refusal lists every name a host grants.
        for name in p::NAMES {
            assert!(err.contains(&format!("`{name}`")), "{name}: {err}");
            assert!(p::from_name(name).is_some(), "{name}");
        }
    }

    #[test]
    fn accepts_params_on_host_provider_manifest() {
        let src = r#"
version = "1.0.0"
hardware_targets = ["process"]

[host_provider]
runtime = "fluxor-provider-example"

[[ports]]
name = "stream"
direction = "output"
content_type = "OctetStream"

[[params]]
name = "width"
tag = 10
type = "u32"
default = 480
range = [1, 4096]

[[params]]
name = "scale_mode"
tag = 11
type = "enum"
values = ["fit", "stretch"]
default = "fit"

[[params]]
name = "path"
tag = 12
type = "str"
required = true
"#;
        let m = parse_toml(src).expect("parse");
        assert!(m.host_provider.is_some());
        assert_eq!(m.params.len(), 3);
        // Tags come from the manifest, not from declaration position.
        assert_eq!(m.params[0].tag, 10);
        assert_eq!(m.params[1].tag, 11);
        assert_eq!(m.params[2].tag, 12);
        // Range honored.
        assert_eq!(m.params[0].range, Some((1, 4096)));
        // Enum value table.
        assert_eq!(m.params[1].enum_values.len(), 2);
        assert_eq!(m.params[1].enum_values[0].1, 0); // fit -> 0
        assert_eq!(m.params[1].enum_values[1].1, 1); // stretch -> 1
        assert_eq!(m.params[1].default_num, 0); // fit
                                                // required honored.
        assert!(m.params[2].required);
        assert!(!m.params[0].required);
    }

    #[test]
    fn rejects_required_with_default() {
        let src = r#"
version = "1.0.0"
hardware_targets = ["process"]

[host_provider]
runtime = "fluxor-provider-example"

[[params]]
name = "path"
tag = 10
type = "str"
default = "/tmp/foo"
required = true
"#;
        let err = parse_toml(src).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("mutually exclusive"), "unexpected: {msg}");
    }

    /// The ABI-surface attestation block must round-trip through the binary
    /// codec, coexist with integrity+signature blocks (it is appended LAST,
    /// so the kernel's offset math over earlier blocks is untouched), and
    /// stay optional for a manifest that carries no attestation.
    #[test]
    fn abi_surface_attestation_round_trips() {
        let mut m = Manifest {
            integrity_hash: Some([0x11; 32]),
            signature: Some([0x22; 64]),
            signer_fp: Some([0x33; 32]),
            abi_surface: Some([0x44; 32]),
            ..Manifest::default()
        };
        let bytes = m.to_bytes();
        let back = Manifest::from_bytes(&bytes).expect("decode");
        assert_eq!(back.abi_surface, Some([0x44; 32]));
        assert_eq!(back.integrity_hash, Some([0x11; 32]));
        assert_eq!(back.signature, Some([0x22; 64]));
        assert_eq!(back.signer_fp, Some([0x33; 32]));

        // A manifest with no attestation round-trips as None.
        m.abi_surface = None;
        let back = Manifest::from_bytes(&m.to_bytes()).expect("decode unattested");
        assert_eq!(back.abi_surface, None);

        // Truncating the attestation block is rejected.
        m.abi_surface = Some([0x44; 32]);
        let bytes = m.to_bytes();
        assert!(Manifest::from_bytes(&bytes[..bytes.len() - 1]).is_err());
    }

    /// Module-scope `[capacities]` resolve per module ABI like port
    /// capacities do, fall back to `default` for an unlisted ABI, and reject
    /// an unknown key so a typo can't silently hand back `default`.
    #[test]
    fn module_capacities_resolve_per_abi() {
        const TOML: &str = r#"
version = "1.0.0"
hardware_targets = ["bcm2712", "rp2350"]

[capacities]
idtable = { default = 2048, aarch64 = 4096 }
scratch = 512
"#;
        let big = Manifest::from_toml_str_for_target(TOML, Some("aarch64")).expect("aarch64");
        assert_eq!(big.capacities["idtable"], 4096);
        assert_eq!(big.capacities["scratch"], 512);

        let small = Manifest::from_toml_str_for_target(TOML, Some("thumbv8m")).expect("thumbv8m");
        assert_eq!(small.capacities["idtable"], 2048);

        let none = Manifest::from_toml_str_for_target(TOML, None).expect("no ABI");
        assert_eq!(none.capacities["idtable"], 2048);

        let silicon = "version = \"1.0.0\"\n[capacities]\nidtable = { default = 1, bcm2712 = 2 }\n";
        let err = Manifest::from_toml_str_for_target(silicon, Some("aarch64"))
            .expect_err("a silicon key is not an ABI key")
            .to_string();
        assert!(
            err.contains("capacities.idtable"),
            "error should name the offending capacity: {err}"
        );
    }

    /// A variant states its own `base` for the module-scope
    /// `heap_per_param` rule (a workspace only its feature set carries);
    /// the counted params stay module scope, and a variant cannot restate
    /// them.
    #[test]
    fn a_variant_changes_the_heap_per_param_base_alone() {
        const TOML: &str = r#"
version = "1.0.0"
hardware_targets = ["bcm2712"]

[[variant]]
name = "small"
features = []
default = true

[[variant]]
name = "big"
features = ["big"]
[variant.capacities]
heap_per_param = { base = { default = 70000, aarch64 = 80000 } }

[capacities]
heap_per_param = { base = 512, params = [{ tag = 1, default = 8, bytes_each = 100 }] }
"#;
        let m = Manifest::from_toml_str_for_target(TOML, Some("aarch64")).expect("parses");
        assert_eq!(m.heap_per_param.as_ref().and_then(|r| r.base), Some(512));
        let mut big = m.clone();
        big.apply_variant("big").expect("big");
        let rule = big.heap_per_param.as_ref().expect("rule");
        assert_eq!(rule.base, Some(80000));
        assert_eq!(rule.params, m.heap_per_param.as_ref().unwrap().params);
        let mut small = m.clone();
        small.apply_variant("small").expect("small");
        assert_eq!(small.heap_per_param, m.heap_per_param);

        // A variant whose build lays an entry out smaller restates what the
        // entry costs; the count stays the module scope's.
        let restated = TOML.replace(
            "heap_per_param = { base = { default = 70000, aarch64 = 80000 } }",
            "heap_per_param = { base = 1, params = [{ tag = 1, default = 8, bytes_each = 60 }] }",
        );
        let m = Manifest::from_toml_str_for_target(&restated, Some("aarch64")).expect("parses");
        let mut big = m.clone();
        big.apply_variant("big").expect("big");
        let rule = big.heap_per_param.as_ref().expect("rule");
        assert_eq!(
            rule.params,
            vec![HeapParamTerm {
                tag: 1,
                default: 8,
                bytes_each: 60
            }],
            "the restated cost replaces the module scope's, never adds a term"
        );
        let mut small = m.clone();
        small.apply_variant("small").expect("small");
        assert_eq!(
            small.heap_per_param.as_ref().unwrap().params[0].bytes_each,
            100
        );
        let recounted = restated.replace(
            "default = 8, bytes_each = 60",
            "default = 9, bytes_each = 60",
        );
        let e = Manifest::from_toml_str_for_target(&recounted, Some("aarch64")).unwrap_err();
        assert!(
            e.to_string()
                .contains("a variant restates only what an entry costs"),
            "{e}"
        );
        let e = Manifest::from_toml_str_for_target(
            &TOML.replace("{ default = 70000, aarch64 = 80000 }", "1, tags = [1]"),
            Some("aarch64"),
        )
        .unwrap_err();
        assert!(e.to_string().contains("module-scope terms stay"), "{e}");
        let no_rule = TOML.replace(
            "heap_per_param = { base = 512, params = [{ tag = 1, default = 8, bytes_each = 100 }] }",
            "",
        );
        let e = Manifest::from_toml_str_for_target(&no_rule, Some("aarch64")).unwrap_err();
        assert!(e.to_string().contains("no heap_per_param rule"), "{e}");
    }

    /// A variant counts the params only its feature set has: its terms are
    /// added to the module-scope rule in that variant's manifest alone, and
    /// a term needs a module-scope rule to join.
    #[test]
    fn a_variant_adds_terms_for_params_only_its_build_has() {
        const TOML: &str = r#"
version = "1.0.0"
hardware_targets = ["bcm2712"]

[[variant]]
name = "plain"
features = []
default = true

[[variant]]
name = "buffers"
features = ["buffers"]
[variant.capacities]
heap_per_param = { params = [{ tag = 2, default = 1, bytes_each = { default = 30720, aarch64 = 61440 } }] }

[capacities]
heap_per_param = { base = 512, params = [{ tag = 1, default = 8, bytes_each = 100 }] }
"#;
        let m = Manifest::from_toml_str_for_target(TOML, Some("aarch64")).expect("parses");
        let mut plain = m.clone();
        plain.apply_variant("plain").expect("plain");
        assert_eq!(plain.heap_per_param, m.heap_per_param);
        let mut buffers = m.clone();
        buffers.apply_variant("buffers").expect("buffers");
        let rule = buffers.heap_per_param.as_ref().expect("rule");
        assert_eq!(rule.base, Some(512));
        assert_eq!(
            rule.params,
            vec![
                HeapParamTerm {
                    tag: 1,
                    default: 8,
                    bytes_each: 100
                },
                HeapParamTerm {
                    tag: 2,
                    default: 1,
                    bytes_each: 61440
                },
            ]
        );
        let no_rule = TOML.replace(
            "heap_per_param = { base = 512, params = [{ tag = 1, default = 8, bytes_each = 100 }] }",
            "",
        );
        let e = Manifest::from_toml_str_for_target(&no_rule, Some("aarch64")).unwrap_err();
        assert!(e.to_string().contains("no heap_per_param rule"), "{e}");
    }

    /// `[capacities] heap_from_params` resolves per ABI like any capacity,
    /// and a variant's `[variant.capacities]` changes only the fields it
    /// names.
    #[test]
    fn heap_from_params_resolves_per_abi_and_variant() {
        const TOML: &str = r#"
version = "1.0.0"
hardware_targets = ["bcm2712", "rp2350"]

[[variant]]
name = "full"
features = []
default = true

[[variant]]
name = "slim"
features = []
[variant.capacities]
heap_from_params = { base = { default = 500, aarch64 = 5000 } }
store_subscriptions = 3

[capacities]
heap_from_params = { tags = [2, 11], base = { default = 900, aarch64 = 9000 }, included = { default = 40, aarch64 = 400 } }
store_subscriptions = 1
"#;
        let m = Manifest::from_toml_str_for_target(TOML, Some("aarch64")).expect("aarch64");
        let rule = m.heap_from_params.clone().expect("rule");
        assert_eq!(
            rule,
            HeapFromParams {
                tags: vec![2, 11],
                base: 9000,
                included: 400
            }
        );
        // At or under `included` the type's own cap holds them: no tag.
        assert_eq!(rule.derived_cap(0), None);
        assert_eq!(rule.derived_cap(400), None);
        // Past it, `base` grows by exactly the excess.
        assert_eq!(rule.derived_cap(401), Some(9001));
        assert_eq!(rule.need_for(100), 8700);

        let small = Manifest::from_toml_str_for_target(TOML, Some("thumbv8m")).expect("thumb");
        assert_eq!(small.heap_from_params.as_ref().unwrap().base, 900);
        assert_eq!(small.heap_from_params.as_ref().unwrap().included, 40);

        let mut slim = m.clone();
        slim.apply_variant("slim").expect("slim");
        let r = slim.heap_from_params.as_ref().unwrap();
        assert_eq!(
            (r.tags.clone(), r.base, r.included),
            (vec![2, 11], 5000, 400)
        );
        assert_eq!(slim.capacities["store_subscriptions"], 3);
        let mut full = m.clone();
        full.apply_variant("full").expect("full");
        assert_eq!(full.heap_from_params, m.heap_from_params);

        // The rule counts every chunk under its tags, as the module's
        // `parse_tlv` walk would, and stops at the end marker.
        let tlv = [
            0xFE, 0x01, 0, 0, 2, 3, b'a', b'b', b'c', 5, 1, 9, 11, 2, b'x', b'y', 0xFF, 0, 2, 1, 0,
        ];
        assert_eq!(rule.declared_bytes(&tlv), 5);

        for (bad, why) in [
            (
                "[capacities]\nheap_from_params = { base = 1 }\n",
                "names no `tags`",
            ),
            (
                "[capacities]\nheap_from_params = { tags = [2] }\n",
                "has no `base`",
            ),
            ("[capacities]\nheap_from_params = 5\n", "is a table"),
            (
                "[capacities]\nheap_from_params = { tags = [0xEF], base = 1 }\n",
                "reserved for kernel metadata",
            ),
            (
                "[capacities]\nheap_from_params = { tags = [0xEE], base = 1 }\n",
                "tag 0xee is reserved for kernel metadata (0xed..=0xff)",
            ),
            (
                "[capacities]\nscratch = { tags = [2], base = 1 }\n",
                "take a rule table",
            ),
            (
                "[capacities]\nheap_from_params = { tags = [2], base = 1, per_byte = 2 }\n",
                "",
            ),
        ] {
            let src = format!("version = \"1.0.0\"\n{bad}");
            let err = Manifest::from_toml_str_for_target(&src, Some("aarch64"))
                .expect_err(bad)
                .to_string();
            assert!(err.contains(why), "{bad}: {err}");
        }
    }

    /// `demand_from_params` and `heap_per_demand` parse at module scope,
    /// resolve per ABI, and refuse what they cannot mean: a demand rule beside
    /// its pool's constant, two rules for one pool, and a constant store
    /// subscriber that attests `resume_after_fault`.
    #[test]
    fn demand_rules_parse_and_refuse() {
        const TOML: &str = "version = \"1.0.0\"\n[capacities]\n\
            demand_from_params = { pool = \"store_subs\", tags = [2, 5] }\n\
            heap_per_demand = { pool = \"store_subs\", bytes_each = { default = 96, thumbv6m = 48 }, base = 4096 }\n";
        let m = Manifest::from_toml_str_for_target(TOML, Some("aarch64")).unwrap();
        assert_eq!(
            m.demand_from_params,
            vec![DemandFromParams {
                pool: "store_subs".into(),
                tags: vec![2, 5],
                split: ",".into(),
                each: 1,
            }]
        );
        assert_eq!(
            m.heap_per_demand,
            Some(HeapPerDemand {
                pool: "store_subs".into(),
                bytes_each: 96,
                base: Some(4096),
            })
        );
        let small = Manifest::from_toml_str_for_target(TOML, Some("thumbv6m")).unwrap();
        assert_eq!(small.heap_per_demand.unwrap().bytes_each, 48);
        // One rule per pool, as an array; a type whose demand a rule counts
        // may attest — the composer decides restart per instance.
        let m = Manifest::from_toml_str_for_target(
            "version = \"1.0.0\"\nresume_after_fault = true\n[capacities]\n\
             demand_from_params = [{ pool = \"store_subs\", tags = [5] }, \
             { pool = \"events\", tags = [5], each = 2 }]\n",
            Some("aarch64"),
        )
        .expect("per-instance demand");
        assert_eq!(
            m.demand_from_params
                .iter()
                .map(|r| (r.pool.as_str(), r.each))
                .collect::<Vec<_>>(),
            [("store_subs", 1), ("events", 2)]
        );
        // A store module that subscribes to nothing may attest.
        Manifest::from_toml_str_for_target(
            "version = \"1.0.0\"\nresume_after_fault = true\n[capacities]\nstore_subscriptions = 0\n",
            Some("aarch64"),
        )
        .expect("no subscriptions, nothing a restart loses");

        for (bad, why) in [
            (
                "[capacities]\ndemand_from_params = { pool = \"channels\", tags = [2] }\n",
                "not a pool a module declares demand on",
            ),
            (
                "[capacities]\ndemand_from_params = { pool = \"store_subs\", tags = [] }\n",
                "names no `tags`",
            ),
            (
                "[capacities]\ndemand_from_params = { pool = \"store_subs\", tags = [0xEF] }\n",
                "reserved for kernel metadata",
            ),
            (
                "[capacities]\ndemand_from_params = { pool = \"store_subs\", tags = [2], split = \"\" }\n",
                "split is empty",
            ),
            (
                "[capacities]\ndemand_from_params = { pool = \"store_subs\", tags = [2], each = 0 }\n",
                "each is 0",
            ),
            (
                "[capacities]\nheap_per_demand = { pool = \"channels\", bytes_each = 8, base = 1 }\n",
                "cannot size a heap",
            ),
            (
                "[capacities]\nheap_per_demand = { pool = \"state_arena\", bytes_each = 8, base = 1 }\n",
                "cannot size a heap",
            ),
            (
                "[capacities]\nheap_per_demand = { pool = \"store_subs\", bytes_each = 8 }\n",
                "has no `base`",
            ),
            (
                "[capacities]\nheap_from_params = { tags = [2], base = 9 }\n\
                 heap_per_demand = { pool = \"store_subs\", bytes_each = 8, base = 9 }\n",
                "drop `base` here",
            ),
            ("[capacities]\nheap_per_demand = 5\n", "is a table"),
            (
                "[capacities]\nstore_subscriptions = 2\n\
                 demand_from_params = { pool = \"store_subs\", tags = [2] }\n",
                "capacities.store_subscriptions and capacities.demand_from_params",
            ),
            (
                "[capacities]\ndemand_from_params = { pool = \"store_subs\", tags = [2] }\n\
                 [[variant]]\nname = \"a\"\nfeatures = []\ndefault = true\n\
                 [variant.capacities]\nstore_subscriptions = 1\n",
                "variant.a.capacities.store_subscriptions and",
            ),
            (
                "resume_after_fault = true\n[capacities]\nstore_subscriptions = 1\n",
                "`capacities.store_subscriptions` cannot both hold",
            ),
            (
                "resume_after_fault = true\n[capacities]\nstore_subscribers = 1\n",
                "`capacities.store_subscribers` cannot both hold",
            ),
            (
                "[capacities]\ndemand_from_params = [\
                 { pool = \"store_subs\", tags = [2] }, { pool = \"store_subs\", tags = [3] }]\n",
                "a second rule for `store_subs`",
            ),
            (
                "[capacities]\ndemand_from_params = [{ pool = \"store_subs\" }]\n",
                "demand_from_params[0] names no `tags`",
            ),
            (
                "[[variant]]\nname = \"a\"\nfeatures = []\ndefault = true\n\
                 [variant.capacities]\nheap_per_demand = { pool = \"store_subs\", bytes_each = 8, base = 1 }\n",
                "module-scope rule",
            ),
        ] {
            let src = format!("version = \"1.0.0\"\n{bad}");
            let err = Manifest::from_toml_str_for_target(&src, Some("aarch64"))
                .expect_err(bad)
                .to_string();
            assert!(err.contains(why), "{bad}: {err}");
        }
    }

    /// `hardware_targets` names runtimes; anything else is refused.
    #[test]
    fn hardware_targets_must_name_runtimes() {
        let err = Manifest::from_toml_str_for_target(
            "version = \"1.0.0\"\nhardware_targets = [\"esp32s3\"]\n",
            None,
        )
        .expect_err("not a runtime")
        .to_string();
        assert!(err.contains("not a runtime"), "{err}");
    }

    // ── Host-provider parameter tags ──────────────────────────────────
    //
    // A host-provider module's params are packed by tag and read back by the
    // composer into its provider's argument; no kernel reads them.

    /// The host-provider manifest trees, relative to the repository root.
    const HOST_PROVIDER_TREES: [&str; 1] = ["modules/platform/$HOST"];

    fn repo_root() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("tools/ has a parent")
            .to_path_buf()
    }

    fn param_type_name(t: ManifestParamType) -> &'static str {
        match t {
            ManifestParamType::U8 => "u8",
            ManifestParamType::U16 => "u16",
            ManifestParamType::U32 => "u32",
            ManifestParamType::Str => "str",
            ManifestParamType::Enum => "enum",
        }
    }

    /// Load every host-provider manifest that declares `[[params]]`, in tree
    /// then directory order, as `(module, name, type, tag)` rows.
    fn actual_host_provider_layout() -> Vec<(String, String, &'static str, u8)> {
        let root = repo_root();
        let mut rows = Vec::new();
        for tree in HOST_PROVIDER_TREES {
            let dir = root.join(crate::test_host::sub(tree));
            let mut modules: Vec<std::path::PathBuf> = std::fs::read_dir(&dir)
                .unwrap_or_else(|e| panic!("cannot read {}: {e}", dir.display()))
                .filter_map(std::result::Result::ok)
                .map(|e| e.path())
                .filter(|p| p.join("manifest.toml").exists())
                .collect();
            modules.sort();
            for module in modules {
                let name = module
                    .file_name()
                    .expect("module directory has a name")
                    .to_string_lossy()
                    .into_owned();
                let manifest = Manifest::from_toml(&module.join("manifest.toml"))
                    .unwrap_or_else(|e| panic!("{name}: {e}"));
                for p in &manifest.params {
                    rows.push((
                        name.clone(),
                        p.name.clone(),
                        param_type_name(p.ptype),
                        p.tag,
                    ));
                }
            }
        }
        rows
    }

    #[test]
    fn every_host_provider_tag_is_unique_and_in_range() {
        let mut seen: Vec<(String, u8)> = Vec::new();
        for (module, name, _, tag) in actual_host_provider_layout() {
            assert!(
                (PARAM_TAG_MIN..=PARAM_TAG_MAX).contains(&tag),
                "{module}.{name}: tag {tag} outside {PARAM_TAG_MIN}..={PARAM_TAG_MAX}",
            );
            let key = (module.clone(), tag);
            assert!(
                !seen.contains(&key),
                "{module}.{name}: tag {tag} used twice in one module",
            );
            seen.push(key);
        }
    }

    fn native_with_params(params: &str) -> String {
        format!("version = \"1.0.0\"\nhardware_targets = [\"process\"]\n{HOST_PROVIDER}{params}")
    }

    fn native_param_parse_err(params: &str) -> String {
        let src = native_with_params(params);
        let err =
            Manifest::from_toml_str_for_target(&src, None).expect_err("expected a manifest error");
        format!("{err}")
    }

    /// The defect the declared tag exists to prevent: with
    /// position-derived tags, inserting `mode` ahead of `height` moved
    /// `height`'s wire meaning onto the next field. With declared tags it
    /// cannot.
    #[test]
    fn a_reordered_or_extended_params_table_leaves_released_tags_alone() {
        let before = native_with_params(
            "[[params]]\nname = \"width\"\ntag = 10\ntype = \"u32\"\n\n\
             [[params]]\nname = \"height\"\ntag = 11\ntype = \"u32\"\n",
        );
        let after = native_with_params(
            "[[params]]\nname = \"width\"\ntag = 10\ntype = \"u32\"\n\n\
             [[params]]\nname = \"mode\"\ntag = 12\ntype = \"u8\"\n\n\
             [[params]]\nname = \"height\"\ntag = 11\ntype = \"u32\"\n",
        );
        let tag_of = |src: &str, want: &str| {
            Manifest::from_toml_str_for_target(src, None)
                .expect("parse")
                .params
                .iter()
                .find(|p| p.name == want)
                .expect("param present")
                .tag
        };
        assert_eq!(tag_of(&before, "height"), 11);
        assert_eq!(tag_of(&after, "height"), 11);
        assert_eq!(tag_of(&after, "width"), 10);
    }

    #[test]
    fn a_missing_native_tag_is_rejected() {
        let msg = native_param_parse_err("[[params]]\nname = \"width\"\ntype = \"u32\"\n");
        assert!(
            msg.contains("param 'width'") && msg.contains("missing `tag = N`"),
            "unexpected message: {msg}",
        );
    }

    #[test]
    fn a_duplicate_native_tag_is_rejected() {
        let msg = native_param_parse_err(
            "[[params]]\nname = \"width\"\ntag = 10\ntype = \"u32\"\n\n\
             [[params]]\nname = \"height\"\ntag = 10\ntype = \"u32\"\n",
        );
        assert!(
            msg.contains("param 'height'") && msg.contains("already claimed by param 'width'"),
            "unexpected message: {msg}",
        );
    }

    #[test]
    fn a_reserved_or_out_of_range_native_tag_is_rejected() {
        for tag in [0u16, 9, 0xF0, 0xFE, 0xFF] {
            let msg = native_param_parse_err(&format!(
                "[[params]]\nname = \"width\"\ntag = {tag}\ntype = \"u32\"\n"
            ));
            assert!(
                msg.contains("param 'width'") && msg.contains("out of range"),
                "tag {tag}: unexpected message: {msg}",
            );
        }
    }

    #[test]
    fn a_native_tag_beyond_a_byte_is_rejected() {
        let msg =
            native_param_parse_err("[[params]]\nname = \"width\"\ntag = 256\ntype = \"u32\"\n");
        assert!(
            msg.contains("invalid manifest TOML"),
            "unexpected message: {msg}",
        );
    }

    /// No platform source reads a module's param tags: a host-provider
    /// module's params reach its provider as words of its argument, by name.
    /// Catch a tag constant being introduced there.
    #[test]
    fn no_platform_source_hand_writes_a_param_tag() {
        let root = repo_root().join("src/platform");
        let mut offenders = Vec::new();
        let mut stack = vec![root];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir)
                .expect("read src/platform")
                .flatten()
            {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                    continue;
                }
                if path.extension().is_none_or(|e| e != "rs") {
                    continue;
                }
                let text = std::fs::read_to_string(&path).expect("read source");
                for (n, line) in text.lines().enumerate() {
                    let trimmed = line.trim();
                    let Some(rest) = trimmed.strip_prefix("const ") else {
                        continue;
                    };
                    if !rest.contains("_TAG_") {
                        continue;
                    }
                    let Some((_, value)) = rest.split_once('=') else {
                        continue;
                    };
                    let value = value.trim().trim_end_matches(';');
                    if value
                        .parse::<u8>()
                        .is_ok_and(|v| (PARAM_TAG_MIN..=PARAM_TAG_MAX).contains(&v))
                    {
                        offenders.push(format!("{}:{}: {trimmed}", path.display(), n + 1));
                    }
                }
            }
        }
        assert!(
            offenders.is_empty(),
            "parameter tag constant(s) in src/platform — a host-provider \
             module's params reach its provider as its argument (`provider_args` \
             words), never by tag:\n{}",
            offenders.join("\n"),
        );
    }

    // ── [[observability.instrument]] rows ───────────────────

    fn obs_manifest(extra: &str) -> String {
        format!(
            "version = \"1.0.0\"\ntype = \"Transformer\"\nentry = \"mod.rs\"\n\
             hardware_targets = [\"bcm2712\"]\n\n[observability]\n\
             metrics = [\"requests_total\", \"lag\", \"latency_us\"]\n{extra}"
        )
    }

    #[test]
    fn instrument_rows_parse_with_dimensions_and_bounds() {
        let src = obs_manifest(
            "[[observability.instrument]]\nname = \"lag\"\nkind = \"updown\"\n\
             [[observability.instrument.dimension]]\nkey = \"messaging.destination.partition.id\"\n\
             kind = \"numeric\"\nmax = 64\n\
             [[observability.instrument.dimension]]\nkey = \"messaging.consumer.group.name\"\n\
             kind = \"enum\"\nvalues = [\"ingest\", \"audit\"]\n",
        );
        let m = Manifest::from_toml_str_for_target(&src, None).expect("parses");
        let inst = &m.observability.instruments[0];
        assert_eq!(inst.kind, InstrumentKind::UpDown);
        assert_eq!(inst.dimensions.len(), 2);
        assert_eq!(inst.dimensions[0].kind.size(), 64);
        assert_eq!(inst.dimensions[1].kind.size(), 2);
    }

    #[test]
    fn instrument_domain_product_over_the_u16_ceiling_is_rejected() {
        // 64 × 1024 = 65536 > 65534 (DIM_MAX_PRODUCT): the composite index
        // could not carry it, so the manifest must refuse at build.
        let src = obs_manifest(
            "[[observability.instrument]]\nname = \"lag\"\nkind = \"updown\"\n\
             [[observability.instrument.dimension]]\nkey = \"messaging.destination.partition.id\"\n\
             kind = \"numeric\"\nmax = 64\n\
             [[observability.instrument.dimension]]\nkey = \"messaging.consumer.group.name\"\n\
             kind = \"numeric\"\nmax = 1024\n",
        );
        let err = Manifest::from_toml_str_for_target(&src, None).expect_err("must refuse");
        assert!(err.to_string().contains("65534"), "{err}");
    }

    #[test]
    fn histogram16_requires_exactly_15_ascending_bounds() {
        let short = obs_manifest(
            "[[observability.instrument]]\nname = \"latency_us\"\nkind = \"histogram16\"\n\
             bounds_us = [1, 2, 3]\n",
        );
        let err = Manifest::from_toml_str_for_target(&short, None).expect_err("must refuse");
        assert!(err.to_string().contains("15"), "{err}");

        let unsorted = obs_manifest(
            "[[observability.instrument]]\nname = \"latency_us\"\nkind = \"histogram16\"\n\
             bounds_us = [250, 500, 400, 2500, 5000, 10000, 25000, 50000, 100000, 250000, 500000, 1000000, 2500000, 5000000, 10000000]\n",
        );
        let err = Manifest::from_toml_str_for_target(&unsorted, None).expect_err("must refuse");
        assert!(err.to_string().contains("ascending"), "{err}");
    }

    #[test]
    fn instrument_row_must_name_a_declared_metric() {
        let src = obs_manifest(
            "[[observability.instrument]]\nname = \"not_a_metric\"\nkind = \"counter\"\n",
        );
        let err = Manifest::from_toml_str_for_target(&src, None).expect_err("must refuse");
        assert!(err.to_string().contains("metrics"), "{err}");
    }

    /// A sensor manifest whose `sensor.sample` `period_ms` fact is written
    /// `fact`.
    fn sensor_manifest(fact: &str) -> String {
        format!(
            "version = \"0.1.0\"\ncapabilities = [\"sensor.sample\"]\n\n\
             [capability_facts.\"sensor.sample\"]\nquantity = \"temperature\"\n{fact}\n\
             max_payload = 24\n"
        )
    }

    /// An engine declares its own capabilities, `<engine>.<feature>`, under
    /// a first segment no registered capability uses, and a variant omits
    /// them as it omits any other. A name under a registered family is that
    /// family's, so a typo there is refused.
    #[test]
    fn an_engine_declares_its_own_capabilities_outside_the_registry() {
        let m = Manifest::from_toml_str_for_target(
            "version = \"0.1.0\"\ncapabilities = [\"engine_x.regex\", \"engine_x.big_int\"]\n\n\
             [[variant]]\nname = \"full\"\nfeatures = []\ndefault = true\n\n\
             [[variant]]\nname = \"small\"\nfeatures = [\"small\"]\n\
             omit_capabilities = [\"engine_x.regex\"]\n",
            None,
        )
        .expect("an engine's own capabilities");
        assert_eq!(m.capabilities, ["engine_x.regex", "engine_x.big_int"]);
        for name in [
            "display.scanot",
            "Engine_x.regex",
            "engine_x",
            "engine_x..regex",
        ] {
            let text = format!("version = \"0.1.0\"\ncapabilities = [\"{name}\"]\n");
            let e = Manifest::from_toml_str_for_target(&text, None)
                .unwrap_err()
                .to_string();
            assert!(e.contains("unknown capability"), "{name}: {e}");
        }
    }

    /// The params of a module like temp_sensor: `interval_ms` and `sensor_id`
    /// integers, `label` a string.
    const SENSOR_PARAMS: [(&str, bool); 3] =
        [("interval_ms", true), ("sensor_id", true), ("label", false)];

    /// A numeric capability fact bound to a param leaves the literal table
    /// and names the param, read per instance by the composer.
    #[test]
    fn a_capability_fact_binds_to_an_integer_param() {
        let m = Manifest::from_toml_str_for_target(
            &sensor_manifest("period_ms = { param = \"interval_ms\" }"),
            None,
        )
        .expect("a bound numeric fact");
        assert_eq!(
            m.capability_fact_params["sensor.sample"]["period_ms"],
            "interval_ms"
        );
        assert!(!m.capability_facts["sensor.sample"].contains_key("period_ms"));
        assert_eq!(m.capability_facts["sensor.sample"]["max_payload"], "24");
        check_fact_params(&m, &SENSOR_PARAMS).expect("an integer param");
    }

    /// The binding names an integer param of the module, and only a numeric
    /// fact binds.
    #[test]
    fn a_capability_fact_binding_is_held_to_the_params() {
        let bound = |param: &str| {
            let m = Manifest::from_toml_str_for_target(
                &sensor_manifest(&format!("period_ms = {{ param = \"{param}\" }}")),
                None,
            )
            .expect("parses");
            check_fact_params(&m, &SENSOR_PARAMS)
                .unwrap_err()
                .to_string()
        };
        let e = bound("interval");
        assert!(e.contains("the module has no param `interval`"), "{e}");
        let e = bound("label");
        assert!(e.contains("`label` is not an integer param"), "{e}");

        let refused = |fact: &str| {
            Manifest::from_toml_str_for_target(&sensor_manifest(fact), None)
                .unwrap_err()
                .to_string()
        };
        let e = refused("period_ms = 5000\nx = { param = \"a\" }");
        assert!(e.contains("unknown fact `x`"), "{e}");
        let e = refused("period_ms = { param = \"interval_ms\", default = 5 }");
        assert!(e.contains("{ param ="), "{e}");
        let e = refused("period_ms = { param = \"\" }");
        assert!(e.contains("{ param ="), "{e}");
        let e = Manifest::from_toml_str_for_target(
            &sensor_manifest("period_ms = 5000")
                .replace("quantity = \"temperature\"", "quantity = { param = \"q\" }"),
            None,
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("is not numeric"), "{e}");
    }

    /// A numeric capability fact stated as a number under the name of an
    /// integer param is refused; it binds the param instead. A string param
    /// of that name, or a bound fact, passes.
    #[test]
    fn a_literal_capability_fact_named_like_an_integer_param_is_refused() {
        let m = Manifest::from_toml_str_for_target(&sensor_manifest("period_ms = 1000"), None)
            .expect("parses");
        let e = check_fact_params(&m, &[("period_ms", true)])
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("states `period_ms` as a number")
                && e.contains("`period_ms = { param = \"period_ms\" }`"),
            "{e}"
        );
        check_fact_params(&m, &[("period_ms", false)]).expect("a string param of that name");
        check_fact_params(&m, &SENSOR_PARAMS).expect("no param of that name");
        let m = Manifest::from_toml_str_for_target(
            &sensor_manifest("period_ms = { param = \"period_ms\" }"),
            None,
        )
        .expect("parses");
        check_fact_params(&m, &[("period_ms", true)]).expect("bound");

        // A port fact is held only to its binding: a literal stream fact
        // may bound what a param of the same name does not set.
        let port = |facts: &str| {
            Manifest::from_toml_str_for_target(
                &format!(
                    "version = \"0.1.0\"\n\n[[ports]]\nname = \"p\"\ndirection = \"input\"\n\
                     content_type = \"VideoRaster\"\n[ports.facts]\n{facts}\n"
                ),
                None,
            )
            .expect("parses")
        };
        check_fact_params(&port("width = 4096"), &[("width", true)])
            .expect("a ceiling beside a param of its name");
        check_fact_params(&port("width = { param = \"width\" }"), &[("width", true)])
            .expect("bound");
        let e = check_fact_params(&port("width = { param = \"w\" }"), &[("width", true)])
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("port `p`: fact `width` is bound to param `w`"),
            "{e}"
        );
    }

    /// A host-provider module's `[[params]]` are its schema, checked at load.
    #[test]
    fn a_host_provider_module_binds_its_facts_to_its_own_params() {
        let native = |fact: &str| {
            Manifest::from_toml_str_for_target(
                &format!(
                    "{}\n{HOST_PROVIDER}\n[[params]]\nname = \"interval_ms\"\ntag = 10\n\
                     type = \"u32\"\ndefault = 5000\n",
                    sensor_manifest(fact).replacen(
                        "version = \"0.1.0\"\n",
                        "version = \"0.1.0\"\nhardware_targets = [\"process\"]\n",
                        1
                    )
                ),
                None,
            )
        };
        native("period_ms = { param = \"interval_ms\" }").expect("bound to its own param");
        let e = native("period_ms = { param = \"interval\" }")
            .unwrap_err()
            .to_string();
        assert!(e.contains("the module has no param `interval`"), "{e}");
    }
}
