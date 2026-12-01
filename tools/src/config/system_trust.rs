// `trust = "system"`: the host's public root store, served by a module.
//
// A tls or quic instance naming `trust = "system"` asks the `trust`
// contract for every chain it is handed. On a target whose runtime can hold
// a host's root store (`trust.system`), the node graph's answer is a
// `trust_store` module: added here when the graph names system trust and
// declares none, so a graph says what it trusts and the composer supplies
// who answers. A graph that wants another bundle declares its own
// `trust_store` with `bundle:`, and that one stands.
//
// On a target without `trust.system` nothing is added and the consumer's
// `[[requires_when]]` refuses the graph at compose. A workload is not given
// one: its `trust_store` would read the bundle through the workload's own
// file surface, which holds no host store, so a workload naming system trust
// must declare a `trust_store` whose `bundle` it can read.

/// The module type that answers `trust = "system"`.
const TRUST_STORE: &str = "trust_store";

/// Whether a module entry names `trust = "system"`, on the entry or under
/// its `params:`.
fn names_system_trust(m: &Value) -> bool {
    let is_system = |v: Option<&Value>| v.and_then(Value::as_str) == Some("system");
    is_system(m.get("trust")) || is_system(m.get("params").and_then(|p| p.get("trust")))
}

/// A module entry's name and effective type.
fn entry_name_and_type(m: &Value) -> (Option<&str>, Option<&str>) {
    let name = m.as_str().or_else(|| m.get("name").and_then(Value::as_str));
    let ty = m.get("type").and_then(Value::as_str).or(name);
    (name, ty)
}

fn declares_trust_store(modules: &[Value]) -> bool {
    modules
        .iter()
        .any(|m| entry_name_and_type(m).1 == Some(TRUST_STORE))
}

/// Whether a package must carry a `trust_store` for `entries`: one of them
/// names system trust, or takes `trust` from a graph param a run may set to
/// `system`, and none is a `trust_store`. A package resolves its modules
/// from itself alone, so the module the composer adds at the run must be in
/// it.
pub(crate) fn package_needs_trust_store(entries: &[Value]) -> bool {
    let from_param = |m: &Value| {
        let p = |v: Option<&Value>| {
            v.and_then(Value::as_str)
                .is_some_and(|t| t.starts_with("${param:"))
        };
        p(m.get("trust")) || p(m.get("params").and_then(|p| p.get("trust")))
    };
    entries
        .iter()
        .any(|m| names_system_trust(m) || from_param(m))
        && !declares_trust_store(entries)
}

/// Add the node graph's `trust_store` where `trust = "system"` needs one;
/// refuse a workload that names system trust and declares none.
pub fn resolve_system_trust(
    config: &mut Value,
    target: &crate::target::TargetDescriptor,
) -> Result<()> {
    if let Some(workloads) = config.get("workloads").and_then(Value::as_array) {
        for (i, w) in workloads.iter().enumerate() {
            let modules = w
                .get("modules")
                .and_then(Value::as_array)
                .map_or(&[][..], Vec::as_slice);
            if modules.iter().any(names_system_trust) && !declares_trust_store(modules) {
                let label = w
                    .get("name")
                    .and_then(Value::as_str)
                    .map_or_else(|| format!("workloads[{i}]"), |n| format!("workload '{n}'"));
                return Err(Error::Config(format!(
                    "{label} names `trust = \"system\"` but declares no `{TRUST_STORE}`: a \
                     workload reads files through its own file surface, which holds no host \
                     root store. Declare a `{TRUST_STORE}` in the workload with a `bundle` it \
                     can read."
                )));
            }
        }
    }
    let Some(modules) = config.get("modules").and_then(Value::as_array) else {
        return Ok(());
    };
    if !modules.iter().any(names_system_trust) || declares_trust_store(modules) {
        return Ok(());
    }
    if !crate::target_facts::TargetFacts::for_target(target).provides("trust.system") {
        // The consumer's `[[requires_when]]` refuses the graph, naming why.
        return Ok(());
    }
    if let Some(m) = modules
        .iter()
        .find(|m| entry_name_and_type(m).0 == Some(TRUST_STORE))
    {
        return Err(Error::Config(format!(
            "a module named '{TRUST_STORE}' is of type '{}', so the `{TRUST_STORE}` that \
             `trust = \"system\"` needs cannot be added under that name; rename it",
            entry_name_and_type(m).1.unwrap_or("?")
        )));
    }
    if let Some(list) = config.get_mut("modules").and_then(Value::as_array_mut) {
        list.push(json!({ "name": TRUST_STORE }));
    }
    Ok(())
}

#[cfg(test)]
mod system_trust_tests {
    use super::*;

    fn target(name: &str) -> crate::target::TargetDescriptor {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("repo root")
            .to_path_buf();
        crate::target::load_target(name, &root).expect("target loads")
    }

    fn types(config: &Value) -> Vec<String> {
        config["modules"]
            .as_array()
            .expect("modules")
            .iter()
            .map(|m| entry_name_and_type(m).1.unwrap_or("").to_string())
            .collect()
    }

    /// A host graph naming system trust gets one `trust_store`; one naming
    /// none gets nothing, and one declaring its own keeps it alone.
    #[test]
    fn a_host_graph_naming_system_trust_gets_a_trust_store() {
        let host = target(crate::test_host::host());
        let mut g = json!({ "modules": [
            { "name": "tls", "trust": "system" },
            { "name": "tls_probe" },
        ] });
        resolve_system_trust(&mut g, &host).expect("resolves");
        assert_eq!(types(&g), ["tls", "tls_probe", "trust_store"]);
        resolve_system_trust(&mut g, &host).expect("idempotent");
        assert_eq!(types(&g).iter().filter(|t| *t == "trust_store").count(), 1);

        let mut under_params = json!({ "modules": [ { "name": "q", "type": "quic", "params": { "trust": "system" } } ] });
        resolve_system_trust(&mut under_params, &host).expect("resolves");
        assert_eq!(types(&under_params), ["quic", "trust_store"]);

        let mut none = json!({ "modules": [ { "name": "tls", "trust": "/etc/ca.pem" } ] });
        resolve_system_trust(&mut none, &host).expect("resolves");
        assert_eq!(types(&none), ["tls"]);

        let mut own = json!({ "modules": [
            { "name": "tls", "trust": "system" },
            { "name": "roots", "type": "trust_store", "bundle": "/srv/ca.pem" },
        ] });
        resolve_system_trust(&mut own, &host).expect("resolves");
        assert_eq!(types(&own), ["tls", "trust_store"]);
        assert_eq!(own["modules"][1]["bundle"], "/srv/ca.pem");
    }

    /// A target that holds no root store is given nothing: the consumer's
    /// `[[requires_when]]` refuses the graph instead.
    #[test]
    fn a_metal_graph_is_given_no_trust_store() {
        let mut g = json!({ "modules": [ { "name": "tls", "trust": "system" } ] });
        resolve_system_trust(&mut g, &target("rp2350")).expect("left to requires_when");
        assert_eq!(types(&g), ["tls"]);
    }

    /// A workload naming system trust must declare its own store; the name
    /// `trust_store` is not taken from another type.
    #[test]
    fn a_workload_declares_its_own_and_the_name_is_not_taken() {
        let host = target(crate::test_host::host());
        let mut w = json!({ "modules": [], "workloads": [
            { "name": "web", "modules": [ { "name": "tls", "trust": "system" } ] },
        ] });
        let e = resolve_system_trust(&mut w, &host)
            .expect_err("refused")
            .to_string();
        assert!(
            e.contains("workload 'web'") && e.contains("declares no `trust_store`"),
            "{e}"
        );
        let mut ok = json!({ "modules": [], "workloads": [
            { "name": "web", "modules": [
                { "name": "tls", "trust": "system" },
                { "name": "trust_store", "bundle": "/data/ca.pem" },
            ] },
        ] });
        resolve_system_trust(&mut ok, &host).expect("declared");

        let mut taken = json!({ "modules": [
            { "name": "tls", "trust": "system" },
            { "name": "trust_store", "type": "tee" },
        ] });
        let e = resolve_system_trust(&mut taken, &host)
            .expect_err("refused")
            .to_string();
        assert!(e.contains("of type 'tee'"), "{e}");
    }

    /// A package carries the `trust_store` a run will add: for a literal
    /// `system`, and for a `trust` a run's param may set to it.
    #[test]
    fn a_package_pins_the_trust_store_a_run_adds() {
        let lit = [json!({ "name": "tls", "trust": "system" })];
        assert!(package_needs_trust_store(&lit));
        let param = [json!({ "name": "tls", "trust": "${param:trust}" })];
        assert!(package_needs_trust_store(&param));
        let path = [json!({ "name": "tls", "trust": "/etc/ca.pem" })];
        assert!(!package_needs_trust_store(&path));
        let own = [
            json!({ "name": "tls", "trust": "system" }),
            json!({ "name": "trust_store", "bundle": "/srv/ca.pem" }),
        ];
        assert!(!package_needs_trust_store(&own));
    }

    /// A tls a platform stack injects is seen: the resolution runs on the
    /// expanded graph (`expand_platform_stacks`, after both passes).
    #[test]
    fn the_resolution_runs_after_stack_injection() {
        let src = include_str!("../stack_expand.rs");
        let pass2 = src
            .find("// ── Pass 2: wiring + services ──")
            .expect("pass 2");
        let call = src
            .rfind("crate::config::resolve_system_trust(config, target)?;")
            .expect("call");
        assert!(call > pass2, "resolved after the stacks are injected");
    }
}
