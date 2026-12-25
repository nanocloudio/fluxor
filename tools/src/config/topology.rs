// What a service may be reached through, and where a tunnel's frames enter.
//
// Two rules on the shape of the graph that no manifest can state on its
// own, because each is about the pair of modules an edge joins.
//
// `nbd_serve` authenticates nothing itself: whoever reaches its stream
// reads and writes the block device. Its `net_in` is therefore fed only by
// a `tls` server that requires a client certificate (`mode: 1`,
// `verify_peer: 1`); the node network is wired to that instance's cipher
// ports and its clear ports to the export. A graph that wires the network
// to the export directly is refused here, before anything listens.
//
// `rescue_tunnel` hands a decapsulated packet to `ip` as a frame that has
// just arrived. On a node whose arriving frames pass a filter
// (`pkt_filter`, `conn_guard`) that frame must pass it too, so the tunnel's
// `frames_out` is wired to the filter's input, not past it to `ip`.

const NBD_SERVE: &str = "nbd_serve";
const TLS: &str = "tls";
const RESCUE_TUNNEL: &str = "rescue_tunnel";
/// Modules that judge arriving frames ahead of `ip`.
const FRAME_FILTERS: &[&str] = &["pkt_filter", "conn_guard"];

/// A module entry's type: `type`, else its name.
fn entry_type(entry: &Value) -> String {
    entry
        .get("type")
        .and_then(|t| t.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| entry_name(entry))
}

/// A numeric parameter of a module entry, written as a number or a string.
fn entry_num(entry: &Value, key: &str) -> Option<u64> {
    let v = entry.get(key)?;
    v.as_u64()
        .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
}

/// The index of `port` in `direction` (0 input, 1 output) of `manifest`.
fn port_index_of(manifest: &Manifest, direction: u8, port: &str) -> Option<u8> {
    manifest
        .ports
        .iter()
        .find(|p| p.direction == direction && p.name.as_deref() == Some(port))
        .map(|p| p.index)
}

/// The graph's module entries, by id.
fn graph_modules(config: &Value) -> Vec<&Value> {
    config
        .get("modules")
        .and_then(|m| m.as_array())
        .map(|a| a.iter().collect())
        .unwrap_or_default()
}

/// Every `nbd_serve` is reached through a `tls` server that verifies its
/// client.
pub fn validate_service_ingress(
    config: &Value,
    edges: &[(u16, u16, u8, u8, u8)],
    module_names: &[String],
    manifests: &HashMap<String, Manifest>,
) -> Result<()> {
    let modules = graph_modules(config);
    for (id, entry) in modules.iter().enumerate() {
        if entry_type(entry) != NBD_SERVE {
            continue;
        }
        let name = entry_name(entry);
        let Some(manifest) = manifests.get(&name) else {
            continue;
        };
        let Some(net_in) = port_index_of(manifest, 0, "net_in") else {
            continue;
        };
        for e in edges
            .iter()
            .filter(|e| e.1 == id as u16 && e.2 == 0 && e.4 == net_in)
        {
            let src = e.0 as usize;
            let src_name = module_names
                .get(src)
                .cloned()
                .unwrap_or_else(|| "?".to_string());
            let src_entry = modules.get(src);
            let src_type = src_entry
                .map(|m| entry_type(m))
                .unwrap_or_else(|| src_name.clone());
            if src_type != TLS {
                return Err(Error::Config(format!(
                    "module '{name}' ({NBD_SERVE}): `net_in` is fed by '{src_name}' ({src_type}), \
                     a stream nobody has authenticated — whoever reaches it reads and writes the \
                     block device. Reach the export through a `tls` server that requires a client \
                     certificate (`mode: 1`, `verify_peer: 1`): wire the network to its \
                     `cipher_in` / `cipher_out` and its `clear_out` / `clear_in` to '{name}'"
                )));
            }
            let mode = src_entry.and_then(|m| entry_num(m, "mode")).unwrap_or(0);
            let verify = src_entry
                .and_then(|m| entry_num(m, "verify_peer"))
                .unwrap_or(1);
            if mode != 1 || verify != 1 {
                return Err(Error::Config(format!(
                    "module '{name}' ({NBD_SERVE}): `net_in` is fed by '{src_name}' (tls) with \
                     `mode: {mode}`, `verify_peer: {verify}`; the export is reached only through a \
                     tls server that requires a client certificate (`mode: 1`, `verify_peer: 1`)"
                )));
            }
        }
    }
    Ok(())
}

/// Every `rescue_tunnel`'s frames enter where the NIC's do: ahead of the
/// frame filters, when the graph has any.
pub fn validate_tunnel_ahead_of_filters(
    config: &Value,
    edges: &[(u16, u16, u8, u8, u8)],
    module_names: &[String],
    manifests: &HashMap<String, Manifest>,
) -> Result<()> {
    let modules = graph_modules(config);
    let filters: Vec<usize> = modules
        .iter()
        .enumerate()
        .filter(|(_, m)| FRAME_FILTERS.contains(&entry_type(m).as_str()))
        .map(|(i, _)| i)
        .collect();
    if filters.is_empty() {
        return Ok(());
    }
    for (id, entry) in modules.iter().enumerate() {
        if entry_type(entry) != RESCUE_TUNNEL {
            continue;
        }
        let name = entry_name(entry);
        let Some(manifest) = manifests.get(&name) else {
            continue;
        };
        let Some(frames_out) = port_index_of(manifest, 1, "frames_out") else {
            continue;
        };
        for e in edges
            .iter()
            .filter(|e| e.0 == id as u16 && e.3 == frames_out)
        {
            let dst = e.1 as usize;
            if filters.contains(&dst) {
                continue;
            }
            let dst_name = module_names
                .get(dst)
                .cloned()
                .unwrap_or_else(|| "?".to_string());
            let filter_name = filters
                .first()
                .and_then(|&f| module_names.get(f))
                .cloned()
                .unwrap_or_else(|| "the filter".to_string());
            return Err(Error::Config(format!(
                "module '{name}' ({RESCUE_TUNNEL}): `frames_out` is wired to '{dst_name}', past the \
                 frame filter '{filter_name}' — a tunnelled packet enters this node as an arriving \
                 frame and is judged as one; wire `{name}.frames_out` to `{filter_name}.frames_rx`"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod topology_tests {
    use super::*;

    fn port(direction: u8, index: u8, name: &str, ct: &str) -> crate::manifest::PortSpec {
        crate::manifest::PortSpec {
            direction,
            content_type: fluxor_contracts::CONTENT_TYPES
                .iter()
                .position(|t| *t == ct)
                .unwrap() as u8,
            flags: 0,
            name: Some(name.to_string()),
            index,
            buffer_size: 0,
            max_record: 0,
            rate_class_max: None,
            rate_class_default: None,
            requires_capability: None,
            contract: None,
            serves: None,
            contract_optional: false,
            facts: Default::default(),
            fact_params: Default::default(),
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
        }
    }

    fn with_ports(ports: Vec<crate::manifest::PortSpec>) -> Manifest {
        Manifest {
            ports,
            ..Default::default()
        }
    }

    /// `net` (0), a tls `door` (1) with `mode` / `verify_peer`, and the
    /// export `nbd` (2); `direct` wires the network to the export.
    fn export_graph(mode: u64, verify: u64, direct: bool) -> Result<()> {
        let cfg = json!({"modules": [
            {"name": "net", "type": "virtio_net"},
            {"name": "door", "type": "tls", "mode": mode, "verify_peer": verify},
            {"name": "nbd", "type": "nbd_serve"}]});
        let names: Vec<String> = ["net", "door", "nbd"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let mut m = HashMap::new();
        m.insert(
            "nbd".to_string(),
            with_ports(vec![
                port(0, 1, "net_in", "NetProto"),
                port(1, 0, "net_out", "NetProto"),
            ]),
        );
        let edges: Vec<(u16, u16, u8, u8, u8)> = if direct {
            vec![(0, 2, 0, 0, 1), (2, 0, 0, 0, 0)]
        } else {
            vec![
                (0, 1, 0, 0, 0),
                (1, 0, 0, 0, 0),
                (1, 2, 0, 1, 1),
                (2, 1, 0, 0, 1),
            ]
        };
        validate_service_ingress(&cfg, &edges, &names, &m)
    }

    #[test]
    fn an_export_reached_by_the_network_directly_is_refused() {
        let e = export_graph(1, 1, true).unwrap_err().to_string();
        assert!(
            e.contains("'nbd'") && e.contains("virtio_net") && e.contains("tls"),
            "{e}"
        );
    }

    #[test]
    fn an_export_behind_a_tls_server_that_verifies_its_client_passes() {
        export_graph(1, 1, false).unwrap();
    }

    #[test]
    fn a_tls_that_does_not_verify_its_client_or_is_not_a_server_is_refused() {
        let e = export_graph(1, 0, false).unwrap_err().to_string();
        assert!(e.contains("verify_peer: 0"), "{e}");
        let e = export_graph(0, 1, false).unwrap_err().to_string();
        assert!(e.contains("mode: 0"), "{e}");
        // Written as strings, the same.
        let cfg = json!({"modules": [
            {"name": "door", "type": "tls", "mode": "1", "verify_peer": "2"},
            {"name": "nbd", "type": "nbd_serve"}]});
        let names: Vec<String> = ["door", "nbd"].iter().map(|s| s.to_string()).collect();
        let mut m = HashMap::new();
        m.insert(
            "nbd".to_string(),
            with_ports(vec![port(0, 1, "net_in", "NetProto")]),
        );
        let e = validate_service_ingress(&cfg, &[(0, 1, 0, 1, 1)], &names, &m)
            .unwrap_err()
            .to_string();
        assert!(e.contains("verify_peer: 2"), "{e}");
    }

    /// `nic` (0), `ip` (1), the tunnel (2) and, when `filtered`, a
    /// `pkt_filter` (3) the NIC's frames pass; the tunnel's frames land on
    /// `into`.
    fn tunnel_graph(filtered: bool, into: u16) -> Result<()> {
        let mut mods = vec![
            json!({"name": "nic", "type": "rp1_gem"}),
            json!({"name": "ip"}),
            json!({"name": "tunnel", "type": "rescue_tunnel"}),
        ];
        if filtered {
            mods.push(json!({"name": "filter", "type": "pkt_filter"}));
        }
        let cfg = json!({"modules": mods});
        let mut names: Vec<String> = ["nic", "ip", "tunnel"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        if filtered {
            names.push("filter".to_string());
        }
        let mut m = HashMap::new();
        m.insert(
            "tunnel".to_string(),
            with_ports(vec![
                port(1, 0, "dg_out", "NetProto"),
                port(1, 1, "frames_out", "EthernetFrame"),
            ]),
        );
        let mut edges = vec![(2u16, into, 0u8, 1u8, 0u8), (2, 1, 0, 0, 0)];
        if filtered {
            edges.push((0, 3, 0, 0, 0));
            edges.push((3, 1, 0, 0, 0));
        } else {
            edges.push((0, 1, 0, 0, 0));
        }
        validate_tunnel_ahead_of_filters(&cfg, &edges, &names, &m)
    }

    #[test]
    fn a_tunnel_wired_past_the_frame_filter_is_refused() {
        let e = tunnel_graph(true, 1).unwrap_err().to_string();
        assert!(
            e.contains("'tunnel'") && e.contains("'ip'") && e.contains("filter.frames_rx"),
            "{e}"
        );
    }

    #[test]
    fn a_tunnel_into_the_filter_or_on_an_unfiltered_node_passes() {
        tunnel_graph(true, 3).unwrap();
        tunnel_graph(false, 1).unwrap();
    }
}
