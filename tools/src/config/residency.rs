// Residency groups (`groups:`): which modules keep their state across a state
// that boots the node again, and in what order groups come back.
//
// ```yaml
// groups:
//   - name: sensing
//     members: [adc_rp, temp_sensor]
//     retention: retained          # or cold; default retained
//     resume_after: []             # groups ready first
// ```
//
// A module is in at most one group. Modules no group names are one implicit
// retained group, after the named ones; a graph with no `groups:` has every
// module there. `resume_after` names groups, never its own, and the groups
// form no cycle. At most `graph::MAX_GROUPS`, the implicit one included.

/// One declared module's residency, as its record carries it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Residency {
    pub group: u8,
    pub cold: bool,
    pub resume_after: u8,
}

/// A group's keys: its residency's here, and the operating-state policy's
/// (`background_policy`, `operating_states`), which `policy` reads.
const GROUP_KEYS: &[&str] = &[
    "name",
    "members",
    "retention",
    "resume_after",
    "background_policy",
    "operating_states",
];

/// Each of `module_names`' residency under `config`'s `groups:`, by module
/// index.
pub(crate) fn residency_groups(config: &Value, module_names: &[String]) -> Result<Vec<Residency>> {
    let bad = |what: String| Error::Config(format!("groups: {what}"));
    let Some(list) = config.get("groups") else {
        return Ok(vec![Residency::default(); module_names.len()]);
    };
    let list = list
        .as_array()
        .ok_or_else(|| bad("a list of groups (name, members, retention, resume_after)".into()))?;
    let mut names: Vec<&str> = Vec::new();
    let mut of: Vec<Option<usize>> = vec![None; module_names.len()];
    let mut cold: Vec<bool> = Vec::new();
    for (g, entry) in list.iter().enumerate() {
        let obj = entry
            .as_object()
            .ok_or_else(|| bad(format!("entry {g} is not a map")))?;
        if let Some(k) = obj.keys().find(|k| !GROUP_KEYS.contains(&k.as_str())) {
            return Err(bad(format!(
                "entry {g}: `{k}` is not a key of a group (one of {})",
                GROUP_KEYS.join(", ")
            )));
        }
        let name = obj
            .get("name")
            .and_then(Value::as_str)
            .filter(|n| !n.is_empty())
            .ok_or_else(|| bad(format!("entry {g} names no group (`name`)")))?;
        if names.contains(&name) {
            return Err(bad(format!("`{name}` is named twice")));
        }
        names.push(name);
        cold.push(match obj.get("retention").and_then(Value::as_str) {
            None if !obj.contains_key("retention") => false,
            Some("retained") => false,
            Some("cold") => true,
            _ => return Err(bad(format!("`{name}` retention is `retained` or `cold`"))),
        });
        let members = obj
            .get("members")
            .and_then(Value::as_array)
            .filter(|m| !m.is_empty())
            .ok_or_else(|| bad(format!("`{name}` members is a list of module names")))?;
        for m in members {
            let m = m
                .as_str()
                .ok_or_else(|| bad(format!("`{name}` members is a list of module names")))?;
            let i = module_names.iter().position(|n| n == m).ok_or_else(|| {
                bad(format!(
                    "`{name}` names `{m}`, which is no module of the graph"
                ))
            })?;
            if let Some(prev) = of[i] {
                return Err(bad(format!(
                    "`{m}` is a member of `{}` and of `{name}`: a module is in one group",
                    names[prev]
                )));
            }
            of[i] = Some(g);
        }
    }
    let implicit = of.iter().any(Option::is_none);
    let count = names.len() + usize::from(implicit);
    if count > graph::MAX_GROUPS {
        return Err(bad(format!(
            "{count} groups{}; a graph names at most {}",
            if implicit {
                ", the modules no group names among them"
            } else {
                ""
            },
            graph::MAX_GROUPS
        )));
    }
    let mut after = vec![0u8; names.len()];
    for (g, entry) in list.iter().enumerate() {
        let Some(v) = entry.get("resume_after") else {
            continue;
        };
        let arr = v.as_array().ok_or_else(|| {
            bad(format!(
                "`{}` resume_after is a list of group names",
                names[g]
            ))
        })?;
        for a in arr {
            let a = a.as_str().unwrap_or_default();
            let h = names.iter().position(|n| *n == a).ok_or_else(|| {
                bad(format!(
                    "`{}` resumes after `{a}`, which is no group",
                    names[g]
                ))
            })?;
            if h == g {
                return Err(bad(format!("`{a}` resumes after itself")));
            }
            after[g] |= 1 << h;
        }
    }
    // Kahn's order: a group left over sits on a cycle.
    let mut ready = 0u8;
    loop {
        let before = ready;
        for (g, &a) in after.iter().enumerate() {
            if a & !ready == 0 {
                ready |= 1 << g;
            }
        }
        if ready == before {
            break;
        }
    }
    if let Some(g) = (0..names.len()).find(|&g| ready & (1 << g) == 0) {
        return Err(bad(format!(
            "`{}` is on a cycle of resume_after: each group in it waits on another",
            names[g]
        )));
    }
    Ok(of
        .iter()
        .map(|g| match g {
            Some(g) => Residency {
                group: *g as u8,
                cold: cold[*g],
                resume_after: after[*g],
            },
            None => Residency {
                group: names.len() as u8,
                ..Residency::default()
            },
        })
        .collect())
}

/// Write `residency` into the graph's `records` (its declared modules first,
/// then its fans). A fan takes the residency of the declared module on its
/// one side: a tee's producer, a merge's consumer.
pub(crate) fn apply_residency(
    records: &mut [graph::ModuleRecord<'_>],
    residency: &[Residency],
    edges: &[graph::EdgeRecord],
) {
    let set = |r: &mut graph::ModuleRecord<'_>, x: Residency| {
        r.group = x.group;
        r.cold = x.cold;
        r.resume_after = x.resume_after;
    };
    for (r, x) in records.iter_mut().zip(residency) {
        set(r, *x);
    }
    let declared = residency.len();
    for (k, record) in records.iter_mut().enumerate().skip(declared) {
        let side = edges.iter().find_map(|e| match (e.from, e.to) {
            (graph::Endpoint::New(f), graph::Endpoint::New(t))
                if usize::from(t) == k && usize::from(f) < declared =>
            {
                Some(usize::from(f))
            }
            (graph::Endpoint::New(f), graph::Endpoint::New(t))
                if usize::from(f) == k && usize::from(t) < declared =>
            {
                Some(usize::from(t))
            }
            _ => None,
        });
        if let Some(i) = side {
            set(record, residency[i]);
        } else if let Some(x) = residency.first() {
            set(record, *x);
        }
    }
}

#[cfg(test)]
mod residency_tests {
    use super::*;
    use serde_json::json;

    fn names(n: &[&str]) -> Vec<String> {
        n.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn groups_take_indices_and_the_rest_are_the_implicit_retained_group() {
        let config = json!({"groups": [
            {"name": "radio", "members": ["wifi"], "retention": "cold",
             "resume_after": ["sensing"], "background_policy": "sync"},
            {"name": "sensing", "members": ["adc"], "retention": "retained"},
        ]});
        let r = residency_groups(&config, &names(&["adc", "wifi", "debug"])).unwrap();
        assert_eq!(
            r[0],
            Residency {
                group: 1,
                cold: false,
                resume_after: 0
            }
        );
        assert_eq!(
            r[1],
            Residency {
                group: 0,
                cold: true,
                resume_after: 0b10
            }
        );
        assert_eq!(
            r[2],
            Residency {
                group: 2,
                cold: false,
                resume_after: 0
            }
        );
        let none = residency_groups(&json!({}), &names(&["a"])).unwrap();
        assert_eq!(none, [Residency::default()]);
    }

    #[test]
    fn a_malformed_group_is_refused() {
        let m = names(&["a", "b"]);
        let refused = |g: Value| {
            residency_groups(&json!({ "groups": g }), &m)
                .unwrap_err()
                .to_string()
        };
        let e = refused(json!([{"name": "x", "members": ["a"], "retention": "cold", "colour": 1}]));
        assert!(e.contains("`colour` is not a key of a group"), "{e}");
        let e = refused(json!([
            {"name": "x", "members": ["a"], "retention": "cold"},
            {"name": "y", "members": ["a"], "retention": "cold"},
        ]));
        assert!(e.contains('a'), "{e}");
        let e = refused(json!([{"name": "x", "members": ["zz"], "retention": "cold"}]));
        assert!(e.contains("zz"), "{e}");
        let e = refused(json!([
            {"name": "x", "members": ["a"], "retention": "cold", "resume_after": ["y"]},
            {"name": "y", "members": ["b"], "retention": "cold", "resume_after": ["x"]},
        ]));
        assert!(e.contains("cycle"), "{e}");
        let m: Vec<String> = (0..=graph::MAX_GROUPS).map(|i| format!("m{i}")).collect();
        let many: Vec<Value> = (0..graph::MAX_GROUPS)
            .map(|i| json!({"name": format!("g{i}"), "members": [format!("m{i}")]}))
            .collect();
        let e = residency_groups(&json!({ "groups": many }), &m)
            .unwrap_err()
            .to_string();
        assert!(e.contains(&graph::MAX_GROUPS.to_string()), "{e}");
    }
}
