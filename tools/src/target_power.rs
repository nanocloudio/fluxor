//! A target's `[power]` section: its islands, clocks and sleep states read
//! into the ladder types of `fluxor_contracts::power` and held to that
//! module's `validate`.
//!
//! The kernel's build script mounts this file (`#[path]`) to emit the ladder
//! it compiles in, and the tools check every target of the catalog with it,
//! so the two read one schema by one reader. It depends on `toml` and
//! `fluxor_contracts` alone, and reports a refusal as text naming the file,
//! the table and the field.
//!
//! A silicon or host description states the whole ladder:
//!
//! ```toml
//! [power]
//! islands = ["timer", "gpio", ...]
//! wake_kinds = ["interrupt"]
//! wait_set_max = 62                 # where the wait set's size is fixed
//!
//! [[power.clocks]]
//! name = "timer0"
//! island = "timer"
//! resolution_us = 1
//! drift_ppm = 100
//! alarm_step_us = 1
//! alarm_max_us = 4294967295
//! provenance = "datasheet"
//!
//! [[power.states]]                  # shallowest first
//! name = "..."
//! scope = "core"                    # or "chip"
//! stops = []
//! wakes_from = ["timer", "gpio"]
//! resume = "in_place"               # or "reentry", "reboot" (+ retains)
//! clock = "timer0"                  # absent: no clock keeps counting
//! entry_us = 0
//! exit_us = 1
//! abortable_entry = true
//! break_even_us = 0                 # not on state 0; default entry + exit
//! current_ua = 0                    # optional
//! provenance = "estimate"           # "measured" names its `scenario`
//! ```
//!
//! A board states only the islands it attaches (`[power] islands_add`); its
//! ladder is the silicon's or host's.

use fluxor_contracts::power::{
    self, wake_kind, At, Clock, Islands, Ladder, LadderError, Provenance, Resume, Scope,
    SleepState, MAX_ISLANDS,
};

/// A target's ladder with the names its description gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PowerFacts {
    /// Island names, by index: the silicon's or host's, then its board's.
    pub islands: Vec<String>,
    /// Clock names, by index.
    pub clock_names: Vec<String>,
    pub clocks: Vec<Clock>,
    /// State names, by index, shallowest first.
    pub state_names: Vec<String>,
    pub states: Vec<SleepState>,
    /// `wake_kind` bits.
    pub wake_kinds: u8,
    pub wait_set_max: Option<u32>,
}

impl PowerFacts {
    /// The ladder these facts state.
    pub fn ladder(&self) -> Ladder<'_> {
        Ladder {
            islands: u8::try_from(self.islands.len()).unwrap_or(u8::MAX),
            clocks: &self.clocks,
            states: &self.states,
            wake_kinds: self.wake_kinds,
            wait_set_max: self.wait_set_max,
        }
    }

    /// The mask of the islands named `names`, or the first name the target
    /// does not know.
    #[cfg(test)]
    pub fn mask<'n>(&self, names: impl IntoIterator<Item = &'n str>) -> Result<Islands, &'n str> {
        let mut m = Islands::NONE;
        for n in names {
            let i = self.islands.iter().position(|x| x == n).ok_or(n)?;
            m = m.union(Islands::one(i));
        }
        Ok(m)
    }
}

/// The `[power]` facts of the target whose description is `doc` (read from
/// `path`). A board passes the silicon or host it stands on as `base`: its
/// ladder is the base's, with the board's `islands_add` after the base's
/// islands. A target with no `[power]` and no base is refused.
pub fn parse(
    path: &str,
    doc: &toml::Table,
    base: Option<(&str, &toml::Table)>,
) -> Result<PowerFacts, String> {
    let own = match doc.get("power") {
        None => None,
        Some(v) => Some(
            v.as_table()
                .ok_or_else(|| format!("{path}: [power] is a table"))?,
        ),
    };
    let Some((base_path, base_doc)) = base else {
        let own = own.ok_or_else(|| {
            format!(
                "{path}: [power] is required: the islands, clocks and sleep states of the target \
                 (docs/architecture/power.md)"
            )
        })?;
        if own.contains_key("islands_add") {
            return Err(format!(
                "{path}: [power] islands_add is a board's; a silicon or host names its `islands`"
            ));
        }
        return parse_ladder(path, own);
    };
    let mut facts = parse(base_path, base_doc, None)?;
    let Some(own) = own else {
        return Ok(facts);
    };
    for key in own.keys() {
        if key != "islands_add" {
            return Err(format!(
                "{path}: [power] {key}: a board states only the islands it attaches \
                 (`islands_add`); its ladder is {base_path}'s"
            ));
        }
    }
    if let Some(v) = own.get("islands_add") {
        for name in names(path, "[power]", "islands_add", v)? {
            if facts.islands.contains(&name) {
                return Err(format!(
                    "{path}: [power] islands_add: `{name}` is already an island of {base_path}"
                ));
            }
            facts.islands.push(name);
        }
    }
    if facts.islands.len() > MAX_ISLANDS {
        return Err(format!(
            "{path}: [power] islands_add brings the target to {} islands; a mask holds {MAX_ISLANDS}",
            facts.islands.len()
        ));
    }
    Ok(facts)
}

const POWER_KEYS: &[&str] = &["islands", "wake_kinds", "wait_set_max", "clocks", "states"];
const CLOCK_KEYS: &[&str] = &[
    "name",
    "island",
    "resolution_us",
    "drift_ppm",
    "alarm_step_us",
    "alarm_max_us",
    "provenance",
    "scenario",
];
const STATE_KEYS: &[&str] = &[
    "name",
    "scope",
    "stops",
    "wakes_from",
    "resume",
    "retains",
    "clock",
    "entry_us",
    "exit_us",
    "abortable_entry",
    "break_even_us",
    "current_ua",
    "provenance",
    "scenario",
];

fn parse_ladder(path: &str, t: &toml::Table) -> Result<PowerFacts, String> {
    known_keys(path, "[power]", t, POWER_KEYS)?;
    let islands = names(
        path,
        "[power]",
        "islands",
        t.get("islands")
            .ok_or_else(|| format!("{path}: [power] islands is required"))?,
    )?;
    if islands.is_empty() || islands.len() > MAX_ISLANDS {
        return Err(format!(
            "{path}: [power] islands names {}; a target names 1 to {MAX_ISLANDS}",
            islands.len()
        ));
    }
    let island = |where_: &str, key: &str, name: &str| -> Result<usize, String> {
        islands.iter().position(|i| i == name).ok_or_else(|| {
            format!("{path}: {where_} {key}: `{name}` is not one of [power] islands")
        })
    };
    let mask = |where_: &str, key: &str, v: Option<&toml::Value>| -> Result<Islands, String> {
        let mut m = Islands::NONE;
        if let Some(v) = v {
            for n in names(path, where_, key, v)? {
                m = m.union(Islands::one(island(where_, key, &n)?));
            }
        }
        Ok(m)
    };

    let mut wake_kinds = 0u8;
    let kinds = t
        .get("wake_kinds")
        .ok_or_else(|| format!("{path}: [power] wake_kinds is required"))?;
    for k in names(path, "[power]", "wake_kinds", kinds)? {
        let bit = wake_kind::of(&k).ok_or_else(|| {
            format!("{path}: [power] wake_kinds: `{k}` is not a source kind (interrupt|handle)")
        })?;
        wake_kinds |= bit;
    }
    let wait_set_max = match t.get("wait_set_max") {
        None => None,
        Some(v) => Some(int(path, "[power]", "wait_set_max", v)?),
    };

    let mut clock_names = Vec::new();
    let mut clocks = Vec::new();
    for (i, c) in tables(path, "power.clocks", t.get("clocks"))?
        .into_iter()
        .enumerate()
    {
        let name = str_key(path, &format!("[[power.clocks]] #{i}"), c, "name")?;
        let w = format!("[[power.clocks]] `{name}`");
        known_keys(path, &w, c, CLOCK_KEYS)?;
        if clock_names.contains(&name) {
            return Err(format!("{path}: {w} name: a second clock of this name"));
        }
        let at = island(&w, "island", &str_key(path, &w, c, "island")?)?;
        clocks.push(Clock {
            island: at as u8,
            resolution_us: req_int(path, &w, c, "resolution_us")?,
            drift_ppm: req_int(path, &w, c, "drift_ppm")?,
            alarm_step_us: req_int(path, &w, c, "alarm_step_us")?,
            alarm_max_us: req_int(path, &w, c, "alarm_max_us")?,
            provenance: provenance(path, &w, c)?,
        });
        clock_names.push(name);
    }

    let mut state_names = Vec::new();
    let mut states = Vec::new();
    let raw_states = tables(path, "power.states", t.get("states"))?;
    if raw_states.is_empty() {
        return Err(format!(
            "{path}: [[power.states]] is required: at least the state a quiet core waits in"
        ));
    }
    for (i, s) in raw_states.into_iter().enumerate() {
        let name = str_key(path, &format!("[[power.states]] #{i}"), s, "name")?;
        let w = format!("[[power.states]] `{name}`");
        known_keys(path, &w, s, STATE_KEYS)?;
        if state_names.contains(&name) {
            return Err(format!("{path}: {w} name: a second state of this name"));
        }
        let scope = match str_key(path, &w, s, "scope")?.as_str() {
            "core" => Scope::Core,
            "chip" => Scope::Chip,
            other => return Err(format!("{path}: {w} scope: `{other}` is not core|chip")),
        };
        let resume = match str_key(path, &w, s, "resume")?.as_str() {
            "in_place" => Resume::InPlace,
            "reentry" => Resume::Reentry,
            "reboot" => Resume::Reboot,
            other => {
                return Err(format!(
                    "{path}: {w} resume: `{other}` is not in_place|reentry|reboot"
                ))
            }
        };
        let retains = match (resume, s.get("retains")) {
            (Resume::Reboot, None) => {
                return Err(format!(
                    "{path}: {w} retains is required of a reboot state: the banks that survive \
                     (`[]` for none)"
                ))
            }
            (Resume::Reboot, v) => mask(&w, "retains", v)?,
            (_, Some(_)) => {
                return Err(format!(
                    "{path}: {w} retains is stated only for resume = \"reboot\""
                ))
            }
            (_, None) => Islands::NONE,
        };
        let clock = match s.get("clock") {
            None => None,
            Some(v) => {
                let c = v
                    .as_str()
                    .ok_or_else(|| format!("{path}: {w} clock is a clock name"))?;
                let idx = clock_names.iter().position(|n| n == c).ok_or_else(|| {
                    format!("{path}: {w} clock: `{c}` is not one of [[power.clocks]]")
                })?;
                Some(idx as u8)
            }
        };
        let entry_us = req_int(path, &w, s, "entry_us")?;
        let exit_us = req_int(path, &w, s, "exit_us")?;
        let break_even_us = match (i, s.get("break_even_us")) {
            (0, Some(_)) => {
                return Err(format!(
                    "{path}: {w} break_even_us: state 0's is zero by definition and is not stated"
                ))
            }
            (0, None) => 0,
            (_, Some(v)) => int(path, &w, "break_even_us", v)?,
            (_, None) => entry_us.saturating_add(exit_us),
        };
        let abortable_entry = s
            .get("abortable_entry")
            .ok_or_else(|| format!("{path}: {w} abortable_entry is required"))?
            .as_bool()
            .ok_or_else(|| format!("{path}: {w} abortable_entry is true or false"))?;
        let current_ua = match s.get("current_ua") {
            None => None,
            Some(v) => Some(int(path, &w, "current_ua", v)?),
        };
        states.push(SleepState {
            scope,
            stops: mask(&w, "stops", s.get("stops"))?,
            wakes_from: mask(&w, "wakes_from", s.get("wakes_from"))?,
            resume,
            retains,
            clock,
            entry_us,
            exit_us,
            abortable_entry,
            break_even_us,
            current_ua,
            provenance: provenance(path, &w, s)?,
        });
        state_names.push(name);
    }

    let facts = PowerFacts {
        islands,
        clock_names,
        clocks,
        state_names,
        states,
        wake_kinds,
        wait_set_max,
    };
    power::validate(&facts.ladder()).map_err(|e| describe(path, &facts, e))?;
    Ok(facts)
}

/// A validation refusal as text naming the file, the table and the field.
fn describe(path: &str, facts: &PowerFacts, e: LadderError) -> String {
    let field = e.field.key();
    match e.at {
        At::Ladder => format!("{path}: [power] {field} {e}"),
        At::Clock(i) => format!(
            "{path}: [[power.clocks]] `{}` {field} {e}",
            facts.clock_names.get(i).map_or("?", String::as_str)
        ),
        At::State(i) => format!(
            "{path}: [[power.states]] `{}` (state {i}) {field} {e}",
            facts.state_names.get(i).map_or("?", String::as_str)
        ),
    }
}

fn known_keys(path: &str, w: &str, t: &toml::Table, keys: &[&str]) -> Result<(), String> {
    for k in t.keys() {
        if !keys.contains(&k.as_str()) {
            return Err(format!(
                "{path}: {w} {k} is not a key of this table (one of {})",
                keys.join(", ")
            ));
        }
    }
    Ok(())
}

/// A list of distinct, non-empty lowercase names.
fn names(path: &str, w: &str, key: &str, v: &toml::Value) -> Result<Vec<String>, String> {
    let arr = v
        .as_array()
        .ok_or_else(|| format!("{path}: {w} {key} is a list of names"))?;
    let mut out: Vec<String> = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .ok_or_else(|| format!("{path}: {w} {key} is a list of names"))?;
        if s.is_empty()
            || !s
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            return Err(format!(
                "{path}: {w} {key}: `{s}` is not a name (lowercase letters, digits, `_`)"
            ));
        }
        if out.iter().any(|o| o == s) {
            return Err(format!("{path}: {w} {key}: `{s}` is named twice"));
        }
        out.push(s.to_string());
    }
    Ok(out)
}

fn tables<'a>(
    path: &str,
    key: &str,
    v: Option<&'a toml::Value>,
) -> Result<Vec<&'a toml::Table>, String> {
    let Some(v) = v else {
        return Ok(Vec::new());
    };
    let arr = v
        .as_array()
        .ok_or_else(|| format!("{path}: [[{key}]] is an array of tables"))?;
    arr.iter()
        .map(|x| {
            x.as_table()
                .ok_or_else(|| format!("{path}: [[{key}]] is an array of tables"))
        })
        .collect()
}

fn str_key(path: &str, w: &str, t: &toml::Table, key: &str) -> Result<String, String> {
    t.get(key)
        .ok_or_else(|| format!("{path}: {w} {key} is required"))?
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| format!("{path}: {w} {key} is a string"))
}

fn int(path: &str, w: &str, key: &str, v: &toml::Value) -> Result<u32, String> {
    v.as_integer()
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| format!("{path}: {w} {key} is a whole number from 0 to 4294967295"))
}

fn req_int(path: &str, w: &str, t: &toml::Table, key: &str) -> Result<u32, String> {
    int(
        path,
        w,
        key,
        t.get(key)
            .ok_or_else(|| format!("{path}: {w} {key} is required"))?,
    )
}

/// `provenance`, and the rig scenario a measured number names.
fn provenance(path: &str, w: &str, t: &toml::Table) -> Result<Provenance, String> {
    let p = match str_key(path, w, t, "provenance")?.as_str() {
        "datasheet" => Provenance::Datasheet,
        "measured" => Provenance::Measured,
        "estimate" => Provenance::Estimate,
        other => {
            return Err(format!(
                "{path}: {w} provenance: `{other}` is not datasheet|measured|estimate"
            ))
        }
    };
    match (p, t.get("scenario")) {
        (Provenance::Measured, None) => Err(format!(
            "{path}: {w} scenario is required of a measured number: the rig scenario that \
             measured it"
        )),
        (Provenance::Measured, Some(v)) if v.as_str().is_none_or(str::is_empty) => {
            Err(format!("{path}: {w} scenario names a rig scenario"))
        }
        (Provenance::Measured, Some(_)) => Ok(p),
        (_, Some(_)) => Err(format!(
            "{path}: {w} scenario is stated only for provenance = \"measured\""
        )),
        (_, None) => Ok(p),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SILICON: &str = r#"
[power]
islands = ["timer", "gpio", "peri", "osc"]
wake_kinds = ["interrupt"]

[[power.clocks]]
name = "t0"
island = "timer"
resolution_us = 1
drift_ppm = 100
alarm_step_us = 1
alarm_max_us = 4294967295
provenance = "datasheet"

[[power.states]]
name = "idle"
scope = "core"
wakes_from = ["timer", "gpio", "peri"]
resume = "in_place"
clock = "t0"
entry_us = 0
exit_us = 1
abortable_entry = true
provenance = "estimate"

[[power.states]]
name = "deep"
scope = "chip"
stops = ["peri", "osc"]
wakes_from = ["timer", "gpio"]
resume = "in_place"
clock = "t0"
entry_us = 10
exit_us = 100
abortable_entry = false
provenance = "estimate"
"#;

    fn doc(s: &str) -> toml::Table {
        toml::from_str(s).unwrap()
    }

    fn refusal(text: &str) -> String {
        parse("x.toml", &doc(text), None).unwrap_err()
    }

    #[test]
    fn a_ladder_reads_into_the_contract_types() {
        let f = parse("x.toml", &doc(SILICON), None).unwrap();
        assert_eq!(f.islands, ["timer", "gpio", "peri", "osc"]);
        assert_eq!(f.state_names, ["idle", "deep"]);
        assert_eq!(f.states[1].stops, f.mask(["peri", "osc"]).unwrap());
        assert_eq!(f.states[1].break_even_us, 110, "entry + exit by default");
        assert_eq!(f.states[0].break_even_us, 0);
        assert_eq!(f.wake_kinds, wake_kind::INTERRUPT);
        assert_eq!(f.wait_set_max, None);
    }

    #[test]
    fn a_target_without_power_is_refused() {
        let e = refusal("[target]\nid = \"x\"\n");
        assert!(e.contains("x.toml: [power] is required"), "{e}");
    }

    #[test]
    fn an_unknown_key_is_refused_naming_it() {
        let e = refusal(&SILICON.replace("exit_us = 100", "exit_us = 100\nexit_ms = 1"));
        assert!(
            e.contains("[[power.states]] `deep` exit_ms is not a key"),
            "{e}"
        );
    }

    #[test]
    fn an_island_the_target_does_not_name_is_refused() {
        let e = refusal(&SILICON.replace("stops = [\"peri\", \"osc\"]", "stops = [\"pll\"]"));
        assert!(
            e.contains("`deep` stops: `pll` is not one of [power] islands"),
            "{e}"
        );
    }

    #[test]
    fn a_name_given_twice_is_refused() {
        let e = refusal(&SILICON.replace("\"osc\"]\nwake_kinds", "\"peri\"]\nwake_kinds"));
        assert!(e.contains("islands: `peri` is named twice"), "{e}");
    }

    #[test]
    fn state_0_states_no_break_even() {
        let e = refusal(&SILICON.replace("exit_us = 1\n", "exit_us = 1\nbreak_even_us = 5\n"));
        assert!(e.contains("`idle` break_even_us"), "{e}");
    }

    #[test]
    fn a_reboot_state_names_what_it_retains() {
        let e = refusal(&SILICON.replace(
            "resume = \"in_place\"\nclock = \"t0\"\nentry_us = 10",
            "resume = \"reboot\"\nclock = \"t0\"\nentry_us = 10",
        ));
        assert!(
            e.contains("`deep` retains is required of a reboot state"),
            "{e}"
        );
        let e = refusal(&SILICON.replace("entry_us = 10", "entry_us = 10\nretains = []"));
        assert!(
            e.contains("`deep` retains is stated only for resume"),
            "{e}"
        );
    }

    #[test]
    fn every_number_has_a_provenance() {
        let e = refusal(&SILICON.replace("provenance = \"datasheet\"\n", ""));
        assert!(
            e.contains("[[power.clocks]] `t0` provenance is required"),
            "{e}"
        );
        let e =
            refusal(&SILICON.replace("provenance = \"datasheet\"", "provenance = \"measured\""));
        assert!(e.contains("`t0` scenario is required"), "{e}");
        let ok = SILICON.replace(
            "provenance = \"datasheet\"",
            "provenance = \"measured\"\nscenario = \"pico2w_sleep\"",
        );
        assert!(parse("x.toml", &doc(&ok), None).is_ok());
        let e = refusal(&SILICON.replace(
            "provenance = \"datasheet\"",
            "provenance = \"datasheet\"\nscenario = \"x\"",
        ));
        assert!(e.contains("scenario is stated only for provenance"), "{e}");
    }

    #[test]
    fn an_unknown_wake_kind_is_refused() {
        let e = refusal(&SILICON.replace("[\"interrupt\"]", "[\"signal\"]"));
        assert!(
            e.contains("wake_kinds: `signal` is not a source kind"),
            "{e}"
        );
    }

    #[test]
    fn a_ladder_rule_is_reported_against_its_state_and_field() {
        // The deep state stops what it is to be woken from.
        let e = refusal(&SILICON.replace(
            "wakes_from = [\"timer\", \"gpio\"]",
            "wakes_from = [\"timer\", \"gpio\", \"peri\"]",
        ));
        assert!(
            e.contains("x.toml: [[power.states]] `deep` (state 1) wakes_from"),
            "{e}"
        );
        // A deeper state that stops less than the one before it.
        let reorder = SILICON.to_string()
            + "\n[[power.states]]\nname = \"shallow\"\nscope = \"chip\"\nstops = [\"peri\"]\n\
             wakes_from = [\"timer\", \"gpio\"]\nresume = \"in_place\"\nclock = \"t0\"\n\
             entry_us = 10\nexit_us = 100\nabortable_entry = false\nprovenance = \"estimate\"\n";
        let e = refusal(&reorder);
        assert!(
            e.contains("`shallow` (state 2) stops makes the state shallower"),
            "{e}"
        );
    }

    #[test]
    fn a_wait_set_of_no_sources_is_refused() {
        let e = refusal(&SILICON.replace(
            "wake_kinds = [\"interrupt\"]",
            "wake_kinds = [\"interrupt\"]\nwait_set_max = 0",
        ));
        assert!(e.contains("[power] wait_set_max must be at least 1"), "{e}");
    }

    #[test]
    fn a_board_adds_islands_and_nothing_else() {
        let base = doc(SILICON);
        let board = doc("[power]\nislands_add = [\"radio\"]\n");
        let f = parse("b.toml", &board, Some(("s.toml", &base))).unwrap();
        assert_eq!(f.islands.last().map(String::as_str), Some("radio"));
        assert_eq!(f.states.len(), 2);
        let none = doc("[board]\n");
        assert_eq!(
            parse("b.toml", &none, Some(("s.toml", &base)))
                .unwrap()
                .islands
                .len(),
            4
        );
        let e = parse(
            "b.toml",
            &doc("[power]\nislands_add = [\"gpio\"]\n"),
            Some(("s.toml", &base)),
        )
        .unwrap_err();
        assert!(e.contains("`gpio` is already an island of s.toml"), "{e}");
        let e = parse(
            "b.toml",
            &doc("[power]\nwake_kinds = [\"handle\"]\n"),
            Some(("s.toml", &base)),
        )
        .unwrap_err();
        assert!(
            e.contains("b.toml: [power] wake_kinds: a board states only"),
            "{e}"
        );
        let e = parse("s.toml", &doc("[power]\nislands_add = [\"x\"]\n"), None).unwrap_err();
        assert!(e.contains("islands_add is a board's"), "{e}");
    }

    #[test]
    fn a_board_past_the_mask_is_refused() {
        let base = doc(SILICON);
        let many: Vec<String> = (0..61).map(|i| format!("\"a{i}\"")).collect();
        let board = doc(&format!("[power]\nislands_add = [{}]\n", many.join(", ")));
        let e = parse("b.toml", &board, Some(("s.toml", &base))).unwrap_err();
        assert!(e.contains("to 65 islands"), "{e}");
    }

    /// Every target of the catalog states a ladder its kernel can be built
    /// with: every silicon and host its own, every board its base's.
    #[test]
    fn every_catalog_target_states_a_valid_ladder() {
        crate::target::check_power_catalog().unwrap();
    }
}
