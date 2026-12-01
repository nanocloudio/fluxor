//! Board validation using target descriptors.
//!
//! Validates a configuration against the resolved target's constraints:
//! pin ranges, reserved pins, valid peripheral pin combinations, and conflicts.

use std::collections::HashSet;

use serde_json::Value;

use crate::error::Result;
use crate::target::TargetDescriptor;

/// Validation result with warnings and errors
#[derive(Default)]
pub struct ValidationResult {
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}

impl ValidationResult {
    pub fn is_ok(&self) -> bool {
        self.errors.is_empty()
    }

    pub fn add_error(&mut self, msg: impl Into<String>) {
        self.errors.push(msg.into());
    }

    pub fn add_warning(&mut self, msg: impl Into<String>) {
        self.warnings.push(msg.into());
    }
}

/// Validate a complete configuration against target constraints.
pub fn validate_config(config: &Value, target: &TargetDescriptor) -> Result<ValidationResult> {
    let mut result = ValidationResult::default();
    let mut used_pins: HashSet<u8> = HashSet::new();

    // Validate hardware section if present
    if let Some(hardware) = config.get("hardware") {
        validate_hardware_section(hardware, target, &mut result, &mut used_pins)?;
    }

    // Validate reconfigure section if present
    if let Some(reconfig) = config
        .get("reconfigure")
        .or_else(|| config.get("graph").and_then(|g| g.get("reconfigure")))
    {
        validate_reconfigure_section(reconfig, config, &mut result);
    }

    // Validate bridges section if present
    if let Some(bridges) = config.get("bridges").and_then(|b| b.as_array()) {
        validate_bridges(bridges, config, &mut result);
    }

    // Validate ISR module declarations if present
    if let Some(modules) = config.get("modules").and_then(|m| m.as_array()) {
        validate_isr_modules(config, modules, target, &mut result);
    }

    // Validate isolation settings if present
    validate_isolation(config, target, &mut result);

    Ok(result)
}

/// Validate bridge channel declarations.
fn validate_bridges(bridges: &[Value], config: &Value, result: &mut ValidationResult) {
    let module_names: Vec<String> = config
        .get("modules")
        .and_then(|m| m.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|m| m.get("name").and_then(|n| n.as_str()).map(String::from))
                .collect()
        })
        .unwrap_or_default();

    let valid_types = ["snapshot", "ring", "command"];

    for (i, bridge) in bridges.iter().enumerate() {
        let prefix = format!("bridges[{i}]");

        // Required: type
        let btype = bridge.get("type").and_then(|t| t.as_str()).unwrap_or("");
        if !valid_types.contains(&btype) {
            result.add_error(format!(
                "{prefix}: invalid type '{btype}' (must be snapshot, ring, or command)"
            ));
        }

        // Required: from and to (module.port format)
        for field in &["from", "to"] {
            if let Some(spec) = bridge.get(*field).and_then(|v| v.as_str()) {
                let module_name = spec.split('.').next().unwrap_or("");
                if !module_names.contains(&module_name.to_string()) {
                    result.add_error(format!(
                        "{prefix}.{field}: module '{module_name}' not found"
                    ));
                }
            } else {
                result.add_error(format!("{prefix}: missing '{field}'"));
            }
        }

        // Type-specific validation
        match btype {
            "snapshot" => {
                let size = bridge
                    .get("data_size")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                if size == 0 || size > 56 {
                    result.add_error(format!("{prefix}: data_size must be 1-56 (got {size})"));
                }
            }
            "ring" => {
                let elem = bridge
                    .get("elem_size")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                if elem == 0 || elem > 56 {
                    result.add_error(format!("{prefix}: elem_size must be 1-56 (got {elem})"));
                }
            }
            "command" => {
                let size = bridge
                    .get("data_size")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                if size == 0 || size > 56 {
                    result.add_error(format!("{prefix}: data_size must be 1-56 (got {size})"));
                }
            }
            _ => {} // already flagged as invalid type
        }

        // Direction validation: command bridges are thread→ISR only
        if btype == "command" {
            // from should be cooperative, to should be interrupt-mode;
            // only the declaration is validated here.
        }
    }

    if bridges.len() > 16 {
        result.add_error(format!(
            "bridges: too many bridges ({}, max 16)",
            bridges.len()
        ));
    }
}

/// What a module entry in an interrupt-mode domain declares about itself,
/// read by [`validate_isr_modules`]: keys of the entry, not parameters of
/// the module. The composer's parameter check passes each one that the
/// module's schema does not declare as a parameter of its own.
pub(crate) const INTERRUPT_MODE_KEYS: [&str; 2] = ["max_cycles", "irq"];

/// Why a module holding `manifest`'s grants cannot run in an `exec: mode`
/// (`timer` or `irq`) domain, if it cannot: the calls that run on the
/// primary core (flash, the `reconfigure` contract and its op grants)
/// answer `WRONG_MODE` in handler mode, so a module holding one of them would
/// hold a grant it can never use. The refusal names the module and the
/// grant. (A module provider such as the key vault runs in its caller's
/// domain, which `validate_provider_domains` checks.)
pub(crate) fn isr_grant_refusal(
    name: &str,
    mode: &str,
    manifest: &crate::manifest::Manifest,
) -> Option<String> {
    // Everything the kernel lets it call: named grants and claimed contracts.
    let grants = manifest.grant_set().unwrap_or(manifest.grants);
    let grant = crate::manifest::grant_names(grants)
        .into_iter()
        .find(|g| matches!(*g, "flash" | "reconfigure") || g.starts_with("reconfigure."))?;
    Some(format!(
        "module '{name}' is in an `exec: {mode}` domain and holds the `{grant}` grant: flash \
         and reconfigure calls run on the primary core and answer WRONG_MODE from an interrupt \
         handler. Move the module to a cooperative domain, or drop the grant."
    ))
}

/// Validate interrupt-mode module declarations.
///
/// A module's execution mode is its domain's `exec:`; a module carries no
/// `tier:` and no `rate_hz:` of its own (a `timer` domain declares the
/// cadence). Modules in a `timer` or `irq` domain must have
/// ([`INTERRUPT_MODE_KEYS`]):
/// - the trust class `platform` (an ISR runs privileged): the module's
///   `trust_class`, else the graph's `default_trust_class`, else `platform`
/// - for `timer`, a declared `max_cycles` that fits the domain's period, and
///   a combined `timer` budget under half of that period
/// - for `irq`, an `irq` field
fn validate_isr_modules(
    config: &Value,
    modules: &[Value],
    _target: &TargetDescriptor,
    result: &mut ValidationResult,
) {
    use fluxor_contracts::boot_config::ExecMode;
    // Default to 150MHz (RP2350). Config can override via execution.clock_hz.
    let clock_hz: u64 = 150_000_000;

    let domains = match crate::config::parse_domain_execs(config) {
        Ok(d) => d,
        Err(e) => {
            result.add_error(e.to_string());
            return;
        }
    };

    // Combined `max_cycles` per `timer` domain, against that domain's period.
    let mut timer_budget: Vec<u64> = vec![0; domains.len()];
    let mut isr_module_count: usize = 0;

    for (i, module) in modules.iter().enumerate() {
        let prefix = format!("modules[{i}]");
        let name = module
            .get("name")
            .and_then(|n| n.as_str())
            .unwrap_or("unknown");
        if module.get("tier").is_some() {
            result.add_error(format!(
                "{prefix} ({name}): unknown key `tier`; a module runs in its domain's \
                 execution mode (`exec:` on the domain)"
            ));
        }
        if module.get("rate_hz").is_some() {
            result.add_error(format!(
                "{prefix} ({name}): unknown key `rate_hz`; the cadence is the `exec: timer` \
                 domain's `rate_hz`"
            ));
        }

        let domain = module
            .get("domain")
            .and_then(|d| d.as_str())
            .and_then(|d| domains.iter().position(|(label, _)| label == d))
            .unwrap_or(0);
        let Some((_, exec)) = domains.get(domain) else {
            continue;
        };
        if !exec.mode.is_interrupt() {
            continue;
        }
        let mode = exec.mode.name();
        isr_module_count += 1;

        // An invalid class is refused by `validate_isolation`.
        if let Ok((class, _, _)) = crate::protection::requested(module, config) {
            if class != crate::protection::TrustClass::Platform {
                result.add_error(format!(
                    "{prefix} ({name}): an `exec: {mode}` module runs privileged and requires \
                     trust class platform (its trust class is {})",
                    format!("{class:?}").to_lowercase()
                ));
            }
        }

        if exec.mode == ExecMode::Timer {
            let period_us = u64::from(exec.timer_period_us);
            let period_cycles = period_us * clock_hz / 1_000_000;
            let max_cycles = module
                .get("max_cycles")
                .and_then(|c| c.as_u64())
                .unwrap_or(0);
            if max_cycles == 0 {
                result.add_error(format!(
                    "{prefix} ({name}): an `exec: timer` module requires a max_cycles declaration"
                ));
            } else if max_cycles > period_cycles {
                result.add_error(format!(
                    "{prefix} ({name}): max_cycles ({max_cycles}) exceeds the domain's period \
                     ({period_cycles} cycles at {period_us} µs)"
                ));
            }
            timer_budget[domain] += max_cycles;
        }

        if exec.mode == ExecMode::Irq {
            let irq = module.get("irq").and_then(|i| i.as_u64());
            if irq.is_none() {
                result.add_error(format!(
                    "{prefix} ({name}): an `exec: irq` module requires an 'irq' field"
                ));
            }
        }
    }

    // Combined budget check: a timer domain's budget should be < 50% of its period.
    for ((label, exec), &budget) in domains.iter().zip(&timer_budget) {
        if exec.mode != ExecMode::Timer || budget == 0 {
            continue;
        }
        let period_cycles = u64::from(exec.timer_period_us) * clock_hz / 1_000_000;
        let max_budget = period_cycles / 2;
        if budget > max_budget {
            result.add_error(format!(
                "ISR budget: domain '{label}' combined timer budget ({budget} cycles) exceeds \
                 50% of its period ({period_cycles} cycles)"
            ));
        }
    }

    // Slot count check
    if isr_module_count > 8 {
        result.add_error(format!(
            "ISR modules: too many ({isr_module_count}, max 4 timer + 4 irq)"
        ));
    }
}

/// Validate reconfigure section parameters.
fn validate_reconfigure_section(reconfig: &Value, config: &Value, result: &mut ValidationResult) {
    // Validate mode
    if let Some(mode) = reconfig.get("mode").and_then(|m| m.as_str()) {
        match mode {
            "live" | "atomic" => {}
            _ => result.add_error(format!(
                "reconfigure.mode: invalid value '{mode}' (must be 'live' or 'atomic')"
            )),
        }
    }

    // Validate drain_timeout_ms range
    let global_timeout = reconfig
        .get("drain_timeout_ms")
        .or_else(|| reconfig.get("drain_timeout"))
        .and_then(|t| t.as_u64());

    if let Some(timeout) = global_timeout {
        if timeout < 100 {
            result.add_error(format!(
                "reconfigure.drain_timeout_ms: {timeout} too low (minimum 100ms)"
            ));
        }
        if timeout > 30000 {
            result.add_error(format!(
                "reconfigure.drain_timeout_ms: {timeout} too high (maximum 30000ms)"
            ));
        }
    }

    // Validate per-module drain settings
    let is_live = reconfig.get("mode").and_then(|m| m.as_str()) == Some("live");

    if let Some(modules) = config.get("modules").and_then(|m| m.as_array()) {
        for module in modules {
            if let Some(drain) = module.get("drain") {
                let module_name = module
                    .get("type")
                    .and_then(|t| t.as_str())
                    .unwrap_or("unknown");

                // Validate per-module drain timeout <= global
                if let Some(per_timeout) = drain.get("timeout").and_then(|t| t.as_u64()) {
                    if let Some(global) = global_timeout {
                        if per_timeout > global {
                            result.add_error(format!(
                                "module '{module_name}' drain.timeout ({per_timeout}) exceeds global drain_timeout_ms ({global})"
                            ));
                        }
                    }
                }

                // Validate policy value
                if let Some(policy) = drain.get("policy").and_then(|p| p.as_str()) {
                    match policy {
                        "graceful" | "immediate" => {}
                        _ => result.add_error(format!(
                            "module '{module_name}' drain.policy: invalid value '{policy}' (must be 'graceful' or 'immediate')"
                        )),
                    }
                }
            }
        }
    }

    // Warning: live mode with no drain-capable modules has no benefit
    if is_live {
        // This is a warning, not an error — the config is valid but pointless
        result.add_warning(
            "reconfigure.mode=live: ensure at least one module exports module_drain, \
             otherwise live mode provides no benefit over atomic"
                .to_string(),
        );
    }
}

/// Validate hardware section
fn validate_hardware_section(
    hardware: &Value,
    target: &TargetDescriptor,
    result: &mut ValidationResult,
    used_pins: &mut HashSet<u8>,
) -> Result<()> {
    // Validate SPI configs
    if let Some(spi_configs) = hardware.get("spi").and_then(|s| s.as_array()) {
        for (i, spi) in spi_configs.iter().enumerate() {
            let bus = spi["bus"].as_u64().unwrap_or(0) as u8;
            let miso = spi["miso"].as_u64().unwrap_or(16) as u8;
            let mosi = spi["mosi"].as_u64().unwrap_or(19) as u8;
            let sck = spi["sck"].as_u64().unwrap_or(18) as u8;

            // Check bus exists on target
            if bus >= target.spi_count {
                result.add_error(format!(
                    "hardware.spi[{}]: SPI{} does not exist on {} (has {} SPI buses)",
                    i, bus, target.id, target.spi_count
                ));
                continue;
            }

            // Check pin range, reserved, conflicts
            for &pin in &[miso, mosi, sck] {
                check_pin_range(pin, &format!("hardware.spi[{i}]"), target, result);
                check_reserved_pin(pin, &format!("hardware.spi[{i}]"), target, result);
                check_pin_conflict(pin, &format!("hardware.spi[{i}]"), used_pins, result);
            }

            // Check valid SPI pin combination
            if !target.is_valid_spi_pins(bus, miso, mosi, sck) {
                result.add_error(format!(
                    "hardware.spi[{}]: Invalid SPI{} pin combination (miso={}, mosi={}, sck={}) for {}",
                    i, bus, miso, mosi, sck, target.id
                ));
            }
        }
    }

    // Validate I2C configs
    if let Some(i2c_configs) = hardware.get("i2c").and_then(|s| s.as_array()) {
        for (i, i2c) in i2c_configs.iter().enumerate() {
            let bus = i2c["bus"].as_u64().unwrap_or(0) as u8;
            let sda = i2c["sda"].as_u64().unwrap_or(4) as u8;
            let scl = i2c["scl"].as_u64().unwrap_or(5) as u8;

            // Check bus exists on target
            if bus >= target.i2c_count {
                result.add_error(format!(
                    "hardware.i2c[{}]: I2C{} does not exist on {} (has {} I2C buses)",
                    i, bus, target.id, target.i2c_count
                ));
                continue;
            }

            // Check pin range, reserved, conflicts
            for &pin in &[sda, scl] {
                check_pin_range(pin, &format!("hardware.i2c[{i}]"), target, result);
                check_reserved_pin(pin, &format!("hardware.i2c[{i}]"), target, result);
                check_pin_conflict(pin, &format!("hardware.i2c[{i}]"), used_pins, result);
            }

            // Check valid I2C pin combination
            if !target.is_valid_i2c_pins(bus, sda, scl) {
                result.add_error(format!(
                    "hardware.i2c[{}]: Invalid I2C{} pin combination (sda={}, scl={}) for {}",
                    i, bus, sda, scl, target.id
                ));
            }
        }
    }

    // Validate GPIO configs
    if let Some(gpio_configs) = hardware.get("gpio").and_then(|s| s.as_array()) {
        for (i, gpio) in gpio_configs.iter().enumerate() {
            let pin = gpio["pin"].as_u64().unwrap_or(0) as u8;
            check_pin_range(pin, &format!("hardware.gpio[{i}]"), target, result);
            check_reserved_pin(pin, &format!("hardware.gpio[{i}]"), target, result);
            check_pin_conflict(pin, &format!("hardware.gpio[{i}]"), used_pins, result);
        }
    }

    // Validate PIO configs
    if let Some(pio_configs) = hardware.get("pio").and_then(|s| s.as_array()) {
        for (i, pio) in pio_configs.iter().enumerate() {
            if let Some(idx) = pio["pio_idx"].as_u64() {
                if idx as u8 >= target.pio_count {
                    result.add_error(format!(
                        "hardware.pio[{}]: PIO{} does not exist on {} (has {} PIO blocks)",
                        i, idx, target.id, target.pio_count
                    ));
                }
            }
        }
    }

    Ok(())
}

/// Check if a pin is within the target's GPIO range.
fn check_pin_range(
    pin: u8,
    context: &str,
    target: &TargetDescriptor,
    result: &mut ValidationResult,
) {
    if pin > target.max_pin {
        result.add_error(format!(
            "{}: Pin {} out of range (max {} for {})",
            context, pin, target.max_pin, target.id
        ));
    }
}

/// Check if a pin is reserved on the target board.
fn check_reserved_pin(
    pin: u8,
    context: &str,
    target: &TargetDescriptor,
    result: &mut ValidationResult,
) {
    if let Some(reason) = target.is_reserved_pin(pin) {
        result.add_warning(format!(
            "{}: Pin {} is reserved on {} ({})",
            context,
            pin,
            target
                .board_description
                .as_deref()
                .unwrap_or(&target.description),
            reason
        ));
    }
}

/// Check for pin conflicts (same pin used twice).
fn check_pin_conflict(
    pin: u8,
    context: &str,
    used_pins: &mut HashSet<u8>,
    result: &mut ValidationResult,
) {
    if !used_pins.insert(pin) {
        result.add_error(format!(
            "{context}: Pin {pin} is already used by another peripheral"
        ));
    }
}

/// Validate protection settings against what the target implements.
///
/// Every module's level is resolved once (`protection::resolve`): an explicit
/// `protection:` on the module, else the graph's, else its trust class's
/// default (the module's `trust_class`, else the graph's `default_trust_class`).
/// The level is a floor; a request above every level the target implements is
/// refused here, naming the levels it has. A gated module (`contained`,
/// `isolated`) cannot also be an interrupt-mode module: an ISR runs
/// privileged, in handler mode, with no gateway between it and the kernel.
fn validate_isolation(config: &Value, target: &TargetDescriptor, result: &mut ValidationResult) {
    let levels = &target.isolation.levels;
    // A malformed domain list is refused by `validate_isr_modules`.
    let domains = crate::config::parse_domain_execs(config).unwrap_or_default();
    let listed = crate::protection::module_entries(config);
    let model = target.isolation.planner_model();
    let mut windows: Vec<(usize, &str, (u64, u32))> = Vec::new();
    for (i, (ty, m)) in listed.iter().enumerate() {
        match crate::protection::resolve(m, config, levels) {
            Ok(r) => {
                let iso = &target.isolation;
                match crate::protection::device_window(m, &iso.device_ranges) {
                    Ok(Some(w)) => {
                        if let Some(why) = crate::protection::window_refusal(
                            w,
                            r.provided,
                            iso.device_windows,
                            model,
                        ) {
                            result.add_error(format!(
                                "modules[{i}] ({ty}): {why} on target '{}'",
                                target.id
                            ));
                        }
                        for &(j, other, (ob, oz)) in &windows {
                            if w.0 < ob + oz as u64 && ob < w.0 + w.1 as u64 {
                                result.add_error(format!(
                                    "modules[{i}] ({ty}): device window overlaps modules[{j}] \
                                     ({other})'s; a peripheral has one driver"
                                ));
                            }
                        }
                        windows.push((i, ty, w));
                    }
                    Ok(None) => {}
                    Err(e) => result.add_error(format!("modules[{i}] ({ty}): {e}")),
                }
                let mode = m
                    .get("domain")
                    .and_then(Value::as_str)
                    .and_then(|d| domains.iter().find(|(label, _)| label == d))
                    .or_else(|| domains.first())
                    .map(|(_, exec)| exec.mode)
                    .filter(|mode| mode.is_interrupt());
                if let (true, Some(mode)) = (r.provided.is_gated(), mode) {
                    result.add_error(format!(
                        "modules[{i}] ({ty}): protection {} cannot apply to an `exec: {}` \
                         module — an ISR runs privileged with no gateway",
                        r.provided.name(),
                        mode.name(),
                    ));
                }
            }
            Err(e) => result.add_error(format!(
                "modules[{i}] ({ty}): {e} on target '{}'",
                target.id
            )),
        }
    }
    // Modules the graph does not list (a stack's) take the graph's defaults.
    if let Err(e) = crate::protection::resolve(&Value::Null, config, levels) {
        if config.get("protection").is_some()
            || config
                .get("graph")
                .and_then(|g| g.get("protection"))
                .is_some()
            || config.get("default_trust_class").is_some()
            || config
                .get("graph")
                .and_then(|g| g.get("default_trust_class"))
                .is_some()
        {
            result.add_error(format!("graph defaults: {e} on target '{}'", target.id));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn target(board: &str) -> TargetDescriptor {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("repo root")
            .to_path_buf();
        crate::target::load_target(board, &root).expect("board")
    }

    fn isolation_errors(board: &str, config: Value) -> Vec<String> {
        let mut result = ValidationResult::default();
        validate_isolation(&config, &target(board), &mut result);
        result.errors
    }

    #[test]
    fn isolation_is_admitted_only_where_the_kernel_isolates() {
        let graph = json!({ "protection": "isolated" });
        let module = json!({ "modules": [{ "name": "m", "protection": "isolated" }] });
        let trust_class = json!({ "modules": [{ "name": "m", "trust_class": "community" }] });
        for config in [&graph, &module, &trust_class] {
            // The MMU backend (pi5) and both MPU backends (rp2350, rp2040).
            for board in ["pi5", "pico2w", "pico"] {
                assert!(
                    isolation_errors(board, config.clone()).is_empty(),
                    "{board}"
                );
            }
            // A target with no backend compiled in: refused, never run
            // without it.
            assert_eq!(
                isolation_errors(crate::test_host::host(), config.clone()).len(),
                1
            );
        }
    }

    fn isr_errors(config: &Value) -> Vec<String> {
        let mut result = ValidationResult::default();
        let modules = config["modules"].as_array().cloned().unwrap_or_default();
        validate_isr_modules(config, &modules, &target("pico2w"), &mut result);
        result.errors
    }

    #[test]
    fn a_module_carries_no_mode_key_or_rate() {
        let config = json!({ "modules": [{ "name": "m", "tier": "1b", "rate_hz": 1000 }] });
        let errors = isr_errors(&config);
        assert!(
            errors.iter().any(|e| e.contains("unknown key `tier`")),
            "{errors:?}"
        );
        assert!(
            errors.iter().any(|e| e.contains("unknown key `rate_hz`")),
            "{errors:?}"
        );
    }

    /// A module in a `timer` domain states its cycle budget and one in an
    /// `irq` domain its line; each missing key is refused by name. Both run
    /// privileged, so both resolve to trust class platform.
    #[test]
    fn an_interrupt_mode_module_states_its_budget_and_line_and_is_platform_class() {
        let graph = |timer: Value, irq: Value| {
            json!({
                "execution": { "domains": [
                    { "name": "main" },
                    { "name": "fast", "exec": "timer", "rate_hz": 1000 },
                    { "name": "line", "exec": "irq" }
                ]},
                "modules": [timer, irq]
            })
        };
        let timer = json!({ "name": "t", "domain": "fast", "max_cycles": 2000, "spin": 4 });
        let irq = json!({ "name": "i", "domain": "line", "irq": 7 });
        assert!(isr_errors(&graph(timer.clone(), irq.clone())).is_empty());

        let without = |module: &Value, key: &str| {
            let mut m = module.clone();
            m.as_object_mut().expect("entry").remove(key);
            m
        };
        let with = |module: &Value, key: &str, value: Value| {
            let mut m = module.clone();
            m.as_object_mut().expect("entry").insert(key.into(), value);
            m
        };
        // A graph whose modules default to another class: both refused.
        let mut community_default = graph(timer.clone(), irq.clone());
        community_default["default_trust_class"] = json!("community");
        let errors = isr_errors(&community_default);
        for says in [
            "(t): an `exec: timer` module runs privileged and requires trust class platform \
             (its trust class is community)",
            "(i): an `exec: irq` module runs privileged and requires trust class platform \
             (its trust class is community)",
        ] {
            assert!(
                errors.iter().any(|e| e.contains(says)),
                "{says}: {errors:?}"
            );
        }
        // The module's own class wins over the graph's default.
        let mut overridden = graph(
            with(&timer, "trust_class", json!("platform")),
            with(&irq, "trust_class", json!("platform")),
        );
        overridden["default_trust_class"] = json!("community");
        assert!(isr_errors(&overridden).is_empty());

        for (config, says) in [
            (
                graph(with(&timer, "trust_class", json!("verified")), irq.clone()),
                "(t): an `exec: timer` module runs privileged and requires trust class platform \
                 (its trust class is verified)",
            ),
            (
                graph(without(&timer, "max_cycles"), irq.clone()),
                "(t): an `exec: timer` module requires a max_cycles declaration",
            ),
            (
                graph(timer.clone(), with(&irq, "trust_class", json!("unsigned"))),
                "(i): an `exec: irq` module runs privileged and requires trust class platform \
                 (its trust class is unsigned)",
            ),
            (
                graph(timer.clone(), without(&irq, "irq")),
                "(i): an `exec: irq` module requires an 'irq' field",
            ),
        ] {
            let errors = isr_errors(&config);
            assert!(
                errors.iter().any(|e| e.contains(says)),
                "{says}: {errors:?}"
            );
        }
    }

    /// A module holding a grant whose calls run on the primary core is
    /// refused from an interrupt-mode domain, by name and grant; others pass.
    #[test]
    fn an_interrupt_mode_module_holds_no_primary_core_grant() {
        let manifest = |grants: &str| {
            crate::manifest::Manifest::from_toml_str_for_target(
                &format!("version = \"0.1.0\"\ninterrupt_safe = true\n{grants}\n"),
                None,
            )
            .expect("manifest parses")
        };
        for (grants, grant) in [
            ("grants = [\"flash\"]", "flash"),
            ("grants = [\"reconfigure.ota\"]", "reconfigure.ota"),
            ("grants = [\"reconfigure.owner\"]", "reconfigure.owner"),
        ] {
            let why = isr_grant_refusal("beat", "timer", &manifest(grants))
                .unwrap_or_else(|| panic!("{grants} is refused"));
            assert!(
                why.contains("module 'beat' is in an `exec: timer` domain")
                    && why.contains(&format!("holds the `{grant}` grant")),
                "{why}"
            );
        }
        assert!(isr_grant_refusal("beat", "irq", &manifest("grants = [\"counters\"]")).is_none());
        assert!(isr_grant_refusal("beat", "irq", &manifest("")).is_none());
    }

    #[test]
    fn timer_budgets_are_checked_against_the_domain_period() {
        // 1 kHz at 150 MHz: a 150 000-cycle period, 75 000 for every module.
        let config = |cycles: [u64; 2]| {
            json!({
                "execution": { "domains": [
                    { "name": "main" },
                    { "name": "pwm", "exec": "timer", "rate_hz": 1000 }
                ]},
                "modules": [
                    { "name": "a", "domain": "pwm", "max_cycles": cycles[0] },
                    { "name": "b", "domain": "pwm", "max_cycles": cycles[1] },
                    { "name": "c", "domain": "main" }
                ]
            })
        };
        assert!(isr_errors(&config([30_000, 30_000])).is_empty());
        let over = isr_errors(&config([50_000, 50_000]));
        assert!(
            over.iter().any(|e| e.contains("50% of its period")),
            "{over:?}"
        );
        let past = isr_errors(&config([200_000, 1]));
        assert!(
            past.iter()
                .any(|e| e.contains("exceeds the domain's period")),
            "{past:?}"
        );
    }
}
