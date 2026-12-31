//! Runtimes and module ABIs: the one table every consumer reads.
//!
//! A **runtime** is where a module runs — bare-metal silicon, or fluxor
//! hosted as a process — and decides which contracts and providers exist.
//! Module manifests name runtimes in `hardware_targets`; a graph's
//! `target:` resolves to one.
//!
//! A **module ABI** is the bytes a module compiles to: an instruction set
//! and a CPU-feature floor, "this and above". It names the artefact shelf
//! (`target/fluxor/<abi>/modules`), the store tag and the `fluxor.lock`
//! pin. Runtimes that share an ABI share module bytes: a process host's
//! runtime on aarch64 runs the very `.fmod`s bare-metal Pi 5 runs.
//!
//! Build, `modules build --all`, publish, capability facts, the scenario
//! validator and graph composition all answer "which modules belong where"
//! from [`RUNTIMES`]; nothing else maps one to the other. The kernel loader
//! checks the same runtime bits from the signed manifest.

/// One runtime: its manifest token, its bit in a module manifest's
/// runtime mask, and the module ABIs it can run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Runtime {
    pub id: &'static str,
    /// Bit in the signed manifest's `hardware_targets` mask.
    pub bit: u16,
    /// Module ABIs this runtime loads, the one it builds by default first.
    pub abis: &'static [&'static str],
}

// Every runtime: one row per `[target] runtime` of the silicon and host
// TOMLs, with the `runtime_bit` they declare (`tools/build.rs`). A runtime
// whose ABIs are not yet buildable is still listed, so its name and manifest
// bit are fixed once.
include!(concat!(env!("OUT_DIR"), "/runtime_table.rs"));

/// One module ABI and the floor its artefacts assume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Abi {
    pub id: &'static str,
    /// What a CPU must offer to run these modules, in words.
    pub floor: &'static str,
    /// Whether `fluxor modules build` can produce it yet.
    pub buildable: bool,
}

/// Every module ABI.
pub const ABIS: &[Abi] = &[
    Abi {
        id: "thumbv6m",
        floor: "ARMv6-M (Cortex-M0+)",
        buildable: true,
    },
    Abi {
        id: "thumbv8m",
        floor: "ARMv8-M Mainline with single-precision FPU (Cortex-M33)",
        buildable: true,
    },
    Abi {
        id: "aarch64",
        floor: "ARMv8.0-A with AES, SHA2 and NEON",
        buildable: true,
    },
    Abi {
        id: "x86_64",
        floor: "x86-64-v3 with AES-NI and PCLMULQDQ",
        buildable: false,
    },
    Abi {
        id: "wasm32",
        floor: "WebAssembly 1.0 (MVP)",
        buildable: true,
    },
    Abi {
        id: "xtensa-lx6",
        floor: "Xtensa LX6 with single-precision FPU (ESP32)",
        buildable: false,
    },
];

pub fn runtime(id: &str) -> Option<&'static Runtime> {
    RUNTIMES.iter().find(|r| r.id == id)
}

pub fn abi(id: &str) -> Option<&'static Abi> {
    ABIS.iter().find(|a| a.id == id)
}

/// The runtimes one `hardware_targets` token names: a runtime id names
/// itself; the class `process` ([`crate::target::PROCESS_CLASS`]) names every
/// runtime of a process host in the catalog. Empty for an unknown token.
pub fn token_runtimes(token: &str) -> Vec<&'static Runtime> {
    let t = token.to_ascii_lowercase();
    if t == crate::target::PROCESS_CLASS {
        return crate::target::process_runtimes()
            .into_iter()
            .filter_map(runtime)
            .collect();
    }
    runtime(&t).into_iter().collect()
}

/// The manifest runtime mask for a list of `hardware_targets` tokens.
/// Unknown tokens contribute nothing; [`unknown_runtimes`] names them.
pub fn runtime_mask(tokens: &[String]) -> u16 {
    tokens
        .iter()
        .flat_map(|t| token_runtimes(t))
        .fold(0, |m, r| m | r.bit)
}

/// The tokens in `tokens` that name no runtime (nor the `process` class).
pub fn unknown_runtimes(tokens: &[String]) -> Vec<String> {
    tokens
        .iter()
        .filter(|t| token_runtimes(t).is_empty())
        .cloned()
        .collect()
}

/// Whether `tokens` names `runtime_id`, by itself or through the `process`
/// class.
pub fn tokens_name_runtime(tokens: &[String], runtime_id: &str) -> bool {
    tokens
        .iter()
        .any(|t| token_runtimes(t).iter().any(|r| r.id == runtime_id))
}

/// The runtimes a manifest mask names.
pub fn runtimes_in(mask: u16) -> impl Iterator<Item = &'static Runtime> {
    RUNTIMES.iter().filter(move |r| mask & r.bit != 0)
}

/// Whether a module whose manifest names `tokens` belongs on the `abi`
/// shelf: some runtime it names loads that ABI. A module naming no
/// runtime is portable and belongs everywhere.
pub fn module_on_abi(tokens: &[String], abi: &str) -> bool {
    if tokens.is_empty() {
        return true;
    }
    tokens
        .iter()
        .flat_map(|t| token_runtimes(t))
        .any(|r| r.abis.contains(&abi))
}

/// Whether what is built for the runtimes of `mask` belongs on the `abi`
/// shelf: one of them loads that ABI.
pub fn mask_on_abi(mask: u16, abi: &str) -> bool {
    runtimes_in(mask).any(|r| r.abis.contains(&abi))
}

/// Why a module whose signed runtime mask is `mask` may not be placed
/// under `runtime_id`, or `None` when it may. Sharing a module ABI shares
/// bytes, not contracts, so only the runtime's own bit admits it.
pub fn placement_refusal(module: &str, mask: u16, runtime_id: &str) -> Option<String> {
    let rt = runtime(runtime_id)?;
    if mask & rt.bit != 0 {
        return None;
    }
    let names: Vec<&str> = runtimes_in(mask).map(|r| r.id).collect();
    Some(format!(
        "{module} runs on {} but this graph's runtime is `{runtime_id}`; add \
         `{runtime_id}` to its `hardware_targets` only if it really runs there",
        if names.is_empty() {
            "no runtime".to_string()
        } else {
            names.join(", ")
        }
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    /// The catalog's process host runtime, which the fixtures pin.
    fn host() -> &'static str {
        crate::test_host::host_runtime()
    }

    #[test]
    fn every_runtime_names_known_abis_and_a_unique_bit() {
        let mut bits = 0u16;
        for r in RUNTIMES {
            assert_eq!(bits & r.bit, 0, "{} reuses a bit", r.id);
            assert_eq!(r.bit.count_ones(), 1, "{} bit", r.id);
            bits |= r.bit;
            for a in r.abis {
                assert!(abi(a).is_some(), "{} names unknown ABI {a}", r.id);
            }
        }
    }

    /// Every runtime keeps the bit it was given: a signed manifest's mask
    /// means what it meant when it was signed. 0x20 and 0x40 stay reserved
    /// and unnamed (a host's TOML claims a bit when it lands).
    #[test]
    fn runtime_bits_are_fixed() {
        let host = host();
        let expected: &[(u16, &str)] = &[
            (0x01, "rp2350"),
            (0x02, "rp2040"),
            (0x04, "bcm2712"),
            (0x08, "wasm"),
            (0x10, host),
            (0x80, "esp32"),
            (0x100, "uefi"),
        ];
        for (bit, id) in expected {
            let r = runtime(id).unwrap_or_else(|| panic!("runtime {id} is in the catalog"));
            assert_eq!(r.bit, *bit, "{id}'s bit moved");
        }
        assert_eq!(
            RUNTIMES.len(),
            expected.len(),
            "a runtime was added: pin its bit here"
        );
        assert!(crate::target::is_process_runtime(host));
        for reserved in [0x20u16, 0x40] {
            assert!(
                runtimes_in(reserved).next().is_none(),
                "{reserved:#x} is reserved and unnamed"
            );
        }
    }

    #[test]
    fn a_host_only_module_belongs_on_the_aarch64_shelf_but_not_on_bare_metal() {
        let only = s(&[host()]);
        assert!(module_on_abi(&only, "aarch64"));
        assert!(!module_on_abi(&only, "thumbv8m"));
        let mask = runtime_mask(&only);
        assert!(mask_on_abi(mask, "aarch64"));
        assert!(!mask_on_abi(mask, "thumbv8m"));
        assert_ne!(mask & runtime(host()).unwrap().bit, 0);
        assert_eq!(mask & runtime("bcm2712").unwrap().bit, 0);
    }

    /// The `process` class names every process host's runtime and nothing
    /// else: the same mask, shelves and placement as naming each.
    #[test]
    fn the_process_class_names_every_process_host() {
        let class = s(&[crate::target::PROCESS_CLASS]);
        let each: Vec<String> = crate::target::process_runtimes()
            .into_iter()
            .map(str::to_string)
            .collect();
        assert!(!each.is_empty());
        assert_eq!(runtime_mask(&class), runtime_mask(&each));
        assert!(unknown_runtimes(&class).is_empty());
        assert!(module_on_abi(&class, "aarch64"));
        assert!(!module_on_abi(&class, "thumbv8m"));
        assert!(tokens_name_runtime(&class, host()));
        assert!(!tokens_name_runtime(&class, "bcm2712"));
        assert!(!tokens_name_runtime(&class, "wasm"));
        assert!(placement_refusal("m", runtime_mask(&class), host()).is_none());
        assert!(placement_refusal("m", runtime_mask(&class), "bcm2712").is_some());
    }

    #[test]
    fn placement_admits_only_the_runtimes_a_module_names() {
        let host = host();
        let hosted = runtime_mask(&s(&[host]));
        assert!(placement_refusal("drain_probe", hosted, host).is_none());
        let why = placement_refusal("drain_probe", hosted, "bcm2712").expect("refused");
        assert!(
            why.contains(&format!("runs on {host}")) && why.contains("`bcm2712`"),
            "{why}"
        );
        let bare = runtime_mask(&s(&["bcm2712"]));
        assert!(placement_refusal("nvme", bare, host).is_some());
        // An unknown runtime is not this check's to judge.
        assert!(placement_refusal("x", bare, "nonesuch").is_none());
    }

    #[test]
    fn a_bare_metal_module_shares_the_shelf_but_not_the_hosted_runtime() {
        let host = host();
        let pi = s(&["bcm2712"]);
        assert!(module_on_abi(&pi, "aarch64"));
        assert_eq!(runtime_mask(&pi) & runtime(host).unwrap().bit, 0);
        assert_eq!(runtime_mask(&s(&["rp2350", "bcm2712", host])), 0x15);
        assert_eq!(unknown_runtimes(&s(&["esp32s9", host])), s(&["esp32s9"]));
    }
}
