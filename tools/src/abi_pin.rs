//! Shared ABI-surface pin computation — the single source of the checked-in
//! pin values, used by both `fluxor abi-regen` (the writer) and the `fluxor ci`
//! gate (the read-only `--check`). The pin is the digest of the ABI wire
//! surface folded with the hash of the contracts/platform sources; every
//! checked-in copy of it must agree, or a graph could be admitted onto a
//! substrate whose ABI it does not match. See the `abi_surface_srcpin.rs`
//! header for the constants this writes.

use crate::error::{Error, Result};
use std::path::{Path, PathBuf};

/// The recomputed pin plus the content each checked-in site SHOULD have.
pub struct PinPlan {
    pub digest_hex: String,
    /// `(path, expected_content)` for each checked-in site.
    pub edits: Vec<(PathBuf, String)>,
}

impl PinPlan {
    /// Sites whose on-disk content differs from what the plan expects.
    pub fn stale_sites(&self) -> Result<Vec<PathBuf>> {
        let mut stale = Vec::new();
        for (path, expected) in &self.edits {
            if std::fs::read_to_string(path)? != *expected {
                stale.push(path.clone());
            }
        }
        Ok(stale)
    }

    /// Write every site to its expected content.
    pub fn write(&self) -> Result<()> {
        for (path, expected) in &self.edits {
            std::fs::write(path, expected)?;
        }
        Ok(())
    }
}

/// Walk up from `start` to the repo root (the dir holding
/// `crates/fluxor-abi/src/abi_surface.rs`).
pub fn repo_root_from(start: &Path) -> Result<PathBuf> {
    let mut dir = start.to_path_buf();
    loop {
        if dir.join("crates/fluxor-abi/src/abi_surface.rs").is_file() {
            return Ok(dir);
        }
        if !dir.pop() {
            return Err(Error::Config(
                "repo root not found — run from within the fluxor tree (no \
                 crates/fluxor-abi/src/abi_surface.rs above the start path)"
                    .into(),
            ));
        }
    }
}

/// True if `repo` carries the ABI-surface sources this pin governs (the fluxor
/// kernel tree). Downstream projects don't, and skip the gate.
pub fn has_abi_surface(repo: &Path) -> bool {
    repo.join("crates/fluxor-abi/src/abi_surface/srcpin.rs")
        .is_file()
}

/// Recompute the pin from source and build the expected content of all sites.
/// The digest folds the FRESHLY computed source hash — not the compiled-in
/// const — so this is correct in one invocation with no rebuild.
pub fn compute(repo: &Path) -> Result<PinPlan> {
    use sha2::{Digest, Sha256};

    // The registry is generated first: the pin covers the generated file.
    let gen_path = crate::abi_registry::gen_path(repo);
    let generated = crate::abi_registry::generate(repo)?;
    let srcpin = crate::hash::compute_contracts_platform_src_hash_with(
        repo,
        &[(gen_path.clone(), generated.clone())],
    )?;

    let mut h = Sha256::new();
    crate::abi_surface::write_surface_with(&srcpin, &mut |b| h.update(b));
    let digest: [u8; 32] = h.finalize().into();
    let digest_hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();

    // Two sites: the srcpin file's two constants, and the tools-side
    // tripwire. The harness lock asserts the kernel mount against
    // `ABI_SURFACE_DIGEST` rather than restating the digest, so the tripwire
    // is the only spelled-out copy in the tree.
    let srcpin_file = repo.join("crates/fluxor-abi/src/abi_surface/srcpin.rs");
    let hash_file = repo.join("tools/src/hash.rs");

    let mut sp = std::fs::read_to_string(&srcpin_file)?;
    sp = replace_u8_array(&sp, "CONTRACTS_PLATFORM_SRC_HASH", &srcpin)?;
    sp = replace_u8_array(&sp, "ABI_SURFACE_DIGEST", &digest)?;
    let hs = replace_hex(&std::fs::read_to_string(&hash_file)?, "hex, ", &digest_hex)?;

    // The lane protocol's own pin, beside the ABI's.
    let lane_file = repo.join(crate::hash::LANE_PROTOCOL_PIN);
    let lane = crate::hash::compute_lane_protocol_digest(repo)?;
    let lp = replace_u8_array(
        &std::fs::read_to_string(&lane_file)?,
        "PROTOCOL_DIGEST",
        &lane,
    )?;

    Ok(PinPlan {
        digest_hex,
        edits: vec![
            (gen_path, generated),
            (srcpin_file, sp),
            (hash_file, hs),
            (lane_file, lp),
        ],
    })
}

/// Format 32 bytes as a `[u8; 32]` literal body: two rows of sixteen at a
/// 4-space indent, which is what rustfmt produces for this literal. The
/// generated file is held to the same fmt gate as any other module source,
/// so the writer emits the formatted shape rather than leaving it to be
/// fixed by hand after every regen.
fn fmt_u8_array(bytes: &[u8; 32]) -> String {
    let hexes: Vec<String> = bytes.iter().map(|b| format!("0x{b:02x}")).collect();
    let mut out = String::from("[\n");
    for chunk in [&hexes[0..16], &hexes[16..32]] {
        out.push_str("    ");
        out.push_str(&chunk.join(", "));
        out.push_str(",\n");
    }
    out.push(']');
    out
}

fn replace_u8_array(src: &str, const_name: &str, bytes: &[u8; 32]) -> Result<String> {
    let re = regex::Regex::new(&format!(
        r"(?s)({}: \[u8; 32\] = )\[.*?\]",
        regex::escape(const_name)
    ))
    .unwrap();
    if !re.is_match(src) {
        return Err(Error::Config(format!(
            "const {const_name} not found for abi pin"
        )));
    }
    let arr = fmt_u8_array(bytes);
    Ok(re
        .replace(src, |c: &regex::Captures<'_>| format!("{}{}", &c[1], arr))
        .into_owned())
}

fn replace_hex(src: &str, anchor: &str, new_hex: &str) -> Result<String> {
    let re =
        regex::Regex::new(&format!(r#"({}")[0-9a-f]{{64}}(")"#, regex::escape(anchor))).unwrap();
    if !re.is_match(src) {
        return Err(Error::Config(format!(
            "digest anchor `{anchor}` not found for abi pin"
        )));
    }
    Ok(re
        .replace(src, |c: &regex::Captures<'_>| {
            format!("{}{}{}", &c[1], new_hex, &c[2])
        })
        .into_owned())
}
