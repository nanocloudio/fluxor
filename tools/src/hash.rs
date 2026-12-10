//! Hash helpers used across the tools surface.
//!
//! - FNV-1a 32-bit: re-exported from the wire SDK so host tools and
//!   the kernel agree byte-for-byte on name hashes.
//! - SHA-256 of a file: one core implementation, three output shapes
//!   used by different callers (cargo index = bare hex, lockfile =
//!   `sha256:`-prefixed hex, publish-local = 12-char short hex).

use std::fs;
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::error::Result;

pub use crate::wire::fnv1a32 as fnv1a_hash;

/// Render bytes as lower-case hex.
///
/// The one renderer for every digest the tools print. Callers that want a
/// short form slice first — `hex(&digest[..6])` — so the truncation is
/// visible at the call site rather than buried in a second helper.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// The bytes `hex` renders: an even number of hex digits, either case;
/// `None` for anything else.
#[must_use]
pub fn unhex(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) {
        return None;
    }
    let nibble = |c: u8| char::from(c).to_digit(16).map(|d| d as u8);
    b.chunks(2)
        .map(|p| Some(nibble(p[0])? << 4 | nibble(p[1])?))
        .collect()
}

/// [`unhex`] of exactly `N` bytes.
#[must_use]
pub fn unhex_array<const N: usize>(s: &str) -> Option<[u8; N]> {
    unhex(s)?.try_into().ok()
}

/// sha256 of the canonical ABI wire-surface stream (`abi_surface`): the
/// digest that pins a graph generation / slot image to the kernel surface
/// it was built against. Equality = wire-compatible; no version windows.
pub fn abi_surface_digest() -> [u8; 32] {
    let mut h = Sha256::new();
    crate::abi_surface::write_surface(&mut |bytes| h.update(bytes));
    let mut out = [0u8; 32];
    out.copy_from_slice(&h.finalize());
    // NB: this returns the freshly COMPUTED digest and deliberately does not
    // assert it against the checked-in `ABI_SURFACE_DIGEST` const. A stale
    // const is caught by the `abi_surface_digest_is_locked` /
    // `contracts_platform_srcpin_is_current` tests and by pack-time
    // attestation (`verify_module_abi_surface`), and is *fixed* by
    // `fluxor abi-regen`. A `debug_assert` here would panic the whole tool —
    // including the regen command — whenever the pin is stale, i.e. it would
    // block its own fix path.
    out
}

/// Every source file the srcpin hashes: all `.rs` under the ABI crate
/// (`crates/fluxor-abi/src/**`, the generated `registry.rs` among them) and
/// `crates/fluxor-contracts/src/**`, except build artifacts, the generated pin itself and
/// the host lane's protocol ([`LANE_PROTOCOL_DIR`]), which no module sees
/// and which [`compute_lane_protocol_digest`] hashes instead.
/// `fluxor-sdk` and `fluxor-rt` are library code and are not hashed: a
/// change confined to them leaves the digest where it was.
///
/// One definition, shared by the hash and by the kernel-capacity gate
/// (`tools/tests/kernel_capacity_gate.rs`), so the gate inspects exactly the
/// set that moves the ABI digest.
pub fn contracts_platform_src_files(repo_root: &Path) -> Result<Vec<std::path::PathBuf>> {
    fn walk(dir: &Path, out: &mut Vec<std::path::PathBuf>) -> std::io::Result<()> {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let p = entry.path();
            if entry.file_type()?.is_dir() {
                // Build artifacts never participate.
                if p.file_name().is_some_and(|n| n == "target") {
                    continue;
                }
                // The lane protocol is no module's: it has its own digest.
                if p.ends_with(LANE_PROTOCOL_DIR) {
                    continue;
                }
                walk(&p, out)?;
            } else if p.extension().is_some_and(|e| e == "rs") && !p.ends_with(SRCPIN) {
                out.push(p);
            }
        }
        Ok(())
    }
    let mut files = Vec::new();
    walk(&repo_root.join("crates/fluxor-abi/src"), &mut files)?;
    walk(&repo_root.join("crates/fluxor-contracts/src"), &mut files)?;
    Ok(files)
}

/// The generated pin, relative to the repository: the one ABI source the
/// pin does not hash, as it holds the hash.
pub const SRCPIN: &str = "crates/fluxor-abi/src/abi_surface/srcpin.rs";

/// The host lane's protocol, relative to the repository: outside the ABI
/// pin, inside [`compute_lane_protocol_digest`].
pub const LANE_PROTOCOL_DIR: &str = "crates/fluxor-contracts/src/host_lane";

/// The generated lane protocol digest, relative to the repository.
pub const LANE_PROTOCOL_PIN: &str = "crates/fluxor-contracts/src/host_lane/protocol_digest.rs";

/// What the lane protocol digest hashes besides [`LANE_PROTOCOL_DIR`]: the
/// channel-table codec `HELLO` carries and the words the runtime tells a
/// provider. Both stay in the ABI pin as well (modules and node images use
/// them).
pub const LANE_PROTOCOL_ALSO: [&str; 2] = [
    "crates/fluxor-contracts/src/channel_table.rs",
    "crates/fluxor-contracts/src/provider_args.rs",
];

/// Every source the lane protocol digest hashes.
pub fn lane_protocol_files(repo_root: &Path) -> Result<Vec<std::path::PathBuf>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(repo_root.join(LANE_PROTOCOL_DIR))? {
        let p = entry?.path();
        if p.extension().is_some_and(|e| e == "rs") && !p.ends_with(LANE_PROTOCOL_PIN) {
            files.push(p);
        }
    }
    files.extend(LANE_PROTOCOL_ALSO.iter().map(|f| repo_root.join(f)));
    Ok(files)
}

/// sha256 of the token-canonical lane protocol sources, in the srcpin's
/// per-file shape (`path \0 canonical \0`, sorted relative paths).
pub fn compute_lane_protocol_digest(repo_root: &Path) -> Result<[u8; 32]> {
    hash_sources(repo_root, lane_protocol_files(repo_root)?, &[])
}

/// Recompute the canonical source hash over ALL of the ABI crate — what a
/// module compiles its numbers and layouts from: kernel_abi (incl.
/// SyscallTable layout and helper signatures), wire, config profiles,
/// internal layers, contracts, platform, the registry — PLUS `crates/fluxor-contracts/src`, the contracts
/// crate. The latter carries the wire vocabulary (`CONTENT_TYPES`
/// positional bytes, capability names, rate classes) that every
/// compiled manifest and config embeds: a vocabulary edit re-numbers
/// bytes already packed into artefacts, so it must move this digest
/// exactly like an opcode change does. Only the generated pin file
/// itself is excluded (self-reference).
///
/// Canonicalization is **token-based** (`canonicalize_source`): each file is
/// tokenized and the token stream is hashed structurally. Comments and
/// formatting are not tokens, so a doc/inline/block comment edit or a `cargo
/// fmt` is digest-neutral, without introducing a false negative:
/// every identifier, punctuation, and literal —
/// including a string literal's exact spelling and internal whitespace — is a
/// token, so any change to an opcode number, const value, struct field, or
/// signature still moves the digest. The relative path is still folded in, so a
/// rename moves it. A file that fails to tokenize (should not happen for valid
/// Rust) falls back to line-canonicalization (drop blank + whole-line comments)
/// — the safe over-approximation.
///
/// Used by the drift test; the checked-in const is what ships (no
/// build.rs in no_std consumers).
pub fn compute_contracts_platform_src_hash(repo_root: &Path) -> Result<[u8; 32]> {
    compute_contracts_platform_src_hash_with(repo_root, &[])
}

/// [`compute_contracts_platform_src_hash`] with some files' contents given
/// rather than read: the pin of a tree about to be written.
pub fn compute_contracts_platform_src_hash_with(
    repo_root: &Path,
    overrides: &[(std::path::PathBuf, String)],
) -> Result<[u8; 32]> {
    let files = contracts_platform_src_files(repo_root)?;
    // The module-manifest runtime bits are target facts (`[target]
    // runtime_bit`), not ABI source: they enter the pin as their own entry,
    // so renumbering a bit moves the digest.
    let mut overrides = overrides.to_vec();
    overrides.push((
        repo_root.join(RUNTIME_BITS_ENTRY),
        runtime_bits_text(repo_root)?,
    ));
    hash_sources(repo_root, files, &overrides)
}

/// The pseudo-path the catalog's runtime bits are hashed under.
pub const RUNTIME_BITS_ENTRY: &str = "targets/runtime_bits";

/// Every `[target] runtime` and `runtime_bit` of the tree's silicon and host
/// TOMLs, as `const <runtime>: u16 = <bit>;` lines in bit order: the text the
/// pin hashes for them.
pub fn runtime_bits_text(repo_root: &Path) -> Result<String> {
    let mut rows: Vec<(i64, String)> = Vec::new();
    for dir in ["silicon", "host"] {
        let Ok(entries) = fs::read_dir(repo_root.join("targets").join(dir)) else {
            continue;
        };
        for e in entries.flatten() {
            let p = e.path();
            if p.extension().is_none_or(|x| x != "toml") {
                continue;
            }
            let doc: toml::Table = toml::from_str(&fs::read_to_string(&p)?)
                .map_err(|err| crate::error::Error::Config(format!("{}: {err}", p.display())))?;
            let Some(t) = doc.get("target").and_then(toml::Value::as_table) else {
                continue;
            };
            if let (Some(rt), Some(bit)) = (
                t.get("runtime").and_then(toml::Value::as_str),
                t.get("runtime_bit").and_then(toml::Value::as_integer),
            ) {
                if !rows.iter().any(|(_, r)| r == rt) {
                    rows.push((bit, rt.to_string()));
                }
            }
        }
    }
    rows.sort();
    Ok(rows
        .iter()
        .map(|(bit, rt)| format!("const {}: u16 = {bit:#x};\n", rt.to_ascii_uppercase()))
        .collect())
}

/// sha256 over `files` (plus the overridden ones), each as `relative path \0
/// canonical source \0`, in sorted path order; an override's text stands in
/// for the file's.
fn hash_sources(
    repo_root: &Path,
    mut files: Vec<std::path::PathBuf>,
    overrides: &[(std::path::PathBuf, String)],
) -> Result<[u8; 32]> {
    for (path, _) in overrides {
        if !files.contains(path) {
            files.push(path.clone());
        }
    }
    let mut rels: Vec<(String, std::path::PathBuf)> = files
        .into_iter()
        .map(|p| {
            let rel = p
                .strip_prefix(repo_root)
                .unwrap_or(&p)
                .to_string_lossy()
                .replace('\\', "/");
            (rel, p)
        })
        .collect();
    rels.sort();
    let mut h = Sha256::new();
    for (rel, path) in rels {
        h.update(rel.as_bytes());
        h.update([0u8]);
        let text = match overrides.iter().find(|(p, _)| *p == path) {
            Some((_, t)) => t.clone(),
            None => fs::read_to_string(&path)?,
        };
        h.update(canonicalize_source(&text).as_bytes());
        h.update([0u8]);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&h.finalize());
    Ok(out)
}

/// Canonicalize one Rust source file to its wire-relevant essence for the pin.
/// Tokenizes and renders the token stream structurally — dropping comments and
/// formatting (not tokens) while preserving every identifier, punct, and
/// literal (so literal values, including string contents, are exact). Falls
/// back to line-canonicalization if the file does not tokenize.
pub fn canonicalize_source(text: &str) -> String {
    use std::str::FromStr;
    match proc_macro2::TokenStream::from_str(text) {
        Ok(ts) => {
            let mut out = String::new();
            render_tokens(ts, &mut out);
            out
        }
        Err(_) => {
            let mut canon = String::new();
            for line in text.split('\n') {
                let t = line.trim();
                if t.is_empty() || t.starts_with("//") {
                    continue;
                }
                canon.push_str(line.trim_end());
                canon.push('\n');
            }
            canon
        }
    }
}

/// Render a token stream to a stable, delimiter-separated string. Each token is
/// tagged by kind so distinct token sequences can never collide (`0x1f` = unit
/// separator). Does not use `TokenStream::to_string` (its inter-token spacing
/// is not guaranteed stable across proc-macro2 versions).
///
/// Doc comments (`///`, `//!`, `/** */`) are lexed into `#[doc = "…"]` /
/// `#![doc = "…"]` attribute tokens; those are DROPPED here (documentation
/// carries no wire meaning). Real attributes — `#[repr(C)]`, `#[cfg(...)]` —
/// are kept, since they DO affect the surface.
fn render_tokens(ts: proc_macro2::TokenStream, out: &mut String) {
    use proc_macro2::{Delimiter, TokenTree};
    let toks: Vec<TokenTree> = ts.into_iter().collect();
    let mut i = 0;
    while i < toks.len() {
        // Attribute shape: `#` `!`? `[ … ]`. Skip the whole thing iff it is a
        // `doc` attribute.
        if matches!(&toks[i], TokenTree::Punct(p) if p.as_char() == '#') {
            let mut j = i + 1;
            if matches!(toks.get(j), Some(TokenTree::Punct(q)) if q.as_char() == '!') {
                j += 1;
            }
            if let Some(TokenTree::Group(g)) = toks.get(j) {
                if g.delimiter() == Delimiter::Bracket && group_is_doc(g) {
                    i = j + 1;
                    continue;
                }
            }
        }
        render_one(&toks[i], out);
        i += 1;
    }
}

/// True if a bracket group is a `doc = "…"` attribute body.
fn group_is_doc(g: &proc_macro2::Group) -> bool {
    matches!(
        g.stream().into_iter().next(),
        Some(proc_macro2::TokenTree::Ident(id)) if id == "doc"
    )
}

fn render_one(tt: &proc_macro2::TokenTree, out: &mut String) {
    use proc_macro2::{Delimiter, TokenTree};
    match tt {
        TokenTree::Group(g) => {
            out.push('g');
            out.push(match g.delimiter() {
                Delimiter::Parenthesis => '(',
                Delimiter::Brace => '{',
                Delimiter::Bracket => '[',
                Delimiter::None => 'N',
            });
            out.push('\x1f');
            render_tokens(g.stream(), out);
            out.push('G');
            out.push('\x1f');
        }
        TokenTree::Ident(i) => {
            out.push('i');
            out.push_str(&i.to_string());
            out.push('\x1f');
        }
        TokenTree::Punct(p) => {
            out.push('p');
            out.push(p.as_char());
            out.push('\x1f');
        }
        TokenTree::Literal(l) => {
            out.push('l');
            out.push_str(&l.to_string());
            out.push('\x1f');
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Drift guard for the ABI-surface digest itself. This locks the
    /// current wire surface: if it fails, an ABI numeric allocation (or
    /// the canonical field list in `crates/fluxor-abi/src/abi_surface.rs`) changed.
    /// That must be a conscious decision — already-built `.fmod`s hardcode
    /// these values, and every staged generation/slot pinned to the old
    /// digest will (correctly) stop matching. Update the constant here
    /// only as part of that deliberate change.
    #[test]
    fn abi_surface_digest_is_locked() {
        let digest = abi_surface_digest();
        // The embedded const modules carry MUST equal the computed digest,
        // or every module would embed a stale value and fail packing. This
        // is the regeneration gate for `ABI_SURFACE_DIGEST`.
        assert_eq!(
            digest,
            crate::abi_surface::ABI_SURFACE_DIGEST,
            "ABI_SURFACE_DIGEST const in crates/fluxor-abi/src/abi_surface/srcpin.rs is \
             stale — run `fluxor abi-regen` (never hand-edit it). \
             See docs/architecture/abi_surface.md"
        );
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex, "35543494ca1ebab76f79fb0721a0345d13a2316ccf32fd1377aee85f967a7451",
            "ABI wire-surface changed — this is a deliberate wire break or it is \
             a mistake; see docs/architecture/abi_surface.md before updating"
        );
    }

    /// The source-pin canonicalizer must be neutral to comments and formatting
    /// (false-positive churn) yet sensitive to every wire token — including a
    /// string literal's internal whitespace, the exact case a naive text strip
    /// would silently miss (a false negative in a compatibility guard).
    #[test]
    fn source_canon_drops_noise_keeps_wire_tokens() {
        let base = "pub const OP: u32 = 0x7F00; // opcode\n";
        // Comment edits, block comments, reformatting, blank lines: all neutral.
        let comment = "pub const OP: u32 = 0x7F00; // a completely different note\n";
        let block = "/* banner */\npub const OP: u32 = 0x7F00;\n";
        let reformat = "pub  const OP:u32   =0x7F00;\n\n\n";
        // `///` doc comments lex to `#[doc=...]` attrs — must be dropped too.
        let docced = "/// This opcode does a thing.\npub const OP: u32 = 0x7F00;\n";
        assert_eq!(canonicalize_source(base), canonicalize_source(comment));
        assert_eq!(canonicalize_source(base), canonicalize_source(block));
        assert_eq!(canonicalize_source(base), canonicalize_source(reformat));
        assert_eq!(
            canonicalize_source(base),
            canonicalize_source(docced),
            "/// doc comments must be digest-neutral"
        );
        // But a REAL attribute is wire-relevant and must be kept.
        assert_ne!(
            canonicalize_source("pub struct W { a: u32 }\n"),
            canonicalize_source("#[repr(C)]\npub struct W { a: u32 }\n"),
            "#[repr(C)] changes layout — must move the digest"
        );

        // Any wire change moves it: opcode value, and — critically — whitespace
        // INSIDE a string literal (no false-negative).
        let value = "pub const OP: u32 = 0x7F01;\n";
        assert_ne!(canonicalize_source(base), canonicalize_source(value));
        assert_ne!(
            canonicalize_source("pub const S: &str = \"a  b\";\n"),
            canonicalize_source("pub const S: &str = \"a b\";\n"),
            "string-literal internal whitespace must be preserved"
        );
    }

    /// The canonical stream must be deterministic and non-trivial.
    #[test]
    fn abi_surface_stream_is_deterministic() {
        assert_eq!(abi_surface_digest(), abi_surface_digest());
        let mut len = 0usize;
        crate::abi_surface::write_surface(&mut |b| len += b.len());
        assert_eq!(
            len,
            14 + 1 + 8 + 22 + 1 + 32,
            "surface stream is epoch then pin"
        );
    }

    /// Drift guard for the checked-in contracts/platform source pin. When
    /// this fails, a contract or platform SDK file changed: paste the
    /// printed array into `crates/fluxor-abi/src/abi_surface/srcpin.rs`, then update
    /// the two locked surface digests (here and in the harness) — the
    /// full restage/rebuild that implies is the point.
    #[test]
    fn contracts_platform_srcpin_is_current() {
        let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let computed = compute_contracts_platform_src_hash(&repo).expect("hashable");
        let stored = crate::abi_surface::CONTRACTS_PLATFORM_SRC_HASH;
        if computed != stored {
            let arr: Vec<String> = computed.iter().map(|b| format!("0x{b:02x}")).collect();
            panic!(
                "contracts/platform source pin is stale (a crates/fluxor-abi or \
                 crates/fluxor-contracts/src source changed).\nRun `fluxor abi-regen` to rewrite all pin sites, \
                 then `fluxor modules build --all` so .fmods re-attest.\n(Manual fallback — \
                 replace the const in crates/fluxor-abi/src/abi_surface/srcpin.rs \
                 with:\n[{}])",
                arr.join(", ")
            );
        }
    }

    /// The lane protocol digest is the one its sources give: `fluxor
    /// abi-regen` writes it, and a lane edit that skipped the regen fails
    /// here (and in ci's abi-surface-pin phase).
    #[test]
    fn lane_protocol_digest_is_current() {
        let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let computed = compute_lane_protocol_digest(&repo).expect("hashable");
        assert_eq!(
            computed,
            fluxor_contracts::host_lane::PROTOCOL_DIGEST,
            "the lane protocol digest is stale: run `fluxor abi-regen`"
        );
    }

    /// Nothing inside the ABI pin names the lane: a value the pin does not
    /// hash would otherwise reach a module or a node image unpinned.
    #[test]
    fn nothing_in_the_abi_pin_names_the_lane() {
        let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut naming = Vec::new();
        for f in contracts_platform_src_files(&repo).expect("walkable") {
            let text = fs::read_to_string(&f).expect("readable");
            // Code lines only; the crate root's `pub mod host_lane;` declares
            // the module and carries no value of it.
            let names = text.lines().map(str::trim).any(|l| {
                !l.starts_with("//") && l != "pub mod host_lane;" && l.contains("host_lane")
            });
            if names {
                naming.push(f.strip_prefix(&repo).unwrap_or(&f).display().to_string());
            }
        }
        assert!(
            naming.is_empty(),
            "ABI-pinned sources name the host lane, whose values the pin does not hash: {naming:?}"
        );
    }
}
