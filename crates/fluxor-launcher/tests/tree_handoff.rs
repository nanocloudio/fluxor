//! The launcher's tree rule: which checkout's CLI runs in place of the
//! store's, read from the checkout's own manifests.

use std::path::Path;

use fluxor_launcher::{cli_tree_root, host_triple_from, is_cli_tree};

fn tree(dir: &Path, manifest: &str) {
    std::fs::create_dir_all(dir.join("tools")).unwrap();
    std::fs::write(dir.join("fluxor.toml"), "[project]\nname = \"fluxor\"\n").unwrap();
    std::fs::write(dir.join("tools/Cargo.toml"), manifest).unwrap();
}

fn tools_manifest(package: &str) -> String {
    format!("[package]\nname              = \"{package}\"\nversion = \"0.0.1\"\n\n[[bin]]\nname = \"fluxor\"\n")
}

#[test]
fn the_cli_tree_is_found_from_any_directory_inside_it() {
    let scratch = std::env::temp_dir().join(format!("fluxor-launcher-tree-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&scratch);
    let root = scratch.join("fluxor");
    tree(&root, &tools_manifest("fluxor-tools"));
    let nested = root.join("examples/app");
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::write(nested.join("fluxor.toml"), "[project]\nname = \"app\"\n").unwrap();
    assert_eq!(cli_tree_root(&root), Some(root.clone()));
    assert_eq!(cli_tree_root(&nested), Some(root.clone()));
    assert_eq!(cli_tree_root(&root.join("src")), Some(root.clone()));

    // A sibling project with a tools crate of another name is not one.
    let sibling = scratch.join("sibling");
    tree(&sibling, &tools_manifest("sibling-tools"));
    assert_eq!(cli_tree_root(&sibling), None);
    // Nor is a tools crate without a project beside it.
    let bare = scratch.join("bare");
    tree(&bare, &tools_manifest("fluxor-tools"));
    std::fs::remove_file(bare.join("fluxor.toml")).unwrap();
    assert_eq!(cli_tree_root(&bare), None);
    let _ = std::fs::remove_dir_all(&scratch);
}

#[test]
fn the_package_name_is_read_from_the_package_table_only() {
    let scratch = std::env::temp_dir().join(format!("fluxor-launcher-pkg-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&scratch);
    tree(
        &scratch,
        "[workspace]\nname = \"x\"\n[package]\nname = \"fluxor-tools\" # the CLI\n",
    );
    assert!(is_cli_tree(&scratch));
    tree(&scratch, "[[bin]]\nname = \"fluxor-tools\"\n");
    assert!(!is_cli_tree(&scratch));
    let _ = std::fs::remove_dir_all(&scratch);
}

/// The checkout this crate builds in is the CLI tree, read from its real
/// manifests.
#[test]
fn this_checkout_is_the_cli_tree() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    assert!(is_cli_tree(&root), "{}", root.display());
}

#[test]
fn the_host_triple_is_the_host_line() {
    let vv = "rustc 1.90.0\nbinary: rustc\nhost: x86_64-unknown-hostos\nrelease: 1.90.0\n";
    assert_eq!(
        host_triple_from(vv).as_deref(),
        Some("x86_64-unknown-hostos")
    );
    assert_eq!(host_triple_from("rustc 1.90.0\n"), None);
}
