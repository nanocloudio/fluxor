fn main() {
    host_binding();
    println!(
        "cargo:rustc-env=FLUXOR_HOST_TRIPLE={}",
        std::env::var("TARGET").expect("cargo sets TARGET for build scripts")
    );
}

/// `cfg(fluxor_host_binding)`: the OS the launcher is built for has a host
/// binding directory, `src/hosts/<os>/`. Derived from the tree, so no host
/// is named here; `src/hosts/none.rs` answers where it is unset.
fn host_binding() {
    println!("cargo:rustc-check-cfg=cfg(fluxor_host_binding)");
    let manifest = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let hosts = manifest.join("src/hosts");
    println!("cargo:rerun-if-changed={}", hosts.display());
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if !os.is_empty() && hosts.join(&os).join("mod.rs").is_file() {
        println!("cargo:rustc-cfg=fluxor_host_binding");
    }
}
