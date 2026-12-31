//! Writes the shader that puts together what a display shows: the pixel rules
//! of the SDK's rasteriser, translated, and `src/compose.wgsl`, which uses
//! them.

/// The translator, one source of truth with the module build's own.
#[path = "../../../tools/src/shader_rules.rs"]
mod shader_rules;

const TRANSLATOR: &str = "../../../tools/src/shader_rules.rs";
const RULES: &str = "../../../crates/fluxor-sdk/src/video/raster/rules.rs";
const COMPOSE: &str = "src/compose.wgsl";

fn main() {
    let read = |path: &str| {
        println!("cargo:rerun-if-changed={path}");
        std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"))
    };
    let rules = shader_rules::translate("rules.rs", &read(RULES)).unwrap_or_else(|e| panic!("{e}"));
    let shader = format!("{rules}\n{}", read(COMPOSE));
    let out = std::env::var("OUT_DIR").expect("cargo sets OUT_DIR");
    std::fs::write(format!("{out}/compose.wgsl"), shader).expect("the shader is written");
    println!("cargo:rerun-if-changed={TRANSLATOR}");
}
