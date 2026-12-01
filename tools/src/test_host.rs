//! The process host the tools' tests pin as their fixture, read from the
//! target catalog: its target id, runtime, node network module and runtime
//! binary. A fixture graph names the host through [`sub`] (`$HOST`, `$NET`,
//! `$BIN`, `$TRIPLE`), so no test spells one host's names.

use crate::target::CatalogTarget;

/// The catalog's process host: the build host where there is one, else the
/// first process host.
pub fn target() -> &'static CatalogTarget {
    crate::target::build_host()
        .ok()
        .or_else(|| crate::target::process_hosts().next())
        .expect("the target catalog holds a process host")
}

/// The process host's target id.
pub fn host() -> &'static str {
    target().name
}

/// The process host's runtime id.
pub fn host_runtime() -> &'static str {
    target()
        .runtime()
        .expect("a process host names its runtime")
}

/// The module the node network role names on the process host.
pub fn host_net() -> &'static str {
    target()
        .str("platform.net", "module")
        .unwrap_or(crate::target::NODE_NET_DEFAULT)
}

/// The process host's runtime binary name.
pub fn runtime_bin() -> &'static str {
    target()
        .str("build", "runtime_bin")
        .expect("a process host names its runtime binary")
}

/// The process host's rust triple.
pub fn rust_target() -> &'static str {
    target()
        .str("build", "rust_target")
        .expect("a process host names its rust target")
}

/// The process host's `[target] family`.
pub fn family() -> &'static str {
    target()
        .str("target", "family")
        .expect("a process host names its family")
}

/// The process host's module platform layer, `modules/platform/<host>`.
pub fn platform_layer() -> String {
    format!("modules/platform/{}", host())
}

/// A board of the catalog that stands on the process host, if any.
pub fn hosted_board() -> Option<&'static str> {
    let host = host();
    crate::target::catalog()
        .iter()
        .find(|t| t.is_board() && t.str("board", "host") == Some(host))
        .map(|t| t.name)
}

/// `text` with `$HOST` (the host's target id), `$NET` (its net module),
/// `$BIN` (its runtime binary), `$TRIPLE` (its rust triple) and `$FAMILY`
/// (its family) substituted.
pub fn sub(text: &str) -> String {
    text.replace("$HOST", host())
        .replace("$NET", host_net())
        .replace("$BIN", runtime_bin())
        .replace("$TRIPLE", rust_target())
        .replace("$FAMILY", family())
}
