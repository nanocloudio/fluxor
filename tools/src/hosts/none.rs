//! The binding of a host the tools have no directory for: nothing is asked
//! of the operating system. A runtime spawn is refused rather than run
//! untied, since a runtime that outlives the CLI holds its whole arena; a
//! node fact file is taken as written.

#![cfg(not(fluxor_host_binding))]

use std::path::PathBuf;
use std::process::Command;

/// Refused: this host has no binding that ends a child with its parent.
pub fn tie_to_parent(_cmd: &mut Command, _signal: i32) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "this host has no runtime binding: the tools cannot tie a runtime's lifetime \
         to this process here (no `tools/src/hosts/<os>/`)",
    ))
}

/// Taken as written: this host cannot be asked whether the writer runs.
pub fn writer_alive(_writer: u32, _writer_start: u64) -> bool {
    true
}

/// No start stamp: this host cannot be asked.
pub fn process_start(_pid: u32) -> Option<u64> {
    None
}

/// No Playwright Chromium the tools know the layout of.
pub const PLAYWRIGHT_CHROMIUM: Option<&str> = None;

/// No script that opens a window here.
pub const WINDOW_TEST: Option<(&str, [&str; 3])> = None;

/// No path beyond `std::env::current_exe`.
pub fn own_exe() -> Option<PathBuf> {
    None
}

/// No place this host keeps a root key that the tools know of.
pub mod root {
    const NONE: &str = "this host has no root key binding (no `tools/src/hosts/<os>/`)";

    pub fn open() -> Result<Option<([u8; 32], String)>, String> {
        Err(NONE.into())
    }

    pub fn make(_given: Option<[u8; 32]>) -> Result<Option<String>, String> {
        Err(NONE.into())
    }

    pub fn absent() -> String {
        NONE.into()
    }

    pub fn recovery_file() -> Result<Option<std::path::PathBuf>, String> {
        Err(NONE.into())
    }

    pub fn is_accounts_own() -> bool {
        false
    }

    pub fn recover(_code: &str) -> Result<(), String> {
        Err(NONE.into())
    }

    pub fn renew_code() -> Result<String, String> {
        Err(NONE.into())
    }
}
