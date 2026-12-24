//! const_table_a: close to 1 MiB of constants, read back whole on the first
//! step, for a test of a bundle with a large module table.

#![no_std]

/// The tag of this module's log line.
const NAME: &[u8] = b"[const_table_a] ";
/// What this module's constants grow from.
const SEED: u64 = 1;

include!("table.rs");
