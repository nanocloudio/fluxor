//! The registry's per-op tables as the syscall path reads them: one lookup
//! answers an op's grant, its gate rule's handle use and its flags
//! (`registry::op_word`), and one load a contract's own grant.
//!
//! On RP the tables are copies in RAM (`.data`), beside the syscall path
//! itself (`.data.ram_func.*`). RP flash executes in place through a 16 KiB
//! cache that a module's own step evicts, so a call whose path or tables
//! live in flash pays a refill for every line it touches.

use crate::abi::registry::{self, op_word, OpGrant, CONTRACTS_ASSIGNED, OP_COUNT};

#[cfg_attr(feature = "xip", link_section = ".data.kernel_ro.op_table_class")]
static CLASS: registry::OpClassTable = registry::OP_CLASS;

#[cfg_attr(feature = "xip", link_section = ".data.kernel_ro.op_table_low")]
static LOW: registry::OpLowTable = registry::OP_LOW;

#[cfg_attr(feature = "xip", link_section = ".data.kernel_ro.op_table_word")]
static WORD: [u16; OP_COUNT] = registry::OP_WORD;

#[cfg_attr(feature = "xip", link_section = ".data.kernel_ro.op_table_contract")]
static CONTRACT: [u16; CONTRACTS_ASSIGNED] = registry::CONTRACT_GRANT;

/// `op`'s [`registry::OP_WORD`] entry, or `None` when the registry does not
/// list it.
#[inline(always)]
pub fn word(op: u32) -> Option<u16> {
    registry::op_index_in(&CLASS, &LOW, op).and_then(|i| WORD.get(i).copied())
}

/// What contract `id`'s ops need unless an op says otherwise, or `None` for
/// an id the registry does not assign.
#[inline(always)]
pub fn contract_grant(id: u16) -> Option<OpGrant> {
    CONTRACT.get(id as usize).map(|&w| op_word::grant(w))
}

/// The handle use of `word`'s gate rule.
#[inline(always)]
pub fn handle_use(word: Option<u16>) -> Option<registry::gate::HandleUse> {
    word.and_then(op_word::handle)
}

/// Whether `word`'s gate rule has `flag` (`op_word::CLOSES`, `SIGNALS`).
#[inline(always)]
pub fn rule_flag(word: Option<u16>, flag: u16) -> bool {
    word.is_some_and(|w| w & flag != 0)
}
