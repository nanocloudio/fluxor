//! Module — PIC loader, provider dispatch, syscall surface, EL0 gateway.

pub mod code_region;
pub mod gateway;
pub mod loader;
pub mod metal_device;
pub mod op_table;
pub mod provider;
pub mod syscalls;
pub mod user_span;
