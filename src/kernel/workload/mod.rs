//! Workloads — owners and their ledger lines, plans, endpoint grants, lanes, per-owner logs, metal
//! 0x1A backend, bitmask, ext bridge.

/// The owner admission of an op that admits one, served by a provider.
pub mod admission;
pub mod bitmask;
pub mod endpoints;
pub mod lanes;
pub mod owner;
pub mod owner_plan;
pub mod workload_graph;
