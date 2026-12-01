//! Deterministic device-graph composition and reservation.
//!
//! This is the trusted, host-side core of the node agent: it turns a
//! `DeviceDesiredState` plus the node's capacity facts and prior owner-table
//! snapshot into a `CompositionPlan` with deterministic owner-slot, generation,
//! and module/edge index assignments, and a content digest over the result.
//!
//! Determinism is a hard contract: identical
//! `(desired, capacity, snapshot)` inputs must produce a byte-identical plan
//! and the same `plan_digest`, so any node — or offline tooling — composes the
//! same answer. The rules enforced here:
//!   * workloads are processed in ascending `owner_uid` order;
//!   * an already-resident workload keeps its slot and generation (handle preserved);
//!   * a new workload takes the lowest free slot; its generation is the slot's
//!     persistent counter + 1 (monotonic across reuse, so a stale handle from a
//!     deleted workload can never match);
//!   * module/edge index ranges are assigned contiguously in ascending slot
//!     order.
//!
//! Artifact resolution, signature verification, and graph expansion (the rest
//! of the reconcile) layer on top of this module, which owns the
//! allocation/determinism and reservation invariants.

use fluxor_contracts::owner_plan;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub type OwnerUid = [u8; 16];
pub type Digest32 = [u8; 32];

/// Desired lifecycle of a workload.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DesiredPhase {
    Running,
    Stopped,
}

/// Measured runtime demand of a workload implementation (the signed resource
/// profile). Counts are per-workload.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceProfile {
    pub modules: u16,
    pub edges: u16,
    pub state_bytes: u32,
    pub buffer_bytes: u32,
    pub endpoints: u16,
    pub domains: u8,
}

/// One declared network export of an admitted workload (mirrors the workload
/// manifest's `Export`, minus the name — the agent joins the runtime's bound
/// report against these). Persisted with the
/// desired workload; `#[serde(default)]` tolerates a desired workload that declares none.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportDecl {
    pub protocol: String,
    pub port: u16,
}

/// One workload's desired state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkloadDesired {
    pub owner_uid: OwnerUid,
    pub namespace: String,
    pub name: String,
    pub workload_digest: Digest32,
    pub config_generation: u64,
    pub desired_phase: DesiredPhase,
    pub profile: ResourceProfile,
    /// Declared exports from the admitted workload manifest (empty for
    /// flag-based commits with no package).
    #[serde(default)]
    pub exports: Vec<ExportDecl>,
}

/// Whole-device desired state.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceDesiredState {
    pub generation: u64,
    pub system_revision: u64,
    pub workloads: Vec<WorkloadDesired>,
}

/// Node capacity facts — mirrors the per-profile kernel limits the plan must
/// fit within. `max_owners` includes the node owner's slot 0.
#[derive(Clone, Copy, Debug)]
pub struct NodeCapacity {
    pub max_owners: u16,
    pub max_modules: u16,
    pub max_edges: u16,
    pub state_bytes: u32,
    pub buffer_bytes: u32,
    pub max_endpoints: u16,
    pub max_domains: u8,
}

/// Node capacity for a named target profile. The host rows read the kernel's
/// own profile data (`capacity::kernel_max_modules`, `kernel_max_edges`,
/// `kernel_max_owners`, the profile's arenas), so the composer never holds a
/// second copy of a kernel figure; `capacity_mirrors_kernel_sources` (below)
/// extracts the same constants textually and fails if the two readings
/// disagree.
///
/// Which row a target takes is a fact of its catalog TOML, never its name:
/// the kernel profile it compiles (`capacity::resolve`). A process host and
/// `pi5`/`bcm2712` share one arm but not their figures: each is read from
/// its own kernel profile (`profile_process`, `profile_soc`); an RP
/// target takes its die's row by its runtime.
/// `max_owners` is the kernel's owner-slot range, one on every kernel; the
/// table a node actually holds is its boot plan's
/// `owners` ceiling (the node owner's slot, its resident workloads and the owner
/// reserve), which a deployment raises within the domain with `capacity: {
/// owners }`. `max_endpoints` is agent-level admission policy: the kernel has
/// no endpoint table.
pub fn capacity_for_profile(profile: &str) -> Option<NodeCapacity> {
    let kernel = crate::capacity::resolve(profile).ok()?.name;
    let runtime = crate::target::catalog_target(profile).and_then(|t| t.runtime());
    match (kernel, runtime) {
        ("profile_process" | "profile_soc", _) => Some(NodeCapacity {
            max_owners: crate::capacity::kernel_max_owners(profile) as u16,
            // Taken from `capacity::kernel_max_modules`, not restated: two
            // copies of one kernel constant is how the composer comes to
            // admit a graph the kernel has no slots for.
            max_modules: crate::capacity::kernel_max_modules(profile) as u16,
            max_edges: crate::capacity::kernel_max_edges(profile) as u16,
            state_bytes: crate::capacity::kernel_pool_size(profile, "state_arena").unwrap_or(0)
                as u32,
            buffer_bytes: crate::capacity::kernel_buffer_arena(profile).unwrap_or(0) as u32,
            max_endpoints: 64, // agent admission policy
            max_domains: 4,    // scheduler MAX_DOMAINS
        }),
        // MCU silicon. Without a capacity row here, composition has no model
        // for an RP target: a graph is admitted blind and discovers its
        // sizing as a boot-time refusal (the RP arenas are per-silicon, so
        // the kernel profile states no figure for them). On a die whose whole
        // state arena is 64 KiB that is the difference between a build error
        // and a board that boots with modules missing.
        //
        // The arena figures come from `targets/silicon/<id>.toml` and are
        // mirrored here rather than read, because this function is pure and has
        // no repo path. `capacity_mirrors_silicon_tomls` (below) extracts them
        // textually and fails on drift — the same mitigation the host row uses
        // against the kernel constants.
        //
        // `max_owners` is the kernel's owner-slot range; an RP plan keeps
        // no owner reserve by default, so it seats only what its graph
        // carries. The module and edge figures are the RP profile's domains.
        ("profile_mcu", Some("rp2040")) => Some(NodeCapacity {
            max_owners: crate::capacity::kernel_max_owners(profile) as u16,
            max_modules: crate::capacity::kernel_max_modules(profile) as u16,
            max_edges: crate::capacity::kernel_max_edges(profile) as u16,
            state_bytes: 64 * 1024,  // rp2040.toml state_arena_kb
            buffer_bytes: 16 * 1024, // rp2040.toml buffer_arena_kb
            max_endpoints: 4,
            max_domains: 4,
        }),
        ("profile_mcu", Some("rp2350")) => Some(NodeCapacity {
            max_owners: crate::capacity::kernel_max_owners(profile) as u16,
            max_modules: crate::capacity::kernel_max_modules(profile) as u16,
            max_edges: crate::capacity::kernel_max_edges(profile) as u16,
            state_bytes: 240 * 1024, // rp2350.toml state_arena_kb
            buffer_bytes: 64 * 1024, // rp2350.toml buffer_arena_kb
            max_endpoints: 8,
            max_domains: 4,
        }),
        _ => None,
    }
}

/// Every catalog target [`capacity_for_profile`] has a row for.
pub fn capacity_profiles() -> Vec<&'static str> {
    crate::target::catalog()
        .iter()
        .map(|t| t.name)
        .filter(|n| capacity_for_profile(n).is_some())
        .collect()
}

/// State of one owner slot in the prior owner table (an input to composition).
/// `generation` is the slot's persistent monotonic counter — it survives free,
/// so reuse always issues a strictly higher generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotState {
    pub occupant: Option<OwnerUid>,
    pub generation: u32,
}

impl SlotState {
    pub const EMPTY: SlotState = SlotState {
        occupant: None,
        generation: 0,
    };
}

/// Snapshot of the owner table, indexed by slot (slot 0 = system), plus the
/// committed plan's records: prior assignments (so resident workloads retain their
/// module/edge ranges verbatim across membership changes) and prior
/// revocations (carried forward until expiry).
#[derive(Clone, Debug, Default)]
pub struct OwnerSnapshot {
    pub slots: Vec<SlotState>,
    /// The committed plan's assignments (empty when nothing committed).
    pub assignments: Vec<OwnerAssignment>,
    /// The committed plan's still-listed revocations.
    pub revocations: Vec<PlanRevocation>,
}

impl OwnerSnapshot {
    /// An empty snapshot sized for `max_owners` (only the node owner's slot present).
    pub fn empty(max_owners: u16) -> Self {
        OwnerSnapshot {
            slots: vec![SlotState::EMPTY; max_owners as usize],
            assignments: Vec::new(),
            revocations: Vec::new(),
        }
    }

    fn slot_of(&self, uid: &OwnerUid) -> Option<u16> {
        self.slots
            .iter()
            .position(|s| s.occupant.as_ref() == Some(uid))
            .map(|i| i as u16)
    }

    fn generation_at(&self, slot: u16) -> u32 {
        self.slots
            .get(slot as usize)
            .map(|s| s.generation)
            .unwrap_or(0)
    }
}

/// One owner's placement in a composed plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnerAssignment {
    pub owner_uid: OwnerUid,
    pub slot: u16,
    pub generation: u32,
    pub module_base: u16,
    pub module_count: u16,
    pub edge_base: u16,
    pub edge_count: u16,
    /// Admitted hard caps from the signed resource profile. The kernel installs
    /// these so per-owner state/buffer accounting is charged against them.
    pub state_cap: u32,
    pub buffer_cap: u32,
}

/// One departing owner: its last assignment record verbatim, plus the grace
/// window. Removal is ONE generation: the
/// record moves from the assignment section to the revocation section, carrying
/// `deadline_unix = wallclock_at_publish + grace_secs` stamped by the agent.
/// While live (deadline not yet passed + settle margin) it occupies its slot
/// and charges its resource footprint in admission; expiry frees both by the
/// calendar — no acknowledgement protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlanRevocation {
    pub assignment: OwnerAssignment,
    pub grace_secs: u16,
    pub deadline_unix: u64,
}

/// Settle margin added to a revocation's deadline before the agent drops the
/// record on recompose — absorbs clock skew between agent invocations.
pub const REVOCATION_SETTLE_SECS: u64 = 5;

impl PlanRevocation {
    /// Still occupying its slot/ranges/capacity at `now`?
    pub fn live_at(&self, now_unix: u64) -> bool {
        now_unix <= self.deadline_unix.saturating_add(REVOCATION_SETTLE_SECS)
    }
}

/// A composed, validated device-graph plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompositionPlan {
    pub generation: u64,
    /// Assignments in ascending slot order.
    pub assignments: Vec<OwnerAssignment>,
    /// Owners departing under a drain window, in ascending slot order. Usually
    /// empty.
    pub revocations: Vec<PlanRevocation>,
    /// Granted endpoint leases, ordered by
    /// (slot, protocol, port), empty when the workload declares no exports.
    /// Each is encoded as a `net.endpoint` grant (`net_proto::grant`) in the
    /// plan's grant section, which is always present: a committed plan makes
    /// the network stack's bind gate mandatory.
    pub leases: Vec<PlanLease>,
    pub plan_digest: Digest32,
}

/// One granted endpoint lease: owner `(slot, generation)` may bind
/// `(protocol, port)`. Composed from the admitted
/// workload's declared exports; the runtime's bind gate enforces it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlanLease {
    pub slot: u16,
    pub generation: u32,
    /// An IP protocol number: 6 = tcp, 17 = udp.
    pub protocol: u8,
    pub port: u16,
}

/// Protocol byte values for [`PlanLease::protocol`].
pub const LEASE_PROTO_TCP: u8 = fluxor_abi::contracts::net::net_proto::grant::PROTO_TCP;
pub const LEASE_PROTO_UDP: u8 = fluxor_abi::contracts::net::net_proto::grant::PROTO_UDP;

/// Map an export's protocol string to a lease protocol byte; `None` for
/// protocols the lease system does not cover (reported but not granted/gated).
pub fn lease_protocol(protocol: &str) -> Option<u8> {
    if protocol.eq_ignore_ascii_case("tcp") {
        Some(LEASE_PROTO_TCP)
    } else if protocol.eq_ignore_ascii_case("udp") {
        Some(LEASE_PROTO_UDP)
    } else {
        None
    }
}

/// Why composition failed admission against the node's static capacity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ComposeError {
    OwnerSlotsExhausted,
    /// Two owners were granted the same (protocol, port), or a lease intersects
    /// the node's reserved-port set — caught at
    /// commit, before anything runs.
    EndpointConflict,
    ModulesExceeded,
    EdgesExceeded,
    StateBytesExceeded,
    BufferBytesExceeded,
    EndpointsExceeded,
    DomainsExceeded,
}

/// One occupied interval in an index space (module or edge).
type Interval = (u32, u32); // (base, count)

/// First-fit `count` into the space `[0, max)` avoiding `occupied` (sorted by
/// base). Returns the base, or None when no gap holds it (free-but-fragmented
/// space is reported honestly as exhaustion).
fn first_fit(occupied: &[Interval], count: u32, max: u32) -> Option<u32> {
    if count == 0 {
        return Some(0);
    }
    let mut cursor: u32 = 0;
    for &(base, len) in occupied {
        if base >= cursor && base - cursor >= count {
            return Some(cursor);
        }
        cursor = cursor.max(base + len);
    }
    if max >= cursor && max - cursor >= count {
        return Some(cursor);
    }
    None
}

fn insert_interval(occupied: &mut Vec<Interval>, base: u32, count: u32) {
    if count == 0 {
        return;
    }
    let pos = occupied.partition_point(|&(b, _)| b < base);
    occupied.insert(pos, (base, count));
}

/// Compose a candidate device graph. Deterministic in
/// `(desired, cap, prior, revoke_graces, now_unix)` — the clock is an input,
/// stamped by the agent at publish, never read here.
///
/// Revocation lifecycle: prior
/// revocations are carried forward until expiry; a prior occupant absent from
/// the new running set departs as a NEW revocation record (its last assignment
/// verbatim + `deadline_unix = now + grace`); live revocations occupy their
/// slot, hold their module/edge ranges, and charge state/buffer capacity.
/// Resident workloads retain their prior ranges verbatim; new (or resized) workloads are
/// placed first-fit into the gaps, so a removal generation leaves every
/// surviving assignment byte-identical.
pub fn compose(
    desired: &DeviceDesiredState,
    cap: &NodeCapacity,
    prior: &OwnerSnapshot,
    revoke_graces: &[(OwnerUid, u16)],
    now_unix: u64,
    reserved_ports: &[u16],
    system_modules: u16,
) -> Result<CompositionPlan, ComposeError> {
    // 1. Only running workloads are placed; sort by owner_uid for a stable order.
    let mut running: Vec<&WorkloadDesired> = desired
        .workloads
        .iter()
        .filter(|p| p.desired_phase == DesiredPhase::Running)
        .collect();
    running.sort_by(|a, b| a.owner_uid.cmp(&b.owner_uid));

    // 2. Revocations: carry forward the prior plan's live records, then add one
    //    for each prior occupant departing in this generation.
    let mut revocations: Vec<PlanRevocation> = prior
        .revocations
        .iter()
        .filter(|r| r.live_at(now_unix))
        .copied()
        .collect();
    let prior_assignment_of =
        |uid: &OwnerUid| prior.assignments.iter().find(|a| &a.owner_uid == uid);
    for a in &prior.assignments {
        let still_running = running.iter().any(|p| p.owner_uid == a.owner_uid);
        let already_revoked = revocations
            .iter()
            .any(|r| r.assignment.slot == a.slot && r.assignment.generation == a.generation);
        if !still_running && !already_revoked {
            let grace = revoke_graces
                .iter()
                .find(|(uid, _)| uid == &a.owner_uid)
                .map(|(_, g)| *g)
                .unwrap_or(0);
            let rev = PlanRevocation {
                assignment: *a,
                grace_secs: grace,
                deadline_unix: now_unix.saturating_add(grace as u64),
            };
            if rev.live_at(now_unix) {
                revocations.push(rev);
            }
        }
    }
    revocations.sort_by_key(|r| r.assignment.slot);

    // 3. Assign owner slots. Resident workloads keep their slot+generation; new workloads
    //    take the lowest free slot (never one held by a live revocation) with a
    //    bumped generation.
    let mut occupied_slots: Vec<u16> = running
        .iter()
        .filter_map(|p| prior.slot_of(&p.owner_uid))
        .collect();
    occupied_slots.extend(revocations.iter().map(|r| r.assignment.slot));

    let mut next_free: u16 = 1; // slot 0 is the node owner
    let mut free_slot = |occupied: &[u16], cap: &NodeCapacity| -> Option<u16> {
        while (next_free as usize) < cap.max_owners as usize {
            let s = next_free;
            next_free += 1;
            if !occupied.contains(&s) {
                return Some(s);
            }
        }
        None
    };

    // (slot, generation) per running workload, in the running (uid-sorted) order.
    let mut placed: Vec<(u16, u32)> = Vec::with_capacity(running.len());
    for p in &running {
        if let Some(slot) = prior.slot_of(&p.owner_uid) {
            placed.push((slot, prior.generation_at(slot)));
        } else {
            let slot = free_slot(&occupied_slots, cap).ok_or(ComposeError::OwnerSlotsExhausted)?;
            placed.push((slot, prior.generation_at(slot).wrapping_add(1)));
        }
    }

    // 4. Range layout: live revocations hold their ranges; resident workloads
    //    whose profile still matches retain their prior ranges VERBATIM; new or
    //    resized workloads first-fit into the gaps. Aggregate capacity charges
    //    running workloads plus live revocations (the draining owner really is still
    //    holding modules/state/buffers).
    let mut module_occ: Vec<Interval> = Vec::new();
    let mut edge_occ: Vec<Interval> = Vec::new();
    // The node substrate's platform prefix:
    // platform stacks PREPEND their modules (the net provider et al. at the low
    // indices), so the ownable range starts past them. Occupied, never
    // charged — system modules belong to no workload.
    if system_modules > 0 {
        insert_interval(&mut module_occ, 0, system_modules as u32);
    }
    let mut total_state: u64 = 0;
    let mut total_buffer: u64 = 0;
    let mut total_modules: u32 = 0;
    let mut total_edges: u32 = 0;
    for r in &revocations {
        let a = &r.assignment;
        insert_interval(&mut module_occ, a.module_base as u32, a.module_count as u32);
        insert_interval(&mut edge_occ, a.edge_base as u32, a.edge_count as u32);
        total_modules += a.module_count as u32;
        total_edges += a.edge_count as u32;
        total_state += a.state_cap as u64;
        total_buffer += a.buffer_cap as u64;
    }

    // Retained residents first (their ranges are fixed), then the rest.
    let mut order: Vec<usize> = (0..running.len()).collect();
    order.sort_by_key(|&i| placed[i].0);

    struct Pending {
        idx: usize,
        retained: Option<(u16, u16)>, // (module_base, edge_base) kept verbatim
    }
    let mut pending: Vec<Pending> = Vec::with_capacity(order.len());
    for &i in &order {
        let p = running[i];
        let retained = prior_assignment_of(&p.owner_uid).and_then(|a| {
            (a.module_count == p.profile.modules && a.edge_count == p.profile.edges)
                .then_some((a.module_base, a.edge_base))
        });
        if let Some((mb, eb)) = retained {
            insert_interval(&mut module_occ, mb as u32, p.profile.modules as u32);
            insert_interval(&mut edge_occ, eb as u32, p.profile.edges as u32);
        }
        pending.push(Pending { idx: i, retained });
    }

    let mut total_endpoints: u32 = 0;
    let mut total_domains: u32 = 0;
    let mut assignments: Vec<OwnerAssignment> = Vec::with_capacity(order.len());
    let mut leases: Vec<PlanLease> = Vec::new();

    for pend in &pending {
        let p = running[pend.idx];
        let (slot, generation) = placed[pend.idx];

        total_modules += p.profile.modules as u32;
        if total_modules > cap.max_modules as u32 {
            return Err(ComposeError::ModulesExceeded);
        }
        total_edges += p.profile.edges as u32;
        if total_edges > cap.max_edges as u32 {
            return Err(ComposeError::EdgesExceeded);
        }
        total_state += p.profile.state_bytes as u64;
        if total_state > cap.state_bytes as u64 {
            return Err(ComposeError::StateBytesExceeded);
        }
        total_buffer += p.profile.buffer_bytes as u64;
        if total_buffer > cap.buffer_bytes as u64 {
            return Err(ComposeError::BufferBytesExceeded);
        }
        total_endpoints += p.profile.endpoints as u32;
        if total_endpoints > cap.max_endpoints as u32 {
            return Err(ComposeError::EndpointsExceeded);
        }
        total_domains += p.profile.domains as u32;
        if total_domains > cap.max_domains as u32 {
            return Err(ComposeError::DomainsExceeded);
        }

        let (module_base, edge_base) = match pend.retained {
            Some((mb, eb)) => (mb as u32, eb as u32),
            None => {
                let mb = first_fit(
                    &module_occ,
                    p.profile.modules as u32,
                    cap.max_modules as u32,
                )
                .ok_or(ComposeError::ModulesExceeded)?;
                let eb = first_fit(&edge_occ, p.profile.edges as u32, cap.max_edges as u32)
                    .ok_or(ComposeError::EdgesExceeded)?;
                insert_interval(&mut module_occ, mb, p.profile.modules as u32);
                insert_interval(&mut edge_occ, eb, p.profile.edges as u32);
                (mb, eb)
            }
        };

        assignments.push(OwnerAssignment {
            owner_uid: p.owner_uid,
            slot,
            generation,
            module_base: module_base as u16,
            module_count: p.profile.modules,
            edge_base: edge_base as u16,
            edge_count: p.profile.edges,
            state_cap: p.profile.state_bytes,
            buffer_cap: p.profile.buffer_bytes,
        });

        // Endpoint leases: one per declared
        // tcp/udp export, charged against the workload's admitted endpoint count;
        // duplicates across owners and reserved-port intersections are
        // admission-time errors — a bind race between co-resident workloads (or
        // with the embedding host's own listeners) never reaches the node.
        // A DRAINING owner's ports are not in this set (revocation records
        // carry no exports); overlap with a drain window is refused at bind
        // time by the owner-aware fast path instead.
        let mut workload_leases = 0u32;
        for export in &p.exports {
            let Some(protocol) = lease_protocol(&export.protocol) else {
                continue; // non-tcp/udp exports are reported, not leased
            };
            workload_leases += 1;
            if workload_leases > p.profile.endpoints as u32 {
                return Err(ComposeError::EndpointsExceeded);
            }
            // Port 0 cannot be exported: the kernel's bind gate treats 0 as
            // an ephemeral-source bind and never matches it to a lease, so a
            // port-0 grant would silently never serve. Refuse the declaration.
            if export.port == 0 || reserved_ports.contains(&export.port) {
                return Err(ComposeError::EndpointConflict);
            }
            if leases
                .iter()
                .any(|l: &PlanLease| l.protocol == protocol && l.port == export.port)
            {
                return Err(ComposeError::EndpointConflict);
            }
            leases.push(PlanLease {
                slot,
                generation,
                protocol,
                port: export.port,
            });
        }
    }

    let plan_digest = digest_plan(desired.generation, &assignments, &revocations, &leases);
    Ok(CompositionPlan {
        generation: desired.generation,
        assignments,
        revocations,
        leases,
        plan_digest,
    })
}

fn sha256_of(bytes: &[u8]) -> Digest32 {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let out = hasher.finalize();
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&out);
    digest
}

// ============================================================================
// Binary plan codec. The kernel consumes a validated, bounded binary plan
// (`fluxor_contracts::owner_plan`); it parses no orchestrator objects, OCI
// manifests or YAML.
// ============================================================================

/// The most assignments, and the most revocations, a plan carries: the
/// kernel's owner table (`MAX_OWNERS`, one constant on every kernel), the
/// bound the kernel decodes with. Composition places fewer
/// (`NodeCapacity::max_owners - 1` workloads, `capacity_for_profile`).
pub fn max_plan_assignments() -> usize {
    usize::try_from(crate::capacity::kernel_max_owners("")).unwrap_or(usize::MAX)
}

fn wire_assignment(a: &OwnerAssignment) -> owner_plan::Assignment {
    owner_plan::Assignment {
        owner_uid: a.owner_uid,
        slot: a.slot,
        generation: a.generation,
        module_base: a.module_base,
        module_count: a.module_count,
        edge_base: a.edge_base,
        edge_count: a.edge_count,
        state_cap: a.state_cap,
        buffer_cap: a.buffer_cap,
    }
}

fn owned_assignment(a: owner_plan::Assignment) -> OwnerAssignment {
    OwnerAssignment {
        owner_uid: a.owner_uid,
        slot: a.slot,
        generation: a.generation,
        module_base: a.module_base,
        module_count: a.module_count,
        edge_base: a.edge_base,
        edge_count: a.edge_count,
        state_cap: a.state_cap,
        buffer_cap: a.buffer_cap,
    }
}

/// The plan's bytes: header, `ASGN`, `RVOK`, `GRNT` (each always present,
/// empty or not), then the SHA-256 over all of it.
fn plan_bytes(
    generation: u64,
    assignments: &[OwnerAssignment],
    revocations: &[PlanRevocation],
    leases: &[PlanLease],
    max_assignments: usize,
) -> Result<Vec<u8>, owner_plan::PlanError> {
    let assignments: Vec<owner_plan::Assignment> =
        assignments.iter().map(wire_assignment).collect();
    let revocations: Vec<owner_plan::Revocation> = revocations
        .iter()
        .map(|r| owner_plan::Revocation {
            assignment: wire_assignment(&r.assignment),
            grace_secs: r.grace_secs,
            deadline_unix: r.deadline_unix,
        })
        .collect();
    let endpoints: Vec<[u8; 3]> = leases
        .iter()
        .map(|l| {
            let p = l.port.to_le_bytes();
            [l.protocol, p[0], p[1]]
        })
        .collect();
    let grants: Vec<owner_plan::Grant<'_>> = leases
        .iter()
        .zip(&endpoints)
        .map(|(l, e)| owner_plan::Grant {
            slot: l.slot,
            generation: l.generation,
            kind: fluxor_abi::contracts::net::net_proto::grant::ENDPOINT,
            bytes: e,
        })
        .collect();
    owner_plan::encode(
        &owner_plan::PlanSpec {
            generation,
            assignments: &assignments,
            revocations: &revocations,
            grants: &grants,
        },
        max_assignments,
        sha256_of,
    )
}

/// Content digest of a plan: the SHA-256 its encoding carries, so the digest
/// a composer reports is the one the kernel verifies. Covers every section:
/// a tampered deadline fails it.
fn digest_plan(
    generation: u64,
    assignments: &[OwnerAssignment],
    revocations: &[PlanRevocation],
    leases: &[PlanLease],
) -> Digest32 {
    // The digest names the content whatever its size; the owner table's
    // bound is the encoder's and decoder's check, not the digest's.
    let bytes = plan_bytes(generation, assignments, revocations, leases, usize::MAX)
        .expect("a plan's sections fit the codec's u32 lengths");
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&bytes[bytes.len() - owner_plan::DIGEST_LEN..]);
    digest
}

/// Encode a composed plan into the bounded binary form the kernel consumes.
/// Deterministic: identical plans encode to identical bytes.
///
/// # Errors
/// A plan holding more assignments or revocations than the kernel's owner
/// table ([`ComposeError::OwnerSlotsExhausted`]), or more leases than the
/// codec's bound ([`ComposeError::EndpointsExceeded`]).
pub fn encode_plan(plan: &CompositionPlan) -> Result<Vec<u8>, ComposeError> {
    plan_bytes(
        plan.generation,
        &plan.assignments,
        &plan.revocations,
        &plan.leases,
        max_plan_assignments(),
    )
    .map_err(|e| match e {
        owner_plan::PlanError::TooMany {
            tag: owner_plan::tag::GRANTS,
            ..
        } => ComposeError::EndpointsExceeded,
        _ => ComposeError::OwnerSlotsExhausted,
    })
}

/// Decode and verify a binary plan: every section once, each within the
/// kernel's owner-table bound, and the trailing SHA-256 over everything
/// before it, so a tampered or truncated plan fails closed.
///
/// # Errors
/// The codec's refusal ([`owner_plan::PlanError`]).
pub fn decode_plan(bytes: &[u8]) -> Result<CompositionPlan, owner_plan::PlanError> {
    let plan = owner_plan::decode(bytes, max_plan_assignments(), sha256_of)?;
    Ok(CompositionPlan {
        generation: plan.generation,
        assignments: plan.assignments().map(owned_assignment).collect(),
        revocations: plan
            .revocations()
            .map(|r| PlanRevocation {
                assignment: owned_assignment(r.assignment),
                grace_secs: r.grace_secs,
                deadline_unix: r.deadline_unix,
            })
            .collect(),
        leases: plan
            .grants()
            .filter(|g| {
                g.kind == fluxor_abi::contracts::net::net_proto::grant::ENDPOINT
                    && g.bytes.len() == fluxor_abi::contracts::net::net_proto::grant::ENDPOINT_LEN
            })
            .map(|g| PlanLease {
                slot: g.slot,
                generation: g.generation,
                protocol: g.bytes[0],
                port: u16::from_le_bytes([g.bytes[1], g.bytes[2]]),
            })
            .collect(),
        plan_digest: plan.digest,
    })
}

// ============================================================================
// Reservation protocol
// ============================================================================

/// A single-use placement reservation. Bound to the workload, the workload and plan
/// digests, and the node epoch under which it was issued.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReservationToken {
    pub owner_uid: OwnerUid,
    pub workload_digest: Digest32,
    pub plan_digest: Digest32,
    pub node_epoch: u64,
}

/// Why staging a reservation was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReserveError {
    /// The token's node epoch does not match the node's current one — it was
    /// issued before a crash/recover.
    StaleEpoch,
    /// The token was already consumed (single-use violation).
    AlreadyConsumed,
}

/// Tracks the node epoch and consumed tokens so each reservation stages exactly
/// once. A crash before commit is modelled by [`recover`](Self::recover), which
/// bumps the epoch and invalidates every outstanding token.
#[derive(Clone, Debug)]
pub struct Reservations {
    node_epoch: u64,
    consumed: Vec<(OwnerUid, u64)>,
}

impl Reservations {
    pub fn new(node_epoch: u64) -> Self {
        Reservations {
            node_epoch,
            consumed: Vec::new(),
        }
    }

    pub fn node_epoch(&self) -> u64 {
        self.node_epoch
    }

    /// Issue a reservation against the current epoch.
    pub fn reserve(
        &self,
        owner_uid: OwnerUid,
        workload_digest: Digest32,
        plan_digest: Digest32,
    ) -> ReservationToken {
        ReservationToken {
            owner_uid,
            workload_digest,
            plan_digest,
            node_epoch: self.node_epoch,
        }
    }

    /// Consume a reservation exactly once. Rejects a stale-epoch token (issued
    /// before a recover) and a double-consume.
    pub fn stage(&mut self, token: &ReservationToken) -> Result<(), ReserveError> {
        if token.node_epoch != self.node_epoch {
            return Err(ReserveError::StaleEpoch);
        }
        if self
            .consumed
            .iter()
            .any(|(uid, epoch)| *uid == token.owner_uid && *epoch == token.node_epoch)
        {
            return Err(ReserveError::AlreadyConsumed);
        }
        self.consumed.push((token.owner_uid, token.node_epoch));
        Ok(())
    }

    /// Recover after a crash before commit: a fresh epoch invalidates every
    /// outstanding token, so a spent-but-uncommitted reservation can never
    /// re-activate a candidate.
    pub fn recover(&mut self) {
        self.node_epoch = self.node_epoch.wrapping_add(1);
        self.consumed.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uid(n: u8) -> OwnerUid {
        let mut u = [0u8; 16];
        u[0] = n;
        u
    }

    fn profile(modules: u16, edges: u16) -> ResourceProfile {
        ResourceProfile {
            modules,
            edges,
            state_bytes: 1024,
            buffer_bytes: 512,
            endpoints: 1,
            domains: 1,
        }
    }

    fn workload(n: u8, phase: DesiredPhase, p: ResourceProfile) -> WorkloadDesired {
        WorkloadDesired {
            owner_uid: uid(n),
            namespace: "default".into(),
            name: format!("workload-{n}"),
            workload_digest: [n; 32],
            config_generation: 1,
            desired_phase: phase,
            profile: p,
            exports: Vec::new(),
        }
    }

    fn cap() -> NodeCapacity {
        NodeCapacity {
            max_owners: 16,
            max_modules: 128,
            max_edges: 256,
            state_bytes: 1 << 20,
            buffer_bytes: 1 << 20,
            max_endpoints: 64,
            max_domains: 4,
        }
    }

    #[test]
    fn composition_is_deterministic_regardless_of_input_order() {
        let snap = OwnerSnapshot::empty(16);
        let a = workload(1, DesiredPhase::Running, profile(4, 6));
        let b = workload(2, DesiredPhase::Running, profile(8, 10));

        let s1 = DeviceDesiredState {
            generation: 7,
            system_revision: 1,
            workloads: vec![a.clone(), b.clone()],
        };
        // same workloads, reversed order
        let s2 = DeviceDesiredState {
            generation: 7,
            system_revision: 1,
            workloads: vec![b, a],
        };

        let p1 = compose(&s1, &cap(), &snap, &[], 0, &[], 0).unwrap();
        let p2 = compose(&s2, &cap(), &snap, &[], 0, &[], 0).unwrap();
        assert_eq!(p1, p2);
        assert_eq!(p1.plan_digest, p2.plan_digest);

        // workload 1 (lower uid) takes slot 1, module base 0; workload 2 slot 2.
        assert_eq!(p1.assignments[0].owner_uid, uid(1));
        assert_eq!(p1.assignments[0].slot, 1);
        assert_eq!(p1.assignments[0].module_base, 0);
        assert_eq!(p1.assignments[1].slot, 2);
        assert_eq!(p1.assignments[1].module_base, 4);
    }

    #[test]
    fn stopped_workloads_are_not_placed() {
        let snap = OwnerSnapshot::empty(16);
        let ds = DeviceDesiredState {
            generation: 1,
            system_revision: 1,
            workloads: vec![
                workload(1, DesiredPhase::Stopped, profile(4, 4)),
                workload(2, DesiredPhase::Running, profile(4, 4)),
            ],
        };
        let plan = compose(&ds, &cap(), &snap, &[], 0, &[], 0).unwrap();
        assert_eq!(plan.assignments.len(), 1);
        assert_eq!(plan.assignments[0].owner_uid, uid(2));
    }

    #[test]
    fn resident_workload_keeps_slot_new_workload_bumps_generation() {
        // workload 2 already resides in slot 1 at generation 5.
        let mut snap = OwnerSnapshot::empty(16);
        snap.slots[1] = SlotState {
            occupant: Some(uid(2)),
            generation: 5,
        };
        let ds = DeviceDesiredState {
            generation: 2,
            system_revision: 1,
            workloads: vec![
                workload(2, DesiredPhase::Running, profile(4, 4)),
                workload(3, DesiredPhase::Running, profile(4, 4)),
            ],
        };
        let plan = compose(&ds, &cap(), &snap, &[], 0, &[], 0).unwrap();
        let a2 = plan
            .assignments
            .iter()
            .find(|a| a.owner_uid == uid(2))
            .unwrap();
        let a3 = plan
            .assignments
            .iter()
            .find(|a| a.owner_uid == uid(3))
            .unwrap();
        // resident workload 2 keeps slot 1 + generation 5
        assert_eq!((a2.slot, a2.generation), (1, 5));
        // new workload 3 takes the next free slot 2, generation 1 (fresh slot)
        assert_eq!((a3.slot, a3.generation), (2, 1));
    }

    #[test]
    fn reused_slot_generation_is_monotonic() {
        // slot 1 was used before (generation 9) and is now free.
        let mut snap = OwnerSnapshot::empty(16);
        snap.slots[1] = SlotState {
            occupant: None,
            generation: 9,
        };
        let ds = DeviceDesiredState {
            generation: 3,
            system_revision: 1,
            workloads: vec![workload(7, DesiredPhase::Running, profile(4, 4))],
        };
        let plan = compose(&ds, &cap(), &snap, &[], 0, &[], 0).unwrap();
        assert_eq!(plan.assignments[0].slot, 1);
        assert_eq!(plan.assignments[0].generation, 10); // 9 + 1, never reused
    }

    #[test]
    fn capacity_overflow_is_rejected() {
        let snap = OwnerSnapshot::empty(16);
        let ds = DeviceDesiredState {
            generation: 1,
            system_revision: 1,
            workloads: vec![workload(1, DesiredPhase::Running, profile(200, 4))],
        };
        assert_eq!(
            compose(&ds, &cap(), &snap, &[], 0, &[], 0),
            Err(ComposeError::ModulesExceeded)
        );
    }

    #[test]
    fn owner_slots_exhausted_is_rejected() {
        let small = NodeCapacity {
            max_owners: 2, // system + exactly one workload slot
            ..cap()
        };
        let snap = OwnerSnapshot::empty(2);
        let ds = DeviceDesiredState {
            generation: 1,
            system_revision: 1,
            workloads: vec![
                workload(1, DesiredPhase::Running, profile(1, 1)),
                workload(2, DesiredPhase::Running, profile(1, 1)),
            ],
        };
        assert_eq!(
            compose(&ds, &small, &snap, &[], 0, &[], 0),
            Err(ComposeError::OwnerSlotsExhausted)
        );
    }

    #[test]
    fn reservation_is_single_use() {
        let mut r = Reservations::new(1);
        let t = r.reserve(uid(1), [1; 32], [2; 32]);
        assert!(r.stage(&t).is_ok());
        assert_eq!(r.stage(&t), Err(ReserveError::AlreadyConsumed));
    }

    #[test]
    fn recover_invalidates_outstanding_tokens() {
        let mut r = Reservations::new(1);
        let t = r.reserve(uid(1), [1; 32], [2; 32]);
        // crash before commit: recover bumps the epoch
        r.recover();
        assert_eq!(r.stage(&t), Err(ReserveError::StaleEpoch));
        // a fresh token under the new epoch stages fine
        let t2 = r.reserve(uid(1), [1; 32], [2; 32]);
        assert!(r.stage(&t2).is_ok());
    }

    // ── Binary plan codec ───────────────────────────────────────────────────

    fn sample_plan() -> CompositionPlan {
        let snap = OwnerSnapshot::empty(16);
        let ds = DeviceDesiredState {
            generation: 42,
            system_revision: 1,
            workloads: vec![
                workload(1, DesiredPhase::Running, profile(4, 6)),
                workload(2, DesiredPhase::Running, profile(8, 10)),
            ],
        };
        compose(&ds, &cap(), &snap, &[], 0, &[], 0).unwrap()
    }

    #[test]
    fn encode_decode_round_trips() {
        let plan = sample_plan();
        let bytes = encode_plan(&plan).expect("encode");
        let decoded = decode_plan(&bytes).expect("decode");
        assert_eq!(decoded, plan);
        // decoded plan_digest matches the freshly composed one
        assert_eq!(decoded.plan_digest, plan.plan_digest);
    }

    #[test]
    fn encode_is_deterministic() {
        let plan = sample_plan();
        assert_eq!(encode_plan(&plan), encode_plan(&plan));
        assert!(encode_plan(&plan).is_ok());
    }

    #[test]
    fn empty_plan_round_trips() {
        let plan = CompositionPlan {
            generation: 7,
            assignments: vec![],
            revocations: vec![],
            leases: vec![],
            plan_digest: digest_plan(7, &[], &[], &[]),
        };
        assert_eq!(decode_plan(&encode_plan(&plan).unwrap()).unwrap(), plan);
    }

    #[test]
    fn lease_and_revocation_sections_round_trip_alone_and_together() {
        let lease = |slot: u16, port: u16| PlanLease {
            slot,
            generation: 1,
            protocol: LEASE_PROTO_TCP,
            port,
        };
        let base = sample_plan();

        // Lease-only plan round-trips.
        let mut lease_only = base.clone();
        lease_only.leases = vec![lease(1, 8080), lease(2, 9090)];
        lease_only.plan_digest = digest_plan(
            lease_only.generation,
            &lease_only.assignments,
            &[],
            &lease_only.leases,
        );
        let decoded = decode_plan(&encode_plan(&lease_only).unwrap()).unwrap();
        assert_eq!(decoded, lease_only);

        // Three revocations and sixteen leases: each lands in its own
        // section, found by tag.
        let committed = sample_plan();
        let snap = snap_from(&committed, 16);
        let ds = DeviceDesiredState {
            generation: 43,
            system_revision: 1,
            workloads: vec![],
        };
        let mut with_revs = compose(
            &ds,
            &cap(),
            &snap,
            &[(uid(1), 60), (uid(2), 60)],
            1000,
            &[],
            0,
        )
        .unwrap();
        let mut third = with_revs.revocations[0];
        third.assignment.slot = 9;
        with_revs.revocations.push(third);
        with_revs.plan_digest = digest_plan(
            with_revs.generation,
            &with_revs.assignments,
            &with_revs.revocations,
            &[],
        );
        let mut sixteen_leases = base.clone();
        sixteen_leases.leases = (0..16).map(|i| lease(1, 7000 + i as u16)).collect();
        sixteen_leases.plan_digest = digest_plan(
            sixteen_leases.generation,
            &sixteen_leases.assignments,
            &[],
            &sixteen_leases.leases,
        );
        let r = decode_plan(&encode_plan(&with_revs).unwrap()).unwrap();
        assert_eq!((r.revocations.len(), r.leases.len()), (3, 0));
        assert_eq!(r, with_revs);
        let l = decode_plan(&encode_plan(&sixteen_leases).unwrap()).unwrap();
        assert_eq!((l.revocations.len(), l.leases.len()), (0, 16));
        assert_eq!(l, sixteen_leases);

        // Both sections together round-trip.
        let mut both = with_revs.clone();
        both.leases = vec![lease(2, 8080)];
        both.plan_digest = digest_plan(
            both.generation,
            &both.assignments,
            &both.revocations,
            &both.leases,
        );
        let d = decode_plan(&encode_plan(&both).unwrap()).unwrap();
        assert_eq!(d.revocations.len(), 3);
        assert_eq!(d.leases, both.leases);

        // Truncating inside the lease section fails closed.
        let bytes = encode_plan(&sixteen_leases).unwrap();
        assert!(decode_plan(&bytes[..bytes.len() - 1]).is_err());
    }

    #[test]
    fn compose_grants_charges_and_conflicts_leases() {
        let exported_workload = |n: u8, port: u16, endpoints: u16| {
            let mut p = workload(n, DesiredPhase::Running, profile(4, 6));
            p.profile.endpoints = endpoints;
            p.exports = vec![ExportDecl {
                protocol: "TCP".into(),
                port,
            }];
            p
        };
        let snap = OwnerSnapshot::empty(16);

        // Grant: an export becomes a lease bound to the workload's (slot, gen).
        let ds = DeviceDesiredState {
            generation: 1,
            system_revision: 1,
            workloads: vec![exported_workload(1, 8080, 1)],
        };
        let plan = compose(&ds, &cap(), &snap, &[], 0, &[], 0).unwrap();
        assert_eq!(plan.leases.len(), 1);
        assert_eq!(plan.leases[0].port, 8080);
        assert_eq!(plan.leases[0].slot, plan.assignments[0].slot);

        // Charge: more exports than admitted endpoints → EndpointsExceeded.
        let mut greedy = exported_workload(2, 7000, 1);
        greedy.exports.push(ExportDecl {
            protocol: "udp".into(),
            port: 7001,
        });
        let ds = DeviceDesiredState {
            generation: 1,
            system_revision: 1,
            workloads: vec![greedy],
        };
        assert_eq!(
            compose(&ds, &cap(), &snap, &[], 0, &[], 0),
            Err(ComposeError::EndpointsExceeded)
        );

        // Conflict: two owners, same (protocol, port) → admission-time error.
        let ds = DeviceDesiredState {
            generation: 1,
            system_revision: 1,
            workloads: vec![exported_workload(1, 8080, 1), exported_workload(2, 8080, 1)],
        };
        assert_eq!(
            compose(&ds, &cap(), &snap, &[], 0, &[], 0),
            Err(ComposeError::EndpointConflict)
        );

        // Reserved ports (the embedding host's own listeners) refuse the grant.
        let ds = DeviceDesiredState {
            generation: 1,
            system_revision: 1,
            workloads: vec![exported_workload(1, 6443, 1)],
        };
        assert_eq!(
            compose(&ds, &cap(), &snap, &[], 0, &[6443], 0),
            Err(ComposeError::EndpointConflict)
        );

        // Port 0 cannot be exported: the kernel gate never matches a lease
        // to an ephemeral bind, so the grant could silently never serve.
        let ds = DeviceDesiredState {
            generation: 1,
            system_revision: 1,
            workloads: vec![exported_workload(1, 0, 1)],
        };
        assert_eq!(
            compose(&ds, &cap(), &snap, &[], 0, &[], 0),
            Err(ComposeError::EndpointConflict)
        );
    }

    #[test]
    fn tampered_body_fails_digest() {
        let mut bytes = encode_plan(&sample_plan()).unwrap();
        // Flip a byte inside the first assignment record: past the plan
        // header and the assignment section's head.
        let idx = owner_plan::HEADER_LEN + owner_plan::SECTION_HEAD_LEN + 4;
        bytes[idx] ^= 0xFF;
        assert_eq!(
            decode_plan(&bytes),
            Err(owner_plan::PlanError::DigestMismatch)
        );
    }

    #[test]
    fn bad_magic_rejected() {
        let mut bytes = encode_plan(&sample_plan()).unwrap();
        bytes[0] ^= 0xFF;
        assert!(matches!(
            decode_plan(&bytes),
            Err(owner_plan::PlanError::BadMagic { .. })
        ));
    }

    /// A snapshot that carries the given plan as prior state (occupancy +
    /// retained ranges + revocations), the way `snapshot_from_committed` does.
    fn snap_from(plan: &CompositionPlan, max_owners: u16) -> OwnerSnapshot {
        let mut snap = OwnerSnapshot::empty(max_owners);
        for a in &plan.assignments {
            snap.slots[a.slot as usize].occupant = Some(a.owner_uid);
            snap.slots[a.slot as usize].generation = a.generation;
        }
        for r in &plan.revocations {
            let s = &mut snap.slots[r.assignment.slot as usize];
            s.generation = s.generation.max(r.assignment.generation);
        }
        snap.assignments = plan.assignments.clone();
        snap.revocations = plan.revocations.clone();
        snap
    }

    #[test]
    fn a_plan_has_the_canonical_layout_with_every_section_present() {
        // Hand-built: header (magic, generation), the assignment section, an
        // empty revocation section and an empty grant section, each
        // `tag | len | count | records`, little-endian, then SHA-256 over all
        // of it. Every section is emitted, empty or not.
        let plan = sample_plan();
        assert!(plan.revocations.is_empty() && plan.leases.is_empty());
        let mut expected = Vec::new();
        expected.extend_from_slice(b"FLXP");
        expected.extend_from_slice(&plan.generation.to_le_bytes());
        expected.extend_from_slice(b"ASGN");
        let asgn_len = 4 + plan.assignments.len() * owner_plan::ASSIGNMENT_LEN;
        expected.extend_from_slice(&(asgn_len as u32).to_le_bytes());
        expected.extend_from_slice(&(plan.assignments.len() as u32).to_le_bytes());
        for a in &plan.assignments {
            expected.extend_from_slice(&a.owner_uid);
            expected.extend_from_slice(&a.slot.to_le_bytes());
            expected.extend_from_slice(&a.generation.to_le_bytes());
            expected.extend_from_slice(&a.module_base.to_le_bytes());
            expected.extend_from_slice(&a.module_count.to_le_bytes());
            expected.extend_from_slice(&a.edge_base.to_le_bytes());
            expected.extend_from_slice(&a.edge_count.to_le_bytes());
            expected.extend_from_slice(&a.state_cap.to_le_bytes());
            expected.extend_from_slice(&a.buffer_cap.to_le_bytes());
        }
        for tag in [b"RVOK", b"GRNT"] {
            expected.extend_from_slice(tag);
            expected.extend_from_slice(&4u32.to_le_bytes());
            expected.extend_from_slice(&0u32.to_le_bytes());
        }
        let digest = sha256_of(&expected);
        expected.extend_from_slice(&digest);
        assert_eq!(encode_plan(&plan).unwrap(), expected);
        assert_eq!(plan.plan_digest, digest);
    }

    #[test]
    fn plan_with_revocations_round_trips_and_digest_guards_the_deadline() {
        let committed = sample_plan();
        let snap = snap_from(&committed, 16);
        // Remove workload 1 with a 30 s grace at t=1000.
        let ds = DeviceDesiredState {
            generation: 43,
            system_revision: 1,
            workloads: vec![workload(2, DesiredPhase::Running, profile(8, 10))],
        };
        let plan = compose(&ds, &cap(), &snap, &[(uid(1), 30)], 1000, &[], 0).unwrap();
        assert_eq!(plan.assignments.len(), 1);
        assert_eq!(plan.revocations.len(), 1);
        let rev = &plan.revocations[0];
        assert_eq!(rev.assignment.owner_uid, uid(1));
        assert_eq!(rev.grace_secs, 30);
        assert_eq!(rev.deadline_unix, 1030);

        let bytes = encode_plan(&plan).unwrap();
        assert_eq!(decode_plan(&bytes).unwrap(), plan);

        // Tampering with the stamped deadline fails the digest. deadline_unix is
        // the last field of the revocation record, which sits before the empty
        // lease section's head and the digest — structurally inert (framing
        // unchanged) but digest-covered.
        let mut tampered = bytes.clone();
        let deadline_last =
            tampered.len() - owner_plan::DIGEST_LEN - owner_plan::SECTION_HEAD_LEN - 1;
        tampered[deadline_last] ^= 0xFF;
        assert_eq!(
            decode_plan(&tampered),
            Err(owner_plan::PlanError::DigestMismatch)
        );

        // Truncating inside the revocation section fails closed.
        assert!(decode_plan(&bytes[..bytes.len() - 1]).is_err());
    }

    #[test]
    fn removal_leaves_survivors_byte_identical_and_holds_the_departed_ranges() {
        let committed = sample_plan();
        let survivor = *committed
            .assignments
            .iter()
            .find(|a| a.owner_uid == uid(2))
            .unwrap();
        let departed = *committed
            .assignments
            .iter()
            .find(|a| a.owner_uid == uid(1))
            .unwrap();
        let snap = snap_from(&committed, 16);

        let ds = DeviceDesiredState {
            generation: 43,
            system_revision: 1,
            workloads: vec![workload(2, DesiredPhase::Running, profile(8, 10))],
        };
        let plan = compose(&ds, &cap(), &snap, &[(uid(1), 60)], 1000, &[], 0).unwrap();
        // The survivor's record is BYTE-identical (slot, gen, ranges).
        assert_eq!(plan.assignments, vec![survivor]);
        // The departed owner's ranges are still held by its revocation.
        assert_eq!(plan.revocations[0].assignment, departed);

        // A new workload admitted during the drain first-fits AROUND the held
        // ranges — it must not overlap the draining owner's modules.
        let snap2 = snap_from(&plan, 16);
        let ds2 = DeviceDesiredState {
            generation: 44,
            system_revision: 1,
            workloads: vec![
                workload(2, DesiredPhase::Running, profile(8, 10)),
                workload(3, DesiredPhase::Running, profile(4, 6)),
            ],
        };
        let plan2 = compose(&ds2, &cap(), &snap2, &[], 1001, &[], 0).unwrap();
        let newcomer = plan2
            .assignments
            .iter()
            .find(|a| a.owner_uid == uid(3))
            .unwrap();
        let dep_end = departed.module_base + departed.module_count;
        let new_end = newcomer.module_base + newcomer.module_count;
        assert!(
            new_end <= departed.module_base || newcomer.module_base >= dep_end,
            "newcomer {}..{} overlaps draining owner {}..{}",
            newcomer.module_base,
            new_end,
            departed.module_base,
            dep_end
        );
    }

    #[test]
    fn expired_revocation_frees_slot_ranges_and_capacity() {
        let committed = sample_plan();
        let departed = *committed
            .assignments
            .iter()
            .find(|a| a.owner_uid == uid(1))
            .unwrap();
        let snap = snap_from(&committed, 16);
        let ds = DeviceDesiredState {
            generation: 43,
            system_revision: 1,
            workloads: vec![workload(2, DesiredPhase::Running, profile(8, 10))],
        };
        let plan = compose(&ds, &cap(), &snap, &[(uid(1), 10)], 1000, &[], 0).unwrap();
        assert_eq!(plan.revocations.len(), 1, "live during the window");

        // Recompose after deadline + settle: the record drops, and a new workload
        // may reuse the freed slot (post-expiry, at a bumped generation via the
        // high-water table — modeled here by the retained snapshot generation).
        let snap2 = snap_from(&plan, 16);
        let ds2 = DeviceDesiredState {
            generation: 44,
            system_revision: 1,
            workloads: vec![
                workload(2, DesiredPhase::Running, profile(8, 10)),
                workload(3, DesiredPhase::Running, profile(4, 6)),
            ],
        };
        let expired_now = 1000 + 10 + REVOCATION_SETTLE_SECS + 1;
        let plan2 = compose(&ds2, &cap(), &snap2, &[], expired_now, &[], 0).unwrap();
        assert!(plan2.revocations.is_empty(), "expired record dropped");
        let newcomer = plan2
            .assignments
            .iter()
            .find(|a| a.owner_uid == uid(3))
            .unwrap();
        assert_eq!(newcomer.slot, departed.slot, "slot freed by the calendar");
        assert!(
            newcomer.generation > departed.generation,
            "reuse bumps past the departed occupant"
        );
    }

    #[test]
    fn revocations_charge_capacity_honestly() {
        // Node with room for exactly 12 modules. One 8-module workload committed.
        let mut small = cap();
        small.max_modules = 12;
        let snap0 = OwnerSnapshot::empty(16);
        let ds0 = DeviceDesiredState {
            generation: 1,
            system_revision: 1,
            workloads: vec![workload(1, DesiredPhase::Running, profile(8, 4))],
        };
        let committed = compose(&ds0, &small, &snap0, &[], 0, &[], 0).unwrap();

        // Remove it with grace, and try to admit another 8-module workload during
        // the window: the draining owner still holds its 8 modules, so the
        // node honestly reports exhaustion.
        let snap = snap_from(&committed, 16);
        let ds = DeviceDesiredState {
            generation: 2,
            system_revision: 1,
            workloads: vec![workload(2, DesiredPhase::Running, profile(8, 4))],
        };
        assert_eq!(
            compose(&ds, &small, &snap, &[(uid(1), 60)], 1000, &[], 0),
            Err(ComposeError::ModulesExceeded)
        );

        // The removal alone (no newcomer) commits fine; its snapshot carries the
        // live revocation forward. After expiry, recomposing with the newcomer
        // succeeds — capacity freed by the calendar, no acknowledgement.
        let ds_removed = DeviceDesiredState {
            generation: 2,
            system_revision: 1,
            workloads: vec![],
        };
        let removal = compose(&ds_removed, &small, &snap, &[(uid(1), 60)], 1000, &[], 0).unwrap();
        assert_eq!(removal.revocations.len(), 1);
        let snap2 = snap_from(&removal, 16);
        let ds2 = DeviceDesiredState {
            generation: 3,
            system_revision: 1,
            workloads: vec![workload(2, DesiredPhase::Running, profile(8, 4))],
        };
        assert_eq!(
            compose(&ds2, &small, &snap2, &[], 1000, &[], 0),
            Err(ComposeError::ModulesExceeded),
            "still exhausted during the window"
        );
        let expired = 1000 + 60 + REVOCATION_SETTLE_SECS + 1;
        assert!(compose(&ds2, &small, &snap2, &[], expired, &[], 0).is_ok());
    }

    #[test]
    fn truncated_and_trailing_rejected() {
        let bytes = encode_plan(&sample_plan()).unwrap();
        assert_eq!(
            decode_plan(&bytes[..bytes.len() - 1]),
            Err(owner_plan::PlanError::Truncated)
        );
        // A byte past the digest moves where the digest is read from: the
        // last section ends short of where the digest begins.
        let mut extra = bytes.clone();
        extra.push(0);
        assert!(decode_plan(&extra).is_err());
    }

    /// A process host node's plan is bounded by its profile's owner domain, not a
    /// fixed 256: 300 workloads compose against the process host's capacity row,
    /// each with an owner slot of its own (60 with an endpoint lease), and the
    /// plan round-trips through the binary codec intact.
    #[test]
    fn three_hundred_workloads_compose_and_round_trip_on_a_process_host() {
        let cap =
            capacity_for_profile(crate::test_host::host()).expect("the process host capacity row");
        let workloads: Vec<WorkloadDesired> = (0..300u32)
            .map(|i| {
                let mut p = profile(1, 0);
                p.domains = 0;
                // Endpoints are the node's admission policy (`max_endpoints`),
                // not the owner's profile: the first workloads lease one each.
                p.endpoints = u16::from(i < 60);
                let mut w = workload(0, DesiredPhase::Running, p);
                w.owner_uid[..4].copy_from_slice(&(i + 1).to_be_bytes());
                w.name = format!("workload-{i}");
                if i < 60 {
                    w.exports = vec![ExportDecl {
                        protocol: "tcp".into(),
                        port: 10_000 + i as u16,
                    }];
                }
                w
            })
            .collect();
        let ds = DeviceDesiredState {
            generation: 1,
            system_revision: 1,
            workloads,
        };
        let snap = OwnerSnapshot::empty(cap.max_owners);
        let plan = compose(&ds, &cap, &snap, &[], 0, &[], 0).expect("300 workloads compose");
        assert_eq!(plan.assignments.len(), 300);
        assert!(plan.assignments.iter().any(|a| a.slot > 256));
        assert_eq!(plan.leases.len(), 60);
        let bytes = encode_plan(&plan).expect("encodes");
        assert_eq!(decode_plan(&bytes).expect("decodes"), plan);
    }

    #[test]
    fn over_cap_count_rejected() {
        // Hand-craft an assignment section claiming more records than the
        // kernel's owner table, so the count check trips before anything is
        // read.
        let over = max_plan_assignments() + 1;
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"FLXP");
        bytes.extend_from_slice(&7u64.to_le_bytes()); // generation
        bytes.extend_from_slice(b"ASGN");
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&(over as u32).to_le_bytes());
        bytes.extend_from_slice(&[0u8; 32]); // (bogus) digest area
        assert_eq!(
            decode_plan(&bytes),
            Err(owner_plan::PlanError::TooMany {
                tag: owner_plan::tag::ASSIGNMENTS,
                count: over,
                max: max_plan_assignments(),
            })
        );
    }

    /// The body of `mod <profile> {` in `src/kernel/config.rs`, up to the
    /// closing brace at column 0.
    fn kernel_profile(src: &str, profile: &str) -> String {
        let start = src
            .find(&format!("mod {profile} {{"))
            .unwrap_or_else(|| panic!("src/kernel/config.rs: no mod {profile}"));
        let rest = &src[start..];
        let end = rest.find("\n}\n").expect("profile block end");
        rest[..end].to_string()
    }

    /// Resolve `konst` out of a kernel profile body for `silicon`.
    ///
    /// Honours the `fluxor_abi` cfg arms profile_mcu uses: an unconditional
    /// declaration answers for every die, a guarded one only for the die it
    /// names. A right-hand side that is not an integer product (profile_mcu's
    /// `crate::platform::chip::…` re-exports) answers `None`, as does an absent
    /// constant, which the caller reports rather than treating as agreement.
    fn kernel_value(body: &str, konst: &str, silicon: &str) -> Option<u64> {
        let decl = format!("pub const {konst}: usize = ");
        let mut cfg: Option<&str> = None;
        let mut found = None;
        for line in body.lines() {
            let t = line.trim();
            if t.starts_with("#[cfg(") {
                cfg = Some(t);
                continue;
            }
            if let Some(rest) = t.strip_prefix(&decl) {
                let applies = match cfg {
                    None => true,
                    Some(c) if c.contains("not(fluxor_abi = \"thumbv6m\")") => silicon != "rp2040",
                    Some(c) if c.contains("fluxor_abi = \"thumbv6m\"") => silicon == "rp2040",
                    // A cfg this test does not understand: refuse to guess.
                    Some(_) => false,
                };
                if applies {
                    let expr = rest.trim_end_matches(';').trim();
                    let v: Option<u64> = expr
                        .split('*')
                        .map(|f| f.trim().parse::<u64>().ok())
                        .try_fold(1u64, |acc, f| f.map(|f| acc * f));
                    found = v;
                }
                cfg = None;
            } else if !t.is_empty() && !t.starts_with("//") && !t.starts_with("/*") {
                cfg = None;
            }
        }
        found
    }

    /// `konst` in kernel profile `profile` for `silicon`, or a panic naming
    /// what is missing.
    fn kernel_const(src: &str, profile: &str, konst: &str, silicon: &str) -> u64 {
        kernel_value(&kernel_profile(src, profile), konst, silicon)
            .unwrap_or_else(|| panic!("{konst} is not an integer constant in {profile}"))
    }

    /// The RP kernels' per-silicon sizes come from the silicon TOML, through
    /// `platform::chip`, and nowhere else: profile_mcu re-exports them rather
    /// than restating a number that could drift from the die it describes.
    /// Every profile takes its arena sizes the same way, from its target
    /// TOML's `[kernel]` section, and states no arena size of its own.
    #[test]
    fn kernel_profiles_take_their_sizes_from_the_toml() {
        let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let src = std::fs::read_to_string(repo.join("src/kernel/config.rs"))
            .expect("src/kernel/config.rs");
        let chip =
            |konst: &str| format!("pub const {konst}: usize = crate::platform::chip::{konst};");
        let body = kernel_profile(&src, "profile_mcu");
        for konst in [
            "MAX_MODULE_CONFIG_SIZE",
            "LOG_RING_CAPACITY",
            "TELEMETRY_RING_CAPACITY",
        ] {
            assert!(
                body.contains(&chip(konst)),
                "profile_mcu must take {konst} from the silicon TOML (`{}`)",
                chip(konst)
            );
        }
        for profile in [
            "profile_process",
            "profile_soc",
            "profile_server",
            "profile_static",
            "profile_mcu",
        ] {
            let body = kernel_profile(&src, profile);
            for konst in [
                "STATE_ARENA_SIZE",
                "BUFFER_ARENA_SIZE",
                "ELASTIC_REGION_SIZE",
                "CODE_REGION_SIZE",
            ] {
                assert!(
                    body.contains(&chip(konst)),
                    "{profile} must take {konst} from its target TOML (`{}`)",
                    chip(konst)
                );
            }
        }
    }

    /// The MCU rows of `capacity_for_profile` mirror the silicon TOMLs. Those
    /// arena sizes are the kernel's actual budget on those dies, so a composer
    /// that admits against a stale copy admits graphs the arena cannot hold —
    /// and on a 64 KiB die the margin for that error is nil.
    #[test]
    fn capacity_mirrors_silicon_tomls() {
        let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        for (silicon, expect_state_kb, expect_buffer_kb) in
            [("rp2040", 64u64, 16u64), ("rp2350", 240, 64)]
        {
            let toml =
                std::fs::read_to_string(repo.join(format!("targets/silicon/{silicon}.toml")))
                    .unwrap_or_else(|_| panic!("{silicon}: no silicon toml"));
            let kb = |key: &str| -> u64 {
                toml.lines()
                    .find(|l| l.trim_start().starts_with(key))
                    .unwrap_or_else(|| panic!("{silicon}: no {key}"))
                    .split('=')
                    .nth(1)
                    .expect("value")
                    .trim()
                    .parse()
                    .expect("integer")
            };
            assert_eq!(
                kb("state_arena_kb"),
                expect_state_kb,
                "{silicon} state_arena_kb moved; update capacity_for_profile"
            );
            assert_eq!(
                kb("buffer_arena_kb"),
                expect_buffer_kb,
                "{silicon} buffer_arena_kb moved; update capacity_for_profile"
            );
            let cap = capacity_for_profile(silicon)
                .unwrap_or_else(|| panic!("{silicon}: no composer capacity row"));
            assert_eq!(cap.state_bytes as u64, expect_state_kb * 1024);
            assert_eq!(cap.buffer_bytes as u64, expect_buffer_kb * 1024);
        }
    }

    /// Cross-check: `capacity.rs` reads kernel constants it cannot import
    /// (they live behind kernel platform features) out of the kernel's source
    /// as profile data, and `capacity_for_profile` takes them from there. An
    /// independent textual extraction of the same constants, per kernel
    /// profile, must agree with every figure the composer uses, so a change
    /// to the kernel source's shape that the profile reader misreads fails
    /// here.
    #[test]
    fn capacity_mirrors_kernel_sources() {
        let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let read = |p: &str| std::fs::read_to_string(repo.join(p)).expect(p);

        fn extract(src: &str, name: &str) -> u64 {
            let pat = format!("pub const {name}: usize = ");
            let start = src.find(&pat).unwrap_or_else(|| panic!("{name} not found"));
            let rest = &src[start + pat.len()..];
            let expr: String = rest[..rest.find(';').expect("terminator")].to_string();
            // Evaluate `A * B * C` integer products (the only shape used).
            expr.split('*')
                .map(|t| t.trim().parse::<u64>().expect("integer term"))
                .product()
        }

        let owner = read("src/kernel/workload/owner.rs");
        let host_toml = crate::test_host::sub("targets/host/$HOST.toml");
        let kernel = read("src/kernel/config.rs");
        let kcfg = read("src/kernel/boot/config.rs");
        let sched = read("src/kernel/exec/scheduler/mod.rs");
        let k = |profile: &str, name: &str, silicon: &str| -> u64 {
            kernel_const(&kernel, profile, name, silicon)
        };

        use crate::capacity::kernel_max_modules;
        // A profile's pool size as the composer reads it: the static table,
        // else the default.
        let pool = crate::capacity::kernel_pool_size;

        // Module slots, per kernel profile, for every target that names it.
        assert_eq!(
            kernel_max_modules(crate::test_host::host()) as u64,
            k("profile_process", "MAX_MODULES", crate::test_host::host())
        );
        for t in ["pi5", "bcm2712"] {
            assert_eq!(
                kernel_max_modules(t) as u64,
                k("profile_soc", "MAX_MODULES", t)
            );
        }
        assert_eq!(
            kernel_max_modules("wasm") as u64,
            k("profile_static", "MAX_MODULES", "wasm")
        );
        for t in ["rp2040", "rp2350", "pico", "pico2w"] {
            assert_eq!(
                kernel_max_modules(t) as u64,
                k("profile_mcu", "MAX_MODULES", t)
            );
        }

        // Every arena the composer admits against, per profile: the target
        // TOML's `[kernel]` figure the profile's constant is generated from,
        // read here as text.
        let toml_kb = |path: &str, key: &str| -> u64 {
            read(path)
                .lines()
                .find(|l| l.trim_start().starts_with(&format!("{key} =")))
                .unwrap_or_else(|| panic!("{path}: no {key}"))
                .split('=')
                .nth(1)
                .expect("value")
                .trim()
                .parse::<u64>()
                .expect("integer")
                * 1024
        };
        for (target, toml) in [
            (crate::test_host::host(), host_toml.as_str()),
            ("bcm2712", "targets/silicon/bcm2712.toml"),
            ("uefi", "targets/host/uefi.toml"),
            ("wasm", "targets/host/wasm.toml"),
        ] {
            for (pool_name, key) in [
                ("state_arena", "state_arena_kb"),
                ("buffer_arena", "buffer_arena_kb"),
                ("elastic_region", "elastic_region_kb"),
                ("code_region", "code_region_kb"),
            ] {
                assert_eq!(
                    pool(target, pool_name),
                    Some(toml_kb(toml, key)),
                    "{target} {pool_name} profile data disagrees with {toml} {key}"
                );
            }
        }
        for t in ["rp2040", "rp2350"] {
            // The RP arenas are per-silicon: the profile names no figure.
            for pool_name in ["state_arena", "elastic_region", "code_region"] {
                assert_eq!(pool(t, pool_name), None, "{t} {pool_name}");
            }
        }
        // No profile compiles a config arena: params are borrowed in place.
        for t in [
            crate::test_host::host(),
            "bcm2712",
            "wasm",
            "rp2040",
            "rp2350",
        ] {
            assert_eq!(pool(t, "config_arena"), None, "{t} config_arena");
        }
        // bcm2712 carves its tables at boot from the device tree's DRAM: the
        // channel table is the graph's edges and fans plus the profile's
        // `channels` reserve, which the composer reads as profile data.
        assert!(
            crate::capacity::kernel_pool_default_reserve("bcm2712", "channels")
                .is_some_and(|n| n > 0),
            "bcm2712 states a channel reserve in DEFAULT_RESERVES"
        );
        assert_eq!(
            crate::capacity::kernel_pool_static_size("bcm2712", "channels"),
            None
        );

        // The composer's node capacity rows.
        for (target, profile) in [
            (crate::test_host::host(), "profile_process"),
            ("pi5", "profile_soc"),
            ("bcm2712", "profile_soc"),
        ] {
            let cap = capacity_for_profile(target).expect(target);
            assert_eq!(cap.max_owners as u64, extract(&owner, "MAX_OWNERS"));
            assert_eq!(cap.max_modules as u64, k(profile, "MAX_MODULES", target));
            let toml = if profile == "profile_process" {
                host_toml.as_str()
            } else {
                "targets/silicon/bcm2712.toml"
            };
            assert_eq!(cap.state_bytes as u64, toml_kb(toml, "state_arena_kb"));
            assert_eq!(cap.buffer_bytes as u64, toml_kb(toml, "buffer_arena_kb"));
            // Both size their edge tables at boot, within the kernel's bound.
            assert_eq!(
                cap.max_edges as u64,
                crate::capacity::BOOT_SIZED_MAX_EDGES as u64
            );
            assert_eq!(cap.max_domains as u64, extract(&sched, "MAX_DOMAINS"));
        }
        assert_eq!(
            crate::capacity::kernel_max_edges("rp2350") as u64,
            extract(&kcfg, "SMALL_GRAPH_EDGES")
        );
        // The subgraph caps the workload encoder refuses past.
        let splice = read("src/kernel/exec/scheduler/splice.rs");
        assert_eq!(
            crate::add_subgraph::MAX_ADD_MODULES as u64,
            extract(&splice, "MAX_ADD_MODULES")
        );
        assert_eq!(
            crate::add_subgraph::MAX_ADD_EDGES as u64,
            extract(&splice, "MAX_ADD_EDGES")
        );
        // The MCU rows carry the same owner-slot range as every kernel.
        // Their arena figures are pinned against the silicon TOMLs by
        // `capacity_mirrors_silicon_tomls`; what belongs here is the half
        // that mirrors a kernel source — the owner domain and profile_mcu's
        // module ceiling.
        for mcu in ["rp2040", "rp2350"] {
            let c = capacity_for_profile(mcu).unwrap_or_else(|| panic!("{mcu}: no capacity row"));
            assert_eq!(c.max_owners as u64, extract(&owner, "MAX_OWNERS"));
            assert_eq!(
                c.max_modules as u64,
                k("profile_mcu", "MAX_MODULES", mcu),
                "{mcu} uses profile_mcu's module ceiling"
            );
        }
    }
}
