//! contracts_surface — every alloc-free `fluxor-contracts` entry point a
//! module can call, linked into one module.
//!
//! The build holds what a module's link keeps of the contracts crate to the
//! position-independence rules, so this module building on every module ABI
//! is the proof that none of these functions carries a panic location or a
//! table of pointers. Every input comes through `black_box`, so no call is
//! folded away; every result is folded into one word through `black_box`,
//! so none is discarded. Every function and method is called by its path —
//! `module::name(` or `Type::name(` — and a gate of the tools holds this
//! file to calling every one the crate exports without `alloc`, but the
//! kernel's and the tools' own: the name tables (`vocabulary`, the
//! attribute keys, the `as_str`/`name` of a kind), and the codecs that
//! validate UTF-8 through `core` (`provision`, `host_provider`), which a
//! module's link refuses.

#![no_std]

use core::ffi::c_void;
use core::hint::black_box;

use abi::SyscallTable;
use fluxor_abi as abi;
use fluxor_contracts as c;
use fluxor_contracts::graph::{self, env_bind, plan};
use fluxor_contracts::host_lane;

use fluxor_rt::*;

/// Bytes the probes read their inputs from.
const INPUT: usize = 256;

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    input: [u8; INPUT],
    out: [u8; INPUT],
    acc: u32,
}

fn fold(acc: &mut u32, v: u64) {
    *acc = acc.wrapping_mul(31).wrapping_add(black_box(v) as u32);
}

fn some<T>(acc: &mut u32, v: Option<T>) {
    fold(acc, u64::from(v.is_some()));
}

fn ok<T, E>(acc: &mut u32, v: Result<T, E>) {
    fold(acc, u64::from(v.is_ok()));
}

/// The integer at `at` of `b`, little-endian, 0 past its end.
fn word(b: &[u8], at: usize) -> u64 {
    let mut v = 0u64;
    for (i, x) in b.iter().skip(at).take(8).enumerate() {
        v |= u64::from(*x) << (8 * i);
    }
    v
}

fn byte(b: &[u8], at: usize) -> u8 {
    b.get(at).copied().unwrap_or(0)
}

/// `N` bytes of `b` from `at`, zero past its end.
fn bytes<const N: usize>(b: &[u8], at: usize) -> [u8; N] {
    let mut v = [0u8; N];
    for (d, x) in v.iter_mut().zip(b.iter().skip(at)) {
        *d = *x;
    }
    v
}

/// The first `n` bytes of `b`, or all of it when it is shorter.
fn head(b: &[u8], n: usize) -> &[u8] {
    b.get(..n).unwrap_or(b)
}

/// `n` bytes of `b` from `at` as text; empty when they run past `b` or are
/// not ASCII (`core::str::from_utf8` is not linked into a module).
fn text(b: &[u8], at: usize, n: usize) -> &str {
    let bytes = b.get(at..at.saturating_add(n)).unwrap_or(&[]);
    if bytes.iter().all(u8::is_ascii) {
        // SAFETY: ASCII is UTF-8.
        unsafe { core::str::from_utf8_unchecked(bytes) }
    } else {
        ""
    }
}

fn sizes(acc: &mut u32, b: &[u8]) {
    let n = word(b, 0) as usize;
    let m = word(b, 8) as usize;
    let q = word(b, 16) as usize;
    let r = word(b, 24) as u32;
    use c::{ring_size, state_arena, RateClass};
    fold(acc, ring_size::record_bytes(r));
    fold(acc, ring_size::buffer_groups(n) as u64);
    fold(acc, u64::from(ring_size::edge_request(r, r >> 3, r >> 7)));
    some(acc, ring_size::sized_ring(r));
    some(acc, ring_size::ring_for(r));
    fold(acc, ring_size::arena_bytes(r));
    some(acc, state_arena::carve_bytes(n));
    fold(acc, state_arena::first_heap_segment(n, m, q) as u64);
    some(acc, state_arena::iso_carve_bytes(n));
    let seat = [r, r >> 1, r >> 2, r >> 3, r >> 4, r >> 5];
    some(acc, state_arena::heap_seat_bytes(&seat, b));
    let name = if n & 1 == 0 { "audio" } else { "bulk" };
    let parsed = RateClass::from_str_opt(black_box(name));
    some(acc, parsed);
    let class = parsed.unwrap_or(RateClass::Control);
    some(acc, c::rate_class_floor(class, n & 2 == 0));
    fold(acc, RateClass::as_str(&class).len() as u64);
    fold(acc, u64::from(RateClass::severity(&class)));
    fold(acc, u64::from(RateClass::exceeds(&class, RateClass::Audio)));
    // A name the table does not hold fails the build, so a module names a
    // content type in a constant.
    const DRAW: u8 = c::content_type_byte("VideoDraw");
    fold(acc, u64::from(DRAW));
}

fn cores(acc: &mut u32, b: &[u8]) {
    use c::core_map;
    let map = [byte(b, 0), byte(b, 1), byte(b, 2), byte(b, 3)];
    let d = usize::from(byte(b, 4));
    ok(
        acc,
        core_map::validate(
            b.get(..usize::from(byte(b, 5) & 7)).unwrap_or(&[]),
            byte(b, 6),
        ),
    );
    fold(acc, core_map::core_of(&map, d) as u64);
    fold(acc, u64::from(core_map::domains_of(&map, d)));
    some(acc, core_map::secondary_domain(&map, d));
    fold(acc, u64::from(core_map::has_secondary(&map)));
    fold(
        acc,
        u64::from(core_map::crosses_cores(&map, d, usize::from(byte(b, 7)))),
    );
}

fn power(acc: &mut u32, b: &[u8]) {
    use c::power::{
        self, wake_kind, Clock, Islands, Ladder, Provenance, QuietStatement, Resume, Scope,
        SleepState, Window,
    };
    let a = Islands::one(usize::from(byte(b, 0) & 7));
    let all = Islands::first(usize::from(byte(b, 1) & 7));
    fold(acc, u64::from(Islands::contains(all, a)));
    fold(acc, u64::from(Islands::intersects(all, a)));
    fold(acc, u64::from(Islands::is_empty(Islands::union(all, a))));
    some(acc, wake_kind::of(text(b, 2, 9)));
    let clock = Clock {
        island: 0,
        resolution_us: word(b, 8) as u32,
        drift_ppm: word(b, 12) as u32,
        calibrated_ppm: None,
        alarm_step_us: 1,
        alarm_max_us: u32::MAX,
        provenance: Provenance::Datasheet,
    };
    fold(acc, power::margin_us(&clock, word(b, 16)));
    let idle = SleepState {
        scope: Scope::Core,
        stops: Islands::NONE,
        gates: Islands::NONE,
        wakes_from: Islands::one(0),
        resume: Resume::InPlace,
        retains: Islands::NONE,
        clock: Some(0),
        entry_us: 0,
        exit_us: 0,
        abortable_entry: true,
        break_even_us: 0,
        current_ua: None,
        wake_slots: None,
        provenance: Provenance::Estimate,
    };
    let clocks = [clock];
    let states = [idle];
    let ladder = Ladder {
        islands: 1,
        loses_state: Islands::NONE,
        clocks: &clocks,
        states: &states,
        wake_kinds: wake_kind::ALL,
        wait_set_max: None,
    };
    ok(acc, power::validate(&ladder));
    let due = QuietStatement {
        deadline: Some(Window {
            earliest: word(b, 24),
            latest: word(b, 32),
        }),
        ..QuietStatement::IDLE
    };
    let q = QuietStatement::merge(QuietStatement::IDLE, due);
    let chosen = power::select(&ladder, &q, Scope::Core, word(b, 40), word(b, 48));
    fold(acc, u64::from(chosen.state));
    some(acc, chosen.wake_at);
    ladders(acc, b, &ladder, &idle, q);
}

/// The ladder's memory, block map, owned work and the chip state across
/// cores.
fn ladders(
    acc: &mut u32,
    b: &[u8],
    ladder: &c::power::Ladder<'_>,
    idle: &c::power::SleepState,
    q: c::power::QuietStatement,
) {
    use c::power::{self, chip, Block, Islands, Memory, QuietStatement, Window};
    let a = Islands::one(usize::from(byte(b, 0) & 7));
    let mem = Memory {
        island: 0,
        base: word(b, 0) >> 8,
        len: word(b, 8) >> 8,
    };
    fold(acc, Memory::end(&mem));
    fold(
        acc,
        u64::from(Memory::holds(&mem, word(b, 16) >> 8, word(b, 24) >> 8)),
    );
    let memory = [mem];
    ok(acc, power::validate_memory(ladder, &memory));
    fold(
        acc,
        power::islands_of(&memory, word(b, 16) >> 8, word(b, 24) >> 8).0,
    );
    let blocks = [Block {
        needs: a,
        wakes: a,
        period_us: word(b, 32) as u32,
        follows: Islands::NONE,
        min_hz: 0,
    }];
    let classes = [text(b, 2, 9)];
    some(acc, power::block_of(&classes, &blocks, text(b, 3, 9)));
    let owned = QuietStatement::owned_by(
        a,
        Window {
            earliest: word(b, 24),
            latest: word(b, 32),
        },
    );
    some(acc, QuietStatement::window_in(&owned, a));
    fold(
        acc,
        power::margin_at(word(b, 12) as u32, word(b, 8) as u32, word(b, 40)),
    );
    fold(acc, power::running_in(1, idle, a).0);
    let cores = [
        chip::Quiet {
            statement: q,
            since: word(b, 40),
        },
        chip::Quiet::IDLE,
    ];
    fold(acc, chip::fold(cores).since);
    fold(
        acc,
        u64::from(chip::select_chip(ladder, cores, word(b, 48)).state),
    );
    fold(
        acc,
        u64::from(chip::reached(ladder, &cores[0], &cores, word(b, 48)).state),
    );
    points(acc, b);
}

/// Operating points and the governor's choice among them.
fn points(acc: &mut u32, b: &[u8]) {
    use c::power::point::{self, ClockNeed, Demand, Duty, Point};
    use c::power::{Islands, Provenance};
    let at = |hz: u32, ua: u32| Point {
        clock_hz: hz,
        supply_mv: None,
        switch_us: 200,
        disturbs: Islands::one(0),
        run_ua: Some(ua),
        provenance: Provenance::Estimate,
    };
    let points = [at(150_000_000, 11_000), at(48_000_000, 4_200)];
    ok(acc, point::validate(&points));
    let need = ClockNeed::merge(ClockNeed::at_least(word(b, 0) as u32), ClockNeed::NONE);
    let duties = [Duty {
        busy_us: word(b, 8) >> 40,
        window_us: 1_000_000,
    }];
    let demand = Demand {
        need,
        duties: &duties,
        missed: byte(b, 3) & 1 != 0,
        carried_burst: byte(b, 3) & 2 != 0,
        idle_ua: Some(1_000),
        headroom_permille: point::DEFAULT_HEADROOM_PERMILLE,
    };
    fold(acc, point::choose(&points, 0, &demand) as u64);
}

fn checks(acc: &mut u32, b: &[u8]) {
    use c::checksum::{self, Crc32};
    fold(acc, u64::from(checksum::crc32(b)));
    let mut crc = Crc32::new();
    Crc32::update(&mut crc, head(b, usize::from(byte(b, 0))));
    fold(acc, u64::from(Crc32::finish(&crc)));
}

fn params(acc: &mut u32, b: &[u8], out: &mut [u8]) {
    use c::params_tlv::{self, Entries};
    let n = usize::from(byte(b, 0));
    some(acc, params_tlv::terminator_at(b, n));
    params_tlv::walk_declared(b, |tag, v| fold(acc, u64::from(tag) + v.len() as u64));
    let mut walk = params_tlv::entries(b);
    for (tag, v) in &mut walk {
        fold(acc, u64::from(tag) + v.len() as u64);
    }
    fold(acc, Entries::offset(&walk) as u64);
    for item in params_tlv::list_items(b) {
        fold(acc, item.len() as u64);
    }
    fold(
        acc,
        params_tlv::merge_room(n, usize::from(byte(b, 1))) as u64,
    );
    let len = usize::from(byte(b, 2));
    let take = usize::from(byte(b, 3) & 31);
    let overrides = [
        (byte(b, 4), b.get(8..8 + take).unwrap_or(&[])),
        (byte(b, 5), b.get(40..40 + take).unwrap_or(&[])),
    ];
    let m = params_tlv::merge_overrides(out, len, overrides.iter().copied());
    fold(acc, m.len as u64 + m.dropped as u64);
}

fn graphs(acc: &mut u32, b: &[u8], out: &mut [u8]) {
    use graph::{ComposedGraph, DecodeError, Endpoint, Header};
    fold(acc, u64::from(graph::name_hash(b)));
    some(acc, graph::FaultPolicy::from_u8(byte(b, 0)));
    let end = Endpoint::from_wire(byte(b, 1), word(b, 2) as u16, word(b, 4) as u32);
    if let Some(e) = end {
        let (k, i) = Endpoint::to_wire(e);
        fold(acc, u64::from(k) + u64::from(i));
        some(acc, Endpoint::new_index(e));
        some(acc, Endpoint::lane_target(e));
        some(acc, Endpoint::lane_key(e));
    }
    match graph::header(b) {
        Ok(h) => fold(acc, u64::from(Header::creator_authority(&h))),
        Err(e) => fold(acc, DecodeError::detail(&e) as u64),
    }
    match graph::decode(b) {
        Ok(g) => {
            let h = ComposedGraph::header(&g);
            fold(acc, u64::from(Header::creator_authority(h)));
            fold(
                acc,
                u64::from(ComposedGraph::module_count(&g))
                    + u64::from(ComposedGraph::edge_count(&g)),
            );
            for o in ComposedGraph::order(&g) {
                fold(acc, u64::from(o));
            }
            for m in ComposedGraph::modules(&g) {
                fold(acc, u64::from(m.name_hash) + m.params.len() as u64);
            }
            for e in ComposedGraph::edges(&g) {
                fold(acc, u64::from(e.buffer_bytes));
            }
            some(acc, ComposedGraph::edge(&g, usize::from(byte(b, 9))));
        }
        Err(e) => fold(acc, DecodeError::kind(&e).len() as u64),
    }
    let edge = graph::EdgeRecord {
        from: Endpoint::New(u16::from(byte(b, 10))),
        to: Endpoint::New(u16::from(byte(b, 11))),
        buffer_bytes: word(b, 12) as u32,
        ..graph::EdgeRecord::default()
    };
    let record = graph::ModuleRecord {
        name_hash: word(b, 20) as u32,
        domain: byte(b, 24),
        pre_pass: false,
        host_provider: false,
        step_deadline_us: 0,
        burst_us: 0,
        cadence_earliest_ms: 0,
        cadence_latest_ms: 0,
        every_pass: false,
        fault_policy: graph::FaultPolicy::Skip,
        params: b.get(32..32 + usize::from(byte(b, 25) & 63)).unwrap_or(&[]),
        ..graph::ModuleRecord::default()
    };
    let order = [0u16];
    let modules = [record];
    let edges = [edge];
    let spec = graph::GraphSpec {
        creator_authority: byte(b, 26) & 1 != 0,
        owner_uid: [byte(b, 27); 16],
        state_cap: word(b, 28) as u32,
        buffer_cap: word(b, 30) as u32,
        order: &order,
        modules: &modules,
        edges: &edges,
    };
    fold(acc, graph::encoded_len(&spec) as u64);
    ok(acc, graph::encode_into(&spec, out));
}

fn binds(acc: &mut u32, b: &[u8], out: &mut [u8]) {
    some(acc, env_bind::entry(head(b, usize::from(byte(b, 0)))));
    let bound = env_bind::bind(b, out, move |name: &[u8]| {
        if name.len() & 1 == 0 {
            b.get(..name.len())
        } else {
            None
        }
    });
    ok(acc, bound);
}

fn plans(acc: &mut u32, b: &[u8]) {
    use plan::{Fan, RingPlatform};
    let mailbox = plan::port_mailbox(byte(b, 0), byte(b, 1));
    fold(
        acc,
        plan::fan_params(word(b, 2) as u16, word(b, 4) as u32).len() as u64,
    );
    let ports = [plan::PlanPort {
        direction: byte(b, 8) & 1,
        index: byte(b, 9) & 15,
        buffer_size: word(b, 10) as u32,
        max_record: word(b, 14) as u32,
        mailbox,
    }];
    let module = plan::PlanModule {
        ports: &ports,
        mailbox_safe: byte(b, 18) & 1 != 0,
        multi_inbound: byte(b, 18) & 2 != 0,
        multi_outbound: byte(b, 18) & 4 != 0,
        domain: byte(b, 19) & 3,
    };
    let modules = [module, module];
    let mut edges = [
        graph::EdgeRecord {
            from: graph::Endpoint::New(0),
            to: graph::Endpoint::New(1),
            buffer_bytes: word(b, 20) as u32,
            ..graph::EdgeRecord::default()
        },
        graph::EdgeRecord {
            from: graph::Endpoint::New(0),
            to: graph::Endpoint::New(u16::from(byte(b, 24) & 1)),
            ..graph::EdgeRecord::default()
        },
        graph::EdgeRecord::default(),
        graph::EdgeRecord::default(),
    ];
    let groups = usize::from(byte(b, 25));
    let mut fans = [Fan {
        dir: plan::FanDir::Out,
        of: graph::Endpoint::New(0),
        port: 0,
        mailbox,
        domain: 0,
    }; 2];
    if let Ok(counts) = plan::fan_pass(&modules, &mut edges, 2, &mut fans, groups) {
        fold(acc, core::mem::size_of_val(&counts) as u64);
    }
    for f in &fans {
        fold(
            acc,
            u64::from(Fan::name_hash(f)) + Fan::record(f, b).params.len() as u64,
        );
        let tee = matches!(Fan::ring_node(f), plan::RingNode::Tee { .. });
        fold(acc, u64::from(tee));
    }
    ok(acc, plan::record_mailboxes(&modules, &mut edges, groups));
    let mut out = [0u16; 4];
    let mut indeg = [0u16; 4];
    ok(
        acc,
        plan::order(4, &edges, byte(b, 26) & 1 != 0, &mut out, &mut indeg),
    );
    let platform = RingPlatform {
        buffer_groups: groups,
        domain_cores: [byte(b, 27) & 1, byte(b, 28) & 1, 0, 0],
    };
    fold(acc, u64::from(RingPlatform::bridges_cores(&platform)));
    fold(
        acc,
        u64::from(RingPlatform::crosses_cores(
            &platform,
            byte(b, 29),
            byte(b, 30),
        )),
    );
    let rings = plan::rings(&modules, &fans, &edges, 2, platform, |r| {
        fold(acc, core::mem::size_of_val(&r) as u64)
    });
    ok(acc, rings);
    plan::size_fan_writes(&modules, &fans, &mut edges);
    for e in &edges {
        fold(acc, u64::from(e.buffer_bytes));
    }
}

fn regions(acc: &mut u32, b: &[u8]) {
    use c::isolation::{self, Level, Region, RegionPlan};
    some(acc, Level::from_wire(byte(b, 0)));
    if let Some(l) = Level::from_wire(byte(b, 0)) {
        fold(
            acc,
            u64::from(Level::is_gated(l)) + Level::name(l).len() as u64,
        );
    }
    some(
        acc,
        Level::parse(text(b, 64, usize::from(byte(b, 63) & 15))),
    );
    let spans = [
        isolation::Span {
            base: word(b, 1),
            len: word(b, 9),
            access: isolation::Access::ReadWrite,
        },
        isolation::Span {
            base: word(b, 17),
            len: word(b, 25),
            access: isolation::Access::ReadExec,
        },
    ];
    let model = match byte(b, 33) & 3 {
        0 => isolation::RegionModel::Pmsav7 {
            regions: byte(b, 34),
        },
        1 => isolation::RegionModel::Pmsav8 {
            regions: byte(b, 34),
        },
        _ => isolation::RegionModel::Pages,
    };
    if let Ok(p) = isolation::region_plan(&spans, model) {
        for r in RegionPlan::regions(&p) {
            fold(acc, u64::from(Region::covers(r, word(b, 40))));
        }
    }
    fold(acc, isolation::code_region_len(word(b, 48)));
    let (x, y) = isolation::private_region_shape(word(b, 56), model);
    fold(acc, x ^ y);
}

fn boot(acc: &mut u32, b: &[u8]) {
    use c::boot::{MemKind, MemRegion, Range, RegionList};
    let kernel = Range {
        base: word(b, 0) >> 8,
        len: word(b, 8) >> 8,
    };
    fold(acc, Range::end(&kernel));
    let mut slots = [MemRegion {
        base: 0,
        len: 0,
        kind: MemKind::Usable,
        reserved: 0,
    }; 4];
    let mut list = RegionList::new(&mut slots, kernel);
    RegionList::add(&mut list, word(b, 16), word(b, 24), MemKind::Usable);
    RegionList::add(&mut list, word(b, 32), word(b, 40), MemKind::Reserved);
    fold(
        acc,
        RegionList::regions(&list).len() as u64 + RegionList::dropped(&list) as u64,
    );
}

fn configs(acc: &mut u32, b: &[u8]) {
    use c::boot_config::{
        self, Assets, BootConfig, DecodeError, ExecMode, Graph, PoolEntries, Workloads,
    };
    let mode = ExecMode::from_u8(byte(b, 0));
    some(acc, mode);
    if let Some(m) = mode {
        fold(
            acc,
            u64::from(ExecMode::is_interrupt(m)) + ExecMode::name(m).len() as u64,
        );
    }
    some(
        acc,
        ExecMode::from_name(text(b, 1, usize::from(byte(b, 0) & 7))),
    );
    fold(
        acc,
        u64::from(u32::from_le_bytes(
            boot_config::tag_bytes(word(b, 1) as u32),
        )),
    );
    let name = head(b, usize::from(byte(b, 5) & 15));
    fold(acc, u64::from(boot_config::is_asset_name(name)));
    match boot_config::decode(b) {
        Ok(cfg) => {
            fold(
                acc,
                BootConfig::total_len(&cfg) as u64 + u64::from(BootConfig::checksum(&cfg)),
            );
            some(acc, BootConfig::hardware(&cfg));
            some(acc, BootConfig::policy(&cfg));
            if let Some(w) = BootConfig::workloads(&cfg) {
                fold(acc, u64::from(Workloads::count(&w)));
                for r in Workloads::iter(&w) {
                    fold(acc, r.blob.len() as u64 + r.endpoints.len() as u64);
                }
            }
            let pools = [BootConfig::envelope(&cfg), BootConfig::demand(&cfg)];
            for entries in pools.into_iter().flatten() {
                fold(
                    acc,
                    PoolEntries::len(&entries) as u64 + u64::from(PoolEntries::is_empty(&entries)),
                );
                for e in PoolEntries::iter(&entries) {
                    fold(acc, u64::from(e.n) + u64::from(e.pool));
                }
            }
            if let Some(a) = BootConfig::assets(&cfg) {
                fold(
                    acc,
                    Assets::len(&a) as u64 + u64::from(Assets::is_empty(&a)),
                );
                for f in Assets::iter(&a) {
                    fold(acc, (f.name.len() + f.path.len()) as u64);
                }
                some(acc, Assets::file(&a, name));
            }
            let g = BootConfig::graph(&cfg);
            fold(
                acc,
                u64::from(Graph::domain_count(g)) + Graph::params_bytes(g) as u64,
            );
            for d in Graph::domains(g) {
                fold(acc, u64::from(d.tick_us));
            }
            let composed = Graph::composed(g);
            fold(
                acc,
                u64::from(graph::ComposedGraph::module_count(&composed)),
            );
        }
        Err(e) => {
            let (x, y) = DecodeError::detail(&e);
            fold(
                acc,
                u64::from(x) + y as u64 + DecodeError::kind(&e).len() as u64,
            );
        }
    }
}

fn owners(acc: &mut u32, b: &[u8], out: &mut [u8]) {
    use c::owner_plan::{self, Plan, PlanError};
    let sha = |bytes: &[u8]| [byte(bytes, 0); 32];
    match owner_plan::decode(b, usize::from(byte(b, 0)), sha) {
        Ok(p) => {
            fold(acc, Plan::assignments(&p).len() as u64);
            fold(acc, Plan::revocations(&p).len() as u64);
            fold(acc, Plan::grants(&p).count() as u64);
            let need = Plan::owner_grants(&p, word(b, 1) as u16, word(b, 3) as u32, out);
            fold(acc, need as u64);
        }
        Err(e) => fold(acc, PlanError::kind(&e).len() as u64),
    }
}

fn telemetry(acc: &mut u32, b: &[u8]) {
    use c::observability::Severity;
    let severity = if byte(b, 0) & 1 == 0 {
        Severity::Info
    } else {
        Severity::Debug
    };
    fold(acc, u64::from(Severity::number(black_box(severity))));
}

fn tables(acc: &mut u32, b: &[u8]) {
    use c::channel_table::{self, Entry};
    let mut entries = [Entry::EMPTY; 4];
    let text = b.get(..usize::from(byte(b, 0) & 127)).unwrap_or(&[]);
    match channel_table::parse_into(text, word(b, 8) as u32, &mut entries) {
        Ok(n) => {
            for e in entries.iter().take(n) {
                fold(
                    acc,
                    Entry::content_type(e).len() as u64 + Entry::header_len(e) as u64,
                );
                fold(acc, Entry::record_len(e, b));
            }
        }
        Err(e) => fold(acc, e as u64),
    }
    some(acc, channel_table::parse_len_framing(text));
    some(acc, Entry::mailbox(text, word(b, 16) as u32));
    fold(acc, u64::from(channel_table::content_type_ok(text)));
}

fn lanes(acc: &mut u32, b: &[u8], out: &mut [u8]) {
    use host_lane::call::{self, CallHead, Caller, Span};
    use host_lane::link::{self, Filled, Free, OwnerFact, Peer, Picture, Refused};
    use host_lane::metrics::{self, Reading};
    use host_lane::note::{self, Note};
    use host_lane::ring;
    use host_lane::spawner::{Exited, Signal, Spawned};
    use host_lane::{ItemMsg, LaneMsg, OwnerEvent};
    let span = match byte(b, 0) & 3 {
        0 => Span::None,
        1 => Span::In,
        2 => Span::Out,
        _ => Span::InOut,
    };
    fold(
        acc,
        u64::from(call::moves_in(span)) + u64::from(call::moves_out(span)),
    );
    let caller = Caller {
        slot: word(b, 1) as u16,
        generation: word(b, 3) as u32,
        owner_uid: bytes(b, 8),
        authority_uid: bytes(b, 24),
    };
    fold(acc, u64::from(Caller::acts_for_node(&caller)));
    some(acc, CallHead::parse(b, span));
    some(acc, call::parse_answer(b));
    let peer = Peer { at: byte(b, 40) };
    some(acc, Peer::parse(&Peer::encode(&peer)));
    some(acc, Peer::parse(head(b, Peer::LEN)));
    let picture = Picture {
        slot: byte(b, 40),
        width: word(b, 41) as u32,
        height: word(b, 43) as u32,
        format: word(b, 45) as u32,
        bytes: word(b, 47),
        device: bytes(b, 47),
        driver: bytes(b, 63),
    };
    some(acc, Picture::parse(&Picture::encode(&picture)));
    some(acc, Picture::parse(head(b, Picture::LEN)));
    let filled = Filled {
        slot: byte(b, 40),
        lease: word(b, 41),
    };
    some(acc, Filled::parse(&Filled::encode(&filled)));
    some(acc, Filled::parse(head(b, Filled::LEN)));
    let free = Free { slot: byte(b, 40) };
    some(acc, Free::parse(&Free::encode(&free)));
    some(acc, Free::parse(head(b, Free::LEN)));
    let refused = Refused {
        slot: byte(b, 40),
        why: byte(b, 41),
    };
    some(acc, Refused::parse(&Refused::encode(&refused)));
    some(acc, Refused::parse(head(b, Refused::LEN)));
    let fact = OwnerFact {
        slot: word(b, 41) as u16,
        generation: word(b, 43) as u32,
        owner_uid: bytes(b, 47),
        process: word(b, 63) as u32,
    };
    some(acc, OwnerFact::parse(&OwnerFact::encode(&fact)));
    some(acc, OwnerFact::parse(head(b, OwnerFact::LEN)));
    let gone = link::owner_gone(fact.slot, fact.generation);
    some(acc, link::parse_owner_gone(&gone));
    let event = OwnerEvent {
        slot: fact.slot,
        generation: fact.generation,
        event: byte(b, 67),
        rc: word(b, 68) as i32,
    };
    some(acc, OwnerEvent::parse(&OwnerEvent::encode(&event)));
    let lane = LaneMsg {
        op: byte(b, 72),
        key: byte(b, 73),
        owner_slot: fact.slot,
        owner_generation: fact.generation,
        max_record: word(b, 74) as u32,
    };
    some(acc, LaneMsg::parse(&LaneMsg::encode(&lane)));
    let kind = byte(b, 78);
    let released = host_lane::slot_gen(kind, fact.slot, fact.generation);
    some(acc, host_lane::parse_slot_gen(kind, &released));
    let item = ItemMsg {
        key: lane.key,
        item: word(b, 113),
    };
    some(acc, ItemMsg::parse(kind, &ItemMsg::encode(&item, kind)));
    some(acc, ItemMsg::parse(kind, head(b, ItemMsg::LEN)));
    let stated = Note {
        item: item.item,
        taken: word(b, 121),
        owed: head(b, usize::from(byte(b, 129) & 63)),
        kept: head(b, usize::from(byte(b, 130) & 63)),
    };
    let mut noted = [0u8; note::MAX];
    if let Some(n) = Note::encode(&stated, &mut noted) {
        some(acc, Note::parse(head(&noted, n)));
    }
    if let Some(n) = Note::parse(b) {
        fold(acc, n.item + n.taken + u64::from(Note::is_drop(&n)));
    }
    let max_record = word(b, 79) as u16 as u32;
    let want = usize::from(word(b, 83) as u16);
    fold(
        acc,
        (ring::footprint(want) + ring::capacity_for(max_record)) as u64,
    );
    fold(
        acc,
        ring::capacity_with(max_record, want) as u64
            + u64::from(ring::capacity_ok(max_record, want))
            + ring::capacity_noted(max_record) as u64,
    );
    let spawned = Spawned {
        request: word(b, 85) as u32,
        child: word(b, 89) as u32,
        process: word(b, 93) as u32,
    };
    some(acc, Spawned::parse(&Spawned::encode(&spawned)));
    let exited = Exited {
        child: spawned.child,
        status: word(b, 97) as i32,
    };
    some(acc, Exited::parse(&Exited::encode(&exited)));
    let signal = Signal {
        child: spawned.child,
        signal: byte(b, 101),
    };
    some(acc, Signal::parse(&Signal::encode(&signal)));
    let readings = [Reading {
        id: word(b, 102) as u16,
        kind: byte(b, 104),
        value: word(b, 105),
    }];
    some(acc, metrics::encode(&readings, out));
    if let Some(answer) = metrics::parse(b) {
        for r in answer {
            fold(acc, r.value + u64::from(r.id) + u64::from(r.kind));
        }
    }
}

fn facts(acc: &mut u32, b: &[u8]) {
    use c::node_facts::{bound_endpoints, owner_facts, Writer};
    let writer = Writer {
        writer: word(b, 0) as u32,
        writer_start: word(b, 4),
    };
    let mut hdr = [0u8; bound_endpoints::HEAD_LEN];
    Writer::write_head(&writer, owner_facts::MAGIC, &mut hdr);
    some(acc, Writer::read_head(owner_facts::MAGIC, &hdr));
    some(acc, Writer::read_head(bytes(b, 12), b));
    let record = bound_endpoints::Record {
        owner_slot: word(b, 16) as u16,
        owner_generation: word(b, 18) as u32,
        protocol: byte(b, 22),
        port: word(b, 23) as u16,
    };
    let mut slot = [0u8; bound_endpoints::RECORD_LEN];
    bound_endpoints::Record::write(&record, &mut slot);
    some(acc, bound_endpoints::Record::read(&slot));
    some(acc, bound_endpoints::Record::read(b));
    bound_endpoints::write_head(&mut hdr, writer, word(b, 30) as u16);
    some(acc, bound_endpoints::read_head(&hdr));
    some(acc, bound_endpoints::read_head(b));
}

/// The node's operating-state policy: its names, the built-in policy and a
/// decoded one.
fn policies(acc: &mut u32, b: &[u8]) {
    use c::policy::{
        self, InputActive, OperatingState, Policy, Presence, Reason, Trigger, Visibility,
    };
    let n = usize::from(byte(b, 0) & 7);
    if let Some(v) = Visibility::from_u8(byte(b, 1) & 3) {
        fold(
            acc,
            u64::from(Visibility::seen(v)) + Visibility::name(v).len() as u64,
        );
    }
    if let Some(r) = Reason::from_u8(byte(b, 2) & 7) {
        fold(
            acc,
            Reason::name(r).len() as u64 + u64::from(policy::builtin_runs_in(r)),
        );
    }
    some(acc, Reason::from_name(text(b, 3, n)));
    if let Some(t) = Trigger::from_u8(byte(b, 4) & 15) {
        fold(acc, Trigger::name(t).len() as u64);
    }
    some(acc, Trigger::from_name(text(b, 5, n)));
    some(acc, Presence::from_name(text(b, 6, n)));
    some(acc, InputActive::from_name(text(b, 7, n)));
    let (states, transitions) = policy::builtin();
    fold(
        acc,
        u64::from(OperatingState::background(&states[1])) + u64::from(transitions[0].to),
    );
    if let Ok(p) = policy::decode(b) {
        fold(
            acc,
            Policy::as_bytes(&p).len() as u64
                + u64::from(Policy::state_count(&p))
                + u64::from(Policy::module_count(&p)),
        );
        some(acc, Policy::state(&p, 0));
        some(acc, Policy::transition(&p, 0));
        some(acc, Policy::next(&p, 0, Trigger::Hidden));
        fold(acc, u64::from(Policy::module(&p, 0).runs_in));
        fold(acc, u64::from(Policy::runs(&p, 0, 0, word(b, 8) as u16)));
    }
}

/// A module record's wake sources, the pool's zones and the grant written
/// into a boot config.
fn residency(acc: &mut u32, b: &[u8], out: &mut [u8]) {
    use c::boot_config;
    use c::power::Islands;
    use graph::{WakeSource, WakeSources};
    use plan::{PoolZone, ZoneDemand};
    let list = [WakeSource {
        class_hash: word(b, 0) as u32 | 1,
        latency_us: word(b, 4) as u32,
    }];
    if let Ok(w) = WakeSources::from_slice(&list) {
        fold(
            acc,
            WakeSources::as_slice(&w).len() as u64 + WakeSources::wire_len(&w) as u64,
        );
        some(acc, WakeSources::of(&w, word(b, 0) as u32 | 1));
    }
    let retained = PoolZone {
        island: 0,
        base: word(b, 8) >> 40,
        len: word(b, 16) >> 48,
    };
    let cold = PoolZone {
        island: 1,
        base: retained.base + retained.len,
        len: word(b, 24) >> 48,
    };
    let memory = [c::power::Memory {
        island: 0,
        base: retained.base,
        len: retained.len,
    }];
    ok(acc, plan::check_zones(&memory, &retained, &cold));
    let demand = ZoneDemand {
        retained: word(b, 32) >> 50,
        cold: word(b, 40) >> 50,
        every_group_cold: byte(b, 0) & 1 != 0,
    };
    ok(acc, plan::carve_zones(&retained, &cold, &demand));
    fold(acc, plan::layout_of(Islands(word(b, 48)), &cold) as u64);
    ok(acc, boot_config::set_retain(out, Islands(word(b, 48))));
}

fn probe(s: &mut State) {
    let input = black_box(&s.input[..]);
    let out = black_box(&mut s.out[..]);
    let mut acc = 0u32;
    sizes(&mut acc, input);
    cores(&mut acc, input);
    checks(&mut acc, input);
    power(&mut acc, input);
    params(&mut acc, input, out);
    graphs(&mut acc, input, out);
    binds(&mut acc, input, out);
    plans(&mut acc, input);
    regions(&mut acc, input);
    boot(&mut acc, input);
    configs(&mut acc, input);
    owners(&mut acc, input, out);
    telemetry(&mut acc, input);
    tables(&mut acc, input);
    lanes(&mut acc, input, out);
    facts(&mut acc, input);
    policies(&mut acc, input);
    residency(&mut acc, input, out);
    s.acc = black_box(acc);
}

fluxor_rt::module_facts! { state: State }

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes, `syscalls` the kernel's syscall table, and `params`
/// the config TLV blob of `params_len` bytes (may be null when it is empty).
#[no_mangle]
#[link_section = ".text.module_new"]
pub unsafe extern "C" fn module_new(
    _in_chan: i32,
    _out_chan: i32,
    _ctrl_chan: i32,
    _params: *const u8,
    _params_len: usize,
    state: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    if state.is_null() || syscalls.is_null() {
        return abi::answer::INVALID;
    }
    if state_size < core::mem::size_of::<State>() {
        return abi::answer::NO_MEMORY;
    }
    unsafe {
        core::ptr::write_bytes(state, 0, core::mem::size_of::<State>());
        let s = &mut *(state as *mut State);
        s.syscalls = syscalls as *const SyscallTable;
    }
    0
}

#[no_mangle]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    if state.is_null() {
        return StepReturn::error(abi::answer::FAILED);
    }
    // SAFETY: the loader hands back the block `module_new` initialised.
    let s = unsafe { &mut *(state as *mut State) };
    probe(s);
    // One pass over the surface is the whole proof.
    StepReturn::Done
}

fluxor_rt::wasm_entry!();
