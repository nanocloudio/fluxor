//! A kernel pool split into a retained zone and a cold zone: the carve that
//! places a graph's data, and the `retain` the boot config carries for it.

use fluxor_contracts::boot_config::{self, BootConfigSpec};
use fluxor_contracts::graph::plan::{
    carve_zones, check_zones, layout_of, PoolZone, ZoneDemand, ZoneError, ZoneLayout, ZoneOver,
};
use fluxor_contracts::graph::{GraphSpec, ModuleRecord};
use fluxor_contracts::power::{Islands, Memory};

const SRAM0: u8 = 14;
const SRAM1: u8 = 15;
const KIB: u64 = 1024;

const MEMORY: [Memory; 2] = [
    Memory {
        island: SRAM0,
        base: 0x2000_0000,
        len: 256 * KIB,
    },
    Memory {
        island: SRAM1,
        base: 0x2004_0000,
        len: 264 * KIB,
    },
];
const RETAINED: PoolZone = PoolZone {
    island: SRAM0,
    base: 0x2004_0000 - 88 * KIB,
    len: 88 * KIB,
};
const COLD: PoolZone = PoolZone {
    island: SRAM1,
    base: 0x2004_0000,
    len: 264 * KIB,
};

fn demand(retained: u64, cold: u64) -> ZoneDemand {
    ZoneDemand {
        retained,
        cold,
        every_group_cold: false,
    }
}

#[test]
fn the_zones_are_adjacent_ranges_of_two_islands() {
    assert_eq!(check_zones(&MEMORY, &RETAINED, &COLD), Ok(()));
    let gap = PoolZone {
        base: COLD.base + 4,
        ..COLD
    };
    assert_eq!(
        check_zones(&MEMORY, &RETAINED, &gap),
        Err(ZoneError::NotAdjacent)
    );
    let same = PoolZone {
        island: SRAM0,
        ..COLD
    };
    assert_eq!(
        check_zones(&MEMORY, &RETAINED, &same),
        Err(ZoneError::OneIsland)
    );
    let past = PoolZone {
        len: 300 * KIB,
        ..COLD
    };
    assert_eq!(
        check_zones(&MEMORY, &RETAINED, &past),
        Err(ZoneError::OutsideIsland(1))
    );
}

#[test]
fn a_graph_that_fits_the_retained_zone_retains_its_island_alone() {
    let c = carve_zones(&RETAINED, &COLD, &demand(40 * KIB, 100 * KIB)).unwrap();
    assert_eq!(c.layout, ZoneLayout::Split);
    assert_eq!(c.retain, Islands::one(SRAM0.into()));
    assert_eq!(layout_of(c.retain, &COLD), ZoneLayout::Split);
}

#[test]
fn a_graph_too_big_for_the_retained_zone_retains_both_islands() {
    let c = carve_zones(&RETAINED, &COLD, &demand(88 * KIB + 1, 0)).unwrap();
    assert_eq!(c.layout, ZoneLayout::Whole);
    assert_eq!(
        c.retain,
        Islands::one(SRAM0.into()).union(Islands::one(SRAM1.into()))
    );
    assert_eq!(layout_of(c.retain, &COLD), ZoneLayout::Whole);
    // Cold data past the cold zone lays the pool whole as well.
    let c = carve_zones(&RETAINED, &COLD, &demand(KIB, 264 * KIB + 1)).unwrap();
    assert_eq!(c.layout, ZoneLayout::Whole);
}

#[test]
fn a_graph_whose_every_group_is_cold_retains_nothing() {
    let d = ZoneDemand {
        every_group_cold: true,
        ..demand(10 * KIB, 10 * KIB)
    };
    let c = carve_zones(&RETAINED, &COLD, &d).unwrap();
    assert_eq!(c.retain, Islands::NONE);
    assert_eq!(layout_of(c.retain, &COLD), ZoneLayout::Whole);
}

#[test]
fn a_plan_past_the_pool_is_refused() {
    assert_eq!(
        carve_zones(&RETAINED, &COLD, &demand(300 * KIB, 60 * KIB)),
        Err(ZoneOver {
            need: 360 * KIB,
            room: 352 * KIB
        })
    );
}

#[test]
fn the_boot_config_carries_retain_and_the_build_rewrites_it() {
    let records = [ModuleRecord::default()];
    let spec = BootConfigSpec {
        retain: Islands::ALL,
        graph: GraphSpec {
            order: &[0],
            modules: &records,
            ..GraphSpec::default()
        },
        ..BootConfigSpec::default()
    };
    let mut blob = boot_config::encode(&spec).unwrap();
    assert_eq!(
        boot_config::decode(&blob).unwrap().graph().retain,
        Islands::ALL
    );
    let keep = Islands::one(SRAM0.into());
    boot_config::set_retain(&mut blob, keep).unwrap();
    let cfg = boot_config::decode(&blob).expect("the checksum is written again");
    assert_eq!(cfg.graph().retain, keep);
    assert_eq!(cfg.graph().composed().module_count(), 1);
}
