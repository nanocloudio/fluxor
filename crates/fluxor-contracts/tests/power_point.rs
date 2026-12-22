//! Operating points: the target's list and the point a window's load asks
//! for (`fluxor_contracts::power::point`).

use fluxor_contracts::power::point::{
    choose, validate, ClockNeed, Demand, Duty, Point, PointError, DEFAULT_HEADROOM_PERMILLE,
    MAX_POINTS,
};
use fluxor_contracts::power::{Islands, Provenance};

const fn point(mhz: u32, run_ua: Option<u32>) -> Point {
    Point {
        clock_hz: mhz * 1_000_000,
        supply_mv: None,
        switch_us: 100,
        disturbs: Islands::NONE,
        run_ua,
        provenance: Provenance::Estimate,
    }
}

/// 150, 75, 48, 24 MHz: current roughly linear in the clock above a floor.
const POINTS: [Point; 4] = [
    point(150, Some(11_000)),
    point(75, Some(6_000)),
    point(48, Some(4_200)),
    point(24, Some(2_600)),
];

fn demand(duties: &[Duty]) -> Demand<'_> {
    Demand {
        need: ClockNeed::NONE,
        duties,
        missed: false,
        carried_burst: false,
        idle_ua: Some(1_000),
        headroom_permille: DEFAULT_HEADROOM_PERMILLE,
    }
}

const fn duty(busy_us: u64, window_us: u64) -> Duty {
    Duty { busy_us, window_us }
}

#[test]
fn points_are_listed_fastest_first() {
    assert_eq!(validate(&POINTS), Ok(()));
    assert_eq!(validate(&[]), Ok(()));
    assert_eq!(
        validate(&[point(75, None), point(150, None)]),
        Err(PointError::NotDescending { index: 1 })
    );
    assert_eq!(
        validate(&[point(75, None), point(75, None)]),
        Err(PointError::NotDescending { index: 1 })
    );
    assert_eq!(
        validate(&[point(0, None)]),
        Err(PointError::NoClock { index: 0 })
    );
    let many = [point(150, None); MAX_POINTS + 1];
    assert_eq!(validate(&many), Err(PointError::TooMany));
}

#[test]
fn a_steady_low_duty_load_runs_slower_where_the_current_facts_say_it_pays() {
    // 2 % of a core at 150 MHz: still 12.5 % at 24 MHz, and cheaper there
    // only if running slower costs less than racing to idle.
    let d = [duty(20_000, 1_000_000)];
    // Idle at 1 mA, in µA × 1000: racing at 150 MHz is 20 × 11 000 + 980 ×
    // 1 000 = 1 200 000; 75 MHz (40 ‰) ties at 1 200 000 and a tie keeps the
    // point; 48 MHz (62 ‰) is 1 198 400; 24 MHz (125 ‰) is 1 200 000. 48 wins.
    assert_eq!(choose(&POINTS, 0, &demand(&d)), 2);
    // With a deep idle (100 µA) racing to idle wins: the point stays.
    let deep = Demand {
        idle_ua: Some(100),
        ..demand(&d)
    };
    assert_eq!(choose(&POINTS, 0, &deep), 0);
    // An audio-like load that never sleeps deep (idle near run current):
    // the slowest point under headroom.
    let shallow = Demand {
        idle_ua: Some(9_000),
        ..demand(&d)
    };
    assert_eq!(choose(&POINTS, 0, &shallow), 3);
}

#[test]
fn a_point_without_current_facts_is_never_chosen() {
    let unknown = [point(150, Some(11_000)), point(48, None)];
    let d = [duty(10_000, 1_000_000)];
    let shallow = Demand {
        idle_ua: Some(9_000),
        ..demand(&d)
    };
    assert_eq!(choose(&unknown, 0, &shallow), 0);
    let no_idle = Demand {
        idle_ua: None,
        ..demand(&d)
    };
    assert_eq!(choose(&POINTS, 0, &no_idle), 0);
}

#[test]
fn the_headroom_bounds_how_slow_a_point_goes() {
    // 20 % at 150 MHz: 40 % at 75, 62.5 % at 48 (over the half), 125 % at 24.
    let d = [duty(200_000, 1_000_000)];
    let shallow = Demand {
        idle_ua: Some(9_000),
        ..demand(&d)
    };
    assert_eq!(choose(&POINTS, 0, &shallow), 1);
    // The busiest domain decides.
    let two = [duty(10_000, 1_000_000), duty(200_000, 1_000_000)];
    let shallow2 = Demand {
        idle_ua: Some(9_000),
        ..demand(&two)
    };
    assert_eq!(choose(&POINTS, 0, &shallow2), 1);
}

#[test]
fn a_missed_window_or_carried_burst_steps_up_at_once() {
    let d = [duty(10_000, 1_000_000)];
    let missed = Demand {
        missed: true,
        ..demand(&d)
    };
    assert_eq!(choose(&POINTS, 3, &missed), 0);
    let burst = Demand {
        carried_burst: true,
        ..demand(&d)
    };
    assert_eq!(choose(&POINTS, 2, &burst), 0);
}

#[test]
fn a_duty_over_the_headroom_steps_up_to_the_slowest_point_under_it() {
    // At 24 MHz a domain is 60 % busy: 30 % at 48 MHz.
    let d = [duty(600_000, 1_000_000)];
    assert_eq!(choose(&POINTS, 3, &demand(&d)), 2);
    // 95 % at 24 MHz: 47.5 % at 48 MHz, still under.
    let d = [duty(950_000, 1_000_000)];
    assert_eq!(choose(&POINTS, 3, &demand(&d)), 2);
    // Full at 24: exactly the half at 48 MHz, which is under (at most) it.
    let d = [duty(1_000_000, 1_000_000)];
    assert_eq!(choose(&POINTS, 3, &demand(&d)), 2);
}

#[test]
fn clock_holders_bound_the_choice() {
    let d = [duty(10_000, 1_000_000)];
    let shallow = Demand {
        idle_ua: Some(9_000),
        ..demand(&d)
    };
    // A fixed holder keeps whatever point the chip runs at.
    let fixed = Demand {
        need: ClockNeed::FIXED,
        ..shallow
    };
    assert_eq!(choose(&POINTS, 1, &fixed), 1);
    // A minimum of 48 MHz: never 24.
    let min48 = Demand {
        need: ClockNeed::at_least(48_000_000),
        ..shallow
    };
    assert_eq!(choose(&POINTS, 0, &min48), 2);
    // A minimum above the current clock steps up to the slowest point that
    // meets it.
    let min60 = Demand {
        need: ClockNeed::at_least(60_000_000),
        ..shallow
    };
    assert_eq!(choose(&POINTS, 3, &min60), 1);
    assert_eq!(
        ClockNeed::at_least(10).merge(ClockNeed::at_least(20)),
        ClockNeed::at_least(20)
    );
    assert!(ClockNeed::FIXED.merge(ClockNeed::NONE).fixed);
}

#[test]
fn one_point_never_switches() {
    let d = [duty(900_000, 1_000_000)];
    assert_eq!(choose(&POINTS[..1], 0, &demand(&d)), 0);
    assert_eq!(choose(&[], 0, &demand(&d)), 0);
}
