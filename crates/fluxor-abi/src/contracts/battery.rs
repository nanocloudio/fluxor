// Contract: power.battery — a fuel gauge's report.
//
// Layer: contracts (public, stable).
//
// One report per record, fixed 12 bytes, little-endian:
//
//   [charge_permille: u16] [flags: u8] [0: u8]
//   [rate_mw: i32] [time_to_empty_s: u32]
//
// `charge_permille` is the charge left, 0..=1000. `rate_mw` is the power
// flowing out of the battery (positive, discharging) or into it (negative,
// charging). `time_to_empty_s` is the gauge's own estimate, meaningful only
// with `FLAG_TIME_TO_EMPTY`: a gauge that cannot estimate says so rather
// than reporting a number it made up. A gauge module (capability
// `power.battery`) hands each report to the kernel with `POWER_BATTERY`; the
// node's operating-state policy reads it (docs/architecture/power.md §13).

/// Total record size in bytes.
pub const REPORT_SIZE: usize = 12;

pub const OFF_CHARGE_PERMILLE: usize = 0;
pub const OFF_FLAGS: usize = 2;
pub const OFF_RATE_MW: usize = 4;
pub const OFF_TIME_TO_EMPTY_S: usize = 8;

/// The node runs from external power (a charger, a dock, mains).
pub const FLAG_EXTERNAL_POWER: u8 = 0x01;
/// `time_to_empty_s` is the gauge's estimate.
pub const FLAG_TIME_TO_EMPTY: u8 = 0x02;
/// Every flag this format defines.
pub const FLAGS_KNOWN: u8 = FLAG_EXTERNAL_POWER | FLAG_TIME_TO_EMPTY;

/// The most charge there is, per mille.
pub const FULL_PERMILLE: u16 = 1000;

/// A gauge's report.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub charge_permille: u16,
    /// Out of the battery, mW: negative while it charges.
    pub rate_mw: i32,
    pub on_external_power: bool,
    /// Seconds to empty at the present rate, where the gauge estimates it.
    pub time_to_empty_s: Option<u32>,
}

/// The record's bytes.
#[must_use]
pub const fn encode(r: &Report) -> [u8; REPORT_SIZE] {
    let mut b = [0u8; REPORT_SIZE];
    let c = r.charge_permille.to_le_bytes();
    b[OFF_CHARGE_PERMILLE] = c[0];
    b[OFF_CHARGE_PERMILLE + 1] = c[1];
    let mut flags = 0;
    if r.on_external_power {
        flags |= FLAG_EXTERNAL_POWER;
    }
    let tte = match r.time_to_empty_s {
        Some(s) => {
            flags |= FLAG_TIME_TO_EMPTY;
            s
        }
        None => 0,
    };
    b[OFF_FLAGS] = flags;
    let rate = r.rate_mw.to_le_bytes();
    let t = tte.to_le_bytes();
    let mut i = 0;
    while i < 4 {
        b[OFF_RATE_MW + i] = rate[i];
        b[OFF_TIME_TO_EMPTY_S + i] = t[i];
        i += 1;
    }
    b
}

/// The report `b` holds; none for a record of another length, a charge
/// past full, an unknown flag, a set reserved byte, or a time to empty the
/// gauge did not flag.
#[must_use]
pub fn decode(b: &[u8]) -> Option<Report> {
    if b.len() != REPORT_SIZE {
        return None;
    }
    let charge_permille = u16::from_le_bytes([b[0], b[1]]);
    let flags = b[OFF_FLAGS];
    if charge_permille > FULL_PERMILLE || flags & !FLAGS_KNOWN != 0 || b[3] != 0 {
        return None;
    }
    let rate_mw = i32::from_le_bytes([b[4], b[5], b[6], b[7]]);
    let tte = u32::from_le_bytes([b[8], b[9], b[10], b[11]]);
    if flags & FLAG_TIME_TO_EMPTY == 0 && tte != 0 {
        return None;
    }
    Some(Report {
        charge_permille,
        rate_mw,
        on_external_power: flags & FLAG_EXTERNAL_POWER != 0,
        time_to_empty_s: (flags & FLAG_TIME_TO_EMPTY != 0).then_some(tte),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_report_round_trips() {
        for r in [
            Report {
                charge_permille: 420,
                rate_mw: 3_500,
                on_external_power: false,
                time_to_empty_s: Some(7_200),
            },
            Report {
                charge_permille: FULL_PERMILLE,
                rate_mw: -12_000,
                on_external_power: true,
                time_to_empty_s: None,
            },
        ] {
            assert_eq!(decode(&encode(&r)), Some(r));
        }
    }

    #[test]
    fn a_malformed_report_is_refused() {
        let good = encode(&Report {
            charge_permille: 500,
            ..Report::default()
        });
        assert!(decode(&good[..REPORT_SIZE - 1]).is_none());
        let mut b = good;
        b[0..2].copy_from_slice(&1001u16.to_le_bytes());
        assert!(decode(&b).is_none(), "past full");
        let mut b = good;
        b[OFF_FLAGS] = 0x80;
        assert!(decode(&b).is_none(), "unknown flag");
        let mut b = good;
        b[3] = 1;
        assert!(decode(&b).is_none(), "reserved byte");
        let mut b = good;
        b[OFF_TIME_TO_EMPTY_S] = 1;
        assert!(
            decode(&b).is_none(),
            "a time to empty the gauge did not flag"
        );
    }
}
