use super::{p_u16, p_u8, GuardState, MAX_TABLE};

fluxor_rt::define_params! {
    GuardState;

    1, rate_table_size, u8, MAX_TABLE as u32
        => |s, d, len| {
            let v = p_u8(d, len, 0, MAX_TABLE as u8);
            // 0 disables rate limiting (`admit_syn` short-circuits).
            s.rate_table_size = if v as usize > MAX_TABLE { MAX_TABLE as u8 } else { v };
        };

    2, rate_limit_per_ip, u8, 16
        => |s, d, len| { s.rate_limit_per_ip = p_u8(d, len, 0, 16); };

    3, rate_window_ms, u16, 1000
        => |s, d, len| {
            let v = p_u16(d, len, 0, 1000);
            s.rate_window_ms = if v == 0 { 1 } else { v };
        };

    // SYNs admitted per window across every source; 0 derives
    // `rate_table_size × rate_limit_per_ip`.
    4, rate_limit_total, u16, 0
        => |s, d, len| { s.rate_limit_total = p_u16(d, len, 0, 0); };
}
