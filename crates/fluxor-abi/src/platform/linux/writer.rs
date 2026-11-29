// Platform: how a Linux node names the writer of a node fact file
// (`fluxor_contracts::node_facts`'s writer head).
//
// Layer: platform/linux (host-specific, unstable). The writer is the
// process's pid, and its start stamp is its start time in clock ticks since
// boot, field 22 of `/proc/<pid>/stat`: a pid the host reuses has another
// start time, so a reader that finds the pid alive at the stamp knows the
// writer still runs. A reader on a host without `/proc` cannot ask and takes
// the file as written.

/// Where the host states `pid`'s start: `STAT_DIR` + pid + `STAT_FILE`.
pub const STAT_DIR: &str = "/proc/";
/// See [`STAT_DIR`].
pub const STAT_FILE: &str = "/stat";

/// The start stamp in the text of `/proc/<pid>/stat`, parsed from after the
/// LAST `)` so a command name holding spaces or parens cannot shift the
/// fields. `None` for a zombie (state `Z`: it has exited, and what it wrote
/// is history) or text that is not a stat line.
pub fn start_from_stat(stat: &str) -> Option<u64> {
    let bytes = stat.as_bytes();
    let mut close = None;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b')' {
            close = Some(i);
        }
    }
    let tail = &bytes[close? + 1..];
    // The fields are separated by single spaces; `state` is field 3 and
    // `starttime` field 22.
    let mut fields = tail
        .split(|&b| b == b' ' || b == b'\n')
        .filter(|f| !f.is_empty());
    if fields.next()? == b"Z" {
        return None;
    }
    let digits = fields.nth(18)?;
    if digits.is_empty() || digits.len() > 20 {
        return None;
    }
    let mut n: u64 = 0;
    for &d in digits {
        if !d.is_ascii_digit() {
            return None;
        }
        n = n.checked_mul(10)?.checked_add(u64::from(d - b'0'))?;
    }
    Some(n)
}
