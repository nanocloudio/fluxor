//! `fluxor rig monitor` — host-side telemetry viewer.
//!
//! Parses the newline-framed `MON_FAULT` / `MON_HIST` / `MON_STATE` text
//! protocol (see `docs/architecture/monitor-protocol.md`) and renders a
//! periodically-refreshed per-module dashboard.
//!
//! The serial device is opened as a plain file; baud rate and line
//! settings are left to the caller (the host's own serial tooling). Keeping the tool free of a
//! `serialport` dependency matters for cross-host portability of the
//! config toolchain.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::time::{Duration, Instant};

use crate::error::{Error, Result};

// Fault type codes: the ABI's, which the kernel's step guard uses.
use fluxor_abi::contracts::workload::owners::{
    FAULT_DRAIN_TIMEOUT, FAULT_MPU, FAULT_NONE, FAULT_PANIC, FAULT_STEP_ERROR, FAULT_STRANDED,
    FAULT_TIMEOUT,
};

fn wake_str(w: u32) -> &'static str {
    use fluxor_abi::internal::monitor::module_state_wake::{CADENCE, EVERY_PASS};
    if w & u32::from(EVERY_PASS) != 0 {
        "every"
    } else if w & u32::from(CADENCE) != 0 {
        "cadence"
    } else {
        "wakes"
    }
}

fn fault_kind_str(k: u8) -> &'static str {
    match k {
        FAULT_NONE => "-",
        FAULT_TIMEOUT => "timeout",
        FAULT_STEP_ERROR => "step_err",
        FAULT_MPU => "mpu",
        FAULT_PANIC => "panic",
        FAULT_DRAIN_TIMEOUT => "drain",
        FAULT_STRANDED => "stranded",
        _ => "?",
    }
}

#[derive(Default, Clone)]
struct ModuleRow {
    name: String,
    state: String,
    /// Consecutive ticks the readiness gate has blocked this module.
    /// Zero after any successful step, so a climbing value is a dead
    /// upstream edge — the field that says why a module is not running.
    inactive: u32,
    /// How the module is stepped besides its wakes: `every_pass` (1),
    /// a static cadence (2), neither (0).
    wake: u32,
    fault_count: u32,
    restart_count: u32,
    last_fault_kind: u8,
    hist: [u32; 8],
}

fn parse_kv(line: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for tok in line.split_whitespace().skip(1) {
        if let Some((k, v)) = tok.split_once('=') {
            map.insert(k.to_string(), v.to_string());
        }
    }
    map
}

fn apply_line(rows: &mut BTreeMap<u16, ModuleRow>, line: &str) {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return;
    }
    let tag = trimmed.split_whitespace().next().unwrap_or("");
    let kv = parse_kv(trimmed);
    let module_idx = match kv.get("mod").and_then(|s| s.parse::<u16>().ok()) {
        Some(i) => i,
        None => return,
    };
    let row = rows.entry(module_idx).or_default();
    match tag {
        "MON_STATE" => {
            if let Some(n) = kv.get("name") {
                row.name = n.clone();
            }
            if let Some(s) = kv.get("state") {
                row.state = s.clone();
            }
            if let Some(v) = kv.get("inactive").and_then(|s| s.parse::<u32>().ok()) {
                row.inactive = v;
            }
            if let Some(v) = kv.get("wake").and_then(|s| s.parse::<u32>().ok()) {
                row.wake = v;
            }
        }
        "MON_FAULT" => {
            if let Some(v) = kv.get("kind").and_then(|s| s.parse::<u8>().ok()) {
                row.last_fault_kind = v;
            }
            if let Some(v) = kv.get("fault_count").and_then(|s| s.parse::<u32>().ok()) {
                row.fault_count = v;
            }
            if let Some(v) = kv.get("restart_count").and_then(|s| s.parse::<u32>().ok()) {
                row.restart_count = v;
            }
        }
        "MON_HIST" => {
            for i in 0..8 {
                let key = format!("b{i}");
                if let Some(v) = kv.get(&key).and_then(|s| s.parse::<u32>().ok()) {
                    row.hist[i] = v;
                }
            }
        }
        _ => {}
    }
}

fn render(rows: &BTreeMap<u16, ModuleRow>) {
    // Clear screen (ANSI) and move cursor to top-left.
    print!("\x1b[2J\x1b[H");
    println!("fluxor rig monitor  —  {} modules", rows.len());
    println!();
    println!(
        "{:>3}  {:<16} {:<10} {:>8} {:>6} {:>6} {:>7} {:<9}   step-time buckets (us)",
        "idx", "name", "state", "inactive", "wake", "faults", "restart", "last-kind"
    );
    println!("     buckets: <2 <4 <8 <16 <32 <64 <256 >=256");
    for (idx, row) in rows.iter() {
        println!(
            "{:>3}  {:<16} {:<10} {:>8} {:>6} {:>6} {:>7} {:<9}   {} {} {} {} {} {} {} {}",
            idx,
            truncate(&row.name, 16),
            row.state,
            row.inactive,
            wake_str(row.wake),
            row.fault_count,
            row.restart_count,
            fault_kind_str(row.last_fault_kind),
            row.hist[0],
            row.hist[1],
            row.hist[2],
            row.hist[3],
            row.hist[4],
            row.hist[5],
            row.hist[6],
            row.hist[7],
        );
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        format!("{}…", &s[..max.saturating_sub(1)])
    }
}

/// Dispatcher — choose transport based on whether --net was set.
pub fn cmd_monitor_dispatch(
    port: &str,
    baud: u32,
    refresh_ms: u64,
    net: Option<&str>,
) -> Result<()> {
    match net {
        Some(bind) => cmd_monitor_udp(bind, refresh_ms),
        None => cmd_monitor(port, baud, refresh_ms),
    }
}

pub fn cmd_monitor(port: &str, _baud: u32, refresh_ms: u64) -> Result<()> {
    eprintln!(
        "fluxor rig monitor: opening {port} (configure baud externally, e.g. \
         `stty -F {port} 115200 raw -echo`)"
    );
    let file = std::fs::File::open(port)
        .map_err(|e| Error::Config(format!("failed to open {port}: {e}")))?;
    let mut reader = BufReader::new(file);
    let mut rows: BTreeMap<u16, ModuleRow> = BTreeMap::new();
    let mut last_render = Instant::now();
    let refresh = Duration::from_millis(refresh_ms);
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => apply_line(&mut rows, &line),
            Err(e) => return Err(Error::Config(format!("read error: {e}"))),
        }
        if last_render.elapsed() >= refresh {
            render(&rows);
            last_render = Instant::now();
        }
    }
    Ok(())
}

/// Receive buffer a UDP log listener asks for.
#[cfg(unix)]
const RECV_BUFFER_BYTES: libc::c_int = 4 << 20;

/// Bind a UDP listener for kernel-side `log_net` datagrams.
///
/// `bind_spec` accepts either a `host:port` string or a leading-colon
/// `:port` shorthand (binds `0.0.0.0:<port>`). `read_timeout` is
/// applied so the caller's loop wakes periodically for cooperative
/// idle work (rendering a dashboard, polling for shutdown, etc.); pass
/// `None` to block indefinitely on `recv_from`.
pub fn bind_udp_listener(
    bind_spec: &str,
    read_timeout: Option<Duration>,
) -> Result<std::net::UdpSocket> {
    use std::net::UdpSocket;
    let normalized = if bind_spec.starts_with(':') {
        format!("0.0.0.0{bind_spec}")
    } else {
        bind_spec.to_string()
    };
    let sock = UdpSocket::bind(&normalized)
        .map_err(|e| Error::Config(format!("bind {normalized}: {e}")))?;
    // A device replays its boot log in a burst when its forwarder attaches;
    // a default-sized receive buffer drops the oldest datagrams of it, which
    // are the lines the replay exists for. Ask for room; the host OS caps it.
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let want: libc::c_int = RECV_BUFFER_BYTES;
        // SAFETY: a valid socket descriptor and a c_int option value.
        unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&raw const want).cast(),
                core::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
    if let Some(t) = read_timeout {
        sock.set_read_timeout(Some(t)).ok();
    }
    Ok(sock)
}

/// Consume MON_* lines from UDP netconsole datagrams. Each datagram may
/// carry multiple newline-framed log lines (the device batches them).
pub fn cmd_monitor_udp(bind: &str, refresh_ms: u64) -> Result<()> {
    let sock = bind_udp_listener(bind, Some(Duration::from_millis(refresh_ms)))?;
    eprintln!(
        "fluxor rig monitor: listening on {} (UDP)",
        sock.local_addr()
            .map_or_else(|_| bind.to_string(), |a| a.to_string())
    );

    let mut rows: BTreeMap<u16, ModuleRow> = BTreeMap::new();
    let mut last_render = Instant::now();
    let refresh = Duration::from_millis(refresh_ms);
    let mut buf = [0u8; 4096];
    loop {
        match sock.recv_from(&mut buf) {
            Ok((n, _addr)) => {
                // A single datagram may batch several \r\n-separated lines.
                for line in buf[..n].split(|&b| b == b'\n') {
                    if line.is_empty() {
                        continue;
                    }
                    if let Ok(s) = std::str::from_utf8(line) {
                        apply_line(&mut rows, s.trim_end_matches('\r'));
                    }
                }
            }
            Err(ref e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                // idle tick — fall through to render
            }
            Err(e) => return Err(Error::Config(format!("udp recv: {e}"))),
        }
        if last_render.elapsed() >= refresh {
            render(&rows);
            last_render = Instant::now();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_fault_line() {
        let mut rows: BTreeMap<u16, ModuleRow> = BTreeMap::new();
        apply_line(
            &mut rows,
            "MON_FAULT mod=3 kind=1 fault_count=2 restart_count=1 tick=500",
        );
        let r = &rows[&3];
        assert_eq!(r.last_fault_kind, 1);
        assert_eq!(r.fault_count, 2);
        assert_eq!(r.restart_count, 1);
    }

    /// A module past index 255 is a row like any other: the host profile
    /// holds 1024 modules.
    #[test]
    fn a_module_past_a_byte_is_reported() {
        let mut rows: BTreeMap<u16, ModuleRow> = BTreeMap::new();
        apply_line(
            &mut rows,
            "MON_FAULT mod=700 kind=2 fault_count=1 restart_count=0 tick=9",
        );
        assert_eq!(rows[&700].last_fault_kind, 2);
    }

    #[test]
    fn parse_hist_line() {
        let mut rows: BTreeMap<u16, ModuleRow> = BTreeMap::new();
        apply_line(
            &mut rows,
            "MON_HIST mod=0 b0=10 b1=5 b2=1 b3=0 b4=0 b5=0 b6=0 b7=0",
        );
        assert_eq!(rows[&0].hist, [10, 5, 1, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn parse_state_line() {
        let mut rows: BTreeMap<u16, ModuleRow> = BTreeMap::new();
        apply_line(
            &mut rows,
            "MON_STATE mod=2 name=audio_out state=running ready=1 finished=0 \
             restarts=0 domain=0 wake=2 inactive=7 gen=1",
        );
        assert_eq!(rows[&2].name, "audio_out");
        assert_eq!(rows[&2].state, "running");
        // The field that distinguishes a blocked module from a busy one.
        assert_eq!(rows[&2].inactive, 7);
        assert_eq!(rows[&2].wake, 2);
    }
}
