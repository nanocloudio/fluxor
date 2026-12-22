//! The browser idle gate: a node in a browser tab sleeps when it has
//! nothing to do.
//!
//! Each graph under `tests/host/browser_idle/` is built into a wasm bundle,
//! served on a loopback port and loaded in headless Chromium, driven over
//! the DevTools protocol on a pipe. Before the page's own scripts run, the
//! gate installs `counters.js`, which counts the host callbacks the page is
//! woken for (timers, animation frames, channel messages) and reads the
//! kernel's power counters through its `kernel_power_counts` export. Time
//! is the browser's virtual time (`Emulation.setVirtualTimePolicy`), so the
//! counts are the same on a loaded builder as on an idle one: the node is
//! let settle for [`SETTLE_MS`], then counted over [`WINDOW_MS`].
//!
//! The cases and what each must show over the window:
//! - `idle`: one module that steps once and is done; no pass, no host
//!   callback.
//! - `cadence`: one module on a 100 ms cadence; 40 to 51 passes.
//! - `node_graph`: a draw list, the rasteriser and the page's canvas, the
//!   shape of an application that draws its own interface; once its frame is
//!   shown, no pass and no host callback.
//! - `surface_cadence`: the 100 ms cadence beside a canvas, so the graph
//!   has a surface and runs under the built-in foreground and background
//!   policy; seen, 40 to 51 passes, as `cadence`.
//! - `hidden_cadence`: the same graph in a hidden page: nothing in it runs
//!   in the background, so no pass and no host callback.
//! - `reshown_cadence`: the same graph hidden and then seen again: its
//!   cadence resumes, 40 to 51 passes.
//!
//! The counts are structural, never current: a pass the node did not need
//! is a defect whatever it costs.

use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

/// The `fluxor ci` phase.
pub const PHASE: &str = "browser-idle";
/// The graphs and the counter script, from the project root.
pub const DIR: &str = "tests/host/browser_idle";
/// The script installed into each page before its own.
const COUNTERS: &str = "counters.js";
/// Virtual time the node is let settle before it is counted.
pub const SETTLE_MS: u64 = 2_000;
/// Virtual time it is counted over.
pub const WINDOW_MS: u64 = 5_000;
/// Real time a page has to load and its kernel to start.
const BOOT_DEADLINE: Duration = Duration::from_secs(60);
/// Real time one exchange with the browser may take.
const CALL_DEADLINE: Duration = Duration::from_secs(30);
/// Events kept while waiting for an answer: the page's console lines arrive
/// as events too, and only the newest matter.
const HELD_MAX: usize = 256;

/// What a case must show over the window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expect {
    /// No pass and no host callback.
    Quiet,
    /// Passes within the range, host callbacks unbounded.
    Passes { least: u64, most: u64 },
}

/// The page's visibility while a case is counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Page {
    /// The focused tab throughout.
    Shown,
    /// Hidden once the kernel starts, before the node settles.
    Hidden,
    /// Hidden once the kernel starts, then shown again a second later,
    /// before the node settles.
    Reshown,
}

/// Virtual time a [`Page::Reshown`] page is hidden for.
const HIDDEN_FOR_MS: u64 = 1_000;

/// One case: its name, its graph (in [`DIR`]), the page's visibility and
/// what it must show.
pub struct Case {
    pub name: &'static str,
    pub graph: &'static str,
    /// The graph's `scenario: name`: its document root is
    /// `target/scenarios/<scenario>/root`.
    pub scenario: &'static str,
    pub page: Page,
    pub expect: Expect,
}

/// Every case the phase runs.
pub const CASES: &[Case] = &[
    Case {
        name: "idle",
        graph: "idle.yaml",
        scenario: "browser_idle",
        page: Page::Shown,
        expect: Expect::Quiet,
    },
    Case {
        name: "cadence",
        graph: "cadence.yaml",
        scenario: "browser_idle_cadence",
        page: Page::Shown,
        // A 100 ms period is the window 100..=112 ms: 5 s holds at most 50
        // windows (51 with the one the window opens on) and at least 44; 40
        // leaves room for the windows the browser's timer clamp merges.
        expect: Expect::Passes {
            least: 40,
            most: 51,
        },
    },
    Case {
        name: "node_graph",
        graph: "node_graph.yaml",
        scenario: "browser_idle_node_graph",
        page: Page::Shown,
        expect: Expect::Quiet,
    },
    Case {
        name: "surface_cadence",
        graph: "surface_cadence.yaml",
        scenario: "browser_idle_surface_cadence",
        page: Page::Shown,
        expect: Expect::Passes {
            least: 40,
            most: 51,
        },
    },
    Case {
        name: "hidden_cadence",
        graph: "surface_cadence.yaml",
        scenario: "browser_idle_surface_cadence",
        page: Page::Hidden,
        expect: Expect::Quiet,
    },
    Case {
        name: "reshown_cadence",
        graph: "surface_cadence.yaml",
        scenario: "browser_idle_surface_cadence",
        page: Page::Reshown,
        expect: Expect::Passes {
            least: 40,
            most: 51,
        },
    },
];

/// What the page's counters answered at one moment.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Counts {
    /// Kernel passes since boot.
    pub passes: u64,
    /// Sleeps entered, per sleep state.
    pub sleeps: Vec<u64>,
    /// Wakes, per reason.
    pub wakes: Vec<u64>,
    /// Host callbacks run, by kind: timeout, interval, animation frame,
    /// channel message.
    pub timers: [u64; 4],
}

/// The names of [`Counts::timers`], in order.
pub const TIMER_KINDS: [&str; 4] = ["timeout", "interval", "raf", "message"];

impl Counts {
    /// What happened from `before` to `self`. Counters wrap at 32 bits.
    #[must_use]
    pub fn since(&self, before: &Counts) -> Counts {
        let d = |a: u64, b: u64| a.wrapping_sub(b) & 0xffff_ffff;
        let each = |a: &[u64], b: &[u64]| {
            a.iter()
                .enumerate()
                .map(|(i, &x)| d(x, b.get(i).copied().unwrap_or(0)))
                .collect()
        };
        Counts {
            passes: d(self.passes, before.passes),
            sleeps: each(&self.sleeps, &before.sleeps),
            wakes: each(&self.wakes, &before.wakes),
            timers: [0, 1, 2, 3].map(|i| d(self.timers[i], before.timers[i])),
        }
    }

    /// Host callbacks of every kind.
    #[must_use]
    pub fn callbacks(&self) -> u64 {
        self.timers.iter().sum()
    }

    /// One line: passes, sleeps and wakes, callbacks by kind.
    #[must_use]
    pub fn describe(&self) -> String {
        let kinds: Vec<String> = TIMER_KINDS
            .iter()
            .zip(self.timers)
            .map(|(k, n)| format!("{k}={n}"))
            .collect();
        format!(
            "passes={} sleeps={:?} wakes={:?} {}",
            self.passes,
            self.sleeps,
            self.wakes,
            kinds.join(" ")
        )
    }
}

/// What the page answered: the kernel's counters, or why there are none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Snapshot {
    Counts(Counts),
    /// No kernel instance has started yet.
    NoKernel,
    /// The kernel runs but exports no `kernel_power_counts`.
    NoCounters,
}

/// Read `__fluxorIdle.snapshot()`'s answer.
pub fn snapshot_of(v: &Value) -> Result<Snapshot, String> {
    if !v["kernel"].as_bool().unwrap_or(false) {
        return Ok(Snapshot::NoKernel);
    }
    if !v["exported"].as_bool().unwrap_or(false) {
        return Ok(Snapshot::NoCounters);
    }
    let power = &v["power"];
    let n = |x: &Value| x.as_u64().ok_or_else(|| format!("not a count: {x}"));
    let list = |x: &Value| -> Result<Vec<u64>, String> {
        x.as_array()
            .ok_or_else(|| format!("not a list: {x}"))?
            .iter()
            .map(n)
            .collect()
    };
    let t = &v["timers"];
    Ok(Snapshot::Counts(Counts {
        passes: n(&power["passes"])?,
        sleeps: list(&power["sleeps"])?,
        wakes: list(&power["wakes"])?,
        timers: [
            n(&t["timeout"])?,
            n(&t["interval"])?,
            n(&t["raf"])?,
            n(&t["message"])?,
        ],
    }))
}

/// Whether `window` holds what `expect` asks; the refusal says what it held.
pub fn judge(expect: Expect, window: &Counts) -> Result<(), String> {
    match expect {
        Expect::Quiet if window.passes == 0 && window.callbacks() == 0 => Ok(()),
        Expect::Quiet => Err(format!(
            "a node with nothing to do ran in {WINDOW_MS} ms of virtual time: {}",
            window.describe()
        )),
        Expect::Passes { least, most } if (least..=most).contains(&window.passes) => Ok(()),
        Expect::Passes { least, most } => Err(format!(
            "{} passes in {WINDOW_MS} ms of virtual time, outside {least}..={most}: {}",
            window.passes,
            window.describe()
        )),
    }
}

/// The phase's outcome when it ran.
pub enum Outcome {
    /// Every case held; one line each.
    Held(Vec<String>),
    /// The kernel exports no power counters, so nothing can be counted.
    NoCounters(String),
}

/// Build and run every case in `browser`. `fluxor` makes a command that runs
/// this CLI.
pub fn run(
    project_root: &Path,
    browser: &Path,
    fluxor: &dyn Fn() -> Command,
    verbose: bool,
) -> Result<Outcome, String> {
    let dir = project_root.join(DIR);
    let counters = std::fs::read_to_string(dir.join(COUNTERS))
        .map_err(|e| format!("{}: {e}", dir.join(COUNTERS).display()))?;
    let mut lines = Vec::new();
    let mut failures = Vec::new();
    for case in CASES {
        let graph = format!("{DIR}/{}", case.graph);
        let serve = stage(project_root, fluxor, &graph, case.scenario)?;
        let server = crate::gpu_browser::Server::start(&serve)?;
        let url = format!("http://127.0.0.1:{}/", server.port);
        let measured = measure(
            browser,
            &serve.join("profile"),
            &url,
            &counters,
            case.page,
            verbose,
        );
        drop(server);
        match measured? {
            None => {
                return Ok(Outcome::NoCounters(format!(
                    "the wasm kernel exports no `kernel_power_counts` (the address of its \
                     power counters: u32 passes, state count, reason count, sleeps per \
                     state, wakes per reason), so case `{}` has nothing to count",
                    case.name
                )))
            }
            Some(window) => match judge(case.expect, &window) {
                Ok(()) => lines.push(format!("{}: {}", case.name, window.describe())),
                Err(why) => failures.push(format!("{}: {why}", case.name)),
            },
        }
    }
    if failures.is_empty() {
        Ok(Outcome::Held(lines))
    } else {
        Err(failures.join("\n"))
    }
}

/// Write the case's document root and build its bundle beside it; answers
/// the directory to serve.
fn stage(
    project_root: &Path,
    fluxor: &dyn Fn() -> Command,
    graph: &str,
    scenario: &str,
) -> Result<PathBuf, String> {
    let scenario_dir = project_root.join("target/scenarios").join(scenario);
    let serve = scenario_dir.join("serve");
    if serve.exists() {
        std::fs::remove_dir_all(&serve).map_err(|e| format!("{}: {e}", serve.display()))?;
    }
    std::fs::create_dir_all(&serve).map_err(|e| format!("{}: {e}", serve.display()))?;
    // The document root is written as a side effect of synthesising the
    // scenario; its bundle links point into the shared target tree, so the
    // regular files are copied and the bundle is built beside them.
    crate::gpu_browser::cli(fluxor, project_root, &["run", "--print-synthesised", graph])?;
    let root = scenario_dir.join("root");
    for entry in std::fs::read_dir(&root).map_err(|e| format!("{}: {e}", root.display()))? {
        let entry = entry.map_err(|e| e.to_string())?;
        if entry.file_type().map_err(|e| e.to_string())?.is_file() {
            std::fs::copy(entry.path(), serve.join(entry.file_name()))
                .map_err(|e| format!("{}: {e}", entry.path().display()))?;
        }
    }
    let bundle = serve.join("fluxor.wasm");
    let out = bundle.to_string_lossy().into_owned();
    crate::gpu_browser::cli(fluxor, project_root, &["build", graph, "-o", &out])?;
    Ok(serve)
}

/// Load `url`, wait for its kernel, set the page's visibility as `page`
/// says, let it settle and count it over the window. `None` when the kernel
/// exports no power counters.
fn measure(
    browser: &Path,
    profile: &Path,
    url: &str,
    counters: &str,
    page: Page,
    verbose: bool,
) -> Result<Option<Counts>, String> {
    let mut cdp = Cdp::launch(browser, profile)?;
    let result = (|| {
        let target = cdp.call("Target.createTarget", json!({ "url": "about:blank" }), None)?;
        let target = target["targetId"]
            .as_str()
            .ok_or("no target id")?
            .to_string();
        let session = cdp.call(
            "Target.attachToTarget",
            json!({ "targetId": target, "flatten": true }),
            None,
        )?;
        let session = session["sessionId"]
            .as_str()
            .ok_or("no session id")?
            .to_string();
        let s = Some(session.as_str());
        cdp.call("Page.enable", json!({}), s)?;
        cdp.call("Runtime.enable", json!({}), s)?;
        cdp.call(
            "Page.addScriptToEvaluateOnNewDocument",
            json!({ "source": counters }),
            s,
        )?;
        cdp.call("Page.navigate", json!({ "url": url }), s)?;
        cdp.event("Page.loadEventFired", BOOT_DEADLINE)?;

        let deadline = Instant::now() + BOOT_DEADLINE;
        loop {
            match cdp.snapshot(s)? {
                Snapshot::Counts(_) => break,
                Snapshot::NoCounters => return Ok(None),
                Snapshot::NoKernel if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(100));
                }
                Snapshot::NoKernel => {
                    return Err(format!(
                        "no kernel started within {}s",
                        BOOT_DEADLINE.as_secs()
                    ))
                }
            }
        }
        if page != Page::Shown {
            cdp.page("hide", s)?;
        }
        if page == Page::Reshown {
            cdp.advance(HIDDEN_FOR_MS, s)?;
            cdp.page("show", s)?;
        }
        cdp.advance(SETTLE_MS, s)?;
        let Snapshot::Counts(before) = cdp.snapshot(s)? else {
            return Err("the kernel's counters went away".to_string());
        };
        cdp.advance(WINDOW_MS, s)?;
        let Snapshot::Counts(after) = cdp.snapshot(s)? else {
            return Err("the kernel's counters went away".to_string());
        };
        let window = after.since(&before);
        if verbose {
            eprintln!("[ci] {PHASE}: {url}: {}", window.describe());
        }
        Ok(Some(window))
    })();
    cdp.close();
    result
}

/// Headless Chromium driven over `--remote-debugging-pipe`: requests go in on
/// its descriptor 3 and answers and events come out on its descriptor 4,
/// each message JSON ended by a NUL.
struct Cdp {
    child: Child,
    to: File,
    from: mpsc::Receiver<Value>,
    /// Events read while waiting for an answer, oldest first.
    held: Vec<Value>,
    next_id: u64,
}

impl Cdp {
    fn launch(browser: &Path, profile: &Path) -> Result<Cdp, String> {
        let (to_read, to_write) = pipe()?;
        let (from_read, from_write) = pipe()?;
        let mut command = Command::new(browser);
        command
            .args([
                "--headless=new",
                "--ozone-platform=headless",
                "--no-sandbox",
                "--no-first-run",
                "--disable-extensions",
                "--remote-debugging-pipe",
            ])
            .arg(format!("--user-data-dir={}", profile.display()))
            .arg("about:blank")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd as _;
            use std::os::unix::process::CommandExt as _;
            // Its own process group, so its GPU, renderer and zygote
            // processes go with it.
            command.process_group(0);
            let (r, w) = (to_read.as_raw_fd(), from_write.as_raw_fd());
            // SAFETY: between fork and exec only async-signal-safe calls run:
            // `fcntl` and `dup2` on descriptors this process owns.
            unsafe {
                command.pre_exec(move || {
                    // Lift both above 3 and 4 first, so placing one cannot
                    // close the other.
                    let r = libc::fcntl(r, libc::F_DUPFD, 10);
                    let w = libc::fcntl(w, libc::F_DUPFD, 10);
                    if r < 0 || w < 0 || libc::dup2(r, 3) < 0 || libc::dup2(w, 4) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
        let child = command
            .spawn()
            .map_err(|e| format!("{}: {e}", browser.display()))?;
        drop(to_read);
        drop(from_write);
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut from = from_read;
            let mut buf = Vec::new();
            let mut chunk = [0u8; 65536];
            loop {
                let n = match from.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                buf.extend_from_slice(&chunk[..n]);
                while let Some(end) = buf.iter().position(|&b| b == 0) {
                    let message: Vec<u8> = buf.drain(..=end).collect();
                    if let Ok(v) = serde_json::from_slice(&message[..end]) {
                        if tx.send(v).is_err() {
                            return;
                        }
                    }
                }
            }
        });
        Ok(Cdp {
            child,
            to: to_write,
            from: rx,
            held: Vec::new(),
            next_id: 0,
        })
    }

    /// Send `method` and answer its result.
    fn call(
        &mut self,
        method: &str,
        params: Value,
        session: Option<&str>,
    ) -> Result<Value, String> {
        self.next_id += 1;
        let id = self.next_id;
        let mut message = json!({ "id": id, "method": method, "params": params });
        if let Some(s) = session {
            message["sessionId"] = json!(s);
        }
        let mut bytes = serde_json::to_vec(&message).map_err(|e| e.to_string())?;
        bytes.push(0);
        self.to
            .write_all(&bytes)
            .map_err(|e| format!("{method}: {e}"))?;
        let deadline = Instant::now() + CALL_DEADLINE;
        loop {
            let v = self.recv(deadline, method)?;
            if v["id"].as_u64() == Some(id) {
                if let Some(err) = v.get("error") {
                    return Err(format!("{method}: {err}"));
                }
                return Ok(v["result"].clone());
            }
            self.hold(v);
        }
    }

    /// Keep an event read while waiting for something else, the newest
    /// [`HELD_MAX`] of them.
    fn hold(&mut self, v: Value) {
        if self.held.len() == HELD_MAX {
            self.held.remove(0);
        }
        self.held.push(v);
    }

    /// Wait for the event `method`.
    fn event(&mut self, method: &str, within: Duration) -> Result<Value, String> {
        if let Some(i) = self.held.iter().position(|v| v["method"] == method) {
            return Ok(self.held.remove(i));
        }
        let deadline = Instant::now() + within;
        loop {
            let v = self.recv(deadline, method)?;
            if v["method"] == method {
                return Ok(v);
            }
            self.hold(v);
        }
    }

    fn recv(&mut self, deadline: Instant, what: &str) -> Result<Value, String> {
        let left = deadline.saturating_duration_since(Instant::now());
        self.from.recv_timeout(left).map_err(|e| match e {
            mpsc::RecvTimeoutError::Timeout => format!("{what}: no answer from the browser"),
            mpsc::RecvTimeoutError::Disconnected => format!("{what}: the browser exited"),
        })
    }

    /// The page's counters.
    fn snapshot(&mut self, session: Option<&str>) -> Result<Snapshot, String> {
        let r = self.call(
            "Runtime.evaluate",
            json!({
                "expression": "globalThis.__fluxorIdle ? globalThis.__fluxorIdle.snapshot() : {}",
                "returnByValue": true,
            }),
            session,
        )?;
        if let Some(e) = r.get("exceptionDetails") {
            return Err(format!("reading the counters: {e}"));
        }
        snapshot_of(&r["result"]["value"])
    }

    /// Call the counters' `hide` or `show`: the page's visibility.
    fn page(&mut self, what: &str, session: Option<&str>) -> Result<(), String> {
        let r = self.call(
            "Runtime.evaluate",
            json!({
                "expression": format!("globalThis.__fluxorIdle.{what}()"),
                "returnByValue": true,
            }),
            session,
        )?;
        if let Some(e) = r.get("exceptionDetails") {
            return Err(format!("{what} the page: {e}"));
        }
        Ok(())
    }

    /// Let `ms` of virtual time pass: the page runs every task due in it,
    /// as fast as it can, and time skips ahead whenever it is idle.
    fn advance(&mut self, ms: u64, session: Option<&str>) -> Result<(), String> {
        self.call(
            "Emulation.setVirtualTimePolicy",
            json!({ "policy": "pauseIfNetworkFetchesPending", "budget": ms }),
            session,
        )?;
        self.event("Emulation.virtualTimeBudgetExpired", BOOT_DEADLINE)?;
        Ok(())
    }

    fn close(mut self) {
        crate::gpu_browser::stop(&mut self.child);
    }
}

/// A pipe: (read end, write end), each closed on exec.
fn pipe() -> Result<(File, File), String> {
    use std::os::fd::FromRawFd as _;
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: `fds` is room for the two descriptors `pipe` writes.
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(format!("pipe: {}", std::io::Error::last_os_error()));
    }
    // SAFETY: `pipe` answered two fresh descriptors this process owns; each
    // is owned by its `File` from here on.
    let (r, w) = unsafe { (File::from_raw_fd(fds[0]), File::from_raw_fd(fds[1])) };
    for fd in fds {
        // SAFETY: `fd` is open and this process's.
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
            return Err(format!("pipe: {}", std::io::Error::last_os_error()));
        }
    }
    Ok((r, w))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counts(passes: u64, timers: [u64; 4]) -> Counts {
        Counts {
            passes,
            sleeps: vec![passes],
            wakes: vec![0, passes],
            timers,
        }
    }

    #[test]
    fn a_snapshot_reads_the_kernel_and_the_page() {
        let v = json!({
            "kernel": true, "exported": true,
            "power": { "passes": 7, "sleeps": [5, 2], "wakes": [1, 6] },
            "timers": { "timeout": 3, "interval": 0, "raf": 1, "message": 2 },
        });
        assert_eq!(
            snapshot_of(&v),
            Ok(Snapshot::Counts(Counts {
                passes: 7,
                sleeps: vec![5, 2],
                wakes: vec![1, 6],
                timers: [3, 0, 1, 2],
            }))
        );
        assert_eq!(snapshot_of(&json!({})), Ok(Snapshot::NoKernel));
        assert_eq!(
            snapshot_of(&json!({ "kernel": true, "exported": false })),
            Ok(Snapshot::NoCounters)
        );
        assert!(snapshot_of(&json!({ "kernel": true, "exported": true, "power": null })).is_err());
    }

    #[test]
    fn the_window_is_the_difference_and_wraps() {
        let before = counts(0xffff_fffe, [1, 0, 0, 0]);
        let after = counts(3, [1, 0, 0, 2]);
        let w = after.since(&before);
        assert_eq!(w.passes, 5);
        assert_eq!(w.timers, [0, 0, 0, 2]);
        assert_eq!(w.callbacks(), 2);
    }

    #[test]
    fn each_expectation_is_judged() {
        assert!(judge(Expect::Quiet, &counts(0, [0; 4])).is_ok());
        let e = judge(Expect::Quiet, &counts(0, [0, 0, 0, 1])).unwrap_err();
        assert!(e.contains("message=1"), "{e}");
        assert!(judge(Expect::Quiet, &counts(1, [0; 4])).is_err());
        let cadence = Expect::Passes {
            least: 40,
            most: 51,
        };
        assert!(judge(cadence, &counts(40, [50, 0, 0, 0])).is_ok());
        assert!(judge(cadence, &counts(51, [0; 4])).is_ok());
        assert!(judge(cadence, &counts(39, [0; 4])).is_err());
        assert!(judge(cadence, &counts(52, [0; 4])).is_err());
    }

    /// A stand-in kernel: a wasm module exporting `kernel_step`, `memory` and
    /// `kernel_power_counts`, whose record (one state, one reason) starts at
    /// address 0, zeroed.
    const STAND_IN_KERNEL: &str =
        "0,97,115,109,1,0,0,0,1,5,1,96,0,1,127,3,3,2,0,0,5,3,1,0,1,7,46,3,6,\
        109,101,109,111,114,121,2,0,11,107,101,114,110,101,108,95,115,116,101,112,0,0,19,107,101,\
        114,110,101,108,95,112,111,119,101,114,95,99,111,117,110,116,115,0,1,10,11,2,4,0,65,0,11,4,\
        0,65,0,11,11,26,1,0,65,0,11,20,0,0,0,0,1,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0";

    /// The gate's own machinery, end to end in a real browser: a page whose
    /// stand-in kernel counts one pass a 100 ms timer is counted at one pass
    /// and one timer callback a period of virtual time.
    #[test]
    #[ignore = "launches Chromium: cargo test -- --ignored browser_idle"]
    fn virtual_time_counts_a_pages_passes_and_timers() {
        let Some(browser) = crate::gpu_browser::browser() else {
            eprintln!("no Chromium: not run");
            return;
        };
        let dir = tempfile::tempdir().expect("a temporary directory");
        let page = format!(
            "<!doctype html><script>\
             WebAssembly.instantiate(new Uint8Array([{STAND_IN_KERNEL}])).then((r) => {{\
               const m = new Uint32Array(r.instance.exports.memory.buffer);\
               const tick = () => {{ m[0]++; m[3]++; setTimeout(tick, 100); }};\
               setTimeout(tick, 100);\
             }});</script>"
        );
        std::fs::write(dir.path().join("index.html"), page).expect("the page");
        let counters = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("..")
                .join(DIR)
                .join(COUNTERS),
        )
        .expect("the counter script");
        let server = crate::gpu_browser::Server::start(dir.path()).expect("a server");
        let url = format!("http://127.0.0.1:{}/", server.port);
        let w = measure(
            &browser,
            &dir.path().join("profile"),
            &url,
            &counters,
            Page::Shown,
            true,
        )
        .expect("measured")
        .expect("the stand-in exports its counters");
        assert!((49..=51).contains(&w.passes), "{}", w.describe());
        assert_eq!(w.sleeps, vec![w.passes]);
        assert_eq!(w.timers[0], w.passes, "{}", w.describe());
        assert_eq!(w.timers[1..], [0, 0, 0], "{}", w.describe());
        assert!(judge(Expect::Quiet, &w).is_err());
    }

    #[test]
    fn every_case_names_a_graph_of_its_scenario() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join(DIR);
        assert!(root.join(COUNTERS).is_file());
        for case in CASES {
            let text = std::fs::read_to_string(root.join(case.graph)).expect(case.graph);
            assert!(
                text.contains(&format!("name: {}\n", case.scenario)),
                "{} names scenario {}",
                case.graph,
                case.scenario
            );
            assert!(text.contains("target: wasm"), "{}", case.graph);
        }
    }
}
