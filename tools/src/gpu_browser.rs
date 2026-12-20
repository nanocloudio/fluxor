//! The GPU conformance script in a real browser.
//!
//! `tests/host/gpu_conformance_browser/gpu_conformance.yaml` wires the
//! `gpu_conformance` fixture to the browser's WebGPU provider. This builds
//! that graph, serves its document root on a loopback port, loads it in a
//! headless Chromium whose WebGPU adapter is SwiftShader, and reads the one
//! verdict line the fixture logs to the console, with the line naming the
//! page's adapter. The native suite runs the same script on Mesa's
//! lavapipe; the `gpu-browser` ci phase requires both to pass the script's
//! oracle, which is the cross-provider image comparison the GPU contract
//! asks for: one image within the oracle's declared edge band. Their
//! digests, of the whole image, band included, are reported beside it.
//!
//! The browser is found, never fetched: `FLUXOR_WEBGPU_BROWSER` names one,
//! or the newest Playwright Chromium under `~/.cache/ms-playwright`.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

/// The graph, from the project root.
pub const GRAPH: &str = "tests/host/gpu_conformance_browser/gpu_conformance.yaml";
/// The scenario the graph names: its document root is
/// `target/scenarios/<SCENARIO>/root`.
const SCENARIO: &str = "gpu_conformance";
/// What starts the fixture's verdict, inside a console line.
const VERDICT: &str = "[gpu_conformance] ";
/// What starts the browser provider's line naming its adapter.
const ADAPTER: &str = "[gpu] device ready";
/// How long the page has to log a verdict: the kernel boots, the adapter
/// opens, two shaders compile on a software device.
const DEADLINE: Duration = Duration::from_secs(90);
/// The flags that give headless Chromium a WebGPU adapter with no GPU:
/// SwiftShader's Vulkan, enabled outside a secure origin's usual checks.
const BROWSER_FLAGS: &[&str] = &[
    "--headless=new",
    "--ozone-platform=headless",
    "--no-sandbox",
    "--no-first-run",
    "--disable-extensions",
    "--use-gl=angle",
    "--use-angle=swiftshader-webgl",
    "--enable-unsafe-swiftshader",
    "--enable-unsafe-webgpu",
    "--enable-features=Vulkan",
    "--use-webgpu-adapter=swiftshader",
    "--enable-logging=stderr",
    "--v=0",
];

/// One run's verdict, as the fixture logged it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    /// The line after the fixture's tag.
    pub line: String,
    pub passed: bool,
    /// The image's SHA-256, hex.
    pub digest: String,
    /// The page's adapter, as its provider named it.
    pub adapter: String,
}

impl Verdict {
    /// The value of `key=` in the line.
    #[must_use]
    pub fn field(&self, key: &str) -> Option<&str> {
        self.line
            .split_whitespace()
            .find_map(|w| w.strip_prefix(key)?.strip_prefix('='))
    }
}

/// The verdict in one console line, if it holds one. The fixture's text
/// runs to the closing quote Chromium puts around a console message.
#[must_use]
pub fn verdict_in(line: &str) -> Option<Verdict> {
    let at = line.find(VERDICT)? + VERDICT.len();
    let rest = line.get(at..)?;
    let text = rest.split('"').next().unwrap_or(rest).trim();
    let digest = text
        .split_whitespace()
        .find_map(|w| w.strip_prefix("digest="))
        .unwrap_or_default()
        .to_string();
    Some(Verdict {
        passed: text.starts_with("PASS "),
        line: text.to_string(),
        digest,
        adapter: String::new(),
    })
}

/// The adapter a console line names, if it is the provider's ready line.
fn adapter_in(line: &str) -> Option<String> {
    let at = line.find(ADAPTER)?;
    let rest = line.get(at..)?;
    let text = rest.split('"').next().unwrap_or(rest);
    Some(
        text.split_once(": adapter ")
            .map_or("unnamed", |(_, a)| a)
            .trim()
            .to_string(),
    )
}

/// The browser to run: `FLUXOR_WEBGPU_BROWSER`, or the newest Playwright
/// Chromium.
#[must_use]
pub fn browser() -> Option<PathBuf> {
    if let Some(named) = std::env::var_os("FLUXOR_WEBGPU_BROWSER") {
        let named = PathBuf::from(named);
        return named.is_file().then_some(named);
    }
    let inside = crate::hosts::PLAYWRIGHT_CHROMIUM?;
    let cache = PathBuf::from(std::env::var_os("HOME")?).join(".cache/ms-playwright");
    let mut found: Vec<PathBuf> = std::fs::read_dir(cache)
        .ok()?
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("chromium-"))
        .map(|e| e.path().join(inside))
        .filter(|p| p.is_file())
        .collect();
    found.sort_by_key(|p| revision(p));
    found.pop()
}

/// A Playwright Chromium's revision, from `chromium-<n>`.
fn revision(chrome: &Path) -> u64 {
    chrome
        .ancestors()
        .filter_map(|d| d.file_name()?.to_str()?.strip_prefix("chromium-"))
        .find_map(|n| n.parse().ok())
        .unwrap_or(0)
}

/// Build the graph, serve it, load it in `browser` and answer the verdict.
/// `fluxor` makes a command that runs this CLI.
pub fn run_in_browser(
    project_root: &Path,
    browser: &Path,
    fluxor: &dyn Fn() -> Command,
    verbose: bool,
) -> Result<Verdict, String> {
    let scenario = project_root.join("target/scenarios").join(SCENARIO);
    let serve = scenario.join("serve");
    if serve.exists() {
        std::fs::remove_dir_all(&serve).map_err(|e| format!("{}: {e}", serve.display()))?;
    }
    std::fs::create_dir_all(&serve).map_err(|e| format!("{}: {e}", serve.display()))?;

    // The document root, written as a side effect of synthesising the
    // scenario; its bundle links point into the shared target tree, so the
    // regular files are copied and the bundle is built beside them.
    cli(fluxor, project_root, &["run", "--print-synthesised", GRAPH])?;
    let root = scenario.join("root");
    for entry in std::fs::read_dir(&root).map_err(|e| format!("{}: {e}", root.display()))? {
        let entry = entry.map_err(|e| e.to_string())?;
        if entry.file_type().map_err(|e| e.to_string())?.is_file() {
            std::fs::copy(entry.path(), serve.join(entry.file_name()))
                .map_err(|e| format!("{}: {e}", entry.path().display()))?;
        }
    }
    let bundle = serve.join("fluxor.wasm");
    let out = bundle.to_string_lossy().into_owned();
    cli(fluxor, project_root, &["build", GRAPH, "-o", &out])?;

    let server = Server::start(&serve)?;
    let url = format!("http://127.0.0.1:{}/", server.port);
    let profile = serve.join("profile");
    let mut command = Command::new(browser);
    // Its own process group, so its GPU, renderer and zygote processes go
    // with it.
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        command.process_group(0);
    }
    let mut child = command
        .args(BROWSER_FLAGS)
        .arg(format!("--user-data-dir={}", profile.display()))
        .arg(&url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{}: {e}", browser.display()))?;
    let Some(stderr) = child.stderr.take() else {
        stop(&mut child);
        return Err("the browser's stderr".to_string());
    };
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });

    let deadline = Instant::now() + DEADLINE;
    let mut tail: Vec<String> = Vec::new();
    let mut adapter = None;
    let found = loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok(line) => {
                if let Some(mut v) = verdict_in(&line) {
                    v.adapter = adapter.take().unwrap_or_default();
                    break Ok(v);
                }
                if let Some(a) = adapter_in(&line) {
                    if verbose {
                        eprintln!("[ci] gpu-browser: adapter {a}");
                    }
                    adapter = Some(a);
                }
                if line.contains("CONSOLE") || line.contains("ERROR") {
                    tail.push(line);
                    if tail.len() > 12 {
                        tail.remove(0);
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                break Err(format!("no verdict within {}s", DEADLINE.as_secs()));
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                break Err("the browser exited before the page logged a verdict".to_string());
            }
        }
    };
    stop(&mut child);
    drop(server);
    found.map_err(|why| format!("{why}; the page's last lines:\n    {}", tail.join("\n    ")))
}

/// End the browser and every process of its group.
pub(crate) fn stop(child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        let _ = Command::new("kill")
            .args(["-KILL", "--", &format!("-{}", child.id())])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Run this CLI in the project root, failing with its stderr's tail.
pub(crate) fn cli(fluxor: &dyn Fn() -> Command, root: &Path, args: &[&str]) -> Result<(), String> {
    let out = fluxor()
        .args(args)
        .current_dir(root)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("fluxor {}: {e}", args.join(" ")))?;
    if out.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    let tail: Vec<&str> = stderr.lines().rev().take(8).collect();
    Err(format!(
        "fluxor {} failed:\n    {}",
        args.join(" "),
        tail.into_iter().rev().collect::<Vec<_>>().join("\n    ")
    ))
}

/// The digest the native suite prints for the script's image, run on the
/// adapter `VK_DRIVER_FILES` names; an error when the script does not pass
/// there.
pub fn native_digest(gpu_host: &Path, triple: &str, icd: &Path) -> Result<String, String> {
    let out = Command::new("timeout")
        .arg("600")
        .arg("cargo")
        .args([
            "test",
            "--release",
            "--target",
            triple,
            "--test",
            "native",
            "the_conformance_script",
            "--",
            "--nocapture",
        ])
        .current_dir(gpu_host)
        .env("VK_DRIVER_FILES", icd)
        .env("FLUXOR_GPU_ADAPTER", "llvmpipe")
        .output()
        .map_err(|e| format!("cargo: {e}"))?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        let tail: Vec<&str> = stderr.lines().rev().take(12).collect();
        return Err(format!(
            "the native conformance script failed:\n    {}",
            tail.into_iter().rev().collect::<Vec<_>>().join("\n    ")
        ));
    }
    stderr
        .lines()
        .find_map(|l| l.trim().strip_prefix("digest "))
        .map(str::to_string)
        .ok_or_else(|| "the native conformance script printed no digest".to_string())
}

/// A static file server on a loopback port, for one directory, until it is
/// dropped.
pub(crate) struct Server {
    pub(crate) port: u16,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Server {
    pub(crate) fn start(dir: &Path) -> Result<Server, String> {
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind: {e}"))?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("listener: {e}"))?;
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let dir = dir.to_path_buf();
        let thread = std::thread::spawn(move || {
            while !flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let dir = dir.clone();
                        std::thread::spawn(move || serve_one(stream, &dir));
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(10)),
                }
            }
        });
        Ok(Server {
            port,
            stop,
            thread: Some(thread),
        })
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Answer one request: a file directly under `dir`, or 404.
fn serve_one(mut stream: TcpStream, dir: &Path) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") && head.len() < 16 * 1024 {
        match stream.read(&mut byte) {
            Ok(1) => head.push(byte[0]),
            _ => return,
        }
    }
    let head = String::from_utf8_lossy(&head);
    let path = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap_or("/");
    let name = path
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .trim_start_matches('/');
    let name = if name.is_empty() { "index.html" } else { name };
    let file = (!name.contains('/') && !name.contains(".."))
        .then(|| std::fs::read(dir.join(name)).ok())
        .flatten();
    let reply = match file {
        Some(body) => {
            let kind = match Path::new(name).extension().and_then(|e| e.to_str()) {
                Some("html") => "text/html; charset=utf-8",
                Some("js") => "application/javascript",
                Some("json") => "application/json",
                Some("wasm") => "application/wasm",
                _ => "application/octet-stream",
            };
            let mut r = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .into_bytes();
            r.extend_from_slice(&body);
            r
        }
        None => {
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
        }
    };
    let _ = stream.write_all(&reply);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_console_line_yields_the_fixtures_verdict() {
        let line = r#"[1:1:1209/162210.111805:INFO:CONSOLE:2336] "[info] [gpu_conformance] PASS mismatches=0 features=a01ffda7 indexed=1 first_instance=1 mixed=same uploaded=16 read_back=32768 digest=0564cf2e", source: http://127.0.0.1:9879/host_shims.js (2336)"#;
        let v = verdict_in(line).expect("a verdict");
        assert!(v.passed);
        assert_eq!(v.digest, "0564cf2e");
        assert_eq!(v.field("indexed"), Some("1"));
        assert_eq!(v.field("mismatches"), Some("0"));
        assert_eq!(v.field("index"), None);
        assert!(v.line.ends_with("digest=0564cf2e"));

        let fail = r#"INFO:CONSOLE:1] "[info] [gpu_conformance] FAIL step=13 reason=8 mismatches=4294967295 digest=00", source: x"#;
        let v = verdict_in(fail).expect("a verdict");
        assert!(!v.passed);

        assert_eq!(
            verdict_in(r#"INFO:CONSOLE:1] "[info] [gpu] device ready""#),
            None
        );
    }

    #[test]
    fn the_ready_line_names_the_adapter() {
        let line = r#"INFO:CONSOLE:4580] "[gpu] device ready (shared by every GPU surface on the page): adapter google / swiftshader (fallback)", source: x"#;
        assert_eq!(
            adapter_in(line).as_deref(),
            Some("google / swiftshader (fallback)")
        );
        let old =
            r#"INFO:CONSOLE:1] "[gpu] device ready (shared by every GPU surface on the page)""#;
        assert_eq!(adapter_in(old).as_deref(), Some("unnamed"));
        assert_eq!(adapter_in("nothing"), None);
    }

    #[test]
    fn the_newest_playwright_chromium_is_the_one_run() {
        assert_eq!(revision(Path::new("/c/chromium-1223/chrome/chrome")), 1223);
        assert_eq!(revision(Path::new("/c/chromium_headless_shell-9/x")), 0);
    }
}
